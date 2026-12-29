/* SPDX-License-Identifier: Apache-2.0
 * test_installer_fd_stage_indir_asan.c - Host C11 ASan/UBSan security & E2E suite for:
 *   1. dijun_log_agent_server Fail-Closed (-ENOTSUP) rejection of STAGE_PKG_* opcodes
 *   2. dijun_ctrl_agent streaming staging state machine (BEGIN/FILE/CHUNK/COMMIT/ABORT)
 *      paired with control_bridge ctrl_bridge_install_staged_fds():
 *        - Single .hap streaming -> --in invocation + cleanup
 *        - Multi-module batch (inter-app shared .hsp + in-app .hsp + entry .hap) ->
 *          --in-dir invocation via real pkg_direct_install_dir() (bm -s first, then bm -p)
 *          + zero residual files
 *        - Mid-stream disconnect auto-cleanup & exclusive lock release
 *        - Explicit ABORT cleanup
 *        - Concurrent second session -EBUSY rejection
 *        - Over-limit rejections (>64 files, >max_file_bytes, >max_batch_bytes, chunk overflow)
 *        - Path traversal / bad suffix / hidden file / duplicate / symlink staging root rejections
 *        - Frame timeout auto-cleanup
 *        - ctrl_bridge_dispatch_package_install rejects org.paeoniaos.store private paths (-EACCES)
 *   3. pkg_direct_install_dir (--in-dir) Fail-Closed matrix:
 *        - Empty dir, illegal suffix, subdir, symlink entry, symlink in_dir,
 *          mixed bundleName, duplicate entry module, codeProtect encrypted package, corrupt ZIP
 *   4. Zero FD leaks (fd_delta == 0)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "control_bridge.h"
#include "dijun_ctrl_agent.h"
#include "dijun_log_agent_server.h"
#include "dijun_log_ipc.h"
#include "pkg_direct_core.h"

#ifdef DIJUN_PKG_DIRECT_UNIT_TEST
extern void pkg_direct_test_set_root_open_errno(int err_no);
extern void pkg_direct_test_set_stage_anchor_root(const char *stage_root);
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, msg) do {                                   \
    g_checks++;                                                 \
    if (!(cond)) {                                              \
        g_fails++;                                              \
        fprintf(stderr, "[FAIL] line %d: %s\n", __LINE__, msg); \
    } else {                                                    \
        printf("[PASS] %s\n", msg);                             \
    }                                                           \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt > 0 ? cnt - 1 : 0;
}

static int count_entries_in_dir(const char *dir_path) {
    DIR *d = opendir(dir_path);
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static void rm_tree_safe(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            char sub[768];
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                if (snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name) < (int)sizeof(sub)) {
                    rm_tree_safe(sub);
                }
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static void wr16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t zip_crc32_calc(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1U) ? ((crc >> 1) ^ 0xEDB88320U) : (crc >> 1);
        }
    }
    return ~crc;
}

typedef struct {
    const char    *name;
    const uint8_t *data;
    size_t         len;
} zip_mem_entry_t;

static int write_stored_zip(const char *path, const zip_mem_entry_t *entries, size_t count) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    uint32_t offsets[16];
    uint32_t crcs[16];
    uint32_t cur = 0U;
    if (count > 16U) { close(fd); return -1; }

    for (size_t i = 0U; i < count; ++i) {
        size_t nlen = strlen(entries[i].name);
        uint32_t crc = zip_crc32_calc(entries[i].data, entries[i].len);
        offsets[i] = cur;
        crcs[i] = crc;
        uint8_t lfh[30];
        memset(lfh, 0, sizeof(lfh));
        wr32_le(lfh + 0, 0x04034B50U);
        wr16_le(lfh + 4, 20U);
        wr16_le(lfh + 8, 0U); /* STORED */
        wr32_le(lfh + 14, crc);
        wr32_le(lfh + 18, (uint32_t)entries[i].len);
        wr32_le(lfh + 22, (uint32_t)entries[i].len);
        wr16_le(lfh + 26, (uint16_t)nlen);
        if (write(fd, lfh, sizeof(lfh)) != (ssize_t)sizeof(lfh) ||
            write(fd, entries[i].name, nlen) != (ssize_t)nlen ||
            (entries[i].len > 0U && write(fd, entries[i].data, entries[i].len) != (ssize_t)entries[i].len)) {
            close(fd);
            return -1;
        }
        cur += (uint32_t)(sizeof(lfh) + nlen + entries[i].len);
    }

    uint32_t cd_off = cur;
    uint32_t cd_sz = 0U;
    for (size_t i = 0U; i < count; ++i) {
        size_t nlen = strlen(entries[i].name);
        uint8_t cdh[46];
        memset(cdh, 0, sizeof(cdh));
        wr32_le(cdh + 0, 0x02014B50U);
        wr16_le(cdh + 4, 20U);
        wr16_le(cdh + 6, 20U);
        wr16_le(cdh + 10, 0U);
        wr32_le(cdh + 16, crcs[i]);
        wr32_le(cdh + 20, (uint32_t)entries[i].len);
        wr32_le(cdh + 24, (uint32_t)entries[i].len);
        wr16_le(cdh + 28, (uint16_t)nlen);
        wr32_le(cdh + 42, offsets[i]);
        if (write(fd, cdh, sizeof(cdh)) != (ssize_t)sizeof(cdh) ||
            write(fd, entries[i].name, nlen) != (ssize_t)nlen) {
            close(fd);
            return -1;
        }
        cd_sz += (uint32_t)(sizeof(cdh) + nlen);
    }

    uint8_t eocd[22];
    memset(eocd, 0, sizeof(eocd));
    wr32_le(eocd + 0, 0x06054B50U);
    wr16_le(eocd + 8, (uint16_t)count);
    wr16_le(eocd + 10, (uint16_t)count);
    wr32_le(eocd + 12, cd_sz);
    wr32_le(eocd + 16, cd_off);
    if (write(fd, eocd, sizeof(eocd)) != (ssize_t)sizeof(eocd)) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static int build_synthetic_hmos_module(const char *path,
                                       const char *bundle_name,
                                       const char *bundle_type,
                                       const char *module_name,
                                       const char *module_type,
                                       int add_code_protect,
                                       size_t extra_pad_bytes) {
    char mjson[512];
    int mn = snprintf(mjson, sizeof(mjson),
                      "{\"app\":{\"bundleName\":\"%s\",\"bundleType\":\"%s\",\"versionCode\":10,\"versionName\":\"1.0.0\"},"
                      "\"module\":{\"name\":\"%s\",\"type\":\"%s\"}}",
                      bundle_name, bundle_type, module_name, module_type);
    if (mn <= 0 || (size_t)mn >= sizeof(mjson)) return -1;

    static const uint8_t kAbcMagic[16] = { 'P','A','N','D','A',0,0,0, 1,2,3,4, 5,6,7,8 };
    static const uint8_t kEncMeta[8] = { 'E','N','C','1',0,0,0,1 };
    uint8_t *pad = NULL;
    zip_mem_entry_t ents[4];
    size_t ecnt = 0U;
    ents[ecnt++] = (zip_mem_entry_t){ "module.json", (const uint8_t *)mjson, (size_t)mn };
    ents[ecnt++] = (zip_mem_entry_t){ "ets/modules.abc", kAbcMagic, sizeof(kAbcMagic) };
    if (add_code_protect) {
        ents[ecnt++] = (zip_mem_entry_t){ "encrypt/metadata.info", kEncMeta, sizeof(kEncMeta) };
    }
    if (extra_pad_bytes > 0U) {
        pad = (uint8_t *)malloc(extra_pad_bytes);
        if (!pad) return -1;
        for (size_t i = 0U; i < extra_pad_bytes; ++i) {
            pad[i] = (uint8_t)((i * 31U + 17U) & 0xFFU);
        }
        ents[ecnt++] = (zip_mem_entry_t){ "resources/rawfile/blob.bin", pad, extra_pad_bytes };
    }
    int rc = write_stored_zip(path, ents, ecnt);
    free(pad);
    return rc;
}

typedef struct {
    char cmd_log[16][512];
    int  cmd_count;
    int  fail_next;
    int  seen_bucket_files;
} bm_mock_ctx_t;

static int bm_exec_mock(const char *const argv[], void *user_ctx) {
    bm_mock_ctx_t *mc = (bm_mock_ctx_t *)user_ctx;
    if (mc->cmd_count < 16) {
        char *dst = mc->cmd_log[mc->cmd_count];
        size_t off = 0U;
        dst[0] = '\0';
        for (size_t i = 0U; argv[i] != NULL; ++i) {
            int n = snprintf(dst + off, 512U - off, "%s%s", i ? " " : "", argv[i]);
            if (n <= 0 || off + (size_t)n >= 512U) break;
            off += (size_t)n;
            /* If bm install -r -p <dir>, count files present inside <dir> at invocation time */
            if (i >= 1U && strcmp(argv[i - 1U], "-p") == 0) {
                struct stat st;
                if (stat(argv[i], &st) == 0 && S_ISDIR(st.st_mode)) {
                    mc->seen_bucket_files = count_entries_in_dir(argv[i]);
                }
            }
        }
        mc->cmd_count++;
    }
    return mc->fail_next ? -1 : 0;
}

/* Raw AF_UNIX frame helpers for negative/protocol testing */
static int raw_connect_unix(const char *sock_path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct timeval tv = { 5, 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int raw_send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else return -1;
    }
    return 0;
}

static int raw_recv_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t r = recv(fd, p + off, len - off, 0);
        if (r > 0) off += (size_t)r;
        else if (r == 0) return -ECONNRESET;
        else if (errno == EINTR) continue;
        else return -errno;
    }
    return 0;
}

static int raw_exchange(int fd, uint16_t opcode, const void *payload, uint32_t plen,
                        int32_t *status_out, char *resp_out, size_t resp_cap) {
    dijun_ipc_hdr_t h = { DIJUN_IPC_MAGIC, DIJUN_IPC_VERSION, opcode, 0U, plen, 0, 0U };
    uint8_t rh[DIJUN_IPC_HDR_BYTES];
    dijun_ipc_encode_hdr(rh, &h);
    if (raw_send_all(fd, rh, sizeof(rh)) != 0) return -1;
    if (plen > 0U && payload && raw_send_all(fd, payload, plen) != 0) return -1;

    uint8_t bh[DIJUN_IPC_HDR_BYTES];
    int rrc = raw_recv_all(fd, bh, sizeof(bh));
    if (rrc != 0) return rrc;
    dijun_ipc_hdr_t out_h;
    if (dijun_ipc_decode_hdr(bh, &out_h) != 0) return -EBADMSG;
    if (status_out) *status_out = out_h.status;
    if (out_h.payload_len > 0U) {
        uint8_t *tmp = (uint8_t *)malloc(out_h.payload_len + 1U);
        if (!tmp) return -ENOMEM;
        rrc = raw_recv_all(fd, tmp, out_h.payload_len);
        if (rrc == 0) {
            tmp[out_h.payload_len] = '\0';
            if (resp_out && resp_cap > 0U) {
                snprintf(resp_out, resp_cap, "%s", (const char *)tmp);
            }
        }
        free(tmp);
        return rrc;
    } else if (resp_out && resp_cap > 0U) {
        resp_out[0] = '\0';
    }
    return 0;
}

/* Mock peer credentials matching host test process uid/gid for real /proc/<pid>/status check */
static int test_peer_cred_fn(int client_fd, dijun_ctrl_peer_cred_t *out, void *ctx) {
    (void)client_fd;
    (void)ctx;
    out->pid = getpid();
    out->uid = getuid();
    out->gid = getgid();
    return 0;
}

static int test_peer_sec_fn(int client_fd, char *sec_out, size_t sec_cap, void *ctx) {
    (void)client_fd;
    (void)ctx;
    snprintf(sec_out, sec_cap, "u:r:system_basic_hap:s0");
    return 0;
}

static int test_log_peer_cred_fn(int client_fd, dijun_peer_cred_t *out, void *ctx) {
    (void)client_fd;
    (void)ctx;
    out->pid = getpid();
    out->uid = getuid();
    out->gid = getgid();
    return 0;
}

typedef struct {
    pkg_direct_cfg_t pkg_cfg;
    bm_mock_ctx_t   *bm_ctx;
    int              single_calls;
    int              dir_calls;
    char             last_single_path[512];
    char             last_dir_path[512];
    int              last_dir_entry_count;
} ctrl_install_harness_t;

static int test_ctrl_install_single_hook(const char *resolved_path,
                                         char *msg_out, size_t msg_cap, void *ctx) {
    ctrl_install_harness_t *h = (ctrl_install_harness_t *)ctx;
    h->single_calls++;
    snprintf(h->last_single_path, sizeof(h->last_single_path), "%s", resolved_path);
    pkg_direct_result_t res;
    char err[256] = "";
    int rc = pkg_direct_install_file(&h->pkg_cfg, resolved_path, &res, err, sizeof(err));
    if (rc != 0) {
        snprintf(msg_out, msg_cap, "INSTALL_ERR: %s", err);
        return -EIO;
    }
    snprintf(msg_out, msg_cap, "INSTALL_OK id=%s bm=%u signed=%u",
             res.bundle_or_pkg, res.bm_invocations, res.signed_modules);
    return 0;
}

static int test_ctrl_install_dir_hook(const char *dir_path,
                                      char *msg_out, size_t msg_cap, void *ctx) {
    ctrl_install_harness_t *h = (ctrl_install_harness_t *)ctx;
    h->dir_calls++;
    snprintf(h->last_dir_path, sizeof(h->last_dir_path), "%s", dir_path);
    h->last_dir_entry_count = count_entries_in_dir(dir_path);
    pkg_direct_result_t res;
    char err[256] = "";
    int rc = pkg_direct_install_dir(&h->pkg_cfg, dir_path, &res, err, sizeof(err));
    if (rc != 0) {
        snprintf(msg_out, msg_cap, "INSTALL_ERR: %s", err);
        return -EIO;
    }
    snprintf(msg_out, msg_cap, "INSTALL_OK id=%s bm=%u signed=%u passthrough=%u",
             res.bundle_or_pkg, res.bm_invocations, res.signed_modules, res.passthrough_modules);
    return 0;
}

static void *run_ctrl_srv_thread(void *arg) {
    (void)dijun_ctrl_server_run((dijun_ctrl_server_t *)arg);
    return NULL;
}

static void *run_log_srv_thread(void *arg) {
    (void)dijun_agent_server_run((dijun_agent_server_t *)arg);
    return NULL;
}

static void wait_ms(int ms) {
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    (void)nanosleep(&ts, NULL);
}

int main(void) {
    const char *cert_dir = getenv("DIJUN_TEST_CERT_DIR");
    if (!cert_dir || !cert_dir[0]) {
        fprintf(stderr, "DIJUN_TEST_CERT_DIR must point to ephemeral test cert dir\n");
        return 2;
    }

    char parent_buf[PATH_MAX] = "";
    const char *env_tmp = getenv("TMPDIR");
    if (env_tmp && env_tmp[0] == '/' &&
        strcmp(env_tmp, "/tmp") != 0 && strncmp(env_tmp, "/tmp/", 5U) != 0 &&
        strcmp(env_tmp, "/dev/shm") != 0 && strncmp(env_tmp, "/dev/shm/", 9U) != 0) {
        if (!realpath(env_tmp, parent_buf)) parent_buf[0] = '\0';
    }
    if (!parent_buf[0]) {
        char cwd_b[PATH_MAX];
        if (getcwd(cwd_b, sizeof(cwd_b)) && realpath(cwd_b, parent_buf)) {
            /* NVMe workspace cwd */
        }
    }
    char tmpl[512];
    snprintf(tmpl, sizeof(tmpl), "%.440s/dijun_fd_indir_XXXXXX", parent_buf);
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL && root[0] == '/', "create isolated NVMe test root");
    if (!root) return 1;

    int fd_start = count_open_fds();

    /* ==================== SUITE A: dijun_log_agent_server rejects STAGE_PKG_* ==================== */
    {
        char log_sock[104];
        snprintf(log_sock, sizeof(log_sock), "%s/log.sock", root);
        int lfd = dijun_agent_bind_unix_socket(log_sock, 0600);
        CHECK(lfd >= 0, "A0 bind log_agent socket");

        dijun_agent_cfg_t lcfg;
        dijun_agent_cfg_defaults(&lcfg);
        lcfg.policy.allow_root_uid = 1;
        lcfg.policy.require_cmdline_for_root = 0;
        lcfg.policy.has_explicit_uid = 1;
        lcfg.policy.explicit_uid = getuid();
        lcfg.policy.require_cmdline_for_explicit = 0;
        lcfg.policy.require_peersec = 0;
        lcfg.policy.peer_cred_fn = test_log_peer_cred_fn;
        lcfg.idle_timeout_ms = 5000U;

        dijun_agent_server_t *lsrv = dijun_agent_server_create(&lcfg, lfd, 1);
        CHECK(lsrv != NULL, "A0 create log_agent server");
        pthread_t ltid;
        pthread_create(&ltid, NULL, run_log_srv_thread, lsrv);

        const uint16_t stage_ops[5] = {
            DIJUN_OP_STAGE_PKG_BEGIN, DIJUN_OP_STAGE_PKG_FILE,
            DIJUN_OP_STAGE_PKG_CHUNK, DIJUN_OP_STAGE_PKG_COMMIT, DIJUN_OP_STAGE_PKG_ABORT
        };
        for (size_t i = 0U; i < 5U; ++i) {
            int c = raw_connect_unix(log_sock);
            int32_t st = 0;
            char rb[256] = "";
            int rc = (c >= 0) ? raw_exchange(c, stage_ops[i], "file_count=1\n", 13U, &st, rb, sizeof(rb)) : -1;
            if (c >= 0) close(c);
            CHECK(rc == 0 && st == -ENOTSUP, "A1 log_agent rejects STAGE_PKG opcode with -ENOTSUP");
        }

        dijun_agent_server_stop(lsrv);
        pthread_join(ltid, NULL);
        dijun_agent_server_destroy(lsrv);
        (void)unlink(log_sock);
    }

    /* ==================== Prepare synthetic .hap / .hsp fixtures ==================== */
    char fx_dir[512], vendor_dir[512], stage_root[512], work_root[512];
    snprintf(fx_dir, sizeof(fx_dir), "%s/fx", root);
    snprintf(vendor_dir, sizeof(vendor_dir), "%s/vendor", root);
    snprintf(stage_root, sizeof(stage_root), "%s/pkg_inbox", root);
    snprintf(work_root, sizeof(work_root), "%s/work_stage", root);
    CHECK(mkdir(fx_dir, 0755) == 0 && mkdir(vendor_dir, 0755) == 0 &&
          mkdir(stage_root, 0755) == 0 && mkdir(work_root, 0755) == 0,
          "setup fixture, vendor, stage_root, work_root dirs");

    char f_entry[640], f_inapp_hsp[640], f_shared_hsp[640], f_other_hap[640];
    char f_enc_hap[640], f_dup_entry[640], f_corrupt[640];
    snprintf(f_entry, sizeof(f_entry), "%s/entry.hap", fx_dir);
    snprintf(f_inapp_hsp, sizeof(f_inapp_hsp), "%s/common_inapp.hsp", fx_dir);
    snprintf(f_shared_hsp, sizeof(f_shared_hsp), "%s/shared_lib.hsp", fx_dir);
    snprintf(f_other_hap, sizeof(f_other_hap), "%s/other_bundle.hap", fx_dir);
    snprintf(f_enc_hap, sizeof(f_enc_hap), "%s/enc.hap", fx_dir);
    snprintf(f_dup_entry, sizeof(f_dup_entry), "%s/entry2.hap", fx_dir);
    snprintf(f_corrupt, sizeof(f_corrupt), "%s/corrupt.hap", fx_dir);

    /* Include >300 KiB payload in entry.hap to exercise multi-chunk (>256 KiB) streaming! */
    CHECK(build_synthetic_hmos_module(f_entry, "com.paeonia.demoapp", "app", "entry", "entry", 0, 320U * 1024U) == 0 &&
          build_synthetic_hmos_module(f_inapp_hsp, "com.paeonia.demoapp", "app", "common", "shared", 0, 4096U) == 0 &&
          build_synthetic_hmos_module(f_shared_hsp, "com.paeonia.sharedlib", "shared", "libcore", "shared", 0, 4096U) == 0 &&
          build_synthetic_hmos_module(f_other_hap, "com.paeonia.other", "app", "feat", "feature", 0, 0U) == 0 &&
          build_synthetic_hmos_module(f_enc_hap, "com.paeonia.demoapp", "app", "encmod", "feature", 1, 0U) == 0 &&
          build_synthetic_hmos_module(f_dup_entry, "com.paeonia.demoapp", "app", "entry2", "entry", 0, 0U) == 0,
          "generate synthetic .hap/.hsp fixtures");
    {
        int cfd = open(f_corrupt, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        CHECK(cfd >= 0 && write(cfd, "NOT_A_VALID_ZIP_ARCHIVE_DATA_1234567890", 39) == 39,
              "create corrupt .hap fixture");
        if (cfd >= 0) close(cfd);
    }

    /* ==================== SUITE B: dijun_ctrl_agent + control_bridge streaming E2E ==================== */
    {
        char ctrl_sock[104];
        snprintf(ctrl_sock, sizeof(ctrl_sock), "%s/ctrl.sock", root);
        int sfd = dijun_ctrl_bind_unix_socket(ctrl_sock, 0600);
        CHECK(sfd >= 0, "B0 bind ctrl_agent socket");

        bm_mock_ctx_t bm_ctx;
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        ctrl_install_harness_t harness;
        memset(&harness, 0, sizeof(harness));
        harness.pkg_cfg.cert_dir = cert_dir;
        harness.pkg_cfg.work_root = work_root;
        harness.pkg_cfg.signing_time_utc = "261225033000Z";
        harness.pkg_cfg.exec_hook = bm_exec_mock;
        harness.pkg_cfg.exec_user = &bm_ctx;
        harness.bm_ctx = &bm_ctx;

        dijun_ctrl_cfg_t ccfg;
        dijun_ctrl_cfg_defaults(&ccfg);
        snprintf(ccfg.vendor_dir, sizeof(ccfg.vendor_dir), "%.255s", vendor_dir);
        snprintf(ccfg.pkg_stage_root, sizeof(ccfg.pkg_stage_root), "%.255s", stage_root);
        ccfg.policy.allow_root_uid = 1;
        ccfg.policy.require_cmdline_for_root = 0;
        ccfg.policy.has_explicit_uid = 1;
        ccfg.policy.explicit_uid = getuid();
        ccfg.policy.require_cmdline_for_explicit = 0;
        ccfg.policy.require_peersec = 0;
        ccfg.policy.peer_cred_fn = test_peer_cred_fn;
        ccfg.policy.peer_sec_fn = test_peer_sec_fn;
        ccfg.enable_ext_torch_inotify = 0;
        ccfg.idle_timeout_ms = 10000U;
        ccfg.stage_max_file_bytes = 2ULL * 1024ULL * 1024ULL;  /* 2 MiB test quota */
        ccfg.stage_max_batch_bytes = 4ULL * 1024ULL * 1024ULL; /* 4 MiB test quota */
        ccfg.stage_io_timeout_ms = 400U;                       /* 400 ms test frame timeout */
        ccfg.install_hook = test_ctrl_install_single_hook;
        ccfg.install_hook_ctx = &harness;
        ccfg.install_dir_hook = test_ctrl_install_dir_hook;
        ccfg.install_dir_hook_ctx = &harness;

        dijun_ctrl_server_t *csrv = dijun_ctrl_server_create(&ccfg, sfd, 1);
        CHECK(csrv != NULL, "B0 create ctrl_agent server");
        pthread_t ctid;
        pthread_create(&ctid, NULL, run_ctrl_srv_thread, csrv);
        ctrl_bridge_set_ctrl_socket_path(ctrl_sock);

        /* B1: Single .hap (>256 KiB multi-chunk) via ctrl_bridge_install_staged_fds */
        {
            int fd0 = open(f_entry, O_RDONLY | O_CLOEXEC);
            const char *names0[1] = { "entry.hap" };
            char summary[512] = "";
            int rc = ctrl_bridge_install_staged_fds(&fd0, names0, 1U, summary, sizeof(summary));
            /* Verify caller FD is NOT closed by ctrl_bridge_install_staged_fds */
            struct stat st_chk;
            int caller_still_open = (fstat(fd0, &st_chk) == 0);
            close(fd0);
            CHECK(rc == 0 && caller_still_open && harness.single_calls == 1 &&
                  bm_ctx.cmd_count == 1 && strstr(bm_ctx.cmd_log[0], "/system/bin/bm install -r -p ") != NULL,
                  "B1 single >256KiB .hap streams cleanly, invokes single installer, keeps caller FD open");
            CHECK(count_entries_in_dir(stage_root) == 0 && count_entries_in_dir(work_root) == 0,
                  "B1 zero residual files in stage_root & work_root after single .hap install");
        }

        /* B2: Multi-module (inter-app shared .hsp + in-app .hsp + entry .hap) via --in-dir */
        {
            memset(&bm_ctx, 0, sizeof(bm_ctx));
            int fds[3] = {
                open(f_shared_hsp, O_RDONLY | O_CLOEXEC),
                open(f_inapp_hsp, O_RDONLY | O_CLOEXEC),
                open(f_entry, O_RDONLY | O_CLOEXEC),
            };
            const char *names[3] = { "shared_lib.hsp", "common_inapp.hsp", "entry.hap" };
            char summary[512] = "";
            int rc = ctrl_bridge_install_staged_fds(fds, names, 3U, summary, sizeof(summary));
            for (int i = 0; i < 3; ++i) close(fds[i]);
            CHECK(rc == 0 && harness.dir_calls == 1 && harness.last_dir_entry_count == 3,
                  "B2 multi-module 3 files staged and dispatched via --in-dir");
            CHECK(bm_ctx.cmd_count == 2 &&
                  strstr(bm_ctx.cmd_log[0], "bm install -r -s ") != NULL &&
                  strstr(bm_ctx.cmd_log[1], "bm install -r -p ") != NULL &&
                  bm_ctx.seen_bucket_files == 2,
                  "B2 Phase 2 installs inter-app shared .hsp (-s) first, then bucket (entry.hap + in-app .hsp) via -p");
            CHECK(count_entries_in_dir(stage_root) == 0 && count_entries_in_dir(work_root) == 0,
                  "B2 zero residual files after multi-module install");
        }

        /* B3: Client disconnect mid-stream -> auto unlink & lock release */
        {
            int c = raw_connect_unix(ctrl_sock);
            int32_t st = 0;
            char rb[256] = "";
            const char *b_req = "file_count=1\ntotal_bytes=1024\nmode=single\n";
            int r1 = raw_exchange(c, DIJUN_OP_STAGE_PKG_BEGIN, b_req, (uint32_t)strlen(b_req), &st, rb, sizeof(rb));
            CHECK(r1 == 0 && st == 0, "B3 BEGIN accepted");
            const char *f_req = "name=abandoned.hap\nsize=1024\n";
            int r2 = raw_exchange(c, DIJUN_OP_STAGE_PKG_FILE, f_req, (uint32_t)strlen(f_req), &st, rb, sizeof(rb));
            CHECK(r2 == 0 && st == 0, "B3 FILE accepted");
            uint8_t partial[128];
            memset(partial, 0x5A, sizeof(partial));
            int r3 = raw_exchange(c, DIJUN_OP_STAGE_PKG_CHUNK, partial, sizeof(partial), &st, rb, sizeof(rb));
            CHECK(r3 == 0 && st == 0, "B3 partial CHUNK accepted");
            close(c); /* abrupt disconnect */
            wait_ms(80);
            CHECK(count_entries_in_dir(stage_root) == 0,
                  "B3 disconnect mid-stream auto-unlinks partial staged file & cleans active dir");
        }

        /* B4: Exclusive lock (-EBUSY) + explicit ABORT cleanup */
        {
            int c1 = raw_connect_unix(ctrl_sock);
            int32_t st1 = 0, st2 = 0;
            char rb1[256] = "", rb2[256] = "";
            const char *b_req = "file_count=1\ntotal_bytes=512\nmode=single\n";
            CHECK(raw_exchange(c1, DIJUN_OP_STAGE_PKG_BEGIN, b_req, (uint32_t)strlen(b_req), &st1, rb1, sizeof(rb1)) == 0 && st1 == 0,
                  "B4 first client holds exclusive staging session");

            int c2 = raw_connect_unix(ctrl_sock);
            CHECK(raw_exchange(c2, DIJUN_OP_STAGE_PKG_BEGIN, b_req, (uint32_t)strlen(b_req), &st2, rb2, sizeof(rb2)) == 0 && st2 == -EBUSY,
                  "B4 second concurrent client rejected with -EBUSY");
            close(c2);

            const char *f_req = "name=will_abort.hap\nsize=512\n";
            CHECK(raw_exchange(c1, DIJUN_OP_STAGE_PKG_FILE, f_req, (uint32_t)strlen(f_req), &st1, rb1, sizeof(rb1)) == 0 && st1 == 0,
                  "B4 FILE opened before ABORT");
            CHECK(raw_exchange(c1, DIJUN_OP_STAGE_PKG_ABORT, NULL, 0U, &st1, rb1, sizeof(rb1)) == 0 && st1 == 0,
                  "B4 explicit ABORT succeeds");
            close(c1);
            wait_ms(50);
            CHECK(count_entries_in_dir(stage_root) == 0, "B4 ABORT leaves zero residual staged files");
        }

        /* B5: Over-limit, traversal, bad suffix, uninitialized opcode, chunk overflow */
        {
            /* Uninitialized STAGE_PKG_FILE without BEGIN */
            int c = raw_connect_unix(ctrl_sock);
            int32_t st = 0;
            char rb[256] = "";
            CHECK(raw_exchange(c, DIJUN_OP_STAGE_PKG_FILE, "name=a.hap\nsize=64\n", 19U, &st, rb, sizeof(rb)) == 0 && st == -EINVAL,
                  "B5 STAGE_PKG_FILE without BEGIN rejected -EINVAL");
            close(c);

            /* file_count > 64 */
            c = raw_connect_unix(ctrl_sock);
            const char *over64 = "file_count=65\ntotal_bytes=4096\nmode=indir\n";
            CHECK(raw_exchange(c, DIJUN_OP_STAGE_PKG_BEGIN, over64, (uint32_t)strlen(over64), &st, rb, sizeof(rb)) == 0 && st == -EINVAL,
                  "B5 file_count=65 rejected -EINVAL");
            close(c);

            /* total_bytes > stage_max_batch_bytes (4 MiB test cap) */
            c = raw_connect_unix(ctrl_sock);
            const char *over_b = "file_count=1\ntotal_bytes=5000000\nmode=single\n";
            CHECK(raw_exchange(c, DIJUN_OP_STAGE_PKG_BEGIN, over_b, (uint32_t)strlen(over_b), &st, rb, sizeof(rb)) == 0 && st == -EFBIG,
                  "B5 total_bytes > max_batch_bytes rejected -EFBIG");
            close(c);

            /* file size > stage_max_file_bytes (2 MiB test cap) */
            c = raw_connect_unix(ctrl_sock);
            const char *ok_b = "file_count=1\ntotal_bytes=3000000\nmode=single\n";
            CHECK(raw_exchange(c, DIJUN_OP_STAGE_PKG_BEGIN, ok_b, (uint32_t)strlen(ok_b), &st, rb, sizeof(rb)) == 0 && st == 0,
                  "B5 BEGIN within batch cap");
            const char *over_f = "name=big.hap\nsize=3000000\n";
            CHECK(raw_exchange(c, DIJUN_OP_STAGE_PKG_FILE, over_f, (uint32_t)strlen(over_f), &st, rb, sizeof(rb)) == 0 && st == -EFBIG,
                  "B5 single file > max_file_bytes rejected -EFBIG");
            close(c);
            wait_ms(40);

            /* Bad filenames (traversal, slash, bad suffix, .apk in multi-file batch) */
            const char *bad_names[] = { "../evil.hap", "sub/a.hap", ".hidden.hap", "evil.sh", "bad name.hap" };
            for (size_t i = 0U; i < 5U; ++i) {
                c = raw_connect_unix(ctrl_sock);
                const char *b1 = "file_count=1\ntotal_bytes=128\nmode=single\n";
                CHECK(raw_exchange(c, DIJUN_OP_STAGE_PKG_BEGIN, b1, (uint32_t)strlen(b1), &st, rb, sizeof(rb)) == 0 && st == 0,
                      "B5 BEGIN for bad filename check");
                char fr[128];
                snprintf(fr, sizeof(fr), "name=%s\nsize=128\n", bad_names[i]);
                CHECK(raw_exchange(c, DIJUN_OP_STAGE_PKG_FILE, fr, (uint32_t)strlen(fr), &st, rb, sizeof(rb)) == 0 && st < 0,
                      "B5 server rejects unsafe filename");
                close(c);
                wait_ms(20);
            }

            /* Chunk overflow beyond declared file size */
            c = raw_connect_unix(ctrl_sock);
            const char *b1 = "file_count=1\ntotal_bytes=64\nmode=single\n";
            CHECK(raw_exchange(c, DIJUN_OP_STAGE_PKG_BEGIN, b1, (uint32_t)strlen(b1), &st, rb, sizeof(rb)) == 0 && st == 0 &&
                  raw_exchange(c, DIJUN_OP_STAGE_PKG_FILE, "name=small.hap\nsize=64\n", 23U, &st, rb, sizeof(rb)) == 0 && st == 0,
                  "B5 setup chunk overflow test");
            uint8_t big_chunk[80];
            memset(big_chunk, 0x41, sizeof(big_chunk));
            CHECK(raw_exchange(c, DIJUN_OP_STAGE_PKG_CHUNK, big_chunk, sizeof(big_chunk), &st, rb, sizeof(rb)) == 0 && st == -EFBIG,
                  "B5 chunk exceeding declared size rejected -EFBIG");
            close(c);
            wait_ms(40);
            CHECK(count_entries_in_dir(stage_root) == 0, "B5 zero residue after chunk overflow");
        }

        /* B6: Frame timeout auto-cleanup (stage_io_timeout_ms = 400 ms) */
        {
            int c = raw_connect_unix(ctrl_sock);
            int32_t st = 0;
            char rb[256] = "";
            const char *b1 = "file_count=1\ntotal_bytes=256\nmode=single\n";
            CHECK(raw_exchange(c, DIJUN_OP_STAGE_PKG_BEGIN, b1, (uint32_t)strlen(b1), &st, rb, sizeof(rb)) == 0 && st == 0 &&
                  raw_exchange(c, DIJUN_OP_STAGE_PKG_FILE, "name=stall.hap\nsize=256\n", 24U, &st, rb, sizeof(rb)) == 0 && st == 0,
                  "B6 open stalled session");
            wait_ms(550); /* exceed 400ms frame read timeout without closing c */
            CHECK(count_entries_in_dir(stage_root) == 0,
                  "B6 stalled client triggers server timeout auto-cleanup & releases lock");
            close(c);
        }

        /* B7: Client-side validation & Store private path hard block on legacy DIJUN_OP_INSTALL_PKG */
        {
            char summary[256] = "";
            int rc_store = ctrl_bridge_dispatch_package_install(
                "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a/1/entry.hap",
                summary, sizeof(summary));
            CHECK(rc_store == -EACCES,
                  "B7 legacy ctrl_bridge_dispatch_package_install refuses org.paeoniaos.store private path (-EACCES)");

            int fd0 = open(f_entry, O_RDONLY | O_CLOEXEC);
            const char *bad_client[1] = { "../escape.hap" };
            CHECK(ctrl_bridge_install_staged_fds(&fd0, bad_client, 1U, summary, sizeof(summary)) == -EACCES,
                  "B7 client rejects traversal filename before IPC");
            const char *dup_names[2] = { "Entry.hap", "entry.hap" };
            int dup_fds[2] = { fd0, fd0 };
            CHECK(ctrl_bridge_install_staged_fds(dup_fds, dup_names, 2U, summary, sizeof(summary)) == -EEXIST,
                  "B7 client rejects case-insensitive duplicate filenames");
            const char *apk_in_multi[2] = { "a.hap", "b.apk" };
            CHECK(ctrl_bridge_install_staged_fds(dup_fds, apk_in_multi, 2U, summary, sizeof(summary)) == -EINVAL,
                  "B7 client rejects .apk inside multi-file batch");
            close(fd0);
        }

        /* B8: Symlink active staging dir rejection (-ELOOP) */
        {
            char sym_active[640];
            snprintf(sym_active, sizeof(sym_active), "%s/active", stage_root);
            CHECK(symlink(fx_dir, sym_active) == 0, "B8 plant symlink at <stage_root>/active");
            int c = raw_connect_unix(ctrl_sock);
            int32_t st = 0;
            char rb[256] = "";
            const char *b1 = "file_count=1\ntotal_bytes=128\nmode=single\n";
            CHECK(raw_exchange(c, DIJUN_OP_STAGE_PKG_BEGIN, b1, (uint32_t)strlen(b1), &st, rb, sizeof(rb)) == 0 && st == -ELOOP,
                  "B8 server rejects symlink <stage_root>/active with -ELOOP");
            close(c);
            (void)unlink(sym_active);
        }

        dijun_ctrl_server_stop(csrv);
        pthread_join(ctid, NULL);
        dijun_ctrl_server_destroy(csrv);
        (void)unlink(ctrl_sock);
    }

    /* ==================== SUITE C: pkg_direct_install_dir (--in-dir) Fail-Closed Matrix ==================== */
    {
        bm_mock_ctx_t bm_ctx;
        pkg_direct_cfg_t pcfg;
        memset(&pcfg, 0, sizeof(pcfg));
        pcfg.cert_dir = cert_dir;
        pcfg.work_root = work_root;
        pcfg.signing_time_utc = "261225033000Z";
        pcfg.exec_hook = bm_exec_mock;
        pcfg.exec_user = &bm_ctx;

        pkg_direct_result_t res;
        char err[256] = "";

        /* C1: Empty directory */
        char d_empty[512];
        snprintf(d_empty, sizeof(d_empty), "%s/c1_empty", root);
        CHECK(mkdir(d_empty, 0755) == 0, "C1 mkdir empty");
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        CHECK(pkg_direct_install_dir(&pcfg, d_empty, &res, err, sizeof(err)) != 0 && bm_ctx.cmd_count == 0,
              "C1 empty --in-dir rejected Fail-Closed with 0 bm calls");

        /* C2: Directory with illegal file (.txt) alongside valid .hap */
        char d_badext[512], p1[640], p2[640];
        snprintf(d_badext, sizeof(d_badext), "%s/c2_badext", root);
        CHECK(mkdir(d_badext, 0755) == 0, "C2 mkdir");
        snprintf(p1, sizeof(p1), "%s/entry.hap", d_badext);
        snprintf(p2, sizeof(p2), "%s/readme.txt", d_badext);
        CHECK(build_synthetic_hmos_module(p1, "com.paeonia.demoapp", "app", "entry", "entry", 0, 0U) == 0, "C2 hap");
        {
            int tfd = open(p2, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (tfd >= 0) { (void)write(tfd, "hi", 2); close(tfd); }
        }
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        CHECK(pkg_direct_install_dir(&pcfg, d_badext, &res, err, sizeof(err)) != 0 && bm_ctx.cmd_count == 0,
              "C2 --in-dir with .txt rejected Fail-Closed with 0 bm calls");

        /* C3: Directory with subdirectory */
        char d_subdir[512], sub_d[640];
        snprintf(d_subdir, sizeof(d_subdir), "%s/c3_subdir", root);
        snprintf(sub_d, sizeof(sub_d), "%s/nested", d_subdir);
        CHECK(mkdir(d_subdir, 0755) == 0 && mkdir(sub_d, 0755) == 0, "C3 mkdir nested");
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        CHECK(pkg_direct_install_dir(&pcfg, d_subdir, &res, err, sizeof(err)) != 0 && bm_ctx.cmd_count == 0,
              "C3 --in-dir with subdirectory rejected Fail-Closed");

        /* C4: Symlink file inside --in-dir AND symlink --in-dir itself */
        char d_sym[512], sym_hap[640], sym_dir[512];
        snprintf(d_sym, sizeof(d_sym), "%s/c4_sym", root);
        snprintf(sym_hap, sizeof(sym_hap), "%s/link.hap", d_sym);
        snprintf(sym_dir, sizeof(sym_dir), "%s/c4_symdir", root);
        CHECK(mkdir(d_sym, 0755) == 0 && symlink(f_entry, sym_hap) == 0 && symlink(d_empty, sym_dir) == 0,
              "C4 setup symlinks");
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        CHECK(pkg_direct_install_dir(&pcfg, d_sym, &res, err, sizeof(err)) != 0 && bm_ctx.cmd_count == 0,
              "C4 symlink .hap inside --in-dir rejected Fail-Closed");
        CHECK(pkg_direct_install_dir(&pcfg, sym_dir, &res, err, sizeof(err)) != 0 && bm_ctx.cmd_count == 0,
              "C4 symlink --in-dir root rejected Fail-Closed");

        /* C5: Mixed bundleName non-shared modules */
        char d_mix[512];
        snprintf(d_mix, sizeof(d_mix), "%s/c5_mixed", root);
        CHECK(mkdir(d_mix, 0755) == 0, "C5 mkdir");
        snprintf(p1, sizeof(p1), "%s/a_entry.hap", d_mix);
        snprintf(p2, sizeof(p2), "%s/b_other.hap", d_mix);
        CHECK(build_synthetic_hmos_module(p1, "com.paeonia.demoapp", "app", "entry", "entry", 0, 0U) == 0 &&
              build_synthetic_hmos_module(p2, "com.paeonia.other", "app", "feat", "feature", 0, 0U) == 0,
              "C5 setup mixed bundleName");
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        CHECK(pkg_direct_install_dir(&pcfg, d_mix, &res, err, sizeof(err)) != 0 &&
              bm_ctx.cmd_count == 0 && count_entries_in_dir(work_root) == 0,
              "C5 mixed bundleName rejected Fail-Closed with 0 bm calls & 0 work residue");

        /* C6: codeProtect encrypted module alongside valid module */
        char d_enc[512];
        snprintf(d_enc, sizeof(d_enc), "%s/c6_enc", root);
        CHECK(mkdir(d_enc, 0755) == 0, "C6 mkdir");
        snprintf(p1, sizeof(p1), "%s/a_entry.hap", d_enc);
        snprintf(p2, sizeof(p2), "%s/b_enc.hap", d_enc);
        CHECK(build_synthetic_hmos_module(p1, "com.paeonia.demoapp", "app", "entry", "entry", 0, 0U) == 0 &&
              build_synthetic_hmos_module(p2, "com.paeonia.demoapp", "app", "encmod", "feature", 1, 0U) == 0,
              "C6 setup codeProtect");
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        CHECK(pkg_direct_install_dir(&pcfg, d_enc, &res, err, sizeof(err)) == -28 &&
              bm_ctx.cmd_count == 0 && count_entries_in_dir(work_root) == 0,
              "C6 codeProtect encrypted module rejected (-28) with 0 bm calls & 0 work residue");

        /* C7: Duplicate entry modules + corrupt ZIP */
        char d_dup[512], d_badzip[512];
        snprintf(d_dup, sizeof(d_dup), "%s/c7_dup_entry", root);
        snprintf(d_badzip, sizeof(d_badzip), "%s/c7_badzip", root);
        CHECK(mkdir(d_dup, 0755) == 0 && mkdir(d_badzip, 0755) == 0, "C7 mkdir");
        snprintf(p1, sizeof(p1), "%s/a_entry.hap", d_dup);
        snprintf(p2, sizeof(p2), "%s/b_entry.hap", d_dup);
        CHECK(build_synthetic_hmos_module(p1, "com.paeonia.demoapp", "app", "entry", "entry", 0, 0U) == 0 &&
              build_synthetic_hmos_module(p2, "com.paeonia.demoapp", "app", "entry2", "entry", 0, 0U) == 0,
              "C7 setup duplicate entry");
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        CHECK(pkg_direct_install_dir(&pcfg, d_dup, &res, err, sizeof(err)) != 0 && bm_ctx.cmd_count == 0,
              "C7 duplicate entry modules rejected Fail-Closed");

        snprintf(p1, sizeof(p1), "%s/corrupt.hap", d_badzip);
        {
            int bfd = open(p1, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (bfd >= 0) { (void)write(bfd, "CORRUPT_ZIP_PAYLOAD_DATA_9999999", 32); close(bfd); }
        }
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        CHECK(pkg_direct_install_dir(&pcfg, d_badzip, &res, err, sizeof(err)) != 0 &&
              bm_ctx.cmd_count == 0 && count_entries_in_dir(work_root) == 0,
              "C7 corrupt ZIP rejected Fail-Closed with 0 bm calls & 0 work residue");

#ifdef DIJUN_PKG_DIRECT_UNIT_TEST
        /* C8: P0-D1 open("/") EACCES/EPERM anchor fallback matrix under ASan/UBSan */
        char anc_sub[640], anc_hap[700], anc_dbl[700], anc_work_slash[660];
        char anc_evil[640], anc_evil_sub[700], anc_work_lnk[640], anc_via_lnk[700];
        char anc_parent_lnk[640], anc_via_parent_lnk[700], anc_exact[640], anc_exact_hap[700];
        char anc_dot[700], anc_dotdot[700];
        snprintf(anc_sub, sizeof(anc_sub), "%s/anc_c8", work_root);
        snprintf(anc_hap, sizeof(anc_hap), "%s/entry.hap", anc_sub);
        snprintf(anc_dbl, sizeof(anc_dbl), "%s//anc_c8", work_root);
        snprintf(anc_work_slash, sizeof(anc_work_slash), "%s/", work_root);
        snprintf(anc_evil, sizeof(anc_evil), "%s_evil", work_root);
        snprintf(anc_evil_sub, sizeof(anc_evil_sub), "%s/sub", anc_evil);
        snprintf(anc_work_lnk, sizeof(anc_work_lnk), "%s/work_lnk_c8", root);
        snprintf(anc_via_lnk, sizeof(anc_via_lnk), "%s/anc_c8", anc_work_lnk);
        snprintf(anc_parent_lnk, sizeof(anc_parent_lnk), "%s/parent_lnk_c8", root);
        snprintf(anc_via_parent_lnk, sizeof(anc_via_parent_lnk), "%s/work/anc_c8", anc_parent_lnk);
        snprintf(anc_exact, sizeof(anc_exact), "%s/exact_c8", root);
        snprintf(anc_exact_hap, sizeof(anc_exact_hap), "%s/entry.hap", anc_exact);
        snprintf(anc_dot, sizeof(anc_dot), "%s/./anc_c8", work_root);
        snprintf(anc_dotdot, sizeof(anc_dotdot), "%s/../work/anc_c8", work_root);
        CHECK(mkdir(anc_sub, 0755) == 0 &&
              build_synthetic_hmos_module(anc_hap, "com.paeonia.c8", "app", "entry", "entry", 0, 0U) == 0 &&
              mkdir(anc_evil, 0755) == 0 && mkdir(anc_evil_sub, 0755) == 0 &&
              symlink(work_root, anc_work_lnk) == 0 &&
              symlink(root, anc_parent_lnk) == 0 &&
              mkdir(anc_exact, 0755) == 0 &&
              build_synthetic_hmos_module(anc_exact_hap, "com.paeonia.c8e", "app", "entry", "entry", 0, 0U) == 0,
              "C8 setup anchor fallback fixtures");
        pkg_direct_test_set_root_open_errno(EACCES);
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        CHECK(pkg_direct_install_dir(&pcfg, anc_sub, &res, err, sizeof(err)) == 0 && bm_ctx.cmd_count == 1,
              "C8 anchor fallback installs strict child when open('/') returns EACCES");
        pkg_direct_test_set_root_open_errno(EPERM);
        pkg_direct_cfg_t slash_cfg = pcfg;
        slash_cfg.work_root = anc_work_slash;
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        CHECK(pkg_direct_install_dir(&slash_cfg, anc_dbl, &res, err, sizeof(err)) == 0 && bm_ctx.cmd_count == 1,
              "C8 anchor fallback handles EPERM, trailing slash anchor, and double slash child");
        pkg_direct_cfg_t exact_cfg = pcfg;
        exact_cfg.work_root = anc_exact;
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        CHECK(pkg_direct_install_dir(&exact_cfg, anc_exact, &res, err, sizeof(err)) == 0 && bm_ctx.cmd_count == 1,
              "C8 anchor fallback installs exact match clean_dir == anchor_root");
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        CHECK(pkg_direct_install_dir(&pcfg, anc_evil_sub, &res, err, sizeof(err)) != 0 && bm_ctx.cmd_count == 0,
              "C8 anchor fallback rejects prefix-collision sibling <work_root>_evil");
        pkg_direct_cfg_t sym_cfg = pcfg;
        sym_cfg.work_root = anc_work_lnk;
        CHECK(pkg_direct_install_dir(&sym_cfg, anc_via_lnk, &res, err, sizeof(err)) != 0 &&
              bm_ctx.cmd_count == 0 && strstr(err, "symlink") != NULL,
              "C8 anchor fallback rejects symlinked anchor_root");
        pkg_direct_cfg_t psym_cfg = pcfg;
        char psym_work[700];
        snprintf(psym_work, sizeof(psym_work), "%s/work", anc_parent_lnk);
        psym_cfg.work_root = psym_work;
        CHECK(pkg_direct_install_dir(&psym_cfg, anc_via_parent_lnk, &res, err, sizeof(err)) != 0 &&
              bm_ctx.cmd_count == 0 && strstr(err, "symlink") != NULL,
              "C8 anchor fallback rejects accessible symlink parent above anchor_root");
        CHECK(pkg_direct_install_dir(&pcfg, anc_dot, &res, err, sizeof(err)) != 0 && bm_ctx.cmd_count == 0,
              "C8 anchor fallback rejects dot segment");
        CHECK(pkg_direct_install_dir(&pcfg, anc_dotdot, &res, err, sizeof(err)) != 0 && bm_ctx.cmd_count == 0,
              "C8 anchor fallback rejects dotdot segment");
        pkg_direct_cfg_t bad_anc = pcfg;
        bad_anc.work_root = "/";
        CHECK(pkg_direct_install_dir(&bad_anc, anc_sub, &res, err, sizeof(err)) != 0 && bm_ctx.cmd_count == 0,
              "C8 anchor fallback rejects root '/' anchor");
        bad_anc.work_root = "relative/work";
        CHECK(pkg_direct_install_dir(&bad_anc, anc_sub, &res, err, sizeof(err)) != 0 && bm_ctx.cmd_count == 0,
              "C8 anchor fallback rejects relative anchor");
        pkg_direct_test_set_root_open_errno(0);
        (void)unlink(anc_parent_lnk);
        (void)unlink(anc_work_lnk);
        rm_tree_safe(anc_exact);
        rm_tree_safe(anc_sub);
        rm_tree_safe(anc_evil);

        /* C9: P1 cross-directory multi-anchor fallback (cfg->work_root != stage_root) */
        char c9_stage[640], c9_batch[700], c9_hap[760], c9_hsp[760];
        char c9_stage_mid_lnk[700], c9_stage_via_mid[760], c9_stage_leaf_lnk[700];
        char c9_pfx[640], c9_pfx2[640], c9_pfx2_sub[700];
        char c9_stg2[640], c9_stg2_sub[700];
        char c9_nested_work_lnk[700];
        snprintf(c9_stage, sizeof(c9_stage), "%s/c9_stage_root", root);
        snprintf(c9_batch, sizeof(c9_batch), "%s/active_batch", c9_stage);
        snprintf(c9_hap, sizeof(c9_hap), "%s/entry.hap", c9_batch);
        snprintf(c9_hsp, sizeof(c9_hsp), "%s/feat.hsp", c9_batch);
        snprintf(c9_stage_mid_lnk, sizeof(c9_stage_mid_lnk), "%s/mid_lnk", c9_stage);
        snprintf(c9_stage_via_mid, sizeof(c9_stage_via_mid), "%s/active_batch", c9_stage_mid_lnk);
        snprintf(c9_stage_leaf_lnk, sizeof(c9_stage_leaf_lnk), "%s/leaf_lnk", c9_stage);
        snprintf(c9_pfx, sizeof(c9_pfx), "%s/c9_work", root);
        snprintf(c9_pfx2, sizeof(c9_pfx2), "%s/c9_work2", root);
        snprintf(c9_pfx2_sub, sizeof(c9_pfx2_sub), "%s/sub", c9_pfx2);
        snprintf(c9_stg2, sizeof(c9_stg2), "%s/c9_stage_root2", root);
        snprintf(c9_stg2_sub, sizeof(c9_stg2_sub), "%s/sub", c9_stg2);
        snprintf(c9_nested_work_lnk, sizeof(c9_nested_work_lnk), "%s/work_lnk_in_stage", c9_stage);
        CHECK(mkdir(c9_stage, 0755) == 0 && mkdir(c9_batch, 0755) == 0 &&
              build_synthetic_hmos_module(c9_hap, "com.paeonia.c9", "app", "entry", "entry", 0, 0U) == 0 &&
              build_synthetic_hmos_module(c9_hsp, "com.paeonia.c9", "app", "feat", "shared", 0, 0U) == 0 &&
              symlink(c9_stage, c9_stage_mid_lnk) == 0 &&
              symlink(c9_batch, c9_stage_leaf_lnk) == 0 &&
              mkdir(c9_pfx, 0755) == 0 && mkdir(c9_pfx2, 0755) == 0 && mkdir(c9_pfx2_sub, 0755) == 0 &&
              mkdir(c9_stg2, 0755) == 0 && mkdir(c9_stg2_sub, 0755) == 0 &&
              symlink(c9_batch, c9_nested_work_lnk) == 0,
              "C9 setup cross-dir multi-anchor fixtures");

        pkg_direct_test_set_root_open_errno(EACCES);
        pkg_direct_test_set_stage_anchor_root(c9_stage);

        /* Positive: distinct work_root + target under stage_root succeeds with 0 work residue */
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        err[0] = '\0';
        CHECK(pkg_direct_install_dir(&pcfg, c9_batch, &res, err, sizeof(err)) == 0 &&
              bm_ctx.cmd_count == 1 && count_entries_in_dir(work_root) == 0,
              "C9 cross-dir anchor fallback installs stage_root batch with 0 work residue when open('/') returns EACCES");

        /* Negative 1: invalid cfg->work_root syntax fails closed immediately (no fallthrough to stage_root) */
        pkg_direct_cfg_t c9_bad = pcfg;
        c9_bad.work_root = "/";
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        err[0] = '\0';
        CHECK(pkg_direct_install_dir(&c9_bad, c9_batch, &res, err, sizeof(err)) != 0 &&
              bm_ctx.cmd_count == 0 && strstr(err, "cannot anchor") != NULL,
              "C9 invalid work_root='/' fails closed without falling through to stage_root");
        c9_bad.work_root = "relative/work";
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        err[0] = '\0';
        CHECK(pkg_direct_install_dir(&c9_bad, c9_batch, &res, err, sizeof(err)) != 0 &&
              bm_ctx.cmd_count == 0 && strstr(err, "cannot anchor") != NULL,
              "C9 invalid relative work_root fails closed without falling through to stage_root");
        char c9_dotdot_work[700];
        snprintf(c9_dotdot_work, sizeof(c9_dotdot_work), "%s/../work", work_root);
        c9_bad.work_root = c9_dotdot_work;
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        err[0] = '\0';
        CHECK(pkg_direct_install_dir(&c9_bad, c9_batch, &res, err, sizeof(err)) != 0 &&
              bm_ctx.cmd_count == 0 && strstr(err, "cannot anchor") != NULL,
              "C9 invalid dotdot work_root fails closed without falling through to stage_root");

        /* Negative 2: hit stage_root with intermediate/leaf symlink fails closed immediately */
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        err[0] = '\0';
        CHECK(pkg_direct_install_dir(&pcfg, c9_stage_via_mid, &res, err, sizeof(err)) != 0 &&
              bm_ctx.cmd_count == 0 && strstr(err, "symlink") != NULL,
              "C9 intermediate symlink inside stage_root rejected Fail-Closed");
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        err[0] = '\0';
        CHECK(pkg_direct_install_dir(&pcfg, c9_stage_leaf_lnk, &res, err, sizeof(err)) != 0 &&
              bm_ctx.cmd_count == 0 && strstr(err, "symlink") != NULL,
              "C9 leaf symlink inside stage_root rejected Fail-Closed");

        /* Negative 3: segment boundary prefix checks (/work never matches /work2/sub, /stage never matches /stage2/sub) */
        pkg_direct_cfg_t c9_pfx_cfg = pcfg;
        c9_pfx_cfg.work_root = c9_pfx;
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        err[0] = '\0';
        CHECK(pkg_direct_install_dir(&c9_pfx_cfg, c9_pfx2_sub, &res, err, sizeof(err)) != 0 &&
              bm_ctx.cmd_count == 0 && strstr(err, "cannot anchor") != NULL,
              "C9 prefix boundary rejects /c9_work2/sub against work_root /c9_work");
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        err[0] = '\0';
        CHECK(pkg_direct_install_dir(&c9_pfx_cfg, c9_stg2_sub, &res, err, sizeof(err)) != 0 &&
              bm_ctx.cmd_count == 0 && strstr(err, "cannot anchor") != NULL,
              "C9 prefix boundary rejects /c9_stage_root2/sub against stage_root /c9_stage_root");

        /* Negative 4: matching first anchor (symlink work_root nested under stage_root) never falls through to stage_root */
        pkg_direct_cfg_t c9_nested = pcfg;
        c9_nested.work_root = c9_nested_work_lnk;
        memset(&bm_ctx, 0, sizeof(bm_ctx));
        err[0] = '\0';
        CHECK(pkg_direct_install_dir(&c9_nested, c9_nested_work_lnk, &res, err, sizeof(err)) != 0 &&
              bm_ctx.cmd_count == 0 && strstr(err, "symlink") != NULL,
              "C9 matched symlink work_root under stage_root fails closed without fallthrough");

        pkg_direct_test_set_stage_anchor_root(NULL);
        pkg_direct_test_set_root_open_errno(0);
        (void)unlink(c9_nested_work_lnk);
        (void)unlink(c9_stage_leaf_lnk);
        (void)unlink(c9_stage_mid_lnk);
        rm_tree_safe(c9_stage);
        rm_tree_safe(c9_pfx);
        rm_tree_safe(c9_pfx2);
        rm_tree_safe(c9_stg2);
#endif
    }

    rm_tree_safe(root);
    int fd_end = count_open_fds();
    CHECK(fd_end == fd_start, "zero FD leak across all suites (fd_delta == 0)");

    printf("ALL_FD_STAGE_INDIR_ASAN_TESTS %s checks=%d fails=%d fd_delta=%d\n",
           g_fails == 0 ? "PASS" : "FAIL", g_checks, g_fails, fd_end - fd_start);
    return g_fails == 0 ? 0 : 1;
}
