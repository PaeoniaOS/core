/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_b000044_ctrl_agent_5stage_ipc.c - Adversarial 4-Mode Host Regression Suite
 * (GCC / Clang / ASan+UBSan / TSan) for dijun_ctrl_agent Step 3 Five-Stage
 * Controlled Allowlist IPC & Lossless Snapshot Rollback (Enforcing=1, NEW_CIL_RULES=0).
 *
 * Covers:
 *   Suite A: All 5 switches positive flows + incremental sibling key preservation +
 *            gpu_dual auto_fallback=0 & force-baseline + WRITE_CONF slim allowlist zero-regression
 *   Suite B: Cross-restart persistent lossless snapshot (existed=0 exact unlink,
 *            existed=1 byte-for-byte & exact mode 0640/0600 restore, 0-byte file,
 *            64 KiB boundary pass vs 64 KiB+1 -EOVERFLOW, ROLLBACK_ALL dirty-file recovery)
 *   Suite C: Adversarial negatives (peer auth normal_hap/evil cmdline deny, log_agent -ENOTSUP,
 *            injection/CR/control/traversal/dup/oversize, strict value whitelist,
 *            symlink -ELOOP on dir/target/snap/post-set, corrupt CRC32 snapshot -EIO)
 *   Suite D: E2E control_bridge + dijun_ab_ctrl_ipc thin glue + 8-thread TSan concurrency + fd_delta==0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../app/native/control_bridge.h"
#include "../ctrl-agent/dijun_ctrl_agent.h"
#include "../log-agent/dijun_log_agent_server.h"
#include "../log-agent/dijun_log_ipc.h"
#include "../../gfx-ab-bench/include/dijun_gfx_ab_bench.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[5STAGE_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    while (readdir(d) != NULL) cnt++;
    closedir(d);
    return cnt - 3;
}

static int mkdir_p_t(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    return (mkdir(tmp, 0755) == 0 || errno == EEXIST) ? 0 : -1;
}

static int write_file_mode(const char *path, const void *buf, size_t len, mode_t mode) {
    mode_t old_um = umask(0);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    (void)umask(old_um);
    if (fd < 0) return -1;
    size_t off = 0U;
    const uint8_t *bp = (const uint8_t *)buf;
    while (off < len) {
        ssize_t w = write(fd, bp + off, len - off);
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static int read_file_all(const char *path, uint8_t *buf, size_t cap, size_t *out_len, mode_t *out_mode) {
    struct stat st;
    if (lstat(path, &st) != 0) return -errno;
    if (out_mode) *out_mode = st.st_mode & 0777U;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t got = 0U;
    while (got < cap - 1U) {
        ssize_t n = read(fd, buf + got, cap - 1U - got);
        if (n > 0) got += (size_t)n;
        else if (n == 0) break;
        else { int e = -errno; close(fd); return e; }
    }
    close(fd);
    buf[got] = '\0';
    if (out_len) *out_len = got;
    return 0;
}

static int path_exists_lstat(const char *path) {
    struct stat st;
    return (lstat(path, &st) == 0) ? 1 : 0;
}

/* Mock peer cred/sec for testing both authorized and unauthorized callers */
typedef struct {
    pthread_mutex_t mu;
    dijun_ctrl_peer_cred_t cred;
    char peersec[128];
} mock_peer_t;

static int mock_peer_cred_cb(int fd, dijun_ctrl_peer_cred_t *out, void *ctx) {
    (void)fd;
    mock_peer_t *m = (mock_peer_t *)ctx;
    pthread_mutex_lock(&m->mu);
    *out = m->cred;
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static int mock_peer_sec_cb(int fd, char *out, size_t cap, void *ctx) {
    (void)fd;
    mock_peer_t *m = (mock_peer_t *)ctx;
    pthread_mutex_lock(&m->mu);
    snprintf(out, cap, "%s", m->peersec);
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static void seed_fake_proc_pid_raw(const char *proc_root, pid_t pid, uid_t uid, gid_t gid,
                                   const char *cmdline_raw, size_t cmdline_len) {
    char pdir[384], pfile[448], buf[512];
    snprintf(pdir, sizeof(pdir), "%s/%ld", proc_root, (long)pid);
    mkdir_p_t(pdir);

    snprintf(pfile, sizeof(pfile), "%s/stat", pdir);
    snprintf(buf, sizeof(buf),
             "%ld (app) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 98765 0 0 0\n", (long)pid);
    (void)write_file_mode(pfile, buf, strlen(buf), 0644);

    snprintf(pfile, sizeof(pfile), "%s/status", pdir);
    snprintf(buf, sizeof(buf),
             "Name:\tapp\nUid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n",
             (unsigned)uid, (unsigned)uid, (unsigned)uid, (unsigned)uid,
             (unsigned)gid, (unsigned)gid, (unsigned)gid, (unsigned)gid);
    (void)write_file_mode(pfile, buf, strlen(buf), 0644);

    snprintf(pfile, sizeof(pfile), "%s/cmdline", pdir);
    (void)write_file_mode(pfile, cmdline_raw, cmdline_len, 0644);
}

static void seed_fake_proc_pid(const char *proc_root, pid_t pid, uid_t uid, gid_t gid,
                               const char *cmdline) {
    seed_fake_proc_pid_raw(proc_root, pid, uid, gid, cmdline, strlen(cmdline) + 1U);
}

static int raw_ipc_call(const char *sock_path, uint16_t opcode, const char *payload,
                        int32_t *status_out, char *resp_out, size_t resp_cap) {
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    uint32_t plen = payload ? (uint32_t)strlen(payload) : 0U;
    dijun_ipc_hdr_t h = { DIJUN_IPC_MAGIC, DIJUN_IPC_VERSION, opcode, 0U, plen, 0, 0U };
    uint8_t raw[DIJUN_IPC_HDR_BYTES];
    dijun_ipc_encode_hdr(raw, &h);
    if (send(fd, raw, sizeof(raw), MSG_NOSIGNAL) != (ssize_t)sizeof(raw)) { close(fd); return -EIO; }
    if (plen > 0U && send(fd, payload, plen, MSG_NOSIGNAL) != (ssize_t)plen) { close(fd); return -EIO; }

    size_t got = 0U;
    while (got < sizeof(raw)) {
        ssize_t r = recv(fd, raw + got, sizeof(raw) - got, 0);
        if (r <= 0) { close(fd); return -ECONNRESET; }
        got += (size_t)r;
    }
    dijun_ipc_hdr_t rh;
    if (dijun_ipc_decode_hdr(raw, &rh) != 0) { close(fd); return -EBADMSG; }
    if (status_out) *status_out = rh.status;
    if (rh.payload_len >= resp_cap) { close(fd); return -EMSGSIZE; }
    got = 0U;
    while (got < rh.payload_len) {
        ssize_t r = recv(fd, resp_out + got, rh.payload_len - got, 0);
        if (r <= 0) { close(fd); return -ECONNRESET; }
        got += (size_t)r;
    }
    resp_out[rh.payload_len] = '\0';
    close(fd);
    return 0;
}

typedef struct {
    dijun_ctrl_server_t *srv;
    pthread_t            tid;
    int                  started;
} srv_runner_t;

static void *srv_thread_fn(void *arg) {
    dijun_ctrl_server_t *srv = (dijun_ctrl_server_t *)arg;
    (void)dijun_ctrl_server_run(srv);
    return NULL;
}

static void *log_srv_thread_fn(void *arg) {
    dijun_agent_server_t *lsrv = (dijun_agent_server_t *)arg;
    (void)dijun_agent_server_run(lsrv);
    return NULL;
}

static int start_ctrl_srv(const dijun_ctrl_cfg_t *cfg, const char *sock_path, srv_runner_t *r) {
    memset(r, 0, sizeof(*r));
    int lfd = dijun_ctrl_bind_unix_socket(sock_path, 0666);
    if (lfd < 0) return lfd;
    r->srv = dijun_ctrl_server_create(cfg, lfd, 1);
    if (!r->srv) { close(lfd); return -ENOMEM; }
    if (pthread_create(&r->tid, NULL, srv_thread_fn, r->srv) != 0) {
        dijun_ctrl_server_destroy(r->srv);
        r->srv = NULL;
        return -EAGAIN;
    }
    r->started = 1;
    return 0;
}

static void stop_ctrl_srv(srv_runner_t *r, const char *sock_path) {
    if (r->started && r->srv) {
        dijun_ctrl_server_stop(r->srv);
        pthread_join(r->tid, NULL);
        dijun_ctrl_server_destroy(r->srv);
        r->srv = NULL;
        r->started = 0;
    }
    if (sock_path) (void)unlink(sock_path);
}

/* ==================== Suite A & B: Direct + Server Cross-Restart Tests ==================== */
static void test_suite_a_and_b(const char *root) {
    char vdir[240], ddir[240], pdir[240], sock[240];
    snprintf(vdir, sizeof(vdir), "%s/vendor_ab", root);
    snprintf(ddir, sizeof(ddir), "%s/default_ab", root);
    snprintf(pdir, sizeof(pdir), "%s/proc_ab", root);
    snprintf(sock, sizeof(sock), "%s/ctrl_ab.sock", root);
    mkdir_p_t(vdir);
    mkdir_p_t(ddir);
    mkdir_p_t(pdir);

    /* Clean any prior-run artifacts in vdir so re-runs in same workdir are 100% idempotent */
    static const char *const kCleanFiles[] = {
        "fas_dvfs.conf", "dpu_offload.conf", "npu_oss_switch.conf",
        "vpu_engine.conf", "gpu_engine.conf",
        ".dijun_5stage_snap_fas_dvfs.bin", ".dijun_5stage_snap_dpu_veu.bin",
        ".dijun_5stage_snap_npu_oss.bin", ".dijun_5stage_snap_vpu_oss.bin",
        ".dijun_5stage_snap_gpu_dual.bin"
    };
    for (size_t i = 0U; i < sizeof(kCleanFiles) / sizeof(kCleanFiles[0]); ++i) {
        char cp[448];
        snprintf(cp, sizeof(cp), "%s/%s", vdir, kCleanFiles[i]);
        (void)unlink(cp);
    }

    /* Seed read-only default vpu_engine.conf template */
    char def_vpu[448];
    snprintf(def_vpu, sizeof(def_vpu), "%s/vpu_engine.conf", ddir);
    static const char kDefVpu[] =
        "# default vendor vpu_engine.conf\n"
        "DIJUN_VPU_ENC_ENGINE=stock\n"
        "DIJUN_VPU_DEC_ENGINE=stock\n"
        "DIJUN_VPU_STILL_ENGINE=stock\n"
        "DIJUN_VPU_FALLBACK_STOCK=1\n"
        "DIJUN_VPU_ENC_QP_MIN=10\n"
        "DIJUN_VPU_ENC_QP_MAX=51\n"
        "DIJUN_VPU_ENC_RC_MODE=cbr\n"
        "DIJUN_VPU_OSS_LIB_PATH=/vendor/lib64/libxring_vpu_vcmd.so.1\n";
    CHECK(write_file_mode(def_vpu, kDefVpu, strlen(kDefVpu), 0644) == 0, "A0 seed default vpu_engine.conf");

    /* Pre-existing dpu_offload.conf with mode 0640 + comments + sibling keys (no trailing NL) */
    char dpu_p[448];
    snprintf(dpu_p, sizeof(dpu_p), "%s/dpu_offload.conf", vdir);
    static const char kOrigDpu[] =
        "# sibling keys MUST survive incremental patch\n"
        "wb_offload_enable=1\n"
        "veu_offload_enable=0\n"
        "hist_sdr2hdr_enable=1\n"
        "adaptive_hdr_enable=0\n"
        "cb1_24_enable=1";
    CHECK(write_file_mode(dpu_p, kOrigDpu, strlen(kOrigDpu), 0640) == 0, "A0 seed dpu_offload.conf (0640)");

    /* Pre-existing gpu_engine.conf with mode 0600 + custom comments */
    char gpu_p[448];
    snprintf(gpu_p, sizeof(gpu_p), "%s/gpu_engine.conf", vdir);
    static const char kOrigGpu[] =
        "# stock baseline gpu_engine.conf\n"
        "default=mali\n"
        "auto_fallback=0\n"
        "trace=0\n";
    CHECK(write_file_mode(gpu_p, kOrigGpu, strlen(kOrigGpu), 0600) == 0, "A0 seed gpu_engine.conf (0600)");

    /* Pre-existing 0-byte npu_oss_switch.conf (0640) to verify empty-file lossless snapshot */
    char npu_p[448];
    snprintf(npu_p, sizeof(npu_p), "%s/npu_oss_switch.conf", vdir);
    CHECK(write_file_mode(npu_p, "", 0U, 0640) == 0, "A0 seed 0-byte npu_oss_switch.conf (0640)");

    /* fas_dvfs.conf & vpu_engine.conf intentionally ABSENT initially */
    char fas_p[448], vpu_p[448];
    snprintf(fas_p, sizeof(fas_p), "%s/fas_dvfs.conf", vdir);
    snprintf(vpu_p, sizeof(vpu_p), "%s/vpu_engine.conf", vdir);

    seed_fake_proc_pid(pdir, 7001, 20010042U, 20010042U, "org.paeoniaos.device.services");
    mock_peer_t mp;
    pthread_mutex_init(&mp.mu, NULL);
    mp.cred = (dijun_ctrl_peer_cred_t){ 7001, 20010042U, 20010042U };
    snprintf(mp.peersec, sizeof(mp.peersec), "u:r:system_basic_hap:s0");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", ddir);
    snprintf(cfg.policy.proc_root, sizeof(cfg.policy.proc_root), "%s", pdir);
    cfg.policy.require_peersec = 1;
    cfg.policy.peer_cred_fn = mock_peer_cred_cb;
    cfg.policy.peer_cred_ctx = &mp;
    cfg.policy.peer_sec_fn = mock_peer_sec_cb;
    cfg.policy.peer_sec_ctx = &mp;
    cfg.idle_timeout_ms = 0U;

    srv_runner_t sr;
    CHECK(start_ctrl_srv(&cfg, sock, &sr) == 0, "A0 start dijun_ctrl_agent server");

    char resp[8192];
    int32_t st = -1;

    /* Initial GET_5STAGE_STATE: allBaseline=true, baselineMask=31, snapshotMask=0 */
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 &&
          st == 0 && strstr(resp, "\"allBaseline\":true") != NULL &&
          strstr(resp, "\"baselineMask\":31") != NULL &&
          strstr(resp, "\"snapshotMask\":0") != NULL,
          "A1 initial GET_5STAGE_STATE allBaseline=true mask=31 snap=0");

    /* Slimmed DIJUN_OP_WRITE_CONF must STILL reject all 5 configs (-EACCES) */
    static const char *const kFiveConfs[5] = {
        "fas_dvfs.conf\nmode=fas_dvfs\n",
        "dpu_offload.conf\nveu_offload_enable=1\n",
        "npu_oss_switch.conf\noss_backend=1\n",
        "vpu_engine.conf\nDIJUN_VPU_ENC_ENGINE=oss\n",
        "gpu_engine.conf\ndefault=panvk\n"
    };
    for (int i = 0; i < 5; ++i) {
        CHECK(raw_ipc_call(sock, DIJUN_OP_WRITE_CONF, kFiveConfs[i], &st, resp, sizeof(resp)) == 0 &&
              st == -EACCES,
              "A1 WRITE_CONF still rejects 5-stage confs -EACCES (zero allowlist regression)");
    }

    /* 1. fas_dvfs: 60 -> 90 -> 120 (snapshot must preserve original ABSENT state across multiple SETs) */
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=fas_dvfs\nmode=fas_dvfs\nenabled=1\nprfcnt_enable=1\ntarget_fps=60\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"snapshotCaptured\":true") != NULL &&
          strstr(resp, "\"existedBefore\":false") != NULL,
          "A2 fas_dvfs first SET 60fps captures absent snapshot");
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=fas_dvfs\nmode=fas_dvfs\nenabled=1\nprfcnt_enable=0\ntarget_fps=90\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"snapshotCaptured\":false") != NULL,
          "A2 fas_dvfs second SET 90fps keeps original snapshot");
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=fas_dvfs\nmode=fas_dvfs\nenabled=1\nprfcnt_enable=1\ntarget_fps=120\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0,
          "A2 fas_dvfs third SET 120fps OK");

    uint8_t fbuf[8192];
    size_t flen = 0U;
    mode_t fmode = 0U;
    CHECK(read_file_all(fas_p, fbuf, sizeof(fbuf), &flen, &fmode) == 0 &&
          strstr((char *)fbuf, "mode=fas_dvfs\n") != NULL &&
          strstr((char *)fbuf, "enabled=1\n") != NULL &&
          strstr((char *)fbuf, "prfcnt_enable=1\n") != NULL &&
          strstr((char *)fbuf, "target_fps=120\n") != NULL &&
          fmode == 0644U,
          "A2 fas_dvfs.conf written atomically with 0644");

    /* 2. dpu_veu: incremental patch preserves comments, all 4 sibling keys, and 0640 mode */
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=dpu_veu\nveu_offload_enable=1\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"snapshotCaptured\":true") != NULL &&
          strstr(resp, "\"existedBefore\":true") != NULL,
          "A3 dpu_veu SET=1 OK");
    CHECK(read_file_all(dpu_p, fbuf, sizeof(fbuf), &flen, &fmode) == 0 &&
          strstr((char *)fbuf, "# sibling keys MUST survive incremental patch\n") != NULL &&
          strstr((char *)fbuf, "wb_offload_enable=1\n") != NULL &&
          strstr((char *)fbuf, "veu_offload_enable=1\n") != NULL &&
          strstr((char *)fbuf, "hist_sdr2hdr_enable=1\n") != NULL &&
          strstr((char *)fbuf, "adaptive_hdr_enable=0\n") != NULL &&
          strstr((char *)fbuf, "cb1_24_enable=1\n") != NULL &&
          fmode == 0640U,
          "A3 dpu_offload.conf preserves all sibling keys, comments, and mode 0640");

    /* 3. npu_oss: SET on pre-existing 0-byte file */
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=npu_oss\noss_backend=1\nfallback_stock=1\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"existedBefore\":true") != NULL,
          "A4 npu_oss SET oss_backend=1 fallback_stock=1 OK");
    CHECK(read_file_all(npu_p, fbuf, sizeof(fbuf), &flen, &fmode) == 0 &&
          strstr((char *)fbuf, "oss_backend=1\n") != NULL &&
          strstr((char *)fbuf, "fallback_stock=1\n") != NULL &&
          fmode == 0640U,
          "A4 npu_oss_switch.conf updated preserving 0640");

    /* 4. vpu_oss: created from default template, preserves OSS_LIB_PATH & QP/RC */
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=vpu_oss\nDIJUN_VPU_ENC_ENGINE=oss\nDIJUN_VPU_DEC_ENGINE=oss\nDIJUN_VPU_STILL_ENGINE=stock\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"existedBefore\":false") != NULL,
          "A5 vpu_oss SET ENC=oss DEC=oss STILL=stock OK");
    CHECK(read_file_all(vpu_p, fbuf, sizeof(fbuf), &flen, &fmode) == 0 &&
          strstr((char *)fbuf, "DIJUN_VPU_ENC_ENGINE=oss\n") != NULL &&
          strstr((char *)fbuf, "DIJUN_VPU_DEC_ENGINE=oss\n") != NULL &&
          strstr((char *)fbuf, "DIJUN_VPU_STILL_ENGINE=stock\n") != NULL &&
          strstr((char *)fbuf, "DIJUN_VPU_ENC_QP_MIN=10\n") != NULL &&
          strstr((char *)fbuf, "DIJUN_VPU_ENC_QP_MAX=51\n") != NULL &&
          strstr((char *)fbuf, "DIJUN_VPU_ENC_RC_MODE=cbr\n") != NULL &&
          strstr((char *)fbuf, "DIJUN_VPU_OSS_LIB_PATH=/vendor/lib64/libxring_vpu_vcmd.so.1\n") != NULL,
          "A5 vpu_engine.conf preserves OSS_LIB_PATH and QP/RC non-switch keys");

    /* 5. gpu_dual: per-process panvk -> per-process angle -> whitelisted panvk_trial */
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=gpu_dual\nmode=panvk\nproc=vulkan_test_app\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0,
          "A6 gpu_dual per-proc panvk OK");
    CHECK(read_file_all(gpu_p, fbuf, sizeof(fbuf), &flen, &fmode) == 0 &&
          strstr((char *)fbuf, "default=mali\n") != NULL &&
          strstr((char *)fbuf, "auto_fallback=0\n") != NULL &&
          strstr((char *)fbuf, "panvk_proc=vulkan_test_app\n") != NULL &&
          fmode == 0600U,
          "A6 gpu_engine.conf per-proc keeps default=mali, auto_fallback=0, mode=0600");

    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=gpu_dual\nprofile=angle_proc_bench\nproc=com.ohos.browser*\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0,
          "A6 gpu_dual profile=angle_proc_bench OK");
    CHECK(read_file_all(gpu_p, fbuf, sizeof(fbuf), &flen, &fmode) == 0 &&
          strstr((char *)fbuf, "default=mali\n") != NULL &&
          strstr((char *)fbuf, "auto_fallback=0\n") != NULL &&
          strstr((char *)fbuf, "angle_proc=com.ohos.browser*\n") != NULL &&
          strstr((char *)fbuf, "panvk_proc=") == NULL,
          "A6 gpu_engine.conf clears stale panvk_proc on profile switch");

    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=gpu_dual\nprofile=panvk_trial\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0,
          "A6 gpu_dual whitelisted profile=panvk_trial OK");
    CHECK(read_file_all(gpu_p, fbuf, sizeof(fbuf), &flen, &fmode) == 0 &&
          strstr((char *)fbuf, "default=panvk\n") != NULL &&
          strstr((char *)fbuf, "auto_fallback=0\n") != NULL &&
          strstr((char *)fbuf, "angle_proc=") == NULL,
          "A6 gpu_engine.conf panvk_trial enforces auto_fallback=0");

    /* GET_5STAGE_STATE now shows baselineMask=0, snapshotMask=31 */
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 &&
          st == 0 && strstr(resp, "\"allBaseline\":false") != NULL &&
          strstr(resp, "\"baselineMask\":0") != NULL &&
          strstr(resp, "\"snapshotMask\":31") != NULL,
          "A7 GET_5STAGE_STATE reflects all 5 active & 5 snapshots");

    /* Simulate on-demand idle exit & fresh server restart before rollback! */
    stop_ctrl_srv(&sr, sock);
    CHECK(start_ctrl_srv(&cfg, sock, &sr) == 0, "B1 restart fresh dijun_ctrl_agent server");

    /* Verify snapshots persisted across restart */
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 &&
          st == 0 && strstr(resp, "\"snapshotMask\":31") != NULL,
          "B1 persistent snapshots survived on-demand restart");

    /* Single-switch rollback: fas_dvfs (was absent -> exact unlink) */
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=fas_dvfs\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"unlinkedMask\":1") != NULL,
          "B2 rollback fas_dvfs unlinks newly created file");
    CHECK(!path_exists_lstat(fas_p), "B2 fas_dvfs.conf unlinked cleanly");

    /* Single-switch rollback: dpu_veu (was 0640 without trailing NL -> exact byte-for-byte restore) */
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=dpu_veu\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"restoredMask\":2") != NULL,
          "B3 rollback dpu_veu restores snapshot");
    CHECK(read_file_all(dpu_p, fbuf, sizeof(fbuf), &flen, &fmode) == 0 &&
          flen == strlen(kOrigDpu) && memcmp(fbuf, kOrigDpu, flen) == 0 && fmode == 0640U,
          "B3 dpu_offload.conf byte-for-byte identical + exact mode 0640");

    /* Single-switch rollback: npu_oss (was 0-byte 0640 -> exact 0-byte 0640 restore, NOT unlinked) */
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=npu_oss\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"restoredMask\":4") != NULL,
          "B4 rollback npu_oss restores 0-byte file");
    CHECK(read_file_all(npu_p, fbuf, sizeof(fbuf), &flen, &fmode) == 0 &&
          flen == 0U && fmode == 0640U,
          "B4 npu_oss_switch.conf exact 0-byte + mode 0640 preserved");

    /* Single-switch rollback: vpu_oss (was absent -> exact unlink) */
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=vpu_oss\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"unlinkedMask\":8") != NULL,
          "B5 rollback vpu_oss unlinks file");
    CHECK(!path_exists_lstat(vpu_p), "B5 vpu_engine.conf unlinked cleanly");

    /* Single-switch rollback: gpu_dual (was 0600 -> exact byte-for-byte + 0600) */
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=gpu_dual\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"restoredMask\":16") != NULL &&
          strstr(resp, "\"allBaseline\":true") != NULL &&
          strstr(resp, "\"snapshotMask\":0") != NULL,
          "B6 rollback gpu_dual restores exact bytes + 0600 + allBaseline=true");
    CHECK(read_file_all(gpu_p, fbuf, sizeof(fbuf), &flen, &fmode) == 0 &&
          flen == strlen(kOrigGpu) && memcmp(fbuf, kOrigGpu, flen) == 0 && fmode == 0600U,
          "B6 gpu_engine.conf byte-for-byte identical + exact mode 0600");

    /* B7: gpu_dual profile=force_baseline instant revert */
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=gpu_dual\nprofile=angle_trial\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0,
          "B7 set gpu_dual angle_trial");
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=gpu_dual\nprofile=force_baseline\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"forceBaseline\":true") != NULL &&
          strstr(resp, "\"baseline\":true") != NULL,
          "B7 gpu_dual profile=force_baseline instant revert to default=mali");
    CHECK(read_file_all(gpu_p, fbuf, sizeof(fbuf), &flen, &fmode) == 0 &&
          strstr((char *)fbuf, "default=mali\n") != NULL &&
          strstr((char *)fbuf, "auto_fallback=0\n") != NULL &&
          strstr((char *)fbuf, "trace=0\n") != NULL &&
          fmode == 0600U,
          "B7 gpu_engine.conf force_baseline retains comments & mode 0600");

    /* B8: 64 KiB exact boundary vs 64 KiB + 1 byte -EOVERFLOW */
    {
        uint8_t *big = (uint8_t *)malloc(DIJUN_5STAGE_MAX_CONF_BYTES + 8U);
        CHECK(big != NULL, "B8 alloc 64KiB buffer");
        if (big) {
            /* 65536 bytes exact: comment padding + veu_offload_enable=0\n */
            const char *tail = "veu_offload_enable=0\n";
            size_t tlen = strlen(tail);
            size_t pad = DIJUN_5STAGE_MAX_CONF_BYTES - tlen;
            memset(big, 'a', pad);
            big[0] = '#';
            big[pad - 1U] = '\n';
            memcpy(big + pad, tail, tlen);
            CHECK(write_file_mode(dpu_p, big, DIJUN_5STAGE_MAX_CONF_BYTES, 0644) == 0, "B8 write exact 64KiB dpu_offload.conf");
            CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                               "switch=dpu_veu\nveu_offload_enable=1\n",
                               &st, resp, sizeof(resp)) == 0 && st == 0,
                  "B8 exact 64KiB file succeeds snapshot + incremental patch");
            CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                               "action=rollback\nswitch=dpu_veu\n",
                               &st, resp, sizeof(resp)) == 0 && st == 0,
                  "B8 exact 64KiB rollback succeeds");
            uint8_t *chk = (uint8_t *)malloc(DIJUN_5STAGE_MAX_CONF_BYTES + 8U);
            size_t clen = 0U;
            CHECK(chk && read_file_all(dpu_p, chk, DIJUN_5STAGE_MAX_CONF_BYTES + 8U, &clen, NULL) == 0 &&
                  clen == DIJUN_5STAGE_MAX_CONF_BYTES && memcmp(chk, big, DIJUN_5STAGE_MAX_CONF_BYTES) == 0,
                  "B8 exact 64KiB restored byte-for-byte");
            free(chk);

            /* 65537 bytes (64 KiB + 1): MUST fail -EOVERFLOW without truncation */
            big[0] = '#';
            memset(big + 1, 'b', DIJUN_5STAGE_MAX_CONF_BYTES);
            CHECK(write_file_mode(dpu_p, big, DIJUN_5STAGE_MAX_CONF_BYTES + 1U, 0644) == 0, "B8 write 64KiB+1 dpu_offload.conf");
            CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                               "switch=dpu_veu\nveu_offload_enable=1\n",
                               &st, resp, sizeof(resp)) == 0 && st == -EOVERFLOW,
                  "B8 64KiB+1 rejected -EOVERFLOW (no silent truncation)");
            /* Restore normal dpu_offload.conf for B9 */
            CHECK(write_file_mode(dpu_p, kOrigDpu, strlen(kOrigDpu), 0640) == 0, "B8 restore normal dpu_offload.conf");
            free(big);
        }
    }

    /* B9: ROLLBACK_ALL with mixed states (absent + pre-existing dirty bare-token fas + dirty gpu + vpu with QP/RC) */
    {
        static const char kDirtyFas[] = "# dirty start\nfas_dvfs\nenable=1\nmode=fas_dvfs\nenabled=1\ntarget_fps=120\n";
        static const char kDirtyGpu[] = "# dirty gpu\ndefault=panvk\nauto_fallback=1\ntrace=1\nangle_proc=evil\n";
        static const char kVpuWithSibling[] =
            "# vpu custom\n"
            "DIJUN_VPU_ENC_ENGINE=oss\n"
            "DIJUN_VPU_DEC_ENGINE=stock\n"
            "DIJUN_VPU_STILL_ENGINE=stock\n"
            "DIJUN_VPU_ENC_QP_MIN=14\n"
            "DIJUN_VPU_ENC_RC_MODE=vbr\n"
            "DIJUN_VPU_OSS_LIB_PATH=/vendor/lib64/libxring_vpu_vcmd.so.1\n";
        CHECK(write_file_mode(fas_p, kDirtyFas, strlen(kDirtyFas), 0644) == 0, "B9 seed dirty fas_dvfs.conf");
        CHECK(write_file_mode(gpu_p, kDirtyGpu, strlen(kDirtyGpu), 0644) == 0, "B9 seed dirty gpu_engine.conf");
        CHECK(write_file_mode(vpu_p, kVpuWithSibling, strlen(kVpuWithSibling), 0640) == 0, "B9 seed dirty vpu_engine.conf");
        (void)unlink(npu_p); /* absent before SET */

        CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                           "switch=npu_oss\noss_backend=1\n", &st, resp, sizeof(resp)) == 0 && st == 0,
              "B9 set npu_oss (was absent)");
        CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                           "switch=dpu_veu\nveu_offload_enable=1\n", &st, resp, sizeof(resp)) == 0 && st == 0,
              "B9 set dpu_veu");
        CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                           "switch=fas_dvfs\nmode=fas_dvfs\nenabled=1\ntarget_fps=90\n", &st, resp, sizeof(resp)) == 0 && st == 0,
              "B9 set fas_dvfs on dirty start");

        /* One-click ROLLBACK_ALL (empty payload defaults to rollback_all) */
        CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE, NULL, &st, resp, sizeof(resp)) == 0 &&
              st == 0 && strstr(resp, "\"allBaseline\":true") != NULL &&
              strstr(resp, "\"baselineMask\":31") != NULL &&
              strstr(resp, "\"snapshotMask\":0") != NULL,
              "B9 ROLLBACK_ALL guarantees allBaseline=true mask=31 snap=0");
        CHECK(!path_exists_lstat(npu_p), "B9 absent npu_oss_switch.conf unlinked by ROLLBACK_ALL");
        CHECK(read_file_all(dpu_p, fbuf, sizeof(fbuf), &flen, &fmode) == 0 &&
              flen == strlen(kOrigDpu) && memcmp(fbuf, kOrigDpu, flen) == 0 && fmode == 0640U,
              "B9 dpu_offload.conf restored byte-for-byte");
        CHECK(read_file_all(fas_p, fbuf, sizeof(fbuf), &flen, NULL) == 0 &&
              strstr((char *)fbuf, "mode=stock\n") != NULL &&
              strstr((char *)fbuf, "enabled=0\n") != NULL &&
              strstr((char *)fbuf, "\nfas_dvfs\n") == NULL &&
              strstr((char *)fbuf, "\nenable=1\n") == NULL &&
              strncmp((char *)fbuf, "enable=1\n", 9U) != 0,
              "B9 dirty fas_dvfs.conf sanitized to stock/0 stripping bare token & enable=1");
        CHECK(read_file_all(gpu_p, fbuf, sizeof(fbuf), &flen, NULL) == 0 &&
              strstr((char *)fbuf, "default=mali\n") != NULL &&
              strstr((char *)fbuf, "auto_fallback=0\n") != NULL &&
              strstr((char *)fbuf, "angle_proc=") == NULL,
              "B9 dirty gpu_engine.conf forced back to default=mali auto_fallback=0");
        CHECK(read_file_all(vpu_p, fbuf, sizeof(fbuf), &flen, &fmode) == 0 &&
              strstr((char *)fbuf, "DIJUN_VPU_ENC_ENGINE=stock\n") != NULL &&
              strstr((char *)fbuf, "DIJUN_VPU_ENC_QP_MIN=14\n") != NULL &&
              strstr((char *)fbuf, "DIJUN_VPU_ENC_RC_MODE=vbr\n") != NULL &&
              strstr((char *)fbuf, "DIJUN_VPU_OSS_LIB_PATH=/vendor/lib64/libxring_vpu_vcmd.so.1\n") != NULL &&
              fmode == 0640U,
              "B9 dirty vpu_engine.conf reset to stock preserving QP/RC/OSS_LIB_PATH & mode 0640");
    }

    stop_ctrl_srv(&sr, sock);
    pthread_mutex_destroy(&mp.mu);
}

/* ==================== Suite C: Adversarial Negatives (Auth/LogAgent/Injection/Symlink/Corrupt) ==================== */
static void test_suite_c_adversarial(const char *root) {
    char vdir[240], pdir[240], sock[240], decoy[240], logsock[240];
    snprintf(vdir, sizeof(vdir), "%s/vendor_c", root);
    snprintf(pdir, sizeof(pdir), "%s/proc_c", root);
    snprintf(sock, sizeof(sock), "%s/ctrl_c.sock", root);
    snprintf(decoy, sizeof(decoy), "%s/decoy_outside.txt", root);
    snprintf(logsock, sizeof(logsock), "%s/log_c.sock", root);
    mkdir_p_t(vdir);
    mkdir_p_t(pdir);
    CHECK(write_file_mode(decoy, "DO_NOT_TOUCH\n", 13U, 0644) == 0, "C0 seed external decoy");

    seed_fake_proc_pid(pdir, 8001, 20010042U, 20010042U, "org.paeoniaos.device.services");
    seed_fake_proc_pid(pdir, 8002, 20010099U, 20010099U, "com.evil.untrusted.app");
    seed_fake_proc_pid(pdir, 8003, 0U, 0U, "/vendor/bin/sh");

    mock_peer_t mp;
    pthread_mutex_init(&mp.mu, NULL);
    mp.cred = (dijun_ctrl_peer_cred_t){ 8001, 20010042U, 20010042U };
    snprintf(mp.peersec, sizeof(mp.peersec), "u:r:system_basic_hap:s0");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.policy.proc_root, sizeof(cfg.policy.proc_root), "%s", pdir);
    cfg.policy.require_peersec = 1;
    cfg.policy.require_peersec_for_root = 1;
    cfg.policy.peer_cred_fn = mock_peer_cred_cb;
    cfg.policy.peer_cred_ctx = &mp;
    cfg.policy.peer_sec_fn = mock_peer_sec_cb;
    cfg.policy.peer_sec_ctx = &mp;
    cfg.idle_timeout_ms = 0U;

    srv_runner_t sr;
    CHECK(start_ctrl_srv(&cfg, sock, &sr) == 0, "C0 start server");

    char resp[8192];
    int32_t st = 0;

    /* C1: Unauthorized peer domains rejected -EACCES */
    pthread_mutex_lock(&mp.mu);
    snprintf(mp.peersec, sizeof(mp.peersec), "u:r:normal_hap:s0");
    pthread_mutex_unlock(&mp.mu);
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 && st == -EACCES,
          "C1 normal_hap rejected on GET_5STAGE_STATE -EACCES");
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH, "switch=dpu_veu\nveu_offload_enable=1\n",
                       &st, resp, sizeof(resp)) == 0 && st == -EACCES,
          "C1 normal_hap rejected on SET_5STAGE_SWITCH -EACCES");

    pthread_mutex_lock(&mp.mu);
    mp.cred = (dijun_ctrl_peer_cred_t){ 8002, 20010099U, 20010099U };
    snprintf(mp.peersec, sizeof(mp.peersec), "u:r:system_basic_hap:s0");
    pthread_mutex_unlock(&mp.mu);
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH, "switch=dpu_veu\nveu_offload_enable=1\n",
                       &st, resp, sizeof(resp)) == 0 && st == -EACCES,
          "C1 wrong cmdline app rejected -EACCES");

    pthread_mutex_lock(&mp.mu);
    mp.cred = (dijun_ctrl_peer_cred_t){ 8003, 0U, 0U };
    snprintf(mp.peersec, sizeof(mp.peersec), "u:r:omnisu_root:s0");
    pthread_mutex_unlock(&mp.mu);
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH, "switch=dpu_veu\nveu_offload_enable=1\n",
                       &st, resp, sizeof(resp)) == 0 && st == -EACCES,
          "C1 omnisu_root peersec NOT loosened (strictly rejected when require_peersec_for_root=1)");

    /* Restore authorized caller */
    pthread_mutex_lock(&mp.mu);
    mp.cred = (dijun_ctrl_peer_cred_t){ 8001, 20010042U, 20010042U };
    snprintf(mp.peersec, sizeof(mp.peersec), "u:r:system_basic_hap:s0");
    pthread_mutex_unlock(&mp.mu);

    /* C2: Read-only dijun_log_agent_server MUST reject opcodes 28..30 with -ENOTSUP */
    {
        seed_fake_proc_pid(pdir, getpid(), geteuid(), getegid(), "org.paeoniaos.device.services");
        dijun_agent_cfg_t lcfg;
        dijun_agent_cfg_defaults(&lcfg);
        snprintf(lcfg.policy.proc_root, sizeof(lcfg.policy.proc_root), "%s", pdir);
        lcfg.policy.require_peersec = 0;
        lcfg.policy.allow_root_uid = 1;
        lcfg.policy.has_explicit_uid = 1;
        lcfg.policy.explicit_uid = geteuid();
        lcfg.policy.require_cmdline_for_explicit = 0;
        lcfg.idle_timeout_ms = 0U;
        int lfd = dijun_agent_bind_unix_socket(logsock, 0666);
        dijun_agent_server_t *lsrv = (lfd >= 0) ? dijun_agent_server_create(&lcfg, lfd, 1) : NULL;
        CHECK(lsrv != NULL, "C2 create read-only log agent server");
        if (lsrv) {
            pthread_t ltid;
            pthread_create(&ltid, NULL, log_srv_thread_fn, lsrv);
            const uint16_t ops[3] = {
                DIJUN_OP_GET_5STAGE_STATE, DIJUN_OP_SET_5STAGE_SWITCH, DIJUN_OP_ROLLBACK_5STAGE
            };
            for (int i = 0; i < 3; ++i) {
                CHECK(raw_ipc_call(logsock, ops[i], "switch=dpu_veu\n", &st, resp, sizeof(resp)) == 0 &&
                      st == -ENOTSUP,
                      "C2 read-only log agent rejects 5-stage opcode -ENOTSUP");
            }
            dijun_agent_server_stop(lsrv);
            pthread_join(ltid, NULL);
            dijun_agent_server_destroy(lsrv);
            (void)unlink(logsock);
        }
    }

    /* C3: Strict whitelist, injection, traversal, control chars, oversize, malformed values */
    static const struct {
        const char *payload;
        int32_t     want_rc;
        const char *label;
    } kBadSets[] = {
        { "", -EINVAL, "C3 empty SET payload" },
        { "switch=unknown_sw\nmode=1\n", -EACCES, "C3 unknown switch" },
        { "switch=../etc/passwd\nmode=1\n", -EINVAL, "C3 traversal in switch" },
        { "switch=fas_dvfs\r\nmode=fas_dvfs\r\n", -EINVAL, "C3 CR injection" },
        { "switch=fas_dvfs\nmode=fas_dvfs;id\n", -EINVAL, "C3 semicolon shell injection" },
        { "switch=fas_dvfs\nmode=fas_dvfs\nenabled=0\ntarget_fps=60\n", -EINVAL, "C3 fas_dvfs mode/enabled mismatch" },
        { "switch=fas_dvfs\nmode=stock\nenabled=1\ntarget_fps=60\n", -EINVAL, "C3 fas_dvfs stock+enabled=1 mismatch" },
        { "switch=fas_dvfs\nmode=fas_dvfs\nenabled=1\ntarget_fps=144\n", -EINVAL, "C3 fas_dvfs target_fps=144 out of 60|90|120" },
        { "switch=fas_dvfs\nmode=fas_dvfs\nenabled=1\ntarget_fps=0\n", -EINVAL, "C3 fas_dvfs active target_fps=0 rejected" },
        { "switch=fas_dvfs\nenable=1\n", -EACCES, "C3 fas_dvfs alias key enable rejected" },
        { "switch=dpu_veu\nveu_offload_enable=2\n", -EINVAL, "C3 dpu_veu value=2 rejected" },
        { "switch=dpu_veu\nwb_offload_enable=0\n", -EACCES, "C3 dpu_veu sibling key mutation rejected" },
        { "switch=npu_oss\noss_backend=2\n", -EINVAL, "C3 npu_oss oss_backend=2 rejected" },
        { "switch=npu_oss\nmodel_path=bad\n", -EACCES, "C3 npu_oss unknown key rejected" },
        { "switch=vpu_oss\nDIJUN_VPU_DEC_ENGINE=oss-vp9\n", -EINVAL, "C3 vpu_oss DEC restricted strictly to stock|oss|oss-h264|oss-hevc" },
        { "switch=vpu_oss\nDIJUN_VPU_ENC_ENGINE=oss\nDIJUN_VPU_OSS_LIB_PATH=evil.so\n", -EACCES, "C3 vpu_oss OSS_LIB_PATH mutation rejected" },
        { "switch=vpu_oss\nDIJUN_VPU_ENC_ENGINE=oss\nDIJUN_VPU_ENC_QP_MIN=0\n", -EACCES, "C3 vpu_oss QP_MIN mutation rejected" },
        { "switch=vpu_oss\nDIJUN_VPU_ENC_ENGINE=oss\nDIJUN_VPU_ENC_RC_MODE=cqp\n", -EACCES, "C3 vpu_oss RC_MODE mutation rejected" },
        { "switch=gpu_dual\nmode=panvk\nproc=vk_app\nauto_fallback=1\n", -EACCES, "C3 gpu_dual auto_fallback=1 forbidden" },
        { "switch=gpu_dual\nmode=auto\nproc=vk_app\n", -EACCES, "C3 gpu_dual mode=auto forbidden" },
        { "switch=gpu_dual\nmode=panvk\n", -EACCES, "C3 gpu_dual bare global mode=panvk without proc/profile rejected" },
        { "switch=gpu_dual\nmode=angle\nproc=*\n", -EINVAL, "C3 gpu_dual bare wildcard proc=* rejected" },
        { "switch=gpu_dual\nmode=angle\nproc=com.*evil\n", -EINVAL, "C3 gpu_dual mid-string wildcard rejected" },
        { "switch=gpu_dual\nprofile=evil_global\n", -EACCES, "C3 gpu_dual unknown profile rejected" },
        { "switch=gpu_dual\nmode=panvk\nproc=vk_app\nproc=vk_app2\n", -EINVAL, "C3 duplicate key rejected" },
        { "switch=dpu_veu\nveu_offload_enable=1 \n", -EINVAL, "C3 trailing whitespace rejected" },
    };
    for (size_t i = 0U; i < sizeof(kBadSets) / sizeof(kBadSets[0]); ++i) {
        CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH, kBadSets[i].payload,
                           &st, resp, sizeof(resp)) == 0 && st == kBadSets[i].want_rc,
              kBadSets[i].label);
    }

    /* Oversized payload (> 2048 B) */
    {
        char big_req[2200];
        memset(big_req, 'a', sizeof(big_req) - 1U);
        memcpy(big_req, "switch=gpu_dual\nmode=panvk\nproc=", 32U);
        big_req[sizeof(big_req) - 2U] = '\n';
        big_req[sizeof(big_req) - 1U] = '\0';
        CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH, big_req, &st, resp, sizeof(resp)) == 0 &&
              st == -EINVAL,
              "C3 oversized >2048B request rejected -EINVAL");
    }

    /* Invalid ROLLBACK payloads */
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE, "action=rollback\n", &st, resp, sizeof(resp)) == 0 &&
          st == -EINVAL, "C3 rollback without switch rejected -EINVAL");
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE, "action=rollback\nswitch=bad\n", &st, resp, sizeof(resp)) == 0 &&
          st == -EACCES, "C3 rollback unknown switch rejected -EACCES");
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE, "action=drop_all\n", &st, resp, sizeof(resp)) == 0 &&
          st == -EINVAL, "C3 rollback unknown action rejected -EINVAL");

    /* C4: Symlink attacks on target file, snapshot file, post-SET target replacement, and corrupt snapshot CRC32 */
    {
        char fas_p[448], fas_snap[448], dpu_p[448], dpu_snap[448];
        snprintf(fas_p, sizeof(fas_p), "%s/fas_dvfs.conf", vdir);
        snprintf(fas_snap, sizeof(fas_snap), "%s/.dijun_5stage_snap_fas_dvfs.bin", vdir);
        snprintf(dpu_p, sizeof(dpu_p), "%s/dpu_offload.conf", vdir);
        snprintf(dpu_snap, sizeof(dpu_snap), "%s/.dijun_5stage_snap_dpu_veu.bin", vdir);

        CHECK(symlink(decoy, fas_p) == 0, "C4 plant symlink fas_dvfs.conf -> external decoy");
        CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                           "switch=fas_dvfs\nmode=fas_dvfs\nenabled=1\ntarget_fps=60\n",
                           &st, resp, sizeof(resp)) == 0 && st == -ELOOP,
              "C4 SET refuses symlink target -ELOOP");
        CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 &&
              st == -ELOOP, "C4 GET refuses symlink target -ELOOP");
        uint8_t dbuf[64];
        size_t dlen = 0U;
        CHECK(read_file_all(decoy, dbuf, sizeof(dbuf), &dlen, NULL) == 0 &&
              dlen == 13U && memcmp(dbuf, "DO_NOT_TOUCH\n", 13U) == 0,
              "C4 external decoy untouched after symlink attack");
        (void)unlink(fas_p);

        /* Symlink snapshot file -> -ELOOP */
        CHECK(symlink(decoy, fas_snap) == 0, "C4 plant symlink snapshot");
        CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                           "switch=fas_dvfs\nmode=fas_dvfs\nenabled=1\ntarget_fps=60\n",
                           &st, resp, sizeof(resp)) == 0 && st == -ELOOP,
              "C4 SET refuses symlink snapshot -ELOOP");
        CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                           "action=rollback\nswitch=fas_dvfs\n",
                           &st, resp, sizeof(resp)) == 0 && st == -ELOOP,
              "C4 ROLLBACK refuses symlink snapshot -ELOOP");
        (void)unlink(fas_snap);

        /* Post-SET symlink swap before existed=0 unlink rollback -> -ELOOP */
        CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                           "switch=fas_dvfs\nmode=fas_dvfs\nenabled=1\ntarget_fps=60\n",
                           &st, resp, sizeof(resp)) == 0 && st == 0,
              "C4 valid SET fas_dvfs (absent before)");
        (void)unlink(fas_p);
        CHECK(symlink(decoy, fas_p) == 0, "C4 swap fas_dvfs.conf to symlink post-SET");
        CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                           "action=rollback\nswitch=fas_dvfs\n",
                           &st, resp, sizeof(resp)) == 0 && st == -ELOOP,
              "C4 ROLLBACK refuses to unlink swapped symlink -ELOOP");
        CHECK(path_exists_lstat(decoy), "C4 decoy still intact");
        (void)unlink(fas_p);
        (void)unlink(fas_snap);

        /* Corrupt snapshot CRC32 -> -EIO Fail-Closed */
        CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                           "switch=dpu_veu\nveu_offload_enable=1\n",
                           &st, resp, sizeof(resp)) == 0 && st == 0,
              "C4 valid SET dpu_veu");
        uint8_t sbuf[128];
        size_t slen = 0U;
        CHECK(read_file_all(dpu_snap, sbuf, sizeof(sbuf), &slen, NULL) == 0 && slen == 32U,
              "C4 read dpu snapshot");
        sbuf[24] ^= 0xFFU; /* corrupt CRC32 */
        CHECK(write_file_mode(dpu_snap, sbuf, slen, 0600) == 0, "C4 corrupt snapshot CRC32");
        CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                           "switch=dpu_veu\nveu_offload_enable=0\n",
                           &st, resp, sizeof(resp)) == 0 && st == -EIO,
              "C4 SET fails closed -EIO on corrupt snapshot");
        CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                           "action=rollback\nswitch=dpu_veu\n",
                           &st, resp, sizeof(resp)) == 0 && st == -EIO,
              "C4 ROLLBACK fails closed -EIO on corrupt snapshot");
        (void)unlink(dpu_snap);
        (void)unlink(dpu_p);

        /* Symlink vendor_dir itself -> -ELOOP Fail-Closed */
        char sym_vdir[240];
        snprintf(sym_vdir, sizeof(sym_vdir), "%s/vendor_c_symlink", root);
        (void)unlink(sym_vdir);
        CHECK(symlink(vdir, sym_vdir) == 0, "C4 plant symlink vendor_dir");
        dijun_ctrl_cfg_t scfg = cfg;
        snprintf(scfg.vendor_dir, sizeof(scfg.vendor_dir), "%s", sym_vdir);
        char serr[160] = "";
        CHECK(dijun_ctrl_get_5stage_state(&scfg, resp, sizeof(resp), serr, sizeof(serr)) == -ELOOP,
              "C4 symlink vendor_dir GET rejected -ELOOP");
        CHECK(dijun_ctrl_set_5stage_switch(&scfg, "switch=dpu_veu\nveu_offload_enable=1\n",
                                           resp, sizeof(resp), serr, sizeof(serr)) == -ELOOP,
              "C4 symlink vendor_dir SET rejected -ELOOP");
        CHECK(dijun_ctrl_rollback_5stage(&scfg, "action=rollback_all\n",
                                         resp, sizeof(resp), serr, sizeof(serr)) == -ELOOP,
              "C4 symlink vendor_dir ROLLBACK rejected -ELOOP");
        (void)unlink(sym_vdir);
    }

    stop_ctrl_srv(&sr, sock);
    pthread_mutex_destroy(&mp.mu);
}

/* ==================== Suite D: control_bridge + dijun_ab_ctrl_ipc + 8-Thread Stress ==================== */
typedef struct {
    const char *sock;
    int         worker_id;
    int         ok_count;
} stress_arg_t;

static void *stress_worker_fn(void *arg) {
    stress_arg_t *sa = (stress_arg_t *)arg;
    char resp[8192];
    for (int i = 0; i < 20; ++i) {
        int rc = 0;
        if ((i + sa->worker_id) % 4 == 0) {
            rc = dijun_ab_ctrl_ipc_get_5stage_state(sa->sock, resp, sizeof(resp));
        } else if ((i + sa->worker_id) % 4 == 1) {
            rc = dijun_ab_ctrl_ipc_set_5stage_switch(sa->sock, "dpu_veu",
                                                     (i & 1) ? "veu_offload_enable=1\n" : "veu_offload_enable=0\n",
                                                     resp, sizeof(resp));
        } else if ((i + sa->worker_id) % 4 == 2) {
            rc = dijun_ab_ctrl_ipc_set_5stage_switch(sa->sock, "gpu_dual",
                                                     "mode=panvk\nproc=vk_stress\n",
                                                     resp, sizeof(resp));
        } else {
            rc = dijun_ab_ctrl_ipc_rollback_5stage(sa->sock, "gpu_dual", false, resp, sizeof(resp));
        }
        if (rc == 0 && strstr(resp, "\"ok\":true") != NULL) sa->ok_count++;
    }
    return NULL;
}

static void test_suite_d_bridge_and_concurrency(const char *root) {
    char vdir[240], pdir[240], sock[240];
    snprintf(vdir, sizeof(vdir), "%s/vendor_d", root);
    snprintf(pdir, sizeof(pdir), "%s/proc_d", root);
    snprintf(sock, sizeof(sock), "%s/ctrl_d.sock", root);
    mkdir_p_t(vdir);
    mkdir_p_t(pdir);

    seed_fake_proc_pid(pdir, getpid(), geteuid(), getegid(), "org.paeoniaos.device.services");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.policy.proc_root, sizeof(cfg.policy.proc_root), "%s", pdir);
    cfg.policy.has_explicit_uid = 1;
    cfg.policy.explicit_uid = geteuid();
    cfg.policy.require_cmdline_for_explicit = 1;
    cfg.policy.require_peersec = 0;
    cfg.idle_timeout_ms = 0U;

    srv_runner_t sr;
    CHECK(start_ctrl_srv(&cfg, sock, &sr) == 0, "D0 start server for bridge + stress");

    /* D1: control_bridge.c thin glue E2E */
    ctrl_bridge_set_ctrl_socket_path(sock);
    char j[8192];
    CHECK(ctrl_bridge_get_5stage_state(j, sizeof(j)) == 0 &&
          strstr(j, "\"allBaseline\":true") != NULL,
          "D1 ctrl_bridge_get_5stage_state OK");
    CHECK(ctrl_bridge_set_5stage_switch("bad_sw", "a=1\n", j, sizeof(j)) == -EACCES,
          "D1 ctrl_bridge_set_5stage_switch client-side rejects unknown switch");
    CHECK(ctrl_bridge_set_5stage_switch("dpu_veu", "veu_offload_enable=1;id\n", j, sizeof(j)) == -EINVAL,
          "D1 ctrl_bridge_set_5stage_switch client-side rejects shell injection");
    CHECK(ctrl_bridge_set_5stage_switch("fas_dvfs",
                                        "mode=fas_dvfs\nenabled=1\nprfcnt_enable=1\ntarget_fps=120\n",
                                        j, sizeof(j)) == 0 &&
          strstr(j, "\"ok\":true") != NULL,
          "D1 ctrl_bridge_set_5stage_switch fas_dvfs OK");
    CHECK(ctrl_bridge_rollback_5stage("all", 0, j, sizeof(j)) == 0 &&
          strstr(j, "\"allBaseline\":true") != NULL &&
          strstr(j, "\"unlinkedMask\":1") != NULL,
          "D1 ctrl_bridge_rollback_5stage all OK");

    /* D2: dijun_ab_ctrl_ipc.c thin client E2E */
    CHECK(dijun_ab_ctrl_ipc_set_5stage_switch(sock, "npu_oss", "oss_backend=1\nfallback_stock=0\n",
                                              j, sizeof(j)) == 0 &&
          strstr(j, "\"ok\":true") != NULL,
          "D2 dijun_ab_ctrl_ipc_set_5stage_switch npu_oss OK");
    CHECK(dijun_ab_ctrl_ipc_get_5stage_state(sock, j, sizeof(j)) == 0 &&
          strstr(j, "\"ossBackend\":\"1\"") != NULL,
          "D2 dijun_ab_ctrl_ipc_get_5stage_state reflects npu_oss=1");
    CHECK(dijun_ab_ctrl_ipc_rollback_5stage(sock, "all", false, j, sizeof(j)) == 0 &&
          strstr(j, "\"allBaseline\":true") != NULL,
          "D2 dijun_ab_ctrl_ipc_rollback_5stage all OK");

    /* D3: 8-thread concurrent stress (160 IPC roundtrips) */
    pthread_t tids[8];
    stress_arg_t args[8];
    for (int i = 0; i < 8; ++i) {
        args[i].sock = sock;
        args[i].worker_id = i;
        args[i].ok_count = 0;
        pthread_create(&tids[i], NULL, stress_worker_fn, &args[i]);
    }
    int total_ok = 0;
    for (int i = 0; i < 8; ++i) {
        pthread_join(tids[i], NULL);
        total_ok += args[i].ok_count;
    }
    CHECK(total_ok == 160, "D3 8-thread x 20 concurrent 5-stage IPC all 160 succeeded cleanly");

    CHECK(dijun_ab_ctrl_ipc_rollback_5stage(sock, "all", false, j, sizeof(j)) == 0 &&
          strstr(j, "\"allBaseline\":true") != NULL &&
          strstr(j, "\"baselineMask\":31") != NULL &&
          strstr(j, "\"snapshotMask\":0") != NULL,
          "D3 post-stress ROLLBACK_ALL restores 5/5 baseline with zero leftover snapshots");

    stop_ctrl_srv(&sr, sock);
}

/* ==================== Suite E: Option 2a omnisu_root Auth + Opcode Gate + Full 8-Switch Closure ==================== */
static void test_suite_e_opt2a_omnisu_and_8switches(const char *root) {
    char vdir[240], defdir[240], pdir[240], sock[240];
    snprintf(vdir, sizeof(vdir), "%s/vendor_e", root);
    snprintf(defdir, sizeof(defdir), "%s/default_e", root);
    snprintf(pdir, sizeof(pdir), "%s/proc_e", root);
    snprintf(sock, sizeof(sock), "%s/ctrl_e.sock", root);
    mkdir_p_t(vdir);
    mkdir_p_t(defdir);
    mkdir_p_t(pdir);

    /* Seed read-only default vpu_engine.conf template (real vendor/etc/dijun layout) */
    {
        char def_vpu[320];
        snprintf(def_vpu, sizeof(def_vpu), "%s/vpu_engine.conf", defdir);
        static const char kDefVpuTemplate[] =
            "# stock default vpu_engine.conf template\n"
            "DIJUN_VPU_ENC_ENGINE=stock\n"
            "DIJUN_VPU_DEC_ENGINE=stock\n"
            "DIJUN_VPU_STILL_ENGINE=stock\n"
            "DIJUN_VPU_FALLBACK_STOCK=1\n"
            "DIJUN_VPU_ENC_QP_MIN=22\n";
        CHECK(write_file_mode(def_vpu, kDefVpuTemplate, strlen(kDefVpuTemplate), 0644) == 0,
              "E0 seed default_conf_dir/vpu_engine.conf template");
    }

    /* Authorized system_basic_hap caller */
    seed_fake_proc_pid(pdir, 9101, 20010042U, 20010042U, "org.paeoniaos.device.services");
    /* Authorized Option 2a omnisu_root controlled CLI callers (/system/bin primary + legacy /vendor/bin + bare) */
    static const char kCliSys[] = "/system/bin/dijun_gfx_ab_bench\0ctrl-set\0--switch\0vpp\0";
    seed_fake_proc_pid_raw(pdir, 9116, 0U, 0U, kCliSys, sizeof(kCliSys) - 1U);
    static const char kCliMulti[] = "/vendor/bin/dijun_gfx_ab_bench\0ctrl-set\0--switch\0vpp\0";
    seed_fake_proc_pid_raw(pdir, 9102, 0U, 0U, kCliMulti, sizeof(kCliMulti) - 1U);
    static const char kCliBare[] = "dijun_gfx_ab_bench\0ctrl-state\0";
    seed_fake_proc_pid_raw(pdir, 9103, 0U, 0U, kCliBare, sizeof(kCliBare) - 1U);
    static const char kCliCtrl[] = "/vendor/bin/dijun_ctrl_cli\0--status\0";
    seed_fake_proc_pid_raw(pdir, 9104, 0U, 0U, kCliCtrl, sizeof(kCliCtrl) - 1U);
    /* Unauthorized root argv0 callers (must be rejected even with u:r:omnisu_root:s0) */
    seed_fake_proc_pid(pdir, 9105, 0U, 0U, "/vendor/bin/sh");
    seed_fake_proc_pid(pdir, 9106, 0U, 0U, "/system/bin/sh");
    seed_fake_proc_pid(pdir, 9107, 0U, 0U, "/data/local/tmp/dijun_gfx_ab_bench");
    seed_fake_proc_pid(pdir, 9108, 0U, 0U, "/vendor/bin/../bin/dijun_gfx_ab_bench");
    seed_fake_proc_pid(pdir, 9117, 0U, 0U, "/system/bin/../bin/dijun_gfx_ab_bench");
    /* Non-root spoofing omnisu_root */
    seed_fake_proc_pid(pdir, 9109, 20010042U, 20010042U, "/system/bin/dijun_gfx_ab_bench");
    /* P1-1 regression: control-char / newline / CR / tab / space spoof inside argv[0] */
    static const char kSpoofLf[] = "dijun_gfx_ab_bench\n--spoof";
    seed_fake_proc_pid_raw(pdir, 9110, 0U, 0U, kSpoofLf, sizeof(kSpoofLf) - 1U);
    static const char kSpoofLfNul[] = "dijun_gfx_ab_bench\n--spoof\0";
    seed_fake_proc_pid_raw(pdir, 9111, 0U, 0U, kSpoofLfNul, sizeof(kSpoofLfNul) - 1U);
    static const char kSpoofCr[] = "/system/bin/dijun_gfx_ab_bench\r--spoof\0";
    seed_fake_proc_pid_raw(pdir, 9112, 0U, 0U, kSpoofCr, sizeof(kSpoofCr) - 1U);
    static const char kSpoofTab[] = "dijun_gfx_ab_bench\t--spoof\0";
    seed_fake_proc_pid_raw(pdir, 9113, 0U, 0U, kSpoofTab, sizeof(kSpoofTab) - 1U);
    static const char kSpoofSp[] = "dijun_gfx_ab_bench --spoof\0";
    seed_fake_proc_pid_raw(pdir, 9114, 0U, 0U, kSpoofSp, sizeof(kSpoofSp) - 1U);
    static const char kSpoofCtrl[] = "dijun_gfx_ab_bench\x07\0";
    seed_fake_proc_pid_raw(pdir, 9115, 0U, 0U, kSpoofCtrl, sizeof(kSpoofCtrl) - 1U);

    mock_peer_t mp;
    pthread_mutex_init(&mp.mu, NULL);
    mp.cred = (dijun_ctrl_peer_cred_t){ 9116, 0U, 0U };
    snprintf(mp.peersec, sizeof(mp.peersec), "u:r:omnisu_root:s0");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", defdir);
    snprintf(cfg.policy.proc_root, sizeof(cfg.policy.proc_root), "%s", pdir);
    cfg.policy.require_peersec = 1;
    cfg.policy.require_peersec_for_root = 1;
    cfg.policy.peer_cred_fn = mock_peer_cred_cb;
    cfg.policy.peer_cred_ctx = &mp;
    cfg.policy.peer_sec_fn = mock_peer_sec_cb;
    cfg.policy.peer_sec_ctx = &mp;
    cfg.idle_timeout_ms = 0U;

    srv_runner_t sr;
    CHECK(start_ctrl_srv(&cfg, sock, &sr) == 0, "E0 start server for Option 2a + 8-switch suite");

    char resp[8192];
    int32_t st = 0;

    /* E1a: Authorized omnisu_root controlled CLI passes allowlisted opcodes (PING/GET/SET/ROLLBACK) */
    CHECK(raw_ipc_call(sock, DIJUN_OP_PING, NULL, &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"ok\":true") != NULL,
          "E1a omnisu_root /system/bin/dijun_gfx_ab_bench PING allowed");
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"allBaseline\":true") != NULL &&
          strstr(resp, "\"baselineMask\":31") != NULL &&
          strstr(resp, "\"g3BaselineMask\":255") != NULL &&
          strstr(resp, "\"vpp\"") != NULL &&
          strstr(resp, "\"cb1_nscale\"") != NULL &&
          strstr(resp, "\"xplayer\"") != NULL,
          "E1a omnisu_root /system/bin/dijun_gfx_ab_bench GET_5STAGE_STATE returns all 8 switches & g3BaselineMask=255");

    /* Backward-compat /vendor/bin/dijun_gfx_ab_bench, bare dijun_gfx_ab_bench & /vendor/bin/dijun_ctrl_cli */
    pthread_mutex_lock(&mp.mu);
    mp.cred = (dijun_ctrl_peer_cred_t){ 9102, 0U, 0U };
    pthread_mutex_unlock(&mp.mu);
    CHECK(raw_ipc_call(sock, DIJUN_OP_PING, NULL, &st, resp, sizeof(resp)) == 0 && st == 0,
          "E1a omnisu_root compat /vendor/bin/dijun_gfx_ab_bench PING allowed");

    pthread_mutex_lock(&mp.mu);
    mp.cred = (dijun_ctrl_peer_cred_t){ 9103, 0U, 0U };
    pthread_mutex_unlock(&mp.mu);
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 && st == 0,
          "E1a omnisu_root bare dijun_gfx_ab_bench GET_5STAGE_STATE allowed");

    pthread_mutex_lock(&mp.mu);
    mp.cred = (dijun_ctrl_peer_cred_t){ 9104, 0U, 0U };
    pthread_mutex_unlock(&mp.mu);
    CHECK(raw_ipc_call(sock, DIJUN_OP_PING, NULL, &st, resp, sizeof(resp)) == 0 && st == 0,
          "E1a omnisu_root /vendor/bin/dijun_ctrl_cli PING allowed");

    /* E1b: omnisu_root MUST be strictly denied (-EACCES) on ALL non-allowlisted privileged opcodes */
    pthread_mutex_lock(&mp.mu);
    mp.cred = (dijun_ctrl_peer_cred_t){ 9102, 0U, 0U };
    snprintf(mp.peersec, sizeof(mp.peersec), "u:r:omnisu_root:s0");
    pthread_mutex_unlock(&mp.mu);
    static const uint16_t kDeniedOpsForOmnisu[] = {
        DIJUN_OP_GET_STATE,
        DIJUN_OP_WRITE_CONF,
        DIJUN_OP_SET_TORCH,
        DIJUN_OP_ARM_REBOOT,
        DIJUN_OP_POWER_ACTION,
        DIJUN_OP_INSTALL_PKG,
        DIJUN_OP_STAGE_PKG_BEGIN,
        DIJUN_OP_STAGE_PKG_FILE,
        DIJUN_OP_STAGE_PKG_CHUNK,
        DIJUN_OP_STAGE_PKG_COMMIT,
        DIJUN_OP_STAGE_PKG_ABORT,
        DIJUN_OP_ANCO_CTL,
        DIJUN_OP_F2F3_LUT_CTL,
        DIJUN_OP_GAME_BRIDGE_SYNC,
        DIJUN_OP_WAVE_H2_DISPLAY,
    };
    for (size_t i = 0U; i < sizeof(kDeniedOpsForOmnisu) / sizeof(kDeniedOpsForOmnisu[0]); ++i) {
        CHECK(raw_ipc_call(sock, kDeniedOpsForOmnisu[i], "file=touch_profile.conf\nmode=1\n",
                           &st, resp, sizeof(resp)) == 0 && st == -EACCES,
              "E1b omnisu_root denied -EACCES on non-allowlisted opcode");
    }

    /* E1c: omnisu_root with unauthorized argv0 (/vendor/bin/sh, /data/local/tmp/..., .., ctrl-char spoofs) denied */
    const pid_t bad_cli_pids[11] = { 9105, 9106, 9107, 9108, 9117, 9110, 9111, 9112, 9113, 9114, 9115 };
    for (size_t i = 0U; i < 11U; ++i) {
        pthread_mutex_lock(&mp.mu);
        mp.cred = (dijun_ctrl_peer_cred_t){ bad_cli_pids[i], 0U, 0U };
        snprintf(mp.peersec, sizeof(mp.peersec), "u:r:omnisu_root:s0");
        pthread_mutex_unlock(&mp.mu);
        CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 &&
              st == -EACCES,
              "E1c omnisu_root with unauthorized or ctrl-char argv0 denied -EACCES");
    }
    /* Direct peer verify check for P1-1 ("dijun_gfx_ab_bench\n--spoof") -> rc=-EACCES, role=NONE */
    {
        int sv[2] = { -1, -1 };
        CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0, "E1c2 socketpair");
        pthread_mutex_lock(&mp.mu);
        mp.cred = (dijun_ctrl_peer_cred_t){ 9110, 0U, 0U };
        snprintf(mp.peersec, sizeof(mp.peersec), "u:r:omnisu_root:s0");
        pthread_mutex_unlock(&mp.mu);
        dijun_ctrl_peer_role_t out_role = DIJUN_CTRL_PEER_ROLE_SYSTEM_APP;
        char rsn[128] = "";
        int vrc = dijun_ctrl_verify_peer_ex(sv[0], &cfg.policy, NULL, &out_role, rsn, sizeof(rsn));
        CHECK(vrc == -EACCES && out_role == DIJUN_CTRL_PEER_ROLE_NONE &&
              strstr(rsn, "omnisu_cli_argv0_ctrl_char") != NULL,
              "E1c2 direct verify_peer_ex rejects newline argv0 spoof with role=NONE");
        close(sv[0]);
        close(sv[1]);
    }

    /* E1d: Non-root UID spoofing u:r:omnisu_root:s0 denied */
    pthread_mutex_lock(&mp.mu);
    mp.cred = (dijun_ctrl_peer_cred_t){ 9109, 20010042U, 20010042U };
    snprintf(mp.peersec, sizeof(mp.peersec), "u:r:omnisu_root:s0");
    pthread_mutex_unlock(&mp.mu);
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 &&
          st == -EACCES,
          "E1d non-root UID with u:r:omnisu_root:s0 denied -EACCES");

    /* E1e: uid=0 with any non-exact SELinux context (sh/su/init/normal_hap/debug_hap/anco/MLS/o:r:/unknown) denied */
    static const char *const kBadRootSecs[] = {
        "u:r:sh:s0",
        "u:r:su:s0",
        "u:r:init:s0",
        "u:r:normal_hap:s0",
        "u:r:debug_hap:s0",
        "u:r:dijun_anco_container:s0",
        "u:r:omnisu_root:s0:c1",
        "o:r:omnisu_root:s0",
        "u:r:system_basic_hap:s0",
        "u:r:unknown_dom:s0",
    };
    for (size_t i = 0U; i < sizeof(kBadRootSecs) / sizeof(kBadRootSecs[0]); ++i) {
        pthread_mutex_lock(&mp.mu);
        mp.cred = (dijun_ctrl_peer_cred_t){ 9102, 0U, 0U };
        snprintf(mp.peersec, sizeof(mp.peersec), "%s", kBadRootSecs[i]);
        pthread_mutex_unlock(&mp.mu);
        CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 &&
              st == -EACCES,
              "E1e uid=0 with unauthorized/non-exact SELinux context denied -EACCES");
    }

    /* E1f: system_basic_hap (PaeoniaOSDeviceServices) retains full privileges incl. GET_STATE & A4-TORCH */
    pthread_mutex_lock(&mp.mu);
    mp.cred = (dijun_ctrl_peer_cred_t){ 9101, 20010042U, 20010042U };
    snprintf(mp.peersec, sizeof(mp.peersec), "o:r:system_basic_hap:s0:x85,x256");
    pthread_mutex_unlock(&mp.mu);
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_STATE, NULL, &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"ok\":true") != NULL &&
          strstr(resp, "\"torchCctHwMode\"") != NULL,
          "E1f system_basic_hap retains DIJUN_OP_GET_STATE + Wave A4-TORCH torchCctHwMode");

    /* E2: Full 8-switch G3-BENCH closure via authorized omnisu_root CLI */
    pthread_mutex_lock(&mp.mu);
    mp.cred = (dijun_ctrl_peer_cred_t){ 9102, 0U, 0U };
    snprintf(mp.peersec, sizeof(mp.peersec), "u:r:omnisu_root:s0");
    pthread_mutex_unlock(&mp.mu);

    /* E2a: vpu_oss oss-h264 & oss-hevc + shared vpu_engine.conf snapshot with vpp/vpp_aie_dyn_hdr */
    char vpu_p[384], vpu_snap[384], cb1_fake[384], xp_fake[384];
    snprintf(vpu_p, sizeof(vpu_p), "%s/vpu_engine.conf", vdir);
    snprintf(vpu_snap, sizeof(vpu_snap), "%s/.dijun_5stage_snap_vpu_oss.bin", vdir);
    snprintf(cb1_fake, sizeof(cb1_fake), "%s/cb1_nscale.conf", vdir);
    snprintf(xp_fake, sizeof(xp_fake), "%s/xplayer.conf", vdir);

    static const char kOrigVpu[] =
        "# keep comment\n"
        "DIJUN_VPU_ENC_ENGINE=stock\n"
        "DIJUN_VPU_DEC_ENGINE=stock\n"
        "DIJUN_VPU_STILL_ENGINE=stock\n"
        "DIJUN_VPU_FALLBACK_STOCK=1\n"
        "DIJUN_VPU_ENC_QP_MIN=22\n"
        "DIJUN_VPP_AIE_POLICY=off\n"
        "DIJUN_VPP_DYN_HDR_POLICY=off\n";
    CHECK(write_file_mode(vpu_p, kOrigVpu, strlen(kOrigVpu), 0640) == 0,
          "E2a seed pre-existing vpu_engine.conf (mode 0640)");

    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=vpu_oss\nDIJUN_VPU_DEC_ENGINE=oss-h264\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"ok\":true") != NULL,
          "E2a vpu_oss accepts DIJUN_VPU_DEC_ENGINE=oss-h264");
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=vpu_oss\nDIJUN_VPU_DEC_ENGINE=oss-hevc\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"ok\":true") != NULL,
          "E2a vpu_oss accepts DIJUN_VPU_DEC_ENGINE=oss-hevc");

    /* vpp negative checks: path key rejected -EACCES, invalid policy rejected -EINVAL */
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=vpp\nDIJUN_VPP_NPU_MODEL_DIR=bad\n",
                       &st, resp, sizeof(resp)) == 0 && st == -EACCES,
          "E2a vpp rejects non-allowlist key DIJUN_VPP_NPU_MODEL_DIR -EACCES");
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=vpp_aie_dyn_hdr\nDIJUN_VPP_AIE_POLICY=gpu_magic\n",
                       &st, resp, sizeof(resp)) == 0 && st == -EINVAL,
          "E2a vpp_aie_dyn_hdr rejects invalid AIE policy -EINVAL");
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=vpp\nDIJUN_VPP_DYN_HDR_POLICY=hdr10plus\n",
                       &st, resp, sizeof(resp)) == 0 && st == -EINVAL,
          "E2a vpp rejects invalid DynHdr policy -EINVAL");

    /* Set vpp while vpu_oss is active -> both share .dijun_5stage_snap_vpu_oss.bin */
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=vpp\nDIJUN_VPP_AIE_POLICY=opencl\nDIJUN_VPP_DYN_HDR_POLICY=cb1_24\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"ok\":true") != NULL,
          "E2a vpp SET opencl + cb1_24 succeeds");

    /* Rollback vpu_oss ONLY -> vpp keys & QP_MIN=22 MUST remain intact, snapshot retained */
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=vpu_oss\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"ok\":true") != NULL,
          "E2a single rollback vpu_oss while vpp active succeeds");
    {
        uint8_t cur[2048];
        size_t clen = 0U;
        CHECK(read_file_all(vpu_p, cur, sizeof(cur) - 1U, &clen, NULL) == 0, "E2a read vpu_engine.conf");
        cur[clen] = '\0';
        CHECK(strstr((const char *)cur, "DIJUN_VPU_DEC_ENGINE=stock") != NULL &&
              strstr((const char *)cur, "DIJUN_VPP_AIE_POLICY=opencl") != NULL &&
              strstr((const char *)cur, "DIJUN_VPP_DYN_HDR_POLICY=cb1_24") != NULL &&
              strstr((const char *)cur, "DIJUN_VPU_ENC_QP_MIN=22") != NULL &&
              path_exists_lstat(vpu_snap),
              "E2a vpu_oss rollback preserves active vpp keys, QP_MIN=22, and shared snapshot");
    }

    /* Now rollback vpp_aie_dyn_hdr -> exact original bytes + 0640 mode restored, snapshot unlinked */
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=vpp_aie_dyn_hdr\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"allBaseline\":true") != NULL &&
          strstr(resp, "\"g3BaselineMask\":255") != NULL &&
          strstr(resp, "\"snapshotMask\":0") != NULL,
          "E2a vpp_aie_dyn_hdr rollback restores exact vpu_engine.conf and removes snapshot");
    {
        uint8_t cur[2048];
        size_t clen = 0U;
        mode_t mode = 0;
        CHECK(read_file_all(vpu_p, cur, sizeof(cur) - 1U, &clen, &mode) == 0 &&
              clen == strlen(kOrigVpu) && memcmp(cur, kOrigVpu, clen) == 0 &&
              (mode & 0777) == 0640 && !path_exists_lstat(vpu_snap),
              "E2a exact byte+mode(0640) restoration verified and snapshot unlinked");
    }

    /* E2b: Reverse order when vpu_engine.conf initially absent (existed=0) */
    (void)unlink(vpu_p);
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=vpp_aie_dyn_hdr\nDIJUN_VPP_AIE_POLICY=opencl\nDIJUN_VPP_DYN_HDR_POLICY=dpu_lut\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0,
          "E2b SET vpp_aie_dyn_hdr when vpu_engine.conf absent");
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=vpu_oss\nDIJUN_VPU_ENC_ENGINE=oss\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0,
          "E2b SET vpu_oss on top of vpp_aie_dyn_hdr");
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=vpp\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0,
          "E2b rollback vpp preserves vpu_oss=oss");
    {
        uint8_t cur[2048];
        size_t clen = 0U;
        CHECK(read_file_all(vpu_p, cur, sizeof(cur) - 1U, &clen, NULL) == 0, "E2b read vpu_engine.conf");
        cur[clen] = '\0';
        CHECK(strstr((const char *)cur, "DIJUN_VPU_ENC_ENGINE=oss") != NULL &&
              strstr((const char *)cur, "DIJUN_VPP_AIE_POLICY") == NULL &&
              strstr((const char *)cur, "DIJUN_VPP_DYN_HDR_POLICY") == NULL,
              "E2b vpp rollback stripped newly added vpp keys while preserving vpu_oss=oss");
    }
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=vpu_oss\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          !path_exists_lstat(vpu_p) && !path_exists_lstat(vpu_snap),
          "E2b final vpu_oss rollback unlinks newly created vpu_engine.conf & snapshot");

    /* E2c: cb1_nscale & xplayer non-file contracts (SET -> -ENOTSUP, zero fake conf; ROLLBACK -> ok noFileOp) */
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=cb1_nscale\nenabled=1\n",
                       &st, resp, sizeof(resp)) == 0 && st == -ENOTSUP &&
          !path_exists_lstat(cb1_fake),
          "E2c cb1_nscale SET returns -ENOTSUP with zero fake conf");
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=xplayer\nenable_slice_identifier=1\n",
                       &st, resp, sizeof(resp)) == 0 && st == -ENOTSUP &&
          !path_exists_lstat(xp_fake),
          "E2c xplayer SET returns -ENOTSUP with zero fake conf");
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=cb1_nscale\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"noFileOp\":true") != NULL,
          "E2c cb1_nscale ROLLBACK returns ok + noFileOp=true");
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=xplayer\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"noFileOp\":true") != NULL,
          "E2c xplayer ROLLBACK returns ok + noFileOp=true");

    /* E2d (P0-1 regression): default_conf_dir template mounted + omitted optional keys + force_baseline */
    /* 1) SET vpp (omitting DIJUN_VPP_DYN_HDR_POLICY) -> GET_5STAGE_STATE preserves "dyn_hdr":"off" ->
     *    ROLLBACK vpp cleanly unlinks vpu_engine.conf (unlinkedMask=32) and snapshot (zero residue). */
    (void)unlink(vpu_p);
    (void)unlink(vpu_snap);
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=vpp\nDIJUN_VPP_AIE_POLICY=opencl\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"ok\":true") != NULL &&
          strstr(resp, "\"snapshotCaptured\":true") != NULL,
          "E2d1 SET vpp (only AIE, with default_conf_dir template) succeeds");
    {
        uint8_t cur[2048];
        size_t clen = 0U;
        CHECK(read_file_all(vpu_p, cur, sizeof(cur) - 1U, &clen, NULL) == 0, "E2d1 read seeded vpu_engine.conf");
        cur[clen] = '\0';
        CHECK(strstr((const char *)cur, "DIJUN_VPU_ENC_ENGINE=stock") != NULL &&
              strstr((const char *)cur, "DIJUN_VPU_ENC_QP_MIN=22") != NULL &&
              strstr((const char *)cur, "DIJUN_VPP_AIE_POLICY=opencl") != NULL &&
              strstr((const char *)cur, "DIJUN_VPP_DYN_HDR_POLICY") == NULL,
              "E2d1 default template keys seeded while optional DYN_HDR key remains omitted");
    }
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"aie\":\"opencl\"") != NULL &&
          strstr(resp, "\"dyn_hdr\":\"off\"") != NULL &&
          strstr(resp, "\"dyn_hdr\":\"\"") == NULL &&
          strstr(resp, "\"enc\":\"stock\"") != NULL &&
          strstr(resp, "\"dec\":\"stock\"") != NULL &&
          strstr(resp, "\"still\":\"stock\"") != NULL &&
          strstr(resp, "\"fallbackStock\":\"1\"") != NULL,
          "E2d1 GET_5STAGE_STATE preserves default \"dyn_hdr\":\"off\" & VPU stock defaults (never empty string)");
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=vpp\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"unlinkedMask\":32") != NULL &&
          strstr(resp, "\"allBaseline\":true") != NULL &&
          strstr(resp, "\"g3BaselineMask\":255") != NULL &&
          strstr(resp, "\"snapshotMask\":0") != NULL &&
          strstr(resp, "\"g3SnapshotMask\":0") != NULL &&
          !path_exists_lstat(vpu_p) && !path_exists_lstat(vpu_snap),
          "E2d1 ROLLBACK vpp with default_conf_dir unlinks vpu_engine.conf & snapshot (unlinkedMask=32, zero residue)");

    /* 2) SET vpu_oss + SET vpp -> force_baseline vpp -> ROLLBACK vpu_oss cleanly unlinks both file & snapshot */
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=vpu_oss\nDIJUN_VPU_ENC_ENGINE=oss\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0,
          "E2d2 SET vpu_oss with default_conf_dir template");
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=vpp\nDIJUN_VPP_AIE_POLICY=opencl\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0,
          "E2d2 SET vpp on top of active vpu_oss");
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=force_baseline\nswitch=vpp\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"unlinkedMask\":0") != NULL &&
          path_exists_lstat(vpu_p) && path_exists_lstat(vpu_snap),
          "E2d2 force_baseline vpp preserves active vpu_oss and shared snapshot");
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=vpu_oss\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"unlinkedMask\":8") != NULL &&
          strstr(resp, "\"allBaseline\":true") != NULL &&
          strstr(resp, "\"g3BaselineMask\":255") != NULL &&
          strstr(resp, "\"snapshotMask\":0") != NULL &&
          strstr(resp, "\"g3SnapshotMask\":0") != NULL &&
          !path_exists_lstat(vpu_p) && !path_exists_lstat(vpu_snap),
          "E2d2 ROLLBACK vpu_oss after force_baseline vpp unlinks vpu_engine.conf & snapshot (unlinkedMask=8)");

    /* 3) Omitted optional keys across minimal existing confs retain defaults in GET_5STAGE_STATE */
    {
        char npu_p[384], gpu_p[384];
        snprintf(npu_p, sizeof(npu_p), "%s/npu_oss_switch.conf", vdir);
        snprintf(gpu_p, sizeof(gpu_p), "%s/gpu_engine.conf", vdir);
        CHECK(write_file_mode(vpu_p, "DIJUN_VPU_ENC_ENGINE=oss\n", 25U, 0644) == 0 &&
              write_file_mode(npu_p, "oss_backend=1\n", 14U, 0644) == 0 &&
              write_file_mode(gpu_p, "default=mali\n", 13U, 0644) == 0,
              "E2d3 seed minimal confs omitting optional keys");
        CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 && st == 0 &&
              strstr(resp, "\"enc\":\"oss\",\"dec\":\"stock\",\"still\":\"stock\",\"fallbackStock\":\"1\"") != NULL &&
              strstr(resp, "\"ossBackend\":\"1\",\"fallbackStock\":\"1\"") != NULL &&
              strstr(resp, "\"default\":\"mali\",\"autoFallback\":\"0\",\"trace\":\"0\"") != NULL &&
              strstr(resp, "\"aie\":\"off\",\"dyn_hdr\":\"off\"") != NULL,
              "E2d3 GET_5STAGE_STATE preserves all omitted optional key defaults across switches");
        (void)unlink(vpu_p);
        (void)unlink(npu_p);
        (void)unlink(gpu_p);
    }

    stop_ctrl_srv(&sr, sock);
    pthread_mutex_destroy(&mp.mu);
}

static void test_suite_f_gpu_mirror_sync(const char *root) {
    char vdir[240], mdir[240], pdir[240], sock[240];
    snprintf(vdir, sizeof(vdir), "%s/vendor_f", root);
    snprintf(mdir, sizeof(mdir), "%s/mirror_f", root);
    snprintf(pdir, sizeof(pdir), "%s/proc_f", root);
    snprintf(sock, sizeof(sock), "%s/ctrl_f.sock", root);
    mkdir_p_t(vdir);
    mkdir_p_t(mdir);
    mkdir_p_t(pdir);

    char gpu_p[384], m_gpu_p[384], snap_p[384];
    snprintf(gpu_p, sizeof(gpu_p), "%s/gpu_engine.conf", vdir);
    snprintf(m_gpu_p, sizeof(m_gpu_p), "%s/gpu_engine.conf", mdir);
    snprintf(snap_p, sizeof(snap_p), "%s/.dijun_5stage_snap_gpu_dual.bin", vdir);
    (void)unlink(gpu_p);
    (void)unlink(m_gpu_p);
    (void)unlink(snap_p);

    seed_fake_proc_pid(pdir, 7101, 20010042U, 20010042U, "org.paeoniaos.device.services");
    mock_peer_t mp;
    pthread_mutex_init(&mp.mu, NULL);
    mp.cred = (dijun_ctrl_peer_cred_t){ 7101, 20010042U, 20010042U };
    snprintf(mp.peersec, sizeof(mp.peersec), "u:r:system_basic_hap:s0");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.gpu_conf_mirror_dir, sizeof(cfg.gpu_conf_mirror_dir), "%s", mdir);
    snprintf(cfg.policy.proc_root, sizeof(cfg.policy.proc_root), "%s", pdir);
    cfg.policy.require_peersec = 1;
    cfg.policy.peer_cred_fn = mock_peer_cred_cb;
    cfg.policy.peer_cred_ctx = &mp;
    cfg.policy.peer_sec_fn = mock_peer_sec_cb;
    cfg.policy.peer_sec_ctx = &mp;
    cfg.idle_timeout_ms = 0U;

    srv_runner_t sr;
    CHECK(start_ctrl_srv(&cfg, sock, &sr) == 0, "F0 start ctrl server with gpu_conf_mirror_dir");

    char resp[4096];
    uint8_t pbuf[1024], mbuf[1024];
    size_t plen = 0U, mlen = 0U;
    mode_t pmode = 0U, mmode = 0U;
    int32_t st = -1;

    /* F1: absent primary -> SET angle_proc_bench creates both (mirror is 0644) -> rollback unlinks both */
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=gpu_dual\nprofile=angle_proc_bench\nproc=com.huawei.hmsapp.totemweather*\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0,
          "F1 SET angle_proc_bench creates primary + mirror");
    CHECK(read_file_all(gpu_p, pbuf, sizeof(pbuf), &plen, &pmode) == 0 &&
          read_file_all(m_gpu_p, mbuf, sizeof(mbuf), &mlen, &mmode) == 0 &&
          plen == mlen && memcmp(pbuf, mbuf, plen) == 0 && mmode == 0644U &&
          strstr((char *)mbuf, "angle_proc=com.huawei.hmsapp.totemweather*\n") != NULL,
          "F1 mirror matches primary byte-for-byte with mode 0644");
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=gpu_dual\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          !path_exists_lstat(gpu_p) && !path_exists_lstat(m_gpu_p),
          "F1 rollback unlinks both absent-origin primary and mirror");

    /* F2: pre-existing 0600 primary -> SET panvk_proc_bench -> rollback restores 0600 primary + 0644 mirror */
    static const char kBase0600[] = "# stock\ndefault=mali\nauto_fallback=0\ntrace=0\n";
    CHECK(write_file_mode(gpu_p, kBase0600, strlen(kBase0600), 0600) == 0, "F2 seed 0600 primary");
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=gpu_dual\nprofile=panvk_proc_bench\nproc=vulkan_bench*\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0,
          "F2 SET panvk_proc_bench");
    CHECK(read_file_all(m_gpu_p, mbuf, sizeof(mbuf), &mlen, &mmode) == 0 && mmode == 0644U &&
          strstr((char *)mbuf, "panvk_proc=vulkan_bench*\n") != NULL,
          "F2 mirror updated to panvk_proc with 0644");
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback\nswitch=gpu_dual\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"allBaseline\":true") != NULL,
          "F2 rollback restores allBaseline=true");
    CHECK(read_file_all(gpu_p, pbuf, sizeof(pbuf), &plen, &pmode) == 0 &&
          read_file_all(m_gpu_p, mbuf, sizeof(mbuf), &mlen, &mmode) == 0 &&
          pmode == 0600U && mmode == 0644U &&
          plen == strlen(kBase0600) && mlen == plen &&
          memcmp(pbuf, kBase0600, plen) == 0 && memcmp(mbuf, kBase0600, mlen) == 0,
          "F2 primary restored 0600 and mirror restored 0644 byte-for-byte");

    /* F3: force_baseline + stale mirror tamper detection & rollback_all cleanup */
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=gpu_dual\nprofile=angle_proc_bench\nproc=com.ohos.browser*\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0,
          "F3 SET angle_proc_bench before force_baseline");
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=gpu_dual\nprofile=force_baseline\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"baseline\":true") != NULL,
          "F3 force_baseline succeeds");
    CHECK(read_file_all(m_gpu_p, mbuf, sizeof(mbuf), &mlen, &mmode) == 0 &&
          mmode == 0644U && strstr((char *)mbuf, "default=mali\n") != NULL &&
          strstr((char *)mbuf, "angle_proc=") == NULL,
          "F3 force_baseline strips angle_proc in mirror");
    const char *stale = "default=mali\nauto_fallback=0\nangle_proc=stale.evil*\n";
    CHECK(write_file_mode(m_gpu_p, stale, strlen(stale), 0644) == 0, "F3 plant stale mirror");
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 &&
          st == 0 && strstr(resp, "\"allBaseline\":false") != NULL,
          "F3 GET_5STAGE_STATE detects tampered/stale mirror");
    CHECK(raw_ipc_call(sock, DIJUN_OP_ROLLBACK_5STAGE,
                       "action=rollback_all\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0 &&
          strstr(resp, "\"allBaseline\":true") != NULL,
          "F3 rollback_all cleans stale mirror back to baseline");

    /* F4: symlink in mirror dir rejected -ELOOP without mutating primary, err reports actual rc */
    CHECK(unlink(m_gpu_p) == 0 && symlink("/etc/hosts", m_gpu_p) == 0, "F4 plant mirror symlink");
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=gpu_dual\nprofile=panvk_proc_bench\nproc=vk_test\n",
                       &st, resp, sizeof(resp)) == 0 && st == -ELOOP &&
          strstr(resp, "rc=-40") != NULL,
          "F4 SET rejects mirror symlink -ELOOP with actual rc");
    CHECK(read_file_all(gpu_p, pbuf, sizeof(pbuf), &plen, &pmode) == 0 &&
          strstr((char *)pbuf, "panvk_proc=") == NULL,
          "F4 primary untouched after mirror symlink rejection");
    (void)unlink(m_gpu_p);

    /* F5: simulate reboot wiping /dev tmpfs while primary persists -> --sync-gpu-mirror rebuilds 0644 */
    CHECK(raw_ipc_call(sock, DIJUN_OP_SET_5STAGE_SWITCH,
                       "switch=gpu_dual\nprofile=angle_proc_bench\nproc=com.huawei.hmsapp.totemweather*\n",
                       &st, resp, sizeof(resp)) == 0 && st == 0,
          "F5 SET non-baseline angle_proc_bench");
    CHECK(unlink(m_gpu_p) == 0, "F5 wipe mirror simulating reboot tmpfs reset");
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 &&
          st == 0 && strstr(resp, "\"mirrorSynced\":false") != NULL,
          "F5 GET_5STAGE_STATE flags missing mirror on non-baseline primary");
    CHECK(dijun_ctrl_sync_gpu_mirror(&cfg) == 0, "F5 sync_gpu_mirror rebuilds mirror");
    CHECK(read_file_all(gpu_p, pbuf, sizeof(pbuf), &plen, &pmode) == 0 &&
          read_file_all(m_gpu_p, mbuf, sizeof(mbuf), &mlen, &mmode) == 0 &&
          mmode == 0644U && plen == mlen && memcmp(pbuf, mbuf, plen) == 0,
          "F5 rebuilt mirror matches primary byte-for-byte with mode 0644");
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 &&
          st == 0 && strstr(resp, "\"mirrorSynced\":true") != NULL,
          "F5 GET_5STAGE_STATE reports mirrorSynced=true after sync");

    /* F6: primary absent with stale mirror -> sync cleans stale mirror -> allBaseline=true & mirrorSynced=true */
    CHECK(unlink(gpu_p) == 0, "F6 remove primary");
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 &&
          st == 0 && strstr(resp, "\"mirrorSynced\":false") != NULL,
          "F6 GET_5STAGE_STATE flags stale mirror when primary absent");
    CHECK(dijun_ctrl_sync_gpu_mirror(&cfg) == 0 && !path_exists_lstat(m_gpu_p),
          "F6 sync_gpu_mirror unlinks stale mirror when primary absent");
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_5STAGE_STATE, NULL, &st, resp, sizeof(resp)) == 0 &&
          st == 0 && strstr(resp, "\"mirrorSynced\":true") != NULL &&
          strstr(resp, "\"allBaseline\":true") != NULL,
          "F6 GET_5STAGE_STATE reports mirrorSynced=true and allBaseline=true");

    /* F7: nonexistent vendor_dir cleans stale mirror; symlink mirror rejected -ELOOP */
    {
        dijun_ctrl_cfg_t miss_cfg = cfg;
        snprintf(miss_cfg.vendor_dir, sizeof(miss_cfg.vendor_dir), "%s/missing_vendor_f7", root);
        CHECK(write_file_mode(m_gpu_p, stale, strlen(stale), 0644) == 0, "F7 plant stale mirror");
        CHECK(dijun_ctrl_sync_gpu_mirror(&miss_cfg) == 0 && !path_exists_lstat(m_gpu_p),
              "F7 sync_gpu_mirror cleans stale mirror when vendor_dir absent");
        CHECK(symlink("/etc/hosts", m_gpu_p) == 0 &&
              dijun_ctrl_sync_gpu_mirror(&cfg) == -ELOOP,
              "F7 sync_gpu_mirror rejects symlink mirror -ELOOP");
        (void)unlink(m_gpu_p);
    }

    stop_ctrl_srv(&sr, sock);
    pthread_mutex_destroy(&mp.mu);
}

int main(int argc, char **argv) {
    const char *work_root = (argc >= 2 && argv[1][0]) ? argv[1] : NULL;
    char tmp_dir[256];
    if (!work_root) {
        snprintf(tmp_dir, sizeof(tmp_dir), "/tmp/dijun_5stage_ut_%ld", (long)getpid());
        work_root = tmp_dir;
    }
    mkdir_p_t(work_root);

    int fd0 = count_open_fds();
    test_suite_a_and_b(work_root);
    test_suite_c_adversarial(work_root);
    test_suite_d_bridge_and_concurrency(work_root);
    test_suite_e_opt2a_omnisu_and_8switches(work_root);
    test_suite_f_gpu_mirror_sync(work_root);
    int fd1 = count_open_fds();
    int fd_delta = fd1 - fd0;
    CHECK(fd_delta == 0, "FINAL fd_delta == 0 (zero FD leaks)");

    printf("SUMMARY_5STAGE_IPC pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
