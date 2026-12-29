/* SPDX-License-Identifier: Apache-2.0
 * test_r3p2_a_ctrl_agent_auth_torch.c - R2 Adversarial Verification Suite for R3.2-A Issue 6:
 *   T1: Least-privilege OHOS 7.0 UIExtensionAbility peer auth allowlist
 *       (com.dijun.control, :sys/commonUI, :sys/commonUI:<1..6 digits>,
 *        :SettingsMenuExtAbility, :QuickControlTileExtAbility, uid=20001 user 0,
 *        320B NUL-padded appspawn cmdline, o:r:/u:r: + :x/:c MLS contexts)
 *       verified on BOTH dijun_ctrl_agent and dijun_log_agent_server.
 *   T2: Adversarial spoofing bombardment (100% -EACCES):
 *       ../evil, :sys/commonUI_evil, :sys/otherUI, :evil, NUL injection,
 *       whitespace/control chars, >255B argv0, >16KiB cmdline, mixed c/x MLS,
 *       reversed MLS range, untrusted domains (normal_hap/shell/simcardmanagement_hap/init),
 *       untrusted UIDs (2000/1000/19999/200001).
 *   T3: init.dijun.ctrl_agent.cfg DAC contract check (gid[0]=system + camera_host + root,
 *       caps=[], mkdir 0775 root system), dijun_torch.lock created 0666 under umask 0022,
 *       end-to-end UIExtension uid=20001 torch 1..5 & 0 shutoff, audio mirror, #313 NLP linkage,
 *       and explicit -EACCES propagation when flash sysfs is unwritable.
 *   T4: 8-thread concurrent peer-auth + torch/audio stress + fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_ctrl_agent.h"
#include "dijun_log_agent_server.h"
#include "dijun_log_ipc.h"
#include "dijun_nlp_privacy_conf.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;
static pthread_mutex_t g_chk_mtx = PTHREAD_MUTEX_INITIALIZER;

#define CHECK(cond, msg) do { \
    pthread_mutex_lock(&g_chk_mtx); \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
    pthread_mutex_unlock(&g_chk_mtx); \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt;
}

static int mkdir_p(const char *path) {
    char tmp[384];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len == 0U) return -1;
    if (tmp[len - 1U] == '/') tmp[len - 1U] = '\0';
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int write_bytes_file(const char *path, const void *data, size_t len) {
    char dir[384];
    snprintf(dir, sizeof(dir), "%s", path);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        (void)mkdir_p(dir);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else { int e = errno; close(fd); return -e; }
    }
    close(fd);
    return 0;
}

static int write_str_file(const char *path, const char *s) {
    return write_bytes_file(path, s, strlen(s));
}

static int read_str_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, cap - 1U);
    int e = errno;
    close(fd);
    if (n < 0) return -e;
    buf[n] = '\0';
    return (int)n;
}

static void rm_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path);
        return;
    }
    DIR *d = opendir(path);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            char sub[512];
            snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
            rm_tree(sub);
        }
        closedir(d);
    }
    (void)rmdir(path);
}

static void create_mock_proc_raw(const char *proc_root, pid_t pid, uid_t uid, gid_t gid,
                                 const void *cmd_bytes, size_t cmd_len, uint64_t starttime) {
    char pdir[320], p[384], buf[512];
    snprintf(pdir, sizeof(pdir), "%s/%ld", proc_root, (long)pid);
    (void)mkdir_p(pdir);

    snprintf(p, sizeof(p), "%s/stat", pdir);
    snprintf(buf, sizeof(buf),
             "%ld (commonUI) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 %llu 0 0\n",
             (long)pid, (unsigned long long)starttime);
    (void)write_str_file(p, buf);

    snprintf(p, sizeof(p), "%s/status", pdir);
    snprintf(buf, sizeof(buf),
             "Name:\tcommonUI\nUid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n",
             (unsigned)uid, (unsigned)uid, (unsigned)uid, (unsigned)uid,
             (unsigned)gid, (unsigned)gid, (unsigned)gid, (unsigned)gid);
    (void)write_str_file(p, buf);

    snprintf(p, sizeof(p), "%s/cmdline", pdir);
    (void)write_bytes_file(p, cmd_bytes, cmd_len);
}

typedef struct {
    pid_t       pid;
    uid_t       uid;
    gid_t       gid;
    const char *sec;
} mock_peer_t;

static int mock_ctrl_cred_cb(int fd, dijun_ctrl_peer_cred_t *out, void *ctx) {
    (void)fd;
    const mock_peer_t *m = (const mock_peer_t *)ctx;
    out->pid = m->pid;
    out->uid = m->uid;
    out->gid = m->gid;
    return 0;
}

static int mock_ctrl_sec_cb(int fd, char *out, size_t cap, void *ctx) {
    (void)fd;
    const mock_peer_t *m = (const mock_peer_t *)ctx;
    if (!m->sec) return -ENOPROTOOPT;
    snprintf(out, cap, "%s", m->sec);
    return 0;
}

static int mock_log_cred_cb(int fd, dijun_peer_cred_t *out, void *ctx) {
    (void)fd;
    const mock_peer_t *m = (const mock_peer_t *)ctx;
    out->pid = m->pid;
    out->uid = m->uid;
    out->gid = m->gid;
    return 0;
}

static void *srv_thread_fn(void *arg) {
    (void)dijun_ctrl_server_run((dijun_ctrl_server_t *)arg);
    return NULL;
}

static int raw_ipc_call(const char *sock_path, uint16_t opcode, const char *payload,
                        int32_t *status_out, char *resp_out, size_t resp_cap) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    uint32_t plen = payload ? (uint32_t)strlen(payload) : 0U;
    dijun_ipc_hdr_t req = { DIJUN_IPC_MAGIC, DIJUN_IPC_VERSION, opcode, 0U, plen, 0, 0U };
    uint8_t raw[DIJUN_IPC_HDR_BYTES];
    dijun_ipc_encode_hdr(raw, &req);
    if (send(fd, raw, sizeof(raw), MSG_NOSIGNAL) != (ssize_t)sizeof(raw)) { close(fd); return -EIO; }
    if (plen > 0U && send(fd, payload, plen, MSG_NOSIGNAL) != (ssize_t)plen) { close(fd); return -EIO; }

    uint8_t rraw[DIJUN_IPC_HDR_BYTES];
    if (recv(fd, rraw, sizeof(rraw), MSG_WAITALL) != (ssize_t)sizeof(rraw)) { close(fd); return -EIO; }
    dijun_ipc_hdr_t rh;
    if (dijun_ipc_decode_hdr(rraw, &rh) != 0) { close(fd); return -EBADMSG; }
    if (status_out) *status_out = rh.status;
    size_t rlen = rh.payload_len;
    if (rlen >= resp_cap) rlen = resp_cap - 1U;
    size_t rg = 0U;
    while (rg < rh.payload_len) {
        char sink[256];
        size_t chunk = rh.payload_len - rg;
        if (chunk > sizeof(sink)) chunk = sizeof(sink);
        ssize_t n = recv(fd, sink, chunk, 0);
        if (n <= 0) break;
        if (resp_out && rg < rlen) {
            size_t cp = (size_t)n;
            if (rg + cp > rlen) cp = rlen - rg;
            memcpy(resp_out + rg, sink, cp);
        }
        rg += (size_t)n;
    }
    if (resp_out && resp_cap > 0U) resp_out[(rg < rlen) ? rg : rlen] = '\0';
    close(fd);
    return 0;
}

static void setup_mock_xrisp_flash(const char *sys_root) {
    char p[384];
    snprintf(p, sizeof(p), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_power", sys_root);
    (void)write_str_file(p, "0\n");
    snprintf(p, sizeof(p), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_torch_curr", sys_root);
    (void)write_str_file(p, "0\n");
    snprintf(p, sizeof(p), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_torch_en", sys_root);
    (void)write_str_file(p, "1 0 2 0\n");
}

static void test_t1_t2_peer_auth_allow_and_spoof(const char *base_dir) {
    char proc_r[320];
    snprintf(proc_r, sizeof(proc_r), "%s/proc_auth", base_dir);
    CHECK(mkdir_p(proc_r) == 0, "T1 mkdir proc_auth");

    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0, "T1 socketpair");

    dijun_ctrl_peer_policy_t cpol;
    dijun_ctrl_policy_defaults(&cpol);
    snprintf(cpol.proc_root, sizeof(cpol.proc_root), "%s", proc_r);
    cpol.allow_root_uid = 0;
    cpol.allow_ohos_app_uid_range = 1;
    cpol.require_peersec = 1;

    dijun_peer_policy_t lpol;
    dijun_peer_policy_defaults(&lpol);
    snprintf(lpol.proc_root, sizeof(lpol.proc_root), "%s", proc_r);
    lpol.allow_root_uid = 0;
    lpol.allow_ohos_app_uid_range = 1;

    mock_peer_t peer = { 0, 20001U, 20001U, "o:r:system_basic_hap:s0:x85,x256,x512,x768,x1024" };
    cpol.peer_cred_fn = mock_ctrl_cred_cb;
    cpol.peer_cred_ctx = &peer;
    cpol.peer_sec_fn = mock_ctrl_sec_cb;
    cpol.peer_sec_ctx = &peer;
    lpol.peer_cred_fn = mock_log_cred_cb;
    lpol.peer_cred_ctx = &peer;

    /* T1: Valid least-privilege cmdlines & OHOS 7.0 contexts (user 0 uid=20001 & user 100 uid=20020042) */
    const char *good_cmds[] = {
        "com.dijun.control",
        "com.dijun.control:sys/commonUI",
        "com.dijun.control:sys/commonUI:0",
        "com.dijun.control:sys/commonUI:1",
        "com.dijun.control:sys/commonUI:999999",
        "com.dijun.control:SettingsMenuExtAbility",
        "com.dijun.control:SettingsMenuExtAbility:1",
        "com.dijun.control:QuickControlTileExtAbility",
        "com.dijun.control:QuickControlTileExtAbility:2",
    };
    const char *good_secs[] = {
        "o:r:system_basic_hap:s0:x85,x256,x512,x768,x1024",
        "o:r:system_basic_hap:s0:x10,x20.x30",
        "u:r:system_basic_hap:s0",
        "u:r:system_basic_hap:s0:c100,c200.c250",
        "u:r:dijun_control_hap:s0",
        "o:r:dijun_control_hap:s0:x42",
    };
    pid_t pid = 27980;
    for (size_t i = 0; i < sizeof(good_cmds) / sizeof(good_cmds[0]); ++i) {
        pid++;
        /* Simulate 320B NUL-padded OHOS appspawn cmdline */
        char padded[320];
        memset(padded, 0, sizeof(padded));
        memcpy(padded, good_cmds[i], strlen(good_cmds[i]));
        uid_t u = (i % 2U == 0U) ? 20001U : 20020042U;
        create_mock_proc_raw(proc_r, pid, u, u, padded, sizeof(padded), 55000ULL + i);
        peer.pid = pid;
        peer.uid = u;
        peer.gid = u;
        peer.sec = good_secs[i % (sizeof(good_secs) / sizeof(good_secs[0]))];
        char rsn[128] = "";
        int crc = dijun_ctrl_verify_peer(sp[0], &cpol, NULL, rsn, sizeof(rsn));
        int lrc = dijun_verify_peer_socket(sp[0], &lpol, NULL, rsn, sizeof(rsn));
        CHECK(crc == 0 && lrc == 0, "T1 valid allowlisted cmdline + OHOS7 peersec authorized");
    }

    /* T2a: Adversarial spoofed cmdlines (MUST be 100% -EACCES on BOTH ctrl-agent & log-agent) */
    const char *bad_cmds[] = {
        "com.dijun.control/../evil",
        "com.dijun.control:../evil",
        "com.dijun.control:sys/../commonUI",
        "com.dijun.control:sys/commonUI_evil",
        "com.dijun.control:sys/commonUI/x",
        "com.dijun.control:sys/commonUI:",
        "com.dijun.control:sys/commonUI:abc",
        "com.dijun.control:sys/commonUI:1234567",
        "com.dijun.control:sys/commonUI:1:2",
        "com.dijun.control:sys/commonUI:-1",
        "com.dijun.control:sys/otherUI",
        "com.dijun.control:sys/",
        "com.dijun.control:",
        "com.dijun.control:evil",
        "com.dijun.control:SettingsMenuExtAbility_evil",
        "com.dijun.control:QuickControlTileExtAbility_evil",
        "com.dijun.control:SettingsMenuExtAbility:abc",
        "com.dijun.control.evil",
        "evil.com.dijun.control",
        "com.ohos.simcardmanagement:sys/commonUI",
        "com.dijun.control:sys/commonUI ",
        " com.dijun.control:sys/commonUI",
        "com.dijun.control:sys/commonUI\t",
        "com.dijun.control:sys/commonUI\x01",
        "com.dijun.control:sys/commonUI\x7f",
        "com.dijun.control:sys/commonUI\xc2\xa0",
    };
    peer.uid = 20001U;
    peer.gid = 20001U;
    peer.sec = "o:r:system_basic_hap:s0:x85,x256,x512,x768,x1024";
    for (size_t i = 0; i < sizeof(bad_cmds) / sizeof(bad_cmds[0]); ++i) {
        pid++;
        create_mock_proc_raw(proc_r, pid, 20001U, 20001U,
                             bad_cmds[i], strlen(bad_cmds[i]) + 1U, 60000ULL + i);
        peer.pid = pid;
        char rsn1[128] = "", rsn2[128] = "";
        int crc = dijun_ctrl_verify_peer(sp[0], &cpol, NULL, rsn1, sizeof(rsn1));
        int lrc = dijun_verify_peer_socket(sp[0], &lpol, NULL, rsn2, sizeof(rsn2));
        CHECK(crc == -EACCES && lrc == -EACCES,
              "T2a spoofed cmdline rejected -EACCES on both ctrl-agent and log-agent");
    }

    /* T2b: NUL injection, empty cmdline, >255B argv0, >16KiB total cmdline */
    {
        pid++;
        const char nul_inj[] = "com.dijun.control:sys/commonUI\0--evil";
        create_mock_proc_raw(proc_r, pid, 20001U, 20001U, nul_inj, sizeof(nul_inj), 61001ULL);
        peer.pid = pid;
        CHECK(dijun_ctrl_verify_peer(sp[0], &cpol, NULL, NULL, 0U) == -EACCES &&
              dijun_verify_peer_socket(sp[0], &lpol, NULL, NULL, 0U) == -EACCES,
              "T2b NUL injection extra argv rejected -EACCES");

        pid++;
        const char nul_nl[] = "com.dijun.control:sys/commonUI\0\n\0";
        create_mock_proc_raw(proc_r, pid, 20001U, 20001U, nul_nl, sizeof(nul_nl), 61002ULL);
        peer.pid = pid;
        CHECK(dijun_ctrl_verify_peer(sp[0], &cpol, NULL, NULL, 0U) == -EACCES &&
              dijun_verify_peer_socket(sp[0], &lpol, NULL, NULL, 0U) == -EACCES,
              "T2b NUL+LF trailing byte rejected -EACCES");

        pid++;
        create_mock_proc_raw(proc_r, pid, 20001U, 20001U, "", 0U, 61003ULL);
        peer.pid = pid;
        CHECK(dijun_ctrl_verify_peer(sp[0], &cpol, NULL, NULL, 0U) == -EACCES &&
              dijun_verify_peer_socket(sp[0], &lpol, NULL, NULL, 0U) == -EACCES,
              "T2b empty cmdline rejected -EACCES");

        pid++;
        char long_a0[260];
        memset(long_a0, 'a', sizeof(long_a0));
        memcpy(long_a0, "com.dijun.control:sys/commonUI:", 31U);
        long_a0[256] = '\0';
        create_mock_proc_raw(proc_r, pid, 20001U, 20001U, long_a0, 257U, 61004ULL);
        peer.pid = pid;
        CHECK(dijun_ctrl_verify_peer(sp[0], &cpol, NULL, NULL, 0U) == -EACCES &&
              dijun_verify_peer_socket(sp[0], &lpol, NULL, NULL, 0U) == -EACCES,
              "T2b >255B argv0 rejected -EACCES");

        pid++;
        char *huge = (char *)calloc(1U, 16385U);
        CHECK(huge != NULL, "T2b alloc 16385B");
        if (huge) {
            memcpy(huge, "com.dijun.control:sys/commonUI", 30U);
            create_mock_proc_raw(proc_r, pid, 20001U, 20001U, huge, 16385U, 61005ULL);
            free(huge);
            peer.pid = pid;
            CHECK(dijun_ctrl_verify_peer(sp[0], &cpol, NULL, NULL, 0U) == -EACCES &&
                  dijun_verify_peer_socket(sp[0], &lpol, NULL, NULL, 0U) == -EACCES,
                  "T2b >16KiB cmdline rejected -EACCES");
        }
    }

    /* T2c: Adversarial SO_PEERSEC contexts (100% -EACCES) */
    {
        pid++;
        const char ok_cmd[] = "com.dijun.control:sys/commonUI";
        create_mock_proc_raw(proc_r, pid, 20001U, 20001U, ok_cmd, sizeof(ok_cmd), 62000ULL);
        peer.pid = pid;
        const char *bad_secs[] = {
            NULL,
            "",
            "o:r:normal_hap:s0:x85,x256",
            "u:r:normal_hap:s0:c10",
            "u:r:system_core_hap:s0",
            "u:r:shell:s0",
            "u:r:simcardmanagement_hap:s0",
            "u:r:init:s0",
            "u:r:su:s0",
            "o:r:system_basic_hap:s0:c1,x2",
            "o:r:system_basic_hap:s0:x2,c1",
            "o:r:system_basic_hap:s0:x50.x10",
            "u:r:system_basic_hap:s0:c1.c2.c3",
            "u:r:system_basic_hap:s0:c1,",
            "u:r:system_basic_hap:s0:c1234567",
            "z:r:system_basic_hap:s0",
            "u:r:system_basic_hap:s0:evil",
        };
        for (size_t i = 0; i < sizeof(bad_secs) / sizeof(bad_secs[0]); ++i) {
            peer.sec = bad_secs[i];
            int crc = dijun_ctrl_verify_peer(sp[0], &cpol, NULL, NULL, 0U);
            CHECK(crc == -EACCES, "T2c untrusted or malformed SO_PEERSEC rejected -EACCES");
        }
    }

    /* T2d: Untrusted UIDs (shell 2000, system 1000, 19999, user 1 = 200001) */
    {
        const uid_t bad_uids[] = { 2000U, 1000U, 19999U, 200001U, 99999U };
        peer.sec = "o:r:system_basic_hap:s0:x85";
        const char ok_cmd[] = "com.dijun.control:sys/commonUI";
        for (size_t i = 0; i < sizeof(bad_uids) / sizeof(bad_uids[0]); ++i) {
            pid++;
            create_mock_proc_raw(proc_r, pid, bad_uids[i], bad_uids[i],
                                 ok_cmd, sizeof(ok_cmd), 63000ULL + i);
            peer.pid = pid;
            peer.uid = bad_uids[i];
            peer.gid = bad_uids[i];
            CHECK(dijun_ctrl_verify_peer(sp[0], &cpol, NULL, NULL, 0U) == -EACCES &&
                  dijun_verify_peer_socket(sp[0], &lpol, NULL, NULL, 0U) == -EACCES,
                  "T2d untrusted UID rejected -EACCES");
        }
    }

    close(sp[0]);
    close(sp[1]);
    printf("[PASS] T1+T2 least-privilege UIExtension allowlist + adversarial spoofing bombardment\n");
}

static void test_t3_cfg_dac_lock_and_e2e_uiext_torch(const char *base_dir) {
    /* T3a: Verify init.dijun.ctrl_agent.cfg DAC/group contract */
    char cfg_buf[4096];
    int n = read_str_file("bsp/dijun-control-app/configs/init.dijun.ctrl_agent.cfg",
                          cfg_buf, sizeof(cfg_buf));
    CHECK(n > 100, "T3a read init.dijun.ctrl_agent.cfg");
    if (n > 100) {
        const char *p_gid = strstr(cfg_buf, "\"gid\"");
        const char *p_sys = p_gid ? strstr(p_gid, "\"system\"") : NULL;
        const char *p_cam = p_gid ? strstr(p_gid, "\"camera_host\"") : NULL;
        const char *p_root = p_gid ? strstr(p_gid, "\"root\"") : NULL;
        const char *p_rp = p_gid ? strstr(p_gid, "\"readproc\"") : NULL;
        CHECK(p_gid && p_sys && p_cam && p_root && p_rp && p_sys < p_cam,
              "T3a init cfg has gid[0]=system + camera_host + root + readproc");
        CHECK(strstr(cfg_buf, "\"caps\": []") != NULL, "T3a init cfg keeps caps=[]");
        CHECK(strstr(cfg_buf, "mkdir /data/vendor/dijun 0775 root system") != NULL,
              "T3a init cfg keeps mkdir 0775 root system");
        CHECK(strstr(cfg_buf, "dijun_torch.lock") == NULL,
              "T3a chipset_init cfg forbids unreachable dijun_torch.lock commands");
        CHECK(strstr(cfg_buf, "toybox touch") == NULL,
              "T3a chipset_init cfg forbids unreachable toybox touch");
        CHECK(strstr(cfg_buf, "\"restorecon /dev/unix/socket/dijun_ctrl_agent\"") != NULL,
              "T3a chipset_init cfg keeps socket restorecon");
        CHECK(strstr(cfg_buf, "\"secon\": \"u:r:dijun_ctrl_agent:s0\"") != NULL,
              "T3a init cfg keeps secon");
    }
    char relabel_buf[32768];
    int rn = read_str_file("bsp/perf-standby/configs/00c/init.O1_asic.cfg",
                           relabel_buf, sizeof(relabel_buf));
    CHECK(rn > 80 && rn < (int)sizeof(relabel_buf) - 1, "T3a read init.O1_asic.cfg completely");
    if (rn > 80) {
        const char *p_mkdir = strstr(relabel_buf, "mkdir /data/vendor 0771 root root");
        const char *p_touch = strstr(relabel_buf, "syncexec /system/bin/toybox touch /data/vendor/dijun_torch.lock");
        const char *p_chown = strstr(relabel_buf, "chown root camera_host /data/vendor/dijun_torch.lock");
        const char *p_chmod = strstr(relabel_buf, "chmod 0664 /data/vendor/dijun_torch.lock");
        const char *p_rcon  = strstr(relabel_buf, "restorecon /data/vendor/dijun_torch.lock");
        const char *p_ready = strstr(relabel_buf, "write /proc/data-ready 1");
        CHECK(p_mkdir != NULL, "T3a init.O1_asic.cfg ensures /data/vendor exists");
        CHECK(p_touch != NULL, "T3a init.O1_asic.cfg pre-creates dijun_torch.lock");
        CHECK(p_chown != NULL, "T3a init.O1_asic.cfg sets root:camera_host");
        CHECK(p_chmod != NULL, "T3a init.O1_asic.cfg sets 0664");
        CHECK(p_rcon != NULL, "T3a init.O1_asic.cfg restores single-file label");
        CHECK(p_ready != NULL, "T3a init.O1_asic.cfg contains write /proc/data-ready 1");
        CHECK(p_mkdir && p_touch && p_chown && p_chmod && p_rcon && p_ready &&
              p_mkdir < p_touch && p_touch < p_chown && p_chown < p_chmod &&
              p_chmod < p_rcon && p_rcon < p_ready,
              "T3a init.O1_asic.cfg torch lock relabel sequence precedes /proc/data-ready");
        CHECK(strstr(relabel_buf, "\"restorecon /data/vendor\"") == NULL,
              "T3a init.O1_asic.cfg forbids recursive restorecon /data/vendor");
    }

    /* T3b: End-to-end UIExtension uid=20001 torch 1..5 & 0 + audio mirror + NLP + 0666 lock */
    char proc_r[256], vdir[256], sdir[256], sock[108], lock_p[320];
    snprintf(proc_r, sizeof(proc_r), "%s/proc3", base_dir);
    snprintf(vdir, sizeof(vdir), "%s/v3", base_dir);
    snprintf(sdir, sizeof(sdir), "%s/sys3", base_dir);
    snprintf(sock, sizeof(sock), "%s/c3.sock", base_dir);
    snprintf(lock_p, sizeof(lock_p), "%s/dijun_torch.lock", base_dir);
    CHECK(mkdir_p(proc_r) == 0 && mkdir_p(vdir) == 0 && mkdir_p(sdir) == 0, "T3b mkdirs");
    setup_mock_xrisp_flash(sdir);

    char cmd_uiext[320];
    memset(cmd_uiext, 0, sizeof(cmd_uiext));
    memcpy(cmd_uiext, "com.dijun.control:sys/commonUI", 30U);
    create_mock_proc_raw(proc_r, 27983, 20001U, 20001U, cmd_uiext, sizeof(cmd_uiext), 77001ULL);

    mock_peer_t peer = { 27983, 20001U, 20001U, "o:r:system_basic_hap:s0:x85,x256,x512,x768,x1024" };

    int lfd = dijun_ctrl_bind_unix_socket(sock, 0660);
    CHECK(lfd >= 0, "T3b bind sock");
    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sdir);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s", lock_p);
    snprintf(cfg.policy.proc_root, sizeof(cfg.policy.proc_root), "%s", proc_r);
    cfg.policy.allow_root_uid = 0;
    cfg.policy.allow_ohos_app_uid_range = 1;
    cfg.policy.require_peersec = 1;
    cfg.policy.peer_cred_fn = mock_ctrl_cred_cb;
    cfg.policy.peer_cred_ctx = &peer;
    cfg.policy.peer_sec_fn = mock_ctrl_sec_cb;
    cfg.policy.peer_sec_ctx = &peer;
    cfg.idle_timeout_ms = 10000U;
    cfg.max_workers = 4U;

    mode_t old_um = umask(0022);
    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    pthread_t th = (pthread_t)0;
    CHECK(srv != NULL && pthread_create(&th, NULL, srv_thread_fn, srv) == 0, "T3b start srv");

    const uint32_t gear_ma[6] = { 0U, 80U, 160U, 260U, 380U, 500U };
    int32_t sc = 0;
    char jbuf[1536], rbuf[256], p[384];
    for (uint32_t g = 1U; g <= 5U; ++g) {
        char req[128];
        snprintf(req, sizeof(req), "torch_level.conf\ntorch_gear=%u\ntorch_ma=%u\nmax_ma=500\n",
                 g, gear_ma[g]);
        CHECK(raw_ipc_call(sock, DIJUN_OP_WRITE_CONF, req, &sc, jbuf, sizeof(jbuf)) == 0 && sc == 0,
              "T3b UIExtension uid=20001 torch gear 1..5 write OK");
        snprintf(p, sizeof(p), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_torch_curr", sdir);
        CHECK(read_str_file(p, rbuf, sizeof(rbuf)) > 0 && (uint32_t)atoi(rbuf) == gear_ma[g] / 2U,
              "T3b xrisp_flash_torch_curr matches exact per-channel gear mA");
        snprintf(p, sizeof(p), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_torch_en", sdir);
        CHECK(read_str_file(p, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "1 1 2 1\n") == 0,
              "T3b xrisp_flash_torch_en enabled");
    }

    /* Check lock file created 0666 even under umask(0022) */
    struct stat lst;
    CHECK(lstat(lock_p, &lst) == 0 && (lst.st_mode & 0777) == 0666,
          "T3b dijun_torch.lock created with exact mode 0666 under umask 0022");

    /* Shutoff gear 0 */
    CHECK(raw_ipc_call(sock, DIJUN_OP_WRITE_CONF,
                       "torch_level.conf\ntorch_gear=0\ntorch_ma=0\nmax_ma=500\n",
                       &sc, jbuf, sizeof(jbuf)) == 0 && sc == 0,
          "T3b torch gear 0 shutoff OK");
    snprintf(p, sizeof(p), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_torch_en", sdir);
    CHECK(read_str_file(p, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "1 0 2 0\n") == 0,
          "T3b torch_en disabled on gear 0");
    snprintf(p, sizeof(p), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_power", sdir);
    CHECK(read_str_file(p, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "0\n") == 0,
          "T3b flash_power=0 on gear 0");
    snprintf(p, sizeof(p), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_torch_curr", sdir);
    CHECK(read_str_file(p, rbuf, sizeof(rbuf)) > 0 && atoi(rbuf) == 250,
          "T3b torch_curr never overwritten with 0 on shutoff");

    /* Audio effects mirror + #313 NLP privacy linkage under UIExtension uid=20001 */
    CHECK(raw_ipc_call(sock, DIJUN_OP_WRITE_CONF,
                       "audio_effects.conf\ndual_spk_vocal_200=1\nspatial_audio_on=1\nusb_dac_bitperfect=1\n",
                       &sc, jbuf, sizeof(jbuf)) == 0 && sc == 0,
          "T3b UIExtension audio_effects.conf write OK");
    snprintf(p, sizeof(p), "%s/audio_profile.conf", vdir);
    CHECK(read_str_file(p, rbuf, sizeof(rbuf)) > 0 &&
          strstr(rbuf, "outdoor_boost_200=1") != NULL,
          "T3b audio_profile.conf mirrored cleanly");

    CHECK(raw_ipc_call(sock, DIJUN_OP_WRITE_CONF,
                       "nlp_privacy.conf\noffline_privacy_mode=1\npure_offline_mode=1\n",
                       &sc, jbuf, sizeof(jbuf)) == 0 && sc == 0,
          "T3b #313 nlp_privacy.conf write OK");
    CHECK(raw_ipc_call(sock, DIJUN_OP_GET_STATE, NULL, &sc, jbuf, sizeof(jbuf)) == 0 &&
          sc == 0 && strstr(jbuf, "\"nlpPrivacyMode\":1") != NULL,
          "T3b GET_STATE reports nlpPrivacyMode=1");

    /* Explicit -EACCES propagation when flash sysfs node is unwritable (non-root host test) */
    if (geteuid() != 0) {
        snprintf(p, sizeof(p), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_power", sdir);
        CHECK(chmod(p, 0444) == 0, "T3b make flash_power 0444");
        sc = 0;
        jbuf[0] = '\0';
        CHECK(raw_ipc_call(sock, DIJUN_OP_WRITE_CONF,
                           "torch_level.conf\ntorch_gear=2\ntorch_ma=160\nmax_ma=500\n",
                           &sc, jbuf, sizeof(jbuf)) == 0 && sc == -EACCES &&
              strstr(jbuf, "camera_host") != NULL,
              "T3b unwritable xrisp_flash returns -EACCES with camera_host hint");
        CHECK(chmod(p, 0644) == 0, "T3b restore flash_power 0644");
    }

    dijun_ctrl_server_stop(srv);
    pthread_join(th, NULL);
    dijun_ctrl_server_destroy(srv);
    (void)unlink(sock);
    (void)umask(old_um);
    printf("[PASS] T3 init cfg DAC + 0666 torch lock + E2E UIExtension torch/audio/NLP\n");
}

typedef struct {
    const char *sock;
    int         tid;
} stress_arg_t;

static void *stress_worker_fn(void *arg) {
    const stress_arg_t *sa = (const stress_arg_t *)arg;
    for (int i = 0; i < 16; ++i) {
        int32_t sc = 0;
        char jbuf[1024];
        if ((i + sa->tid) % 3 == 0) {
            uint32_t g = (uint32_t)((i + sa->tid) % 6);
            static const uint32_t ma_tab[6] = { 0U, 80U, 160U, 260U, 380U, 500U };
            char req[128];
            snprintf(req, sizeof(req), "torch_level.conf\ntorch_gear=%u\ntorch_ma=%u\nmax_ma=500\n",
                     g, ma_tab[g]);
            int rc = raw_ipc_call(sa->sock, DIJUN_OP_WRITE_CONF, req, &sc, jbuf, sizeof(jbuf));
            CHECK(rc == 0 && sc == 0, "T4 concurrent torch write OK");
        } else if ((i + sa->tid) % 3 == 1) {
            int rc = raw_ipc_call(sa->sock, DIJUN_OP_WRITE_CONF,
                                  "audio_effects.conf\ndual_spk_vocal_200=0\nspatial_audio_on=1\nusb_dac_bitperfect=1\n",
                                  &sc, jbuf, sizeof(jbuf));
            CHECK(rc == 0 && sc == 0, "T4 concurrent audio write OK");
        } else {
            int rc = raw_ipc_call(sa->sock, DIJUN_OP_GET_STATE, NULL, &sc, jbuf, sizeof(jbuf));
            CHECK(rc == 0 && sc == 0, "T4 concurrent GET_STATE OK");
        }
    }
    return NULL;
}

static void test_t4_concurrent_stress(const char *base_dir) {
    char proc_r[256], vdir[256], sdir[256], sock[108], lock_p[320];
    snprintf(proc_r, sizeof(proc_r), "%s/proc4", base_dir);
    snprintf(vdir, sizeof(vdir), "%s/v4", base_dir);
    snprintf(sdir, sizeof(sdir), "%s/sys4", base_dir);
    snprintf(sock, sizeof(sock), "%s/c4.sock", base_dir);
    snprintf(lock_p, sizeof(lock_p), "%s/dijun_torch4.lock", base_dir);
    CHECK(mkdir_p(proc_r) == 0 && mkdir_p(vdir) == 0 && mkdir_p(sdir) == 0, "T4 mkdirs");
    setup_mock_xrisp_flash(sdir);

    char cmd_uiext[320];
    memset(cmd_uiext, 0, sizeof(cmd_uiext));
    memcpy(cmd_uiext, "com.dijun.control:sys/commonUI:1", 32U);
    create_mock_proc_raw(proc_r, 27999, 20001U, 20001U, cmd_uiext, sizeof(cmd_uiext), 88001ULL);

    mock_peer_t peer = { 27999, 20001U, 20001U, "o:r:system_basic_hap:s0:x85,x256" };
    int lfd = dijun_ctrl_bind_unix_socket(sock, 0660);
    CHECK(lfd >= 0, "T4 bind sock");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sdir);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s", lock_p);
    snprintf(cfg.policy.proc_root, sizeof(cfg.policy.proc_root), "%s", proc_r);
    cfg.policy.allow_root_uid = 0;
    cfg.policy.allow_ohos_app_uid_range = 1;
    cfg.policy.require_peersec = 1;
    cfg.policy.peer_cred_fn = mock_ctrl_cred_cb;
    cfg.policy.peer_cred_ctx = &peer;
    cfg.policy.peer_sec_fn = mock_ctrl_sec_cb;
    cfg.policy.peer_sec_ctx = &peer;
    cfg.idle_timeout_ms = 10000U;
    cfg.max_workers = 8U;

    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    pthread_t srv_th = (pthread_t)0;
    CHECK(srv != NULL && pthread_create(&srv_th, NULL, srv_thread_fn, srv) == 0, "T4 start srv");

    pthread_t workers[8];
    stress_arg_t args[8];
    for (int i = 0; i < 8; ++i) {
        args[i].sock = sock;
        args[i].tid = i;
        CHECK(pthread_create(&workers[i], NULL, stress_worker_fn, &args[i]) == 0, "T4 spawn worker");
    }
    for (int i = 0; i < 8; ++i) {
        pthread_join(workers[i], NULL);
    }

    dijun_ctrl_server_stop(srv);
    pthread_join(srv_th, NULL);
    dijun_ctrl_server_destroy(srv);
    (void)unlink(sock);
    printf("[PASS] T4 8-thread concurrent UIExtension auth + torch/audio stress\n");
}

int main(void) {
    int fd0 = count_open_fds();
    const char *tmp_root = getenv("R3P2_A_TMPDIR");
    if (!tmp_root || !tmp_root[0]) tmp_root = "/tmp";
    char base[192];
    snprintf(base, sizeof(base), "%s/r3p2a_ctrl_%ld", tmp_root, (long)getpid());
    rm_tree(base);
    CHECK(mkdir_p(base) == 0, "mkdir base");

    test_t1_t2_peer_auth_allow_and_spoof(base);
    test_t3_cfg_dac_lock_and_e2e_uiext_torch(base);
    test_t4_concurrent_stress(base);

    rm_tree(base);
    int fd1 = count_open_fds();
    CHECK(fd0 >= 0 && fd1 == fd0, "global fd_delta == 0");

    printf("test_r3p2_a_ctrl_agent_auth_torch: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1);
    return (g_fail == 0) ? 0 : 1;
}
