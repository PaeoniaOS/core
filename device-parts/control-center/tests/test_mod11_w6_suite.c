/* SPDX-License-Identifier: Apache-2.0
 * test_mod11_w6_suite.c - 3-Mode Adversarial Verification Suite for MOD11-W6 (#11.1):
 *   Suite A: URI %XX percent-decoding, double-prefix dedupe & double-encoding traversal fuzz
 *   Suite B: dijun_ctrl_agent SO_PEERCRED + /proc/<pid> + SO_PEERSEC auth,
 *            dual-socket split vs read-only dijun_log_agent, server-side HW safety clamps,
 *            symlink escape rejection, DJBC misc+0x1000 isolation, idle exit & 8-thread stress
 *   Suite C: Route 5 streaming 4 GiB APK v3 engine (real binary AXML + real APK v3 sig block),
 *            >2.1 GiB sparse streaming pre-inspect, lease acquire/release & pm-install failure rollback,
 *            HB-3 32-bit rejection, crafted overflow/ZipSlip rejection
 *   Suite D: Unified single-consumer dijun_rekernel_unfreeze multi-root (/dev/frz + /sys/fs/cgroup),
 *            OHOS native + AnCo thaw + AnCo lease, non-frozen skip, PID mismatch skip,
 *            symlink & non-cgroup strict-magic rejection, live pipe loop + fd_delta == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "control_bridge.h"
#include "dijun_boot_ctrl.h"
#include "dijun_ctrl_agent.h"
#include "dijun_log_agent_server.h"
#include "dijun_rekernel_unfreeze.h"
#include "pkg_direct_core.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); } \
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
    return cnt - 1;
}

static int mkdir_p_t(const char *path) {
    char tmp[512];
    size_t n = strlen(path);
    if (n == 0U || n >= sizeof(tmp)) return -1;
    memcpy(tmp, path, n + 1U);
    for (size_t i = 1U; i < n; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int write_text_t(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(s);
    ssize_t w = write(fd, s, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -1;
}

static int read_text_t(const char *path, char *out, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t r = read(fd, out, cap - 1U);
    close(fd);
    if (r < 0) return -1;
    out[r] = '\0';
    return 0;
}

/* ==================== SUITE A: URI Percent-Decode & Traversal Fuzz ==================== */
static void test_suite_a_uri_sanitize(void) {
    char out[1024];

    /* A1: HarmonyOS File Manager double-prefix dedupe + UTF-8 Chinese + space %20 */
    CHECK(ctrl_bridge_sanitize_uri(
              "file://docs/storage/Users/currentUser/Download/%E6%B5%8B%E8%AF%95%20App.apk",
              out, sizeof(out)) == 0 &&
          strcmp(out, "/storage/Users/currentUser/Download/\xE6\xB5\x8B\xE8\xAF\x95 App.apk") == 0,
          "A1 file://docs double-prefix dedupe + UTF-8 Chinese + %20 space");

    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/foo%20bar.hap", out, sizeof(out)) == 0 &&
          strcmp(out, "/storage/Users/currentUser/Download/foo bar.hap") == 0,
          "A1 relative file://docs URI");

    CHECK(ctrl_bridge_sanitize_uri("file://docs//storage/Users/currentUser/Download/x.hsp",
                                   out, sizeof(out)) == 0 &&
          strcmp(out, "/storage/Users/currentUser/Download/x.hsp") == 0,
          "A1 file://docs// leading-slash dedupe");

    CHECK(ctrl_bridge_sanitize_uri(
              "file://media/storage/media/100/local/files/Download/multi.app",
              out, sizeof(out)) == 0 &&
          strcmp(out, "/storage/media/100/local/files/Download/multi.app") == 0,
          "A1 file://media double-prefix dedupe");

    CHECK(ctrl_bridge_sanitize_uri(
              "file://com.huawei.hmos.browser/data/storage/el2/base/haps/entry/files/Download/b.HAP",
              out, sizeof(out)) == 0 &&
          strcmp(out, "/data/storage/el2/base/haps/entry/files/Download/b.HAP") == 0,
          "A1 browser authority URI + case-insensitive extension");

    CHECK(ctrl_bridge_sanitize_uri("file:///storage/Users/currentUser/Download/100%25%20off.apk",
                                   out, sizeof(out)) == 0 &&
          strcmp(out, "/storage/Users/currentUser/Download/100% off.apk") == 0,
          "A1 triple-slash URI with literal %25");

    /* A2: Adversarial traversal, double/triple encoding, NUL, query/fragment, shell metachars */
    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/%2e%2e/etc/passwd.hap", out, sizeof(out)) == -EACCES,
          "A2 single-encoded %2e%2e traversal rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/%252e%252e/etc/passwd.hap", out, sizeof(out)) == -EACCES,
          "A2 double-encoded %252e%252e traversal rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/%25252e%25252e/etc/passwd.hap", out, sizeof(out)) == -EACCES,
          "A2 triple-encoded %25252e%25252e traversal rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/a%2f..%2fb.apk", out, sizeof(out)) == -EACCES,
          "A2 encoded slash traversal %2f..%2f rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/a%5c..%5cb.apk", out, sizeof(out)) == -EACCES,
          "A2 encoded backslash %5c rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/evil.sh%00.hap", out, sizeof(out)) == -EINVAL,
          "A2 encoded NUL %00 truncation rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/bad%2.hap", out, sizeof(out)) == -EINVAL,
          "A2 malformed short %2 rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/bad%ZZ.hap", out, sizeof(out)) == -EINVAL,
          "A2 malformed non-hex %ZZ rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/evil.sh#.hap", out, sizeof(out)) == -EINVAL,
          "A2 fragment extension spoofing rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/evil.sh?x=.hap", out, sizeof(out)) == -EINVAL,
          "A2 query extension spoofing rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/evil%3bid.apk", out, sizeof(out)) == -EINVAL,
          "A2 percent-encoded semicolon %3b rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/evil%0aid.apk", out, sizeof(out)) == -EINVAL,
          "A2 percent-encoded newline %0a rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://com.browser//etc/passwd.hap", out, sizeof(out)) == -EACCES,
          "A2 authority double-slash rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://bad:authority/storage/x.hap", out, sizeof(out)) == -EINVAL,
          "A2 malformed URI authority with colon rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://../etc/passwd.hap", out, sizeof(out)) == -EACCES,
          "A2 dotdot URI authority rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://evil%2fdocs/storage/Users/currentUser/Download/a.hap", out, sizeof(out)) == -EACCES,
          "A2 encoded slash %2f in URI authority rejected BEFORE decode");
    CHECK(ctrl_bridge_sanitize_uri("file://a..b/storage/Users/currentUser/Download/a.hap", out, sizeof(out)) == -EACCES,
          "A2 embedded dotdot in URI authority rejected");
    CHECK(ctrl_bridge_sanitize_uri("/data/local/tmp/%2e%2e/etc/passwd.apk", out, sizeof(out)) == -EACCES,
          "A2 raw path encoded %2e%2e rejected");
    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/script.sh", out, sizeof(out)) == -EINVAL,
          "A2 non-package extension rejected");

    /* A3: Overlong URI MUST fail with -ENAMETOOLONG (never silently truncate onto .hap!) */
    char tiny[48];
    CHECK(ctrl_bridge_sanitize_uri("file://docs/Download/very_long_package_name_exceeding_48_bytes.hap",
                                   tiny, sizeof(tiny)) == -ENAMETOOLONG,
          "A3 overlong URI returns -ENAMETOOLONG without silent truncation");
}

/* ==================== SUITE B: dijun_ctrl_agent Auth, Opcodes & Isolation ==================== */
typedef struct {
    dijun_ctrl_peer_cred_t cred;
    char                   peersec[128];
    int                    peersec_rc;
    int                    flip_stat_on_second_cred;
    char                   flip_stat_path[384];
    int                    flip_cred_on_second_call;
    int                    cred_calls;
} mock_ctrl_auth_t;

static int mock_ctrl_cred_cb(int fd, dijun_ctrl_peer_cred_t *out, void *ctx) {
    (void)fd;
    mock_ctrl_auth_t *m = (mock_ctrl_auth_t *)ctx;
    m->cred_calls++;
    *out = m->cred;
    if (m->flip_cred_on_second_call && m->cred_calls == 2) {
        /* Simulate mid-flight peer credential mismatch / PID reuse race */
        out->pid += 1;
    }
    return 0;
}

static int mock_ctrl_sec_cb(int fd, char *out, size_t cap, void *ctx) {
    (void)fd;
    mock_ctrl_auth_t *m = (mock_ctrl_auth_t *)ctx;
    if (m->peersec_rc != 0) return m->peersec_rc;
    snprintf(out, cap, "%s", m->peersec);
    if (m->flip_stat_on_second_cred && m->flip_stat_path[0]) {
        /* Mutate /proc/<pid>/stat starttime mid-verification to simulate PID reuse race! */
        (void)write_text_t(m->flip_stat_path,
                           "4301 (com.dijun.ctrl) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 777777 0 0\n");
    }
    return 0;
}

static void create_mock_proc_entry(const char *mproc, pid_t pid,
                                   uid_t ruid, uid_t euid, gid_t gid,
                                   const char *cmdline, size_t cmdline_len,
                                   uint64_t starttime) {
    char pdir[384], pfile[420], buf[512];
    snprintf(pdir, sizeof(pdir), "%s/%ld", mproc, (long)pid);
    (void)mkdir_p_t(pdir);

    snprintf(pfile, sizeof(pfile), "%s/stat", pdir);
    snprintf(buf, sizeof(buf),
             "%ld (com.dijun.ctrl) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 %llu 0 0\n",
             (long)pid, (unsigned long long)starttime);
    (void)write_text_t(pfile, buf);

    snprintf(pfile, sizeof(pfile), "%s/status", pdir);
    snprintf(buf, sizeof(buf),
             "Name:\tcom.dijun.ctrl\nUid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n",
             (unsigned)ruid, (unsigned)euid, (unsigned)ruid, (unsigned)euid,
             (unsigned)gid, (unsigned)gid, (unsigned)gid, (unsigned)gid);
    (void)write_text_t(pfile, buf);

    snprintf(pfile, sizeof(pfile), "%s/cmdline", pdir);
    int fd = open(pfile, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        if (cmdline_len > 0U) {
            ssize_t w = write(fd, cmdline, cmdline_len);
            (void)w;
        }
        close(fd);
    }
}

typedef struct {
    int  calls;
    char last_path[512];
} mock_install_hook_ctx_t;

static int mock_ctrl_install_hook(const char *resolved_path, char *msg_out, size_t msg_cap, void *ctx) {
    mock_install_hook_ctx_t *mc = (mock_install_hook_ctx_t *)ctx;
    mc->calls++;
    snprintf(mc->last_path, sizeof(mc->last_path), "%s", resolved_path);
    snprintf(msg_out, msg_cap, "INSTALL_OK mock_verified path=%s", resolved_path);
    return 0;
}

static void *ctrl_srv_thread_fn(void *arg) {
    (void)dijun_ctrl_server_run((dijun_ctrl_server_t *)arg);
    return NULL;
}

static void *log_srv_thread_fn(void *arg) {
    (void)dijun_agent_server_run((dijun_agent_server_t *)arg);
    return NULL;
}

static int raw_ctrl_ipc_send(const char *sock_path, uint16_t opcode,
                             const char *payload, int32_t *out_status,
                             char *resp_out, size_t resp_cap) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    uint32_t plen = payload ? (uint32_t)strlen(payload) : 0U;
    int rc = dijun_ipc_send_frame(fd, opcode, 0U, 0, payload, plen);
    if (rc == 0) {
        dijun_ipc_hdr_t rh;
        rc = dijun_ipc_recv_frame(fd, &rh, (uint8_t *)resp_out, (uint32_t)(resp_cap - 1U));
        if (rc == 0) {
            resp_out[rh.payload_len] = '\0';
            if (out_status) *out_status = rh.status;
        }
    }
    close(fd);
    return rc;
}

typedef struct {
    int tid;
    int ok_cnt;
    int fail_cnt;
} ctrl_stress_arg_t;

static void *ctrl_stress_client_fn(void *arg) {
    ctrl_stress_arg_t *sa = (ctrl_stress_arg_t *)arg;
    char jbuf[1024];
    for (int i = 0; i < 6; ++i) {
        int rc = 0;
        if ((sa->tid + i) % 3 == 0) {
            rc = ctrl_bridge_ctrl_ping(jbuf, sizeof(jbuf));
            if (rc == 0 && strstr(jbuf, "\"dijun_ctrl_agent\"") != NULL) sa->ok_cnt++;
            else sa->fail_cnt++;
        } else if ((sa->tid + i) % 3 == 1) {
            rc = ctrl_bridge_fetch_state_via_ipc(jbuf, sizeof(jbuf));
            if (rc == 0 && strstr(jbuf, "\"sovereignRetired\":true") != NULL) sa->ok_cnt++;
            else sa->fail_cnt++;
        } else {
            rc = ctrl_bridge_set_group2_charging(80, 1, 1, 90, 1, 0);
            if (rc == 0) sa->ok_cnt++;
            else sa->fail_cnt++;
        }
    }
    return NULL;
}

static void test_suite_b_ctrl_agent(const char *base_tmp) {
    int fd_before = count_open_fds();
    char mproc[320];
    snprintf(mproc, sizeof(mproc), "%s/ctrl_proc", base_tmp);
    (void)mkdir_p_t(mproc);

    const char *valid_cmd = "com.dijun.control";
    const char *ext_cmd   = "com.dijun.control:SettingsMenuExtAbility";
    const char *evil_cmd  = "com.dijun.control.evil";
    const char extra_argv[] = "com.dijun.control\0--evil";

    create_mock_proc_entry(mproc, 4301, 20010042U, 20010042U, 20010042U, valid_cmd, strlen(valid_cmd) + 1U, 555001ULL);
    create_mock_proc_entry(mproc, 4302, 20017U, 20017U, 20017U, valid_cmd, strlen(valid_cmd) + 1U, 555002ULL);
    create_mock_proc_entry(mproc, 4303, 20020042U, 20020042U, 20020042U, ext_cmd, strlen(ext_cmd) + 1U, 555003ULL);
    create_mock_proc_entry(mproc, 4304, 20010043U, 20010043U, 20010043U, evil_cmd, strlen(evil_cmd) + 1U, 555004ULL);
    create_mock_proc_entry(mproc, 4305, 20010042U, 20010099U, 20010042U, valid_cmd, strlen(valid_cmd) + 1U, 555005ULL);
    create_mock_proc_entry(mproc, 4306, 20010042U, 20010042U, 20010042U, extra_argv, sizeof(extra_argv), 555006ULL);
    create_mock_proc_entry(mproc, 4307, 2000U, 2000U, 2000U, valid_cmd, strlen(valid_cmd) + 1U, 555007ULL);
    create_mock_proc_entry(mproc, 4308, 1000U, 1000U, 1000U, valid_cmd, strlen(valid_cmd) + 1U, 555008ULL);

    char sym_pid[384], real_pid[384];
    snprintf(real_pid, sizeof(real_pid), "%s/4301", mproc);
    snprintf(sym_pid, sizeof(sym_pid), "%s/4399", mproc);
    (void)symlink(real_pid, sym_pid);

    /* Oversized >=255B cmdline with trailing evil arg past buffer boundary */
    char long_cmd[300];
    memset(long_cmd, 0, sizeof(long_cmd));
    memcpy(long_cmd, valid_cmd, strlen(valid_cmd));
    memcpy(long_cmd + 260, "--hidden", 8U);
    create_mock_proc_entry(mproc, 4309, 20010042U, 20010042U, 20010042U, long_cmd, sizeof(long_cmd), 555009ULL);

    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0, "B1 socketpair ok");

    mock_ctrl_auth_t ma;
    memset(&ma, 0, sizeof(ma));
    dijun_ctrl_peer_policy_t pol;
    dijun_ctrl_policy_defaults(&pol);
    snprintf(pol.proc_root, sizeof(pol.proc_root), "%s", mproc);
    pol.require_peersec = 1;
    pol.peer_cred_fn = mock_ctrl_cred_cb;
    pol.peer_cred_ctx = &ma;
    pol.peer_sec_fn = mock_ctrl_sec_cb;
    pol.peer_sec_ctx = &ma;

    dijun_ctrl_peer_cred_t outc;
    char reason[128];

    /* B1: Positive peer checks */
    ma.cred = (dijun_ctrl_peer_cred_t){ 4301, 20010042U, 20010042U };
    snprintf(ma.peersec, sizeof(ma.peersec), "u:r:system_basic_hap:s0");
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
          "B1 valid com.dijun.control + system_basic_hap SO_PEERSEC authorized");

    snprintf(ma.peersec, sizeof(ma.peersec), "u:r:dijun_control_hap:s0:c100,c200");
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
          "B1 valid dijun_control_hap + MLS SO_PEERSEC authorized");

    ma.cred = (dijun_ctrl_peer_cred_t){ 4302, 20017U, 20017U };
    snprintf(ma.peersec, sizeof(ma.peersec), "u:r:system_basic_hap:s0");
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
          "B1 user-0 singleton system app UID 20017 authorized");

    ma.cred = (dijun_ctrl_peer_cred_t){ 4303, 20020042U, 20020042U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
          "B1 Stage extension com.dijun.control:SettingsMenuExtAbility authorized");

    /* B2: Adversarial auth rejections */
    ma.cred = (dijun_ctrl_peer_cred_t){ 4301, 20010042U, 20010042U };
    snprintf(ma.peersec, sizeof(ma.peersec), "u:r:normal_hap:s0");
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "B2 normal_hap SO_PEERSEC rejected -EACCES");

    snprintf(ma.peersec, sizeof(ma.peersec), "u:r:system_basic_hap_evil:s0");
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "B2 spoofed SO_PEERSEC suffix rejected -EACCES");

    ma.peersec_rc = -ENOPROTOOPT;
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "B2 missing SO_PEERSEC fails closed -EACCES when required");
    ma.peersec_rc = 0;
    snprintf(ma.peersec, sizeof(ma.peersec), "u:r:system_basic_hap:s0");

    ma.cred = (dijun_ctrl_peer_cred_t){ 4304, 20010043U, 20010043U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "B2 spoofed sibling cmdline com.dijun.control.evil rejected");

    ma.cred = (dijun_ctrl_peer_cred_t){ 4305, 20010042U, 20010042U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "B2 status euid mismatch (setuid/PID reuse) rejected");

    ma.cred = (dijun_ctrl_peer_cred_t){ 4306, 20010042U, 20010042U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "B2 cmdline extra argv[1] injection rejected");

    ma.cred = (dijun_ctrl_peer_cred_t){ 4307, 2000U, 2000U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "B2 shell UID 2000 rejected");

    ma.cred = (dijun_ctrl_peer_cred_t){ 4308, 1000U, 1000U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "B2 system UID 1000 rejected");

    ma.cred = (dijun_ctrl_peer_cred_t){ 4399, 20010042U, 20010042U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "B2 symlink /proc/<pid> rejected");

    ma.cred = (dijun_ctrl_peer_cred_t){ 4309, 20010042U, 20010042U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "B2 oversized >=255B cmdline rejected -EACCES");

    /* Mid-flight SO_PEERCRED change (PID reuse race between c1 and c2) MUST reject -EACCES */
    ma.cred = (dijun_ctrl_peer_cred_t){ 4301, 20010042U, 20010042U };
    ma.cred_calls = 0;
    ma.flip_cred_on_second_call = 1;
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES &&
          strstr(reason, "peercred_changed") != NULL,
          "B2 mid-flight SO_PEERCRED race rejected (peercred_changed)");
    ma.flip_cred_on_second_call = 0;

    close(sv[0]);
    close(sv[1]);

    /* B3: Live dual-socket split (dijun_log_agent RO + dijun_ctrl_agent RW) */
    char vdir[320], ddir[320], pkg_dir[320], misc_p[320], log_sock[108], ctrl_sock[108];
    snprintf(vdir, sizeof(vdir), "%s/ctrl_vendor", base_tmp);
    snprintf(ddir, sizeof(ddir), "%s/ctrl_defaults", base_tmp);
    snprintf(pkg_dir, sizeof(pkg_dir), "%s/ctrl_pkgs", base_tmp);
    snprintf(misc_p, sizeof(misc_p), "%s/ctrl_misc.img", base_tmp);
    snprintf(log_sock, sizeof(log_sock), "%s/b3_log.sock", base_tmp);
    snprintf(ctrl_sock, sizeof(ctrl_sock), "%s/b3_ctrl.sock", base_tmp);
    (void)mkdir_p_t(vdir);
    (void)mkdir_p_t(ddir);
    (void)mkdir_p_t(pkg_dir);

    /* Seed default fp_mode.conf.default for wipe-resilience GET_STATE test */
    char def_fp[384];
    snprintf(def_fp, sizeof(def_fp), "%s/fp_mode.conf.default", ddir);
    (void)write_text_t(def_fp, "blind_unlock=1\nlow_bat_cutoff_pct=18\n");

    /* Create 8 KiB mock misc image with sentinel BCB at 0x0000 and BCAB at 0x0800 */
    {
        uint8_t mbuf[8192];
        memset(mbuf, 0, sizeof(mbuf));
        memcpy(mbuf, "SENTINEL_BCB_DO_NOT_TOUCH", 25U);
        memcpy(mbuf + 0x0800, "SENTINEL_BCAB_KEEP", 18U);
        int mfd = open(misc_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (mfd >= 0) {
            ssize_t w = write(mfd, mbuf, sizeof(mbuf));
            (void)w;
            close(mfd);
        }
    }

    char valid_pkg[384], sym_pkg[384], outside_pkg[384];
    snprintf(valid_pkg, sizeof(valid_pkg), "%s/good_app.hap", pkg_dir);
    snprintf(sym_pkg, sizeof(sym_pkg), "%s/link_app.hap", pkg_dir);
    snprintf(outside_pkg, sizeof(outside_pkg), "%s/outside.hap", base_tmp);
    (void)write_text_t(valid_pkg, "PK\x03\x04MOCK_VALID_HAP_PAYLOAD_0123456789");
    (void)write_text_t(outside_pkg, "PK\x03\x04OUTSIDE_FORBIDDEN_PAYLOAD_0123456");
    (void)symlink(outside_pkg, sym_pkg);

    int lfd_log = dijun_agent_bind_unix_socket(log_sock, 0660);
    int lfd_ctrl = dijun_ctrl_bind_unix_socket(ctrl_sock, 0660);
    CHECK(lfd_log >= 0 && lfd_ctrl >= 0, "B3 both log & ctrl sockets bound");

    dijun_agent_cfg_t lcfg;
    dijun_agent_cfg_defaults(&lcfg);
    lcfg.policy.has_explicit_uid = 1;
    lcfg.policy.explicit_uid = geteuid();
    lcfg.policy.require_cmdline_for_explicit = 0;
    lcfg.idle_timeout_ms = 5000U;
    dijun_agent_server_t *lsrv = dijun_agent_server_create(&lcfg, lfd_log, 1);

    mock_install_hook_ctx_t ihook = { 0, "" };
    dijun_ctrl_cfg_t ccfg;
    dijun_ctrl_cfg_defaults(&ccfg);
    snprintf(ccfg.vendor_dir, sizeof(ccfg.vendor_dir), "%s", vdir);
    snprintf(ccfg.default_conf_dir, sizeof(ccfg.default_conf_dir), "%s", ddir);
    snprintf(ccfg.misc_path, sizeof(ccfg.misc_path), "%s", misc_p);
    snprintf(ccfg.pkg_allowed_root, sizeof(ccfg.pkg_allowed_root), "%s", pkg_dir);
    ccfg.policy.has_explicit_uid = 1;
    ccfg.policy.explicit_uid = geteuid();
    ccfg.policy.require_cmdline_for_explicit = 0;
    ccfg.policy.require_peersec = 0; /* host Linux has no SELinux LSM; peersec unit-tested in B1/B2 */
    ccfg.idle_timeout_ms = 10000U;
    ccfg.max_workers = 8U;
    ccfg.install_hook = mock_ctrl_install_hook;
    ccfg.install_hook_ctx = &ihook;
    dijun_ctrl_server_t *csrv = dijun_ctrl_server_create(&ccfg, lfd_ctrl, 1);

    pthread_t th_log, th_ctrl;
    CHECK(pthread_create(&th_log, NULL, log_srv_thread_fn, lsrv) == 0, "B3 log server started");
    CHECK(pthread_create(&th_ctrl, NULL, ctrl_srv_thread_fn, csrv) == 0, "B3 ctrl server started");

    ctrl_bridge_set_paths(vdir, misc_p, "/nonexistent_sys");
    ctrl_bridge_set_log_socket_path(log_sock);
    ctrl_bridge_set_ctrl_socket_path(ctrl_sock);

    char jbuf[2048];
    CHECK(ctrl_bridge_log_ping(jbuf, sizeof(jbuf)) == 0 && strstr(jbuf, "\"readOnly\":true") != NULL,
          "B3 log_ping routed to read-only log_agent");
    CHECK(ctrl_bridge_ctrl_ping(jbuf, sizeof(jbuf)) == 0 && strstr(jbuf, "\"sovereignRetired\":true") != NULL,
          "B3 ctrl_ping routed to privileged ctrl_agent");
    CHECK(ctrl_bridge_fetch_state_via_ipc(jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"fpLowBatCutoffPct\":18") != NULL,
          "B3 GET_STATE falls back to .conf.default when /data/vendor/dijun empty");

    /* Write retired sovereign_daemon configs via control_bridge -> dijun_ctrl_agent */
    CHECK(ctrl_bridge_set_group2_charging(80, 1, 1, 90, 1, 0) == 0,
          "B3 WRITE_CONF charging_policy.conf (bypass_80) succeeded via ctrl_agent");
    CHECK(ctrl_bridge_set_group4_sec_purity_comms(0, 1, 0x2AU, 1, 1, 0, 1, 0) == 0,
          "B3 WRITE_CONF fp_mode.conf + privacy_state.conf succeeded via ctrl_agent");

    char fp_chk[256] = "", chg_chk[256] = "";
    char fp_path[384], chg_path[384];
    snprintf(fp_path, sizeof(fp_path), "%s/fp_mode.conf", vdir);
    snprintf(chg_path, sizeof(chg_path), "%s/charging_policy.conf", vdir);
    CHECK(read_text_t(fp_path, fp_chk, sizeof(fp_chk)) == 0 && strstr(fp_chk, "blind_unlock=0") != NULL,
          "B3 fp_mode.conf atomically written");
    CHECK(read_text_t(chg_path, chg_chk, sizeof(chg_chk)) == 0 && strstr(chg_chk, "bypass_80_enabled=1") != NULL,
          "B3 charging_policy.conf atomically written");

    /* ARM_REBOOT writes ONLY misc + 0x1000 DJBC without touching BCB/BCAB */
    char rerr[192] = "";
    CHECK(ctrl_bridge_arm_reboot_target(DJBC_MODE_RECOVERY, "", rerr, sizeof(rerr)) == 0,
          "B3 ARM_REBOOT(RECOVERY) succeeded via ctrl_agent");
    {
        uint8_t verify_m[8192];
        int mfd = open(misc_p, O_RDONLY | O_CLOEXEC);
        CHECK(mfd >= 0 && read(mfd, verify_m, sizeof(verify_m)) == (ssize_t)sizeof(verify_m), "B3 misc readable");
        if (mfd >= 0) close(mfd);
        CHECK(memcmp(verify_m, "SENTINEL_BCB_DO_NOT_TOUCH", 25U) == 0, "B3 misc BCB 0x0000 untouched");
        CHECK(memcmp(verify_m + 0x0800, "SENTINEL_BCAB_KEEP", 18U) == 0, "B3 misc BCAB 0x0800 untouched");
        djbc_block_t blk;
        CHECK(djbc_peek_oneshot(misc_p, &blk) == 1 && blk.target_mode == DJBC_MODE_RECOVERY,
              "B3 DJBC at misc+0x1000 valid CRC");
    }

    /* Package direct install via ctrl_agent */
    char imsg[256] = "";
    CHECK(ctrl_bridge_dispatch_package_install(valid_pkg, imsg, sizeof(imsg)) == 0 &&
          ihook.calls == 1 && strstr(imsg, "INSTALL_OK") != NULL,
          "B3 INSTALL_PKG routed through ctrl_agent + resolved realpath");
    CHECK(ctrl_bridge_dispatch_package_install(sym_pkg, imsg, sizeof(imsg)) == -ELOOP,
          "B3 symlink package rejected -ELOOP by ctrl_agent");
    CHECK(ctrl_bridge_dispatch_package_install(outside_pkg, imsg, sizeof(imsg)) == -EACCES,
          "B3 out-of-root package rejected -EACCES by ctrl_agent");

    /* Server-side HW safety clamp & separation-of-duties checks */
    int32_t st_code = 0;
    CHECK(raw_ctrl_ipc_send(ctrl_sock, DIJUN_OP_WRITE_CONF, "haptics_cs40l26.conf\ntap_pct=99\n",
                            &st_code, jbuf, sizeof(jbuf)) == 0 && st_code == -ERANGE,
          "B3 server rejects haptics tap_pct=99 > 64% clamp (-ERANGE)");
    CHECK(raw_ctrl_ipc_send(ctrl_sock, DIJUN_OP_WRITE_CONF, "torch_level.conf\ntorch_ma=800\n",
                            &st_code, jbuf, sizeof(jbuf)) == 0 && st_code == -ERANGE,
          "B3 server rejects torch_ma=800 > 500mA clamp (-ERANGE)");
    CHECK(raw_ctrl_ipc_send(ctrl_sock, DIJUN_OP_WRITE_CONF, "torch_level.conf\ntorch_ma=100\ntorch_ma=9999\n",
                            &st_code, jbuf, sizeof(jbuf)) == 0 && st_code == -EINVAL,
          "B3 server rejects duplicate-key torch_ma bypass (-EINVAL)");
    CHECK(raw_ctrl_ipc_send(ctrl_sock, DIJUN_OP_WRITE_CONF, "haptics_cs40l26.conf\ntap_pct=50\ntap_pct=100\n",
                            &st_code, jbuf, sizeof(jbuf)) == 0 && st_code == -EINVAL,
          "B3 server rejects duplicate-key haptics tap_pct bypass (-EINVAL)");
    CHECK(raw_ctrl_ipc_send(ctrl_sock, DIJUN_OP_WRITE_CONF,
                            "charging_policy.conf\nreverse_10w_enabled=0\nbypass_80_enabled=1\nreverse_10w_enabled=1\n",
                            &st_code, jbuf, sizeof(jbuf)) == 0 && st_code == -EINVAL,
          "B3 server rejects duplicate-key reverse_10w+bypass_80 bypass (-EINVAL)");
    CHECK(raw_ctrl_ipc_send(ctrl_sock, DIJUN_OP_WRITE_CONF,
                            "charge_policy.cfg\ncap_pct=10\nauto_bypass=1\npower_tier=999\nrevchg=1\n",
                            &st_code, jbuf, sizeof(jbuf)) == 0 && st_code < 0,
          "B3 server rejects unsafe charge_policy.cfg hardware params");
    CHECK(raw_ctrl_ipc_send(ctrl_sock, DIJUN_OP_WRITE_CONF,
                            "charge_policy.cfg\ncap_pct=80\nauto_bypass=1\npower_tier=90\nrevchg=0\n",
                            &st_code, jbuf, sizeof(jbuf)) == 0 && st_code == 0,
          "B3 server accepts valid clamped charge_policy.cfg");
    CHECK(raw_ctrl_ipc_send(ctrl_sock, DIJUN_OP_WRITE_CONF,
                            "charging_policy.conf\ncharge_limit_pct=80\nbypass_80_enabled=1\nreverse_10w_enabled=1\n",
                            &st_code, jbuf, sizeof(jbuf)) == 0 && st_code == -EINVAL,
          "B3 server rejects reverse_10w + bypass_80 conflict (-EINVAL)");
    CHECK(raw_ctrl_ipc_send(ctrl_sock, DIJUN_OP_WRITE_CONF, "passwd\nroot::0:0::\n",
                            &st_code, jbuf, sizeof(jbuf)) == 0 && st_code == -EACCES,
          "B3 server rejects non-allowlisted config filename (-EACCES)");
    CHECK(raw_ctrl_ipc_send(ctrl_sock, DIJUN_OP_EXPORT_LOGS, "minimal",
                            &st_code, jbuf, sizeof(jbuf)) == 0 && st_code == -ENOTSUP,
          "B3 ctrl_agent rejects log export opcode (-ENOTSUP)");
    CHECK(raw_ctrl_ipc_send(log_sock, DIJUN_OP_WRITE_CONF, "fp_mode.conf\nblind_unlock=1\n",
                            &st_code, jbuf, sizeof(jbuf)) == 0 && st_code == -ENOTSUP,
          "B3 read-only log_agent still rejects WRITE_CONF (-ENOTSUP)");

    /* B4: 8-thread concurrent stress */
    pthread_t cths[8];
    ctrl_stress_arg_t sargs[8];
    for (int i = 0; i < 8; ++i) {
        sargs[i].tid = i;
        sargs[i].ok_cnt = 0;
        sargs[i].fail_cnt = 0;
        CHECK(pthread_create(&cths[i], NULL, ctrl_stress_client_fn, &sargs[i]) == 0, "B4 spawn");
    }
    int tot_ok = 0, tot_fail = 0;
    for (int i = 0; i < 8; ++i) {
        pthread_join(cths[i], NULL);
        tot_ok += sargs[i].ok_cnt;
        tot_fail += sargs[i].fail_cnt;
    }
    CHECK(tot_ok == 48 && tot_fail == 0, "B4 all 48 concurrent ctrl_agent ops passed");

    dijun_agent_server_stop(lsrv);
    dijun_ctrl_server_stop(csrv);
    pthread_join(th_log, NULL);
    pthread_join(th_ctrl, NULL);
    dijun_agent_server_destroy(lsrv);
    dijun_ctrl_server_destroy(csrv);
    (void)unlink(log_sock);
    (void)unlink(ctrl_sock);

    /* B5: Zero 4Hz polling idle auto-exit check (exact 1 poll wakeup) */
    char idle_sock[108];
    snprintf(idle_sock, sizeof(idle_sock), "%s/b5_ctrl_idle.sock", base_tmp);
    int lfd_idle = dijun_ctrl_bind_unix_socket(idle_sock, 0660);
    ccfg.idle_timeout_ms = 100U;
    dijun_ctrl_server_t *isrv = dijun_ctrl_server_create(&ccfg, lfd_idle, 1);
    CHECK(dijun_ctrl_server_run(isrv) == 0, "B5 ctrl_agent idle auto-exit ok");
    uint64_t acc = 0, rej = 0, okc = 0, wake = 0;
    dijun_ctrl_server_get_stats(isrv, &acc, &rej, &okc, &wake);
    CHECK(wake == 1ULL, "B5 zero 4Hz polling (exact 1 poll wakeup)");
    dijun_ctrl_server_destroy(isrv);
    (void)unlink(idle_sock);

    /* B6: AUTO_OTA intermediate directory symlink escape & DJBC 40-byte cap checks */
    {
        char ota_root[320], ota_out[320], ota_sub[384], ota_good[384], ota_esc[384], ota_ext[384], oerr[160];
        snprintf(ota_root, sizeof(ota_root), "%s/ota_root", base_tmp);
        snprintf(ota_out, sizeof(ota_out), "%s/ota_outside", base_tmp);
        (void)mkdir_p_t(ota_root);
        (void)mkdir_p_t(ota_out);
        snprintf(ota_good, sizeof(ota_good), "%s/update.dsot", ota_root);
        snprintf(ota_ext, sizeof(ota_ext), "%s/evil.dsot", ota_out);
        snprintf(ota_sub, sizeof(ota_sub), "%s/sub", ota_root);
        snprintf(ota_esc, sizeof(ota_esc), "%s/evil.dsot", ota_sub);
        (void)write_text_t(ota_good, "DSOT_OK_DATA");
        (void)write_text_t(ota_ext, "DSOT_OUTSIDE_DATA");
        (void)symlink(ota_out, ota_sub);

        dijun_ctrl_cfg_t ocfg = ccfg;
        snprintf(ocfg.ota_allowed_root, sizeof(ocfg.ota_allowed_root), "%s", ota_root);
        CHECK(dijun_ctrl_validate_ota_path(&ocfg, ota_good, 0, oerr, sizeof(oerr)) == 0,
              "B6 valid AUTO_OTA path inside ota_allowed_root passes");
        CHECK(dijun_ctrl_validate_ota_path(&ocfg, ota_esc, 0, oerr, sizeof(oerr)) == -ELOOP,
              "B6 intermediate directory symlink escape in AUTO_OTA rejected (-ELOOP)");
        CHECK(dijun_ctrl_validate_ota_path(&ocfg, ota_good, 1, oerr, sizeof(oerr)) == -EACCES,
              "B6 AUTO_OTA enforces DJBC <40B path ceiling when enforce_djbc_max40=1");
    }

    /* B7: Real fork()+execv() run_pkg_installer_bounded (>64KiB output tail + early-EOF timeout SIGKILL) */
    {
        char f_sock[108], sh_loud[384], sh_hang[384];
        snprintf(f_sock, sizeof(f_sock), "%s/b7_fork.sock", base_tmp);
        snprintf(sh_loud, sizeof(sh_loud), "%s/mock_loud_inst.sh", base_tmp);
        snprintf(sh_hang, sizeof(sh_hang), "%s/mock_hang_inst.sh", base_tmp);

        /* Script 1: emits >64 KiB of stdout noise then final INSTALL_OK sentinel */
        int fd1 = open(sh_loud, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
        const char *s1 =
            "#!/bin/sh\n"
            "i=0\n"
            "line='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'\n"
            "while [ $i -lt 1100 ]; do\n"
            "  printf '%s\\n' \"$line\"\n"
            "  i=$((i + 1))\n"
            "done\n"
            "printf 'INSTALL_OK tail_sentinel_preserved\\n'\n"
            "exit 0\n";
        if (fd1 >= 0) { ssize_t w = write(fd1, s1, strlen(s1)); (void)w; close(fd1); }

        /* Script 2: closes stdout/stderr early AND spawns a sleeping descendant to test timeout + PGID SIGKILL */
        int fd2 = open(sh_hang, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
        const char *s2 =
            "#!/bin/sh\n"
            "printf 'starting_then_closing_pipes\\n'\n"
            "exec 1>&- 2>&-\n"
            "sleep 5\n"
            "exit 0\n";
        if (fd2 >= 0) { ssize_t w = write(fd2, s2, strlen(s2)); (void)w; close(fd2); }

        dijun_ctrl_cfg_t fcfg = ccfg;
        fcfg.install_hook = NULL; /* Exercise REAL fork()+execv() path! */
        fcfg.install_hook_ctx = NULL;
        fcfg.install_timeout_ms = 250U;
        fcfg.io_timeout_ms = 5000U;
        fcfg.idle_timeout_ms = 5000U;
        fcfg.max_workers = 2U;

        /* Test 1: >64 KiB output must not deadlock and must preserve tail sentinel */
        snprintf(fcfg.pkg_installer_bin, sizeof(fcfg.pkg_installer_bin), "%s", sh_loud);
        fcfg.install_timeout_ms = 5000U;
        int lfd_f = dijun_ctrl_bind_unix_socket(f_sock, 0660);
        dijun_ctrl_server_t *fsrv = (lfd_f >= 0) ? dijun_ctrl_server_create(&fcfg, lfd_f, 1) : NULL;
        pthread_t th_f = 0;
        int started1 = (fsrv != NULL && pthread_create(&th_f, NULL, ctrl_srv_thread_fn, fsrv) == 0);
        CHECK(started1, "B7 loud fork server started");
        if (started1) {
            ctrl_bridge_set_ctrl_socket_path(f_sock);
            char fmsg[256] = "";
            int rc1 = ctrl_bridge_dispatch_package_install(valid_pkg, fmsg, sizeof(fmsg));
            CHECK(rc1 == 0 && strstr(fmsg, "INSTALL_OK tail_sentinel_preserved") != NULL,
                  "B7 real fork/exec >64KiB output drained without deadlock & tail sentinel preserved");
            dijun_ctrl_server_stop(fsrv);
            pthread_join(th_f, NULL);
        }
        if (fsrv) dijun_ctrl_server_destroy(fsrv);
        else if (lfd_f >= 0) close(lfd_f);
        (void)unlink(f_sock);

        /* Test 2: early-EOF + sleep(5) MUST timeout at ~250ms with -ETIMEDOUT */
        snprintf(fcfg.pkg_installer_bin, sizeof(fcfg.pkg_installer_bin), "%s", sh_hang);
        fcfg.install_timeout_ms = 250U;
        lfd_f = dijun_ctrl_bind_unix_socket(f_sock, 0660);
        fsrv = (lfd_f >= 0) ? dijun_ctrl_server_create(&fcfg, lfd_f, 1) : NULL;
        th_f = 0;
        int started2 = (fsrv != NULL && pthread_create(&th_f, NULL, ctrl_srv_thread_fn, fsrv) == 0);
        CHECK(started2, "B7 hang fork server started");
        if (started2) {
            char fmsg[256] = "";
            struct timespec ts0, ts1;
            clock_gettime(CLOCK_MONOTONIC, &ts0);
            int rc2 = ctrl_bridge_dispatch_package_install(valid_pkg, fmsg, sizeof(fmsg));
            clock_gettime(CLOCK_MONOTONIC, &ts1);
            int64_t dt_ms = (int64_t)(ts1.tv_sec - ts0.tv_sec) * 1000LL +
                            (int64_t)(ts1.tv_nsec - ts0.tv_nsec) / 1000000LL;
            CHECK(rc2 == -ETIMEDOUT && dt_ms >= 200LL && dt_ms < 1500LL,
                  "B7 early-EOF hung installer killed by PGID SIGKILL within bounded timeout (-ETIMEDOUT)");
            dijun_ctrl_server_stop(fsrv);
            pthread_join(th_f, NULL);
        }
        if (fsrv) dijun_ctrl_server_destroy(fsrv);
        else if (lfd_f >= 0) close(lfd_f);
        (void)unlink(f_sock);
    }

    int fd_after = count_open_fds();
    CHECK(fd_before >= 0 && fd_after == fd_before, "B5 fd_delta == 0");
}

/* ==================== SUITE C: Route 5 Streaming 4 GiB APK v3 + Lease Rollback ==================== */

static void wr16_t(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU); p[1] = (uint8_t)((v >> 8) & 0xFFU);
}
static void wr32_t(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU); p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU); p[3] = (uint8_t)((v >> 24) & 0xFFU);
}
static void wr64_t(uint8_t *p, uint64_t v) {
    wr32_t(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr32_t(p + 4, (uint32_t)(v >> 32));
}
static uint32_t crc32_t(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t m = (uint32_t)-(int32_t)(crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & m);
        }
    }
    return ~crc;
}

/* Build a genuine Android binary AXML (0x0003) for <manifest package="..."><application><activity name="..."/> */
static size_t build_real_binary_axml(const char *pkg_name, uint8_t *out, size_t cap) {
    const char *strs[] = {
        "manifest", "package", pkg_name,
        "application", "label", "DijunTestGame",
        "activity", "name", ".MainActivity"
    };
    const uint32_t nstr = 9U;
    uint8_t sp_data[512];
    uint32_t offs[9];
    size_t sp_pos = 0U;
    for (uint32_t i = 0U; i < nstr; ++i) {
        offs[i] = (uint32_t)sp_pos;
        size_t sl = strlen(strs[i]);
        sp_data[sp_pos++] = (uint8_t)sl; /* UTF-8 char len */
        sp_data[sp_pos++] = (uint8_t)sl; /* UTF-8 byte len */
        memcpy(sp_data + sp_pos, strs[i], sl);
        sp_pos += sl;
        sp_data[sp_pos++] = 0U;
    }
    while ((sp_pos & 3U) != 0U) sp_data[sp_pos++] = 0U;

    uint32_t sp_hdr = 28U;
    uint32_t sp_str_start = sp_hdr + nstr * 4U;
    uint32_t sp_size = sp_str_start + (uint32_t)sp_pos;

    /* Helper: StartTag chunk (36 + attr_cnt * 20), EndTag chunk (24) */
    uint32_t manifest_sz = 36U + 20U;
    uint32_t app_sz      = 36U + 20U;
    uint32_t act_sz      = 36U + 20U;
    uint32_t end_sz      = 24U;
    uint32_t total = 8U + sp_size + manifest_sz + app_sz + act_sz + 3U * end_sz;
    if (total > cap) return 0U;
    memset(out, 0, total);

    /* File header */
    wr16_t(out + 0, 0x0003U);
    wr16_t(out + 2, 8U);
    wr32_t(out + 4, total);

    /* StringPool chunk */
    size_t p = 8U;
    wr16_t(out + p + 0, 0x0001U);
    wr16_t(out + p + 2, (uint16_t)sp_hdr);
    wr32_t(out + p + 4, sp_size);
    wr32_t(out + p + 8, nstr);
    wr32_t(out + p + 12, 0U);
    wr32_t(out + p + 16, 0x100U); /* UTF-8 flag */
    wr32_t(out + p + 20, sp_str_start);
    wr32_t(out + p + 24, 0U);
    for (uint32_t i = 0U; i < nstr; ++i) wr32_t(out + p + sp_hdr + i * 4U, offs[i]);
    memcpy(out + p + sp_str_start, sp_data, sp_pos);
    p += sp_size;

    /* StartTag <manifest package="pkg_name"> */
    uint32_t tags[3][3] = {
        { 0U, 1U, 2U }, /* manifest: package=pkg_name */
        { 3U, 4U, 5U }, /* application: label=DijunTestGame */
        { 6U, 7U, 8U }, /* activity: name=.MainActivity */
    };
    for (int t = 0; t < 3; ++t) {
        wr16_t(out + p + 0, 0x0102U);
        wr16_t(out + p + 2, 16U);
        wr32_t(out + p + 4, 56U);
        wr32_t(out + p + 8, (uint32_t)(t + 1));
        wr32_t(out + p + 12, 0xFFFFFFFFU);
        wr32_t(out + p + 16, 0xFFFFFFFFU);
        wr32_t(out + p + 20, tags[t][0]);
        wr16_t(out + p + 24, 20U); /* attrStart */
        wr16_t(out + p + 26, 20U); /* attrSize */
        wr16_t(out + p + 28, 1U);  /* attrCount */
        uint8_t *a = out + p + 36U;
        wr32_t(a + 0, 0xFFFFFFFFU);
        wr32_t(a + 4, tags[t][1]);
        wr32_t(a + 8, tags[t][2]);
        wr16_t(a + 12, 8U);
        a[14] = 0U;
        a[15] = 3U; /* TYPE_STRING */
        wr32_t(a + 16, tags[t][2]);
        p += 56U;
    }
    /* EndTags */
    uint32_t end_tags[3] = { 6U, 3U, 0U };
    for (int t = 0; t < 3; ++t) {
        wr16_t(out + p + 0, 0x0103U);
        wr16_t(out + p + 2, 16U);
        wr32_t(out + p + 4, 24U);
        wr32_t(out + p + 16, 0xFFFFFFFFU);
        wr32_t(out + p + 20, end_tags[t]);
        p += 24U;
    }
    return total;
}

typedef struct {
    const char    *name;
    const uint8_t *data;
    size_t         len;
} zip_src_item_t;

/* Write a valid ZIP/APK with optional APK Signing Block v3 and optional >2GiB sparse gap! */
static int build_test_apk_file(const char *path, const zip_src_item_t *items, size_t nitems,
                               int add_v3_sig, uint64_t sparse_pad_before_sig) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;

    uint32_t lfh_offs[8];
    uint32_t crcs[8];
    uint64_t cur = 0ULL;

    for (size_t i = 0U; i < nitems && i < 8U; ++i) {
        lfh_offs[i] = (uint32_t)cur;
        crcs[i] = crc32_t(items[i].data, items[i].len);
        size_t fn_len = strlen(items[i].name);
        uint8_t lfh[30];
        memset(lfh, 0, sizeof(lfh));
        wr32_t(lfh + 0, 0x04034B50U);
        wr16_t(lfh + 4, 20U);
        wr16_t(lfh + 8, 0U); /* STORE */
        wr32_t(lfh + 14, crcs[i]);
        wr32_t(lfh + 18, (uint32_t)items[i].len);
        wr32_t(lfh + 22, (uint32_t)items[i].len);
        wr16_t(lfh + 26, (uint16_t)fn_len);
        if (pwrite(fd, lfh, 30U, (off_t)cur) != 30) { close(fd); return -2; }
        cur += 30ULL;
        if (pwrite(fd, items[i].name, fn_len, (off_t)cur) != (ssize_t)fn_len) { close(fd); return -2; }
        cur += (uint64_t)fn_len;
        if (items[i].len > 0U && pwrite(fd, items[i].data, items[i].len, (off_t)cur) != (ssize_t)items[i].len) {
            close(fd); return -2;
        }
        cur += (uint64_t)items[i].len;
    }

    if (sparse_pad_before_sig > 0ULL) {
        cur += sparse_pad_before_sig;
    }

    if (add_v3_sig) {
        /* Build valid length-prefixed APK Signing Block v3 (0xF05368C0) with mock X.509 DER */
        const uint8_t fake_der[16] = { 0x30, 0x82, 0x00, 0x0C, 0xDE, 0xAD, 0xBE, 0xEF,
                                       0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
        uint8_t val[64];
        size_t vp = 0U;
        uint32_t cert0_len = 16U;
        uint32_t certs_len = 4U + cert0_len;
        uint32_t digests_len = 0U;
        uint32_t sdata_len = 4U + digests_len + 4U + certs_len;
        uint32_t signer0_len = 4U + sdata_len;
        uint32_t signers_len = 4U + signer0_len;
        wr32_t(val + vp, signers_len); vp += 4U;
        wr32_t(val + vp, signer0_len); vp += 4U;
        wr32_t(val + vp, sdata_len);   vp += 4U;
        wr32_t(val + vp, digests_len); vp += 4U;
        wr32_t(val + vp, certs_len);   vp += 4U;
        wr32_t(val + vp, cert0_len);   vp += 4U;
        memcpy(val + vp, fake_der, sizeof(fake_der)); vp += sizeof(fake_der);

        uint64_t pair_len = 4ULL + (uint64_t)vp;
        uint64_t blk_sz = (8ULL + pair_len) + 24ULL;
        uint8_t blk[128];
        memset(blk, 0, sizeof(blk));
        size_t bp = 0U;
        wr64_t(blk + bp, blk_sz); bp += 8U;
        wr64_t(blk + bp, pair_len); bp += 8U;
        wr32_t(blk + bp, 0xF05368C0U); bp += 4U; /* APK Signature Scheme v3 */
        memcpy(blk + bp, val, vp); bp += vp;
        wr64_t(blk + bp, blk_sz); bp += 8U;
        memcpy(blk + bp, "APK Sig Block 42", 16U); bp += 16U;
        if (pwrite(fd, blk, bp, (off_t)cur) != (ssize_t)bp) { close(fd); return -3; }
        cur += (uint64_t)bp;
    }

    uint32_t cd_off = (uint32_t)cur;
    uint32_t cd_sz = 0U;
    for (size_t i = 0U; i < nitems && i < 8U; ++i) {
        size_t fn_len = strlen(items[i].name);
        uint8_t cdh[46];
        memset(cdh, 0, sizeof(cdh));
        wr32_t(cdh + 0, 0x02014B50U);
        wr16_t(cdh + 4, 20U);
        wr16_t(cdh + 6, 20U);
        wr16_t(cdh + 10, 0U);
        wr32_t(cdh + 16, crcs[i]);
        wr32_t(cdh + 20, (uint32_t)items[i].len);
        wr32_t(cdh + 24, (uint32_t)items[i].len);
        wr16_t(cdh + 28, (uint16_t)fn_len);
        wr32_t(cdh + 42, lfh_offs[i]);
        if (pwrite(fd, cdh, 46U, (off_t)cur) != 46) { close(fd); return -4; }
        cur += 46ULL; cd_sz += 46U;
        if (pwrite(fd, items[i].name, fn_len, (off_t)cur) != (ssize_t)fn_len) { close(fd); return -4; }
        cur += (uint64_t)fn_len; cd_sz += (uint32_t)fn_len;
    }

    uint8_t eocd[22];
    memset(eocd, 0, sizeof(eocd));
    wr32_t(eocd + 0, 0x06054B50U);
    wr16_t(eocd + 8, (uint16_t)nitems);
    wr16_t(eocd + 10, (uint16_t)nitems);
    wr32_t(eocd + 12, cd_sz);
    wr32_t(eocd + 16, cd_off);
    if (pwrite(fd, eocd, 22U, (off_t)cur) != 22) { close(fd); return -5; }
    close(fd);
    return 0;
}

typedef struct {
    int  fail_acquire;
    int  fail_pm_install;
    int  fail_sqlite;
    int  lease_acq_cnt;
    int  lease_rel_cnt;
    int  pm_install_cnt;
    int  sqlite_cnt;
    int  cem_cnt;
    int  legacy_ns_init_called;
    char cmd_log[16][256];
    int  cmd_cnt;
} mock_r5_exec_t;

static int mock_r5_exec_hook(const char *const argv[], void *user_ctx) {
    mock_r5_exec_t *m = (mock_r5_exec_t *)user_ctx;
    if (m->cmd_cnt < 16) {
        char *dst = m->cmd_log[m->cmd_cnt++];
        size_t pos = 0U;
        for (int i = 0; argv[i] != NULL && pos + 2U < 256U; ++i) {
            int n = snprintf(dst + pos, 256U - pos, "%s%s", (i > 0) ? " " : "", argv[i]);
            if (n > 0) pos += (size_t)n;
        }
    }
    if (strstr(argv[0], "dijun_anco_ns_init") != NULL) {
        m->legacy_ns_init_called++;
        return -1;
    }
    if (strstr(argv[0], "dijun_anco_lease_ctl") != NULL) {
        if (argv[1] && strcmp(argv[1], "acquire") == 0) {
            m->lease_acq_cnt++;
            return m->fail_acquire ? -1 : 0;
        }
        if (argv[1] && strcmp(argv[1], "release") == 0) {
            m->lease_rel_cnt++;
            return 0;
        }
    }
    if (strstr(argv[0], "dijun-anco-ctl") != NULL) {
        if (argv[1] && strcmp(argv[1], "exec") == 0 &&
            argv[2] && strcmp(argv[2], "--") == 0 &&
            argv[3] && strcmp(argv[3], "pm") == 0 &&
            argv[4] && strcmp(argv[4], "install") == 0) {
            m->pm_install_cnt++;
            return m->fail_pm_install ? -1 : 0;
        }
        return -1;
    }
    if (strstr(argv[0], "sqlite3") != NULL) {
        m->sqlite_cnt++;
        return m->fail_sqlite ? -1 : 0;
    }
    if (strstr(argv[0], "cem") != NULL) {
        m->cem_cnt++;
        return 0;
    }
    return 0;
}

static int sqlite_count_cb(void *arg, int argc, char **argv, char **cols) {
    (void)cols;
    int *out = (int *)arg;
    if (argc > 0 && argv[0]) *out = atoi(argv[0]);
    return 0;
}

static int query_sqlite_count_host(const char *db_path, const char *sql) {
    void *dl = dlopen("/usr/lib/libsqlite3.so", RTLD_LAZY | RTLD_LOCAL);
    if (!dl) dl = dlopen("libsqlite3.so.0", RTLD_LAZY | RTLD_LOCAL);
    if (!dl) return -1;
    typedef struct sqlite3 sq_db_t;
    typedef int (*fn_open_t)(const char *, sq_db_t **, int, const char *);
    typedef int (*fn_exec_t)(sq_db_t *, const char *, int (*)(void *, int, char **, char **), void *, char **);
    typedef void (*fn_free_t)(void *);
    typedef int (*fn_close_t)(sq_db_t *);
    fn_open_t f_open = NULL;
    fn_exec_t f_exec = NULL;
    fn_free_t f_free = NULL;
    fn_close_t f_close = NULL;
    void *s_open = dlsym(dl, "sqlite3_open_v2");
    void *s_exec = dlsym(dl, "sqlite3_exec");
    void *s_free = dlsym(dl, "sqlite3_free");
    void *s_close = dlsym(dl, "sqlite3_close");
    memcpy(&f_open, &s_open, sizeof(f_open));
    memcpy(&f_exec, &s_exec, sizeof(f_exec));
    memcpy(&f_free, &s_free, sizeof(f_free));
    memcpy(&f_close, &s_close, sizeof(f_close));
    if (!f_open || !f_exec || !f_close) { dlclose(dl); return -2; }
    sq_db_t *db = NULL;
    if (f_open(db_path, &db, 1, NULL) != 0 || !db) {
        if (db) (void)f_close(db);
        dlclose(dl);
        return -3;
    }
    int cnt = -4;
    char *errmsg = NULL;
    int rc = f_exec(db, sql, sqlite_count_cb, &cnt, &errmsg);
    if (errmsg && f_free) f_free(errmsg);
    (void)f_close(db);
    dlclose(dl);
    return (rc == 0) ? cnt : -5;
}

static int count_leftover_v3_dirs(const char *stage_root) {
    DIR *d = opendir(stage_root);
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "apk_v3_", 7U) == 0) cnt++;
    }
    closedir(d);
    return cnt;
}

static void test_suite_c_route5_streaming(const char *base_tmp) {
    int fd_before = count_open_fds();
    char r5_dir[320], stage_root[320], anco_stage[320], reg_dir[320], frz_p[384];
    snprintf(r5_dir, sizeof(r5_dir), "%s/r5_test", base_tmp);
    snprintf(stage_root, sizeof(stage_root), "%s/stage", r5_dir);
    snprintf(anco_stage, sizeof(anco_stage), "%s/anco_tmp", r5_dir);
    snprintf(reg_dir, sizeof(reg_dir), "%s/installed", r5_dir);
    snprintf(frz_p, sizeof(frz_p), "%s/cgroup.freeze", r5_dir);
    (void)mkdir_p_t(r5_dir);
    (void)mkdir_p_t(stage_root);
    (void)mkdir_p_t(anco_stage);
    (void)mkdir_p_t(reg_dir);

    uint8_t axml[1024];
    size_t axml_len = build_real_binary_axml("com.example.biggame", axml, sizeof(axml));
    CHECK(axml_len > 64U, "C1 real binary AXML built");

    const uint8_t fake_dex[32] = "dex\n039\0MOCK_DEX_BYTES_01234567";
    const uint8_t fake_so[32]  = "\x7f""ELF\x02\x01\x01\x00ARM64_MOCK_SO_BYTES";
    zip_src_item_t items[3] = {
        { "AndroidManifest.xml", axml, axml_len },
        { "classes.dex", fake_dex, sizeof(fake_dex) },
        { "lib/arm64-v8a/libgame.so", fake_so, sizeof(fake_so) },
    };

    char apk_v3[384], apk_sparse_2g[384], apk_32bit[384], apk_zipslip[384], apk_unsigned[384];
    snprintf(apk_v3, sizeof(apk_v3), "%s/game_v3.apk", r5_dir);
    snprintf(apk_sparse_2g, sizeof(apk_sparse_2g), "%s/game_2p2g_sparse.apk", r5_dir);
    snprintf(apk_32bit, sizeof(apk_32bit), "%s/only32.apk", r5_dir);
    snprintf(apk_zipslip, sizeof(apk_zipslip), "%s/zipslip.apk", r5_dir);
    snprintf(apk_unsigned, sizeof(apk_unsigned), "%s/unsigned.apk", r5_dir);

    CHECK(build_test_apk_file(apk_v3, items, 3U, 1, 0ULL) == 0, "C1 valid v3 APK built");
    /* 2.2 GiB sparse APK (> PKG_MAX_ARCHIVE_BYTES=768 MiB and > 2 GiB INT32_MAX!) */
    CHECK(build_test_apk_file(apk_sparse_2g, items, 3U, 1, 2200ULL * 1024ULL * 1024ULL) == 0,
          "C2 sparse 2.2 GiB APK built");

    /* C1: Happy path Route 5 streaming + lease + dijun-anco-ctl + real SA 66816 */
    (void)write_text_t(frz_p, "1\n");
    mock_r5_exec_t mex;
    memset(&mex, 0, sizeof(mex));

    pkg_direct_cfg_t pcfg;
    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.work_root = stage_root;
    pcfg.anco_freezer_path = frz_p;
    pcfg.anco_stage_host_dir = anco_stage;
    pcfg.installed_reg_dir = reg_dir;
    pcfg.exec_hook = mock_r5_exec_hook;
    pcfg.exec_user = &mex;
    pcfg.require_apk_v2v3_sig = 1U;

    pkg_direct_result_t res;
    char err[256] = "";
    int rc = pkg_direct_install_file(&pcfg, apk_v3, &res, err, sizeof(err));
    CHECK(rc == 0, "C1 Route 5 streaming APK install succeeded");
    CHECK(res.kind == PKG_KIND_ANDROID_APK, "C1 kind == PKG_KIND_ANDROID_APK");
    CHECK(strcmp(res.bundle_or_pkg, "com.example.biggame") == 0, "C1 AXML package name parsed");
    CHECK(res.apk_sig_scheme == 3U, "C1 APK Signing Block v3 detected");
    CHECK(strlen(res.apk_sha256) == 64U, "C1 streaming SHA-256 populated");
    CHECK(res.lease_acquired == 1U && res.lease_released == 1U, "C1 lease acquired & released");
    CHECK(res.anco_unfrozen == 1U, "C1 frozen AnCo cgroup thawed");
    CHECK(res.pm_invocations == 1U && mex.pm_install_cnt == 1, "C1 dijun-anco-ctl exec -- pm install invoked");
    CHECK(mex.legacy_ns_init_called == 0, "C1 nonexistent dijun_anco_ns_init --exec-pm-install NEVER called");
    CHECK(res.sa66816_parcel_ready == 1U && res.sa66816_synced == 1U, "C1 real SA 66816 parcels & DB sync done");
    CHECK(mex.sqlite_cnt == 2 && mex.cem_cnt == 1, "C1 sqlite3 dual DB + cem publish invoked");
    CHECK(strstr(res.sa66816_record_path, "anco_sync_66816") == NULL &&
          strstr(res.sa66816_record_path, "com.example.biggame.json") != NULL,
          "C1 dead anco_sync_66816 dir replaced by real installed_record");
    struct stat st_left;
    CHECK(lstat(res.staged_output_path, &st_left) != 0, "C1 staged temp APK cleaned up after install");

    /* C2: >2.2 GiB sparse APK streaming inspection (mathematically proves read_file_alloc bypassed!) */
    pkg_direct_info_t big_info;
    CHECK(pkg_direct_inspect(apk_sparse_2g, NULL, &big_info, err, sizeof(err)) == 0,
          "C2 >2.2 GiB sparse APK inspected via streaming pread without OOM");
    CHECK(big_info.kind == PKG_KIND_ANDROID_APK && big_info.apk_sig_scheme == 3U &&
          big_info.archive_size_bytes > 2200ULL * 1024ULL * 1024ULL,
          "C2 >2.2 GiB APK metadata + v3 sig block parsed accurately");
    (void)unlink(apk_sparse_2g);

    /* C3: Failure rollback — pm install failure MUST STILL release lease & unlink temp APK! */
    memset(&mex, 0, sizeof(mex));
    mex.fail_pm_install = 1;
    rc = pkg_direct_install_file(&pcfg, apk_v3, &res, err, sizeof(err));
    CHECK(rc == -33, "C3 pm install failure returns -33");
    CHECK(res.lease_acquired == 1U && res.lease_released == 1U &&
          mex.lease_acq_cnt == 1 && mex.lease_rel_cnt == 1,
          "C3 pm install failure GUARANTEES lease release");
    CHECK(res.sa66816_synced == 0U && mex.sqlite_cnt == 0,
          "C3 failed pm install skips SA 66816 sync");
    CHECK(lstat(res.staged_output_path, &st_left) != 0, "C3 failed pm install still unlinks staged APK");

    /* C4: Lease acquire failure fails closed without invoking pm install */
    memset(&mex, 0, sizeof(mex));
    mex.fail_acquire = 1;
    rc = pkg_direct_install_file(&pcfg, apk_v3, &res, err, sizeof(err));
    CHECK(rc == -31 && res.lease_acquired == 0U && mex.pm_install_cnt == 0,
          "C4 lease acquire failure fails closed immediately");

    /* C5: HB-3 pure 32-bit native APK rejected BEFORE acquiring lease */
    zip_src_item_t items32[3] = {
        { "AndroidManifest.xml", axml, axml_len },
        { "classes.dex", fake_dex, sizeof(fake_dex) },
        { "lib/armeabi-v7a/libold.so", fake_so, sizeof(fake_so) },
    };
    CHECK(build_test_apk_file(apk_32bit, items32, 3U, 1, 0ULL) == 0, "C5 32-bit APK built");
    memset(&mex, 0, sizeof(mex));
    rc = pkg_direct_install_file(&pcfg, apk_32bit, &res, err, sizeof(err));
    CHECK(rc == -30 && mex.lease_acq_cnt == 0, "C5 HB-3 pure 32-bit APK rejected before lease acquire");

    /* C6: Unsigned APK rejected when require_apk_v2v3_sig=1 */
    CHECK(build_test_apk_file(apk_unsigned, items, 3U, 0, 0ULL) == 0, "C6 unsigned APK built");
    memset(&mex, 0, sizeof(mex));
    rc = pkg_direct_install_file(&pcfg, apk_unsigned, &res, err, sizeof(err));
    CHECK(rc == -34 && mex.lease_acq_cnt == 0, "C6 missing v2/v3 sig rejected -34 before lease acquire");

    /* C7: ZipSlip entry (including trailing "/..") rejected cleanly */
    zip_src_item_t items_slip[2] = {
        { "AndroidManifest.xml", axml, axml_len },
        { "foo/..", fake_so, sizeof(fake_so) },
    };
    CHECK(build_test_apk_file(apk_zipslip, items_slip, 2U, 0, 0ULL) == 0, "C7 ZipSlip APK built");
    CHECK(pkg_direct_inspect(apk_zipslip, NULL, &big_info, err, sizeof(err)) < 0,
          "C7 ZipSlip foo/.. rejected by streaming inspector");

    /* C8: Truncated 10-byte APK & malformed APK Sig Block integer overflow (blk_sz = 0xFFFFFFFFFFFFFFF0) */
    char apk_trunc[384], apk_ovf[384];
    snprintf(apk_trunc, sizeof(apk_trunc), "%s/trunc.apk", r5_dir);
    snprintf(apk_ovf, sizeof(apk_ovf), "%s/sig_ovf.apk", r5_dir);
    (void)write_text_t(apk_trunc, "PK\x03\x04SHORT");
    CHECK(pkg_direct_inspect(apk_trunc, NULL, &big_info, err, sizeof(err)) < 0,
          "C8 truncated 10-byte APK rejected cleanly");

    /* Build valid APK then corrupt APK Sig Block footer size to 0xFFFFFFFFFFFFFFF0 (64-bit wrap test) */
    CHECK(build_test_apk_file(apk_ovf, items, 3U, 1, 0ULL) == 0, "C8 base APK for overflow built");
    {
        int ofd = open(apk_ovf, O_RDWR | O_CLOEXEC);
        struct stat ost;
        if (ofd >= 0 && fstat(ofd, &ost) == 0 && ost.st_size > 64) {
            uint8_t *raw = (uint8_t *)malloc((size_t)ost.st_size);
            if (raw && pread(ofd, raw, (size_t)ost.st_size, 0) == ost.st_size) {
                for (size_t i = 8U; i + 16U <= (size_t)ost.st_size; ++i) {
                    if (memcmp(raw + i, "APK Sig Block 42", 16U) == 0) {
                        uint8_t bad_sz[8] = {0xF0,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
                        (void)pwrite(ofd, bad_sz, 8U, (off_t)(i - 8U));
                        break;
                    }
                }
            }
            free(raw);
            close(ofd);
        }
    }
    CHECK(pkg_direct_inspect(apk_ovf, NULL, &big_info, err, sizeof(err)) == 0 &&
          big_info.apk_sig_scheme == 0U,
          "C8 malformed APK Sig Block blk_sz=0xFFFFFFFFFFFFFFF0 safely yields sig_scheme=0 (zero OOB/overflow)");

    /* C9: SQLite failure after pm install MUST STILL release AnCo lease & clean up staged temp APK! */
    memset(&mex, 0, sizeof(mex));
    mex.fail_sqlite = 1;
    rc = pkg_direct_install_file(&pcfg, apk_v3, &res, err, sizeof(err));
    CHECK(rc == -36 && res.lease_acquired == 1U && res.lease_released == 1U &&
          mex.lease_acq_cnt == 1 && mex.lease_rel_cnt == 1,
          "C9 SA 66816 sqlite failure guarantees AnCo lease release");
    CHECK(lstat(res.staged_output_path, &st_left) != 0,
          "C9 SA 66816 sqlite failure cleans up staged temp APK");
    CHECK(count_leftover_v3_dirs(stage_root) == 0,
          "C9 zero leftover apk_v3_* staging directories after installs/failures");

    /* C10: Real in-process libsqlite3.so SA 66816 DB sync (exec_hook == NULL, NUL-terminated SQL, DB+slave readback) */
    {
        char m_ok[384], db1[384], db2[384], db2_slave[384];
        snprintf(m_ok, sizeof(m_ok), "%s/mock_ok.sh", r5_dir);
        snprintf(db1, sizeof(db1), "%s/bundle_framework_broker.db", r5_dir);
        snprintf(db2, sizeof(db2), "%s/bundleResource.db", r5_dir);
        snprintf(db2_slave, sizeof(db2_slave), "%s/bundleResource_slave.db", r5_dir);
        int mfd = open(m_ok, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
        if (mfd >= 0) {
            const char *sh = "#!/bin/sh\nexit 0\n";
            ssize_t w = write(mfd, sh, strlen(sh));
            (void)w;
            close(mfd);
        }
        /* Pre-seed empty slave DB so file_exists_nonempty() triggers slave sync too (or seed valid empty sqlite DB) */
        pkg_direct_cfg_t real_cfg = pcfg;
        real_cfg.exec_hook = NULL;
        real_cfg.exec_user = NULL;
        real_cfg.lease_ctl_bin = m_ok;
        real_cfg.anco_ctl_bin = m_ok;
        real_cfg.cem_bin = m_ok;
        real_cfg.sa66816_broker_db = db1;
        real_cfg.sa66816_res_db = db2;
        real_cfg.sa66816_res_slave_db = db2_slave;

        int rrc = pkg_direct_install_file(&real_cfg, apk_v3, &res, err, sizeof(err));
        CHECK(rrc == 0 && res.sa66816_synced == 1U,
              "C10 real in-process libsqlite3.so Route 5 SA 66816 sync succeeded (exec_hook=NULL)");
        CHECK(query_sqlite_count_host(db1, "SELECT COUNT(*) FROM installed_bundle WHERE KEY='com.example.biggame';") == 1,
              "C10 broker DB installed_bundle row genuinely committed");
        CHECK(query_sqlite_count_host(db2, "SELECT COUNT(*) FROM bundleResourceBroker WHERE NAME LIKE 'com.example.biggame%' AND ICON LIKE 'data:image/png;base64,%';") == 2,
              "C10 bundleResource.db rows + base64 PNG URI prefix genuinely committed");
        /* Run a second time with populated slave DB to verify slave DB sync too */
        {
            /* Copy db2 -> db2_slave as existing slave DB then re-run */
            int sfd = open(db2, O_RDONLY | O_CLOEXEC);
            int dfd = open(db2_slave, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (sfd >= 0 && dfd >= 0) {
                char cbuf[4096];
                ssize_t nr;
                while ((nr = read(sfd, cbuf, sizeof(cbuf))) > 0) {
                    ssize_t nw = write(dfd, cbuf, (size_t)nr);
                    (void)nw;
                }
            }
            if (sfd >= 0) close(sfd);
            if (dfd >= 0) close(dfd);
        }
        rrc = pkg_direct_install_file(&real_cfg, apk_v3, &res, err, sizeof(err));
        CHECK(rrc == 0 &&
              query_sqlite_count_host(db2_slave, "SELECT COUNT(*) FROM bundleResourceBroker WHERE NAME LIKE 'com.example.biggame%';") == 2,
              "C10 bundleResource_slave.db sync genuinely committed");
        CHECK(count_leftover_v3_dirs(stage_root) == 0,
              "C10 zero leftover apk_v3_* staging directories after real SQLite run");
    }

    int fd_after = count_open_fds();
    CHECK(fd_before >= 0 && fd_after == fd_before, "C7 fd_delta == 0");
}

/* ==================== SUITE D: Unified Single-Consumer dijun_rekernel_unfreeze ==================== */
typedef struct {
    const dijun_rk_unfreeze_cfg_t *cfg;
    int                            rfd;
    int                            stop_efd;
    dijun_rk_stats_t              *stats;
} rk_loop_arg_t;

static void *rk_loop_thread_fn(void *arg) {
    rk_loop_arg_t *a = (rk_loop_arg_t *)arg;
    (void)dijun_rk_run_loop(a->cfg, a->rfd, a->stop_efd, a->stats);
    return NULL;
}

static void test_suite_d_rekernel_unfreeze(const char *base_tmp) {
    int fd_before = count_open_fds();
    char rk_root[320], mproc[352], frz_root[352], cg_root[352], virt_dir[352], decoy_dir[352];
    snprintf(rk_root, sizeof(rk_root), "%s/rk_test", base_tmp);
    snprintf(mproc, sizeof(mproc), "%s/proc", rk_root);
    snprintf(frz_root, sizeof(frz_root), "%s/dev_frz", rk_root);
    snprintf(cg_root, sizeof(cg_root), "%s/sys_cgroup", rk_root);
    snprintf(virt_dir, sizeof(virt_dir), "%s/data/virt_service", rk_root);
    snprintf(decoy_dir, sizeof(decoy_dir), "%s/decoy", rk_root);
    (void)mkdir_p_t(mproc);
    (void)mkdir_p_t(frz_root);
    (void)mkdir_p_t(cg_root);
    (void)mkdir_p_t(virt_dir);
    (void)mkdir_p_t(decoy_dir);

    /* D1: Parser checks */
    dijun_rk_parsed_ev_t ev;
    CHECK(dijun_rk_parse_event_line(
              "type=Binder,bindertype=transaction,oneway=0,from_pid=900,from=1000,target_pid=5001,target=20010042;",
              &ev) == 0 &&
          ev.ev_type == DIJUN_RK_EV_BINDER && ev.target_pid == 5001 && ev.oneway == 0U,
          "D1 parse standard Binder event");
    CHECK(dijun_rk_parse_event_line(
              "type=Binder,bindertype=transaction,oneway=1,from_pid=900,from=1000,target_pid=5001,target=20010042;",
              &ev) == 0 && ev.oneway == 1U,
          "D1 parse async oneway=1 Binder event");
    CHECK(dijun_rk_parse_event_line("type=Binder,target_pid=1;", &ev) < 0,
          "D1 reject target_pid=1 (PID1 protected)");
    CHECK(dijun_rk_parse_event_line("garbage_line", &ev) < 0,
          "D1 reject malformed event line");

    /* Setup mock /dev/frz (priority 1, OHOS native) & /sys/fs/cgroup (priority 2, AnCo) */
    char p[420];
    snprintf(p, sizeof(p), "%s/cgroup.controllers", frz_root); (void)write_text_t(p, "freezer\n");
    snprintf(p, sizeof(p), "%s/cgroup.controllers", cg_root);  (void)write_text_t(p, "memory pids\n");

    char ohos_cg[384], anco_cg[384], thawed_cg[384], v1_cg[384];
    snprintf(ohos_cg, sizeof(ohos_cg), "%s/Frozen", frz_root);
    snprintf(anco_cg, sizeof(anco_cg), "%s/anco_hmos", cg_root);
    snprintf(thawed_cg, sizeof(thawed_cg), "%s/Active", frz_root);
    snprintf(v1_cg, sizeof(v1_cg), "%s/LegacyV1", frz_root);
    (void)mkdir_p_t(ohos_cg); (void)mkdir_p_t(anco_cg);
    (void)mkdir_p_t(thawed_cg); (void)mkdir_p_t(v1_cg);

    char ohos_f[420], anco_f[420], act_f[420], v1_f[420], decoy_f[420];
    snprintf(ohos_f, sizeof(ohos_f), "%s/cgroup.freeze", ohos_cg);
    snprintf(anco_f, sizeof(anco_f), "%s/cgroup.freeze", anco_cg);
    snprintf(act_f, sizeof(act_f), "%s/cgroup.freeze", thawed_cg);
    snprintf(v1_f, sizeof(v1_f), "%s/freezer.state", v1_cg);
    snprintf(decoy_f, sizeof(decoy_f), "%s/cgroup.freeze", decoy_dir);

    (void)write_text_t(ohos_f, "1\n");
    snprintf(p, sizeof(p), "%s/cgroup.procs", ohos_cg); (void)write_text_t(p, "5001\n");

    (void)write_text_t(anco_f, "1\n");
    snprintf(p, sizeof(p), "%s/cgroup.procs", anco_cg); (void)write_text_t(p, "4242\n");

    (void)write_text_t(act_f, "0\n");
    snprintf(p, sizeof(p), "%s/cgroup.procs", thawed_cg); (void)write_text_t(p, "5002\n");

    (void)write_text_t(v1_f, "FROZEN\n");
    snprintf(p, sizeof(p), "%s/cgroup.procs", v1_cg); (void)write_text_t(p, "5003\n");

    /* Decoy dir + symlink traps */
    (void)write_text_t(decoy_f, "PROTECTED_DECOY\n");
    snprintf(p, sizeof(p), "%s/cgroup.procs", decoy_dir); (void)write_text_t(p, "6001\n6002\n");
    char sym_cg[384], sym_file_cg[384], sym_file_f[420];
    snprintf(sym_cg, sizeof(sym_cg), "%s/EvilLink", frz_root);
    (void)symlink(decoy_dir, sym_cg);
    snprintf(sym_file_cg, sizeof(sym_file_cg), "%s/FileLinkCg", frz_root);
    (void)mkdir_p_t(sym_file_cg);
    snprintf(p, sizeof(p), "%s/cgroup.procs", sym_file_cg); (void)write_text_t(p, "6002\n");
    snprintf(sym_file_f, sizeof(sym_file_f), "%s/cgroup.freeze", sym_file_cg);
    (void)symlink(decoy_f, sym_file_f);

    /* Mock /proc/<pid>/cgroup entries */
    struct { int pid; const char *cg; } pmap[] = {
        { 5001, "0::/Frozen\n" },
        { 4242, "0::/anco_hmos\n" },
        { 5002, "0::/Active\n" },
        { 5003, "3:freezer:/LegacyV1\n" },
        { 5004, "0::/Frozen\n" },        /* Not in cgroup.procs (raced PID!) */
        { 6001, "0::/EvilLink\n" },      /* Symlinked cgroup dir */
        { 6002, "0::/FileLinkCg\n" },    /* Symlinked cgroup.freeze file */
        { 6003, "0::/../../etc\n" },     /* Path traversal in /proc/<pid>/cgroup */
        { 6004, "0::/\n" },              /* Root cgroup must NEVER be touched */
    };
    for (size_t i = 0U; i < sizeof(pmap) / sizeof(pmap[0]); ++i) {
        char pd[384], cf[420];
        snprintf(pd, sizeof(pd), "%s/%d", mproc, pmap[i].pid);
        (void)mkdir_p_t(pd);
        snprintf(cf, sizeof(cf), "%s/cgroup", pd);
        (void)write_text_t(cf, pmap[i].cg);
    }

    dijun_rk_unfreeze_cfg_t cfg;
    dijun_rk_unfreeze_cfg_defaults(&cfg);
    snprintf(cfg.proc_root, sizeof(cfg.proc_root), "%s", mproc);
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", rk_root);
    cfg.cgroup_root_count = 2U;
    snprintf(cfg.cgroup_roots[0], sizeof(cfg.cgroup_roots[0]), "%s", frz_root);
    snprintf(cfg.cgroup_roots[1], sizeof(cfg.cgroup_roots[1]), "%s", cg_root);
    cfg.strict_cgroup_magic = 0; /* host test uses mock dirs with cgroup.controllers sentinel */

    dijun_rk_stats_t st;
    memset(&st, 0, sizeof(st));
    dijun_rk_thaw_outcome_t out_o;
    char fval[64];

    /* D2: Thaw OHOS native frozen group (/dev/frz/Frozen) */
    dijun_rk_parsed_ev_t e1 = { DIJUN_RK_EV_BINDER, 900, 1000U, 5001, 20010042U, 0U };
    CHECK(dijun_rk_dispatch_event(&cfg, &e1, &st, &out_o) == 0 &&
          out_o == DIJUN_RK_THAW_OK_OHOS_NATIVE &&
          read_text_t(ohos_f, fval, sizeof(fval)) == 0 && fval[0] == '0',
          "D2 OHOS native frozen cgroup (/dev/frz/Frozen) thawed");

    /* D3: Thaw AnCo frozen group (/sys/fs/cgroup/anco_hmos) + lease written */
    dijun_rk_parsed_ev_t e2 = { DIJUN_RK_EV_BINDER, 900, 1000U, 4242, 10100U, 0U };
    CHECK(dijun_rk_dispatch_event(&cfg, &e2, &st, &out_o) == 0 &&
          out_o == DIJUN_RK_THAW_OK_ANCO_CONTAINER &&
          read_text_t(anco_f, fval, sizeof(fval)) == 0 && fval[0] == '0',
          "D3 AnCo frozen cgroup thawed");
    char lease_f[420];
    snprintf(lease_f, sizeof(lease_f), "%s/anco_thaw_until_ms.state", virt_dir);
    CHECK(read_text_t(lease_f, fval, sizeof(fval)) == 0 && strtoull(fval, NULL, 10) > 0ULL,
          "D3 AnCo thaw hold lease updated at exact W46_THAW_LEASE_FILE (anco_thaw_until_ms.state)");

    /* D4: Non-frozen process skipped cleanly */
    dijun_rk_parsed_ev_t e3 = { DIJUN_RK_EV_BINDER, 900, 1000U, 5002, 20010042U, 0U };
    CHECK(dijun_rk_dispatch_event(&cfg, &e3, &st, &out_o) == 0 &&
          out_o == DIJUN_RK_THAW_SKIPPED_NOT_FROZEN && st.skipped_not_frozen == 1ULL,
          "D4 non-frozen cgroup skipped cleanly");

    /* D5: Legacy cgroup v1 freezer thawed */
    dijun_rk_parsed_ev_t e4 = { DIJUN_RK_EV_BINDER, 900, 1000U, 5003, 20010042U, 0U };
    CHECK(dijun_rk_dispatch_event(&cfg, &e4, &st, &out_o) == 0 &&
          read_text_t(v1_f, fval, sizeof(fval)) == 0 && strncmp(fval, "THAWED", 6U) == 0,
          "D5 cgroup v1 freezer thawed");

    /* D6: PID not in cgroup.procs skipped */
    dijun_rk_parsed_ev_t e5 = { DIJUN_RK_EV_BINDER, 900, 1000U, 5004, 20010042U, 0U };
    CHECK(dijun_rk_dispatch_event(&cfg, &e5, &st, &out_o) < 0 && st.skipped_pid_mismatch >= 1ULL,
          "D6 PID mismatch against cgroup.procs rejected");

    /* D7: Adversarial symlink dir, symlink cgroup.freeze, traversal, root '/', & strict_cgroup_magic */
    dijun_rk_parsed_ev_t e_s1 = { DIJUN_RK_EV_BINDER, 900, 1000U, 6001, 20010042U, 0U };
    CHECK(dijun_rk_dispatch_event(&cfg, &e_s1, &st, &out_o) < 0 && st.symlink_rejected >= 1ULL,
          "D7 symlinked cgroup dir blocked (ELOOP)");

    dijun_rk_parsed_ev_t e_s2 = { DIJUN_RK_EV_BINDER, 900, 1000U, 6002, 20010042U, 0U };
    CHECK(dijun_rk_dispatch_event(&cfg, &e_s2, &st, &out_o) < 0 && st.symlink_rejected >= 2ULL,
          "D7 symlinked cgroup.freeze file blocked (ELOOP)");

    dijun_rk_parsed_ev_t e_tr = { DIJUN_RK_EV_BINDER, 900, 1000U, 6003, 20010042U, 0U };
    CHECK(dijun_rk_dispatch_event(&cfg, &e_tr, &st, &out_o) < 0,
          "D7 /proc/<pid>/cgroup '..' traversal blocked");

    dijun_rk_parsed_ev_t e_rt = { DIJUN_RK_EV_BINDER, 900, 1000U, 6004, 20010042U, 0U };
    CHECK(dijun_rk_dispatch_event(&cfg, &e_rt, &st, &out_o) < 0,
          "D7 root '/' cgroup blocked");

    CHECK(read_text_t(decoy_f, fval, sizeof(fval)) == 0 && strcmp(fval, "PROTECTED_DECOY\n") == 0,
          "D7 decoy target file 100% untouched");

    /* strict_cgroup_magic=1 MUST reject non-cgroupfs host directory with -EXDEV */
    cfg.strict_cgroup_magic = 1;
    (void)write_text_t(ohos_f, "1\n");
    CHECK(dijun_rk_dispatch_event(&cfg, &e1, &st, &out_o) == -EXDEV && st.non_cgroup_rejected >= 1ULL,
          "D7 strict_cgroup_magic=1 blocks non-cgroupfs filesystem (-EXDEV)");
    cfg.strict_cgroup_magic = 0;

    /* D8: Live single-consumer pipe loop + clean stop_efd shutdown */
    int pfd[2];
    CHECK(pipe2(pfd, O_NONBLOCK | O_CLOEXEC) == 0, "D8 pipe2 created");
    int stop_efd = eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
    CHECK(stop_efd >= 0, "D8 stop_efd created");

    (void)write_text_t(ohos_f, "1\n");
    (void)write_text_t(anco_f, "1\n");
    dijun_rk_stats_t lst;
    memset(&lst, 0, sizeof(lst));
    rk_loop_arg_t la = { &cfg, pfd[0], stop_efd, &lst };
    pthread_t rth;
    CHECK(pthread_create(&rth, NULL, rk_loop_thread_fn, &la) == 0, "D8 loop thread started");

    const char *burst =
        "type=Binder,bindertype=transaction,oneway=0,from_pid=900,from=1000,target_pid=5001,target=20010042;\n"
        "type=Binder,bindertype=transaction,oneway=1,from_pid=901,from=1000,target_pid=5001,target=20010042;\n"
        "type=Binder,bindertype=transaction,oneway=0,from_pid=902,from=1000,target_pid=4242,target=10100;\n";
    ssize_t bw = write(pfd[1], burst, strlen(burst));
    CHECK(bw == (ssize_t)strlen(burst), "D8 burst written");
    close(pfd[1]); /* EOF stops loop cleanly after draining burst */
    pthread_join(rth, NULL);
    close(pfd[0]);
    close(stop_efd);

    CHECK(lst.events_parsed == 3ULL && lst.events_ignored_async == 1ULL &&
          lst.thawed_ohos_native == 1ULL && lst.thawed_anco_container == 1ULL,
          "D8 live single-consumer loop dispatched OHOS + AnCo + ignored async");

    /* Verify query_nl_unit fails cleanly on non-device fd (never blind-binds 22..28!) */
    int tmp_fd = open(ohos_f, O_RDONLY | O_CLOEXEC);
    CHECK(tmp_fd >= 0 && dijun_rk_query_nl_unit(tmp_fd) < 0,
          "D8 query_nl_unit rejects non-rekernel fd cleanly");
    if (tmp_fd >= 0) close(tmp_fd);

    /* D9: Missing device exponential backoff + clean stop_efd shutdown (zero 100% CPU hot spin) */
    {
        dijun_rk_unfreeze_cfg_t bo_cfg = cfg;
        snprintf(bo_cfg.dev_path, sizeof(bo_cfg.dev_path), "%s/nonexistent_rekernel_dev", rk_root);
        bo_cfg.backoff_init_ms = 10U;
        bo_cfg.backoff_max_ms  = 40U;
        int bo_stop = eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
        dijun_rk_stats_t bo_st;
        memset(&bo_st, 0, sizeof(bo_st));
        rk_loop_arg_t bla = { &bo_cfg, -1, bo_stop, &bo_st };
        pthread_t bth;
        CHECK(pthread_create(&bth, NULL, rk_loop_thread_fn, &bla) == 0, "D9 backoff thread started");
        struct timespec ts = { 0, 60000000L }; /* 60ms */
        (void)nanosleep(&ts, NULL);
        uint64_t one = 1ULL;
        ssize_t ew = write(bo_stop, &one, sizeof(one));
        (void)ew;
        pthread_join(bth, NULL);
        close(bo_stop);
        CHECK(bo_st.read_errors >= 1ULL && bo_st.backoff_sleeps >= 1ULL && bo_st.read_errors < 20ULL,
              "D9 missing /dev/dijun_rekernel_hmos backs off cleanly without hot spin");
    }

    /* D10: Hybrid cgroup v2(unfrozen) + v1(FROZEN) must NOT early-return before thawing v1!
     *      + Cgroup v2 ancestor freeze (anco_hmos=1, leaf=0, cgroup.events 'frozen 1')
     *      + Signal event line parsing + controller boundary 'myfreezer' rejection */
    {
        char h_cg1_root[352], h_v1_frz[384], h_v1_f[420], h_v1_pr[420];
        snprintf(h_cg1_root, sizeof(h_cg1_root), "%s/sys_cgroup_v1", rk_root);
        snprintf(h_v1_frz, sizeof(h_v1_frz), "%s/HybridFrozen", h_cg1_root);
        (void)mkdir_p_t(h_v1_frz);
        snprintf(p, sizeof(p), "%s/cgroup.procs", h_cg1_root); (void)write_text_t(p, "1\n");
        snprintf(h_v1_f, sizeof(h_v1_f), "%s/freezer.state", h_v1_frz); (void)write_text_t(h_v1_f, "FROZEN\n");
        snprintf(h_v1_pr, sizeof(h_v1_pr), "%s/cgroup.procs", h_v1_frz); (void)write_text_t(h_v1_pr, "7001\n");

        /* Add 7001 to unfrozen v2 /Active as well */
        snprintf(p, sizeof(p), "%s/cgroup.procs", thawed_cg); (void)write_text_t(p, "5002\n7001\n");
        snprintf(p, sizeof(p), "%s/7001", mproc); (void)mkdir_p_t(p);
        snprintf(p, sizeof(p), "%s/7001/cgroup", mproc);
        (void)write_text_t(p, "0::/Active\n3:freezer:/HybridFrozen\n");

        /* Build cgroup v2 ancestor freeze subtree /anco_hmos/uid_10100/pid_7002 */
        char anc_uid[400], anc_leaf[420], anc_lf[448], anc_ev[448], anc_pr[448];
        snprintf(anc_uid, sizeof(anc_uid), "%s/uid_10100", anco_cg);
        snprintf(anc_leaf, sizeof(anc_leaf), "%s/pid_7002", anc_uid);
        (void)mkdir_p_t(anc_leaf);
        (void)write_text_t(anco_f, "1\n");
        snprintf(p, sizeof(p), "%s/cgroup.freeze", anc_uid); (void)write_text_t(p, "0\n");
        snprintf(anc_lf, sizeof(anc_lf), "%s/cgroup.freeze", anc_leaf); (void)write_text_t(anc_lf, "0\n");
        snprintf(anc_ev, sizeof(anc_ev), "%s/cgroup.events", anc_leaf); (void)write_text_t(anc_ev, "populated 1\nfrozen 1\n");
        snprintf(anc_pr, sizeof(anc_pr), "%s/cgroup.procs", anc_leaf); (void)write_text_t(anc_pr, "7002\n");
        snprintf(p, sizeof(p), "%s/7002", mproc); (void)mkdir_p_t(p);
        snprintf(p, sizeof(p), "%s/7002/cgroup", mproc);
        (void)write_text_t(p, "0::/anco_hmos/uid_10100/pid_7002\n");

        /* Controller name 'myfreezer' must NOT match v1 freezer */
        snprintf(p, sizeof(p), "%s/7003", mproc); (void)mkdir_p_t(p);
        snprintf(p, sizeof(p), "%s/7003/cgroup", mproc);
        (void)write_text_t(p, "4:myfreezer:/HybridFrozen\n");

        dijun_rk_unfreeze_cfg_t hcfg = cfg;
        hcfg.cgroup_root_count = 3U;
        snprintf(hcfg.cgroup_roots[2], sizeof(hcfg.cgroup_roots[2]), "%s", h_cg1_root);

        dijun_rk_parsed_ev_t eh1 = { DIJUN_RK_EV_BINDER, 900, 1000U, 7001, 20010042U, 0U };
        CHECK(dijun_rk_dispatch_event(&hcfg, &eh1, &st, &out_o) == 0 &&
              out_o == DIJUN_RK_THAW_OK_OHOS_NATIVE &&
              read_text_t(h_v1_f, fval, sizeof(fval)) == 0 && strncmp(fval, "THAWED", 6U) == 0,
              "D10 hybrid v2(unfrozen)+v1(FROZEN) thaws v1 without early return");

        (void)unlink(lease_f);
        dijun_rk_parsed_ev_t eh2 = { DIJUN_RK_EV_BINDER, 900, 1000U, 7002, 10100U, 0U };
        CHECK(dijun_rk_dispatch_event(&hcfg, &eh2, &st, &out_o) == 0 &&
              out_o == DIJUN_RK_THAW_OK_ANCO_CONTAINER &&
              read_text_t(anco_f, fval, sizeof(fval)) == 0 && fval[0] == '0' &&
              read_text_t(lease_f, fval, sizeof(fval)) == 0 && strtoull(fval, NULL, 10) > 0ULL,
              "D10 cgroup v2 ancestor freeze (/anco_hmos=1, leaf=0, events frozen=1) thawed + lease refreshed");

        dijun_rk_parsed_ev_t eh3 = { DIJUN_RK_EV_BINDER, 900, 1000U, 7003, 20010042U, 0U };
        CHECK(dijun_rk_dispatch_event(&hcfg, &eh3, &st, &out_o) == -ENOENT,
              "D10 bogus controller 'myfreezer' ignored (exact token match)");

        dijun_rk_parsed_ev_t sig_ev;
        CHECK(dijun_rk_parse_event_line(
                  "type=Signal,signal=9,from_pid=900,from=1000,target_pid=5001,target=20010042;",
                  &sig_ev) == 0 &&
              sig_ev.ev_type == DIJUN_RK_EV_SIGNAL && sig_ev.target_pid == 5001 && sig_ev.oneway == 0U,
              "D10 optional type=Signal event line parsed cleanly");
    }

    int fd_after = count_open_fds();
    CHECK(fd_before >= 0 && fd_after == fd_before, "D8 fd_delta == 0");
}

int main(int argc, char **argv) {
    const char *base_tmp = (argc > 1 && argv[1][0]) ? argv[1] : NULL;
    if (!base_tmp) {
        fprintf(stderr, "Usage: %s <nvme_temp_dir>\n", argv[0]);
        return 2;
    }
    (void)mkdir_p_t(base_tmp);

    int fd_start = count_open_fds();
    test_suite_a_uri_sanitize();
    test_suite_b_ctrl_agent(base_tmp);
    test_suite_c_route5_streaming(base_tmp);
    test_suite_d_rekernel_unfreeze(base_tmp);
    int fd_end = count_open_fds();
    int fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : -999;
    CHECK(fd_delta == 0, "GLOBAL fd_delta == 0");

    printf("MOD11_W6_SUITE PASS=%d FAIL=%d fd_start=%d fd_end=%d fd_delta=%d\n",
           g_pass, g_fail, fd_start, fd_end, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
