/* SPDX-License-Identifier: Apache-2.0
 * test_b000028_t6_display_policy.c - 3-Mode Host Verification Suite (Normal/ASan/TSan)
 * for Track-6 mi_disp_policy.conf + Wave H2 display / Xiaomi multi-panel color IPC contract.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "control_bridge.h"
#include "dijun_ctrl_agent.h"
#include "dijun_log_ipc.h"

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
        fprintf(stderr, "[T6_DISP_FAIL] line=%d: %s\n", __LINE__, (msg)); \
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

static int read_file_str(const char *path, char *out, size_t cap) {
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, cap - 1U);
    close(fd);
    if (n < 0) return -1;
    out[n] = '\0';
    return (int)n;
}

typedef struct {
    pthread_mutex_t mtx;
    int calls;
    uint32_t last_feat;
    int32_t last_val;
    uint32_t seen_mask;
} wave_h2_hook_spy_t;

static int spy_wave_h2_hook(uint32_t feature, int32_t value, void *ctx) {
    wave_h2_hook_spy_t *spy = (wave_h2_hook_spy_t *)ctx;
    pthread_mutex_lock(&spy->mtx);
    spy->calls++;
    spy->last_feat = feature;
    spy->last_val = value;
    if (feature >= 1U && feature <= 9U) spy->seen_mask |= (1U << feature);
    pthread_mutex_unlock(&spy->mtx);
    return 0;
}

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t cmd;
    uint32_t ambient_lux;
    uint8_t  prox_near;
    uint8_t  force_off;
    uint8_t  battery_pct;
    uint8_t  charging;
    uint32_t dwell_ms;
    uint32_t shift_step;
    uint64_t timestamp_ns;
} test_aod_ipc_msg_t;

_Static_assert(sizeof(test_aod_ipc_msg_t) == 32U, "aod_ipc wire size must be 32B");

static int bind_dgram_sock(const char *path) {
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);
    unlink(path);
    if (bind(fd, (struct sockaddr *)&sa,
             (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(sa.sun_path) + 1U)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

typedef struct {
    dijun_ctrl_server_t *srv;
} srv_thr_arg_t;

static void *run_server_thread(void *arg) {
    srv_thr_arg_t *a = (srv_thr_arg_t *)arg;
    (void)dijun_ctrl_server_run(a->srv);
    return NULL;
}

typedef struct {
    int tid;
    int ok_count;
} stress_arg_t;

static void *stress_worker(void *arg) {
    stress_arg_t *a = (stress_arg_t *)arg;
    for (int i = 0; i < 6; ++i) {
        char resp[1024] = "";
        int rc = ctrl_bridge_set_wave_h2_feature(
            DIJUN_WAVE_H2_FEAT_CIE2015_WHITEPOINT, (a->tid + i) & 1, resp, sizeof(resp));
        if (rc == 0 && strstr(resp, "\"ok\":true") != NULL) {
            a->ok_count++;
        }
    }
    return NULL;
}

static void test_validation_matrix(void) {
    char err[160] = "";
    const char *good =
        "multi_screen_same_color=0\n"
        "dc=1\ndc_backlight=4096\ngir_policy=2\ndbi_enable=1\n"
        "dbi_raw=36\ncie2015_d75=1\nnonblank_bl_floor_hw=64\n"
        "truetone_enable=1\npaper_matte_ebook=1\n";
    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", good, err, sizeof(err)) == 0,
          "valid mi_disp_policy.conf with multi_screen_same_color accepted");

    dijun_ctrl_display_policy_t pol;
    CHECK(dijun_ctrl_parse_display_policy(good, &pol, err, sizeof(err)) == 0, "parse good");
    CHECK(pol.multi_screen_same_color == 0U &&
          pol.dc_enable == 1U && pol.dc_backlight == 4096U && pol.gir_policy == 2U &&
          pol.dbi_enable == 1U && pol.dbi_raw == 36U && pol.cie2015_d75 == 1U &&
          pol.nonblank_bl_floor_hw == 64U && pol.truetone_enable == 1U &&
          pol.paper_matte_ebook == 1U, "parsed all 10 fields accurately");

    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "cie2015_enable=0\n", err, sizeof(err)) == 0,
          "accept cie2015_enable alias");
    CHECK(dijun_ctrl_parse_display_policy("cie2015_enable=0\n", &pol, err, sizeof(err)) == 0 &&
          pol.multi_screen_same_color == 0U, "cie2015_enable alias maps to multi_screen_same_color");
    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf",
                                   "multi_screen_same_color=1\ncie2015_enable=0\n", err, sizeof(err)) == -EINVAL,
          "reject conflicting multi_screen_same_color vs cie2015_enable");
    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "multi_screen_same_color=2\n", err, sizeof(err)) == -ERANGE,
          "reject multi_screen_same_color=2");
    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "unknown_key=1\n", err, sizeof(err)) == -EINVAL,
          "reject unknown key");
    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "dc=2\n", err, sizeof(err)) == -ERANGE,
          "reject dc=2");
    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "dc=1\ndc_enable=0\n", err, sizeof(err)) == -EINVAL,
          "reject conflicting dc vs dc_enable");
    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "dc_backlight=16384\n", err, sizeof(err)) == -ERANGE,
          "reject dc_backlight > 16383");
    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "gir_policy=3\n", err, sizeof(err)) == -ERANGE,
          "reject gir_policy > 2");
    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "dbi_raw=19\n", err, sizeof(err)) == -ERANGE,
          "reject dbi_raw=19");
    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "dbi_raw=53\n", err, sizeof(err)) == -ERANGE,
          "reject dbi_raw=53");
    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "cie2015_d75=2\n", err, sizeof(err)) == -ERANGE,
          "reject cie2015_d75=2");
    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "nonblank_bl_floor_hw=14\n", err, sizeof(err)) == -ERANGE,
          "reject nonblank_bl_floor_hw=14");
    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "nonblank_bl_floor_hw=412\n", err, sizeof(err)) == -ERANGE,
          "reject nonblank_bl_floor_hw=412");
    CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "dc=1;rm\n", err, sizeof(err)) == -EINVAL,
          "reject shell metachar");
}

static void test_ipc_e2e_and_symlink_safety(void) {
    char tmpl[] = "/tmp/t6_disp_e2e_XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "mkdtemp root");
    if (!root) return;

    char vendor_dir[192], display_dir[192], sock_path[108], sysfs_dir[192];
    snprintf(vendor_dir, sizeof(vendor_dir), "%s/vendor", root);
    snprintf(display_dir, sizeof(display_dir), "%s/display", root);
    snprintf(sysfs_dir, sizeof(sysfs_dir), "%s/sys", root);
    snprintf(sock_path, sizeof(sock_path), "%s/ctrl.sock", root);
    CHECK(mkdir(vendor_dir, 0755) == 0, "mkdir vendor");
    CHECK(mkdir(display_dir, 0755) == 0, "mkdir display");
    CHECK(mkdir(sysfs_dir, 0755) == 0, "mkdir sysfs");

    wave_h2_hook_spy_t spy;
    memset(&spy, 0, sizeof(spy));
    pthread_mutex_init(&spy.mtx, NULL);

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vendor_dir);
    snprintf(cfg.display_policy_dir, sizeof(cfg.display_policy_dir), "%s", display_dir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sysfs_dir);
    cfg.policy.has_explicit_uid = 1;
    cfg.policy.explicit_uid = getuid();
    cfg.policy.require_cmdline_for_explicit = 0;
    cfg.policy.require_peersec = 0;
    cfg.idle_timeout_ms = 5000U;
    cfg.display_wave_h2_hook = spy_wave_h2_hook;
    cfg.display_wave_h2_hook_ctx = &spy;

    int lfd = dijun_ctrl_bind_unix_socket(sock_path, 0600);
    CHECK(lfd >= 0, "bind unix socket");
    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    CHECK(srv != NULL, "create ctrl server");

    srv_thr_arg_t targ = { .srv = srv };
    pthread_t sthr;
    CHECK(pthread_create(&sthr, NULL, run_server_thread, &targ) == 0, "spawn ctrl server");

    ctrl_bridge_set_paths(vendor_dir, "/dev/null", sysfs_dir);
    ctrl_bridge_set_display_policy_dir(display_dir);
    ctrl_bridge_set_ctrl_socket_path(sock_path);

    /* 1. Full policy write via ctrl_bridge_set_display_color (10 args incl multi_screen_same_color) */
    char resp[2048] = "";
    int rc = ctrl_bridge_set_display_color(1U, 1U, 1024U, 1U, 1U, 30U, 48U, 1U, 1U, 0U, resp, sizeof(resp));
    CHECK(rc == 0, "set_display_color returns 0");
    CHECK(strstr(resp, "\"ok\":true") != NULL &&
          strstr(resp, "\"displayPrimaryWritten\":true") != NULL &&
          strstr(resp, "\"dispPolicySynced\":true") != NULL &&
          strstr(resp, "\"dispMultiScreenSameColor\":false") != NULL &&
          strstr(resp, "\"dispCie2015D75\":true") != NULL &&
          strstr(resp, "\"dispPaperMatteEbook\":true") != NULL,
          "set_display_color JSON contains expected 10-key fields");

    pthread_mutex_lock(&spy.mtx);
    CHECK(spy.calls == 9 && spy.seen_mask == 0x3FEU, "all 9 wave_h2 features (incl. color_mode_preset) dispatched to hook");
    pthread_mutex_unlock(&spy.mtx);

    /* Verify BOTH primary /data/vendor/display/mi_disp_policy.conf and vendor mirror match */
    char ppath[384], mpath[384], pbuf[512], mbuf[512];
    snprintf(ppath, sizeof(ppath), "%s/mi_disp_policy.conf", display_dir);
    snprintf(mpath, sizeof(mpath), "%s/mi_disp_policy.conf", vendor_dir);
    CHECK(read_file_str(ppath, pbuf, sizeof(pbuf)) > 0, "primary mi_disp_policy.conf exists");
    CHECK(read_file_str(mpath, mbuf, sizeof(mbuf)) > 0, "mirror mi_disp_policy.conf exists");
    CHECK(strcmp(pbuf, mbuf) == 0, "primary and mirror mi_disp_policy.conf byte-identical");
    CHECK(strstr(pbuf, "multi_screen_same_color=0\n") != NULL &&
          strstr(pbuf, "cie2015_d75=1\n") != NULL &&
          strstr(pbuf, "dc=1\n") != NULL &&
          strstr(pbuf, "gir_policy=1\n") != NULL &&
          strstr(pbuf, "nonblank_bl_floor_hw=48\n") != NULL &&
          strstr(pbuf, "paper_matte_ebook=1\n") != NULL,
          "mi_disp_policy.conf exact Track-3 10-key formatting");

    /* 2. Single feature Wave H2 update + GET_STATE & ctrl_bridge_state_to_json parity + primary precedence */
    resp[0] = '\0';
    rc = ctrl_bridge_set_wave_h2_feature(DIJUN_WAVE_H2_FEAT_MULTI_SCREEN_SAME_COLOR, 1, resp, sizeof(resp));
    CHECK(rc == 0 && strstr(resp, "\"dispMultiScreenSameColor\":true") != NULL,
          "single feature multi_screen_same_color=1 update");
    resp[0] = '\0';
    rc = ctrl_bridge_set_wave_h2_feature(DIJUN_WAVE_H2_FEAT_GIR_UNIFORMITY, 0, resp, sizeof(resp));
    CHECK(rc == 0 && strstr(resp, "\"dispGirPolicy\":0") != NULL, "single feature GIR=0 update");

    char state_ipc[4096] = "";
    CHECK(ctrl_bridge_fetch_state_via_ipc(state_ipc, sizeof(state_ipc)) == 0, "GET_STATE via IPC");
    CHECK(strstr(state_ipc, "\"dispGirPolicy\":0") != NULL &&
          strstr(state_ipc, "\"dispMultiScreenSameColor\":true") != NULL &&
          strstr(state_ipc, "\"dispCie2015D75\":true") != NULL &&
          strstr(state_ipc, "\"dispPolicySynced\":true") != NULL,
          "GET_STATE includes all Track-3 display policy fields");

    /* Overwrite vendor mirror with stale values to prove control_bridge reads primary FIRST */
    int sfd = open(mpath, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (sfd >= 0) {
        const char *stale = "multi_screen_same_color=0\ngir_policy=2\ncie2015_d75=0\n";
        (void)write(sfd, stale, strlen(stale));
        close(sfd);
    }
    char state_br[4096] = "";
    CHECK(ctrl_bridge_state_to_json(state_br, sizeof(state_br)) == 0, "ctrl_bridge_state_to_json");
    CHECK(strstr(state_br, "\"dispGirPolicy\":0") != NULL &&
          strstr(state_br, "\"dispMultiScreenSameColor\":true") != NULL &&
          strstr(state_br, "\"dispCie2015D75\":true") != NULL &&
          strstr(state_br, "\"dispNonblankBlFloorHw\":48") != NULL &&
          strstr(state_br, "\"dispPolicySynced\":true") != NULL,
          "ctrl_bridge reads primary mi_disp_policy.conf ahead of stale vendor mirror");

    /* 3. Out-of-range rejection (Fail-Closed) */
    CHECK(ctrl_bridge_set_display_color(2U, 0U, 0U, 2U, 1U, 0U, 0U, 0U, 0U, 1U, resp, sizeof(resp)) == -ERANGE,
          "bridge rejects cie2015_d75=2");
    CHECK(ctrl_bridge_set_display_color(0U, 0U, 0U, 2U, 1U, 0U, 0U, 0U, 0U, 2U, resp, sizeof(resp)) == -ERANGE,
          "bridge rejects multi_screen_same_color=2");
    CHECK(ctrl_bridge_set_wave_h2_feature(0U, 1, resp, sizeof(resp)) == -ENOTSUP,
          "bridge rejects feature 0");
    CHECK(ctrl_bridge_set_wave_h2_feature(9U, 1, resp, sizeof(resp)) == -ENOTSUP,
          "bridge rejects feature 9");
    CHECK(ctrl_bridge_set_wave_h2_feature(DIJUN_WAVE_H2_FEAT_ULTRA_DARK_FLOOR, 10, resp, sizeof(resp)) == -ERANGE,
          "agent rejects floor=10");

    /* 4. Multi-threaded concurrency stress */
    pthread_t wthr[4];
    stress_arg_t sargs[4];
    for (int i = 0; i < 4; ++i) {
        sargs[i].tid = i;
        sargs[i].ok_count = 0;
        CHECK(pthread_create(&wthr[i], NULL, stress_worker, &sargs[i]) == 0, "spawn stress worker");
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(wthr[i], NULL);
        CHECK(sargs[i].ok_count == 6, "all 6 concurrent wave_h2 updates succeeded");
    }

    /* 5. Symlink Fail-Closed (-ELOOP) on primary mi_disp_policy.conf */
    char victim[384];
    snprintf(victim, sizeof(victim), "%s/victim.txt", root);
    int vfd = open(victim, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (vfd >= 0) {
        (void)write(vfd, "SAFE", 4);
        close(vfd);
    }
    unlink(ppath);
    CHECK(symlink(victim, ppath) == 0, "plant symlink at primary mi_disp_policy.conf");
    rc = ctrl_bridge_set_wave_h2_feature(DIJUN_WAVE_H2_FEAT_DC_DIMMING, 0, resp, sizeof(resp));
    CHECK(rc == -ELOOP, "primary symlink rejected with -ELOOP");
    char vbuf[32];
    CHECK(read_file_str(victim, vbuf, sizeof(vbuf)) == 4 && strcmp(vbuf, "SAFE") == 0,
          "symlink target untouched");

    dijun_ctrl_server_stop(srv);
    pthread_join(sthr, NULL);
    dijun_ctrl_server_destroy(srv);
    pthread_mutex_destroy(&spy.mtx);

    /* Cleanup temp files safely without recursive-remove */
    unlink(ppath);
    unlink(mpath);
    unlink(victim);
    unlink(sock_path);
    rmdir(display_dir);
    rmdir(vendor_dir);
    rmdir(sysfs_dir);
    rmdir(root);
}

static void test_production_aod_ipc_hot_notify_and_honest_unsynced(void) {
    char tmpl[] = "/tmp/t6_disp_hot_XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "mkdtemp hot_notify root");
    if (!root) return;

    char vendor_dir[192], display_dir[192], sock_path[108], aod_sock[108], sysfs_dir[192];
    snprintf(vendor_dir, sizeof(vendor_dir), "%s/vendor", root);
    snprintf(display_dir, sizeof(display_dir), "%s/display", root);
    snprintf(sysfs_dir, sizeof(sysfs_dir), "%s/sys", root);
    snprintf(sock_path, sizeof(sock_path), "%s/ctrl.sock", root);
    snprintf(aod_sock, sizeof(aod_sock), "%s/display/aod_ipc.sock", root);
    CHECK(mkdir(vendor_dir, 0755) == 0, "mkdir hot vendor");
    CHECK(mkdir(display_dir, 0755) == 0, "mkdir hot display");
    CHECK(mkdir(sysfs_dir, 0755) == 0, "mkdir hot sysfs");

    int aod_rx_fd = bind_dgram_sock(aod_sock);
    CHECK(aod_rx_fd >= 0, "bind mock composer_host aod_ipc.sock");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vendor_dir);
    snprintf(cfg.display_policy_dir, sizeof(cfg.display_policy_dir), "%s", display_dir);
    snprintf(cfg.aod_ipc_sock, sizeof(cfg.aod_ipc_sock), "%s", aod_sock);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sysfs_dir);
    cfg.policy.has_explicit_uid = 1;
    cfg.policy.explicit_uid = getuid();
    cfg.policy.require_cmdline_for_explicit = 0;
    cfg.policy.require_peersec = 0;
    cfg.idle_timeout_ms = 5000U;
    /* Production mode: display_wave_h2_hook == NULL => real 32B DIJUN_AOD_CMD_COLOR_UPDATE sendto */
    cfg.display_wave_h2_hook = NULL;

    int lfd = dijun_ctrl_bind_unix_socket(sock_path, 0600);
    CHECK(lfd >= 0, "bind hot ctrl sock");
    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    CHECK(srv != NULL, "create hot ctrl server");

    srv_thr_arg_t targ = { .srv = srv };
    pthread_t sthr;
    CHECK(pthread_create(&sthr, NULL, run_server_thread, &targ) == 0, "spawn hot ctrl server");

    ctrl_bridge_set_paths(vendor_dir, "/dev/null", sysfs_dir);
    ctrl_bridge_set_display_policy_dir(display_dir);
    ctrl_bridge_set_ctrl_socket_path(sock_path);

    char resp[2048] = "";
    int rc = ctrl_bridge_set_display_color(1U, 1U, 2048U, 2U, 1U, 36U, 30U, 1U, 0U, 1U, resp, sizeof(resp));
    CHECK(rc == 0 &&
          strstr(resp, "\"displayPrimaryWritten\":true") != NULL &&
          strstr(resp, "\"dispPolicySynced\":true") != NULL &&
          strstr(resp, "\"hotNotifySent\":true") != NULL &&
          strstr(resp, "\"waveH2HookRc\":0") != NULL,
          "production set_display_color sends live aod_ipc.sock datagram");

    test_aod_ipc_msg_t rx1;
    memset(&rx1, 0, sizeof(rx1));
    ssize_t rn1 = recv(aod_rx_fd, &rx1, sizeof(rx1), 0);
    CHECK(rn1 == 32 && rx1.magic == 0x44414F44U && rx1.version == 1U &&
          rx1.cmd == 11U && rx1.battery_pct == 0xFFU && rx1.charging == 0xFFU &&
          rx1.timestamp_ns > 0ULL,
          "received wire-exact 32B DIJUN_AOD_CMD_COLOR_UPDATE packet on set_policy");

    resp[0] = '\0';
    rc = ctrl_bridge_set_wave_h2_feature(DIJUN_WAVE_H2_FEAT_MULTI_SCREEN_SAME_COLOR, 0, resp, sizeof(resp));
    CHECK(rc == 0 && strstr(resp, "\"hotNotifySent\":true") != NULL,
          "production set_feature sends live aod_ipc.sock datagram");
    test_aod_ipc_msg_t rx2;
    memset(&rx2, 0, sizeof(rx2));
    ssize_t rn2 = recv(aod_rx_fd, &rx2, sizeof(rx2), 0);
    CHECK(rn2 == 32 && rx2.magic == 0x44414F44U && rx2.cmd == 11U,
          "received wire-exact 32B DIJUN_AOD_CMD_COLOR_UPDATE packet on set_feature");

    dijun_ctrl_server_stop(srv);
    pthread_join(sthr, NULL);
    dijun_ctrl_server_destroy(srv);
    close(aod_rx_fd);

    /* Honest dispPolicySynced=false when primary display_policy_dir is absent */
    char ppath[384], mpath[384];
    snprintf(ppath, sizeof(ppath), "%s/mi_disp_policy.conf", display_dir);
    snprintf(mpath, sizeof(mpath), "%s/mi_disp_policy.conf", vendor_dir);
    unlink(ppath);
    unlink(aod_sock);
    rmdir(display_dir);
    unlink(sock_path);

    dijun_ctrl_cfg_t cfg2;
    dijun_ctrl_cfg_defaults(&cfg2);
    snprintf(cfg2.vendor_dir, sizeof(cfg2.vendor_dir), "%s", vendor_dir);
    snprintf(cfg2.display_policy_dir, sizeof(cfg2.display_policy_dir), "%s", display_dir);
    snprintf(cfg2.aod_ipc_sock, sizeof(cfg2.aod_ipc_sock), "%s", aod_sock);
    snprintf(cfg2.sysfs_root, sizeof(cfg2.sysfs_root), "%s", sysfs_dir);
    cfg2.policy.has_explicit_uid = 1;
    cfg2.policy.explicit_uid = getuid();
    cfg2.policy.require_cmdline_for_explicit = 0;
    cfg2.policy.require_peersec = 0;
    cfg2.idle_timeout_ms = 5000U;
    cfg2.display_wave_h2_hook = NULL;

    int lfd2 = dijun_ctrl_bind_unix_socket(sock_path, 0600);
    dijun_ctrl_server_t *srv2 = dijun_ctrl_server_create(&cfg2, lfd2, 1);
    srv_thr_arg_t targ2 = { .srv = srv2 };
    pthread_t sthr2;
    CHECK(pthread_create(&sthr2, NULL, run_server_thread, &targ2) == 0, "spawn unsynced server");

    resp[0] = '\0';
    rc = ctrl_bridge_set_display_color(0U, 1U, 0U, 2U, 1U, 0U, 0U, 0U, 0U, 1U, resp, sizeof(resp));
    CHECK(rc == 0 &&
          strstr(resp, "\"displayPrimaryWritten\":false") != NULL &&
          strstr(resp, "\"dispPolicySynced\":false") != NULL &&
          strstr(resp, "\"hotNotifySent\":false") != NULL,
          "missing primary display dir honestly reports dispPolicySynced=false and hotNotifySent=false");

    char st_ipc2[4096] = "", st_br2[4096] = "";
    CHECK(ctrl_bridge_fetch_state_via_ipc(st_ipc2, sizeof(st_ipc2)) == 0 &&
          strstr(st_ipc2, "\"dispPolicySynced\":false") != NULL,
          "GET_STATE honestly reports dispPolicySynced=false when primary file absent");
    CHECK(ctrl_bridge_state_to_json(st_br2, sizeof(st_br2)) == 0 &&
          strstr(st_br2, "\"dispPolicySynced\":false") != NULL &&
          strstr(st_br2, "\"dispDcEnable\":true") != NULL,
          "control_bridge mirror fallback honestly reports dispPolicySynced=false");

    dijun_ctrl_server_stop(srv2);
    pthread_join(sthr2, NULL);
    dijun_ctrl_server_destroy(srv2);

    unlink(mpath);
    unlink(sock_path);
    rmdir(vendor_dir);
    rmdir(sysfs_dir);
    rmdir(root);
}

int main(void) {
    int fd_before = count_open_fds();
    test_validation_matrix();
    test_ipc_e2e_and_symlink_safety();
    test_production_aod_ipc_hot_notify_and_honest_unsynced();
    int fd_after = count_open_fds();
    CHECK(fd_before == fd_after, "zero fd leak (fd_delta == 0)");
    printf("T6_DISPLAY_POLICY_SUITE: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_after - fd_before);
    return (g_fail == 0) ? 0 : 1;
}
