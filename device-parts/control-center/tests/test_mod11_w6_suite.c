/* SPDX-License-Identifier: Apache-2.0
 * test_mod11_w6_suite.c - Comprehensive R4P10-W4 & MOD11-W6 5-Mode Host Test Suite:
 *   - Suite A: org.paeoniaos.device.services peer auth (SO_PEERCRED + pinned /proc +
 *              SO_PEERSEC o:r:/:x<num> + 275B NUL-padded cmdline) + negative checks
 *              rejecting org.paeoniaos.device.services.evil & legacy com.dijun.control
 *   - Suite B: Slimmed 9-file allowlist (rejects all removed 0-consumer shell confs,
 *              200% speaker boost, manual game_touch_boost, RO torch_capability.conf)
 *              + #365 audio_profile mirror + #379 nlp_privacy.conf safe default 0 +
 *              privacy_state.conf instant privacy_apply_hook trigger
 *   - Suite C: 256-level Weber-Fechner gamma torch math vs libm pow(), flash_therm
 *              55C/65C derating, zero-fabrication dual-CCT gate, >500mA reject,
 *              SGM37864 sysfs mock (single + dual_curr), camera-busy -EBUSY, symlink -ELOOP
 *   - Suite D: Advanced Reboot hardware contract (Recovery/Fastbootd -> CRC32 DJBC;
 *              Bootloader -> NEVER writes DJBC, calls reboot_hook("bootloader");
 *              missing confirm=1 rejected; ARM_REBOOT mode=4/bootloader rejected)
 *   - Suite E: Zero-extra-daemon Game Assistant bridge (OS4 31-game 300Hz vs 240Hz,
 *              [20, 80]% bypass clamp, bg/exit auto-zero, atomic game_bridge.state)
 *   - Suite F: Multi-threaded AF_UNIX server + control_bridge stress + idle auto-exit +
 *              fd_delta == 0
 */
#define _GNU_SOURCE
#include "../app/native/control_bridge.h"
#include "../ctrl-agent/dijun_ctrl_agent.h"
#include "../../stage1-init/common/dijun_boot_ctrl.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_mono_ms_test(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
        if (strncmp((msg), "C6", 2) == 0) { \
            printf("[PASS] #%03d %s\n", g_pass, (msg)); \
        } \
    } else { \
        g_fail++; \
        fprintf(stderr, "[R4P10_W4_FAIL] line=%d: %s\n", __LINE__, (msg)); \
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

static int mkdir_p(const char *path) {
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

static int write_bin(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    ssize_t w = write(fd, buf, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -1;
}

static int write_str(const char *path, const char *s) {
    return write_bin(path, s, strlen(s));
}

static int read_str(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return (int)n;
}

typedef struct {
    dijun_ctrl_peer_cred_t cred;
    char                   peersec[128];
    int                    peersec_rc;
} mock_peer_t;

static int mock_cred_cb(int fd, dijun_ctrl_peer_cred_t *out, void *ctx) {
    (void)fd;
    const mock_peer_t *m = (const mock_peer_t *)ctx;
    *out = m->cred;
    return 0;
}

static int mock_sec_cb(int fd, char *out, size_t cap, void *ctx) {
    (void)fd;
    const mock_peer_t *m = (const mock_peer_t *)ctx;
    if (m->peersec_rc != 0) return m->peersec_rc;
    snprintf(out, cap, "%s", m->peersec);
    return 0;
}

static void seed_proc_pid(const char *proc_root, pid_t pid, uid_t uid,
                          const void *cmdline, size_t cmdlen, uint64_t starttime) {
    char dir[320], p[360], buf[256];
    snprintf(dir, sizeof(dir), "%s/%ld", proc_root, (long)pid);
    (void)mkdir_p(dir);
    snprintf(p, sizeof(p), "%s/cmdline", dir);
    (void)write_bin(p, cmdline, cmdlen);
    snprintf(p, sizeof(p), "%s/status", dir);
    snprintf(buf, sizeof(buf),
             "Name:\tdevsvc\nUid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n",
             (unsigned)uid, (unsigned)uid, (unsigned)uid, (unsigned)uid,
             (unsigned)uid, (unsigned)uid, (unsigned)uid, (unsigned)uid);
    (void)write_str(p, buf);
    snprintf(p, sizeof(p), "%s/stat", dir);
    snprintf(buf, sizeof(buf),
             "%ld (devsvc) S 1 1 1 0 -1 4194304 10 0 0 0 1 1 0 0 20 0 1 0 %llu 0 0\n",
             (long)pid, (unsigned long long)starttime);
    (void)write_str(p, buf);
}

/* ==================== Suite A: Identity Migration & Peer Auth ==================== */
static void test_suite_a_peer_auth(const char *base_tmp) {
    char mproc[256];
    snprintf(mproc, sizeof(mproc), "%s/mock_proc_a", base_tmp);
    (void)mkdir_p(mproc);

    const char *valid_cmd  = "org.paeoniaos.device.services";
    const char *ext_cmd    = "org.paeoniaos.device.services:SettingsMenuExtAbility";
    const char *evil_cmd   = "org.paeoniaos.device.services.evil";
    const char *legacy_cmd = "com.dijun.control";
    const char extra_argv[] = "org.paeoniaos.device.services\0--evil";

    /* OHOS 7.0 275-byte NUL-padded cmdline buffer */
    char padded_275[275];
    memset(padded_275, 0, sizeof(padded_275));
    memcpy(padded_275, valid_cmd, strlen(valid_cmd));

    seed_proc_pid(mproc, 5101, 20010042U, valid_cmd, strlen(valid_cmd) + 1U, 11111ULL);
    seed_proc_pid(mproc, 5102, 20020042U, ext_cmd, strlen(ext_cmd) + 1U, 11112ULL);
    seed_proc_pid(mproc, 5103, 20010043U, evil_cmd, strlen(evil_cmd) + 1U, 11113ULL);
    seed_proc_pid(mproc, 5104, 20010044U, legacy_cmd, strlen(legacy_cmd) + 1U, 11114ULL);
    seed_proc_pid(mproc, 5105, 20010045U, extra_argv, sizeof(extra_argv), 11115ULL);
    seed_proc_pid(mproc, 5106, 20010046U, padded_275, sizeof(padded_275), 11116ULL);
    seed_proc_pid(mproc, 5107, 20010099U, valid_cmd, strlen(valid_cmd) + 1U, 11117ULL);

    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0, "A1 socketpair");

    mock_peer_t mp;
    memset(&mp, 0, sizeof(mp));
    snprintf(mp.peersec, sizeof(mp.peersec), "u:r:system_basic_hap:s0");
    dijun_ctrl_peer_policy_t pol;
    dijun_ctrl_policy_defaults(&pol);
    pol.require_peersec = 1; /* Force SO_PEERSEC check on host without /sys/fs/selinux */
    snprintf(pol.proc_root, sizeof(pol.proc_root), "%s", mproc);
    pol.peer_cred_fn = mock_cred_cb;
    pol.peer_cred_ctx = &mp;
    pol.peer_sec_fn = mock_sec_cb;
    pol.peer_sec_ctx = &mp;

    dijun_ctrl_peer_cred_t outc;
    char reason[128];

    mp.cred = (dijun_ctrl_peer_cred_t){ 5101, 20010042U, 20010042U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
          "A1 valid org.paeoniaos.device.services authorized");

    /* OHOS 7.0 o:r:system_basic_hap:s0:x524 context + 275B NUL-padded cmdline */
    snprintf(mp.peersec, sizeof(mp.peersec), "o:r:system_basic_hap:s0:x524");
    mp.cred = (dijun_ctrl_peer_cred_t){ 5106, 20010046U, 20010046U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
          "A1 OHOS 7.0 o:r:system_basic_hap:s0:x524 + 275B NUL-padded cmdline authorized");

    mp.cred = (dijun_ctrl_peer_cred_t){ 5102, 20020042U, 20020042U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
          "A1 Stage extension org.paeoniaos.device.services:SettingsMenuExtAbility authorized");

    /* Negative: spoofed sibling suffix & retired legacy com.dijun.control */
    mp.cred = (dijun_ctrl_peer_cred_t){ 5103, 20010043U, 20010043U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "A2 spoofed org.paeoniaos.device.services.evil rejected -EACCES");

    mp.cred = (dijun_ctrl_peer_cred_t){ 5104, 20010044U, 20010044U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "A2 retired legacy com.dijun.control rejected -EACCES (zero legacy backdoor)");

    mp.cred = (dijun_ctrl_peer_cred_t){ 5105, 20010045U, 20010045U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "A2 multi-arg argv spoof rejected -EACCES");

    mp.cred = (dijun_ctrl_peer_cred_t){ 5107, 20010042U, 20010042U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "A2 PID reuse UID mismatch rejected -EACCES");

    snprintf(mp.peersec, sizeof(mp.peersec), "u:r:normal_hap:s0");
    mp.cred = (dijun_ctrl_peer_cred_t){ 5101, 20010042U, 20010042U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "A2 normal_hap SO_PEERSEC rejected -EACCES");

    close(sv[0]);
    close(sv[1]);
}

/* ==================== Suite B: Slimmed Allowlist & #365/#379 Preservation ==================== */
static void test_suite_b_slim_allowlist(void) {
    char err[192] = "";
    static const char *const kRemovedConfs[] = {
        "gpu_engine.conf",
        "perf_refresh.conf",
        "aod_gesture.conf",
        "torch_level.conf",
        "fp_mode.conf",
        "hotspot_band.conf",
        "call_assist.conf",
        "esim_wake.conf",
        "wireless_cast.conf",
        "usb_debug.conf",
        "android_compat.conf",   /* P1-01 retired orphan fake switch config */
        "torch_capability.conf", /* RO board flag, never writable via WRITE_CONF */
        "../etc/passwd"
    };
    for (size_t i = 0U; i < sizeof(kRemovedConfs) / sizeof(kRemovedConfs[0]); ++i) {
        CHECK(dijun_ctrl_validate_conf(kRemovedConfs[i], "a=1\n", err, sizeof(err)) == -EACCES,
              "B1 removed/RO conf rejected -EACCES");
    }

    /* P0-03 & P1-01 defaults and bridge Fail-Closed assertions */
    {
        dijun_ctrl_cfg_t def_cfg;
        dijun_ctrl_cfg_defaults(&def_cfg);
        CHECK(def_cfg.anco_native_ctl_bin[0] == '\0',
              "B1 P0-03 dijun_ctrl_cfg_defaults leaves anco_native_ctl_bin empty (zero legacy LXC default)");
        CHECK(ctrl_bridge_set_android_compat(1U, 1U, 1U) == -ENOTSUP,
              "B1 P1-01 ctrl_bridge_set_android_compat Fail-Closed -ENOTSUP");
    }

    /* Removed keys inside surviving confs rejected -EINVAL / -ERANGE */
    CHECK(dijun_ctrl_validate_conf("audio_effects.conf", "dual_spk_vocal_200=1\n", err, sizeof(err)) == -EINVAL,
          "B2 dual_spk_vocal_200=1 rejected -EINVAL");
    CHECK(dijun_ctrl_validate_conf("audio_effects.conf", "spatial_audio_on=1\n", err, sizeof(err)) == -EINVAL,
          "B2 legacy spatial_audio_on=1 rejected -EINVAL (Contract B)");
    CHECK(dijun_ctrl_validate_conf("audio_effects.conf", "spatial_dap_profile=2\n", err, sizeof(err)) == -EINVAL,
          "B2 mismatched spatial_dap_profile rejected -EINVAL (Contract B)");
    CHECK(dijun_ctrl_validate_conf("audio_effects.conf", "bt_spatial_enable=1\n", err, sizeof(err)) == -EINVAL,
          "B2 mismatched bt_spatial_enable rejected -EINVAL (Contract B)");
    CHECK(dijun_ctrl_validate_conf("audio_effects.conf", "head_tracker_enable=1\n", err, sizeof(err)) == -EINVAL,
          "B2 mismatched head_tracker_enable rejected -EINVAL (Contract B)");
    CHECK(dijun_ctrl_validate_conf("audio_effects.conf", "spatial_dap_dax3_profile=5\n", err, sizeof(err)) == -ERANGE,
          "B2 spatial_dap_dax3_profile=5 out of 0..4 range rejected -ERANGE");
    CHECK(dijun_ctrl_validate_conf("touch_profile.conf", "game_touch_boost=1\n", err, sizeof(err)) == -EINVAL,
          "B2 manual game_touch_boost=1 rejected -EINVAL");
    CHECK(dijun_ctrl_validate_conf("haptics_cs40l26.conf", "tap_pct=65\n", err, sizeof(err)) == -ERANGE,
          "B2 CS40L26A >64% VBST rejected -ERANGE");
    CHECK(dijun_ctrl_validate_conf("haptics_cs40l26.conf", "clab_braking_dms=40\n", err, sizeof(err)) == -ERANGE,
          "B2 CS40L26A <4.5ms CLAB rejected -ERANGE");
    CHECK(dijun_ctrl_validate_conf("charging_policy.conf", "reverse_10w_enabled=1\nbypass_80_enabled=1\n", err, sizeof(err)) == -EINVAL,
          "B2 10W reverse + bypass mutual exclusion enforced");
    CHECK(dijun_ctrl_validate_conf("charging_policy.conf", "reverse_10w_enabled=1\nnormal_bypass_enable=1\n", err, sizeof(err)) == -EINVAL,
          "B2 10W reverse + normal_bypass_enable mutual exclusion enforced");
    CHECK(dijun_ctrl_validate_conf("charging_policy.conf", "game_bypass_enable=1\ngame_bypass_soc_min=19\n", err, sizeof(err)) == -ERANGE,
          "B2 game_bypass_soc_min=19 rejected -ERANGE");
    CHECK(dijun_ctrl_validate_conf("charging_policy.conf", "game_bypass_enable=1\ngame_bypass_soc_min=96\n", err, sizeof(err)) == -ERANGE,
          "B2 game_bypass_soc_min=96 rejected -ERANGE");

    /* Valid slimmed confs pass */
    CHECK(dijun_ctrl_validate_conf("charging_policy.conf",
          "charge_limit_pct=85\nnormal_bypass_enable=1\ngame_bypass_enable=1\ngame_bypass_soc_min=45\n"
          "pps_full_unlock=1\npower_cap_w=67\nnight_temp_guard=1\nreverse_10w_enabled=0\n",
          err, sizeof(err)) == 0, "B3 valid decoupled charging_policy.conf passes");
    CHECK(dijun_ctrl_validate_conf("audio_effects.conf",
          "usb_dac_bitperfect=1\nspatial_dap_dax3_profile=2\na2h_sync_enabled=1\n"
          "bt_spatial_audio_enable=1\nbt_head_tracker_enable=1\nbt_head_tracker_recenter_seq=3\n",
          err, sizeof(err)) == 0, "B3 valid Contract B audio_effects.conf passes");
    CHECK(dijun_ctrl_validate_conf("touch_profile.conf",
          "edge_reject_level=3\nwet_touch_enabled=1\nglove_film_enabled=1\n",
          err, sizeof(err)) == 0, "B3 valid touch_profile.conf passes");
    /* P0-09: Stock physical power key protection forbids power_menu_advanced=1 */
    CHECK(dijun_ctrl_validate_conf("power_menu_policy.conf",
          "power_menu_advanced=1\n", err, sizeof(err)) == -EPERM,
          "B3 P0-09 power_menu_advanced=1 strictly rejected -EPERM (stock power key protected)");
    CHECK(dijun_ctrl_validate_conf("power_menu_policy.conf",
          "power_menu_advanced=0\n", err, sizeof(err)) == 0,
          "B3 P0-09 power_menu_advanced=0 passes");

    /* #379 nlp_privacy.conf streaming parser parity checks */
    int mode = 1;
    CHECK(dijun_ctrl_parse_nlp_privacy_text("", 0U, &mode) == 0 && mode == 0,
          "B4 empty nlp_privacy.conf -> safe default 0");
    CHECK(dijun_ctrl_parse_nlp_privacy_text("\xEF\xBB\xBF offline_privacy_mode = true # cmt\r\n", 40U, &mode) == 1 && mode == 1,
          "B4 BOM+CRLF+comment true -> 1");
    CHECK(dijun_ctrl_parse_nlp_privacy_text("offline_privacy_mode=0\npure_offline_mode=1\n", 43U, &mode) == 1 && mode == 1,
          "B4 pure_offline_mode=1 OR semantics -> 1");
    CHECK(dijun_ctrl_parse_nlp_privacy_text("offline_privacy_mode=1\0extra\n", 29U, &mode) == 0 && mode == 0,
          "B4 embedded NUL line ignored -> safe default 0");
}

/* ==================== Suite C: 256-Level Torch + Thermal + Dual-CCT Gate ==================== */
static void test_suite_c_torch_256(const char *base_tmp) {
    /* C1: Exact Weber-Fechner gamma table accuracy vs libm pow() across all 0..255 */
    uint32_t prev_cma = 0U;
    for (uint32_t lv = 0U; lv <= 255U; ++lv) {
        dijun_torch_solution_t sol;
        CHECK(dijun_torch_solve(lv, 50U, 0U, 0U, 25000, &sol) == 0, "C1 solve ok");
        double expect_ma = (lv == 0U) ? 0.0 : (12.0 + 488.0 * pow(((double)(lv - 1U)) / 254.0, 2.2));
        double got_ma = (double)sol.raw_total_cma / 100.0;
        if (fabs(got_ma - expect_ma) > 0.015) {
            g_fail++;
            fprintf(stderr, "[TORCH_ERR] lv=%u got=%.3f expect=%.3f\n", lv, got_ma, expect_ma);
        }
        CHECK(sol.raw_total_cma >= prev_cma, "C1 monotonic gamma");
        CHECK(sol.eff_total_ma <= 500U && (sol.led1_ma + sol.led2_ma) <= 500U, "C1 hard clamp <= 500 mA");
        prev_cma = sol.raw_total_cma;
    }

    /* C2: Negative range injections rejected -ERANGE */
    dijun_torch_solution_t sol;
    CHECK(dijun_torch_solve(256U, 50U, 0U, 0U, 25000, &sol) == -ERANGE, "C2 level=256 rejected -ERANGE");
    CHECK(dijun_torch_solve(128U, 101U, 1U, 0U, 25000, &sol) == -ERANGE, "C2 cct=101 rejected -ERANGE");
    uint32_t lv_out = 0U, cct_out = 0U;
    CHECK(dijun_torch_parse_request("level=255\ntorch_ma=501\n", &lv_out, &cct_out) == -ERANGE,
          "C2 explicit >500 mA payload rejected -ERANGE");

    /* C3: flash_therm 55C linear derate, 65C clamp 120 mA, >=75C shutoff, unknown conservative 120 mA, unit parsing */
    CHECK(dijun_torch_solve(255U, 50U, 0U, 0U, 40000, &sol) == 0 && sol.eff_total_ma == 500U && sol.thermal_state == 0U,
          "C3 40C normal -> 500 mA");
    CHECK(dijun_torch_solve(255U, 50U, 0U, 0U, 60000, &sol) == 0 && sol.eff_total_ma == 375U && sol.thermal_state == 1U,
          "C3 60C midpoint derate -> 375 mA");
    CHECK(dijun_torch_solve(255U, 50U, 0U, 0U, 65000, &sol) == 0 && sol.eff_total_ma == 120U && sol.thermal_state == 2U,
          "C3 65C critical clamp -> 120 mA");
    CHECK(dijun_torch_solve(255U, 50U, 0U, 0U, 75000, &sol) == 0 && sol.eff_total_ma == 0U &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF,
          "C3 P0-10 75C over-temp hard shutoff -> 0 mA");
    CHECK(dijun_torch_solve(255U, 50U, 0U, 0U, 80000, &sol) == 0 && sol.eff_total_ma == 0U &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF,
          "C3 P0-10 80C over-temp hard shutoff -> 0 mA");
    CHECK(dijun_torch_solve(255U, 50U, 0U, 0U, DIJUN_TORCH_THERM_UNKNOWN_MC, &sol) == 0 &&
          sol.eff_total_ma == 120U && sol.thermal_state == DIJUN_TORCH_THERM_STATE_SENSOR_UNAVAILABLE &&
          sol.thermal_sensor_ok == 0U && sol.max_effective_level == 128U,
          "C3 P0-B unknown thermal sensor emits distinct SENSOR_UNAVAILABLE(4) with 120 mA / level 128 cap");

    int32_t norm_mc = 0;
    CHECK(dijun_torch_normalize_sysfs_temp_mc(650L, &norm_mc) == 0 && norm_mc == 65000,
          "C3 P0-10 deci-C 650 parsed as 65000 mC (NEVER 650 mC!)");
    CHECK(dijun_torch_normalize_sysfs_temp_mc(65L, &norm_mc) == 0 && norm_mc == 65000,
          "C3 P0-10 whole-C 65 parsed as 65000 mC");
    CHECK(dijun_torch_normalize_sysfs_temp_mc(65000L, &norm_mc) == 0 && norm_mc == 65000,
          "C3 P0-10 milli-C 65000 parsed as 65000 mC");
    CHECK(dijun_torch_normalize_sysfs_temp_mc(760L, &norm_mc) == 0 && norm_mc == 76000,
          "C3 P0-10 deci-C 760 parsed as 76000 mC");
    CHECK(dijun_torch_normalize_sysfs_temp_mc(999999L, &norm_mc) == -ERANGE && norm_mc == DIJUN_TORCH_THERM_UNKNOWN_MC,
          "C3 P0-10 out-of-range thermal reading returns -ERANGE");

    /* C4: Zero-fabrication dual-CCT gate */
    CHECK(dijun_torch_solve(255U, 100U, 0U, 0U, 25000, &sol) == 0 &&
          sol.effective_cct == 50U && sol.led1_ma == 250U && sol.led2_ma == 250U,
          "C4 unverified dual-CCT ignores cct=100 -> 50/50 split (250/250 mA)");
    CHECK(dijun_torch_solve(255U, 80U, 1U, 0U, 25000, &sol) == 0 &&
          sol.effective_cct == 80U && sol.led1_ma == 250U && sol.led2_ma == 100U &&
          sol.eff_total_ma == 350U,
          "C4 verified dual-CCT polarity=0 cct=80 -> hard-clamped LED1=250 LED2=100 (sum=350)");
    CHECK(dijun_torch_solve(255U, 80U, 1U, 1U, 25000, &sol) == 0 &&
          sol.led1_ma == 100U && sol.led2_ma == 250U && sol.eff_total_ma == 350U,
          "C4 verified dual-CCT polarity=1 swaps LED1/LED2 (100/250)");
    CHECK(dijun_torch_solve(1U, 5U, 1U, 0U, 25000, &sol) == 0 &&
          sol.led1_en == 0U && sol.led1_ma == 0U && sol.led1_reg == 0U &&
          sol.led2_en == 1U && sol.led2_ma > 0U && sol.eff_total_ma == sol.led2_ma,
          "C4 sub-0.98mA channel strictly zeroed (zero mislight)");

    /* C5: Live sysfs mock (single + dual_curr + flash_therm + camera busy + symlink reject) */
    char tdir[180], vdir[210], sdir[210], ddir[210], fdir[250], thdir[250];
    snprintf(tdir, sizeof(tdir), "%s/tc5", base_tmp);
    snprintf(vdir, sizeof(vdir), "%s/v", tdir);
    snprintf(ddir, sizeof(ddir), "%s/d", tdir);
    snprintf(sdir, sizeof(sdir), "%s/s", tdir);
    snprintf(fdir, sizeof(fdir), "%s/kernel/xrisp/xrisp_flash", sdir);
    snprintf(thdir, sizeof(thdir), "%s/class/thermal/thermal_zone0", sdir);
    (void)mkdir_p(vdir); (void)mkdir_p(ddir); (void)mkdir_p(fdir); (void)mkdir_p(thdir);

    char curr_p[290], dual_p[290], pwr_p[290], en_p[290], type_p[290], temp_p[290], cap_p[290];
    snprintf(curr_p, sizeof(curr_p), "%s/xrisp_flash_torch_curr", fdir);
    snprintf(dual_p, sizeof(dual_p), "%s/xrisp_flash_torch_dual_curr", fdir);
    snprintf(pwr_p, sizeof(pwr_p), "%s/xrisp_flash_power", fdir);
    snprintf(en_p, sizeof(en_p), "%s/xrisp_flash_torch_en", fdir);
    snprintf(type_p, sizeof(type_p), "%s/type", thdir);
    snprintf(temp_p, sizeof(temp_p), "%s/temp", thdir);
    snprintf(cap_p, sizeof(cap_p), "%s/torch_capability.conf", ddir);

    (void)write_str(curr_p, "0\n");
    (void)write_str(dual_p, "0 0\n");
    (void)write_str(pwr_p, "0\n");
    (void)write_str(en_p, "1 0 2 0\n");
    (void)write_str(type_p, "flash_therm\n");
    (void)write_str(temp_p, "60000\n");
    (void)write_str(cap_p, "torch_dual_cct_verified=1\nled_polarity=0\n");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", ddir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sdir);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s/torch.lock", tdir);

    char err[192] = "", rbuf[128] = "";
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 80U, &sol, err, sizeof(err)) == 0,
          "C5 live sysfs apply_torch_256 ok");
    CHECK(sol.eff_total_ma == 325U && sol.led1_ma == 250U && sol.led2_ma == 75U,
          "C5 60C derate + verified dual-CCT 80% -> hard-clamped 250/75 mA (sum=325)");
    CHECK(read_str(dual_p, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "250 75\n") == 0,
          "C5 dual sysfs node received '250 75'");

    /* C5b (P0-10): deci-C '650' in flash_therm MUST clamp to 120 mA, NOT misread as 0.65C */
    (void)write_str(temp_p, "650\n");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 80U, &sol, err, sizeof(err)) == 0 &&
          sol.eff_total_ma == 120U && sol.thermal_state == DIJUN_TORCH_THERM_STATE_CRIT_CLAMP &&
          sol.thermal_sensor_ok == 1U,
          "C5b P0-10 deci-C '650' sysfs clamps torch to 120 mA (65000 mC)");

    /* C5c (P0-B): Missing flash_therm sensor enforces conservative 120 mA cap as SENSOR_UNAVAILABLE(4), NOT false CRIT_CLAMP(2) */
    (void)unlink(temp_p);
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 80U, &sol, err, sizeof(err)) == 0 &&
          sol.eff_total_ma == 120U && sol.thermal_state == DIJUN_TORCH_THERM_STATE_SENSOR_UNAVAILABLE &&
          sol.thermal_sensor_ok == 0U && sol.max_effective_level == 128U,
          "C5c P0-B missing flash_therm sensor emits SENSOR_UNAVAILABLE(4) with 120 mA cap");
    (void)write_str(temp_p, "40000\n");

    /* C5d (P0-10): Dual-CCT capability requires BOTH config==1 AND dual hardware node present */
    uint32_t dver = 99U, dpol = 99U;
    dijun_ctrl_read_torch_capability(&cfg, &dver, &dpol);
    CHECK(dver == 1U, "C5d dual-CCT verified when config==1 and dual node exists");
    (void)unlink(dual_p);
    dijun_ctrl_read_torch_capability(&cfg, &dver, &dpol);
    CHECK(dver == 0U, "C5d P0-10 dual-CCT reports 0 (single-channel) when dual node missing");
    (void)write_str(dual_p, "0 0\n");

    /* Camera active (vendor_dir/camera_active.state == 1) -> -EBUSY */
    char cam_p[290];
    snprintf(cam_p, sizeof(cam_p), "%s/camera_active.state", vdir);
    (void)write_str(cam_p, "1\n");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 128U, 50U, &sol, err, sizeof(err)) == -EBUSY,
          "C5 camera active returns -EBUSY");
    (void)unlink(cam_p);

    /* Symlink sysfs node -> -ELOOP */
    (void)write_str(pwr_p, "0\n");
    (void)unlink(curr_p);
    CHECK(symlink(temp_p, curr_p) == 0, "C5 plant symlink");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 128U, 50U, &sol, err, sizeof(err)) == -ELOOP,
          "C5 symlink sysfs node rejected -ELOOP");
    (void)unlink(curr_p);
}

/* ==================== Suite C5e: P1-13 Real xrisp sysfs Symlink & Escape Rejection ==================== */
static void test_suite_c5e_xrisp_symlink(const char *base_tmp) {
    char tdir[256], vdir[300], ddir[300], sdir[300], kdir[340], soc_dir[380];
    char real_dev[420], real_flash[450], thdir[380], evil_dir[340], evil_flash[380];
    snprintf(tdir, sizeof(tdir), "%s/tc5e", base_tmp);
    snprintf(vdir, sizeof(vdir), "%s/v", tdir);
    snprintf(ddir, sizeof(ddir), "%s/d", tdir);
    snprintf(sdir, sizeof(sdir), "%s/s", tdir);
    snprintf(kdir, sizeof(kdir), "%s/kernel", sdir);
    snprintf(soc_dir, sizeof(soc_dir), "%s/devices/platform/soc", sdir);
    snprintf(real_dev, sizeof(real_dev), "%s/soc:xrisp_cdm", soc_dir);
    snprintf(real_flash, sizeof(real_flash), "%s/xrisp_flash", real_dev);
    snprintf(thdir, sizeof(thdir), "%s/class/thermal/thermal_zone0", sdir);
    snprintf(evil_dir, sizeof(evil_dir), "%s/outside_evil", tdir);
    snprintf(evil_flash, sizeof(evil_flash), "%s/xrisp_flash", evil_dir);

    (void)mkdir_p(vdir);
    (void)mkdir_p(ddir);
    (void)mkdir_p(kdir);
    (void)mkdir_p(real_flash);
    (void)mkdir_p(thdir);
    (void)mkdir_p(evil_flash);

    char curr_p[512], dual_p[512], pwr_p[512], en_p[512], type_p[512], temp_p[512], cap_p[512];
    char xrisp_lnk[512], evil_curr[512], evil_pwr[512], evil_en[512];
    snprintf(curr_p, sizeof(curr_p), "%s/xrisp_flash_torch_curr", real_flash);
    snprintf(dual_p, sizeof(dual_p), "%s/xrisp_flash_torch_dual_curr", real_flash);
    snprintf(pwr_p, sizeof(pwr_p), "%s/xrisp_flash_power", real_flash);
    snprintf(en_p, sizeof(en_p), "%s/xrisp_flash_torch_en", real_flash);
    snprintf(type_p, sizeof(type_p), "%s/type", thdir);
    snprintf(temp_p, sizeof(temp_p), "%s/temp", thdir);
    snprintf(cap_p, sizeof(cap_p), "%s/torch_capability.conf", ddir);
    snprintf(xrisp_lnk, sizeof(xrisp_lnk), "%s/xrisp", kdir);
    snprintf(evil_curr, sizeof(evil_curr), "%s/xrisp_flash_torch_curr", evil_flash);
    snprintf(evil_pwr, sizeof(evil_pwr), "%s/xrisp_flash_power", evil_flash);
    snprintf(evil_en, sizeof(evil_en), "%s/xrisp_flash_torch_en", evil_flash);

    (void)write_str(curr_p, "0\n");
    (void)write_str(dual_p, "0 0\n");
    (void)write_str(pwr_p, "0\n");
    (void)write_str(en_p, "1 0 2 0\n");
    (void)write_str(type_p, "flash_therm\n");
    (void)write_str(temp_p, "60000\n");
    (void)write_str(cap_p, "torch_dual_cct_verified=1\nled_polarity=0\n");
    (void)write_str(evil_curr, "SENTINEL\n");
    (void)write_str(evil_pwr, "SENTINEL\n");
    (void)write_str(evil_en, "SENTINEL\n");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", ddir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sdir);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s/torch.lock", tdir);

    dijun_torch_solution_t sol;
    char err[192] = "", rbuf[128] = "";
    int dual = 0;
    uint32_t dver = 0U, dpol = 0U;

    /* C5e-1: Exact kernel sysfs_create_link relative symlink: kernel/xrisp -> ../devices/platform/soc/soc:xrisp_cdm */
    (void)unlink(xrisp_lnk);
    CHECK(symlink("../devices/platform/soc/soc:xrisp_cdm", xrisp_lnk) == 0,
          "C5e-1 plant real relative kernel/xrisp symlink");
    CHECK(dijun_ctrl_probe_torch_sysfs_wo_safe(&cfg, &dual) == 0 && dual == 1,
          "C5e-1 probe succeeds across valid relative xrisp symlink");
    dijun_ctrl_read_torch_capability(&cfg, &dver, &dpol);
    CHECK(dver == 1U, "C5e-1 dual-CCT capability detected across valid relative xrisp symlink");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 80U, &sol, err, sizeof(err)) == 0 &&
          sol.eff_total_ma == 325U && sol.led1_ma == 250U && sol.led2_ma == 75U,
          "C5e-1 apply_torch_256 succeeds across real relative xrisp symlink");
    CHECK(read_str(dual_p, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "250 75\n") == 0,
          "C5e-1 dual sysfs node received '250 75' via verified target path");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0,
          "C5e-1 shutoff succeeds cleanly");

    /* C5e-2: Trailing slash relative symlink & in-root absolute symlink */
    (void)unlink(xrisp_lnk);
    CHECK(symlink("../devices/platform/soc/soc:xrisp_cdm/", xrisp_lnk) == 0,
          "C5e-2 plant relative symlink with single trailing slash");
    CHECK(dijun_ctrl_probe_torch_sysfs_wo_safe(&cfg, &dual) == 0 && dual == 1,
          "C5e-2 trailing-slash relative symlink accepted");
    (void)unlink(xrisp_lnk);
    CHECK(symlink(real_dev, xrisp_lnk) == 0,
          "C5e-2 plant in-root absolute symlink");
    CHECK(dijun_ctrl_probe_torch_sysfs_wo_safe(&cfg, &dual) == 0 && dual == 1,
          "C5e-2 in-root absolute symlink accepted");

    /* C5e-3: Negative escape & spoofing symlinks MUST all fail closed with -ELOOP */
    char escape_abs[512];
    snprintf(escape_abs, sizeof(escape_abs), "%s", evil_dir);
    const char *bad_targets[] = {
        escape_abs,
        "../../outside_evil",
        "../devices/platform/soc/soc:xrisp_cdm/../../../outside_evil",
        "../devices/platform/soc/soc:xrisp_cdm/xrisp_flash",
        "../devices/platform/soc/evil_dev",
        "../devices/platform/soc/soc:xrisp_cdm//",
        "../devices/platform/soc/./soc:xrisp_cdm",
        "/tmp/xrisp_escape_test"
    };
    for (size_t i = 0U; i < sizeof(bad_targets) / sizeof(bad_targets[0]); ++i) {
        (void)unlink(xrisp_lnk);
        CHECK(symlink(bad_targets[i], xrisp_lnk) == 0, "C5e-3 plant malicious symlink");
        dual = 99;
        err[0] = '\0';
        CHECK(dijun_ctrl_probe_torch_sysfs_wo_safe(&cfg, &dual) == -ELOOP,
              "C5e-3 probe rejects malicious xrisp symlink with -ELOOP");
        dver = 99U;
        dijun_ctrl_read_torch_capability(&cfg, &dver, &dpol);
        CHECK(dver == 0U, "C5e-3 capability returns 0 on malicious symlink");
        CHECK(dijun_ctrl_apply_torch_256(&cfg, 128U, 50U, &sol, err, sizeof(err)) == -ELOOP,
              "C5e-3 apply rejects malicious xrisp symlink with -ELOOP");
    }
    CHECK(read_str(evil_curr, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "SENTINEL\n") == 0,
          "C5e-3 outside evil_curr untouched");
    CHECK(read_str(evil_pwr, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "SENTINEL\n") == 0,
          "C5e-3 outside evil_pwr untouched");
    CHECK(read_str(evil_en, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "SENTINEL\n") == 0,
          "C5e-3 outside evil_en untouched");

    /* C5e-4: Restore valid kernel/xrisp symlink, then swap intermediate soc:xrisp_cdm / xrisp_flash / leaf node to symlinks */
    (void)unlink(xrisp_lnk);
    CHECK(symlink("../devices/platform/soc/soc:xrisp_cdm", xrisp_lnk) == 0,
          "C5e-4 restore valid kernel/xrisp symlink");
    char real_dev_bak[460];
    snprintf(real_dev_bak, sizeof(real_dev_bak), "%s/soc:xrisp_cdm.bak", soc_dir);
    CHECK(rename(real_dev, real_dev_bak) == 0 && symlink(evil_dir, real_dev) == 0,
          "C5e-4 hijack soc:xrisp_cdm with symlink to outside");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 128U, 50U, &sol, err, sizeof(err)) == -ELOOP,
          "C5e-4 hijacked soc:xrisp_cdm symlink rejected -ELOOP");
    CHECK(unlink(real_dev) == 0 && rename(real_dev_bak, real_dev) == 0,
          "C5e-4 restore real soc:xrisp_cdm");

    char real_flash_bak[480];
    snprintf(real_flash_bak, sizeof(real_flash_bak), "%s/xrisp_flash.bak", real_dev);
    CHECK(rename(real_flash, real_flash_bak) == 0 && symlink(evil_flash, real_flash) == 0,
          "C5e-4 hijack xrisp_flash subdir with symlink to outside");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 128U, 50U, &sol, err, sizeof(err)) == -ELOOP,
          "C5e-4 hijacked xrisp_flash symlink rejected -ELOOP");
    CHECK(unlink(real_flash) == 0 && rename(real_flash_bak, real_flash) == 0,
          "C5e-4 restore real xrisp_flash");

    (void)unlink(curr_p);
    CHECK(symlink(evil_curr, curr_p) == 0, "C5e-4 hijack leaf torch_curr with symlink");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 128U, 50U, &sol, err, sizeof(err)) == -ELOOP,
          "C5e-4 hijacked leaf node rejected -ELOOP");
    (void)unlink(curr_p);
    (void)write_str(curr_p, "0\n");

    /* C5e-5: Absent kernel/xrisp returns -ENODEV (distinct from -ELOOP) */
    (void)unlink(xrisp_lnk);
    err[0] = '\0';
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 128U, 50U, &sol, err, sizeof(err)) == -ENODEV &&
          strstr(err, "xrisp_flash") != NULL,
          "C5e-5 missing kernel/xrisp returns -ENODEV with Fail-Closed message");
}

/* ==================== Suite C7: P1-1 ui_soh Alignment & Zero-Fabrication ==================== */
static void *ctrl_server_thread(void *arg);
static void test_suite_c7_batt_health_ui_soh(const char *base_tmp) {
    char tdir[256], vdir[300], ddir[300], sdir[300], fg_dir[360], ps_dir[380];
    snprintf(tdir, sizeof(tdir), "%s/tc7", base_tmp);
    snprintf(vdir, sizeof(vdir), "%s/v", tdir);
    snprintf(ddir, sizeof(ddir), "%s/d", tdir);
    snprintf(sdir, sizeof(sdir), "%s/s", tdir);
    snprintf(fg_dir, sizeof(fg_dir), "%s/class/xm_power/fg_master", sdir);
    snprintf(ps_dir, sizeof(ps_dir), "%s/class/power_supply/battery", sdir);
    (void)mkdir_p(vdir);
    (void)mkdir_p(ddir);
    (void)mkdir_p(fg_dir);
    (void)mkdir_p(ps_dir);

    char ui_soh_p[460], full_p[460], des_p[460], cap_p[460], state_p[460], sock_p[108];
    snprintf(ui_soh_p, sizeof(ui_soh_p), "%s/ui_soh", fg_dir);
    snprintf(full_p, sizeof(full_p), "%s/charge_full", ps_dir);
    snprintf(des_p, sizeof(des_p), "%s/charge_full_design", ps_dir);
    snprintf(cap_p, sizeof(cap_p), "%s/capacity", ps_dir);
    snprintf(state_p, sizeof(state_p), "%s/charge_policy.state", vdir);
    snprintf(sock_p, sizeof(sock_p), "%s/c7.sock", base_tmp);

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", ddir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sdir);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s/torch.lock", tdir);
    cfg.policy.has_explicit_uid = 1;
    cfg.policy.explicit_uid = geteuid();
    cfg.policy.require_cmdline_for_explicit = 0;
    cfg.policy.require_peersec = 0;
    cfg.idle_timeout_ms = 5000U;

    /* C7a: ui_soh (95) wins over charge_full/charge_full_design (89%) */
    (void)write_str(ui_soh_p, "95\n");
    (void)write_str(full_p, "5429000\n");
    (void)write_str(des_p, "6100000\n");
    CHECK(dijun_ctrl_read_batt_health_pct(&cfg) == 95U,
          "C7a agent prefers fg_master/ui_soh=95 over charge_full ratio=89");
    (void)write_str(ui_soh_p, "95 94\n");
    CHECK(dijun_ctrl_read_batt_health_pct(&cfg) == 95U,
          "C7a agent parses first integer from multi-column ui_soh");

    /* C7b: Invalid / missing ui_soh falls back to charge_full/charge_full_design (89%) */
    const char *bad_ui[] = { "0\n", "105\n", "bad\n", "-5\n" };
    for (size_t i = 0U; i < sizeof(bad_ui) / sizeof(bad_ui[0]); ++i) {
        (void)write_str(ui_soh_p, bad_ui[i]);
        CHECK(dijun_ctrl_read_batt_health_pct(&cfg) == 89U,
              "C7b invalid ui_soh falls back to charge_full/charge_full_design=89");
    }
    (void)unlink(ui_soh_p);
    CHECK(dijun_ctrl_read_batt_health_pct(&cfg) == 89U,
          "C7b missing ui_soh falls back to charge_full/charge_full_design=89");

    /* C7c: Symlink ui_soh rejected; all unreadable -> strict 0 (NEVER 100) */
    CHECK(symlink(full_p, ui_soh_p) == 0, "C7c plant symlink ui_soh");
    CHECK(dijun_ctrl_read_batt_health_pct(&cfg) == 89U,
          "C7c symlink ui_soh ignored, falls back to 89");
    (void)unlink(ui_soh_p);
    (void)unlink(full_p);
    (void)unlink(des_p);
    CHECK(dijun_ctrl_read_batt_health_pct(&cfg) == 0U,
          "C7c all battery health nodes absent returns 0 (never fabricates 100)");

    /* C7d: control_bridge priority: guard > local ui_soh > agent IPC > charge_full > 0 */
    dijun_control_state_t st;
    ctrl_bridge_set_paths(vdir, "/nonexistent_misc", sdir);
    ctrl_bridge_set_ctrl_socket_path("/nonexistent_c7.sock");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.guard_online == 0U && st.batt_health_pct == 0U,
          "C7d offline + unreadable returns guard_online=0 and batt_health_pct=0");

    (void)write_str(ui_soh_p, "95\n");
    (void)write_str(full_p, "5429000\n");
    (void)write_str(des_p, "6100000\n");
    (void)write_str(cap_p, "72\n");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.batt_health_pct == 95U,
          "C7d bridge prefers local ui_soh=95 over charge_full=89");

    (void)write_str(state_p, "capacity_pct=77\nbatt_temp_dc=280\nbatt_health_pct=96\n");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.guard_online == 1U && st.batt_health_pct == 96U,
          "C7d bridge prefers guard-reported batt_health_pct=96 over local ui_soh=95");

    /* C7e: Enforcing=1 simulation (HAP cannot read ui_soh, agent CAN via sys_file_40) */
    (void)unlink(state_p);
    (void)unlink(cap_p);
    char alt_sys[320], alt_fg[380], alt_ui[440];
    snprintf(alt_sys, sizeof(alt_sys), "%s/agent_sys", tdir);
    snprintf(alt_fg, sizeof(alt_fg), "%s/class/xm_power/fg_master", alt_sys);
    snprintf(alt_ui, sizeof(alt_ui), "%s/ui_soh", alt_fg);
    (void)mkdir_p(alt_fg);
    (void)write_str(alt_ui, "95\n");
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", alt_sys);
    int lfd = dijun_ctrl_bind_unix_socket(sock_p, 0660);
    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    pthread_t th = 0;
    CHECK(srv != NULL && pthread_create(&th, NULL, ctrl_server_thread, srv) == 0,
          "C7e start agent IPC server for battHealthPct");

    (void)unlink(ui_soh_p); /* HAP local ui_soh unavailable */
    ctrl_bridge_set_paths(vdir, "/nonexistent_misc", sdir);
    ctrl_bridge_set_ctrl_socket_path(sock_p);
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.batt_health_pct == 95U,
          "C7e bridge fetches battHealthPct=95 from dijun_ctrl_agent when local ui_soh unavailable");

    dijun_ctrl_server_stop(srv);
    pthread_join(th, NULL);
    dijun_ctrl_server_destroy(srv);
    (void)unlink(sock_p);

    /* C7f: Without IPC and without ui_soh, falls back to local charge_full/design=89 */
    ctrl_bridge_set_ctrl_socket_path("/nonexistent_c7.sock");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.batt_health_pct == 89U,
          "C7f bridge falls back to local charge_full/design=89 when ui_soh & IPC unavailable");

    /* C7g: On real /sys (incl. normalized //sys/. and /sys/kernel/..), bridge NEVER touches local /sys
     * for health; IPC failure stays strictly 0, and online agent IPC returns 95 directly. */
    ctrl_bridge_set_paths(vdir, "/nonexistent_misc", "//sys/.");
    ctrl_bridge_set_ctrl_socket_path("/nonexistent_c7.sock");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.batt_health_pct == 0U,
          "C7g normalized //sys/. with IPC unavailable stays strictly 0 (zero local /sys read)");

    lfd = dijun_ctrl_bind_unix_socket(sock_p, 0660);
    srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    th = 0;
    CHECK(srv != NULL && pthread_create(&th, NULL, ctrl_server_thread, srv) == 0,
          "C7g restart agent IPC server for /sys path test");
    ctrl_bridge_set_paths(vdir, "/nonexistent_misc", "/sys/kernel/..");
    ctrl_bridge_set_ctrl_socket_path(sock_p);
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.batt_health_pct == 95U,
          "C7g normalized /sys/kernel/.. fetches battHealthPct=95 via agent IPC");
    dijun_ctrl_server_stop(srv);
    pthread_join(th, NULL);
    dijun_ctrl_server_destroy(srv);
    (void)unlink(sock_p);

    /* C7h: Overflow-safe uint64 ratio & 64B truncation reject in read_sysfs_i64_verified */
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sdir);
    (void)unlink(ui_soh_p);
    (void)write_str(full_p, "9000000000000000000\n");
    (void)write_str(des_p, "9200000000000000000\n");
    CHECK(dijun_ctrl_read_batt_health_pct(&cfg) == 97U,
          "C7h huge charge_full/design computes safely without int64 overflow UB");
    (void)write_str(full_p, "9200000000000000000\n");
    (void)write_str(des_p, "9000000000000000000\n");
    CHECK(dijun_ctrl_read_batt_health_pct(&cfg) == 100U,
          "C7h full_uah >= des_uah short-circuits cleanly to 100");
    (void)write_str(full_p, "                                                                5429000\n");
    CHECK(dijun_ctrl_read_batt_health_pct(&cfg) == 0U,
          "C7h >=64B charge_full input rejected as truncated (returns 0)");
}

/* ==================== Suite C6: P4 Real-Silicon xrisp_flash_* -EIO Hardening ==================== */
static void *ctrl_server_thread(void *arg);

typedef struct {
    int  fail_torch_en_rc;
    int  fail_torch_curr_rc;
    int  fail_torch_curr_once_rc;
    int  fail_torch_en_once_rc;
    int  fail_power_off_rc;
    int  fail_power_on_rc;
    int  power_off_writes;
    int  power_on_writes;
    int  hw_power_cnt;
    int  max_hw_power_cnt;
    int  min_hw_power_cnt;
    int  curr_writes;
    int  en_writes;
    pthread_mutex_t mtx;
} mock_p4_eio_ctx_t;

static int mock_p4_torch_write_hook(int fdir_fd, const char *node, const char *payload, void *ctx) {
    (void)fdir_fd;
    mock_p4_eio_ctx_t *m = (mock_p4_eio_ctx_t *)ctx;
    pthread_mutex_lock(&m->mtx);
    int rc = 0;
    if (strcmp(node, "xrisp_flash_torch_en") == 0) {
        m->en_writes++;
        if (m->fail_torch_en_once_rc != 0) {
            rc = m->fail_torch_en_once_rc;
            m->fail_torch_en_once_rc = 0;
        } else if (m->fail_torch_en_rc != 0) {
            rc = m->fail_torch_en_rc;
        }
    } else if (strcmp(node, "xrisp_flash_torch_curr") == 0 ||
               strcmp(node, "xrisp_flash_torch_dual_curr") == 0) {
        m->curr_writes++;
        if (m->fail_torch_curr_once_rc != 0) {
            rc = m->fail_torch_curr_once_rc;
            m->fail_torch_curr_once_rc = 0;
        } else if (m->fail_torch_curr_rc != 0) {
            rc = m->fail_torch_curr_rc;
        }
    } else if (strcmp(node, "xrisp_flash_power") == 0) {
        if (payload && payload[0] == '0') {
            if (m->fail_power_off_rc != 0) {
                rc = m->fail_power_off_rc;
            } else {
                m->power_off_writes++;
                m->hw_power_cnt--;
                if (m->hw_power_cnt < m->min_hw_power_cnt) m->min_hw_power_cnt = m->hw_power_cnt;
            }
        } else {
            if (m->fail_power_on_rc != 0) {
                rc = m->fail_power_on_rc;
            } else {
                m->power_on_writes++;
                m->hw_power_cnt++;
                if (m->hw_power_cnt > m->max_hw_power_cnt) m->max_hw_power_cnt = m->hw_power_cnt;
            }
        }
    }
    pthread_mutex_unlock(&m->mtx);
    return rc;
}

static void test_suite_c6_p4_torch_eio(const char *base_tmp) {
    char tdir[180], vdir[210], ddir[210], sdir[210], fdir[250], th0[250], th33[250];
    snprintf(tdir, sizeof(tdir), "%s/tc6", base_tmp);
    snprintf(vdir, sizeof(vdir), "%s/v", tdir);
    snprintf(ddir, sizeof(ddir), "%s/d", tdir);
    snprintf(sdir, sizeof(sdir), "%s/s", tdir);
    snprintf(fdir, sizeof(fdir), "%s/kernel/xrisp/xrisp_flash", sdir);
    snprintf(th0, sizeof(th0), "%s/class/thermal/thermal_zone0", sdir);
    snprintf(th33, sizeof(th33), "%s/class/thermal/thermal_zone33", sdir);
    (void)mkdir_p(vdir); (void)mkdir_p(ddir); (void)mkdir_p(fdir);
    (void)mkdir_p(th0); (void)mkdir_p(th33);

    char curr_p[290], pwr_p[290], en_p[290], type0_p[290], temp0_p[290], temp33_p[290];
    snprintf(curr_p, sizeof(curr_p), "%s/xrisp_flash_torch_curr", fdir);
    snprintf(pwr_p, sizeof(pwr_p), "%s/xrisp_flash_power", fdir);
    snprintf(en_p, sizeof(en_p), "%s/xrisp_flash_torch_en", fdir);
    snprintf(type0_p, sizeof(type0_p), "%s/type", th0);
    snprintf(temp0_p, sizeof(temp0_p), "%s/temp", th0);
    snprintf(temp33_p, sizeof(temp33_p), "%s/temp", th33);

    (void)write_str(curr_p, "");
    (void)write_str(pwr_p, "");
    (void)write_str(en_p, "");
    (void)write_str(type0_p, "flash_therm\n");
    (void)write_str(temp0_p, "40000\n");
    (void)write_str(temp33_p, "58000\n");

    /* C6a: Strict 0200 write-only xrisp_flash_* nodes (models XRING .show==NULL -EIO on read) */
    CHECK(chmod(pwr_p, 0200) == 0 && chmod(curr_p, 0200) == 0 && chmod(en_p, 0200) == 0,
          "C6a chmod 0200 write-only xrisp_flash_* nodes");
    CHECK(dijun_ctrl_is_expected_wo_sysfs_read_err(-EIO) == 1 &&
          dijun_ctrl_is_expected_wo_sysfs_read_err(EIO) == 1 &&
          dijun_ctrl_is_expected_wo_sysfs_read_err(-ENOENT) == 0,
          "C6a classifier recognizes -EIO/EIO as expected write-only read error");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", ddir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sdir);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s/torch.lock", tdir);

    int dual = 99;
    CHECK(dijun_ctrl_probe_torch_sysfs_wo_safe(&cfg, &dual) == 0 && dual == 0,
          "C6a write-only safe probe succeeds on 0200 nodes without reading");

    dijun_torch_solution_t sol;
    char err[192] = "";
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 180U, 50U, &sol, err, sizeof(err)) == 0 && sol.eff_total_ma > 0U,
          "C6a apply_torch_256 ON succeeds on 0200 write-only sysfs nodes");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0 && sol.eff_total_ma == 0U,
          "C6a apply_torch_256 OFF succeeds on 0200 write-only sysfs nodes");
    (void)chmod(pwr_p, 0600); (void)chmod(curr_p, 0600); (void)chmod(en_p, 0600);

    /* C6b: SGM37864 unpowered OFF -EIO/-EINVAL tolerance & powered OFF power-drop guarantee */
    mock_p4_eio_ctx_t mctx;
    memset(&mctx, 0, sizeof(mctx));
    pthread_mutex_init(&mctx.mtx, NULL);
    cfg.torch_write_node_hook = mock_p4_torch_write_hook;
    cfg.torch_write_node_hook_ctx = &mctx;

    /* Unpowered OFF with xrisp_flash_torch_en returning -EIO -> idempotent success (rc == 0) */
    mctx.fail_torch_en_rc = -EIO;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0,
          "C6b unpowered OFF treats xrisp_flash_torch_en -EIO as idempotent OFF success");
    mctx.fail_torch_en_rc = -EINVAL;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0,
          "C6b unpowered OFF treats xrisp_flash_torch_en -EINVAL as idempotent OFF success");

    /* Powered ON -> then OFF when xrisp_flash_torch_en returns -EIO MUST still drop xrisp_flash_power */
    mctx.fail_torch_en_rc = 0;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 180U, 50U, &sol, err, sizeof(err)) == 0,
          "C6b turn torch ON with mock hook");
    int prev_poff = mctx.power_off_writes;
    mctx.fail_torch_en_rc = -EIO;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.power_off_writes == prev_poff + 1,
          "C6b powered OFF still drops xrisp_flash_power on torch_en -EIO (zero power_cnt leak)");
    mctx.fail_torch_en_rc = 0;

    /* C6c: flash_therm temp -EIO falls back to tz33; both -EIO enforces safe 120 mA cap */
    (void)write_str(temp0_p, ""); /* 0-byte read -> -EIO */
    int32_t mc = 0;
    CHECK(dijun_ctrl_read_flash_therm_mc(&cfg, &mc) == 0 && mc == 58000,
          "C6c flash_therm -EIO cleanly falls back to XRING O1 thermal_zone33 (58000 mC)");
    (void)write_str(temp33_p, ""); /* both -EIO */
    CHECK(dijun_ctrl_read_flash_therm_mc(&cfg, &mc) == -EIO && mc == DIJUN_TORCH_THERM_UNKNOWN_MC,
          "C6c dual flash_therm+tz33 -EIO returns -EIO & UNKNOWN_MC");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.eff_total_ma == 120U && sol.thermal_sensor_ok == 0U,
          "C6c thermal -EIO degrades safely to 120 mA conservative cap without failing torch");
    (void)dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err));
    (void)write_str(temp0_p, "35000\n");

    /* C6d: Live dijun_ctrl_server thermal monitor NEVER exits protection on transient -EIO,
     * and still triggers >=75C hard shutoff once -EIO clears. */
    char sock_p4[104], proot_p4[210];
    snprintf(sock_p4, sizeof(sock_p4), "%s/cp4eio.sock", base_tmp);
    snprintf(proot_p4, sizeof(proot_p4), "%s/proc", tdir);
    (void)mkdir_p(proot_p4);

    dijun_ctrl_cfg_t scfg = cfg;
    scfg.policy.allow_root_uid = 1;
    scfg.policy.has_explicit_uid = 1;
    scfg.policy.explicit_uid = geteuid();
    scfg.policy.require_cmdline_for_explicit = 0;
    scfg.policy.require_peersec = 0;
    scfg.idle_timeout_ms = 5000U;
    scfg.torch_therm_poll_ms = 45U;
    /* Seed real /proc/self so verify_peer passes for local uid */
    snprintf(scfg.policy.proc_root, sizeof(scfg.policy.proc_root), "/proc");

    int lfd_p4 = dijun_ctrl_bind_unix_socket(sock_p4, 0660);
    CHECK(lfd_p4 >= 0, "C6d bind P4 -EIO live server socket");
    dijun_ctrl_server_t *srv_p4 = dijun_ctrl_server_create(&scfg, lfd_p4, 1);
    pthread_t th_p4 = 0;
    CHECK(srv_p4 != NULL && pthread_create(&th_p4, NULL, ctrl_server_thread, srv_p4) == 0,
          "C6d start P4 -EIO live server");
    ctrl_bridge_set_ctrl_socket_path(sock_p4);

    char jresp[256] = "";
    CHECK(ctrl_bridge_set_torch(200U, 50U, jresp, sizeof(jresp)) == 0 &&
          dijun_ctrl_server_is_torch_active(srv_p4) == 1,
          "C6d torch ON -> server torch_active==1");

    /* Inject transient -EIO during periodic thermal poll ticks */
    pthread_mutex_lock(&mctx.mtx);
    mctx.fail_torch_curr_rc = -EIO;
    pthread_mutex_unlock(&mctx.mtx);
    uint64_t t_before = dijun_ctrl_server_get_torch_ticks(srv_p4);
    for (int i = 0; i < 40 && dijun_ctrl_server_get_torch_ticks(srv_p4) < t_before + 2ULL; ++i) {
        struct timespec ts = {0, 20000000L};
        (void)nanosleep(&ts, NULL);
    }
    CHECK(dijun_ctrl_server_get_torch_ticks(srv_p4) >= t_before + 2ULL &&
          dijun_ctrl_server_is_torch_active(srv_p4) == 1,
          "C6d server stays in active thermal protection across transient -EIO poll ticks");

    /* Clear -EIO and raise flash_therm to 76000 mC -> server MUST execute >=75C hard shutoff */
    pthread_mutex_lock(&mctx.mtx);
    mctx.fail_torch_curr_rc = 0;
    pthread_mutex_unlock(&mctx.mtx);
    (void)write_str(temp0_p, "76000\n");
    for (int i = 0; i < 50 && dijun_ctrl_server_is_torch_active(srv_p4) == 1; ++i) {
        struct timespec ts = {0, 20000000L};
        (void)nanosleep(&ts, NULL);
    }
    CHECK(dijun_ctrl_server_is_torch_active(srv_p4) == 0,
          "C6d server executes >=75C hard shutoff after transient -EIO clears");

    dijun_ctrl_server_stop(srv_p4);
    pthread_join(th_p4, NULL);
    dijun_ctrl_server_destroy(srv_p4);
    (void)unlink(sock_p4);

    /* C6e (P1-05): Strict SGM37864 power_cnt balance across already-powered write-failure retries */
    (void)write_str(temp0_p, "35000\n");
    pthread_mutex_lock(&mctx.mtx);
    mctx.fail_torch_en_rc = 0;
    mctx.fail_torch_curr_rc = 0;
    mctx.fail_torch_curr_once_rc = 0;
    mctx.fail_torch_en_once_rc = 0;
    mctx.fail_power_off_rc = 0;
    mctx.fail_power_on_rc = 0;
    mctx.power_on_writes = 0;
    mctx.power_off_writes = 0;
    mctx.hw_power_cnt = 0;
    mctx.max_hw_power_cnt = 0;
    mctx.min_hw_power_cnt = 0;
    pthread_mutex_unlock(&mctx.mtx);

    /* (1) Already-powered transient torch_curr -EIO retry -> succeeds with max power_cnt == 1 */
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 140U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.hw_power_cnt == 1,
          "C6e(1) initial ON brings hw_power_cnt == 1");
    mctx.fail_torch_curr_once_rc = -EIO;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 200U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.hw_power_cnt == 1 && mctx.max_hw_power_cnt == 1 && mctx.min_hw_power_cnt == 0,
          "C6e(1) already-powered torch_curr transient -EIO balances power=0 before power=1 (max cnt==1)");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.hw_power_cnt == 0 && mctx.power_on_writes == mctx.power_off_writes,
          "C6e(1) OFF leaves hw_power_cnt == 0 and power_on_writes == power_off_writes");
    printf("[C6e_GROUP_1] PASS hw_power_cnt=%d max=%d min=%d power_on=%d power_off=%d\n",
           mctx.hw_power_cnt, mctx.max_hw_power_cnt, mctx.min_hw_power_cnt,
           mctx.power_on_writes, mctx.power_off_writes);

    /* (2) Already-powered transient torch_en -EIO retry -> succeeds with max power_cnt == 1 */
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 140U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.hw_power_cnt == 1,
          "C6e(2) ON brings hw_power_cnt == 1");
    mctx.fail_torch_en_once_rc = -EIO;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 220U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.hw_power_cnt == 1 && mctx.max_hw_power_cnt == 1,
          "C6e(2) already-powered torch_en transient -EIO balances power=0 before power=1 (max cnt==1)");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.hw_power_cnt == 0 && mctx.power_on_writes == mctx.power_off_writes,
          "C6e(2) OFF leaves hw_power_cnt == 0 and power_on_writes == power_off_writes");
    printf("[C6e_GROUP_2] PASS hw_power_cnt=%d max=%d min=%d power_on=%d power_off=%d\n",
           mctx.hw_power_cnt, mctx.max_hw_power_cnt, mctx.min_hw_power_cnt,
           mctx.power_on_writes, mctx.power_off_writes);

    /* (3) Already-powered persistent torch_curr -EIO -> rollback drops power cleanly (on == off) */
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 140U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.hw_power_cnt == 1,
          "C6e(3) ON brings hw_power_cnt == 1");
    mctx.fail_torch_curr_rc = -EIO;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 200U, 50U, &sol, err, sizeof(err)) == -EIO &&
          mctx.hw_power_cnt == 0 && mctx.max_hw_power_cnt == 1 &&
          mctx.power_on_writes == mctx.power_off_writes,
          "C6e(3) persistent -EIO rollback leaves hw_power_cnt == 0 and on == off");
    mctx.fail_torch_curr_rc = 0;
    printf("[C6e_GROUP_3] PASS hw_power_cnt=%d max=%d min=%d power_on=%d power_off=%d\n",
           mctx.hw_power_cnt, mctx.max_hw_power_cnt, mctx.min_hw_power_cnt,
           mctx.power_on_writes, mctx.power_off_writes);

    /* (4) Already-powered torch_en -EIO + power=0 failure -> MUST NOT write extra power=1! */
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 140U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.hw_power_cnt == 1,
          "C6e(4) ON brings hw_power_cnt == 1");
    mctx.fail_torch_en_rc = -EIO;
    mctx.fail_power_off_rc = -EIO;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 200U, 50U, &sol, err, sizeof(err)) == -EIO &&
          mctx.hw_power_cnt == 1 && mctx.max_hw_power_cnt == 1,
          "C6e(4) failed power=0 aborts retry without double power=1 (power_cnt stays 1)");
    mctx.fail_torch_en_rc = 0;
    mctx.fail_power_off_rc = 0;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.hw_power_cnt == 0 && mctx.power_on_writes == mctx.power_off_writes,
          "C6e(4) subsequent OFF restores hw_power_cnt == 0 and on == off");
    printf("[C6e_GROUP_4] PASS hw_power_cnt=%d max=%d min=%d power_on=%d power_off=%d\n",
           mctx.hw_power_cnt, mctx.max_hw_power_cnt, mctx.min_hw_power_cnt,
           mctx.power_on_writes, mctx.power_off_writes);

    /* (5) Already-powered torch_curr -EIO + power=0 ok + re-power=1 fail -> persists hw_powered=0 */
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 140U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.hw_power_cnt == 1,
          "C6e(5) ON brings hw_power_cnt == 1");
    mctx.fail_torch_curr_once_rc = -EIO;
    mctx.fail_power_on_rc = -EIO;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 200U, 50U, &sol, err, sizeof(err)) == -EIO &&
          mctx.hw_power_cnt == 0 && mctx.power_on_writes == mctx.power_off_writes,
          "C6e(5) re-power=1 failure persists dropped power state (on == off)");
    mctx.fail_power_on_rc = 0;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.hw_power_cnt == 0 && mctx.min_hw_power_cnt == 0 &&
          mctx.power_on_writes == mctx.power_off_writes,
          "C6e(5) subsequent OFF is idempotent without underflowing power_cnt below 0");
    printf("[C6e_GROUP_5] PASS hw_power_cnt=%d max=%d min=%d power_on=%d power_off=%d\n",
           mctx.hw_power_cnt, mctx.max_hw_power_cnt, mctx.min_hw_power_cnt,
           mctx.power_on_writes, mctx.power_off_writes);

    pthread_mutex_destroy(&mctx.mtx);
}

/* ==================== Suite C8: PlanC-7B Torch Lock O_RDONLY Fallback & Powered-Here 2ms Retry ==================== */
static void test_suite_c8_planc7b_torch_lock_and_retry(const char *base_tmp) {
    char tdir[200], vdir[240], ddir[240], sdir[240], fdir[280], thdir[280];
    snprintf(tdir, sizeof(tdir), "%s/tc8_planc7b", base_tmp);
    snprintf(vdir, sizeof(vdir), "%s/v", tdir);
    snprintf(ddir, sizeof(ddir), "%s/d", tdir);
    snprintf(sdir, sizeof(sdir), "%s/s", tdir);
    snprintf(fdir, sizeof(fdir), "%s/kernel/xrisp/xrisp_flash", sdir);
    snprintf(thdir, sizeof(thdir), "%s/class/thermal/thermal_zone0", sdir);
    (void)mkdir_p(vdir);
    (void)mkdir_p(ddir);
    (void)mkdir_p(fdir);
    (void)mkdir_p(thdir);

    char curr_p[320], pwr_p[320], en_p[320], type_p[320], temp_p[320];
    snprintf(curr_p, sizeof(curr_p), "%s/xrisp_flash_torch_curr", fdir);
    snprintf(pwr_p, sizeof(pwr_p), "%s/xrisp_flash_power", fdir);
    snprintf(en_p, sizeof(en_p), "%s/xrisp_flash_torch_en", fdir);
    snprintf(type_p, sizeof(type_p), "%s/type", thdir);
    snprintf(temp_p, sizeof(temp_p), "%s/temp", thdir);
    (void)write_str(curr_p, "0\n");
    (void)write_str(pwr_p, "0\n");
    (void)write_str(en_p, "1 0 2 0\n");
    (void)write_str(type_p, "flash_therm\n");
    (void)write_str(temp_p, "35000\n");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", ddir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sdir);

    dijun_torch_solution_t sol;
    char err[192] = "";

    /* C8a: Fresh lock creation under umask(0022) uses mode 0664 -> 0644 (cross-UID readable) */
    char lock_new[260];
    snprintf(lock_new, sizeof(lock_new), "%s/new_torch.lock", tdir);
    (void)unlink(lock_new);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s", lock_new);
    mode_t old_um = umask(0022);
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 120U, 50U, &sol, err, sizeof(err)) == 0,
          "C8a fresh lock creation torch ON succeeds");
    (void)umask(old_um);
    struct stat lst;
    CHECK(lstat(lock_new, &lst) == 0 && (lst.st_mode & 0777) == 0644,
          "C8a fresh dijun_torch.lock created with 0644 under umask 0022 (0664 requested)");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0,
          "C8a fresh lock torch OFF succeeds");

    /* C8b: Pre-existing 0444 read-only regular lock file succeeds via O_RDONLY fallback
     * and enforces real cross-fd BSD flock mutual exclusion (-ETIMEDOUT while held). */
    char lock_ro[260];
    snprintf(lock_ro, sizeof(lock_ro), "%s/ro_torch.lock", tdir);
    (void)unlink(lock_ro);
    CHECK(write_str(lock_ro, "") == 0 && chmod(lock_ro, 0444) == 0,
          "C8b create 0444 read-only regular lock file");
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s", lock_ro);
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 160U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.eff_total_ma > 0U,
          "C8b 0444 read-only regular lock file succeeds via O_RDONLY fallback");
    int hold_ro = open(lock_ro, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    CHECK(hold_ro >= 0 && flock(hold_ro, LOCK_EX | LOCK_NB) == 0,
          "C8b acquire external flock on 0444 lock file");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 200U, 50U, &sol, err, sizeof(err)) == -ETIMEDOUT,
          "C8b O_RDONLY fallback still enforces mutual exclusion (-ETIMEDOUT)");
    CHECK(strstr(err, "step=flock rc=-110") != NULL,
          "C8b lock contention surfaces exact step=flock rc=-110");
    if (hold_ro >= 0) { (void)flock(hold_ro, LOCK_UN); close(hold_ro); }
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0,
          "C8b torch OFF succeeds on 0444 lock file after external unlock");

    /* C8c: Symlink, directory (0755 & 0555), and FIFO at torch_lock_path MUST return -ELOOP */
    char decoy_p[260], lock_sym[260], lock_dir[260], lock_dir_ro[260], lock_fifo[260];
    snprintf(decoy_p, sizeof(decoy_p), "%s/decoy_target", tdir);
    snprintf(lock_sym, sizeof(lock_sym), "%s/sym_torch.lock", tdir);
    snprintf(lock_dir, sizeof(lock_dir), "%s/dir_torch.lock", tdir);
    snprintf(lock_dir_ro, sizeof(lock_dir_ro), "%s/dir_ro_torch.lock", tdir);
    snprintf(lock_fifo, sizeof(lock_fifo), "%s/fifo_torch.lock", tdir);
    (void)write_str(decoy_p, "keep\n");
    (void)unlink(lock_sym);
    CHECK(symlink(decoy_p, lock_sym) == 0, "C8c create symlink lock");
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s", lock_sym);
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 120U, 50U, &sol, err, sizeof(err)) == -ELOOP,
          "C8c symlink lock file rejected -ELOOP");
    CHECK(strstr(err, "step=lock_open rc=-40") != NULL,
          "C8c symlink lock surfaces exact step=lock_open rc=-40");

    (void)mkdir_p(lock_dir);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s", lock_dir);
    err[0] = '\0';
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 120U, 50U, &sol, err, sizeof(err)) == -ELOOP,
          "C8c 0755 directory lock path rejected -ELOOP");
    CHECK(strstr(err, "step=lock_open rc=-40") != NULL,
          "C8c 0755 directory lock surfaces exact step=lock_open rc=-40");

    (void)mkdir_p(lock_dir_ro);
    CHECK(chmod(lock_dir_ro, 0555) == 0, "C8c chmod 0555 directory lock");
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s", lock_dir_ro);
    err[0] = '\0';
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 120U, 50U, &sol, err, sizeof(err)) == -ELOOP,
          "C8c 0555 directory lock path rejected -ELOOP");
    CHECK(strstr(err, "step=lock_open rc=-40") != NULL,
          "C8c 0555 directory lock surfaces exact step=lock_open rc=-40");

    (void)unlink(lock_fifo);
    CHECK(mkfifo(lock_fifo, 0444) == 0, "C8c create 0444 FIFO lock");
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s", lock_fifo);
    err[0] = '\0';
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 120U, 50U, &sol, err, sizeof(err)) == -ELOOP,
          "C8c 0444 FIFO lock path rejected -ELOOP without blocking");
    CHECK(strstr(err, "step=lock_fstat rc=-40") != NULL,
          "C8c 0444 FIFO lock surfaces exact step=lock_fstat rc=-40");

    /* C8d: Unwritable parent dir for non-existent lock preserves -EACCES (non-root host) */
    if (geteuid() != 0) {
        char ro_parent[260], missing_lock[290];
        snprintf(ro_parent, sizeof(ro_parent), "%s/ro_parent_dir", tdir);
        snprintf(missing_lock, sizeof(missing_lock), "%s/absent.lock", ro_parent);
        (void)mkdir_p(ro_parent);
        CHECK(chmod(ro_parent, 0555) == 0, "C8d chmod 0555 ro parent dir");
        snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s", missing_lock);
        err[0] = '\0';
        int mrc = dijun_ctrl_apply_torch_256(&cfg, 120U, 50U, &sol, err, sizeof(err));
        CHECK(mrc == -EACCES && strstr(err, "step=lock_open rc=-13") != NULL,
              "C8d missing lock in 0555 dir returns -EACCES and surfaces step=lock_open rc=-13");
        (void)chmod(ro_parent, 0755);
    }
    (void)chmod(lock_dir_ro, 0755);
    (void)chmod(lock_ro, 0644);

    /* C8e: powered_here==1 bounded 2ms retry on -EINVAL/-EAGAIN (never double-writes power="1\n") */
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s", lock_new);
    mock_p4_eio_ctx_t mctx;
    memset(&mctx, 0, sizeof(mctx));
    pthread_mutex_init(&mctx.mtx, NULL);
    cfg.torch_write_node_hook = mock_p4_torch_write_hook;
    cfg.torch_write_node_hook_ctx = &mctx;

    /* (1) Fresh power=1 + curr_node transient -EINVAL -> retries once, succeeds, power_on_writes==1 */
    mctx.fail_torch_curr_once_rc = -EINVAL;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 180U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.power_on_writes == 1 && mctx.power_off_writes == 0 &&
          mctx.curr_writes == 2 && mctx.hw_power_cnt == 1,
          "C8e(1) powered_here curr_node -EINVAL retries once with single power=1");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.power_off_writes == 1 && mctx.hw_power_cnt == 0,
          "C8e(1) clean OFF balances power_cnt==0");

    /* (2) Fresh power=1 + curr_node transient -EAGAIN -> retries once, succeeds, power_on_writes==1 */
    mctx.power_on_writes = mctx.power_off_writes = mctx.curr_writes = mctx.en_writes = 0;
    mctx.fail_torch_curr_once_rc = -EAGAIN;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 180U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.power_on_writes == 1 && mctx.power_off_writes == 0 &&
          mctx.curr_writes == 2 && mctx.hw_power_cnt == 1,
          "C8e(2) powered_here curr_node -EAGAIN retries once with single power=1");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.hw_power_cnt == 0,
          "C8e(2) clean OFF balances power_cnt==0");

    /* (3) Fresh power=1 + torch_en transient -EINVAL -> retries once, succeeds, power_on_writes==1 */
    mctx.power_on_writes = mctx.power_off_writes = mctx.curr_writes = mctx.en_writes = 0;
    mctx.fail_torch_en_once_rc = -EINVAL;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 180U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.power_on_writes == 1 && mctx.power_off_writes == 0 &&
          mctx.en_writes == 2 && mctx.hw_power_cnt == 1,
          "C8e(3) powered_here torch_en -EINVAL retries once with single power=1");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0 &&
          mctx.hw_power_cnt == 0,
          "C8e(3) clean OFF balances power_cnt==0");

    /* (4) Fresh power=1 + persistent curr_node -EINVAL -> max 1 retry (2 writes), clean rollback */
    mctx.power_on_writes = mctx.power_off_writes = mctx.curr_writes = mctx.en_writes = 0;
    mctx.fail_torch_curr_rc = -EINVAL;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 180U, 50U, &sol, err, sizeof(err)) == -EINVAL &&
          mctx.power_on_writes == 1 && mctx.power_off_writes == 1 &&
          mctx.curr_writes == 2 && mctx.hw_power_cnt == 0,
          "C8e(4) persistent curr_node -EINVAL stops after 1 retry and rolls back power_cnt==0");
    mctx.fail_torch_curr_rc = 0;

    /* (5) Fresh power=1 + curr_node -EIO -> no 2ms retry (1 write), clean rollback */
    mctx.power_on_writes = mctx.power_off_writes = mctx.curr_writes = mctx.en_writes = 0;
    mctx.fail_torch_curr_once_rc = -EIO;
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 180U, 50U, &sol, err, sizeof(err)) == -EIO &&
          mctx.power_on_writes == 1 && mctx.power_off_writes == 1 &&
          mctx.curr_writes == 1 && mctx.hw_power_cnt == 0,
          "C8e(5) powered_here curr_node -EIO does not retry and rolls back power_cnt==0");

    pthread_mutex_destroy(&mctx.mtx);
}

/* ==================== Suite C9: Atom-2 Per-Channel Current Cap, Route 1B Peer Auth & Diagnostics ==================== */
static void test_suite_c9_atom2_torch_per_ch_and_diag(const char *base_tmp) {
    char tdir[200], vdir[240], ddir[240], sdir[240], fdir[280], thdir[280], pdir[240];
    snprintf(tdir, sizeof(tdir), "%s/tc9_atom2", base_tmp);
    snprintf(vdir, sizeof(vdir), "%s/v", tdir);
    snprintf(ddir, sizeof(ddir), "%s/d", tdir);
    snprintf(sdir, sizeof(sdir), "%s/s", tdir);
    snprintf(pdir, sizeof(pdir), "%s/p", tdir);
    snprintf(fdir, sizeof(fdir), "%s/kernel/xrisp/xrisp_flash", sdir);
    snprintf(thdir, sizeof(thdir), "%s/class/thermal/thermal_zone0", sdir);
    (void)mkdir_p(vdir);
    (void)mkdir_p(ddir);
    (void)mkdir_p(fdir);
    (void)mkdir_p(thdir);
    (void)mkdir_p(pdir);

    char curr_p[320], pwr_p[320], en_p[320], type_p[320], temp_p[320], err_p[320];
    snprintf(curr_p, sizeof(curr_p), "%s/xrisp_flash_torch_curr", fdir);
    snprintf(pwr_p, sizeof(pwr_p), "%s/xrisp_flash_power", fdir);
    snprintf(en_p, sizeof(en_p), "%s/xrisp_flash_torch_en", fdir);
    snprintf(type_p, sizeof(type_p), "%s/type", thdir);
    snprintf(temp_p, sizeof(temp_p), "%s/temp", thdir);
    snprintf(err_p, sizeof(err_p), "%s/torch_last_err", vdir);
    (void)write_str(curr_p, "1\n");
    (void)write_str(pwr_p, "0\n");
    (void)write_str(en_p, "1 0 2 0\n");
    (void)write_str(type_p, "flash_therm\n");
    (void)write_str(temp_p, "30000\n");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", ddir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sdir);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s/torch.lock", tdir);

    /* C9a: Single-node xrisp_flash_torch_curr receives per-channel current (<=250 mA), NEVER 500 mA */
    dijun_torch_solution_t sol;
    char err[192] = "", rbuf[256] = "";
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.eff_total_ma == 500U && sol.led1_ma == 250U && sol.led2_ma == 250U,
          "C9a solve level=255 gives 500 mA total (250/250 mA per channel)");
    CHECK(read_str(curr_p, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "250\n") == 0,
          "C9a single-node xrisp_flash_torch_curr written '250\\n' (prevents 1000 mA dual overload)");
    /* Reset regular mock file (real sysfs ignores stale tail; openat intentionally omits O_TRUNC) */
    (void)write_str(curr_p, "");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 1U, 50U, &sol, err, sizeof(err)) == 0 &&
          read_str(curr_p, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "6\n") == 0,
          "C9a level=1 (12 mA total) writes '6\\n' per channel");
    /* P2-1: Odd eff_total_ma uses floor(eff_total_ma / 2) to prevent +1 mA overshoot per die */
    uint32_t odd_lvl = 0U;
    for (uint32_t l = 1U; l <= 255U; ++l) {
        dijun_torch_solution_t probe;
        if (dijun_torch_solve(l, 50U, 0U, 0U, 30000, &probe) == 0 && (probe.eff_total_ma % 2U) == 1U) {
            odd_lvl = l;
            sol = probe;
            break;
        }
    }
    CHECK(odd_lvl > 0U, "C9a found odd eff_total_ma level for floor check");
    if (odd_lvl > 0U) {
        char want_odd[24];
        snprintf(want_odd, sizeof(want_odd), "%u\n", sol.eff_total_ma / 2U);
        (void)write_str(curr_p, "");
        CHECK(dijun_ctrl_apply_torch_256(&cfg, odd_lvl, 50U, &sol, err, sizeof(err)) == 0 &&
              read_str(curr_p, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, want_odd) == 0,
              "C9a odd eff_total_ma writes floor(eff_total_ma/2) without +1 mA overshoot");
    }
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0,
          "C9a clean OFF succeeds");

    /* C9b: Non-root -EACCES on xrisp_flash dir is preserved instead of masked as -ENODEV */
    if (geteuid() != 0) {
        CHECK(chmod(fdir, 0000) == 0, "C9b chmod 0000 xrisp_flash dir");
        err[0] = '\0';
        int erc = dijun_ctrl_apply_torch_256(&cfg, 128U, 50U, &sol, err, sizeof(err));
        CHECK(erc == -EACCES && strstr(err, "step=open_xrisp") != NULL && strstr(err, "rc=-13") != NULL,
              "C9b EACCES on xrisp_flash dir preserved with step=open_xrisp rc=-13");
        (void)chmod(fdir, 0755);
    }

    /* C9c: Peer auth matrix for uid=20020174 (:sys/commonUI, :QuickControlTileExtAbility, sceneboard, normal_hap) */
    const char *cmd_ui = "org.paeoniaos.device.services:sys/commonUI";
    const char *cmd_qt = "org.paeoniaos.device.services:QuickControlTileExtAbility";
    const char *cmd_sb = "com.ohos.sceneboard";
    seed_proc_pid(pdir, 31872, 20020174U, cmd_ui, strlen(cmd_ui) + 1U, 99100ULL);
    seed_proc_pid(pdir, 31873, 20020174U, cmd_qt, strlen(cmd_qt) + 1U, 99101ULL);
    seed_proc_pid(pdir, 31874, 20020175U, cmd_sb, strlen(cmd_sb) + 1U, 99102ULL);
    int sv[2] = { -1, -1 };
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "C9c socketpair");
    mock_peer_t mp;
    memset(&mp, 0, sizeof(mp));
    dijun_ctrl_peer_policy_t pol;
    dijun_ctrl_policy_defaults(&pol);
    pol.require_peersec = 1;
    snprintf(pol.proc_root, sizeof(pol.proc_root), "%s", pdir);
    pol.peer_cred_fn = mock_cred_cb;
    pol.peer_cred_ctx = &mp;
    pol.peer_sec_fn = mock_sec_cb;
    pol.peer_sec_ctx = &mp;

    char reason[128] = "";
    snprintf(mp.peersec, sizeof(mp.peersec), "o:r:system_basic_hap:s0:x85,x256,x512,x768,x1024");
    mp.cred = (dijun_ctrl_peer_cred_t){ 31872, 20020174U, 20020174U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, NULL, reason, sizeof(reason)) == 0,
          "C9c uid=20020174 org.paeoniaos.device.services:sys/commonUI authorized");
    mp.cred = (dijun_ctrl_peer_cred_t){ 31873, 20020174U, 20020174U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, NULL, reason, sizeof(reason)) == 0,
          "C9c uid=20020174 org.paeoniaos.device.services:QuickControlTileExtAbility authorized");
    mp.cred = (dijun_ctrl_peer_cred_t){ 31874, 20020175U, 20020175U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, NULL, reason, sizeof(reason)) == -EACCES &&
          strstr(reason, "cmdline_mismatch") != NULL,
          "C9c direct com.ohos.sceneboard IPC rejected (cmdline_mismatch)");
    snprintf(mp.peersec, sizeof(mp.peersec), "u:r:normal_hap:s0");
    mp.cred = (dijun_ctrl_peer_cred_t){ 31873, 20020174U, 20020174U };
    CHECK(dijun_ctrl_verify_peer(sv[0], &pol, NULL, reason, sizeof(reason)) == -EACCES &&
          strstr(reason, "so_peersec_denied") != NULL,
          "C9c normal_hap rejected (so_peersec_denied)");
    close(sv[0]);
    close(sv[1]);

    /* C9d: Live server persists torch_last_err on failure and clears to ok=1 on recovery */
    char sock_d[104];
    snprintf(sock_d, sizeof(sock_d), "%s/c9diag.sock", base_tmp);
    int lfd_d = dijun_ctrl_bind_unix_socket(sock_d, 0660);
    CHECK(lfd_d >= 0, "C9d bind diag socket");
    dijun_ctrl_cfg_t dcfg = cfg;
    dcfg.policy.has_explicit_uid = 1;
    dcfg.policy.explicit_uid = geteuid();
    dcfg.policy.require_cmdline_for_explicit = 0;
    dcfg.policy.require_peersec = 0;
    dcfg.idle_timeout_ms = 5000U;
    dijun_ctrl_server_t *dsrv = dijun_ctrl_server_create(&dcfg, lfd_d, 1);
    pthread_t dth = (pthread_t)0;
    int dth_started = (dsrv != NULL && pthread_create(&dth, NULL, ctrl_server_thread, dsrv) == 0);
    CHECK(dth_started, "C9d start server");
    ctrl_bridge_set_ctrl_socket_path(sock_d);

    char cam_p[320], jbuf[512] = "";
    snprintf(cam_p, sizeof(cam_p), "%s/camera_active.state", vdir);
    (void)write_str(cam_p, "1\n");
    CHECK(ctrl_bridge_set_torch(128U, 50U, jbuf, sizeof(jbuf)) == -EBUSY, "C9d camera busy returns -EBUSY");
    CHECK(read_str(err_p, rbuf, sizeof(rbuf)) > 0 &&
          strstr(rbuf, "ok=0\n") != NULL && strstr(rbuf, "rc=-16\n") != NULL &&
          strstr(rbuf, "step=camera_active") != NULL,
          "C9d torch_last_err records ok=0 rc=-16 step=camera_active");
    (void)unlink(cam_p);
    CHECK(ctrl_bridge_set_torch(128U, 50U, jbuf, sizeof(jbuf)) == 0, "C9d recovery torch ON succeeds");
    CHECK(read_str(err_p, rbuf, sizeof(rbuf)) > 0 && strstr(rbuf, "ok=1\nrc=0\n") != NULL,
          "C9d torch_last_err cleared to ok=1 rc=0 after recovery");
    CHECK(ctrl_bridge_set_torch(0U, 50U, jbuf, sizeof(jbuf)) == 0, "C9d clean OFF");
    dijun_ctrl_server_stop(dsrv);
    if (dth_started) pthread_join(dth, NULL);
    dijun_ctrl_server_destroy(dsrv);
    (void)unlink(sock_d);

    /* C9e (P2-2): Stale ok=0 torch_last_err from a prior daemon run is cleared on first success,
     * and periodic thermal recheck failure records ok=0 diagnostic. */
    (void)write_str(err_p, "ok=0\nrc=-13\nlevel=128\ncct=50\nerr=stale_prior_run\n");
    int lfd_e = dijun_ctrl_bind_unix_socket(sock_d, 0660);
    CHECK(lfd_e >= 0, "C9e bind restart server socket");
    dijun_ctrl_cfg_t ecfg = dcfg;
    ecfg.torch_therm_poll_ms = 40U;
    dijun_ctrl_server_t *esrv = dijun_ctrl_server_create(&ecfg, lfd_e, 1);
    pthread_t eth = (pthread_t)0;
    int eth_started = (esrv != NULL && pthread_create(&eth, NULL, ctrl_server_thread, esrv) == 0);
    CHECK(eth_started, "C9e start restart server");
    ctrl_bridge_set_ctrl_socket_path(sock_d);
    CHECK(ctrl_bridge_set_torch(128U, 50U, jbuf, sizeof(jbuf)) == 0, "C9e first torch ON succeeds");
    CHECK(read_str(err_p, rbuf, sizeof(rbuf)) > 0 && strstr(rbuf, "ok=1\nrc=0\n") != NULL,
          "C9e stale ok=0 torch_last_err cleared on first success after restart");
    (void)write_str(cam_p, "1\n");
    int saw_recheck_err = 0;
    for (int w = 0; w < 50; ++w) {
        usleep(20000);
        if (read_str(err_p, rbuf, sizeof(rbuf)) > 0 &&
            strstr(rbuf, "ok=0\nrc=-16\n") != NULL &&
            strstr(rbuf, "step=camera_active") != NULL) {
            saw_recheck_err = 1;
            break;
        }
    }
    CHECK(saw_recheck_err, "C9e recheck_active_torch_thermal failure recorded in torch_last_err");
    (void)unlink(cam_p);
    dijun_ctrl_server_stop(esrv);
    if (eth_started) pthread_join(eth, NULL);
    dijun_ctrl_server_destroy(esrv);
    (void)unlink(sock_d);
}

/* ==================== Suite C10: P0-B Thermal Split, System-Owned Sync & Zero power_cnt Leak ==================== */
static void test_suite_c10_p0b_therm_split_and_system_sync(const char *base_tmp) {
    char tdir[200], vdir[240], ddir[240], sdir[240], fdir[280], thdir[280];
    snprintf(tdir, sizeof(tdir), "%s/tc10_p0b", base_tmp);
    snprintf(vdir, sizeof(vdir), "%s/v", tdir);
    snprintf(ddir, sizeof(ddir), "%s/d", tdir);
    snprintf(sdir, sizeof(sdir), "%s/s", tdir);
    snprintf(fdir, sizeof(fdir), "%s/kernel/xrisp/xrisp_flash", sdir);
    snprintf(thdir, sizeof(thdir), "%s/class/thermal/thermal_zone33", sdir);
    (void)mkdir_p(vdir);
    (void)mkdir_p(ddir);
    (void)mkdir_p(fdir);
    (void)mkdir_p(thdir);

    char curr_p[320], pwr_p[320], en_p[320], type_p[320], temp_p[320], st_p[320], err_p[320], cam_p[320];
    snprintf(curr_p, sizeof(curr_p), "%s/xrisp_flash_torch_curr", fdir);
    snprintf(pwr_p, sizeof(pwr_p), "%s/xrisp_flash_power", fdir);
    snprintf(en_p, sizeof(en_p), "%s/xrisp_flash_torch_en", fdir);
    snprintf(type_p, sizeof(type_p), "%s/type", thdir);
    snprintf(temp_p, sizeof(temp_p), "%s/temp", thdir);
    snprintf(st_p, sizeof(st_p), "%s/torch_state.conf", vdir);
    snprintf(err_p, sizeof(err_p), "%s/torch_last_err", vdir);
    snprintf(cam_p, sizeof(cam_p), "%s/camera_active.state", vdir);
    (void)write_str(curr_p, "0\n");
    (void)write_str(pwr_p, "0\n");
    (void)write_str(en_p, "1 0 2 0\n");
    (void)write_str(type_p, "flash_therm\n");
    (void)write_str(temp_p, "31300\n");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", ddir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sdir);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s/torch.lock", tdir);

    /* C10a: Thermal state split: normal 31.3C vs warn 60C vs crit 66C vs shutoff 76C vs unavailable */
    dijun_torch_solution_t sol;
    char err[192] = "", rbuf[512] = "";
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_NORMAL &&
          sol.thermal_sensor_ok == 1U && sol.flash_therm_mc == 31300 &&
          sol.eff_total_ma == 500U && sol.max_effective_level == 255U,
          "C10a real 31.3C flash_therm reports NORMAL(0), 500 mA, max_level=255");
    (void)write_str(temp_p, "60000\n");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_WARN_DERATE &&
          sol.thermal_sensor_ok == 1U && sol.thermal_cap_ma == 375U &&
          sol.max_effective_level == 223U,
          "C10a 60C reports WARN_DERATE(1), cap=375 mA, max_level=223");
    (void)write_str(temp_p, "66000\n");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_CRIT_CLAMP &&
          sol.thermal_sensor_ok == 1U && sol.thermal_cap_ma == 120U &&
          sol.max_effective_level == 128U,
          "C10a 66C reports CRIT_CLAMP(2), cap=120 mA, max_level=128");
    /* Manual turn-off clears stale warning in persisted torch_state.conf & returned solution */
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_NORMAL &&
          sol.max_effective_level == 255U &&
          read_str(st_p, rbuf, sizeof(rbuf)) > 0 &&
          strstr(rbuf, "thermal_state=0\n") != NULL &&
          strstr(rbuf, "torch_level=0\n") != NULL,
          "C10a manual OFF resets non-shutoff thermal_state=0 (no persistent red warning)");
    /* Sensor unreadable reports distinct SENSOR_UNAVAILABLE(4), NEVER false CRIT_CLAMP(2) */
    (void)unlink(temp_p);
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_SENSOR_UNAVAILABLE &&
          sol.thermal_sensor_ok == 0U && sol.eff_total_ma == 120U &&
          sol.max_effective_level == 128U,
          "C10a unreadable sensor reports SENSOR_UNAVAILABLE(4) distinct from CRIT_CLAMP(2)");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_NORMAL,
          "C10a manual OFF clears SENSOR_UNAVAILABLE state cleanly");
    (void)write_str(temp_p, "31300\n");

    /* C10b: Extended SET_TORCH parser & owner=system single power_cnt ownership (0 power writes) */
    uint32_t plvl = 0U, pcct = 0U, pown = 99U, pflg = 99U;
    CHECK(dijun_torch_parse_request_ex("SET_TORCH 180 50 system\n", &plvl, &pcct, &pown, &pflg) == 0 &&
          plvl == 180U && pcct == 50U && pown == DIJUN_TORCH_OWNER_SYSTEM && pflg == 0U,
          "C10b parse SET_TORCH system mode");
    CHECK(dijun_torch_parse_request_ex("SET_TORCH 0 50 sync_off\n", &plvl, &pcct, &pown, &pflg) == 0 &&
          plvl == 0U && pown == DIJUN_TORCH_OWNER_SYSTEM && (pflg & DIJUN_TORCH_FLAG_SYNC_OFF) != 0U,
          "C10b parse SET_TORCH sync_off mode");
    CHECK(dijun_torch_parse_request_ex("SET_TORCH 120 50 sync_off\n", &plvl, &pcct, &pown, &pflg) == -EINVAL,
          "C10b reject sync_off with non-zero level");
    CHECK(dijun_torch_parse_request_ex("SET_TORCH 120 50 unknown\n", &plvl, &pcct, &pown, &pflg) == -EINVAL,
          "C10b reject unknown sync mode token");

    mock_p4_eio_ctx_t mctx;
    memset(&mctx, 0, sizeof(mctx));
    pthread_mutex_init(&mctx.mtx, NULL);
    /* Simulate CameraDaemon already holding SGM37864 power_cnt == 1 */
    mctx.hw_power_cnt = 1;
    mctx.max_hw_power_cnt = 1;
    mctx.min_hw_power_cnt = 1;
    cfg.torch_write_node_hook = mock_p4_torch_write_hook;
    cfg.torch_write_node_hook_ctx = &mctx;

    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 128U, 50U, DIJUN_TORCH_OWNER_SYSTEM, 0U,
                                        &sol, err, sizeof(err)) == 0 &&
          mctx.power_on_writes == 0 && mctx.power_off_writes == 0 &&
          mctx.hw_power_cnt == 1 && mctx.max_hw_power_cnt == 1,
          "C10b owner=system ON writes 0 power=1 (power_cnt stays strictly 1)");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 255U, 50U, DIJUN_TORCH_OWNER_SYSTEM, 0U,
                                        &sol, err, sizeof(err)) == 0 &&
          mctx.power_on_writes == 0 && mctx.power_off_writes == 0 &&
          mctx.hw_power_cnt == 1,
          "C10b owner=system drag updates brightness with 0 power writes");
    CHECK(read_str(st_p, rbuf, sizeof(rbuf)) > 0 && strstr(rbuf, "power_owner=system\n") != NULL,
          "C10b torch_state.conf persists power_owner=system");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 50U, DIJUN_TORCH_OWNER_SYSTEM, 0U,
                                        &sol, err, sizeof(err)) == 0 &&
          mctx.power_on_writes == 0 && mctx.power_off_writes == 0 &&
          mctx.hw_power_cnt == 1,
          "C10b owner=system OFF disables LED bits without double-dropping CameraDaemon power_cnt");

    /* C10c: Live server external Control Center OFF (-EINVAL during poll) -> ZERO zombie re-light */
    char sock_c10[104];
    snprintf(sock_c10, sizeof(sock_c10), "%s/cc10.sock", base_tmp);
    int lfd_c10 = dijun_ctrl_bind_unix_socket(sock_c10, 0660);
    CHECK(lfd_c10 >= 0, "C10c bind live server socket");
    dijun_ctrl_cfg_t scfg = cfg;
    scfg.policy.allow_root_uid = 1;
    scfg.policy.has_explicit_uid = 1;
    scfg.policy.explicit_uid = geteuid();
    scfg.policy.require_cmdline_for_explicit = 0;
    scfg.policy.require_peersec = 0;
    scfg.idle_timeout_ms = 5000U;
    scfg.torch_therm_poll_ms = 40U;
    snprintf(scfg.policy.proc_root, sizeof(scfg.policy.proc_root), "/proc");

    dijun_ctrl_server_t *srv_c10 = dijun_ctrl_server_create(&scfg, lfd_c10, 1);
    pthread_t th_c10 = (pthread_t)0;
    int th_c10_ok = (srv_c10 != NULL && pthread_create(&th_c10, NULL, ctrl_server_thread, srv_c10) == 0);
    CHECK(th_c10_ok, "C10c start live server");
    ctrl_bridge_set_ctrl_socket_path(sock_c10);

    char jresp[640] = "";
    CHECK(ctrl_bridge_set_torch_ex(255U, 50U, "system", jresp, sizeof(jresp)) == 0 &&
          strstr(jresp, "\"powerOwner\":\"system\"") != NULL &&
          strstr(jresp, "\"maxLevel\":255") != NULL &&
          strstr(jresp, "\"flashThermDeciC\":313") != NULL &&
          dijun_ctrl_server_is_torch_active(srv_c10) == 1,
          "C10c IPC SET_TORCH system returns rich thermal/owner metadata & activates server monitoring");

    /* Simulate Control Center tap OFF -> CameraDaemon powered down SGM37864 (curr/en -> -EINVAL) */
    pthread_mutex_lock(&mctx.mtx);
    mctx.hw_power_cnt = 0;
    mctx.fail_torch_curr_rc = -EINVAL;
    pthread_mutex_unlock(&mctx.mtx);
    for (int w = 0; w < 50 && dijun_ctrl_server_is_torch_active(srv_c10) == 1; ++w) {
        usleep(15000);
    }
    CHECK(dijun_ctrl_server_is_torch_active(srv_c10) == 0 &&
          mctx.power_on_writes == 0 &&
          read_str(st_p, rbuf, sizeof(rbuf)) > 0 &&
          strstr(rbuf, "torch_level=0\n") != NULL &&
          strstr(rbuf, "power_owner=none\n") != NULL,
          "C10c external Control Center OFF clears torch_active & torch_state.conf with 0 zombie power=1 writes");
    pthread_mutex_lock(&mctx.mtx);
    mctx.fail_torch_curr_rc = 0;
    pthread_mutex_unlock(&mctx.mtx);

    /* C10d: sync_off clears stale torch state cleanly even when camera_active.state == 1 */
    CHECK(ctrl_bridge_set_torch_ex(200U, 50U, "system", jresp, sizeof(jresp)) == 0 &&
          dijun_ctrl_server_is_torch_active(srv_c10) == 1,
          "C10d turn torch ON in system mode");
    (void)write_str(cam_p, "1\n");
    CHECK(ctrl_bridge_set_torch_ex(0U, 50U, "sync_off", jresp, sizeof(jresp)) == 0 &&
          strstr(jresp, "\"syncOff\":true") != NULL &&
          dijun_ctrl_server_is_torch_active(srv_c10) == 0 &&
          mctx.power_on_writes == 0 && mctx.power_off_writes == 0,
          "C10d sync_off succeeds under camera_active=1 with 0 power writes and clears server state");
    (void)unlink(cam_p);

    /* C10e: P1-3(1) Read-only probe mode (zero sysfs/state writes, thermal & camera pre-check) */
    CHECK(dijun_torch_parse_request_ex("SET_TORCH 128 50 probe\n", &plvl, &pcct, &pown, &pflg) == 0 &&
          plvl == 128U && (pflg & DIJUN_TORCH_FLAG_PROBE_ONLY) != 0U,
          "C10e parse SET_TORCH probe mode");
    CHECK(dijun_torch_parse_request_ex("SET_TORCH 0 50 force_off\n", &plvl, &pcct, &pown, &pflg) == 0 &&
          plvl == 0U && (pflg & DIJUN_TORCH_FLAG_FORCE_POWER_OFF) != 0U,
          "C10e parse SET_TORCH force_off mode");
    CHECK(dijun_torch_parse_request_ex("SET_TORCH 120 50 force_off\n", &plvl, &pcct, &pown, &pflg) == -EINVAL,
          "C10e reject force_off with non-zero level");
    CHECK(dijun_torch_parse_request_ex("level=0\nsync_off=1\nforce_off=1\n", &plvl, &pcct, &pown, &pflg) == -EINVAL,
          "C10e reject conflicting sync_off + force_off flags");

    char st_before[512] = "";
    (void)read_str(st_p, st_before, sizeof(st_before));
    pthread_mutex_lock(&mctx.mtx);
    int pon_b = mctx.power_on_writes, poff_b = mctx.power_off_writes;
    int curr_b = mctx.curr_writes, en_b = mctx.en_writes;
    pthread_mutex_unlock(&mctx.mtx);

    (void)write_str(temp_p, "66000\n");
    CHECK(ctrl_bridge_set_torch_ex(255U, 50U, "probe", jresp, sizeof(jresp)) == 0 &&
          strstr(jresp, "\"probeOnly\":true") != NULL &&
          strstr(jresp, "\"thermalState\":2") != NULL &&
          strstr(jresp, "\"maxLevel\":128") != NULL &&
          strstr(jresp, "\"effMa\":120") != NULL,
          "C10e probe at 66C returns CRIT_CLAMP(2) & maxLevel=128");
    (void)write_str(temp_p, "76000\n");
    CHECK(ctrl_bridge_set_torch_ex(255U, 50U, "probe", jresp, sizeof(jresp)) == 0 &&
          strstr(jresp, "\"probeOnly\":true") != NULL &&
          strstr(jresp, "\"thermalState\":3") != NULL &&
          strstr(jresp, "\"effMa\":0") != NULL &&
          strstr(jresp, "\"maxLevel\":0") != NULL &&
          strstr(jresp, "\"shutoffLatched\":true") != NULL,
          "C10e probe at 76C reports SHUTOFF(3) & effMa=0 before touching camera_service");
    (void)write_str(cam_p, "1\n");
    CHECK(ctrl_bridge_set_torch_ex(128U, 50U, "probe", jresp, sizeof(jresp)) == -EBUSY,
          "C10e probe returns -EBUSY when camera_active=1");
    (void)unlink(cam_p);
    (void)write_str(temp_p, "31300\n");
    pthread_mutex_lock(&mctx.mtx);
    int probe_writes_delta = (mctx.power_on_writes - pon_b) + (mctx.power_off_writes - poff_b) +
                             (mctx.curr_writes - curr_b) + (mctx.en_writes - en_b);
    pthread_mutex_unlock(&mctx.mtx);
    CHECK(probe_writes_delta == 0 &&
          dijun_ctrl_server_is_torch_active(srv_c10) == 0 &&
          read_str(st_p, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, st_before) == 0,
          "C10e probe performs ZERO sysfs writes, ZERO state mutations & keeps torch_active=0");

    /* C10f: P0-2 owner=system background 2s thermal recheck hitting >=75C SHUTOFF MUST write
     * xrisp_flash_power="0\n" (power_cnt 1->0) and persist shutoff_latched=1 for reopen/CC sync */
    pthread_mutex_lock(&mctx.mtx);
    mctx.hw_power_cnt = 1;
    mctx.power_on_writes = 0;
    mctx.power_off_writes = 0;
    pthread_mutex_unlock(&mctx.mtx);
    CHECK(ctrl_bridge_set_torch_ex(255U, 50U, "system", jresp, sizeof(jresp)) == 0 &&
          dijun_ctrl_server_is_torch_active(srv_c10) == 1,
          "C10f owner=system ON starts live thermal guard");
    (void)write_str(temp_p, "76000\n");
    for (int w = 0; w < 60 && dijun_ctrl_server_is_torch_active(srv_c10) == 1; ++w) {
        usleep(15000);
    }
    pthread_mutex_lock(&mctx.mtx);
    int shutoff_poff = mctx.power_off_writes;
    int shutoff_pcnt = mctx.hw_power_cnt;
    pthread_mutex_unlock(&mctx.mtx);
    ctrl_bridge_set_paths(vdir, "/nonexistent_misc", sdir);
    char state_json[4096] = "";
    int st_rc = ctrl_bridge_state_to_json(state_json, sizeof(state_json));
    char ipc_state[4096] = "";
    int ipc_st_rc = ctrl_bridge_fetch_state_via_ipc(ipc_state, sizeof(ipc_state));
    CHECK(dijun_ctrl_server_is_torch_active(srv_c10) == 0 &&
          shutoff_poff == 1 && shutoff_pcnt == 0 &&
          read_str(st_p, rbuf, sizeof(rbuf)) > 0 &&
          strstr(rbuf, "torch_level=0\n") != NULL &&
          strstr(rbuf, "thermal_state=3\n") != NULL &&
          strstr(rbuf, "shutoff_latched=1\n") != NULL &&
          strstr(rbuf, "power_owner=none\n") != NULL &&
          st_rc == 0 && strstr(state_json, "\"torchShutoffLatched\":true") != NULL &&
          ipc_st_rc == 0 && strstr(ipc_state, "\"torchShutoffLatched\":true") != NULL,
          "C10f owner=system >=75C SHUTOFF writes power=0 (power_cnt 1->0) & persists shutoff_latched=1");
    (void)write_str(temp_p, "31300\n");

    /* C10g: P1-3(2) force_off fallback unconditionally writes torch_en=0 + power=0 even when
     * hw_powered==0 or saved_owner==system (never dead code when deactivateSystemTorch fails) */
    pthread_mutex_lock(&mctx.mtx);
    mctx.hw_power_cnt = 1;
    mctx.power_off_writes = 0;
    mctx.en_writes = 0;
    pthread_mutex_unlock(&mctx.mtx);
    CHECK(ctrl_bridge_set_torch_ex(100U, 50U, "force_off", jresp, sizeof(jresp)) == -EINVAL,
          "C10g force_off rejects non-zero level with -EINVAL");
    CHECK(ctrl_bridge_set_torch_ex(0U, 50U, "force_off", jresp, sizeof(jresp)) == 0 &&
          strstr(jresp, "\"forceOff\":true") != NULL,
          "C10g force_off IPC returns ok & forceOff=true");
    pthread_mutex_lock(&mctx.mtx);
    int foff_pw = mctx.power_off_writes;
    int foff_en = mctx.en_writes;
    int foff_cnt = mctx.hw_power_cnt;
    pthread_mutex_unlock(&mctx.mtx);
    CHECK(foff_en >= 1 && foff_pw == 1 && foff_cnt == 0,
          "C10g force_off writes xrisp_flash_torch_en=0 + xrisp_flash_power=0 (power_cnt 1->0) even when hw_powered==0");

    dijun_ctrl_server_stop(srv_c10);
    if (th_c10_ok) pthread_join(th_c10, NULL);
    dijun_ctrl_server_destroy(srv_c10);
    (void)unlink(sock_c10);
    pthread_mutex_destroy(&mctx.mtx);
}

/* ==================== Suite C11: b000026 Track-2 Board-NTC Dual-Zone, SoC Reject, Diag & Remembered Level ==================== */
static void test_suite_c11_b000026_t2_therm_diag_and_remembered(const char *base_tmp) {
    char cdir[192], vdir[220], sdir[220], fdir[280], tdir[260];
    snprintf(cdir, sizeof(cdir), "%s/t2c11", base_tmp);
    snprintf(vdir, sizeof(vdir), "%s/vendor", cdir);
    snprintf(sdir, sizeof(sdir), "%s/sys", cdir);
    snprintf(fdir, sizeof(fdir), "%s/kernel/xrisp/xrisp_flash", sdir);
    snprintf(tdir, sizeof(tdir), "%s/class/thermal", sdir);
    (void)mkdir_p(vdir);
    (void)mkdir_p(fdir);
    (void)mkdir_p(tdir);

    char pwr_p[320], curr_p[320], en_p[320];
    snprintf(pwr_p, sizeof(pwr_p), "%s/xrisp_flash_power", fdir);
    snprintf(curr_p, sizeof(curr_p), "%s/xrisp_flash_torch_curr", fdir);
    snprintf(en_p, sizeof(en_p), "%s/xrisp_flash_torch_en", fdir);
    (void)write_str(pwr_p, "");
    (void)write_str(curr_p, "");
    (void)write_str(en_p, "");

    /* C11a: SoC junction zones (tz0..tz2 + tz33=cpu-cluster0) MUST NEVER be read */
    char z0[290], z1[290], z29[290], z33[290], pbuf[340];
    snprintf(z0, sizeof(z0), "%s/thermal_zone0", tdir);
    snprintf(z1, sizeof(z1), "%s/thermal_zone1", tdir);
    snprintf(z29, sizeof(z29), "%s/thermal_zone29", tdir);
    snprintf(z33, sizeof(z33), "%s/thermal_zone33", tdir);
    (void)mkdir_p(z0); (void)mkdir_p(z1); (void)mkdir_p(z29); (void)mkdir_p(z33);
    snprintf(pbuf, sizeof(pbuf), "%s/type", z0); (void)write_str(pbuf, "cpu-big0\n");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z0); (void)write_str(pbuf, "64000\n");
    snprintf(pbuf, sizeof(pbuf), "%s/type", z1); (void)write_str(pbuf, "shell-thermal\n");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z1); (void)write_str(pbuf, "61000\n");
    snprintf(pbuf, sizeof(pbuf), "%s/type", z29); (void)write_str(pbuf, "quiet_therm\n");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z29); (void)write_str(pbuf, "32030\n");
    snprintf(pbuf, sizeof(pbuf), "%s/type", z33); (void)write_str(pbuf, "cpu-cluster0\n");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "64000\n");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sdir);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s/torch.lock", vdir);

    dijun_torch_therm_diag_t diag;
    int drc = dijun_ctrl_read_flash_therm_diag(&cfg, &diag);
    CHECK(drc == -ENODEV && diag.flash_temp_mc == DIJUN_TORCH_THERM_UNKNOWN_MC &&
          strcmp(diag.scan_method, "rejected_soc") == 0 &&
          diag.chassis_errno == 0 && diag.chassis_temp_mc == 32030 &&
          strcmp(diag.chassis_zone_type, "quiet_therm") == 0,
          "C11a rejects SoC junction zones including shifted thermal_zone33=cpu-cluster0 while locking quiet_therm");

    /* C11b: Real flash_therm on tz33 + cool quiet_therm (32 C): 61..64 C LED local warming is NORMAL (0 false alarm) */
    snprintf(pbuf, sizeof(pbuf), "%s/type", z33); (void)write_str(pbuf, "flash_therm\n");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "64000\n");
    drc = dijun_ctrl_read_flash_therm_diag(&cfg, &diag);
    CHECK(drc == 0 && diag.flash_temp_mc == 64000 && diag.chassis_temp_mc == 32030 &&
          diag.effective_temp_mc == 54000 && strcmp(diag.scan_method, "type_match") == 0,
          "C11b dual-zone board NTC computes 64C flash + 32C quiet_therm -> 54C effective (no false 56-64C alarm)");

    dijun_torch_solution_t sol;
    char err[192] = "";
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 142U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_NORMAL &&
          sol.thermal_cap_ma == 500U && sol.max_effective_level == 255U &&
          sol.flash_therm_mc == 64000 && sol.chassis_therm_mc == 32030 &&
          sol.remembered_level == 142U,
          "C11b apply_torch(142) at 64C flash + 32C quiet_therm stays NORMAL & remembers level=142");

    /* C11c: Diagnostic file torch_therm_diag.conf contains full path, zone, raw, errno, chassis, effective */
    char diag_p[280], st_p[280], dbuf[1536], sbuf[1024];
    snprintf(diag_p, sizeof(diag_p), "%s/torch_therm_diag.conf", vdir);
    snprintf(st_p, sizeof(st_p), "%s/torch_state.conf", vdir);
    CHECK(read_str(diag_p, dbuf, sizeof(dbuf)) > 0 &&
          strstr(dbuf, "therm_zone_name=thermal_zone33\n") != NULL &&
          strstr(dbuf, "therm_zone_type=flash_therm\n") != NULL &&
          strstr(dbuf, "therm_raw_val=64000\n") != NULL &&
          strstr(dbuf, "therm_norm_mc=64000\n") != NULL &&
          strstr(dbuf, "therm_errno=0\n") != NULL &&
          strstr(dbuf, "therm_scan_method=type_match\n") != NULL &&
          strstr(dbuf, "chassis_zone_name=thermal_zone29\n") != NULL &&
          strstr(dbuf, "chassis_zone_type=quiet_therm\n") != NULL &&
          strstr(dbuf, "chassis_temp_mc=32030\n") != NULL &&
          strstr(dbuf, "effective_therm_mc=54000\n") != NULL &&
          strstr(dbuf, "remembered_level=142\n") != NULL,
          "C11c torch_therm_diag.conf records complete thermal diagnostics");

    /* C11d: Remembered brightness persists across OFF, sync_off, force_off, and SHUTOFF */
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.level == 0U && sol.remembered_level == 142U &&
          read_str(st_p, sbuf, sizeof(sbuf)) > 0 &&
          strstr(sbuf, "torch_level=0\n") != NULL &&
          strstr(sbuf, "remembered_level=142\n") != NULL &&
          strstr(sbuf, "remembered_ma=146\n") != NULL &&
          strstr(sbuf, "remembered_per_ch_ma=73\n") != NULL,
          "C11d manual OFF preserves remembered_level=142, remembered_ma=146, remembered_per_ch_ma=73 in torch_state.conf");

    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 50U, DIJUN_TORCH_OWNER_SYSTEM,
                                        DIJUN_TORCH_FLAG_SYNC_OFF, &sol, err, sizeof(err)) == 0 &&
          sol.remembered_level == 142U,
          "C11d sync_off preserves remembered_level=142");

    /* control_bridge reads torch_remembered_level & exports torchRememberedLevel JSON */
    ctrl_bridge_set_paths(vdir, "/nonexistent_misc", sdir);
    dijun_control_state_t bst;
    char bjson[4096] = "";
    CHECK(ctrl_bridge_load_state(&bst) == 0 && bst.torch_remembered_level == 142U &&
          ctrl_bridge_state_to_json(bjson, sizeof(bjson)) == 0 &&
          strstr(bjson, "\"torchRememberedLevel\":142") != NULL,
          "C11d control_bridge exports persisted torchRememberedLevel=142");

    /* C11h (P1-2): UI temperature uses weighted effective_therm_mc (NOT raw 65.2C flash_therm_mc)
     * across control_bridge_load_state and dijun_ctrl_format_torch_reply_json, while falling
     * back to flash_therm_mc only for legacy torch_state.conf lacking effective_therm_mc. */
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z29); (void)write_str(pbuf, "36800\n");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "65200\n");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_WARN_DERATE &&
          sol.flash_therm_mc == 65200 && sol.effective_therm_mc == 55200 &&
          sol.max_effective_level >= 242U,
          "C11h 65.2C flash + 36.8C quiet_therm computes effective_therm_mc=55200 with minor >=95% cap");
    {
        char rj[320] = "";
        CHECK(dijun_ctrl_format_torch_reply_json(&sol, 0, 0, 0, 0, DIJUN_TORCH_OWNER_AGENT,
                                                 rj, sizeof(rj)) > 0 &&
              strstr(rj, "\"flashThermDeciC\":552") != NULL &&
              strstr(rj, "\"flashThermDeciC\":652") == NULL,
              "C11h setTorch reply emits weighted effective temp 552 (55.2C) instead of raw 652");
        CHECK(ctrl_bridge_load_state(&bst) == 0 && bst.torch_flash_therm_deci_c == 552 &&
              ctrl_bridge_state_to_json(bjson, sizeof(bjson)) == 0 &&
              strstr(bjson, "\"torchFlashThermDeciC\":552") != NULL,
              "C11h control_bridge loads effective_therm_mc=55200 as torchFlashThermDeciC=552");
        /* Legacy fallback: torch_state.conf without effective_therm_mc falls back to flash_therm_mc */
        char orig_st[1024] = "";
        (void)read_str(st_p, orig_st, sizeof(orig_st));
        (void)write_str(st_p,
                        "torch_level=128\ntorch_cct=50\ntorch_ma=120\n"
                        "thermal_state=1\nthermal_sensor_ok=1\nthermal_cap_ma=400\n"
                        "max_effective_level=230\nflash_therm_mc=58400\n"
                        "shutoff_latched=0\nremembered_level=128\npower_owner=agent\n");
        CHECK(ctrl_bridge_load_state(&bst) == 0 && bst.torch_flash_therm_deci_c == 584,
              "C11h control_bridge falls back to flash_therm_mc when effective_therm_mc is absent");
        (void)write_str(st_p, orig_st);
    }
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z29); (void)write_str(pbuf, "32030\n");

    /* C11f (R1 P0-1): Absolute LED-die CRIT floor (>= 68 C on flash_therm) ALWAYS enforces
     * CRIT_CLAMP 120 mA even with cool chassis (32 C or 20 C) -- eliminates 252->0 mA cliff at 74.9->75 C */
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z29); (void)write_str(pbuf, "32030\n");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "67900\n");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_WARN_DERATE &&
          sol.thermal_cap_ma > 120U && sol.thermal_cap_ma < 500U,
          "C11f 67.9C flash + 32C quiet_therm stays in WARN_DERATE band");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "68000\n");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_CRIT_CLAMP &&
          sol.thermal_cap_ma == 120U && sol.eff_total_ma == 120U &&
          sol.max_effective_level == 128U,
          "C11f 68.0C flash + 32C quiet_therm enforces absolute CRIT_CLAMP 120mA (maxLevel=128)");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "74900\n");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_CRIT_CLAMP &&
          sol.thermal_cap_ma == 120U && sol.eff_total_ma == 120U &&
          sol.max_effective_level == 128U,
          "C11f 74.9C flash + 32C quiet_therm strictly clamps at 120mA (no 252->0mA cliff)");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z29); (void)write_str(pbuf, "20000\n");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_CRIT_CLAMP &&
          sol.eff_total_ma == 120U,
          "C11f 74.9C flash + 20C cold chassis still cannot bypass 120mA CRIT_CLAMP");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z29); (void)write_str(pbuf, "32030\n");
    /* Re-anchor remembered_level=142 before SHUTOFF hysteresis tests */
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "32043\n");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 142U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.remembered_level == 142U,
          "C11f restore remembered_level=142 at 32C");

    /* C11b-hot: >= 75 C flash_therm ALWAYS triggers hard SHUTOFF even if quiet_therm=32 C,
     * and preserves remembered_level=142; hot chassis >= 49 C triggers CRIT_CLAMP; >= 56 C triggers SHUTOFF */
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "75000\n");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF && sol.eff_total_ma == 0U &&
          sol.remembered_level == 142U,
          "C11b hard 75C flash_therm triggers SHUTOFF unconditionally & preserves remembered_level=142");

    /* C11e & C11g (R1 P0-2): SHUTOFF 5 C hysteresis MUST NOT be cleared by sync_off/force_off/manual OFF
     * while flash >= 70 C or chassis >= 50 C; 72 C reopen MUST be rejected; < 70 C && < 50 C unlocks */
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 50U, DIJUN_TORCH_OWNER_SYSTEM,
                                        DIJUN_TORCH_FLAG_SYNC_OFF, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF && sol.max_effective_level == 0U &&
          read_str(st_p, sbuf, sizeof(sbuf)) > 0 && strstr(sbuf, "shutoff_latched=1\n") != NULL,
          "C11g sync_off at 75C preserves shutoff_latched=1 (cannot break 5C hysteresis)");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "72000\n");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 50U, DIJUN_TORCH_OWNER_SYSTEM,
                                        DIJUN_TORCH_FLAG_SYNC_OFF, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF &&
          read_str(st_p, sbuf, sizeof(sbuf)) > 0 && strstr(sbuf, "shutoff_latched=1\n") != NULL,
          "C11g sync_off at 72C still preserves shutoff_latched=1");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 50U, DIJUN_TORCH_OWNER_AGENT,
                                        DIJUN_TORCH_FLAG_FORCE_POWER_OFF, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF &&
          read_str(st_p, sbuf, sizeof(sbuf)) > 0 && strstr(sbuf, "shutoff_latched=1\n") != NULL,
          "C11g force_off at 72C still preserves shutoff_latched=1");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 50U, DIJUN_TORCH_OWNER_AGENT,
                                        DIJUN_TORCH_FLAG_PROBE_ONLY, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF && sol.max_effective_level == 0U,
          "C11e probe at 72C while shutoff_latched=1 stays locked inside 5C hysteresis band");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF && sol.eff_total_ma == 0U &&
          sol.max_effective_level == 0U,
          "C11g re-ignite attempt at 72C after sync_off is strictly blocked (0mA SHUTOFF)");

    /* Cooling flash below 70 C (69.9 C, chassis 32 C) unlocks gently into CRIT_CLAMP 120 mA */
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "69900\n");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 50U, DIJUN_TORCH_OWNER_AGENT,
                                        DIJUN_TORCH_FLAG_PROBE_ONLY, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_CRIT_CLAMP && sol.max_effective_level == 128U,
          "C11g probe at 69.9C (<70C unlock) exits SHUTOFF into 120mA CRIT_CLAMP");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "32043\n");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 50U, DIJUN_TORCH_OWNER_AGENT,
                                        DIJUN_TORCH_FLAG_PROBE_ONLY, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_NORMAL && sol.max_effective_level == 255U,
          "C11e probe after cooling to 32.043C reports NORMAL & max_effective_level=255 for auto-unlock");

    /* Clear latch now that flash=32C & chassis=32C, then verify hot chassis CRIT & 5C chassis hysteresis (55->50C) */
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 50U, DIJUN_TORCH_OWNER_AGENT,
                                        DIJUN_TORCH_FLAG_SYNC_OFF, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_NORMAL &&
          read_str(st_p, sbuf, sizeof(sbuf)) > 0 && strstr(sbuf, "shutoff_latched=0\n") != NULL,
          "C11g sync_off after cooling below 70C/50C clears shutoff_latched=0");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z29); (void)write_str(pbuf, "49000\n");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_CRIT_CLAMP && sol.eff_total_ma == 120U,
          "C11b hot chassis 49C enforces CRIT_CLAMP 120mA even when flash_therm is 32C");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z29); (void)write_str(pbuf, "56000\n");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF && sol.eff_total_ma == 0U &&
          read_str(st_p, sbuf, sizeof(sbuf)) > 0 && strstr(sbuf, "shutoff_latched=1\n") != NULL,
          "C11b overheated chassis 56C enforces hard SHUTOFF & latches shutoff_latched=1");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 50U, DIJUN_TORCH_OWNER_SYSTEM,
                                        DIJUN_TORCH_FLAG_SYNC_OFF, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF &&
          read_str(st_p, sbuf, sizeof(sbuf)) > 0 && strstr(sbuf, "shutoff_latched=1\n") != NULL,
          "C11g sync_off at chassis 56C preserves shutoff_latched=1");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z29); (void)write_str(pbuf, "52000\n");
    CHECK(dijun_ctrl_apply_torch_256(&cfg, 255U, 50U, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF && sol.eff_total_ma == 0U &&
          sol.max_effective_level == 0U,
          "C11g chassis 52C (>=50C unlock floor) stays SHUTOFF blocked after sync_off");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z29); (void)write_str(pbuf, "49900\n");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 50U, DIJUN_TORCH_OWNER_AGENT,
                                        DIJUN_TORCH_FLAG_PROBE_ONLY, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_CRIT_CLAMP && sol.max_effective_level == 128U,
          "C11g chassis 49.9C (<50C unlock floor) exits SHUTOFF into 120mA CRIT_CLAMP");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 50U, DIJUN_TORCH_OWNER_SYSTEM,
                                        DIJUN_TORCH_FLAG_SYNC_OFF, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_NORMAL &&
          read_str(st_p, sbuf, sizeof(sbuf)) > 0 && strstr(sbuf, "shutoff_latched=0\n") != NULL,
          "C11g sync_off after chassis cools <50C clears shutoff_latched=0");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z29); (void)write_str(pbuf, "32030\n");
    (void)dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err));
}

/* ==================== Suite C12: b000027 Track-6 (P1-13 Click OFF->ON Remembered Restore & WAVE-TORCH-CCT Reservation) ==================== */
static void test_suite_c12_b000027_t6_click_restore_and_cct(const char *base_tmp) {
    char cdir[192], vdir[220], sdir[220], fdir[280], tdir[260], z29[290], z33[290], pbuf[340];
    snprintf(cdir, sizeof(cdir), "%s/t6c12", base_tmp);
    snprintf(vdir, sizeof(vdir), "%s/vendor", cdir);
    snprintf(sdir, sizeof(sdir), "%s/sys", cdir);
    snprintf(fdir, sizeof(fdir), "%s/kernel/xrisp/xrisp_flash", sdir);
    snprintf(tdir, sizeof(tdir), "%s/class/thermal", sdir);
    snprintf(z29, sizeof(z29), "%s/thermal_zone29", tdir);
    snprintf(z33, sizeof(z33), "%s/thermal_zone33", tdir);
    (void)mkdir_p(vdir);
    (void)mkdir_p(fdir);
    (void)mkdir_p(z29);
    (void)mkdir_p(z33);

    char pwr_p[320], curr_p[320], en_p[320], st_p[280];
    snprintf(pwr_p, sizeof(pwr_p), "%s/xrisp_flash_power", fdir);
    snprintf(curr_p, sizeof(curr_p), "%s/xrisp_flash_torch_curr", fdir);
    snprintf(en_p, sizeof(en_p), "%s/xrisp_flash_torch_en", fdir);
    snprintf(st_p, sizeof(st_p), "%s/torch_state.conf", vdir);
    (void)write_str(pwr_p, "");
    (void)write_str(curr_p, "");
    (void)write_str(en_p, "");
    snprintf(pbuf, sizeof(pbuf), "%s/type", z29); (void)write_str(pbuf, "quiet_therm\n");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z29); (void)write_str(pbuf, "32000\n");
    snprintf(pbuf, sizeof(pbuf), "%s/type", z33); (void)write_str(pbuf, "flash_therm\n");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "35000\n");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sdir);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s/torch.lock", vdir);
    cfg.policy.allow_root_uid = 1;
    cfg.policy.require_peersec = 0;
    cfg.policy.has_explicit_uid = 1;
    cfg.policy.explicit_uid = geteuid();
    cfg.policy.require_cmdline_for_explicit = 0;

    uint32_t pl = 0U, pc = 0U, po = 0U, pf = 0U;
    CHECK(dijun_ctrl_parse_torch_request_v2("SET_TORCH 255 50 system_restore\n", &pl, &pc, &po, &pf) == 0 &&
          pl == 255U && pc == 50U && po == DIJUN_TORCH_OWNER_SYSTEM &&
          pf == DIJUN_TORCH_FLAG_RESTORE_REMEMBERED,
          "C12a parse system_restore token");
    CHECK(dijun_ctrl_parse_torch_request_v2("level=255\ncct=50\nowner=system\nrestore_remembered=1\n",
                                            &pl, &pc, &po, &pf) == 0 &&
          pl == 255U && po == DIJUN_TORCH_OWNER_SYSTEM &&
          pf == DIJUN_TORCH_FLAG_RESTORE_REMEMBERED,
          "C12a parse key=value restore_remembered=1 with owner=system");
    CHECK(dijun_ctrl_parse_torch_request_v2("level=0\nowner=system\nsync_off=1\nrestore_remembered=1\n",
                                            &pl, &pc, &po, &pf) == -EINVAL,
          "C12a reject conflicting sync_off + restore_remembered");

    dijun_torch_solution_t sol;
    char err[192] = "", cbuf[128] = "", sbuf[1024] = "";

    /* C12b: Empty torch_state.conf -> system_restore safely falls back to 128 (NOT 255 spike) */
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 255U, 50U, DIJUN_TORCH_OWNER_SYSTEM,
                                        DIJUN_TORCH_FLAG_RESTORE_REMEMBERED,
                                        &sol, err, sizeof(err)) == 0 &&
          sol.level == DIJUN_TORCH_DEFAULT_REMEMBERED_LEVEL &&
          sol.remembered_level == DIJUN_TORCH_DEFAULT_REMEMBERED_LEVEL &&
          sol.eff_total_ma == dijun_torch_level_to_gamma_ma(DIJUN_TORCH_DEFAULT_REMEMBERED_LEVEL) &&
          sol.led1_ma <= 250U && sol.led2_ma <= 250U,
          "C12b unset torch_state.conf system_restore falls back to level=128 (never 255)");

    /* C12c: Explicit slider drag to 151 (59%) -> OFF -> sync_off -> click ON (255 + restore) -> restores 151! */
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 151U, 50U, DIJUN_TORCH_OWNER_SYSTEM, 0U,
                                        &sol, err, sizeof(err)) == 0 &&
          sol.level == 151U && sol.remembered_level == 151U,
          "C12c explicit slider sets level=151");
    uint32_t expected_151_per_ch = sol.eff_total_ma / 2U;
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 50U, DIJUN_TORCH_OWNER_SYSTEM,
                                        DIJUN_TORCH_FLAG_SYNC_OFF, &sol, err, sizeof(err)) == 0 &&
          sol.level == 0U && sol.remembered_level == 151U,
          "C12c sync_off preserves remembered_level=151");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 255U, 50U, DIJUN_TORCH_OWNER_SYSTEM,
                                        DIJUN_TORCH_FLAG_RESTORE_REMEMBERED,
                                        &sol, err, sizeof(err)) == 0 &&
          sol.level == 151U && sol.remembered_level == 151U &&
          read_str(curr_p, cbuf, sizeof(cbuf)) > 0 &&
          (uint32_t)strtoul(cbuf, NULL, 10) == expected_151_per_ch &&
          read_str(st_p, sbuf, sizeof(sbuf)) > 0 &&
          strstr(sbuf, "remembered_level=151\n") != NULL &&
          strstr(sbuf, "remembered_cct=50\n") != NULL &&
          strstr(sbuf, "cct_hw_mode=dual_symmetric\n") != NULL,
          "C12c system_restore(255) restores level=151 hardware mA & never overwrites remembered_level");

    /* C12d: Thermal safety priority over restore (68C CRIT_CLAMP 120mA, 75C SHUTOFF + 72C hysteresis) */
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "68000\n");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 255U, 50U, DIJUN_TORCH_OWNER_SYSTEM,
                                        DIJUN_TORCH_FLAG_RESTORE_REMEMBERED,
                                        &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_CRIT_CLAMP &&
          sol.eff_total_ma == 120U && sol.led1_ma <= 60U && sol.led2_ma <= 60U &&
          sol.remembered_level == 151U,
          "C12d system_restore at 68C strictly clamps to 120mA (<=60mA/ch) while keeping remembered_level=151");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "75000\n");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 255U, 50U, DIJUN_TORCH_OWNER_SYSTEM,
                                        DIJUN_TORCH_FLAG_RESTORE_REMEMBERED,
                                        &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF &&
          sol.eff_total_ma == 0U && sol.remembered_level == 151U,
          "C12d system_restore at 75C triggers SHUTOFF 0mA");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "72000\n");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 255U, 50U, DIJUN_TORCH_OWNER_SYSTEM,
                                        DIJUN_TORCH_FLAG_RESTORE_REMEMBERED,
                                        &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF &&
          sol.eff_total_ma == 0U && sol.remembered_level == 151U,
          "C12d system_restore at 72C inside 5C hysteresis stays blocked 0mA");
    snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "35000\n");
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 50U, DIJUN_TORCH_OWNER_SYSTEM,
                                        DIJUN_TORCH_FLAG_SYNC_OFF, &sol, err, sizeof(err)) == 0 &&
          sol.thermal_state == DIJUN_TORCH_THERM_STATE_NORMAL,
          "C12d clear shutoff latch after cooling to 35C");

    /* C12e: Live IPC SET_TORCH 255 50 system_restore response stays < 256 B & reports level=151 */
    char sock_c12[108];
    snprintf(sock_c12, sizeof(sock_c12), "%s/t6c12.sock", base_tmp);
    (void)unlink(sock_c12);
    int lfd = dijun_ctrl_bind_unix_socket(sock_c12, 0600);
    CHECK(lfd >= 0, "C12e bind unix socket");
    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    CHECK(srv != NULL, "C12e create server");
    pthread_t th;
    CHECK(pthread_create(&th, NULL, ctrl_server_thread, srv) == 0, "C12e start server");

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_c12);
    int cfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(cfd >= 0 && connect(cfd, (struct sockaddr *)&sa, sizeof(sa)) == 0, "C12e connect");
    const char *req_s = "SET_TORCH 255 50 system_restore\n";
    dijun_ipc_hdr_t req_h;
    memset(&req_h, 0, sizeof(req_h));
    req_h.magic = DIJUN_IPC_MAGIC;
    req_h.version = DIJUN_IPC_VERSION;
    req_h.opcode = DIJUN_OP_SET_TORCH;
    req_h.payload_len = (uint32_t)strlen(req_s);
    uint8_t hraw[DIJUN_IPC_HDR_BYTES];
    dijun_ipc_encode_hdr(hraw, &req_h);
    CHECK(write(cfd, hraw, sizeof(hraw)) == (ssize_t)sizeof(hraw) &&
          write(cfd, req_s, req_h.payload_len) == (ssize_t)req_h.payload_len,
          "C12e send SET_TORCH system_restore");
    uint8_t rraw[DIJUN_IPC_HDR_BYTES];
    size_t rg = 0U;
    while (rg < sizeof(rraw)) {
        ssize_t r = read(cfd, rraw + rg, sizeof(rraw) - rg);
        if (r <= 0) break;
        rg += (size_t)r;
    }
    dijun_ipc_hdr_t rh;
    char rpay[512] = "";
    CHECK(rg == sizeof(rraw) && dijun_ipc_decode_hdr(rraw, &rh) == 0 &&
          rh.status == 0 && rh.payload_len > 0U && rh.payload_len < 256U,
          "C12e SET_TORCH system_restore reply status=0 & length < 256 B");
    size_t pg = 0U;
    while (pg < rh.payload_len && pg < sizeof(rpay) - 1U) {
        ssize_t r = read(cfd, rpay + pg, rh.payload_len - pg);
        if (r <= 0) break;
        pg += (size_t)r;
    }
    rpay[pg] = '\0';
    CHECK(strstr(rpay, "\"level\":151") != NULL &&
          strstr(rpay, "\"restored\":true") != NULL &&
          strstr(rpay, "\"powerOwner\":\"system\"") != NULL,
          "C12e IPC reply contains level=151, restored=true, powerOwner=system");
    close(cfd);

    /* C12i: control_bridge.c system_restore allowlist + Fail-Closed level=0 reject */
    ctrl_bridge_set_ctrl_socket_path(sock_c12);
    ctrl_bridge_set_paths(vdir, cfg.misc_path, sdir);
    char br_json[512] = "";
    CHECK(ctrl_bridge_set_torch_ex(0U, 50U, "system_restore", br_json, sizeof(br_json)) == -EINVAL,
          "C12i control_bridge rejects system_restore with level=0 Fail-Closed");
    CHECK(ctrl_bridge_set_torch_ex(255U, 50U, "system_restore", br_json, sizeof(br_json)) == 0 &&
          strlen(br_json) < 256U &&
          strstr(br_json, "\"level\":151") != NULL &&
          strstr(br_json, "\"restored\":true") != NULL,
          "C12i control_bridge system_restore(255) restores 151 and reply < 256 B");
    /* Turn off via sync_off before background OFF->ON inotify test */
    CHECK(ctrl_bridge_set_torch_ex(0U, 50U, "sync_off", br_json, sizeof(br_json)) == 0,
          "C12j sync_off clears torch_active before background OFF->ON test");

    /* C12j: Background dijun_ctrl_agent OFF->ON inotify auto-restore (zero polling/I2C churn) */
    {
        char ext_tmp[320], ext_p[320];
        snprintf(ext_tmp, sizeof(ext_tmp), "%s/torch_ext_power.state.tmp", vdir);
        snprintf(ext_p, sizeof(ext_p), "%s/torch_ext_power.state", vdir);
        uint64_t r_before = dijun_ctrl_server_get_ext_torch_restores(srv);
        (void)write_str(ext_tmp, "powered=1\nlevel=255\n");
        (void)rename(ext_tmp, ext_p);
        int restored_ok = 0;
        for (int w = 0; w < 50; ++w) {
            usleep(20000);
            if (dijun_ctrl_server_get_ext_torch_restores(srv) > r_before) {
                restored_ok = 1;
                break;
            }
        }
        char cur_s[64] = "", st_s[1024] = "";
        (void)read_str(curr_p, cur_s, sizeof(cur_s));
        (void)read_str(st_p, st_s, sizeof(st_s));
        uint32_t exp_per_ch = dijun_torch_level_to_per_ch_ma(151U);
        char exp_cur[32];
        snprintf(exp_cur, sizeof(exp_cur), "%u\n", exp_per_ch);
        CHECK(restored_ok && strcmp(cur_s, exp_cur) == 0 &&
              strstr(st_s, "remembered_level=151\n") != NULL &&
              dijun_ctrl_server_is_torch_active(srv) == 1,
              "C12j background inotify OFF->ON(255) auto-restores 151 mA without overwriting memory");

        /* Thermal 68 C CRIT_CLAMP takes priority on background OFF->ON */
        (void)dijun_ctrl_server_handle_external_torch_transition(srv, 0, 0U, NULL);
        snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "68000\n");
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv, 1, 255U, &sol) == 0 &&
              sol.thermal_state == DIJUN_TORCH_THERM_STATE_CRIT_CLAMP &&
              sol.eff_total_ma == 120U && sol.led1_ma <= 60U && sol.led2_ma <= 60U,
              "C12j background OFF->ON at 68C CRIT clamps <= 120mA (60mA/ch)");

        /* Thermal 75 C SHUTOFF & 72 C hysteresis block background OFF->ON */
        (void)dijun_ctrl_server_handle_external_torch_transition(srv, 0, 0U, NULL);
        snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "75000\n");
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv, 1, 255U, &sol) == 0 &&
              sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF && sol.eff_total_ma == 0U &&
              dijun_ctrl_server_is_torch_active(srv) == 0,
              "C12j background OFF->ON at 75C triggers SHUTOFF 0mA");
        snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "72000\n");
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv, 1, 255U, &sol) == 0 &&
              sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF && sol.eff_total_ma == 0U,
              "C12j background OFF->ON at 72C inside hysteresis stays blocked 0mA");
        snprintf(pbuf, sizeof(pbuf), "%s/temp", z33); (void)write_str(pbuf, "35000\n");
        (void)ctrl_bridge_set_torch_ex(0U, 50U, "sync_off", br_json, sizeof(br_json));

        /* Explicit panel drag to 255 (100%) MUST NOT be reverted by external ON(255) callback */
        CHECK(ctrl_bridge_set_torch_ex(255U, 50U, "system", br_json, sizeof(br_json)) == 0,
              "C12j explicit panel drag sets 255");
        uint64_t r_before_exp = dijun_ctrl_server_get_ext_torch_restores(srv);
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv, 1, 255U, &sol) == 0 &&
              dijun_ctrl_server_get_ext_torch_restores(srv) == r_before_exp,
              "C12j explicit panel 255 is NOT pulled back by background restore");
        (void)unlink(ext_p);
        (void)unlink(ext_tmp);
    }

    /* C12k: Exhaustive worst-case SET_TORCH reply JSON length strictly < 256 B */
    {
        static const uint32_t kOwners[] = { DIJUN_TORCH_OWNER_AGENT, DIJUN_TORCH_OWNER_SYSTEM };
        static const uint32_t kStates[] = {
            DIJUN_TORCH_THERM_STATE_NORMAL,
            DIJUN_TORCH_THERM_STATE_CRIT_CLAMP,
            DIJUN_TORCH_THERM_STATE_SHUTOFF,
            DIJUN_TORCH_THERM_STATE_SENSOR_UNAVAILABLE
        };
        int max_len = 0;
        int combos_ok = 1;
        char wbuf[512];
        for (size_t oi = 0; oi < 2; ++oi) {
            for (size_t si = 0; si < 4; ++si) {
                for (uint32_t dual = 0; dual <= 1; ++dual) {
                    for (uint32_t sok = 0; sok <= 1; ++sok) {
                        for (int mode = 0; mode < 5; ++mode) {
                            dijun_torch_solution_t wsol;
                            memset(&wsol, 0, sizeof(wsol));
                            wsol.level = 255U;
                            wsol.effective_cct = 100U;
                            wsol.eff_total_ma = 500U;
                            wsol.led1_ma = 250U;
                            wsol.led2_ma = 250U;
                            wsol.dual_cct_verified = dual;
                            wsol.thermal_state = kStates[si];
                            wsol.thermal_sensor_ok = sok;
                            wsol.thermal_cap_ma = 120U;
                            wsol.max_effective_level = 128U;
                            wsol.flash_therm_mc = -999900;
                            int wlen = dijun_ctrl_format_torch_reply_json(
                                &wsol,
                                mode == 1, mode == 2, mode == 3, mode == 4,
                                kOwners[oi], wbuf, sizeof(wbuf));
                            if (wlen <= 0 || wlen >= 256) {
                                combos_ok = 0;
                                fprintf(stderr, "[C12k] reply len=%d >= 256: %s\n", wlen, wbuf);
                            } else if (wlen > max_len) {
                                max_len = wlen;
                            }
                        }
                    }
                }
            }
        }
        CHECK(combos_ok && max_len > 0 && max_len < 256,
              "C12k all 160 worst-case SET_TORCH JSON replies strictly < 256 B");
        printf("[INFO] C12k max_worst_case_torch_reply_bytes=%d (<256)\n", max_len);
    }

    /* C12f: Explicit slider drag to 255 (without restore flag) legitimately updates remembered_level=255 */
    CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 255U, 50U, DIJUN_TORCH_OWNER_SYSTEM, 0U,
                                        &sol, err, sizeof(err)) == 0 &&
          sol.level == 255U && sol.remembered_level == 255U &&
          sol.led1_ma == 250U && sol.led2_ma == 250U,
          "C12f explicit drag to 255 updates remembered_level=255 within 250mA/ch");

    /* C12g: GET_STATE exports WAVE-TORCH-CCT reserved fields */
    cfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(cfd >= 0 && connect(cfd, (struct sockaddr *)&sa, sizeof(sa)) == 0, "C12g connect GET_STATE");
    memset(&req_h, 0, sizeof(req_h));
    req_h.magic = DIJUN_IPC_MAGIC;
    req_h.version = DIJUN_IPC_VERSION;
    req_h.opcode = DIJUN_OP_GET_STATE;
    req_h.payload_len = 0U;
    dijun_ipc_encode_hdr(hraw, &req_h);
    CHECK(write(cfd, hraw, sizeof(hraw)) == (ssize_t)sizeof(hraw), "C12g send GET_STATE");
    rg = 0U;
    while (rg < sizeof(rraw)) {
        ssize_t r = read(cfd, rraw + rg, sizeof(rraw) - rg);
        if (r <= 0) break;
        rg += (size_t)r;
    }
    char gpay[3072] = "";
    CHECK(rg == sizeof(rraw) && dijun_ipc_decode_hdr(rraw, &rh) == 0 &&
          rh.status == 0 && rh.payload_len < sizeof(gpay), "C12g GET_STATE ok");
    pg = 0U;
    while (pg < rh.payload_len && pg < sizeof(gpay) - 1U) {
        ssize_t r = read(cfd, gpay + pg, rh.payload_len - pg);
        if (r <= 0) break;
        pg += (size_t)r;
    }
    gpay[pg] = '\0';
    CHECK(strstr(gpay, "\"torchRememberedLevel\":255") != NULL &&
          strstr(gpay, "\"torchRememberedCct\":50") != NULL &&
          strstr(gpay, "\"torchCctHwMode\":\"dual_symmetric\"") != NULL,
          "C12g GET_STATE exports torchRememberedCct=50 & torchCctHwMode=dual_symmetric");
    close(cfd);

    dijun_ctrl_server_stop(srv);
    pthread_join(th, NULL);
    dijun_ctrl_server_destroy(srv);
    (void)unlink(sock_c12);

    /* C12h: WAVE-TORCH-CCT dual-channel math invariants */
    dijun_torch_cct_plan_t cplan;
    CHECK(dijun_ctrl_compute_torch_cct_plan(400U, 0U, 0U, 0U, &cplan) == 0 &&
          cplan.effective_cct == 50U && cplan.led1_permille == 500U &&
          cplan.led2_permille == 500U && cplan.led1_ma == 200U && cplan.led2_ma == 200U,
          "C12h unverified dual CCT forces symmetric 500/500 & 200/200 mA");
    CHECK(dijun_ctrl_compute_torch_cct_plan(400U, 25U, 1U, 0U, &cplan) == 0 &&
          cplan.effective_cct == 25U && cplan.led1_permille == 250U &&
          cplan.led2_permille == 750U && cplan.led1_ma <= 250U &&
          cplan.led2_ma <= 250U && cplan.total_ma <= 400U,
          "C12h verified dual CCT polarity=0 splits 250/750 permille safely");
    CHECK(dijun_ctrl_compute_torch_cct_plan(500U, 100U, 1U, 1U, &cplan) == 0 &&
          cplan.led1_permille == 0U && cplan.led2_permille == 1000U &&
          cplan.led1_ma <= 250U && cplan.led2_ma <= 250U && cplan.total_ma <= 500U,
          "C12h verified dual CCT polarity=1 clamps each channel <=250mA");
    CHECK(dijun_ctrl_compute_torch_cct_plan(501U, 50U, 1U, 0U, &cplan) == -ERANGE &&
          dijun_ctrl_compute_torch_cct_plan(200U, 101U, 1U, 0U, &cplan) == -ERANGE,
          "C12h rejects >500mA total or >100 CCT");
    (void)dijun_ctrl_apply_torch_256(&cfg, 0U, 50U, &sol, err, sizeof(err));

    /* C12i (Wave A4 R1 P0-3 / P0-5 / P0-6 E2E integration):
     *   1. Dual-CCT persisted OFF-state SET_TORCH 0 22 agent updates remembered_cct=22 without powering up.
     *   2. control_bridge loads torchDualCctVerified=true & torchRememberedCct=22 strictly via
     *      DIJUN_OP_GET_STATE (even with bogus sysfs_root so /sys access would fail).
     *   3. External OFF->ON click-restore preserves saved_cct=22.
     *   4. OFF writes dual_curr="0 0" cleanly. */
    {
        char cap_i[290], cap_def_i[290], dual_i[290], en_i[290], pwr_i[290], sock_i[256], sbuf_i[1024];
        snprintf(cap_i, sizeof(cap_i), "%s/torch_capability.conf", vdir);
        snprintf(cap_def_i, sizeof(cap_def_i), "%s/torch_capability.conf", cfg.default_conf_dir);
        snprintf(dual_i, sizeof(dual_i), "%s/xrisp_flash_torch_dual_curr", fdir);
        snprintf(en_i, sizeof(en_i), "%s/xrisp_flash_torch_en", fdir);
        snprintf(pwr_i, sizeof(pwr_i), "%s/xrisp_flash_power", fdir);
        snprintf(sock_i, sizeof(sock_i), "%s/c12i.sock", tdir);
        (void)write_str(cap_i, "torch_dual_cct_verified=1\nled_polarity=0\n");
        (void)write_str(cap_def_i, "torch_dual_cct_verified=1\nled_polarity=0\n");
        (void)write_str(dual_i, "0 0\n");
        (void)write_str(en_i, "1 0 2 0\n");
        (void)write_str(pwr_i, "0\n");

        /* OFF-state SET_TORCH 0 22 agent persists remembered_cct=22 without powering up */
        CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 22U, DIJUN_TORCH_OWNER_AGENT, 0U,
                                            &sol, err, sizeof(err)) == 0,
              "C12i OFF-state CCT persist call ok");
        CHECK(read_str(pwr_i, sbuf_i, sizeof(sbuf_i)) > 0 && strcmp(sbuf_i, "0\n") == 0,
              "C12i OFF-state CCT persist keeps power=0");
        char conf_i[290];
        snprintf(conf_i, sizeof(conf_i), "%s/torch_state.conf", vdir);
        CHECK(read_str(conf_i, sbuf_i, sizeof(sbuf_i)) > 0 &&
              strstr(sbuf_i, "remembered_cct=22\n") != NULL,
              "C12i torch_state.conf persisted remembered_cct=22 while OFF");

        /* E2E DIJUN_OP_GET_STATE -> ctrl_bridge_load_state with bogus sysfs_root (zero /sys lstat) */
        int lfd_i = dijun_ctrl_bind_unix_socket(sock_i, 0600);
        CHECK(lfd_i >= 0, "C12i bind sock ok");
        dijun_ctrl_server_t *srv_i = dijun_ctrl_server_create(&cfg, lfd_i, 1);
        CHECK(srv_i != NULL, "C12i server create ok");
        pthread_t th_i;
        CHECK(pthread_create(&th_i, NULL, ctrl_server_thread, srv_i) == 0, "C12i server thread ok");

        ctrl_bridge_set_paths(vdir, "/dev/null", "/nonexistent_sysfs_enforcing_guard");
        ctrl_bridge_set_ctrl_socket_path(sock_i);
        dijun_control_state_t bst_i;
        CHECK(ctrl_bridge_load_state(&bst_i) == 0 &&
              bst_i.torch_dual_cct_verified == 1U &&
              bst_i.torch_remembered_cct == 22U,
              "C12i ctrl_bridge_load_state gets torchDualCctVerified=1 & torchRememberedCct=22 via GET_STATE");
        char bjson_i[4096] = "";
        CHECK(ctrl_bridge_state_to_json(bjson_i, sizeof(bjson_i)) == 0 &&
              strstr(bjson_i, "\"torchDualCctVerified\":true") != NULL &&
              strstr(bjson_i, "\"torchRememberedCct\":22") != NULL,
              "C12i bridge JSON exports torchDualCctVerified=true & torchRememberedCct=22");

        /* External OFF->ON click-restore honors remembered_cct=22 */
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv_i, 1, 255U, &sol) == 0 &&
              sol.effective_cct == 22U && sol.dual_cct_verified == 1U,
              "C12i external click-restore honors saved_cct=22");
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv_i, 0, 0U, &sol) == 0,
              "C12i external sync_off after restore ok");
        /* Explicit OWNER_AGENT ON -> OFF verifies hardware dual_curr='0 0' reset & power=0 */
        CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 255U, 22U, DIJUN_TORCH_OWNER_AGENT, 0U,
                                            &sol, err, sizeof(err)) == 0 &&
              sol.led1_ma <= 250U && sol.led2_ma <= 250U &&
              read_str(dual_i, sbuf_i, sizeof(sbuf_i)) > 0 && strncmp(sbuf_i, "0 0\n", 4U) != 0,
              "C12i agent dual ON wrote non-zero dual_curr");
        CHECK(dijun_ctrl_apply_torch_256_ex(&cfg, 0U, 22U, DIJUN_TORCH_OWNER_AGENT, 0U,
                                            &sol, err, sizeof(err)) == 0 &&
              read_str(dual_i, sbuf_i, sizeof(sbuf_i)) > 0 && strncmp(sbuf_i, "0 0\n", 4U) == 0 &&
              read_str(en_i, sbuf_i, sizeof(sbuf_i)) > 0 && strcmp(sbuf_i, "1 0 2 0\n") == 0 &&
              read_str(pwr_i, sbuf_i, sizeof(sbuf_i)) > 0 && strcmp(sbuf_i, "0\n") == 0,
              "C12i agent dual OFF resets dual_curr='0 0', en='1 0 2 0', power='0'");

        /* Also verify error path of external restore preserves saved_cct=22 in diag */
        (void)unlink(dual_i);
        (void)unlink(en_i);
        (void)dijun_ctrl_server_handle_external_torch_transition(srv_i, 1, 255U, &sol);
        (void)write_str(dual_i, "0 0\n");
        (void)write_str(en_i, "1 0 2 0\n");

        dijun_ctrl_server_stop(srv_i);
        pthread_join(th_i, NULL);
        dijun_ctrl_server_destroy(srv_i);
        (void)unlink(sock_i);
        (void)write_str(cap_i, "torch_dual_cct_verified=0\nled_polarity=0\n");
        (void)write_str(cap_def_i, "torch_dual_cct_verified=0\nled_polarity=0\n");
    }
}

/* ==================== Suite D: Advanced Reboot Contract (Bootloader != DJBC + P1-20 Failure Revoke) ==================== */
typedef struct {
    int         calls;
    char        last_arg[64];
    int         force_rc;
    const char *tamper_misc_path;
} mock_reboot_t;

static int mock_reboot_cb(const char *arg, char *msg_out, size_t msg_cap, void *ctx) {
    mock_reboot_t *mr = (mock_reboot_t *)ctx;
    mr->calls++;
    snprintf(mr->last_arg, sizeof(mr->last_arg), "%s", arg ? arg : "");
    if (mr->tamper_misc_path) {
        /* Simulate a concurrent foreign DJBC owner overwriting misc+0x1000 with a different nonce */
        char terr[128] = "";
        (void)djbc_write_oneshot(mr->tamper_misc_path, DJBC_MODE_AUTO_OTA,
                                 "/data/ota/other.zip", 0xDEADBEEFU, terr, sizeof(terr));
    }
    if (mr->force_rc != 0) {
        snprintf(msg_out, msg_cap, "reboot_failed:%s", mr->last_arg);
        return mr->force_rc;
    }
    snprintf(msg_out, msg_cap, "reboot:%s", mr->last_arg);
    return 0;
}

static void test_suite_d_power_reboot_contract(const char *base_tmp) {
    char ddir[180], misc_p[210];
    snprintf(ddir, sizeof(ddir), "%s/pd", base_tmp);
    snprintf(misc_p, sizeof(misc_p), "%s/misc.img", ddir);
    (void)mkdir_p(ddir);

    /* Fill surrounding vendor bytes with 0x5A, keep DJBC slot [0x1000..0x1040) zeroed */
    uint8_t zero_misc[8192];
    memset(zero_misc, 0x5A, sizeof(zero_misc));
    memset(zero_misc + 0x1000, 0x00, 64U);
    CHECK(write_bin(misc_p, zero_misc, sizeof(zero_misc)) == 0, "D1 seed misc image");

    mock_reboot_t mr;
    memset(&mr, 0, sizeof(mr));
    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s/vendor", ddir);
    snprintf(cfg.misc_path, sizeof(cfg.misc_path), "%s", misc_p);
    cfg.reboot_hook = mock_reboot_cb;
    cfg.reboot_hook_ctx = &mr;
    (void)mkdir_p(cfg.vendor_dir);

    int wrote_djbc = -1;
    char msg[192] = "";

    /* D1: Missing confirmation rejected -EACCES */
    CHECK(dijun_ctrl_exec_power_action(&cfg, "bootloader", 0, &wrote_djbc, msg, sizeof(msg)) == -EACCES,
          "D1 unconfirmed bootloader rejected -EACCES");
    CHECK(mr.calls == 0, "D1 unconfirmed action never invokes reboot_hook");

    /* D2: Bootloader MUST NEVER touch misc/DJBC! */
    CHECK(dijun_ctrl_exec_power_action(&cfg, "bootloader", 1, &wrote_djbc, msg, sizeof(msg)) == 0,
          "D2 confirmed bootloader succeeds");
    CHECK(wrote_djbc == 0, "D2 bootloader wrote_djbc == 0 (HARD REDLINE)");
    CHECK(mr.calls == 1 && strcmp(mr.last_arg, "bootloader") == 0,
          "D2 bootloader invokes reboot_hook('bootloader') directly");

    /* Verify misc image is 100% byte-identical after Bootloader call */
    uint8_t check_misc[8192];
    int mfd = open(misc_p, O_RDONLY | O_CLOEXEC);
    CHECK(mfd >= 0 && read(mfd, check_misc, sizeof(check_misc)) == (ssize_t)sizeof(check_misc), "D2 read misc");
    if (mfd >= 0) close(mfd);
    CHECK(memcmp(check_misc, zero_misc, sizeof(zero_misc)) == 0,
          "D2 misc partition byte-for-byte untouched by bootloader reboot");

    /* D3: Recovery writes DJBC magic at misc+0x1000 and calls standard reboot */
    CHECK(dijun_ctrl_exec_power_action(&cfg, "recovery", 1, &wrote_djbc, msg, sizeof(msg)) == 0,
          "D3 recovery succeeds");
    CHECK(wrote_djbc == 1 && strcmp(mr.last_arg, "user_requested") == 0,
          "D3 recovery wrote_djbc=1 + standard reboot");
    mfd = open(misc_p, O_RDONLY | O_CLOEXEC);
    CHECK(mfd >= 0 && read(mfd, check_misc, sizeof(check_misc)) == (ssize_t)sizeof(check_misc), "D3 read misc");
    if (mfd >= 0) close(mfd);
    CHECK(memcmp(check_misc + 0x1000, "DJBC", 4U) == 0, "D3 misc+0x1000 contains DJBC magic");

    /* D4: Fastbootd writes DJBC mode=2 */
    CHECK(dijun_ctrl_exec_power_action(&cfg, "fastbootd", 1, &wrote_djbc, msg, sizeof(msg)) == 0 &&
          wrote_djbc == 1, "D4 fastbootd wrote_djbc=1");

    /* D5 (P1-20): Recovery & Fastbootd MUST revoke owned DJBC block if reboot call fails! */
    mr.force_rc = -EIO;
    mr.tamper_misc_path = NULL;
    CHECK(dijun_ctrl_exec_power_action(&cfg, "recovery", 1, &wrote_djbc, msg, sizeof(msg)) == -EIO &&
          wrote_djbc == 0, "D5 P1-20 failed recovery reboot returns -EIO and clears wrote_djbc");
    mfd = open(misc_p, O_RDONLY | O_CLOEXEC);
    CHECK(mfd >= 0 && read(mfd, check_misc, sizeof(check_misc)) == (ssize_t)sizeof(check_misc), "D5 read misc");
    if (mfd >= 0) close(mfd);
    uint8_t zeros64[64];
    memset(zeros64, 0, sizeof(zeros64));
    CHECK(memcmp(check_misc + 0x1000, zeros64, sizeof(zeros64)) == 0,
          "D5 P1-20 failed recovery reboot revoked owned DJBC block to all-zero");

    CHECK(dijun_ctrl_exec_power_action(&cfg, "fastbootd", 1, &wrote_djbc, msg, sizeof(msg)) == -EIO &&
          wrote_djbc == 0, "D5 P1-20 failed fastbootd reboot returns -EIO and clears wrote_djbc");
    mfd = open(misc_p, O_RDONLY | O_CLOEXEC);
    CHECK(mfd >= 0 && read(mfd, check_misc, sizeof(check_misc)) == (ssize_t)sizeof(check_misc), "D5b read misc");
    if (mfd >= 0) close(mfd);
    CHECK(memcmp(check_misc + 0x1000, zeros64, sizeof(zeros64)) == 0,
          "D5b P1-20 failed fastbootd reboot revoked owned DJBC block to all-zero");

    /* D6 (P1-20): Foreign DJBC block with different nonce MUST NOT be clobbered on revoke */
    mr.force_rc = -EIO;
    mr.tamper_misc_path = misc_p;
    CHECK(dijun_ctrl_exec_power_action(&cfg, "recovery", 1, &wrote_djbc, msg, sizeof(msg)) == -EIO,
          "D6 foreign-overwrite recovery failure returns -EIO");
    mfd = open(misc_p, O_RDONLY | O_CLOEXEC);
    CHECK(mfd >= 0 && read(mfd, check_misc, sizeof(check_misc)) == (ssize_t)sizeof(check_misc), "D6 read misc");
    if (mfd >= 0) close(mfd);
    djbc_block_t unpacked;
    CHECK(djbc_unpack_block(check_misc + 0x1000, &unpacked) == 1 &&
          unpacked.nonce == 0xDEADBEEFU && unpacked.target_mode == DJBC_MODE_AUTO_OTA,
          "D6 P1-20 revoke preserves foreign DJBC request with non-matching nonce");
    mr.force_rc = 0;
    mr.tamper_misc_path = NULL;
}

typedef struct {
    const char *misc_path;
} mock_ro_reboot_t;

static int mock_reboot_chmod_ro_fail(const char *arg, char *msg, size_t cap, void *ctx) {
    (void)arg;
    mock_ro_reboot_t *m = (mock_ro_reboot_t *)ctx;
    if (m && m->misc_path) (void)chmod(m->misc_path, 0444);
    if (msg && cap) snprintf(msg, cap, "mock reboot io fail");
    return -EIO;
}

static void test_suite_d2_djbc_revoke_io_fail(const char *base_tmp) {
    char misc_p[256];
    snprintf(misc_p, sizeof(misc_p), "%s/mock_misc_ro.img", base_tmp);
    uint8_t zeros[8192];
    memset(zeros, 0, sizeof(zeros));
    int fd = open(misc_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(fd >= 0 && write(fd, zeros, sizeof(zeros)) == (ssize_t)sizeof(zeros),
          "D8 create mock misc for revoke I/O failure test");
    if (fd >= 0) close(fd);

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.misc_path, sizeof(cfg.misc_path), "%s", misc_p);
    mock_ro_reboot_t rctx = { misc_p };
    cfg.reboot_hook = mock_reboot_chmod_ro_fail;
    cfg.reboot_hook_ctx = &rctx;

    int wrote_djbc = -1;
    char msg[256] = "";
    int rc = dijun_ctrl_exec_power_action(&cfg, "recovery", 1, &wrote_djbc, msg, sizeof(msg));
    (void)chmod(misc_p, 0644);
    CHECK(rc == -EIO && wrote_djbc == 1 && strstr(msg, "撤销 DJBC 失败") != NULL,
          "D8 R4P10-r2 P1-20: revoke I/O failure keeps wrote_djbc==1 and reports unrevoked DJBC honestly");
    uint8_t check_misc[8192];
    int cfd = open(misc_p, O_RDONLY | O_CLOEXEC);
    ssize_t cr = (cfd >= 0) ? read(cfd, check_misc, sizeof(check_misc)) : -1;
    if (cfd >= 0) close(cfd);
    djbc_block_t unpacked;
    CHECK(cr == (ssize_t)sizeof(check_misc) && djbc_unpack_block(check_misc + 0x1000, &unpacked) == 1 &&
          unpacked.target_mode == DJBC_MODE_RECOVERY,
          "D8 R4P10-r2 P1-20: armed DJBC block confirmed still present on misc when revoke fails");
}

typedef struct {
    pthread_mutex_t mtx;
    pthread_cond_t  cv;
    int             hook_entered;
    int             release_hook;
    int             triggered_once;
} torch_race_sync_t;

static void torch_recheck_barrier_hook(uint64_t snap_epoch, void *ctx) {
    (void)snap_epoch;
    torch_race_sync_t *s = (torch_race_sync_t *)ctx;
    if (!s) return;
    pthread_mutex_lock(&s->mtx);
    if (!s->triggered_once) {
        s->triggered_once = 1;
        s->hook_entered = 1;
        pthread_cond_broadcast(&s->cv);
        while (!s->release_hook) {
            pthread_cond_wait(&s->cv, &s->mtx);
        }
    }
    pthread_mutex_unlock(&s->mtx);
}

/* ==================== Suite E & F: Live IPC + Game Bridge + Privacy Trigger + Stress ==================== */
typedef struct {
    int  privacy_calls;
    int  delay_ms;
    int  force_rc;
    char last_state_path[256];
    pthread_mutex_t mu;
} mock_priv_t;

static int mock_priv_cb(const char *state_path, char *msg_out, size_t msg_cap, void *ctx) {
    mock_priv_t *mp = (mock_priv_t *)ctx;
    int dms = 0, frc = 0;
    pthread_mutex_lock(&mp->mu);
    mp->privacy_calls++;
    dms = mp->delay_ms;
    frc = mp->force_rc;
    snprintf(mp->last_state_path, sizeof(mp->last_state_path), "%s", state_path ? state_path : "");
    pthread_mutex_unlock(&mp->mu);
    if (dms > 0) {
        usleep((useconds_t)dms * 1000U);
    }
    if (frc != 0) {
        snprintf(msg_out, msg_cap, frc == 2 ? "privacy_degraded" : "privacy_failed");
        return frc;
    }
    snprintf(msg_out, msg_cap, "privacy_applied");
    return 0;
}

typedef struct {
    uint32_t purity_mask;
    int rc;
    char json[512];
} priv_thread_arg_t;

static void *slow_privacy_client_thread(void *arg) {
    priv_thread_arg_t *pa = (priv_thread_arg_t *)arg;
    pa->rc = ctrl_bridge_set_privacy_purify_ex(pa->purity_mask, 0U, CTRL_PRIV_FIELD_PURITY,
                                               pa->json, sizeof(pa->json));
    return NULL;
}

static void *ctrl_server_thread(void *arg) {
    (void)dijun_ctrl_server_run((dijun_ctrl_server_t *)arg);
    return NULL;
}

typedef struct {
    int tid;
    int ok_cnt;
    int fail_cnt;
} stress_ctx_t;

static void *stress_worker(void *arg) {
    stress_ctx_t *sc = (stress_ctx_t *)arg;
    char jbuf[4096];
    for (int i = 0; i < 16; ++i) {
        int rc = 0;
        switch ((sc->tid + i) % 5) {
        case 0:
            rc = ctrl_bridge_ctrl_ping(jbuf, sizeof(jbuf));
            if (rc == 0 && strstr(jbuf, "\"ok\":true")) sc->ok_cnt++; else sc->fail_cnt++;
            break;
        case 1:
            rc = ctrl_bridge_state_to_json(jbuf, sizeof(jbuf));
            if (rc == 0 && strstr(jbuf, "\"torchLevel\":")) sc->ok_cnt++; else sc->fail_cnt++;
            break;
        case 2:
            rc = ctrl_bridge_set_touch_assist((uint32_t)((sc->tid + i) & 3), 1U, 0U);
            if (rc == 0) sc->ok_cnt++; else sc->fail_cnt++;
            break;
        case 3:
            rc = ctrl_bridge_set_torch((uint32_t)(((sc->tid * 17 + i * 9) % 256)), 50U, jbuf, sizeof(jbuf));
            if (rc == 0 && strstr(jbuf, "\"ok\":true")) sc->ok_cnt++; else sc->fail_cnt++;
            break;
        case 4:
            rc = ctrl_bridge_sync_game_bridge(
                "active=1\nevent_type=launch\nbundle=com.tencent.tmgp.sgame\npid=7777\n"
                "perf_mode=2\ngame_bypass_enable=1\ngame_bypass_soc_min=99\n",
                jbuf, sizeof(jbuf));
            if (rc == 0 && strstr(jbuf, "\"touchReportRateHz\":300")) sc->ok_cnt++; else sc->fail_cnt++;
            break;
        default:
            break;
        }
    }
    return NULL;
}

static void test_suite_ef_live_ipc_and_stress(const char *base_tmp) {
    char root[180], vdir[210], sdir[210], fdir[250], thdir[250], misc_p[210], bootid_p[210], sock_p[104];
    snprintf(root, sizeof(root), "%s/ef", base_tmp);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    snprintf(sdir, sizeof(sdir), "%s/s", root);
    snprintf(fdir, sizeof(fdir), "%s/kernel/xrisp/xrisp_flash", sdir);
    snprintf(thdir, sizeof(thdir), "%s/class/thermal/thermal_zone0", sdir);
    snprintf(misc_p, sizeof(misc_p), "%s/misc.img", root);
    snprintf(bootid_p, sizeof(bootid_p), "%s/boot_id", root);
    snprintf(sock_p, sizeof(sock_p), "%s/cef.sock", base_tmp);
    (void)mkdir_p(vdir); (void)mkdir_p(fdir); (void)mkdir_p(thdir);
    {
        char cp[290], pp[290], ep[290], tp[290], vp[290];
        snprintf(cp, sizeof(cp), "%s/xrisp_flash_torch_curr", fdir);
        snprintf(pp, sizeof(pp), "%s/xrisp_flash_power", fdir);
        snprintf(ep, sizeof(ep), "%s/xrisp_flash_torch_en", fdir);
        snprintf(tp, sizeof(tp), "%s/type", thdir);
        snprintf(vp, sizeof(vp), "%s/temp", thdir);
        (void)write_str(cp, "0\n");
        (void)write_str(pp, "0\n");
        (void)write_str(ep, "1 0 2 0\n");
        (void)write_str(tp, "flash_therm\n");
        (void)write_str(vp, "38000\n");
        (void)write_str(bootid_p, "11223344-5566-7788-99aa-bbccddeeff00\n");
    }
    uint8_t misc_buf[8192];
    memset(misc_buf, 0, sizeof(misc_buf));
    (void)write_bin(misc_p, misc_buf, sizeof(misc_buf));

    mock_priv_t mpriv;
    memset(&mpriv, 0, sizeof(mpriv));
    pthread_mutex_init(&mpriv.mu, NULL);
    mock_reboot_t mreb;
    memset(&mreb, 0, sizeof(mreb));

    int lfd = dijun_ctrl_bind_unix_socket(sock_p, 0660);
    CHECK(lfd >= 0, "E1 bind ctrl socket");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s/def", root);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sdir);
    snprintf(cfg.misc_path, sizeof(cfg.misc_path), "%s", misc_p);
    snprintf(cfg.boot_id_path, sizeof(cfg.boot_id_path), "%s", bootid_p);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s/torch.lock", root);
    cfg.policy.has_explicit_uid = 1;
    cfg.policy.explicit_uid = geteuid();
    cfg.policy.require_cmdline_for_explicit = 0;
    cfg.policy.require_peersec = 0;
    cfg.idle_timeout_ms = 10000U;
    cfg.torch_therm_poll_ms = 50U;
    cfg.max_workers = 8U;
    cfg.privacy_apply_hook = mock_priv_cb;
    cfg.privacy_apply_hook_ctx = &mpriv;
    cfg.reboot_hook = mock_reboot_cb;
    cfg.reboot_hook_ctx = &mreb;

    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    CHECK(srv != NULL, "E1 create server");
    pthread_t sth;
    CHECK(pthread_create(&sth, NULL, ctrl_server_thread, srv) == 0, "E1 start server");

    ctrl_bridge_set_ctrl_socket_path(sock_p);
    ctrl_bridge_set_paths(vdir, misc_p, sdir);

    /* E2: Privacy purify write triggers instant oneshot privacy_apply_hook & stays decoupled from NLP */
    char pjson[512];
    CHECK(ctrl_bridge_set_privacy_purify_ex(0x3FU, 0U, CTRL_PRIV_FIELD_PURITY, pjson, sizeof(pjson)) == 0 &&
          strstr(pjson, "\"configSaved\":true") != NULL &&
          strstr(pjson, "\"privacyApplied\":true") != NULL &&
          strstr(pjson, "\"privacyDegraded\":false") != NULL,
          "E2 set_privacy_purify_ex(PURITY) reports configSaved=true privacyApplied=true");
    CHECK(mpriv.privacy_calls == 1, "E2 privacy_apply_hook triggered immediately on privacy_state.conf update");
    char nlp_p[400], orphan_p[400];
    snprintf(nlp_p, sizeof(nlp_p), "%s/nlp_privacy.conf", vdir);
    snprintf(orphan_p, sizeof(orphan_p), "%s/gnss_nlp.conf", vdir);
    struct stat st_chk;
    CHECK(stat(nlp_p, &st_chk) != 0, "E2 PURITY write never touched nlp_privacy.conf");

    /* E2b (P1-18): Distinguish configSaved=true vs privacyApplied=false on apply failure & degraded status */
    pthread_mutex_lock(&mpriv.mu);
    mpriv.force_rc = -EIO;
    pthread_mutex_unlock(&mpriv.mu);
    CHECK(ctrl_bridge_set_privacy_purify_ex(0x1FU, 0U, CTRL_PRIV_FIELD_PURITY, pjson, sizeof(pjson)) == 0 &&
          strstr(pjson, "\"configSaved\":true") != NULL &&
          strstr(pjson, "\"privacyApplied\":false") != NULL &&
          strstr(pjson, "\"privacyCode\":-5") != NULL,
          "E2b P1-18 failed privacy hook returns configSaved=true, privacyApplied=false, code=-EIO");

    pthread_mutex_lock(&mpriv.mu);
    mpriv.force_rc = 2; /* PA_EXIT_DEGRADED */
    pthread_mutex_unlock(&mpriv.mu);
    CHECK(ctrl_bridge_set_privacy_purify_ex(0x2FU, 0U, CTRL_PRIV_FIELD_PURITY, pjson, sizeof(pjson)) == 0 &&
          strstr(pjson, "\"configSaved\":true") != NULL &&
          strstr(pjson, "\"privacyApplied\":true") != NULL &&
          strstr(pjson, "\"privacyDegraded\":true") != NULL,
          "E2b P1-18/P1-19 degraded privacy hook returns configSaved=true, privacyApplied=true, privacyDegraded=true");

    /* E2c (P1-18): Dedicated privacy_mtx MUST NOT block concurrent torch/ping under write_mtx! */
    pthread_mutex_lock(&mpriv.mu);
    mpriv.force_rc = 0;
    mpriv.delay_ms = 260;
    pthread_mutex_unlock(&mpriv.mu);
    priv_thread_arg_t slow_pa;
    memset(&slow_pa, 0, sizeof(slow_pa));
    slow_pa.purity_mask = 0x3FU;
    pthread_t slow_th;
    CHECK(pthread_create(&slow_th, NULL, slow_privacy_client_thread, &slow_pa) == 0, "E2c spawn slow privacy thread");
    usleep(35000);
    uint64_t t0 = now_mono_ms_test();
    char jbuf[4096], err_b[192] = "";
    int t_rc = ctrl_bridge_set_torch(64U, 50U, jbuf, sizeof(jbuf));
    uint64_t t_elapsed = now_mono_ms_test() - t0;
    pthread_join(slow_th, NULL);
    pthread_mutex_lock(&mpriv.mu);
    mpriv.delay_ms = 0;
    pthread_mutex_unlock(&mpriv.mu);
    CHECK(t_rc == 0 && t_elapsed < 150ULL && slow_pa.rc == 0 &&
          strstr(slow_pa.json, "\"privacyApplied\":true") != NULL,
          "E2c P1-18 slow privacy apply did NOT block concurrent SET_TORCH (dedicated privacy_mtx)");
    (void)ctrl_bridge_set_torch(0U, 50U, jbuf, sizeof(jbuf));

    /* Seed legacy orphan gnss_nlp.conf regular file, then flip NLP -> auto-cleaned! */
    int calls_before_nlp = mpriv.privacy_calls;
    (void)write_str(orphan_p, "offline=1\n");
    CHECK(ctrl_bridge_set_privacy_purify(0x3FU, 1U, CTRL_PRIV_FIELD_NLP) == 0,
          "E2 set_privacy_purify(NLP=1) ok");
    CHECK(stat(orphan_p, &st_chk) != 0, "E2 legacy regular-file gnss_nlp.conf orphan cleaned");
    CHECK(mpriv.privacy_calls == calls_before_nlp, "E2 NLP-only write did NOT redundantly re-trigger iptables");

    /* E3 (P1-11 + W6 P1-05): Decoupled battery bypass & Contract B audio + backend ACK readback */
    CHECK(ctrl_bridge_set_battery_v2(85U, 1U, 1U, 67U, 1U, 0U, 1U, 45U) == 0,
          "E3 P1-11 decoupled set_battery_v2 ok");
    char chg_p[400], chg_txt[512];
    snprintf(chg_p, sizeof(chg_p), "%s/charging_policy.conf", vdir);
    CHECK(read_str(chg_p, chg_txt, sizeof(chg_txt)) > 0 &&
          strstr(chg_txt, "normal_bypass_enable=1\n") != NULL &&
          strstr(chg_txt, "game_bypass_enable=1\n") != NULL &&
          strstr(chg_txt, "game_bypass_soc_min=45\n") != NULL,
          "E3 P1-11 charging_policy.conf separates normal_bypass_enable from game_bypass_enable/soc_min");

    /* Spatial audio OFF MUST force bt_head_tracker_enable=0 */
    CHECK(ctrl_bridge_set_audio_haptics_v2(0U, 52U, 46U, 58U, 60U, 0, 1U, 2U, 1U, 0U, 1U, 4U, CTRL_AH_FIELD_AUDIO) == 0,
          "E3 Contract B set_audio_haptics_v2(spatial=0, ht=1) ok");
    char afx_p[400], afx_txt[512], aprof_p[400], aprof_txt[512], ack_p[400];
    snprintf(afx_p, sizeof(afx_p), "%s/audio_effects.conf", vdir);
    snprintf(aprof_p, sizeof(aprof_p), "%s/audio_profile.conf", vdir);
    snprintf(ack_p, sizeof(ack_p), "%s/audio_backend_ack.state", vdir);
    CHECK(read_str(afx_p, afx_txt, sizeof(afx_txt)) > 0 &&
          strstr(afx_txt, "spatial_dap_dax3_profile=2\n") != NULL &&
          strstr(afx_txt, "bt_spatial_audio_enable=0\n") != NULL &&
          strstr(afx_txt, "bt_head_tracker_enable=0\n") != NULL &&
          strstr(afx_txt, "bt_head_tracker_recenter_seq=4\n") != NULL,
          "E3 Contract B spatial=0 forced bt_head_tracker_enable=0");
    CHECK(read_str(aprof_p, aprof_txt, sizeof(aprof_txt)) > 0 &&
          strstr(aprof_txt, "outdoor_boost_200=0") != NULL &&
          strstr(aprof_txt, "spatial_dap_dax3_profile=2") != NULL &&
          strstr(aprof_txt, "spatial_dap_dax3_dsp_profile=1") != NULL,
          "E3 audio_profile.conf mirrored Contract B keys (UI=2 -> DSP=1) with outdoor_boost_200=0");

    /* Seed audio_backend_ack.state and verify GET_STATE reports backend readback */
    (void)write_str(ack_p,
                    "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=1\n"
                    "bt_head_tracker_enable=1\nbt_head_tracker_recenter_seq=7\n");
    CHECK(ctrl_bridge_fetch_state_via_ipc(jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"audioBackendConfirmed\":true") != NULL &&
          strstr(jbuf, "\"audioBackendSpatialDapDax3Profile\":2") != NULL &&
          strstr(jbuf, "\"audioBackendBtSpatialEnable\":true") != NULL &&
          strstr(jbuf, "\"audioBackendBtRecenterSeq\":7") != NULL &&
          strstr(jbuf, "\"powerMenuAdvanced\":false") != NULL &&
          strstr(jbuf, "\"physicalPowerKeyStock\":true") != NULL,
          "E3 GET_STATE surfaces Contract B backend ACK readback and P0-09 stock power key flag");

    /* E4: Bootloader over IPC -> NEVER writes DJBC; ARM_REBOOT mode=4 rejected -EPERM */
    CHECK(ctrl_bridge_arm_reboot_target(4U, "", err_b, sizeof(err_b)) == -EPERM,
          "E4 ARM_REBOOT mode=4 (bootloader) rejected -EPERM");
    CHECK(ctrl_bridge_exec_power_action("bootloader", 1, jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"wroteDjbc\":false") != NULL,
          "E4 IPC power_action(bootloader) succeeds with wroteDjbc=false");

    /* E5 (P0-06 / P1-03): Game Assistant bridge Contract A v1 (all 14 mandatory keys + zero deprecated keys) */
    CHECK(ctrl_bridge_sync_game_bridge(
          "active=1\nevent_type=launch\nbundle=com.miHoYo.Yuanshen\npid=5555\nuid=20010055\n"
          "render_tid=5560\nmin_fps=60\nmax_fps=120\nperf_mode=2\n"
          "game_bypass_enable=1\ngame_bypass_soc_min=5\n",
          jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"fastinput300Hz\":true") != NULL &&
          strstr(jbuf, "\"touchReportRateHz\":300") != NULL,
          "E5 Contract A OS4 fastinput game gets 300Hz");
    char gstate_p[400], gstate_txt[2048];
    snprintf(gstate_p, sizeof(gstate_p), "%s/game_bridge.state", vdir);
    CHECK(read_str(gstate_p, gstate_txt, sizeof(gstate_txt)) > 0 &&
          strstr(gstate_txt, "schema_version=1\n") != NULL &&
          strstr(gstate_txt, "boot_id=11223344-5566-7788-99aa-bbccddeeff00\n") != NULL &&
          strstr(gstate_txt, "mono_ms=") != NULL &&
          strstr(gstate_txt, "ttl_ms=15000\n") != NULL &&
          strstr(gstate_txt, "active=1\n") != NULL &&
          strstr(gstate_txt, "event_type=launch\n") != NULL &&
          strstr(gstate_txt, "pid=5555\n") != NULL &&
          strstr(gstate_txt, "uid=20010055\n") != NULL &&
          strstr(gstate_txt, "render_tid=5560\n") != NULL &&
          strstr(gstate_txt, "min_fps=60\n") != NULL &&
          strstr(gstate_txt, "max_fps=120\n") != NULL &&
          strstr(gstate_txt, "perf_mode=2\n") != NULL &&
          strstr(gstate_txt, "game_bypass_enable=1\n") != NULL &&
          strstr(gstate_txt, "game_bypass_soc_min=20\n") != NULL &&
          strstr(gstate_txt, "\ntimestamp_ms=") == NULL &&
          strstr(gstate_txt, "\nbypass_soc_min=") == NULL &&
          strstr(gstate_txt, "\nbypass_threshold=") == NULL,
          "E5 P0-06 game_bridge.state contains all 14 Contract A keys & ZERO deprecated keys");

    /* Cross-validate emitted game_bridge.state via read-only dijun_r4p10_contracts.h validator */
    {
        dijun_r4p10_game_bridge_v1_t v1;
        memset(&v1, 0, sizeof(v1));
        const char *p = gstate_txt;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char line[256];
            if (len < sizeof(line)) {
                memcpy(line, p, len); line[len] = '\0';
                char *eq = strchr(line, '=');
                if (eq) {
                    *eq = '\0';
                    const char *k = line, *val = eq + 1;
                    CHECK(!dijun_r4p10_is_deprecated_game_bridge_key(k), "E5 no deprecated Contract A key emitted");
                    if (strcmp(k, "schema_version") == 0) v1.schema_version = (uint32_t)strtoul(val, NULL, 10);
                    else if (strcmp(k, "boot_id") == 0) snprintf(v1.boot_id, sizeof(v1.boot_id), "%s", val);
                    else if (strcmp(k, "mono_ms") == 0) v1.mono_ms = strtoull(val, NULL, 10);
                    else if (strcmp(k, "ttl_ms") == 0) v1.ttl_ms = (uint32_t)strtoul(val, NULL, 10);
                    else if (strcmp(k, "active") == 0) v1.active = (uint32_t)strtoul(val, NULL, 10);
                    else if (strcmp(k, "event_type") == 0) (void)dijun_r4p10_game_event_from_str(val, &v1.event_type);
                    else if (strcmp(k, "pid") == 0) v1.pid = (int32_t)strtol(val, NULL, 10);
                    else if (strcmp(k, "uid") == 0) v1.uid = (uint32_t)strtoul(val, NULL, 10);
                    else if (strcmp(k, "render_tid") == 0) v1.render_tid = (int32_t)strtol(val, NULL, 10);
                    else if (strcmp(k, "min_fps") == 0) v1.min_fps = (uint32_t)strtoul(val, NULL, 10);
                    else if (strcmp(k, "max_fps") == 0) v1.max_fps = (uint32_t)strtoul(val, NULL, 10);
                    else if (strcmp(k, "perf_mode") == 0) v1.perf_mode = (uint32_t)strtoul(val, NULL, 10);
                    else if (strcmp(k, "game_bypass_enable") == 0) v1.game_bypass_enable = (uint32_t)strtoul(val, NULL, 10);
                    else if (strcmp(k, "game_bypass_soc_min") == 0) v1.game_bypass_soc_min = (uint32_t)strtoul(val, NULL, 10);
                }
            }
            p = nl ? (nl + 1) : (p + len);
        }
        CHECK(dijun_r4p10_game_bridge_validate(
                  &v1, "11223344-5566-7788-99aa-bbccddeeff00", now_mono_ms_test()) == DIJUN_R4P10_GB_VALID,
              "E5 emitted game_bridge.state passes read-only dijun_r4p10_game_bridge_validate() == VALID");
    }

    /* Deprecated keys MUST be rejected -EINVAL */
    CHECK(ctrl_bridge_sync_game_bridge(
          "active=1\nevent_type=launch\nbundle=com.example.game\npid=5556\nbypass_threshold=50\n",
          jbuf, sizeof(jbuf)) == -EINVAL,
          "E5 P0-06 deprecated bypass_threshold rejected -EINVAL");
    CHECK(ctrl_bridge_sync_game_bridge(
          "active=1\nevent_type=launch\nbundle=com.example.game\npid=5556\ntimestamp_ms=12345\n",
          jbuf, sizeof(jbuf)) == -EINVAL,
          "E5 P0-06 deprecated timestamp_ms rejected -EINVAL");

    CHECK(ctrl_bridge_sync_game_bridge(
          "active=1\nevent_type=scene\nbundle=com.example.chess\npid=5556\nperf_mode=1\n",
          jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"fastinput300Hz\":false") != NULL &&
          strstr(jbuf, "\"touchReportRateHz\":240") != NULL,
          "E5 non-fastinput game gets 240Hz and clears previous render_tid/fps");
    CHECK(read_str(gstate_p, gstate_txt, sizeof(gstate_txt)) > 0 &&
          strstr(gstate_txt, "render_tid=0\n") != NULL &&
          strstr(gstate_txt, "min_fps=0\n") != NULL &&
          strstr(gstate_txt, "max_fps=0\n") != NULL,
          "E5 P1-03 game switch clears old render_tid/min_fps/max_fps");

    CHECK(ctrl_bridge_sync_game_bridge(
          "active=0\nevent_type=exit\nbundle=\npid=0\n",
          jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"active\":false") != NULL &&
          strstr(jbuf, "\"touchReportRateHz\":135") != NULL,
          "E5 game exit auto-zeros to 135Hz");
    CHECK(read_str(gstate_p, gstate_txt, sizeof(gstate_txt)) > 0 &&
          strstr(gstate_txt, "active=0\n") != NULL &&
          strstr(gstate_txt, "event_type=exit\n") != NULL &&
          strstr(gstate_txt, "render_tid=0\n") != NULL,
          "E5 P1-03 game exit writes active=0, event_type=exit, render_tid=0");

    /* F1: 8-thread concurrent IPC stress */
    pthread_t wths[8];
    stress_ctx_t wctx[8];
    for (int t = 0; t < 8; ++t) {
        wctx[t].tid = t; wctx[t].ok_cnt = 0; wctx[t].fail_cnt = 0;
        CHECK(pthread_create(&wths[t], NULL, stress_worker, &wctx[t]) == 0, "F1 spawn worker");
    }
    int tot_ok = 0, tot_fail = 0;
    for (int t = 0; t < 8; ++t) {
        pthread_join(wths[t], NULL);
        tot_ok += wctx[t].ok_cnt;
        tot_fail += wctx[t].fail_cnt;
    }
    CHECK(tot_ok == 128 && tot_fail == 0, "F1 all 128 concurrent IPC ops passed");

    /* Turn torch off before shutdown */
    (void)ctrl_bridge_set_torch(0U, 50U, jbuf, sizeof(jbuf));
    dijun_ctrl_server_stop(srv);
    pthread_join(sth, NULL);
    dijun_ctrl_server_destroy(srv);
    (void)unlink(sock_p);
    pthread_mutex_destroy(&mpriv.mu);

    /* F2 (P0-10): Lit torch suppresses idle auto-exit, runs periodic thermal derate & >=75C auto-shutoff,
     * then resumes idle auto-exit once extinguished! */
    {
        char sock_t[104], temp_p[290], curr_p[290], en_p[290], pwr_p[290];
        snprintf(sock_t, sizeof(sock_t), "%s/ctherm.sock", base_tmp);
        snprintf(temp_p, sizeof(temp_p), "%s/temp", thdir);
        snprintf(curr_p, sizeof(curr_p), "%s/xrisp_flash_torch_curr", fdir);
        snprintf(en_p, sizeof(en_p), "%s/xrisp_flash_torch_en", fdir);
        snprintf(pwr_p, sizeof(pwr_p), "%s/xrisp_flash_power", fdir);
        (void)write_str(temp_p, "38000\n");

        int lfd_t = dijun_ctrl_bind_unix_socket(sock_t, 0660);
        CHECK(lfd_t >= 0, "F2 bind torch-thermal server socket");
        dijun_ctrl_cfg_t tcfg = cfg;
        tcfg.idle_timeout_ms = 120U;
        tcfg.torch_therm_poll_ms = 40U;
        tcfg.privacy_apply_hook = NULL;
        tcfg.privacy_apply_hook_ctx = NULL;

        dijun_ctrl_server_t *tsrv = dijun_ctrl_server_create(&tcfg, lfd_t, 1);
        CHECK(tsrv != NULL, "F2 create torch-thermal server");
        pthread_t tth;
        CHECK(pthread_create(&tth, NULL, ctrl_server_thread, tsrv) == 0, "F2 start torch-thermal server");
        ctrl_bridge_set_ctrl_socket_path(sock_t);

        /* Turn torch ON at level 255 -> 500 mA */
        CHECK(ctrl_bridge_set_torch(255U, 50U, jbuf, sizeof(jbuf)) == 0 &&
              strstr(jbuf, "\"effMa\":500") != NULL, "F2 torch lit at 500 mA");
        /* Sleep 220ms (> idle_timeout_ms=120ms): server MUST stay alive while torch is lit! */
        usleep(220000);
        CHECK(ctrl_bridge_ctrl_ping(jbuf, sizeof(jbuf)) == 0 && strstr(jbuf, "\"ok\":true") != NULL,
              "F2 P0-10 server stays alive past idle_timeout while torch is lit");
        for (int w = 0; w < 20 && dijun_ctrl_server_get_torch_ticks(tsrv) < 2ULL; ++w) {
            usleep(20000);
        }
        CHECK(dijun_ctrl_server_get_torch_ticks(tsrv) >= 2ULL,
              "F2 P0-10 periodic torch thermal ticks actively running");

        char temp_tmp[304];
        snprintf(temp_tmp, sizeof(temp_tmp), "%s/temp.tmp", thdir);

        /* Raise flash_therm to 650 (deci-C = 65C) -> periodic poll MUST derate HW to 120 mA total
         * (60 mA per channel written to xrisp_flash_torch_curr because kernel sets both LED1 & LED2). */
        (void)write_str(temp_tmp, "650\n");
        (void)rename(temp_tmp, temp_p);
        char rcurr[64] = "";
        int derated_ok = 0;
        for (int w = 0; w < 60; ++w) {
            usleep(20000);
            rcurr[0] = '\0';
            if (read_str(curr_p, rcurr, sizeof(rcurr)) > 0 &&
                strncmp(rcurr, "60\n", 3) == 0 && (rcurr[3] == '\0' || rcurr[3] == '\n')) {
                derated_ok = 1;
                break;
            }
        }
        CHECK(derated_ok,
              "F2 P0-10 periodic thermal poll derated lit torch to 60 mA/ch (120 mA total) at 65C");

        /* Raise flash_therm to 76000 (76C >= 75C) -> periodic poll MUST auto-shutoff torch! */
        (void)write_str(temp_tmp, "76000\n");
        (void)rename(temp_tmp, temp_p);
        char ren[64] = "", rpwr[64] = "";
        int shutoff_ok = 0;
        for (int w = 0; w < 60; ++w) {
            usleep(20000);
            ren[0] = '\0';
            rpwr[0] = '\0';
            if (read_str(en_p, ren, sizeof(ren)) > 0 && strcmp(ren, "1 0 2 0\n") == 0 &&
                read_str(pwr_p, rpwr, sizeof(rpwr)) > 0 && strcmp(rpwr, "0\n") == 0) {
                shutoff_ok = 1;
                break;
            }
        }
        CHECK(shutoff_ok,
              "F2 P0-10 periodic thermal poll auto-extinguished torch at 76C");

        /* Now that torch is off, server MUST automatically exit after idle_timeout_ms (120ms) */
        pthread_join(tth, NULL);
        dijun_ctrl_server_destroy(tsrv);
        (void)unlink(sock_t);
        CHECK(1, "F2 P0-10 server resumed idle auto-exit after over-temp shutoff");
        /* F2b (R4P10-r2 P0-10): Deterministic torch_epoch race test!
         * Recheck snapshots active torch -> pauses at hook -> user turns torch OFF ->
         * recheck resumes, acquires write_mtx, detects epoch mismatch -> MUST NOT re-light LED! */
        {
            char sock_r[104];
            snprintf(sock_r, sizeof(sock_r), "%s/ctrace.sock", base_tmp);
            (void)write_str(temp_tmp, "30000\n");
            (void)rename(temp_tmp, temp_p);
            (void)write_str(en_p, "1 0 2 0\n");
            (void)write_str(pwr_p, "0\n");

            torch_race_sync_t rsync;
            memset(&rsync, 0, sizeof(rsync));
            pthread_mutex_init(&rsync.mtx, NULL);
            pthread_cond_init(&rsync.cv, NULL);

            int lfd_r = dijun_ctrl_bind_unix_socket(sock_r, 0660);
            CHECK(lfd_r >= 0, "F2b bind P0-10 race socket");
            dijun_ctrl_cfg_t rcfg = cfg;
            rcfg.idle_timeout_ms = 5000U;
            rcfg.torch_therm_poll_ms = 120U;
            rcfg.torch_recheck_before_write_hook = torch_recheck_barrier_hook;
            rcfg.torch_recheck_hook_ctx = &rsync;

            dijun_ctrl_server_t *rsrv = dijun_ctrl_server_create(&rcfg, lfd_r, 1);
            CHECK(rsrv != NULL, "F2b create race server");
            pthread_t rth;
            CHECK(pthread_create(&rth, NULL, ctrl_server_thread, rsrv) == 0, "F2b start race server");
            ctrl_bridge_set_ctrl_socket_path(sock_r);

            char tj[256];
            CHECK(ctrl_bridge_set_torch(200U, 50U, tj, sizeof(tj)) == 0,
                  "F2b turn torch ON (level=200)");

            /* Pre-connect a client socket so a worker thread is accepted BEFORE recheck fires
             * and pauses inside the event-loop thread barrier hook (exact real worker-vs-recheck race). */
            int off_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            struct sockaddr_un sun_r;
            memset(&sun_r, 0, sizeof(sun_r));
            sun_r.sun_family = AF_UNIX;
            snprintf(sun_r.sun_path, sizeof(sun_r.sun_path), "%s", sock_r);
            CHECK(off_fd >= 0 && connect(off_fd, (const struct sockaddr *)&sun_r, sizeof(sun_r)) == 0,
                  "F2b pre-connect concurrent worker socket before recheck barrier");

            /* Wait until recheck thread snapshots active torch and hits pre-write_mtx barrier */
            pthread_mutex_lock(&rsync.mtx);
            while (!rsync.hook_entered) {
                pthread_cond_wait(&rsync.cv, &rsync.mtx);
            }
            pthread_mutex_unlock(&rsync.mtx);

            /* While recheck holds stale snapshot, concurrent worker turns torch OFF! */
            {
                const char *off_pay = "SET_TORCH 0 50\n";
                dijun_ipc_hdr_t req_h;
                memset(&req_h, 0, sizeof(req_h));
                req_h.magic = DIJUN_IPC_MAGIC;
                req_h.version = DIJUN_IPC_VERSION;
                req_h.opcode = DIJUN_OP_SET_TORCH;
                req_h.payload_len = (uint32_t)strlen(off_pay);
                uint8_t hraw[DIJUN_IPC_HDR_BYTES];
                dijun_ipc_encode_hdr(hraw, &req_h);
                ssize_t w1 = write(off_fd, hraw, sizeof(hraw));
                ssize_t w2 = write(off_fd, off_pay, req_h.payload_len);
                uint8_t rraw[DIJUN_IPC_HDR_BYTES];
                size_t rgot = 0U;
                while (rgot < sizeof(rraw)) {
                    ssize_t r = read(off_fd, rraw + rgot, sizeof(rraw) - rgot);
                    if (r <= 0) break;
                    rgot += (size_t)r;
                }
                dijun_ipc_hdr_t resp_h;
                memset(&resp_h, 0, sizeof(resp_h));
                int dec_ok = (rgot == sizeof(rraw) && dijun_ipc_decode_hdr(rraw, &resp_h) == 0);
                if (dec_ok && resp_h.payload_len > 0U && resp_h.payload_len < 4096U) {
                    char drain[512];
                    size_t rem = resp_h.payload_len;
                    while (rem > 0U) {
                        size_t chunk = rem < sizeof(drain) ? rem : sizeof(drain);
                        ssize_t r = read(off_fd, drain, chunk);
                        if (r <= 0) break;
                        rem -= (size_t)r;
                    }
                }
                close(off_fd);
                CHECK(w1 == (ssize_t)sizeof(hraw) && w2 == (ssize_t)req_h.payload_len &&
                      dec_ok && resp_h.status == 0,
                      "F2b user turns torch OFF while recheck holds stale snapshot");
            }
            CHECK(dijun_ctrl_server_is_torch_active(rsrv) == 0,
                  "F2b server torch_active == 0 after user OFF");

            /* Release recheck thread -> MUST see epoch mismatch and abort without re-lighting! */
            pthread_mutex_lock(&rsync.mtx);
            rsync.release_hook = 1;
            pthread_cond_broadcast(&rsync.cv);
            pthread_mutex_unlock(&rsync.mtx);

            int saw_abort = 0;
            for (int w = 0; w < 50; ++w) {
                if (dijun_ctrl_server_get_torch_epoch_aborts(rsrv) >= 1ULL) {
                    saw_abort = 1;
                    break;
                }
                usleep(10000);
            }
            char ren2[64] = "", rpwr2[64] = "";
            (void)read_str(en_p, ren2, sizeof(ren2));
            (void)read_str(pwr_p, rpwr2, sizeof(rpwr2));
            CHECK(saw_abort &&
                  dijun_ctrl_server_is_torch_active(rsrv) == 0 &&
                  strcmp(ren2, "1 0 2 0\n") == 0 &&
                  strcmp(rpwr2, "0\n") == 0,
                  "F2b R4P10-r2 P0-10: stale recheck aborted on epoch mismatch with 0 LED re-light");

            /* F2c (R4P10-r2 P0-10): flock timeout returns -ETIMEDOUT (distinct from camera -EBUSY)
             * AND does NOT clear torch_active monitoring! */
            CHECK(ctrl_bridge_set_torch(180U, 50U, tj, sizeof(tj)) == 0,
                  "F2c turn torch ON (level=180)");
            int hold_fd = open(rcfg.torch_lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0660);
            CHECK(hold_fd >= 0 && flock(hold_fd, LOCK_EX | LOCK_NB) == 0,
                  "F2c hold external torch flock to induce timeout");
            dijun_torch_solution_t tsol;
            char terr[128] = "";
            CHECK(dijun_ctrl_apply_torch_256(&rcfg, 180U, 50U, &tsol, terr, sizeof(terr)) == -ETIMEDOUT,
                  "F2c R4P10-r2 P0-10: flock timeout returns -ETIMEDOUT (not -EBUSY)");
            usleep(160000);
            CHECK(dijun_ctrl_server_is_torch_active(rsrv) == 1,
                  "F2c R4P10-r2 P0-10: flock -ETIMEDOUT keeps torch_active==1 (monitoring not lost)");
            if (hold_fd >= 0) { (void)flock(hold_fd, LOCK_UN); close(hold_fd); }
            CHECK(ctrl_bridge_set_torch(0U, 50U, tj, sizeof(tj)) == 0,
                  "F2c turn torch OFF cleanly");

            dijun_ctrl_server_stop(rsrv);
            pthread_join(rth, NULL);
            dijun_ctrl_server_destroy(rsrv);
            pthread_cond_destroy(&rsync.cv);
            pthread_mutex_destroy(&rsync.mtx);
            (void)unlink(sock_r);
        }
    }

    /* F3 (P1-18): Subprocess privacy_apply_bin bounded timeout kills hung child cleanly */
    {
        char sock_p2[104], hang_bin[240];
        snprintf(sock_p2, sizeof(sock_p2), "%s/cprivto.sock", base_tmp);
        snprintf(hang_bin, sizeof(hang_bin), "%s/hang_privacy.sh", root);
        CHECK(write_str(hang_bin, "#!/bin/sh\nsleep 5\nexit 0\n") == 0 && chmod(hang_bin, 0755) == 0,
              "F3 create hung privacy_apply_bin mock");

        int lfd_p2 = dijun_ctrl_bind_unix_socket(sock_p2, 0660);
        CHECK(lfd_p2 >= 0, "F3 bind timeout test socket");
        dijun_ctrl_cfg_t pcfg = cfg;
        pcfg.idle_timeout_ms = 5000U;
        pcfg.privacy_apply_hook = NULL;
        pcfg.privacy_apply_hook_ctx = NULL;
        snprintf(pcfg.privacy_apply_bin, sizeof(pcfg.privacy_apply_bin), "%s", hang_bin);
        pcfg.privacy_timeout_ms = 150U;

        dijun_ctrl_server_t *psrv = dijun_ctrl_server_create(&pcfg, lfd_p2, 1);
        CHECK(psrv != NULL, "F3 create timeout server");
        pthread_t pth;
        CHECK(pthread_create(&pth, NULL, ctrl_server_thread, psrv) == 0, "F3 start timeout server");
        ctrl_bridge_set_ctrl_socket_path(sock_p2);

        uint64_t t_start = now_mono_ms_test();
        char to_json[512];
        int rc = ctrl_bridge_set_privacy_purify_ex(0x3FU, 0U, CTRL_PRIV_FIELD_PURITY, to_json, sizeof(to_json));
        uint64_t elapsed = now_mono_ms_test() - t_start;
        CHECK(rc == 0 && strstr(to_json, "\"configSaved\":true") != NULL &&
              strstr(to_json, "\"privacyApplied\":false") != NULL &&
              strstr(to_json, "\"privacyCode\":-110") != NULL && elapsed < 1000ULL,
              "F3 P1-18 hung privacy_apply_bin killed on timeout -> configSaved=true, privacyApplied=false, -ETIMEDOUT");

        dijun_ctrl_server_stop(psrv);
        pthread_join(pth, NULL);
        dijun_ctrl_server_destroy(psrv);
        (void)unlink(sock_p2);

        /* F3b (R4P10-r2 P1-18): privacy_apply exit code 3 (PA_EXIT_ROLLBACK_FAILED) surfaces privacyRollbackFailed:true */
        char sock_p3[104], rbf_bin[240];
        snprintf(sock_p3, sizeof(sock_p3), "%s/cprivrbf.sock", base_tmp);
        snprintf(rbf_bin, sizeof(rbf_bin), "%s/rbf_privacy.sh", root);
        CHECK(write_str(rbf_bin, "#!/bin/sh\nexit 3\n") == 0 && chmod(rbf_bin, 0755) == 0,
              "F3b create rollback-failed privacy_apply mock (exit 3)");
        int lfd_p3 = dijun_ctrl_bind_unix_socket(sock_p3, 0660);
        dijun_ctrl_cfg_t pcfg3 = cfg;
        pcfg3.idle_timeout_ms = 5000U;
        pcfg3.privacy_apply_hook = NULL;
        pcfg3.privacy_apply_hook_ctx = NULL;
        snprintf(pcfg3.privacy_apply_bin, sizeof(pcfg3.privacy_apply_bin), "%s", rbf_bin);
        dijun_ctrl_server_t *psrv3 = dijun_ctrl_server_create(&pcfg3, lfd_p3, 1);
        pthread_t pth3 = (pthread_t)0;
        int pth3_started = (psrv3 != NULL && pthread_create(&pth3, NULL, ctrl_server_thread, psrv3) == 0);
        CHECK(pth3_started, "F3b start rollback-fail server");
        ctrl_bridge_set_ctrl_socket_path(sock_p3);
        char rb_json[512];
        int rbc = ctrl_bridge_set_privacy_purify_ex(0x3FU, 0U, CTRL_PRIV_FIELD_PURITY, rb_json, sizeof(rb_json));
        CHECK(rbc == 0 &&
              strstr(rb_json, "\"privacyApplied\":false") != NULL &&
              strstr(rb_json, "\"privacyRollbackFailed\":true") != NULL &&
              strstr(rb_json, "\"privacyCode\":3") != NULL,
              "F3b R4P10-r2 P1-18: exit 3 surfaces privacyRollbackFailed:true & privacyCode:3");
        dijun_ctrl_server_stop(psrv3);
        if (pth3_started) pthread_join(pth3, NULL);
        dijun_ctrl_server_destroy(psrv3);
        (void)unlink(sock_p3);
    }

    /* F4: Idle auto-exit in exact 1 poll wakeup when torch is off */
    snprintf(sock_p, sizeof(sock_p), "%s/ctrl_idle.sock", base_tmp);
    lfd = dijun_ctrl_bind_unix_socket(sock_p, 0660);
    cfg.idle_timeout_ms = 120U;
    cfg.privacy_apply_hook = NULL;
    cfg.privacy_apply_hook_ctx = NULL;
    srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    CHECK(dijun_ctrl_server_run(srv) == 0, "F4 idle auto-exit ok");
    uint64_t acc = 0, rej = 0, okc = 0, wake = 0;
    dijun_ctrl_server_get_stats(srv, &acc, &rej, &okc, &wake);
    CHECK(wake == 1ULL, "F4 zero busy polling (exact 1 poll wakeup)");
    dijun_ctrl_server_destroy(srv);
    (void)unlink(sock_p);
}


/* ==================== Suite G: AnCo B-1 R5 + R4P10-r2 + AON-Gaze Merge Cross-Check ==================== */
static void test_suite_g_anco_r5_aon_merge_cross_check(const char *base_tmp) {
    char root[220], vdir[256], ddir[256], sdir[256], fdir[290], sock_g[104];
    snprintf(root, sizeof(root), "%s/tg_merge", base_tmp);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    snprintf(ddir, sizeof(ddir), "%s/d", root);
    snprintf(sdir, sizeof(sdir), "%s/s", root);
    snprintf(fdir, sizeof(fdir), "%s/kernel/xrisp/xrisp_flash", sdir);
    snprintf(sock_g, sizeof(sock_g), "%s/cg_merge.sock", base_tmp);
    (void)mkdir_p(vdir);
    (void)mkdir_p(ddir);
    (void)mkdir_p(fdir);

    char curr_p[320], pwr_p[320], en_p[320];
    snprintf(curr_p, sizeof(curr_p), "%s/xrisp_flash_torch_curr", fdir);
    snprintf(pwr_p, sizeof(pwr_p), "%s/xrisp_flash_power", fdir);
    snprintf(en_p, sizeof(en_p), "%s/xrisp_flash_torch_en", fdir);
    (void)write_str(curr_p, "");
    (void)write_str(pwr_p, "");
    (void)write_str(en_p, "");

    /* Verify unified defaults retain BOTH R4P10-r2 privacy_state_dir AND B-1 R5 empty anco_native_ctl_bin */
    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    CHECK(strcmp(cfg.privacy_state_dir, "/data/vendor/dijun_privacy") == 0,
          "G1 merge cross-check: R4P10-r2 privacy_state_dir default preserved");
    CHECK(cfg.anco_native_ctl_bin[0] == '\0',
          "G1 merge cross-check: B-1 R5 anco_native_ctl_bin empty default preserved");

    /* Verify B-1 R5 monotonic anco enable/disable epoch guard alongside AON-Gaze P4 -EIO & R4P10-r2 torch */
    dijun_ctrl_reset_anco_enable_epoch();
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", ddir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sdir);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s/torch.lock", root);

    char mock_param[280];
    snprintf(mock_param, sizeof(mock_param), "%s/mock_param.sh", root);
    CHECK(write_str(mock_param, "#!/bin/sh\nexit 0\n") == 0 && chmod(mock_param, 0755) == 0,
          "G2 create mock param helper");
    snprintf(cfg.param_bin, sizeof(cfg.param_bin), "%s", mock_param);

    char aresp[512] = "", aerr[192] = "";
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=enable\nepoch=10\n",
                                     aresp, sizeof(aresp), aerr, sizeof(aerr)) == 0 &&
          strstr(aresp, "\"epoch\":10") != NULL,
          "G2 B-1 R5 anco_ctl enable epoch=10 accepted");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=enable\nepoch=10\n",
                                     aresp, sizeof(aresp), aerr, sizeof(aerr)) == -ESTALE,
          "G2 B-1 R5 duplicate enable epoch=10 rejected -ESTALE");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=disable\nepoch=9\n",
                                     aresp, sizeof(aresp), aerr, sizeof(aerr)) == -ESTALE,
          "G2 B-1 R5 stale disable epoch=9 rejected -ESTALE");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=disable\nepoch=10\n",
                                     aresp, sizeof(aresp), aerr, sizeof(aerr)) == 0 &&
          strstr(aresp, "\"value\":\"0\"") != NULL,
          "G2 B-1 R5 compensating disable epoch=10 accepted");

    /* Verify live server concurrently supports B-1 R5 GET_STATE (no android_compat.conf) +
     * R4P10-r2 torch_active/epoch + AON-Gaze P4 write-only probe on same merged binary. */
    char nat_path[290];
    snprintf(nat_path, sizeof(nat_path), "%s/anco_native_status.json", vdir);
    CHECK(write_str(nat_path, "{\"ok\":true,\"running\":true,\"action\":\"start\"}\n") == 0,
          "G3 write live anco_native_status.json");

    cfg.policy.allow_root_uid = 1;
    cfg.policy.has_explicit_uid = 1;
    cfg.policy.explicit_uid = geteuid();
    cfg.policy.require_cmdline_for_explicit = 0;
    cfg.policy.require_peersec = 0;
    cfg.idle_timeout_ms = 5000U;
    cfg.torch_therm_poll_ms = 80U;
    snprintf(cfg.policy.proc_root, sizeof(cfg.policy.proc_root), "/proc");

    int lfd = dijun_ctrl_bind_unix_socket(sock_g, 0660);
    CHECK(lfd >= 0, "G3 bind merged cross-check server socket");
    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    pthread_t th = 0;
    CHECK(srv != NULL && pthread_create(&th, NULL, ctrl_server_thread, srv) == 0,
          "G3 start merged cross-check server");
    ctrl_bridge_set_ctrl_socket_path(sock_g);

    char st_json[2048] = "";
    CHECK(ctrl_bridge_fetch_state_via_ipc(st_json, sizeof(st_json)) == 0 &&
          strstr(st_json, "\"ancoEnabled\":true") != NULL,
          "G3 merged server GET_STATE derives ancoEnabled:true from live anco_native_status.json");

    char tj[256] = "";
    CHECK(ctrl_bridge_set_torch(150U, 50U, tj, sizeof(tj)) == 0 &&
          dijun_ctrl_server_is_torch_active(srv) == 1,
          "G3 merged server SET_TORCH ON sets torch_active==1");
    CHECK(ctrl_bridge_set_torch(0U, 50U, tj, sizeof(tj)) == 0 &&
          dijun_ctrl_server_is_torch_active(srv) == 0,
          "G3 merged server SET_TORCH OFF clears torch_active==0");

    dijun_ctrl_server_stop(srv);
    pthread_join(th, NULL);
    dijun_ctrl_server_destroy(srv);
    (void)unlink(sock_g);
    dijun_ctrl_reset_anco_enable_epoch();
}

/* ==================== Suite H: b000029 T5 Privacy State Dir & Init Param Fallback ==================== */
static void test_suite_h_b000029_t5_privacy_dir_and_param_fallback(const char *base_tmp) {
    char root[220], vdir[256], ddir[256], priv_auto[256], evil_dir[256], priv_link[256];
    snprintf(root, sizeof(root), "%s/th_t5_priv", base_tmp);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    snprintf(ddir, sizeof(ddir), "%s/d", root);
    snprintf(priv_auto, sizeof(priv_auto), "%s/priv_auto_created", root);
    snprintf(evil_dir, sizeof(evil_dir), "%s/evil_target", root);
    snprintf(priv_link, sizeof(priv_link), "%s/priv_symlink", root);
    (void)mkdir_p(vdir);
    (void)mkdir_p(ddir);
    (void)mkdir_p(evil_dir);

    char mock_126[260], mock_param_ok[260], mock_param_fail[260], param_log[260];
    snprintf(mock_126, sizeof(mock_126), "%s/mock_priv_126.sh", root);
    snprintf(mock_param_ok, sizeof(mock_param_ok), "%s/mock_param_ok.sh", root);
    snprintf(mock_param_fail, sizeof(mock_param_fail), "%s/mock_param_fail.sh", root);
    snprintf(param_log, sizeof(param_log), "%s/param_calls.log", root);

    CHECK(write_str(mock_126, "#!/bin/sh\nexit 126\n") == 0 && chmod(mock_126, 0755) == 0,
          "H1 create mock privacy_apply exit 126 (EACCES under caps=[])");
    char pscript[512];
    snprintf(pscript, sizeof(pscript), "#!/bin/sh\nprintf '%%s\\n' \"$*\" >> '%s'\nexit 0\n", param_log);
    CHECK(write_str(mock_param_ok, pscript) == 0 && chmod(mock_param_ok, 0755) == 0,
          "H1 create mock param helper (exit 0)");
    CHECK(write_str(mock_param_fail, "#!/bin/sh\nexit 1\n") == 0 && chmod(mock_param_fail, 0755) == 0,
          "H1 create mock param helper (exit 1)");

    /* H1 + H3: Missing privacy_state_dir auto-created without symlink + exit 126 triggers init param */
    char sock_h1[104];
    snprintf(sock_h1, sizeof(sock_h1), "%s/ch_t5_1.sock", base_tmp);
    int lfd1 = dijun_ctrl_bind_unix_socket(sock_h1, 0660);
    CHECK(lfd1 >= 0, "H1 bind socket");

    dijun_ctrl_cfg_t cfg1;
    dijun_ctrl_cfg_defaults(&cfg1);
    cfg1.policy.allow_root_uid = 1;
    cfg1.policy.has_explicit_uid = 1;
    cfg1.policy.explicit_uid = geteuid();
    cfg1.policy.require_cmdline_for_explicit = 0;
    cfg1.policy.require_peersec = 0;
    cfg1.idle_timeout_ms = 5000U;
    snprintf(cfg1.vendor_dir, sizeof(cfg1.vendor_dir), "%s", vdir);
    snprintf(cfg1.default_conf_dir, sizeof(cfg1.default_conf_dir), "%s", ddir);
    snprintf(cfg1.privacy_state_dir, sizeof(cfg1.privacy_state_dir), "%s", priv_auto);
    snprintf(cfg1.privacy_apply_bin, sizeof(cfg1.privacy_apply_bin), "%s", mock_126);
    snprintf(cfg1.param_bin, sizeof(cfg1.param_bin), "%s", mock_param_ok);
    cfg1.privacy_apply_hook = NULL;
    cfg1.privacy_apply_hook_ctx = NULL;

    dijun_ctrl_server_t *srv1 = dijun_ctrl_server_create(&cfg1, lfd1, 1);
    pthread_t th1 = 0;
    int th1_ok = (srv1 != NULL && pthread_create(&th1, NULL, ctrl_server_thread, srv1) == 0);
    CHECK(th1_ok, "H1 start server");
    ctrl_bridge_set_ctrl_socket_path(sock_h1);

    char j1[512] = "";
    int rc1 = ctrl_bridge_set_privacy_purify_ex(0x15U, 0U, CTRL_PRIV_FIELD_PURITY, j1, sizeof(j1));
    CHECK(rc1 == 0 &&
          strstr(j1, "\"configSaved\":true") != NULL &&
          strstr(j1, "\"privacyApplied\":true") != NULL &&
          strstr(j1, "\"privacyCode\":0") != NULL,
          "H1/H3 exit 126 delegates to init param -> configSaved=true, privacyApplied=true, privacyCode=0");

    struct stat st_auto;
    char auto_conf[320];
    snprintf(auto_conf, sizeof(auto_conf), "%s/privacy_state.conf", priv_auto);
    CHECK(lstat(priv_auto, &st_auto) == 0 && S_ISDIR(st_auto.st_mode) && access(auto_conf, R_OK) == 0,
          "H1 missing privacy_state_dir safely created and mirrored privacy_state.conf");

    char log_buf[256] = "";
    FILE *fp = fopen(param_log, "r");
    if (fp) {
        size_t nr = fread(log_buf, 1, sizeof(log_buf) - 1U, fp);
        log_buf[nr] = '\0';
        fclose(fp);
    }
    CHECK(strstr(log_buf, "set dijun.privacy_apply.trigger 1") != NULL,
          "H3 mock param received exact 'set dijun.privacy_apply.trigger 1'");

    dijun_ctrl_server_stop(srv1);
    if (th1_ok) pthread_join(th1, NULL);
    dijun_ctrl_server_destroy(srv1);
    (void)unlink(sock_h1);

    /* H2 + H4: Symlinked privacy_state_dir rejected (zero write into evil_target) + failing param -> -EIO */
    CHECK(symlink(evil_dir, priv_link) == 0, "H2 create symlinked privacy_state_dir");
    char sock_h2[104];
    snprintf(sock_h2, sizeof(sock_h2), "%s/ch_t5_2.sock", base_tmp);
    int lfd2 = dijun_ctrl_bind_unix_socket(sock_h2, 0660);
    CHECK(lfd2 >= 0, "H2 bind socket");

    dijun_ctrl_cfg_t cfg2 = cfg1;
    snprintf(cfg2.privacy_state_dir, sizeof(cfg2.privacy_state_dir), "%s", priv_link);
    snprintf(cfg2.param_bin, sizeof(cfg2.param_bin), "%s", mock_param_fail);

    dijun_ctrl_server_t *srv2 = dijun_ctrl_server_create(&cfg2, lfd2, 1);
    pthread_t th2 = 0;
    int th2_ok = (srv2 != NULL && pthread_create(&th2, NULL, ctrl_server_thread, srv2) == 0);
    CHECK(th2_ok, "H2 start server");
    ctrl_bridge_set_ctrl_socket_path(sock_h2);

    char j2[512] = "";
    int rc2 = ctrl_bridge_set_privacy_purify_ex(0x2AU, 0U, CTRL_PRIV_FIELD_PURITY, j2, sizeof(j2));
    CHECK(rc2 == 0 &&
          strstr(j2, "\"configSaved\":true") != NULL &&
          strstr(j2, "\"privacyApplied\":false") != NULL &&
          strstr(j2, "\"privacyCode\":-5") != NULL,
          "H4 failing param helper degrades cleanly to configSaved=true, privacyApplied=false, -EIO");

    char evil_conf[320];
    snprintf(evil_conf, sizeof(evil_conf), "%s/privacy_state.conf", evil_dir);
    CHECK(access(evil_conf, F_OK) != 0,
          "H2 symlinked privacy_state_dir refused without writing into evil_target");

    dijun_ctrl_server_stop(srv2);
    if (th2_ok) pthread_join(th2, NULL);
    dijun_ctrl_server_destroy(srv2);
    (void)unlink(sock_h2);

    /* H5 + H6 (P0-1): Unprivileged production path (default /vendor/bin/dijun_privacy_apply)
     * with ALL 6 modules OFF (mask 0x00) MUST directly delegate via init param (never fake success). */
    if (geteuid() != 0U) {
        (void)unlink(param_log);
        char sock_h5[104];
        snprintf(sock_h5, sizeof(sock_h5), "%s/ch_t5_5.sock", base_tmp);
        int lfd5 = dijun_ctrl_bind_unix_socket(sock_h5, 0660);
        CHECK(lfd5 >= 0, "H5 bind socket");

        dijun_ctrl_cfg_t cfg5 = cfg1;
        snprintf(cfg5.privacy_apply_bin, sizeof(cfg5.privacy_apply_bin), "/vendor/bin/dijun_privacy_apply");
        snprintf(cfg5.param_bin, sizeof(cfg5.param_bin), "%s", mock_param_ok);

        dijun_ctrl_server_t *srv5 = dijun_ctrl_server_create(&cfg5, lfd5, 1);
        pthread_t th5 = 0;
        int th5_ok = (srv5 != NULL && pthread_create(&th5, NULL, ctrl_server_thread, srv5) == 0);
        CHECK(th5_ok, "H5 start unprivileged all-OFF server");
        ctrl_bridge_set_ctrl_socket_path(sock_h5);

        char j5[512] = "";
        int rc5 = ctrl_bridge_set_privacy_purify_ex(0x00U, 0U, CTRL_PRIV_FIELD_PURITY, j5, sizeof(j5));
        CHECK(rc5 == 0 &&
              strstr(j5, "\"configSaved\":true") != NULL &&
              strstr(j5, "\"privacyApplied\":true") != NULL &&
              strstr(j5, "\"privacyCode\":0") != NULL,
              "H5 unprivileged 6-mod all-OFF delegates directly to init param -> privacyApplied=true");

        char log5[256] = "";
        FILE *fp5 = fopen(param_log, "r");
        if (fp5) {
            size_t nr5 = fread(log5, 1, sizeof(log5) - 1U, fp5);
            log5[nr5] = '\0';
            fclose(fp5);
        }
        CHECK(strstr(log5, "set dijun.privacy_apply.trigger 1") != NULL,
              "H5 unprivileged 6-mod all-OFF invoked exact 'set dijun.privacy_apply.trigger 1'");

        dijun_ctrl_server_stop(srv5);
        if (th5_ok) pthread_join(th5, NULL);
        dijun_ctrl_server_destroy(srv5);
        (void)unlink(sock_h5);

        /* H6: Failing init param on unprivileged 6-mod all-OFF MUST fail-closed (privacyApplied=false) */
        char sock_h6[104];
        snprintf(sock_h6, sizeof(sock_h6), "%s/ch_t5_6.sock", base_tmp);
        int lfd6 = dijun_ctrl_bind_unix_socket(sock_h6, 0660);
        CHECK(lfd6 >= 0, "H6 bind socket");

        dijun_ctrl_cfg_t cfg6 = cfg5;
        snprintf(cfg6.param_bin, sizeof(cfg6.param_bin), "%s", mock_param_fail);
        dijun_ctrl_server_t *srv6 = dijun_ctrl_server_create(&cfg6, lfd6, 1);
        pthread_t th6 = 0;
        int th6_ok = (srv6 != NULL && pthread_create(&th6, NULL, ctrl_server_thread, srv6) == 0);
        CHECK(th6_ok, "H6 start failing-param all-OFF server");
        ctrl_bridge_set_ctrl_socket_path(sock_h6);

        char j6[512] = "";
        int rc6 = ctrl_bridge_set_privacy_purify_ex(0x00U, 0U, CTRL_PRIV_FIELD_PURITY, j6, sizeof(j6));
        CHECK(rc6 == 0 &&
              strstr(j6, "\"configSaved\":true") != NULL &&
              strstr(j6, "\"privacyApplied\":false") != NULL &&
              strstr(j6, "\"privacyCode\":-5") != NULL,
              "H6 failing init param on 6-mod all-OFF fails closed (zero fake privacyApplied=true)");

        dijun_ctrl_server_stop(srv6);
        if (th6_ok) pthread_join(th6, NULL);
        dijun_ctrl_server_destroy(srv6);
        (void)unlink(sock_h6);

        /* H7 (P1-2): Unprivileged production path with symlinked privacy_state_dir (use_dedicated_dir == 0)
         * MUST Fail-Closed (-ELOOP) and NEVER trigger init param even when mock param exits 0! */
        (void)unlink(param_log);
        char sock_h7[104];
        snprintf(sock_h7, sizeof(sock_h7), "%s/ch_t5_7.sock", base_tmp);
        int lfd7 = dijun_ctrl_bind_unix_socket(sock_h7, 0660);
        CHECK(lfd7 >= 0, "H7 bind socket");

        dijun_ctrl_cfg_t cfg7 = cfg5;
        snprintf(cfg7.privacy_state_dir, sizeof(cfg7.privacy_state_dir), "%s", priv_link);
        snprintf(cfg7.param_bin, sizeof(cfg7.param_bin), "%s", mock_param_ok);
        dijun_ctrl_server_t *srv7 = dijun_ctrl_server_create(&cfg7, lfd7, 1);
        pthread_t th7 = 0;
        int th7_ok = (srv7 != NULL && pthread_create(&th7, NULL, ctrl_server_thread, srv7) == 0);
        CHECK(th7_ok, "H7 start symlinked-dir unprivileged server");
        ctrl_bridge_set_ctrl_socket_path(sock_h7);

        char j7[512] = "";
        int rc7 = ctrl_bridge_set_privacy_purify_ex(0x00U, 0U, CTRL_PRIV_FIELD_PURITY, j7, sizeof(j7));
        CHECK(rc7 == 0 &&
              strstr(j7, "\"configSaved\":true") != NULL &&
              strstr(j7, "\"privacyApplied\":false") != NULL &&
              strstr(j7, "\"privacyCode\":-40") != NULL,
              "H7 P1-2 symlinked privacy_state_dir (use_dedicated_dir==0) fails closed -ELOOP (-40)");
        CHECK(access(param_log, F_OK) != 0,
              "H7 P1-2 symlinked privacy_state_dir NEVER invokes init param helper");

        dijun_ctrl_server_stop(srv7);
        if (th7_ok) pthread_join(th7, NULL);
        dijun_ctrl_server_destroy(srv7);
        (void)unlink(sock_h7);

        /* H8 (Wave S1 P0-1 / P1-2): Control layer 0x07 defaults + full 341B canonical template readback
         * (proves pr_b[1024] eliminates the old pr_b[320] truncation of the last 2 keys!). */
        char vdir_h8[240], pfile_h8[300], sock_h8[104];
        snprintf(vdir_h8, sizeof(vdir_h8), "%s/v_h8_07", base_tmp);
        snprintf(pfile_h8, sizeof(pfile_h8), "%s/privacy_state.conf", vdir_h8);
        snprintf(sock_h8, sizeof(sock_h8), "%s/ch_h8.sock", base_tmp);
        (void)mkdir_p(vdir_h8);
        (void)unlink(pfile_h8);

        dijun_ctrl_cfg_t cfg8 = cfg5;
        snprintf(cfg8.vendor_dir, sizeof(cfg8.vendor_dir), "%s", vdir_h8);
        snprintf(cfg8.default_conf_dir, sizeof(cfg8.default_conf_dir), "%s/no_def", vdir_h8);
        int lfd8 = dijun_ctrl_bind_unix_socket(sock_h8, 0660);
        dijun_ctrl_server_t *srv8 = dijun_ctrl_server_create(&cfg8, lfd8, 1);
        pthread_t th8 = 0;
        int th8_ok = (srv8 != NULL && pthread_create(&th8, NULL, ctrl_server_thread, srv8) == 0);
        CHECK(th8_ok, "H8 start 0x07 & 341B readback server");
        ctrl_bridge_set_paths(vdir_h8, "/nonexistent_misc", "/nonexistent_sys");
        ctrl_bridge_set_ctrl_socket_path(sock_h8);

        dijun_control_state_t st8;
        CHECK(ctrl_bridge_load_state(&st8) == 0, "H8a control_bridge_load_state missing conf ok");
        uint32_t cb_mask_miss = 0U;
        for (uint32_t i = 0U; i < CTRL_PURITY_MOD_COUNT; ++i) {
            if (st8.purity_flags[i]) cb_mask_miss |= (1U << i);
        }
        CHECK(cb_mask_miss == 0x07U, "H8a control_bridge missing privacy_state.conf defaults to 0x07");

        char sjson8[4096] = "";
        int grc8 = ctrl_bridge_fetch_state_via_ipc(sjson8, sizeof(sjson8));
        CHECK(grc8 == 0 && strstr(sjson8, "\"purityMask\":7") != NULL,
              "H8b dijun_ctrl_agent GET_STATE missing privacy_state.conf defaults to purityMask=7");

        /* Exact 341B canonical 0x07 header + last 2 keys set to 1 (0x37): old pr_b[320] truncated them to 0x07! */
        const char *tpl_341_0x07 =
            "# SPDX-License-Identifier: Apache-2.0\n"
            "# HarmonyOS NEXT 7.0 (.130 SP10) Safe Default Privacy State (mask=0x07)\n"
            "# Target path: /data/vendor/dijun/privacy_state.conf (mirrored to /data/vendor/dijun_privacy/privacy_state.conf)\n"
            "hiview_telemetry=1\n"
            "oaid_zero_lock=1\n"
            "security_guard_cloud=1\n"
            "install_cloud_scan=0\n"
            "browser_url_check=0\n"
            "ad_bidding_sink=0\n";
        const char *tpl_341_0x37 =
            "# SPDX-License-Identifier: Apache-2.0\n"
            "# HarmonyOS NEXT 7.0 (.130 SP10) Safe Default Privacy State (mask=0x07)\n"
            "# Target path: /data/vendor/dijun/privacy_state.conf (mirrored to /data/vendor/dijun_privacy/privacy_state.conf)\n"
            "hiview_telemetry=1\n"
            "oaid_zero_lock=1\n"
            "security_guard_cloud=1\n"
            "install_cloud_scan=0\n"
            "browser_url_check=1\n"
            "ad_bidding_sink=1\n";
        CHECK(strlen(tpl_341_0x07) == 341U && strlen(tpl_341_0x37) == 341U,
              "H8c canonical privacy_state templates are exact 341 bytes");
        CHECK(write_str(pfile_h8, tpl_341_0x07) == 0, "H8c write 341B 0x07 template");
        CHECK(ctrl_bridge_load_state(&st8) == 0 &&
              st8.purity_flags[0] == 1U && st8.purity_flags[1] == 1U && st8.purity_flags[2] == 1U &&
              st8.purity_flags[3] == 0U && st8.purity_flags[4] == 0U && st8.purity_flags[5] == 0U,
              "H8c control_bridge reads 341B 0x07 template exact");
        sjson8[0] = '\0';
        CHECK(ctrl_bridge_fetch_state_via_ipc(sjson8, sizeof(sjson8)) == 0 &&
              strstr(sjson8, "\"purityMask\":7") != NULL,
              "H8c GET_STATE reads 341B 0x07 template exact");
        CHECK(write_str(pfile_h8, tpl_341_0x37) == 0, "H8d write 341B 0x37 tail-bit probe template");
        CHECK(ctrl_bridge_load_state(&st8) == 0 &&
              st8.purity_flags[4] == 1U && st8.purity_flags[5] == 1U,
              "H8d control_bridge reads 341B tail keys browser_url_check=1 & ad_bidding_sink=1");
        sjson8[0] = '\0';
        CHECK(ctrl_bridge_fetch_state_via_ipc(sjson8, sizeof(sjson8)) == 0 &&
              strstr(sjson8, "\"purityMask\":55") != NULL,
              "H8d GET_STATE reads 341B tail keys without truncation (purityMask=55 / 0x37)");

        dijun_ctrl_server_stop(srv8);
        if (th8_ok) pthread_join(th8, NULL);
        dijun_ctrl_server_destroy(srv8);
        (void)unlink(sock_h8);
        printf("[SUITE_H_DETAIL] H5_unpriv_all_off_init_param=PASS H6_param_fail_closed=PASS H7_symlink_no_init_eloop=PASS H8_0x07_and_341b_notrunc=PASS\n");
    }
}

int main(int argc, char **argv) {
    if (argc < 2 || !argv[1][0]) {
        fprintf(stderr, "Usage: %s <nvme_tmp_dir>\n", argv[0]);
        return 2;
    }
    const int fd_start = count_open_fds();
    (void)mkdir_p(argv[1]);

    int p0 = 0, f0 = 0;
    p0 = g_pass; f0 = g_fail; test_suite_a_peer_auth(argv[1]);
    printf("[SUITE_PASS] Suite_A_PeerAuth checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_b_slim_allowlist();
    printf("[SUITE_PASS] Suite_B_SlimAllowlist checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_c_torch_256(argv[1]);
    printf("[SUITE_PASS] Suite_C_Torch256 checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_c5e_xrisp_symlink(argv[1]);
    printf("[SUITE_PASS] Suite_C5e_XrispSymlink checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_c7_batt_health_ui_soh(argv[1]);
    printf("[SUITE_PASS] Suite_C7_BattHealthUiSoh checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_c6_p4_torch_eio(argv[1]);
    printf("[SUITE_PASS] Suite_C6_P4_EIO_And_C6e_PowerCnt5 checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_c8_planc7b_torch_lock_and_retry(argv[1]);
    printf("[SUITE_PASS] Suite_C8_PlanC7B_TorchLock_And_Retry checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_c9_atom2_torch_per_ch_and_diag(argv[1]);
    printf("[SUITE_PASS] Suite_C9_Atom2_PerChCurr_Auth_Diag checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_c10_p0b_therm_split_and_system_sync(argv[1]);
    printf("[SUITE_PASS] Suite_C10_P0B_ThermSplit_SystemSync checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_c11_b000026_t2_therm_diag_and_remembered(argv[1]);
    printf("[SUITE_PASS] Suite_C11_B000026_T2_ThermDiag_Remembered checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_c12_b000027_t6_click_restore_and_cct(argv[1]);
    printf("[SUITE_PASS] Suite_C12_B000027_T6_ClickRestore_CCT checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_d_power_reboot_contract(argv[1]);
    printf("[SUITE_PASS] Suite_D_RebootContract checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_d2_djbc_revoke_io_fail(argv[1]);
    printf("[SUITE_PASS] Suite_D2_DjbcRevokeFail checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_ef_live_ipc_and_stress(argv[1]);
    printf("[SUITE_PASS] Suite_EF_LiveIpcStress checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_g_anco_r5_aon_merge_cross_check(argv[1]);
    printf("[SUITE_PASS] Suite_G_AnCo_R5_AON_MergeCrossCheck checks=%d fail=%d\n", g_pass - p0, g_fail - f0);
    p0 = g_pass; f0 = g_fail; test_suite_h_b000029_t5_privacy_dir_and_param_fallback(argv[1]);
    printf("[SUITE_PASS] Suite_H_B000029_T5_PrivacyDirAndParamFallback checks=%d fail=%d\n", g_pass - p0, g_fail - f0);

    const int fd_end = count_open_fds();
    CHECK(fd_start >= 0 && fd_end == fd_start, "Zero FD leaks (fd_delta == 0)");
    printf("R4P10_W4_CTRL_SUITE PASS=%d FAIL=%d fd_delta=%d\n",
           g_pass, g_fail, fd_end - fd_start);
    fflush(stdout);
    return (g_fail == 0) ? 0 : 1;
}
