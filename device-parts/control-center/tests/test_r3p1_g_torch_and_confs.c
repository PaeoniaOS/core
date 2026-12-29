/* SPDX-License-Identifier: Apache-2.0
 * test_r3p1_g_torch_and_confs.c - 3-Mode Adversarial Verification Suite for R3.1-G:
 *   T1: End-to-end verification of all 6 live DijunControl .conf files
 *       (perf_mode.conf, refresh_mode.conf, aod.conf/aod_gesture.conf,
 *        touch_profile.conf, audio_effects.conf -> audio_profile.conf mirror,
 *        torch_level.conf -> SGM37864 sysfs hardware control)
 *   T2: Torch 0..5 gears exact current mapping (0/80/160/260/380/500 mA),
 *       power_cnt leak prevention (1->2->3->4->5->1 powers up once),
 *       strict shutoff order (torch_en off before power=0, never writes 0 to torch_curr)
 *   T3: Validation clamps, boundary rejections, symlink Fail-Closed (-ELOOP),
 *       hardware absent Fail-Closed (-ENODEV, torch_level.conf NOT falsely written)
 *   T4: Camera busy safe yield (-EBUSY), flock contention bounded timeout (-EBUSY),
 *       thermal over-limit protection (thermal_scene / battery / thermal_zone -> -EAGAIN + auto-shutoff)
 *   T5: Group 3 dirty_mask isolation (haptics/audio never touch torch HW),
 *       legacy 10-arg non-destructive compat, #313 NLP privacy linkage zero regression,
 *       8-thread concurrent stress, global fd_delta == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "control_bridge.h"
#include "dijun_ctrl_agent.h"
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
#include <sys/file.h>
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
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        cnt++;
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

static int write_str(const char *path, const char *s) {
    char dir[384];
    snprintf(dir, sizeof(dir), "%s", path);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        (void)mkdir_p(dir);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t n = strlen(s);
    ssize_t w = write(fd, s, n);
    close(fd);
    return (w == (ssize_t)n) ? 0 : -1;
}

static int read_str(const char *path, char *out, size_t cap) {
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, out, cap - 1U);
    close(fd);
    if (n < 0) return -errno;
    out[n] = '\0';
    return 0;
}

static int file_exists_lstat(const char *path) {
    struct stat st;
    return (lstat(path, &st) == 0) ? 1 : 0;
}

static int raw_ipc_send(const char *sock, uint16_t op, const char *payload,
                        int32_t *out_status, char *resp_out, size_t resp_cap) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock);
    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    uint32_t plen = payload ? (uint32_t)strlen(payload) : 0U;
    dijun_ipc_hdr_t h = { DIJUN_IPC_MAGIC, DIJUN_IPC_VERSION, op, 0U, plen, 0, 0U };
    uint8_t raw[DIJUN_IPC_HDR_BYTES];
    dijun_ipc_encode_hdr(raw, &h);
    if (send(fd, raw, sizeof(raw), MSG_NOSIGNAL) != (ssize_t)sizeof(raw)) {
        close(fd);
        return -EIO;
    }
    if (plen > 0U && send(fd, payload, plen, MSG_NOSIGNAL) != (ssize_t)plen) {
        close(fd);
        return -EIO;
    }
    uint8_t rraw[DIJUN_IPC_HDR_BYTES];
    if (recv(fd, rraw, sizeof(rraw), MSG_WAITALL) != (ssize_t)sizeof(rraw)) {
        close(fd);
        return -EIO;
    }
    dijun_ipc_hdr_t rh;
    if (dijun_ipc_decode_hdr(rraw, &rh) != 0) {
        close(fd);
        return -EBADMSG;
    }
    if (out_status) *out_status = rh.status;
    if (resp_out && resp_cap > 0U) resp_out[0] = '\0';
    if (rh.payload_len > 0U) {
        size_t want = rh.payload_len;
        if (resp_out && resp_cap > want) {
            ssize_t rr = recv(fd, resp_out, want, MSG_WAITALL);
            if (rr >= 0) resp_out[rr] = '\0';
        } else {
            char tmp[256];
            while (want > 0U) {
                size_t k = (want > sizeof(tmp)) ? sizeof(tmp) : want;
                ssize_t rr = recv(fd, tmp, k, MSG_WAITALL);
                if (rr <= 0) break;
                want -= (size_t)rr;
            }
        }
    }
    close(fd);
    return 0;
}

static void *srv_thread_fn(void *arg) {
    (void)dijun_ctrl_server_run((dijun_ctrl_server_t *)arg);
    return NULL;
}

static int setup_mock_xrisp_flash(const char *sys_root) {
    char p_pwr[384], p_cur[384], p_en[384];
    snprintf(p_pwr, sizeof(p_pwr), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_power", sys_root);
    snprintf(p_cur, sizeof(p_cur), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_torch_curr", sys_root);
    snprintf(p_en, sizeof(p_en), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_torch_en", sys_root);
    if (write_str(p_pwr, "0\n") != 0) return -1;
    if (write_str(p_cur, "0\n") != 0) return -1;
    if (write_str(p_en, "1 0 2 0\n") != 0) return -1;
    return 0;
}

typedef struct {
    int tid;
    int ok_cnt;
    int fail_cnt;
} stress_arg_t;

static void *group3_stress_worker(void *arg) {
    stress_arg_t *a = (stress_arg_t *)arg;
    for (int i = 0; i < 16; ++i) {
        int rc = 0;
        if ((a->tid % 3) == 0) {
            uint32_t g = (uint32_t)((i + a->tid) % 6);
            rc = ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, g, CTRL_G3_FIELD_TORCH);
        } else if ((a->tid % 3) == 1) {
            rc = ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0,
                                               (uint32_t)(i & 1), (uint32_t)((i + 1) & 1), (uint32_t)(i & 1),
                                               0, CTRL_G3_FIELD_AUDIO);
        } else {
            rc = ctrl_bridge_set_group3_masked((uint32_t)(i % 6), 48, 44, 56, 55, 1,
                                               0, 1, 0, 0, CTRL_G3_FIELD_HAPTICS);
        }
        if (rc == 0) a->ok_cnt++;
        else a->fail_cnt++;
    }
    return NULL;
}

static void run_suite(const char *base_dir) {
    char vdir[256], ddir[256], sys_root[256], sock[108], lock_p[256];
    snprintf(vdir, sizeof(vdir), "%s/v", base_dir);
    snprintf(ddir, sizeof(ddir), "%s/d", base_dir);
    snprintf(sys_root, sizeof(sys_root), "%s/sys", base_dir);
    snprintf(sock, sizeof(sock), "%s/c.sock", base_dir);
    snprintf(lock_p, sizeof(lock_p), "%s/dijun_torch.lock", base_dir);
    CHECK(mkdir_p(vdir) == 0 && mkdir_p(ddir) == 0 && mkdir_p(sys_root) == 0, "setup dirs");

    int lfd = dijun_ctrl_bind_unix_socket(sock, 0660);
    CHECK(lfd >= 0, "bind ctrl unix socket");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", ddir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sys_root);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s", lock_p);
    cfg.policy.has_explicit_uid = 1;
    cfg.policy.explicit_uid = geteuid();
    cfg.policy.require_cmdline_for_explicit = 0;
    cfg.policy.require_peersec = 0;
    cfg.idle_timeout_ms = 30000U;
    cfg.max_workers = 8U;

    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    CHECK(srv != NULL, "create ctrl server");
    pthread_t th;
    CHECK(pthread_create(&th, NULL, srv_thread_fn, srv) == 0, "start ctrl server thread");

    ctrl_bridge_set_paths(vdir, "/nonexistent_misc", sys_root);
    ctrl_bridge_set_ctrl_socket_path(sock);

    char p_perf[320], p_ref[320], p_aod[320], p_aodg[320], p_tp[320];
    char p_afx[320], p_aprof[320], p_torch[320], p_thw[320], p_cam[320], p_therm[320];
    char p_pwr[384], p_cur[384], p_en[384];
    snprintf(p_perf, sizeof(p_perf), "%s/perf_mode.conf", vdir);
    snprintf(p_ref, sizeof(p_ref), "%s/refresh_mode.conf", vdir);
    snprintf(p_aod, sizeof(p_aod), "%s/aod.conf", vdir);
    snprintf(p_aodg, sizeof(p_aodg), "%s/aod_gesture.conf", vdir);
    snprintf(p_tp, sizeof(p_tp), "%s/touch_profile.conf", vdir);
    snprintf(p_afx, sizeof(p_afx), "%s/audio_effects.conf", vdir);
    snprintf(p_aprof, sizeof(p_aprof), "%s/audio_profile.conf", vdir);
    snprintf(p_torch, sizeof(p_torch), "%s/torch_level.conf", vdir);
    snprintf(p_thw, sizeof(p_thw), "%s/torch_hw.state", vdir);
    snprintf(p_cam, sizeof(p_cam), "%s/camera_active.state", vdir);
    snprintf(p_therm, sizeof(p_therm), "%s/thermal_scene.state", vdir);
    snprintf(p_pwr, sizeof(p_pwr), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_power", sys_root);
    snprintf(p_cur, sizeof(p_cur), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_torch_curr", sys_root);
    snprintf(p_en, sizeof(p_en), "%s/kernel/xrisp/xrisp_flash/xrisp_flash_torch_en", sys_root);

    char buf[1024];
    int32_t sc = 0;

    /* ==================== T3a: Hardware absent Fail-Closed (-ENODEV) + Group 3 isolation ==================== */
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 3, CTRL_G3_FIELD_TORCH) == -ENODEV,
          "T3a torch write returns -ENODEV when xrisp_flash hardware absent");
    CHECK(!file_exists_lstat(p_torch),
          "T3a torch_level.conf NOT falsely created when hardware absent");

    /* Haptics & audio MUST still succeed even when torch HW is absent! */
    CHECK(write_str(p_aprof,
                    "speaker_full_power=1\noutdoor_boost_200=0\nsound_mode=original\n"
                    "auto_rotate_lr=1\nrotation_deg=90\nusb_dac_bit_perfect=0\n"
                    "usb_dac_dop_dsd=1\nheadset_mute_ramp_ms=25\n") == 0,
          "T1 seed existing audio_profile.conf with custom rotation_deg=90 ramp=25");
    CHECK(ctrl_bridge_set_group3_masked(2, 40, 36, 50, 78, -3, 1, 1, 1, 0, CTRL_G3_FIELD_HAPTICS) == 0,
          "T5 HAPTICS-only write succeeds without touching absent torch HW");
    CHECK(!file_exists_lstat(p_torch), "T5 HAPTICS-only did not touch torch_level.conf");
    CHECK(ctrl_bridge_set_group3_masked(2, 40, 36, 50, 78, -3, 1, 1, 1, 0, CTRL_G3_FIELD_AUDIO) == 0,
          "T5 AUDIO-only write succeeds without touching absent torch HW");
    CHECK(!file_exists_lstat(p_torch), "T5 AUDIO-only did not touch torch_level.conf");

    /* Verify audio_effects.conf mirrored cleanly to audio_profile.conf preserving unrelated keys */
    CHECK(read_str(p_afx, buf, sizeof(buf)) == 0 &&
          strstr(buf, "dual_spk_vocal_200=1") != NULL &&
          strstr(buf, "spatial_audio_on=1") != NULL &&
          strstr(buf, "usb_dac_bitperfect=1") != NULL,
          "T1 audio_effects.conf written cleanly");
    CHECK(read_str(p_aprof, buf, sizeof(buf)) == 0 &&
          strstr(buf, "outdoor_boost_200=1\n") != NULL &&
          strstr(buf, "sound_mode=spatial_dap\n") != NULL &&
          strstr(buf, "usb_dac_bit_perfect=1\n") != NULL &&
          strstr(buf, "speaker_full_power=1\n") != NULL &&
          strstr(buf, "auto_rotate_lr=1\n") != NULL &&
          strstr(buf, "rotation_deg=90\n") != NULL &&
          strstr(buf, "usb_dac_dop_dsd=1\n") != NULL &&
          strstr(buf, "headset_mute_ramp_ms=25\n") != NULL,
          "T1 audio_profile.conf mirrored and preserved unrelated xr_audio_backend keys");

    /* Toggle spatial_audio_on=0 -> sound_mode=original */
    CHECK(ctrl_bridge_set_group3_masked(2, 40, 36, 50, 78, -3, 0, 0, 0, 0, CTRL_G3_FIELD_AUDIO) == 0,
          "T1 AUDIO-only toggle off");
    CHECK(read_str(p_aprof, buf, sizeof(buf)) == 0 &&
          strstr(buf, "outdoor_boost_200=0\n") != NULL &&
          strstr(buf, "sound_mode=original\n") != NULL &&
          strstr(buf, "usb_dac_bit_perfect=0\n") != NULL &&
          strstr(buf, "rotation_deg=90\n") != NULL,
          "T1 audio_profile.conf synced back to original while preserving rotation_deg=90");

    /* Legacy 10-arg with unchanged torch_gear=0 MUST NOT touch absent torch HW */
    CHECK(ctrl_bridge_set_group3_haptics_audio(1, 56, 52, 60, 50, 2, 1, 0, 1, 0) == 0,
          "T5 legacy 10-arg with unchanged torch_gear=0 skips absent torch HW");
    CHECK(!file_exists_lstat(p_torch), "T5 legacy 10-arg unchanged torch_gear=0 left torch_level.conf untouched");

    /* Invalid Group 3 dirty_mask rejected -EINVAL; mask=0 is no-op */
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 0, 0x08U) == -EINVAL,
          "T5 invalid Group3 dirty_mask=0x08 rejected -EINVAL");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 5, 0U) == 0,
          "T5 Group3 dirty_mask=0 is clean no-op");

    /* ==================== T1: Group 1 writes perf_mode / refresh_mode / aod / touch_profile ==================== */
    CHECK(ctrl_bridge_set_group1_perf_display(2, 1, 0, 1, 0, 1, 1, 3) == 0,
          "T1 Group1 write ok");
    CHECK(read_str(p_perf, buf, sizeof(buf)) == 0 && strcmp(buf, "performance\n") == 0,
          "T1 perf_mode.conf == performance");
    CHECK(read_str(p_ref, buf, sizeof(buf)) == 0 &&
          strstr(buf, "mode=lock120\n") != NULL && strstr(buf, "mode_id=1\n") != NULL,
          "T1 refresh_mode.conf == lock120");
    CHECK(read_str(p_aod, buf, sizeof(buf)) == 0 && strstr(buf, "enable=1\n") != NULL &&
          read_str(p_aodg, buf, sizeof(buf)) == 0 && strstr(buf, "aod_enabled=1\n") != NULL,
          "T1 aod.conf and aod_gesture.conf written");
    CHECK(read_str(p_tp, buf, sizeof(buf)) == 0 &&
          strstr(buf, "edge_reject_level=3\n") != NULL && strstr(buf, "game_touch_boost=1\n") != NULL,
          "T1 touch_profile.conf written");

    /* ==================== T2: Enable mock SGM37864 HW and verify 0..5 gears & power_cnt ==================== */
    CHECK(setup_mock_xrisp_flash(sys_root) == 0, "T2 setup mock xrisp_flash sysfs");

    static const uint32_t kExpMa[6] = { 0U, 80U, 160U, 260U, 380U, 500U };
    for (uint32_t g = 1U; g <= 5U; ++g) {
        CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, g, CTRL_G3_FIELD_TORCH) == 0,
              "T2 set torch gear 1..5 ok");
        char want_cur[24];
        snprintf(want_cur, sizeof(want_cur), "%u\n", kExpMa[g] / 2U);
        CHECK(read_str(p_pwr, buf, sizeof(buf)) == 0 && strcmp(buf, "1\n") == 0,
              "T2 xrisp_flash_power == 1");
        CHECK(read_str(p_cur, buf, sizeof(buf)) == 0 && strcmp(buf, want_cur) == 0,
              "T2 xrisp_flash_torch_curr matches per-channel gear mA");
        CHECK(read_str(p_en, buf, sizeof(buf)) == 0 && strcmp(buf, "1 1 2 1\n") == 0,
              "T2 xrisp_flash_torch_en == '1 1 2 1'");
        CHECK(read_str(p_thw, buf, sizeof(buf)) == 0 && strstr(buf, "hw_powered=1\n") != NULL,
              "T2 torch_hw.state records hw_powered=1");
        dijun_control_state_t st;
        CHECK(ctrl_bridge_load_state(&st) == 0 && st.torch_gear == g && st.torch_current_ma == kExpMa[g],
              "T2 load_state matches committed gear and mA");
    }

    /* Prove power_cnt leak prevention: plant 2-byte sentinel in xrisp_flash_power while already powered,
     * switch gear 5 -> 2, and confirm xrisp_flash_power was NOT written again! */
    CHECK(write_str(p_pwr, "K\n") == 0, "T2 plant power sentinel");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 2, CTRL_G3_FIELD_TORCH) == 0,
          "T2 switch 5 -> 2 ok");
    CHECK(read_str(p_pwr, buf, sizeof(buf)) == 0 && strcmp(buf, "K\n") == 0,
          "T2 power_cnt NOT double-incremented on gear-to-gear switch");
    CHECK(read_str(p_cur, buf, sizeof(buf)) == 0 && strcmp(buf, "80\n") == 0,
          "T2 torch_curr updated to 80mA per channel (160mA total)");

    /* Turn off (gear=0): torch_en -> "1 0 2 0\n", power -> "0\n", torch_curr NEVER written "0\n"! */
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 0, CTRL_G3_FIELD_TORCH) == 0,
          "T2 turn off torch (gear=0) ok");
    CHECK(read_str(p_en, buf, sizeof(buf)) == 0 && strcmp(buf, "1 0 2 0\n") == 0,
          "T2 torch_en disabled ('1 0 2 0')");
    CHECK(read_str(p_pwr, buf, sizeof(buf)) == 0 && strcmp(buf, "0\n") == 0,
          "T2 xrisp_flash_power powered down ('0')");
    CHECK(read_str(p_cur, buf, sizeof(buf)) == 0 && strcmp(buf, "80\n") == 0,
          "T2 xrisp_flash_torch_curr NEVER written '0' (avoids kernel -EINVAL)");
    CHECK(read_str(p_thw, buf, sizeof(buf)) == 0 && strstr(buf, "hw_powered=0\n") != NULL,
          "T2 torch_hw.state records hw_powered=0");

    /* Idempotent second off must NOT decrement power_cnt again */
    CHECK(write_str(p_pwr, "S\n") == 0, "T2 plant off sentinel");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 0, CTRL_G3_FIELD_TORCH) == 0,
          "T2 idempotent second gear=0 ok");
    CHECK(read_str(p_pwr, buf, sizeof(buf)) == 0 && strcmp(buf, "S\n") == 0,
          "T2 idempotent gear=0 does NOT double-write power=0");

    /* R2-6: Preserve CRLF sound_mode=spatial_dap when toggling only dual_spk_vocal_200 */
    CHECK(write_str(p_aprof, "speaker_full_power=1\r\nsound_mode=spatial_dap\r\nrotation_deg=180\r\n") == 0,
          "R2-6 seed CRLF audio_profile.conf");
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF, "audio_effects.conf\ndual_spk_vocal_200=1\n", &sc, buf, sizeof(buf)) == 0 && sc == 0,
          "R2-6 partial audio_effects update preserves CRLF spatial_dap");
    CHECK(read_str(p_aprof, buf, sizeof(buf)) == 0 &&
          strstr(buf, "sound_mode=spatial_dap\n") != NULL && strstr(buf, "outdoor_boost_200=1\n") != NULL &&
          strstr(buf, "rotation_deg=180\n") != NULL,
          "R2-6 CRLF sound_mode=spatial_dap preserved cleanly");

    /* R2-2: Cross-reboot stale boot_id in torch_hw.state forces fresh xrisp_flash_power=1 */
    CHECK(write_str(p_thw, "hw_powered=1\nhw_gear=3\nhw_ma=260\nboot_id=00000000-0000-0000-0000-000000000000\n") == 0,
          "R2-2 plant stale previous-boot torch_hw.state");
    CHECK(write_str(p_pwr, "0\n") == 0, "R2-2 reset kernel power_cnt=0");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 2, CTRL_G3_FIELD_TORCH) == 0,
          "R2-2 torch switch after reboot succeeds");
    CHECK(read_str(p_pwr, buf, sizeof(buf)) == 0 && strcmp(buf, "1\n") == 0,
          "R2-2 stale boot_id ignored and xrisp_flash_power=1 cleanly re-issued");

    /* R2-5: Single-key torch_ma=260 raw IPC canonicalizes torch_level.conf with torch_gear=3 */
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF, "torch_level.conf\ntorch_ma=260\n", &sc, buf, sizeof(buf)) == 0 && sc == 0,
          "R2-5 single-key torch_ma=260 accepted");
    CHECK(read_str(p_torch, buf, sizeof(buf)) == 0 &&
          strstr(buf, "torch_gear=3\n") != NULL && strstr(buf, "torch_ma=260\n") != NULL,
          "R2-5 canonicalized torch_level.conf includes torch_gear=3");
    /* R2-7: GET_STATE JSON reports torchGear and torchMa */
    CHECK(ctrl_bridge_fetch_state_via_ipc(buf, sizeof(buf)) == 0 &&
          strstr(buf, "\"torchGear\":3") != NULL && strstr(buf, "\"torchMa\":260") != NULL,
          "R2-7 GET_STATE JSON includes torchGear=3 and torchMa=260");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 0, CTRL_G3_FIELD_TORCH) == 0,
          "R2 reset torch off before validation tests");

    /* ==================== T3b: Validation & Boundary Rejections ==================== */
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF, "torch_level.conf\ntorch_gear=6\ntorch_ma=500\n", &sc, buf, sizeof(buf)) == 0 && sc == -ERANGE,
          "T3b gear=6 rejected -ERANGE");
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF, "torch_level.conf\ntorch_gear=-1\ntorch_ma=80\n", &sc, buf, sizeof(buf)) == 0 && sc == -ERANGE,
          "T3b gear=-1 rejected -ERANGE");
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF, "torch_level.conf\ntorch_gear=5\ntorch_ma=501\n", &sc, buf, sizeof(buf)) == 0 && sc == -ERANGE,
          "T3b torch_ma=501 rejected -ERANGE");
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF, "torch_level.conf\ntorch_gear=0\ntorch_ma=80\n", &sc, buf, sizeof(buf)) == 0 && sc == -EINVAL,
          "T3b contradictory gear=0 ma=80 rejected -EINVAL");
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF, "torch_level.conf\ntorch_gear=2\ntorch_ma=0\n", &sc, buf, sizeof(buf)) == 0 && sc == -EINVAL,
          "T3b contradictory gear=2 ma=0 rejected -EINVAL");
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF, "torch_level.conf\ntorch_gear=3\ntorch_ma=260\nmax_ma=200\n", &sc, buf, sizeof(buf)) == 0 && sc == -ERANGE,
          "T3b torch_ma > max_ma rejected -ERANGE");
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF, "torch_level.conf\nfoo=1\n", &sc, buf, sizeof(buf)) == 0 && sc == -EINVAL,
          "T3b unknown torch key rejected -EINVAL");
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF, "torch_level.conf\ntorch_gear=1;id\n", &sc, buf, sizeof(buf)) == 0 && sc == -EINVAL,
          "T3b shell injection rejected -EINVAL");
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF, "audio_effects.conf\nunknown_key=1\n", &sc, buf, sizeof(buf)) == 0 && sc == -EINVAL,
          "T3b unknown audio_effects key rejected -EINVAL");

    /* ==================== T3c: Symlink Rejections (-ELOOP) ==================== */
    char decoy[320];
    snprintf(decoy, sizeof(decoy), "%s/decoy.txt", base_dir);
    CHECK(write_str(decoy, "DECOY_INTACT\n") == 0, "T3c create decoy");

    /* Symlink torch_level.conf */
    (void)unlink(p_torch);
    CHECK(symlink(decoy, p_torch) == 0, "T3c symlink torch_level.conf");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 3, CTRL_G3_FIELD_TORCH) == -ELOOP,
          "T3c symlink torch_level.conf rejected -ELOOP");
    CHECK(read_str(decoy, buf, sizeof(buf)) == 0 && strcmp(buf, "DECOY_INTACT\n") == 0,
          "T3c decoy file untouched");
    (void)unlink(p_torch);

    /* Symlink xrisp_flash_torch_en node */
    (void)unlink(p_en);
    CHECK(symlink(decoy, p_en) == 0, "T3c symlink xrisp_flash_torch_en");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 2, CTRL_G3_FIELD_TORCH) == -ELOOP,
          "T3c symlink xrisp_flash_torch_en rejected -ELOOP");
    (void)unlink(p_en);
    CHECK(write_str(p_en, "1 0 2 0\n") == 0, "T3c restore xrisp_flash_torch_en");

    /* Symlink lock file */
    (void)unlink(lock_p);
    CHECK(symlink(decoy, lock_p) == 0, "T3c symlink dijun_torch.lock");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 2, CTRL_G3_FIELD_TORCH) == -ELOOP,
          "T3c symlink dijun_torch.lock rejected -ELOOP");
    (void)unlink(lock_p);

    /* Symlink camera_active.state */
    CHECK(symlink(decoy, p_cam) == 0, "T3c symlink camera_active.state");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 2, CTRL_G3_FIELD_TORCH) == -ELOOP,
          "T3c symlink camera_active.state rejected -ELOOP");
    (void)unlink(p_cam);

    /* Symlink audio_profile.conf -> R2-4 Fail-Closed MUST NOT mutate audio_effects.conf! */
    CHECK(write_str(p_afx, "dual_spk_vocal_200=0\nspatial_audio_on=0\nusb_dac_bitperfect=0\n") == 0,
          "R2-4 seed sentinel audio_effects.conf");
    (void)unlink(p_aprof);
    CHECK(symlink(decoy, p_aprof) == 0, "T3c symlink audio_profile.conf");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 1, 1, 0, 0, CTRL_G3_FIELD_AUDIO) == -ELOOP,
          "T3c symlink audio_profile.conf rejected -ELOOP");
    CHECK(read_str(decoy, buf, sizeof(buf)) == 0 && strcmp(buf, "DECOY_INTACT\n") == 0,
          "T3c audio decoy untouched");
    CHECK(read_str(p_afx, buf, sizeof(buf)) == 0 &&
          strstr(buf, "dual_spk_vocal_200=0\n") != NULL && strstr(buf, "spatial_audio_on=0\n") != NULL,
          "R2-4 audio_effects.conf NOT partially mutated on audio_profile symlink failure");
    (void)unlink(p_aprof);

    /* ==================== T4: Camera Busy, Flock Contention, Thermal Protection ==================== */
    /* Camera active -> -EBUSY, zero HW writes */
    CHECK(write_str(p_cam, "1\n") == 0, "T4 set camera_active=1");
    CHECK(write_str(p_en, "CAM_SENTINEL\n") == 0, "T4 plant cam sentinel");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 4, CTRL_G3_FIELD_TORCH) == -EBUSY,
          "T4 camera_active=1 yields -EBUSY");
    CHECK(read_str(p_en, buf, sizeof(buf)) == 0 && strcmp(buf, "CAM_SENTINEL\n") == 0,
          "T4 camera busy made 0 writes to xrisp_flash_torch_en");
    CHECK(write_str(p_cam, "0\n") == 0, "T4 clear camera_active=0");
    CHECK(write_str(p_en, "1 0 2 0\n") == 0, "T4 restore torch_en");

    /* External flock held -> bounded timeout yields -EBUSY without hang */
    int ext_lfd = open(lock_p, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
    CHECK(ext_lfd >= 0 && flock(ext_lfd, LOCK_EX | LOCK_NB) == 0, "T4 acquire external flock");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 2, CTRL_G3_FIELD_TORCH) == -EBUSY,
          "T4 contended flock yields -EBUSY in bounded time");
    (void)flock(ext_lfd, LOCK_UN);
    close(ext_lfd);

    /* Turn on torch first (gear 3), then trigger thermal over-limit -> -EAGAIN + auto-shutoff! */
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 3, CTRL_G3_FIELD_TORCH) == 0,
          "T4 turn on gear=3 before thermal spike");
    CHECK(write_str(p_therm, "scene=game\nskin_wall_mc=44500\nmax_skin_mc=48500\nrequest_bypass=1\n") == 0,
          "T4 inject thermal_scene max_skin_mc=48.5C");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 4, CTRL_G3_FIELD_TORCH) == -EAGAIN,
          "T4 thermal_scene 48.5C blocks torch with -EAGAIN");
    CHECK(read_str(p_en, buf, sizeof(buf)) == 0 && strcmp(buf, "1 0 2 0\n") == 0 &&
          read_str(p_pwr, buf, sizeof(buf)) == 0 && strcmp(buf, "0\n") == 0,
          "T4 thermal cutoff auto-extinguished previously lit torch and dropped power_cnt");
    CHECK(read_str(p_torch, buf, sizeof(buf)) == 0 && strstr(buf, "torch_gear=0\n") != NULL,
          "T4 thermal auto-shutoff reset torch_level.conf to gear=0");
    /* Explicit gear=0 turn-off MUST still succeed even while hot */
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 0, CTRL_G3_FIELD_TORCH) == 0,
          "T4 explicit gear=0 turn-off allowed during overheat");
    (void)unlink(p_therm);

    /* Battery temp >= 46.0C cutoff */
    char p_btemp[384];
    snprintf(p_btemp, sizeof(p_btemp), "%s/class/power_supply/battery/temp", sys_root);
    CHECK(write_str(p_btemp, "465\n") == 0, "T4 inject battery temp 46.5C");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 2, CTRL_G3_FIELD_TORCH) == -EAGAIN,
          "T4 battery 46.5C blocks torch -EAGAIN");
    CHECK(write_str(p_btemp, "320\n") == 0, "T4 cool battery to 32.0C");

    /* Thermal zone junction >= 85C cutoff */
    char p_tz0_t[384], p_tz0_v[384];
    snprintf(p_tz0_t, sizeof(p_tz0_t), "%s/class/thermal/thermal_zone0/type", sys_root);
    snprintf(p_tz0_v, sizeof(p_tz0_v), "%s/class/thermal/thermal_zone0/temp", sys_root);
    CHECK(write_str(p_tz0_t, "soc_thermal\n") == 0 && write_str(p_tz0_v, "86000\n") == 0,
          "T4 inject soc_thermal 86C");
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 1, CTRL_G3_FIELD_TORCH) == -EAGAIN,
          "T4 soc_thermal 86C blocks torch -EAGAIN");
    CHECK(write_str(p_tz0_v, "45000\n") == 0, "T4 cool soc_thermal to 45C");

    /* Normal operation restored after cooling */
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 2, CTRL_G3_FIELD_TORCH) == 0,
          "T4 torch works again after cooling");

    /* ==================== T5: #313 NLP Privacy Zero Regression + 8-Thread Stress ==================== */
    dijun_control_state_t st_nlp;
    CHECK(ctrl_bridge_load_state(&st_nlp) == 0 && st_nlp.offline_nlp_on == 0U,
          "T5 #313 NLP privacy safe default 0 preserved");
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF, "gnss_nlp.conf\noffline_nlp_on=1\n", &sc, buf, sizeof(buf)) == 0 && sc == -EACCES,
          "T5 #313 legacy gnss_nlp.conf still rejected -EACCES");
    CHECK(ctrl_bridge_set_group4_masked(1, 1, 0x3FU, 0, 1, 0, 1, 0, CTRL_G4_FIELD_NLP_PRIVACY) == 0,
          "T5 #313 explicit nlp_privacy.conf write=1 ok");
    CHECK(ctrl_bridge_load_state(&st_nlp) == 0 && st_nlp.offline_nlp_on == 1U,
          "T5 #313 nlp_privacy.conf readback=1 preserved");
    CHECK(ctrl_bridge_set_group4_masked(1, 1, 0x3FU, 0, 1, 0, 0, 0, CTRL_G4_FIELD_NLP_PRIVACY) == 0,
          "T5 #313 explicit nlp_privacy.conf write=0 ok");

    /* 8-thread concurrent Group 3 stress (torch + audio + haptics) */
    pthread_t wths[8];
    stress_arg_t sargs[8];
    for (int i = 0; i < 8; ++i) {
        sargs[i].tid = i;
        sargs[i].ok_cnt = 0;
        sargs[i].fail_cnt = 0;
        CHECK(pthread_create(&wths[i], NULL, group3_stress_worker, &sargs[i]) == 0, "T5 spawn worker");
    }
    int tot_ok = 0, tot_fail = 0;
    for (int i = 0; i < 8; ++i) {
        pthread_join(wths[i], NULL);
        tot_ok += sargs[i].ok_cnt;
        tot_fail += sargs[i].fail_cnt;
    }
    CHECK(tot_ok == 128 && tot_fail == 0, "T5 8-thread 128 concurrent Group3 ops 0 failures");

    /* Final clean shutoff */
    CHECK(ctrl_bridge_set_group3_masked(0, 52, 46, 58, 60, 0, 0, 1, 0, 0, CTRL_G3_FIELD_TORCH) == 0,
          "T5 final clean torch shutoff");

    dijun_ctrl_server_stop(srv);
    pthread_join(th, NULL);
    dijun_ctrl_server_destroy(srv);
    (void)unlink(sock);
}

int main(int argc, char **argv) {
    if (argc < 2 || !argv[1][0]) {
        fprintf(stderr, "Usage: %s <abs_work_dir>\n", argv[0]);
        return 2;
    }
    if (mkdir_p(argv[1]) != 0) {
        fprintf(stderr, "mkdir_p(%s) failed\n", argv[1]);
        return 2;
    }

    int fd_start = count_open_fds();
    run_suite(argv[1]);
    int fd_end = count_open_fds();
    int fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : -999;
    CHECK(fd_delta == 0, "Global fd_delta == 0");

    printf("R3P1_G_TORCH_AND_CONFS_SUITE PASS=%d FAIL=%d fd_start=%d fd_end=%d fd_delta=%d\n",
           g_pass, g_fail, fd_start, fd_end, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
