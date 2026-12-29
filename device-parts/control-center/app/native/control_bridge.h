/* SPDX-License-Identifier: Apache-2.0
 * control_bridge.h - Sandboxed IPC Client Bridge for PaeoniaOSDeviceServices.hap (org.paeoniaos.device.services).
 *
 * Security & Hard Invariants:
 *   - ZERO direct fork()+execv() inside HAP sandbox
 *   - ZERO direct writes to /data/vendor/dijun config files or /dev/block/by-name/misc
 *   - All privileged & log-collection operations traverse framed AF_UNIX SOCK_STREAM IPC
 *   - Slimmed to 6 real-consumer Settings sections (zero 0-consumer shell configs)
 *   - Hardware safety clamps preserved:
 *       * CS40L26A VBST <= 64%, CLAB braking [45, 120] dms, F0 trim [-8, +8] Hz
 *       * Torch 256-level Weber-Fechner gamma <= 500 mA + conditional dual-CCT gate
 *       * Charge limit [50, 100]%, Power cap {30, 45, 67, 90} W, 10W reverse mutex
 *       * Advanced Reboot: Recovery/Fastbootd -> DJBC; Bootloader -> NEVER DJBC
 */
#ifndef DIJUN_CONTROL_BRIDGE_H
#define DIJUN_CONTROL_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CTRL_HAPTICS_MAX_PCT        64U
#define CTRL_HAPTICS_MIN_CLAB_DMS   45U
#define CTRL_HAPTICS_MAX_CLAB_DMS   120U
#define CTRL_TORCH_MAX_GEAR         5U
#define CTRL_TORCH_MAX_LEVEL        255U
#define CTRL_TORCH_MAX_CCT          100U
#define CTRL_TORCH_MAX_MA           500U
#define CTRL_PURITY_MOD_COUNT       6U
#define CTRL_STAGE_MAX_FILES        64U
#define CTRL_STAGE_MAX_FILE_BYTES   (2ULL * 1024ULL * 1024ULL * 1024ULL)
#define CTRL_STAGE_MAX_BATCH_BYTES  (4ULL * 1024ULL * 1024ULL * 1024ULL)

/* Audio/Haptics section dirty masks */
#define CTRL_AH_FIELD_HAPTICS       (1U << 0)
#define CTRL_AH_FIELD_AUDIO         (1U << 1)
#define CTRL_AH_FIELD_ALL           0x03U

/* Privacy section dirty masks (keep privacy_state.conf & nlp_privacy.conf 100% decoupled) */
#define CTRL_PRIV_FIELD_PURITY      (1U << 0)
#define CTRL_PRIV_FIELD_NLP         (1U << 1)
#define CTRL_PRIV_FIELD_ALL         0x03U

typedef struct {
    /* Section 1: battery (pd_jeita_guard + PPS telemetry + 10W reverse + decoupled game bypass) */
    uint32_t charge_limit_pct;      /* 50..100 (default 100) */
    uint32_t bypass_80_enabled;     /* legacy alias of normal_bypass_enable */
    uint32_t normal_bypass_enable;  /* Contract A orthogonal daily bypass switch (0 or 1) */
    uint32_t game_bypass_enable;    /* Contract A orthogonal game bypass preference (0 or 1) */
    uint32_t game_bypass_soc_min;   /* Contract A game bypass threshold [20, 95], default 80 */
    uint32_t pps_full_unlock;       /* 0 or 1 */
    uint32_t power_cap_w;           /* 30, 45, 67, 90 */
    uint32_t night_temp_guard;      /* 0 or 1 */
    uint32_t reverse_10w_enabled;   /* 0 or 1 */
    uint32_t batt_capacity_pct;
    int32_t  batt_temp_deci_c;
    uint32_t batt_health_pct;
    uint32_t guard_online;
    uint32_t bypass_armed_live;
    uint32_t bypass_active_live;
    uint32_t charge_enable_live;
    uint32_t smart_chg_hex_live;

    /* Section 2: audio_haptics (USB DAC + SpatialDap spatial audio effect + BT Spatial/HT Contract B + CS40L26A) */
    uint32_t haptics_preset;        /* 0..5 */
    uint32_t haptics_tap_pct;       /* 0..64 */
    uint32_t haptics_kbd_pct;       /* 0..64 */
    uint32_t haptics_ring_pct;      /* 0..64 */
    uint32_t clab_braking_dms;      /* 45..120 */
    int32_t  f0_trim_hz;            /* -8..+8 */
    uint32_t usb_dac_bitperfect;    /* 0 or 1 */
    uint32_t spatial_dap_dax3_profile;    /* 0=off, 1=dynamic, 2=movie, 3=music, 4=voice */
    int32_t  spatial_dap_dax3_dsp_profile;/* -1=off, 0..3 DSP profile */
    uint32_t a2h_sync_enabled;      /* 0 or 1 */
    uint32_t bt_spatial_audio_enable;      /* Contract B: 0 or 1 */
    uint32_t bt_head_tracker_enable;       /* Contract B: 0 or 1 (forced 0 when spatial==0) */
    uint32_t bt_head_tracker_recenter_seq; /* Contract B: monotonic uint32 */
    uint32_t audio_backend_confirmed;      /* 1 iff audio_backend_ack.state read back */
    int32_t  audio_backend_spatial_dap_profile;
    uint32_t audio_backend_bt_spatial;
    uint32_t audio_backend_bt_head_tracker;
    uint32_t audio_backend_bt_recenter_seq;

    /* Section 3: touch_assist (4-tier edge 12..96px + wet + glove/film) */
    uint32_t edge_reject_level;     /* 0..3 */
    uint32_t wet_touch_enabled;     /* 0 or 1 */
    uint32_t glove_film_enabled;    /* 0 or 1 */

    /* Section 4: privacy_purify (6-module dual-stack purify + safe-default-0 offline NLP) */
    uint32_t purity_flags[CTRL_PURITY_MOD_COUNT];
    uint32_t offline_nlp_on;        /* default 0 (safe online GNSS/NLP) */
    uint32_t legacy_gnss_nlp_orphan;/* 1 iff regular-file legacy gnss_nlp.conf exists */

    /* Section 5: android_compat (Android container environment status/controls) */
    uint32_t anco_enabled;          /* 0 or 1 */
    uint32_t gms_overlay_ro;        /* 0 or 1 */
    uint32_t anco_hw_accel;         /* 0 or 1 */

    /* Section 6: system_tools + 256-level Torch + Game Assistant Bridge telemetry */
    uint32_t power_menu_advanced;   /* 0=transparent stock SceneBoard, 1=advanced menu */
    uint32_t torch_level;           /* 0..255 */
    uint32_t torch_cct;             /* 0..100 */
    uint32_t torch_current_ma;      /* 0..500 */
    uint32_t torch_dual_cct_verified;/* read-only board capability gate (default 0) */
    uint32_t torch_thermal_state;   /* 0=normal, 1=55C derate, 2=65C clamp, 3=75C shutoff, 4=sensor_unavailable */
    uint32_t torch_thermal_sensor_ok;/* 1=valid sensor read, 0=unavailable */
    uint32_t torch_thermal_cap_ma;  /* 0..500 */
    uint32_t torch_max_level;       /* 0..255 */
    int32_t  torch_flash_therm_deci_c; /* deci-deg C, or -9999 when unknown */
    uint32_t torch_shutoff_latched; /* 1 iff last state exited via >=75C thermal shutoff */
    uint32_t torch_remembered_level;/* persisted 1..255 remembered level across OFF (0 if unset) */
    uint32_t torch_remembered_cct;  /* persisted 0..100 remembered CCT across OFF (default 50) */
    char     torch_power_owner[16]; /* "none" | "agent" | "system" */
    uint32_t game_bridge_active;    /* 0 or 1 */
    char     game_bridge_bundle[96];
    uint32_t game_bridge_rate_hz;   /* 135, 240, or 300 */
    uint32_t last_reboot_target;    /* 0=none, 1=recovery, 2=fastbootd, 3=auto_ota */

    /* Section 7: display_color (Track-3 mi_disp_policy.conf + Wave H2 CIE 2015 multi-panel color) */
    uint32_t disp_multi_screen_same_color; /* 0..1 (multi_screen_same_color / cie2015_enable; default 1) */
    uint32_t disp_dc_enable;         /* 0..1 (dc) */
    uint32_t disp_dc_backlight;      /* 0..16383 */
    uint32_t disp_gir_policy;        /* 0=OFF, 1=ON, 2=AUTO_BL */
    uint32_t disp_dbi_enable;        /* 0..1 */
    uint32_t disp_dbi_raw;           /* 0 or 20..52 */
    uint32_t disp_cie2015_d75;       /* 0=D65, 1=D75 */
    uint32_t disp_nonblank_bl_floor_hw; /* 0 or 15..411 */
    uint32_t disp_truetone_enable;   /* 0..1 */
    uint32_t disp_paper_matte_ebook; /* 0..1 */
    uint32_t disp_policy_synced;     /* 1 iff primary /data/vendor/display/mi_disp_policy.conf read back */
    uint32_t disp_color_mode_preset; /* 0=pro/CIE2015, 1=vivid, 2=bright, 3=sRGB (default 0) */
    /* Read-only runtime telemetry from /data/vendor/display/display_color_runtime.state or IPC */
    uint32_t disp_runtime_present;       /* 1 iff runtime state was loaded */
    uint32_t disp_cie2015_active;        /* 0..1 */
    char     disp_cie2015_source[32];    /* "persist" | "vendor_o2s" | "fallback_none" */
    char     disp_cie2015_lut_file[96];  /* active LUT file basename/path or "" */
    uint32_t disp_dc_hw_supported;       /* 0=panel native high-freq PWM/DC-like, 1=legacy DC supported */
    uint32_t disp_flatmode_hw_supported; /* 0..1 */
    uint32_t disp_dbi_hw_val;            /* 0..255 */
    uint32_t disp_ambient_cct_k;         /* 0=unavailable, else [1000, 15000] Kelvin */
    uint32_t disp_runtime_policy_synced; /* 0..1 from display_color_runtime.state / dispRuntimePolicySynced */
} dijun_control_state_t;

void ctrl_bridge_set_paths(const char *vendor_dir, const char *misc_path,
                           const char *sysfs_root);
void ctrl_bridge_set_display_policy_dir(const char *display_dir);
void ctrl_bridge_set_socket_path(const char *sock_path);
void ctrl_bridge_set_log_socket_path(const char *sock_path);
void ctrl_bridge_set_ctrl_socket_path(const char *sock_path);

int  ctrl_bridge_sanitize_uri(const char *uri, char *out_path, size_t out_cap);
int  ctrl_bridge_ctrl_ping(char *json_out, size_t json_cap);
int  ctrl_bridge_fetch_state_via_ipc(char *json_out, size_t json_cap);
void ctrl_bridge_get_last_error(char *out, size_t cap);
int  ctrl_bridge_get_rom_version(char *out, size_t cap);
int  ctrl_bridge_parse_nlp_privacy_text(const char *text, size_t len, int *out_mode);

int  ctrl_bridge_load_state(dijun_control_state_t *out_state);
int  ctrl_bridge_state_to_json(char *json_out, size_t json_cap);

/* Slimmed 6-section setters (all routed over AF_UNIX IPC; zero direct sandbox writes) */
int ctrl_bridge_set_battery(uint32_t limit_pct, uint32_t bypass_80,
                            uint32_t pps_unlock, uint32_t power_cap_w,
                            uint32_t night_guard, uint32_t rev_10w);
int ctrl_bridge_set_battery_v2(uint32_t limit_pct, uint32_t normal_bypass,
                               uint32_t pps_unlock, uint32_t power_cap_w,
                               uint32_t night_guard, uint32_t rev_10w,
                               uint32_t game_bypass_enable, uint32_t game_bypass_soc_min);

int ctrl_bridge_set_audio_haptics(uint32_t preset, uint32_t tap_pct,
                                  uint32_t kbd_pct, uint32_t ring_pct,
                                  uint32_t clab_dms, int32_t f0_trim_hz,
                                  uint32_t usb_dac_bp, uint32_t spatial_dap_dax3_profile,
                                  uint32_t a2h_sync, uint32_t dirty_mask);
int ctrl_bridge_set_audio_haptics_v2(uint32_t preset, uint32_t tap_pct,
                                     uint32_t kbd_pct, uint32_t ring_pct,
                                     uint32_t clab_dms, int32_t f0_trim_hz,
                                     uint32_t usb_dac_bp, uint32_t spatial_dap_dax3_profile,
                                     uint32_t a2h_sync, uint32_t bt_spatial_enable,
                                     uint32_t bt_head_tracker_enable,
                                     uint32_t bt_recenter_seq, uint32_t dirty_mask);

int ctrl_bridge_set_touch_assist(uint32_t edge_level, uint32_t wet_touch,
                                 uint32_t glove_film);

int ctrl_bridge_set_privacy_purify(uint32_t purity_mask_6bit, uint32_t offline_nlp,
                                   uint32_t dirty_mask);
int ctrl_bridge_set_privacy_purify_ex(uint32_t purity_mask_6bit, uint32_t offline_nlp,
                                      uint32_t dirty_mask,
                                      char *json_out, size_t json_cap);

int ctrl_bridge_set_android_compat(uint32_t anco_enabled, uint32_t gms_overlay_ro,
                                   uint32_t hw_accel);

int ctrl_bridge_set_power_menu_advanced(uint32_t enabled);

/* Section 7: Track-3 mi_disp_policy.conf & Wave H2 display / multi-panel color setters */
int ctrl_bridge_set_display_color(uint32_t cie2015_d75, uint32_t dc_enable,
                                  uint32_t dc_backlight, uint32_t gir_policy,
                                  uint32_t dbi_enable, uint32_t dbi_raw,
                                  uint32_t nonblank_bl_floor_hw,
                                  uint32_t truetone_enable,
                                  uint32_t paper_matte_ebook,
                                  uint32_t multi_screen_same_color,
                                  char *json_out, size_t json_cap);
int ctrl_bridge_set_display_color_v2(uint32_t cie2015_d75, uint32_t dc_enable,
                                     uint32_t dc_backlight, uint32_t gir_policy,
                                     uint32_t dbi_enable, uint32_t dbi_raw,
                                     uint32_t nonblank_bl_floor_hw,
                                     uint32_t truetone_enable,
                                     uint32_t paper_matte_ebook,
                                     uint32_t multi_screen_same_color,
                                     uint32_t color_mode_preset,
                                     char *json_out, size_t json_cap);
int ctrl_bridge_set_wave_h2_feature(uint32_t feature, int32_t value,
                                    char *json_out, size_t json_cap);

/* 256-level stepless torch + backward-compatible 0..5 gear IPC */
int ctrl_bridge_set_torch(uint32_t level_0_255, uint32_t cct_0_100,
                          char *json_out, size_t json_cap);
int ctrl_bridge_set_torch_ex(uint32_t level_0_255, uint32_t cct_0_100,
                             const char *sync_mode,
                             char *json_out, size_t json_cap);
int ctrl_bridge_set_torch_gear(uint32_t gear_0_5, char *json_out, size_t json_cap);

/* Advanced power actions (Bootloader strictly NEVER writes DJBC) */
int ctrl_bridge_exec_power_action(const char *action, int confirmed,
                                  char *json_out, size_t json_cap);

/* One-shot DJBC arming (Recovery=1 / Fastbootd=2 / AutoOTA=3 ONLY; rejects Bootloader) */
int ctrl_bridge_arm_reboot_target(uint32_t target_mode, const char *ota_pkg_path,
                                  char *err_buf, size_t err_cap);

/* Zero-extra-daemon Game Assistant bridge state sync */
int ctrl_bridge_sync_game_bridge(const char *kv_payload, char *json_out, size_t json_cap);

/* Direct package install (.hap/.hsp/.app/.apk) via IPC (legacy whitelisted roots only) */
int ctrl_bridge_dispatch_package_install(const char *pkg_uri_or_path,
                                         char *summary_out, size_t summary_cap);

/* Stream pre-opened read-only FDs from caller process (UriPermMgr-authorized URIs)
 * to dijun_ctrl_agent staging inbox via framed AF_UNIX IPC (zero normal_hap_data_file
 * FD passing, zero neverallow conflicts, supports single and multi-module --in-dir).
 * Caller retains ownership of fds[] (this function never closes fds[]). */
int ctrl_bridge_install_staged_fds(const int *fds,
                                   const char *const *filenames,
                                   size_t count,
                                   char *summary_out, size_t summary_cap);

/* Strict streaming parser for nlp_privacy.conf bytes (safe default 0 when no valid key). */
int ctrl_bridge_parse_nlp_privacy_text(const char *text, size_t len, int *out_mode);

/* Request allowlisted F-2/F-3 custom LUT preset/rollback/status via privileged dijun_ctrl_agent IPC. */
int ctrl_bridge_f2f3_lut_ctl(const char *action, const char *preset,
                             const char *lut_format,
                             char *json_out, size_t json_cap);

/* Step 3 five-stage controlled allowlist switches & lossless snapshot rollback over dijun_ctrl_agent IPC. */
int ctrl_bridge_get_5stage_state(char *json_out, size_t json_cap);
int ctrl_bridge_set_5stage_switch(const char *switch_name, const char *kv_params,
                                  char *json_out, size_t json_cap);
int ctrl_bridge_rollback_5stage(const char *switch_name, int force_baseline,
                                char *json_out, size_t json_cap);

/* AnCo Plan B (WO-P2-03) sandbox-safe status reader, strict .apk validator, and IPC controls */
int ctrl_bridge_anco_validate_apk_uri(const char *uri_or_path,
                                      char *norm_out, size_t norm_cap,
                                      char *err_out, size_t err_cap);
int ctrl_bridge_anco_get_status(char *json_out, size_t json_cap);
int ctrl_bridge_anco_ctl(const char *action, const char *arg,
                         char *json_out, size_t json_cap);
int ctrl_bridge_anco_install_apk(const char *apk_uri_or_path,
                                 char *json_out, size_t json_cap);
int ctrl_bridge_anco_uninstall_apk(const char *pkg_name,
                                   char *json_out, size_t json_cap);
int ctrl_bridge_anco_list_apks(char *json_out, size_t json_cap);

/* On-demand read-only log collector & mandatory sanitizer IPC calls */
int ctrl_bridge_log_ping(char *json_out, size_t json_cap);
int ctrl_bridge_log_estimate(const char *tier, char *json_out, size_t json_cap);
int ctrl_bridge_log_estimate_ex(const char *tier, const char *category,
                                char *json_out, size_t json_cap);
int ctrl_bridge_log_export(const char *tier, char *json_out, size_t json_cap);
int ctrl_bridge_log_export_ex(const char *tier, const char *category,
                              char *json_out, size_t json_cap);
int ctrl_bridge_log_start_record(char *json_out, size_t json_cap);
int ctrl_bridge_log_start_record_ex(const char *category,
                                    char *json_out, size_t json_cap);
int ctrl_bridge_log_record_status(char *json_out, size_t json_cap);
int ctrl_bridge_log_stop_and_pack(char *json_out, size_t json_cap);
int ctrl_bridge_log_cancel_record(char *json_out, size_t json_cap);
int ctrl_bridge_log_health_summary(char *json_out, size_t json_cap);
int ctrl_bridge_log_list_exports(char *json_out, size_t json_cap);
int ctrl_bridge_log_delete_export(const char *archive_name,
                                  char *json_out, size_t json_cap);

/* Local encrypted backup (`PAEOBK01`) sandbox-safe `--pass-fd` memory pipe IPC bridge.
 * ZERO fork()/execv() inside HAP sandbox: passphrase is written into an O_CLOEXEC
 * anonymous pipe, immediately wiped via ctrl_bridge_explicit_bzero(), and transferred
 * strictly as an SCM_RIGHTS file descriptor to the privileged local_backup daemon. */
#define CTRL_LOCAL_BACKUP_SOCKET_PATH "/dev/unix/socket/dijun/local_backup.v1"
#define CTRL_LOCAL_BACKUP_PASS_MIN    8U
#define CTRL_LOCAL_BACKUP_PASS_MAX    511U
#define CTRL_LOCAL_BACKUP_MAX_ARGS    24U
#define CTRL_LOCAL_BACKUP_MAX_JSON    16384U

#define CTRL_LB_DOM_APP_MANIFEST      (1U << 0)
#define CTRL_LB_DOM_USER_FILES        (1U << 1)
#define CTRL_LB_DOM_SYS_CONFIG        (1U << 2)
#define CTRL_LB_DOM_RECOVERY_META     (1U << 3)

typedef struct {
    const char *medium;          /* "hdc" | "otg" | "nas" */
    const char *out_dir;         /* optional for hdc/nas default, validated absolute if set */
    const char *backup_name;     /* optional safe leaf name */
    const char *otg_path;        /* required when medium == "otg" */
    const char *nas_url;         /* required when medium == "nas" */
    const char *app_manifest;    /* optional */
    const char *user_dir;        /* optional */
    const char *sys_config_dir;  /* optional */
    const char *recovery_dir;    /* optional */
    uint32_t    domains_mask;    /* CTRL_LB_DOM_* bitmask */
} ctrl_local_backup_req_t;

void ctrl_bridge_explicit_bzero(void *ptr, size_t len);
void ctrl_bridge_set_local_backup_socket_path(const char *sock_path);
int  ctrl_bridge_prepare_pass_pipe(const uint8_t *passphrase, size_t pass_len,
                                   int *out_read_fd);
int  ctrl_bridge_validate_local_backup_nas_url(const char *url,
                                               const char **out_err_code);
int  ctrl_bridge_build_local_backup_argv(const char *mode,
                                         const ctrl_local_backup_req_t *b_req,
                                         const char *archive_path,
                                         const char *restore_dir,
                                         const char *recovery_dir,
                                         int pass_fd,
                                         char **argv_out, size_t argv_cap,
                                         char *str_pool, size_t pool_cap,
                                         size_t *out_argc,
                                         const char **out_err_code);
int  ctrl_bridge_local_backup_backup_fd(const ctrl_local_backup_req_t *req,
                                        int pass_rfd,
                                        char *json_out, size_t json_cap);
int  ctrl_bridge_local_backup_restore_fd(const char *archive_path,
                                         const char *restore_dir,
                                         int verify_only,
                                         int pass_rfd,
                                         char *json_out, size_t json_cap);
int  ctrl_bridge_local_backup_backup_json_fd(const char *params_json,
                                             int pass_rfd,
                                             char *json_out, size_t json_cap);
int  ctrl_bridge_local_backup_restore_json_fd(const char *params_json,
                                              int pass_rfd,
                                              char *json_out, size_t json_cap);
int  ctrl_bridge_local_backup_backup(const ctrl_local_backup_req_t *req,
                                     const uint8_t *passphrase, size_t pass_len,
                                     char *json_out, size_t json_cap);
int  ctrl_bridge_local_backup_restore(const char *archive_path,
                                      const char *restore_dir,
                                      int verify_only,
                                      const uint8_t *passphrase, size_t pass_len,
                                      char *json_out, size_t json_cap);
int  ctrl_bridge_local_backup_inspect_recovery(const char *recovery_dir,
                                               char *json_out, size_t json_cap);

#ifdef __cplusplus
}
#endif

#endif
