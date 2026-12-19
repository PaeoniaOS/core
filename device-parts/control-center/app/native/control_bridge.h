/* SPDX-License-Identifier: Apache-2.0
 * control_bridge.h - Sandboxed IPC Client Bridge for UniOHOSDeviceServices.hap (org.uniohos.device.services).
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

    /* Section 2: audio_haptics (USB DAC + SpatialDap DAX3 + BT Spatial/HT Contract B + CS40L26A) */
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
    uint32_t torch_thermal_state;   /* 0=normal, 1=55C derate, 2=65C clamp */
    uint32_t game_bridge_active;    /* 0 or 1 */
    char     game_bridge_bundle[96];
    uint32_t game_bridge_rate_hz;   /* 135, 240, or 300 */
    uint32_t last_reboot_target;    /* 0=none, 1=recovery, 2=fastbootd, 3=auto_ota */
} dijun_control_state_t;

void ctrl_bridge_set_paths(const char *vendor_dir, const char *misc_path,
                           const char *sysfs_root);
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

/* 256-level stepless torch + backward-compatible 0..5 gear IPC */
int ctrl_bridge_set_torch(uint32_t level_0_255, uint32_t cct_0_100,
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

/* Direct package install (.hap/.hsp/.app/.apk) via IPC */
int ctrl_bridge_dispatch_package_install(const char *pkg_uri_or_path,
                                         char *summary_out, size_t summary_cap);

/* Strict streaming parser for nlp_privacy.conf bytes (safe default 0 when no valid key). */
int ctrl_bridge_parse_nlp_privacy_text(const char *text, size_t len, int *out_mode);

/* Request allowlisted F-2/F-3 custom LUT preset/rollback/status via privileged dijun_ctrl_agent IPC. */
int ctrl_bridge_f2f3_lut_ctl(const char *action, const char *preset,
                             const char *lut_format,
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
int ctrl_bridge_log_export(const char *tier, char *json_out, size_t json_cap);
int ctrl_bridge_log_start_record(char *json_out, size_t json_cap);
int ctrl_bridge_log_record_status(char *json_out, size_t json_cap);
int ctrl_bridge_log_stop_and_pack(char *json_out, size_t json_cap);
int ctrl_bridge_log_cancel_record(char *json_out, size_t json_cap);

#ifdef __cplusplus
}
#endif

#endif
