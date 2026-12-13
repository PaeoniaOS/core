/* SPDX-License-Identifier: Apache-2.0
 * control_bridge.h - Sandboxed IPC Client Bridge for Desktop-Invisible
 * DijunControl.hap (com.dijun.control).
 *
 * Security & Hard Invariants:
 *   - Zero home launcher icon, zero resident background daemon
 *   - ZERO direct fork()+execv() inside HAP sandbox
 *   - ZERO direct writes to /data/vendor/dijun config files or /dev/block/by-name/misc
 *   - All privileged & log-collection operations traverse framed AF_UNIX
 *     SOCK_STREAM IPC with SO_PEERCRED verification on the on-demand agent
 *   - Strict Fail-Closed negative error codes (zero fake-success returns!)
 *   - Hardware safety clamps preserved:
 *       * CS40L26A VBST <= 64%, CLAB braking >= 4.5ms (45 deci-ms), F0 trim [-8, +8] Hz
 *       * Torch <= 500 mA (5 gears)
 *       * Charge limit [50, 100]%, Power cap {30, 45, 67, 90} W
 */
#ifndef DIJUN_CONTROL_BRIDGE_H
#define DIJUN_CONTROL_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CTRL_HAPTICS_MAX_PCT        64U
#define CTRL_HAPTICS_MIN_CLAB_DMS   45U   /* >= 4.5 ms rapid braking floor */
#define CTRL_HAPTICS_MAX_CLAB_DMS   120U  /* <= 12.0 ms */
#define CTRL_TORCH_MAX_GEAR         5U
#define CTRL_TORCH_MAX_MA           500U
#define CTRL_PURITY_MOD_COUNT       6U

typedef struct {
    /* Group 1: Performance, Display, Touch/AOD & Dual Skin Thermal Wall */
    uint32_t perf_mode;             /* 0=saver, 1=balance, 2=gaming(44.5C), 3=monster(47.0C) */
    uint32_t refresh_mode;          /* 0=ltpo_1_120, 1=high_120, 2=std_60 */
    uint32_t gpu_mode;              /* 0=dual_auto, 1=mali_prefer, 2=panvk_safe */
    uint32_t aod_5s_enabled;        /* 0 or 1 (single-tap 5s 1Hz AOD) */
    uint32_t force_aod_off;         /* 0 or 1 (hard post-test BRI=0 lock) */
    uint32_t double_tap_wake;       /* 0 or 1 (0x04 DT2W + lockscreen DT2S) */
    uint32_t game_touch_boost;      /* 0 or 1 */
    uint32_t edge_reject_level;     /* 0..3 */

    /* Group 2: Charging, PPS Full Unlock, Auto-Bypass & Battery Health */
    uint32_t charge_limit_pct;      /* 50..100 (default 100) */
    uint32_t bypass_80_enabled;     /* 0 or 1 (default 0) */
    uint32_t pps_full_unlock;       /* 0 or 1 (DIV_4 + smart_fv=0) */
    uint32_t power_cap_w;           /* 30, 45, 67, 90 */
    uint32_t night_temp_guard;      /* 0 or 1 */
    uint32_t reverse_10w_enabled;   /* 0 or 1 */
    uint32_t batt_capacity_pct;     /* live real SOC from pd_jeita_guard / sysfs */
    int32_t  batt_temp_deci_c;      /* live battery temp in 0.1 C */
    uint32_t batt_health_pct;       /* read-only telemetry (real cycle health) */
    uint32_t guard_online;          /* 1 iff live telemetry read from guard state or sysfs */
    uint32_t bypass_armed_live;     /* 1 iff kernel smart_chg endurance_pro is armed (bit 0==1) */
    uint32_t bypass_active_live;    /* 1 iff zero-current bypass stop-charge is actively engaged */
    uint32_t charge_enable_live;    /* live charge_enable vote (0=stopped, 1=charging) */
    uint32_t smart_chg_hex_live;    /* live smart_chg hex (e.g. 0x00500011 ON / 0x00500010 OFF) */

    /* Group 3: CS40L26A Haptics Studio (6 Presets + 4 Knobs), Audio & 5-Gear Torch */
    uint32_t haptics_preset;        /* 0..5 */
    uint32_t haptics_tap_pct;       /* 0..64 */
    uint32_t haptics_kbd_pct;       /* 0..64 */
    uint32_t haptics_ring_pct;      /* 0..64 */
    uint32_t clab_braking_dms;      /* 45..120 (4.5ms..12.0ms) */
    int32_t  f0_trim_hz;            /* -8..+8 Hz */
    uint32_t dual_spk_vocal_200;    /* 0 or 1 */
    uint32_t spatial_audio_on;      /* 0 or 1 */
    uint32_t usb_dac_bitperfect;    /* 0 or 1 */
    uint32_t torch_gear;            /* 0..5 */
    uint32_t torch_current_ma;      /* derived 0..500 mA */

    /* Group 4: Ultrasonic FP, Stealth, 6-Module Zero-Ad Purity & Comms */
    uint32_t fp_blind_unlock;       /* 0 or 1 */
    uint32_t dual_stealth_on;       /* 0 or 1 */
    uint32_t purity_flags[CTRL_PURITY_MOD_COUNT]; /* default all 1 */
    uint32_t hotspot_band;          /* 0=5g_compat, 1=6g_eht, 2=wifi_relay */
    uint32_t offline_caller_id;     /* 0 or 1 */
    uint32_t silent_call_rec;       /* 0 or 1 */
    uint32_t offline_nlp_on;        /* 0 or 1 */
    uint32_t esim_wake_seq;         /* monotonic on-demand eSIM wake counter */

    /* Group 5: 16GB Freeze Keepalive, Container, Storage & Smooth Reboot */
    uint32_t anco_auto_freeze;      /* 0 or 1 (default 1) */
    uint32_t emergency_flash_swap;  /* 0 or 1 (default 0 = zero flash wear) */
    uint32_t wireless_cast_enabled; /* 0 or 1 */
    uint32_t usb_eject_seq;         /* monotonic safe-eject counter */
    uint32_t usb_hdc_enabled;       /* 0 or 1 */
    uint32_t wireless_debug_on;     /* 0 or 1 */
    uint32_t usb_ncm_tether;        /* 0 or 1 */
    uint32_t last_reboot_target;    /* 0=none, 1=recovery, 2=fastbootd, 3=auto_ota */
} dijun_control_state_t;

void ctrl_bridge_set_paths(const char *vendor_dir, const char *misc_path,
                           const char *sysfs_root);

/* Override Unix Domain Socket paths.
 * - ctrl_bridge_set_socket_path(p): legacy combined override (sets both when non-empty;
 *   resets log -> dijun_log_agent and ctrl -> dijun_ctrl_agent when NULL/empty).
 * - ctrl_bridge_set_log_socket_path(p): overrides read-only log agent socket only.
 * - ctrl_bridge_set_ctrl_socket_path(p): overrides on-demand control agent socket only. */
void ctrl_bridge_set_socket_path(const char *sock_path);
void ctrl_bridge_set_log_socket_path(const char *sock_path);
void ctrl_bridge_set_ctrl_socket_path(const char *sock_path);

/* Sanitize & percent-decode a file:// or local package URI into a canonical local path.
 * Deduplicates HarmonyOS FileManager prefixes, rejects double-encoding, NUL, and '..'. */
int ctrl_bridge_sanitize_uri(const char *uri, char *out_path, size_t out_cap);

/* Ping on-demand privileged control agent (DIJUN_OP_PING on dijun_ctrl_agent) */
int ctrl_bridge_ctrl_ping(char *json_out, size_t json_cap);

/* Fetch live state JSON directly from on-demand privileged control agent (DIJUN_OP_GET_STATE) */
int ctrl_bridge_fetch_state_via_ipc(char *json_out, size_t json_cap);

/* Copy most recent Fail-Closed error message (UTF-8) */
void ctrl_bridge_get_last_error(char *out, size_t cap);

/* Read ROM version (via agent PING or read-only para fallback) */
int ctrl_bridge_get_rom_version(char *out, size_t cap);

int ctrl_bridge_load_state(dijun_control_state_t *out_state);

int ctrl_bridge_set_group1_perf_display(uint32_t perf_mode, uint32_t refresh_mode,
                                        uint32_t gpu_mode, uint32_t aod_5s,
                                        uint32_t force_aod_off, uint32_t dt2w,
                                        uint32_t game_touch, uint32_t edge_level);

int ctrl_bridge_set_group2_charging(uint32_t limit_pct, uint32_t bypass_80,
                                    uint32_t pps_unlock, uint32_t power_cap_w,
                                    uint32_t night_guard, uint32_t rev_10w);

int ctrl_bridge_set_group3_haptics_audio(uint32_t preset, uint32_t tap_pct,
                                         uint32_t kbd_pct, uint32_t ring_pct,
                                         uint32_t clab_dms, int32_t f0_trim_hz,
                                         uint32_t vocal_200, uint32_t spatial_on,
                                         uint32_t usb_dac_bp, uint32_t torch_gear);

int ctrl_bridge_set_group4_sec_purity_comms(uint32_t fp_blind, uint32_t stealth_on,
                                            uint32_t purity_mask_6bit, uint32_t hotspot_band,
                                            uint32_t caller_id, uint32_t call_rec,
                                            uint32_t offline_nlp, uint32_t wake_esim);

int ctrl_bridge_set_group5_system_maint(uint32_t anco_freeze, uint32_t emerg_swap,
                                        uint32_t wireless_cast, uint32_t trigger_usb_eject,
                                        uint32_t usb_hdc, uint32_t wireless_dbg,
                                        uint32_t usb_ncm);

/* Request one-shot 'DJBC' command via privileged IPC (Fail-Closed negative rc; zero direct misc write) */
int ctrl_bridge_arm_reboot_target(uint32_t target_mode, const char *ota_pkg_path,
                                  char *err_buf, size_t err_cap);

/* Request native package install (.hap/.hsp/.app/.apk) via IPC (Fail-Closed negative rc; zero fork/execv) */
int ctrl_bridge_dispatch_package_install(const char *pkg_uri_or_path,
                                         char *summary_out, size_t summary_cap);

/* Format full state as compact JSON (<= 1536B) for N-API -> ArkTS consumption */
int ctrl_bridge_state_to_json(char *json_out, size_t json_cap);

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
