/* SPDX-License-Identifier: Apache-2.0
 * dijun_ctrl_agent.h - On-demand oneshot privileged control agent for
 * PaeoniaOSDeviceServices.hap (org.paeoniaos.device.services) - R4P10-W4 slimmed & upgraded.
 *
 * Security & Architecture Contract:
 *   - On-demand socket-activated via OpenHarmony init (OHOS_SOCKET_dijun_ctrl_agent)
 *     using flat AF_UNIX SOCK_STREAM (/dev/unix/socket/dijun_ctrl_agent).
 *   - Zero resident background daemon: poll(listen_fd, wake_efd, idle_timeout_ms)
 *     auto-exits cleanly after <= 30s idle with fd_delta == 0.
 *   - Zero networking (no AF_INET/AF_INET6), zero chmod/fchmod/abort/emutls.
 *   - Multi-layer peer authentication:
 *       1. Kernel SELinux dijun_ctrl_socket (only org.paeoniaos.device.services domain allowed)
 *       2. SO_PEERCRED + pinned /proc/<pid> dirfd (stat starttime anti-PID-reuse,
 *          status ruid/euid/suid/fsuid match, exact argv[0] == org.paeoniaos.device.services)
 *       3. SO_PEERSEC context verification (u:r:/o:r: system_basic_hap / dijun_control_hap)
 *   - Slimmed allowlist (zero 0-consumer shell configs); preserves #365/#379 chains
 *     (SGM37864 torch, audio_profile.conf mirror, nlp_privacy.conf safe default 0).
 *   - Adds R4P10-W4 capabilities:
 *       * 256-level Weber-Fechner gamma torch + flash_therm derate + dual-CCT gate
 *       * Advanced Reboot contract (Recovery/Fastbootd -> DJBC; Bootloader -> NEVER DJBC)
 *       * Zero-extra-daemon Game Assistant bridge -> atomic game_bridge.state
 *       * Instant oneshot dijun_privacy_apply trigger on privacy_state.conf update
 */
#ifndef DIJUN_CTRL_AGENT_H
#define DIJUN_CTRL_AGENT_H

#include "dijun_game_bridge.h"
#include "dijun_log_ipc.h"
#include "dijun_torch_math.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    pid_t pid;
    uid_t uid;
    gid_t gid;
} dijun_ctrl_peer_cred_t;

typedef enum {
    DIJUN_CTRL_PEER_ROLE_NONE       = 0,
    DIJUN_CTRL_PEER_ROLE_SYSTEM_APP = 1, /* system_basic_hap / dijun_control_hap (PaeoniaOSDeviceServices) */
    DIJUN_CTRL_PEER_ROLE_OMNISU_CLI = 2  /* uid=0 + exact u:r:omnisu_root:s0 + allowlisted controlled CLI */
} dijun_ctrl_peer_role_t;

typedef int (*dijun_ctrl_peer_cred_fn)(int client_fd, dijun_ctrl_peer_cred_t *out, void *ctx);
typedef int (*dijun_ctrl_peer_sec_fn)(int client_fd, char *sec_out, size_t sec_cap, void *ctx);
typedef int (*dijun_ctrl_install_hook_fn)(const char *resolved_pkg_path,
                                          char *msg_out, size_t msg_cap, void *ctx);
typedef int (*dijun_ctrl_anco_hook_fn)(const char *action, const char *arg,
                                       char *resp_json, size_t resp_cap, void *ctx);
typedef int (*dijun_ctrl_privacy_hook_fn)(const char *state_path,
                                          char *msg_out, size_t msg_cap, void *ctx);
typedef int (*dijun_ctrl_reboot_hook_fn)(const char *reboot_arg,
                                         char *msg_out, size_t msg_cap, void *ctx);
typedef void (*dijun_ctrl_torch_recheck_hook_fn)(uint64_t snap_epoch, void *ctx);
typedef int  (*dijun_ctrl_torch_write_hook_fn)(int fdir_fd, const char *node, const char *payload, void *ctx);
typedef int  (*dijun_ctrl_wave_h2_hook_fn)(uint32_t feature, int32_t value, void *ctx);

/* Track-3 aligned Wave H2 display feature IDs (mirrors dijun_drm.h enum dijun_wave_h2_display_feature) */
#define DIJUN_WAVE_H2_FEAT_DC_DIMMING         1U
#define DIJUN_WAVE_H2_FEAT_GIR_UNIFORMITY     2U
#define DIJUN_WAVE_H2_FEAT_DBI_THERMAL_COMP   3U
#define DIJUN_WAVE_H2_FEAT_CIE2015_WHITEPOINT 4U
#define DIJUN_WAVE_H2_FEAT_TRUETONE_ENABLE    5U
#define DIJUN_WAVE_H2_FEAT_ULTRA_DARK_FLOOR          6U
#define DIJUN_WAVE_H2_FEAT_PAPER_MATTE_EBOOK         7U
#define DIJUN_WAVE_H2_FEAT_MULTI_SCREEN_SAME_COLOR   8U
#define DIJUN_WAVE_H2_FEAT_COLOR_MODE_PRESET         9U

#define DIJUN_AOD_IPC_DEFAULT_SOCK            "/data/vendor/display/aod_ipc.sock"
#define DIJUN_COLOR_RUNTIME_STATE_FILE        "display_color_runtime.state"
#define DIJUN_MI_DISP_DC_BL_MAX               16383U
#define DIJUN_MI_DISP_GIR_POLICY_OFF          0U
#define DIJUN_MI_DISP_GIR_POLICY_ON           1U
#define DIJUN_MI_DISP_GIR_POLICY_AUTO_BL      2U
#define DIJUN_MI_DISP_DBI_TEMP_MIN            20U
#define DIJUN_MI_DISP_DBI_TEMP_MAX            52U
#define DIJUN_MI_DISP_BL_FLOOR_MIN            15U
#define DIJUN_MI_DISP_BL_FLOOR_MAX            411U
#define DIJUN_MI_DISP_COLOR_MODE_PRESET_MAX   3U

typedef struct {
    uint32_t multi_screen_same_color; /* 0..1 (multi_screen_same_color / cie2015_enable; default 1) */
    uint32_t color_mode_preset;       /* 0=Pro CIE2015, 1=Vivid, 2=Bright, 3=Standard sRGB; default 0 */
    uint32_t dc_enable;               /* 0..1 (dc / dc_enable) */
    uint32_t dc_backlight;            /* 0..16383 (dc_backlight) */
    uint32_t gir_policy;              /* 0=OFF, 1=ON, 2=AUTO_BL (gir_policy) */
    uint32_t dbi_enable;              /* 0..1 (dbi_enable) */
    uint32_t dbi_raw;                 /* 0 or 20..52 (dbi_raw; omitted when 0) */
    uint32_t cie2015_d75;             /* 0=D65, 1=D75 (cie2015_d75) */
    uint32_t nonblank_bl_floor_hw;    /* 0 or 15..411 (nonblank_bl_floor_hw) */
    uint32_t truetone_enable;         /* 0..1 (truetone_enable) */
    uint32_t paper_matte_ebook;       /* 0..1 (paper_matte_ebook) */
} dijun_ctrl_display_policy_t;

typedef struct {
    uint32_t present;                 /* 1 if display_color_runtime.state was read */
    uint32_t cie2015_active;          /* 0|1 */
    char     cie2015_source[32];      /* persist|vendor_o2s|fallback_none */
    char     cie2015_lut_file[64];    /* basename or "none" */
    uint32_t dc_hw_supported;         /* 0|1 */
    uint32_t flatmode_hw_supported;   /* 0|1 */
    uint32_t dbi_hw_val;              /* current kernel DBI band/val */
    uint32_t ambient_cct_k;           /* 0 if unready, else 2500..8500 */
    uint32_t policy_synced;           /* 0|1 */
} dijun_ctrl_display_runtime_t;

typedef struct {
    char  proc_root[256];              /* Default "/proc" */
    char  allowed_cmdline[128];        /* Default "org.paeoniaos.device.services" */
    int   allow_root_uid;              /* Default 1 (local root diagnostics) */
    int   require_cmdline_for_root;    /* Default 0 */
    int   allow_ohos_app_uid_range;    /* Default 1 (OHOS app UID ranges only) */
    int   has_explicit_uid;            /* Optional exact UID allow (host tests) */
    uid_t explicit_uid;
    int   require_cmdline_for_explicit;/* Default 1 */
    int   require_peersec;             /* 1 = Fail-Closed if SO_PEERSEC absent/mismatched */
    int   require_peersec_for_root;    /* Default 0 */
    dijun_ctrl_peer_cred_fn peer_cred_fn;
    void                   *peer_cred_ctx;
    dijun_ctrl_peer_sec_fn  peer_sec_fn;
    void                   *peer_sec_ctx;
} dijun_ctrl_peer_policy_t;

typedef struct {
    dijun_ctrl_peer_policy_t   policy;
    char                       vendor_dir[256];       /* Default "/data/vendor/dijun" */
    char                       default_conf_dir[256]; /* Default "/vendor/etc/dijun" */
    char                       sysfs_root[256];       /* Default "/sys" */
    char                       misc_path[256];        /* Default "/dev/block/by-name/misc" */
    char                       torch_lock_path[256];  /* Default "/data/vendor/dijun_torch.lock" */
    char                       pkg_installer_bin[256];/* Default "/vendor/bin/dijun_pkg_direct_install" */
    char                       privacy_apply_bin[256];/* Default "/vendor/bin/dijun_privacy_apply" */
    char                       privacy_rules_path[256];/* Default "/vendor/etc/dijun/privacy_rules_130.conf" */
    char                       param_bin[256];        /* Default "/system/bin/param" */
    char                       boot_id_path[256];     /* Default "/proc/sys/kernel/random/boot_id" */
    char                       pkg_allowed_root[256]; /* Optional extra allowed root (tests) */
    char                       ota_allowed_root[256]; /* Default "/data/ota_package" */
    uint32_t                   idle_timeout_ms;       /* Default 30000 ms (capped at 30000) */
    uint32_t                   io_timeout_ms;         /* Default 120000 ms (for large APK installs) */
    uint32_t                   install_timeout_ms;    /* Default 115000 ms */
    uint32_t                   privacy_timeout_ms;    /* Default 15000 ms (bounded subprocess timeout) */
    uint32_t                   torch_therm_poll_ms;   /* Default 2000 ms (periodic thermal monitor while torch ON) */
    uint32_t                   max_workers;           /* Default 4 (capped at 8) */
    dijun_ctrl_install_hook_fn install_hook;          /* NULL = execv pkg_installer_bin */
    void                      *install_hook_ctx;
    dijun_ctrl_privacy_hook_fn privacy_apply_hook;    /* NULL = execv privacy_apply_bin */
    void                      *privacy_apply_hook_ctx;
    char                       shared_hald8_color_dir[256]; /* Default "/dev/unix/socket/dijun" */
    char                       f2f3_overlay_dir[256]; /* Optional RO F-2/F-3 overlays dir */
    char                       anco_freezer_sock[256];    /* Default "/data/vendor/dijun/anco_freezer.sock" */
    char                       anco_native_ctl_bin[256];  /* Deprecated (P0-03): defaults empty; legacy LXC fallback removed */
    char                       anco_apk_install_bin[256]; /* Default "/vendor/bin/dijun_anco_opt1_pkg_ctl" */
    char                       anco_isulad_sock[256];     /* Default "/data/service/el1/public/rgm_engine/isula/isulad.sock" */
    char                       anco_stage_host_dir[256];  /* Default "/data/virt_service/rgm_hmos/anco_hmos_data/local/tmp/dijun_pkg_stage" */
    char                       anco_container_name[64];   /* Default "rgm_hmos" */
    char                       anco_installed_dir[256];   /* Default "/data/virt_service/installed" */
    char                       anco_gms_ctl_bin[256];     /* Default "/vendor/bin/dijun_anco_gms_overlay_ctl" */
    char                       anco_gms_root[256];        /* Optional --root override for host tests */
    dijun_ctrl_anco_hook_fn    anco_hook;                 /* Optional test hook */
    void                      *anco_hook_ctx;
    dijun_ctrl_reboot_hook_fn  reboot_hook;           /* NULL = execv param set ohos.startup.powerctrl */
    void                      *reboot_hook_ctx;
    char                       privacy_state_dir[256]; /* Optional dedicated privacy data dir (default /data/vendor/dijun_privacy on device) */
    dijun_ctrl_torch_recheck_hook_fn torch_recheck_before_write_hook; /* Test-only deterministic barrier hook */
    void                      *torch_recheck_hook_ctx;
    dijun_ctrl_torch_write_hook_fn   torch_write_node_hook;           /* Optional test hook for -EIO fault injection */
    void                      *torch_write_node_hook_ctx;
    int                        enable_ext_torch_inotify;              /* Default 1: event-driven zero-poll watch */
    char                       ext_torch_state_file[64];              /* Default "torch_ext_power.state" */
    char                       display_policy_dir[256];               /* Default "/data/vendor/display" */
    char                       aod_ipc_sock[256];                     /* Default "/data/vendor/display/aod_ipc.sock" */
    dijun_ctrl_wave_h2_hook_fn display_wave_h2_hook;                  /* Optional Wave H2 test hook (NULL => live aod_ipc.sock dgram) */
    void                      *display_wave_h2_hook_ctx;
    /* Bounded streaming package staging overrides (zero defaults => device Enforcing=1 safe values) */
    char                       pkg_stage_root[256];                   /* Default "" => <vendor_dir>/pkg_inbox (dijun_sidecar_data_file) */
    char                       pkg_work_root[256];                    /* Optional --work-root forwarded to pkg_installer_bin (tests) */
    char                       pkg_cert_dir[256];                     /* Optional --cert-dir forwarded to pkg_installer_bin (tests) */
    uint64_t                   stage_max_file_bytes;                  /* Default 0 => 2 GiB */
    uint64_t                   stage_max_batch_bytes;                 /* Default 0 => 4 GiB */
    uint32_t                   stage_io_timeout_ms;                   /* Default 0 => 30000 ms per frame */
    dijun_ctrl_install_hook_fn install_dir_hook;                      /* Optional test hook for --in-dir <stage_dir> */
    void                      *install_dir_hook_ctx;
    char                       gpu_conf_mirror_dir[256];              /* Default "/dev/dijun_gpu_conf" (isolated_gpu RO mirror) */
} dijun_ctrl_cfg_t;

typedef struct {
    char action[16];     /* "enable" | "rollback" | "status" */
    char preset[64];     /* "open_warm_editorial" | "open_cool_cinema" | "open_neutral_baseline" */
    char lut_format[8];  /* "cube" | "raw" */
    int  default_style;  /* -1 (preserve existing / 0) or 0..3 */
} dijun_f2f3_lut_req_t;

typedef struct dijun_ctrl_server dijun_ctrl_server_t;

void dijun_ctrl_policy_defaults(dijun_ctrl_peer_policy_t *pol);
void dijun_ctrl_cfg_defaults(dijun_ctrl_cfg_t *cfg);

/* Multi-layer peer authentication (SO_PEERCRED + /proc/<pid> + SO_PEERSEC). */
int dijun_ctrl_verify_peer(int client_fd, const dijun_ctrl_peer_policy_t *pol,
                           dijun_ctrl_peer_cred_t *out_cred,
                           char *reason_out, size_t reason_cap);
int dijun_ctrl_verify_peer_ex(int client_fd, const dijun_ctrl_peer_policy_t *pol,
                              dijun_ctrl_peer_cred_t *out_cred,
                              dijun_ctrl_peer_role_t *out_role,
                              char *reason_out, size_t reason_cap);

/* Validate allowlisted config filename and hardware-safe key=value body. */
int dijun_ctrl_validate_conf(const char *filename, const char *body,
                             char *err_out, size_t err_cap);

/* Parse nlp_privacy.conf bytes aligned 1:1 with dijun_gnss_bridge. */
int dijun_ctrl_parse_nlp_privacy_text(const char *text, size_t len, int *out_mode);

/* Event-driven SGM37864 256-level + thermal derate + conditional dual-CCT controller. */
int dijun_ctrl_apply_torch_256(const dijun_ctrl_cfg_t *cfg,
                               uint32_t level_0_255, uint32_t cct_0_100,
                               dijun_torch_solution_t *sol_out,
                               char *err_out, size_t err_cap);
int dijun_ctrl_apply_torch_256_ex(const dijun_ctrl_cfg_t *cfg,
                                  uint32_t level_0_255, uint32_t cct_0_100,
                                  uint32_t power_owner, uint32_t flags,
                                  dijun_torch_solution_t *sol_out,
                                  char *err_out, size_t err_cap);

#ifndef DIJUN_TORCH_FLAG_RESTORE_REMEMBERED
#define DIJUN_TORCH_FLAG_RESTORE_REMEMBERED (1U << 3)
#endif
#ifndef DIJUN_TORCH_DEFAULT_REMEMBERED_CCT
#define DIJUN_TORCH_DEFAULT_REMEMBERED_CCT  50U
#endif

typedef struct {
    uint32_t requested_cct;     /* 0..100 (0=warm, 50=neutral, 100=cool) */
    uint32_t effective_cct;     /* 50 when dual_cct_verified==0 */
    uint32_t dual_cct_verified; /* 0 or 1 (requires xrisp_flash_torch_dual_curr + CIT) */
    uint32_t led_polarity;      /* 0: LED1=Cool/LED2=Warm, 1: swapped */
    uint32_t led1_permille;     /* 0..1000; invariant led1_permille + led2_permille == 1000 */
    uint32_t led2_permille;     /* 0..1000 */
    uint32_t led1_ma;           /* <= 250 mA per channel */
    uint32_t led2_ma;           /* <= 250 mA per channel */
    uint32_t total_ma;          /* <= 500 mA total */
} dijun_torch_cct_plan_t;

/* Compute backward-compatible dual-channel CCT split (WAVE-TORCH-CCT reservation).
 * Strictly enforces 500/500 symmetric safe split when dual_cct_verified==0 and
 * per-channel <=250 mA / total <=500 mA invariants in all modes. */
int dijun_ctrl_compute_torch_cct_plan(uint32_t total_ma, uint32_t cct_0_100,
                                      uint32_t dual_cct_verified, uint32_t led_polarity,
                                      dijun_torch_cct_plan_t *out);

/* Parse SET_TORCH requests including b000027 system_restore / restore_remembered=1. */
int dijun_ctrl_parse_torch_request_v2(const char *req,
                                      uint32_t *out_level,
                                      uint32_t *out_cct,
                                      uint32_t *out_owner,
                                      uint32_t *out_flags);

/* Read board-level torch dual-CCT verification flag (read-only; never writable via WRITE_CONF). */
void dijun_ctrl_read_torch_capability(const dijun_ctrl_cfg_t *cfg,
                                      uint32_t *dual_cct_verified_out,
                                      uint32_t *led_polarity_out);

typedef struct {
    char    flash_source_path[384];
    char    flash_zone_name[64];
    char    flash_zone_type[64];
    long    flash_raw_val;
    int32_t flash_temp_mc;
    int     flash_errno;
    char    scan_method[32];
    char    chassis_source_path[384];
    char    chassis_zone_name[64];
    char    chassis_zone_type[64];
    long    chassis_raw_val;
    int32_t chassis_temp_mc;
    int     chassis_errno;
    int32_t effective_temp_mc;
} dijun_torch_therm_diag_t;

/* Read flash_therm + board chassis NTC (quiet_therm/battery) with strict SoC junction rejection. */
int dijun_ctrl_read_flash_therm_diag(const dijun_ctrl_cfg_t *cfg,
                                     dijun_torch_therm_diag_t *diag_out);

/* Read flash_therm temperature in millidegrees Celsius (negative errno if unavailable). */
int dijun_ctrl_read_flash_therm_mc(const dijun_ctrl_cfg_t *cfg, int32_t *temp_mc_out);

/* Read battery health SOH % (prefers fg_master/ui_soh 1..100, falls back to
 * charge_full/charge_full_design; returns 0 on failure, NEVER fabricates 100). */
uint32_t dijun_ctrl_read_batt_health_pct(const dijun_ctrl_cfg_t *cfg);

/* P4 write-only xrisp_flash_* sysfs probe (fstatat/O_WRONLY contract; NEVER reads write-only nodes). */
int dijun_ctrl_probe_torch_sysfs_wo_safe(const dijun_ctrl_cfg_t *cfg, int *has_dual_node_out);

/* Returns 1 when err (-EIO / EIO) matches XRING O1 write-only xrisp_flash_* .show==NULL read contract. */
int dijun_ctrl_is_expected_wo_sysfs_read_err(int err);

/* Validate & execute advanced power action (Bootloader MUST NEVER touch DJBC/misc). */
int dijun_ctrl_exec_power_action(const dijun_ctrl_cfg_t *cfg,
                                 const char *action, int confirmed,
                                 int *wrote_djbc_out,
                                 char *msg_out, size_t msg_cap);

/* Validate & canonicalize target package path against symlinks & allowed roots. */
int dijun_ctrl_resolve_pkg_path(const dijun_ctrl_cfg_t *cfg, const char *req_path,
                                char *resolved_out, size_t resolved_cap,
                                char *err_out, size_t err_cap);

/* Validate package path via component-by-component openat(O_NOFOLLOW) anchored
 * at canonical allowlist root and return an open pinned fd + explicit type.
 * On return 0, caller owns *out_pinned_fd (>= 0) and must close() it. */
int dijun_ctrl_resolve_pkg_path_pinned(const dijun_ctrl_cfg_t *cfg, const char *req_path,
                                       char *resolved_out, size_t resolved_cap,
                                       int *out_is_dir, int *out_pinned_fd,
                                       char *err_out, size_t err_cap);

/* Validate staged package basename against strict ^[A-Za-z0-9._-]+\.(hap|hsp|app|apk)$ whitelist
 * (multi_file_batch != 0 restricts extensions strictly to .hap/.hsp). */
int dijun_ctrl_validate_stage_filename(const char *name, int multi_file_batch);

/* Validate AUTO_OTA package path against allowed root, suffix, final & intermediate symlinks. */
int dijun_ctrl_validate_ota_path(const dijun_ctrl_cfg_t *cfg, const char *ota_p,
                                 int enforce_djbc_max40,
                                 char *err_out, size_t err_cap);

/* Parse & strictly validate allowlisted F-2/F-3 LUT control request (zero '..', symlink, '.wmfw'). */
int dijun_ctrl_parse_f2f3_lut_req(const char *payload,
                                  dijun_f2f3_lut_req_t *out_req,
                                  char *err_out, size_t err_cap);

/* Apply allowlisted F-2/F-3 LUT preset, rollback, or status atomically (0644, zero chmod/fchmod). */
int dijun_ctrl_apply_f2f3_lut(const dijun_ctrl_cfg_t *cfg,
                              const dijun_f2f3_lut_req_t *req,
                              char *resp_json, size_t resp_cap,
                              char *err_out, size_t err_cap);

/* Handle allowlisted AnCo Plan B (WO-P2-03) control actions. */
int dijun_ctrl_handle_anco_ctl(const dijun_ctrl_cfg_t *cfg,
                               const char *req_payload,
                               char *resp_json, size_t resp_cap,
                               char *err_out, size_t err_cap);
void dijun_ctrl_reset_anco_enable_epoch(void);

/* Track-3 / b000030 T2 aligned mi_disp_policy.conf & display_color_runtime.state control. */
void dijun_ctrl_display_policy_defaults(dijun_ctrl_display_policy_t *out);
int  dijun_ctrl_parse_display_policy(const char *body,
                                     dijun_ctrl_display_policy_t *out,
                                     char *err_out, size_t err_cap);
int  dijun_ctrl_format_display_policy(const dijun_ctrl_display_policy_t *pol,
                                      char *out, size_t cap);
void dijun_ctrl_display_runtime_defaults(dijun_ctrl_display_runtime_t *out);
int  dijun_ctrl_parse_display_runtime(const char *body,
                                      dijun_ctrl_display_runtime_t *out);
int  dijun_ctrl_read_display_runtime(const dijun_ctrl_cfg_t *cfg,
                                     dijun_ctrl_display_runtime_t *out);
int  dijun_ctrl_apply_wave_h2_display(const dijun_ctrl_cfg_t *cfg,
                                      const char *req_payload,
                                      char *resp_json, size_t resp_cap,
                                      char *err_out, size_t err_cap);

/* Step 3 five-stage + G3-BENCH 8-switch controlled allowlist & lossless snapshot rollback
 * under Enforcing=1 (dijun_sidecar_data_file owned by dijun_ctrl_agent; Option 2a allows
 * controlled omnisu_root CLI access strictly for allowlisted switch/state/rollback opcodes):
 *   bit 0: fas_dvfs   -> fas_dvfs.conf
 *   bit 1: dpu_veu    -> dpu_offload.conf (incremental key patch, preserves sibling keys)
 *   bit 2: npu_oss    -> npu_oss_switch.conf
 *   bit 3: vpu_oss    -> vpu_engine.conf (incremental key patch, preserves OSS_LIB_PATH & QP/RC)
 *   bit 4: gpu_dual   -> gpu_engine.conf (strict auto_fallback=0, per-proc/profile, force-baseline)
 *   bit 5: vpp        -> vpu_engine.conf (DIJUN_VPP_AIE_POLICY / DIJUN_VPP_DYN_HDR_POLICY; alias vpp_aie_dyn_hdr)
 *   bit 6: cb1_nscale -> process env DIJUN_CB1_NSCALE_ENABLE (no conf file; default OFF)
 *   bit 7: xplayer    -> runtime API enable_slice_identifier (no conf file; default OFF -ENOTSUP) */
#define DIJUN_5STAGE_BIT_FAS_DVFS   (1U << 0)
#define DIJUN_5STAGE_BIT_DPU_VEU    (1U << 1)
#define DIJUN_5STAGE_BIT_NPU_OSS    (1U << 2)
#define DIJUN_5STAGE_BIT_VPU_OSS    (1U << 3)
#define DIJUN_5STAGE_BIT_GPU_DUAL   (1U << 4)
#define DIJUN_5STAGE_BIT_ALL        0x1FU
#define DIJUN_5STAGE_BIT_VPP        (1U << 5)
#define DIJUN_5STAGE_BIT_CB1_NSCALE (1U << 6)
#define DIJUN_5STAGE_BIT_XPLAYER    (1U << 7)
#define DIJUN_G3_8SWITCH_BIT_ALL    0xFFU

int  dijun_ctrl_get_5stage_state(const dijun_ctrl_cfg_t *cfg,
                                 char *resp_json, size_t resp_cap,
                                 char *err_out, size_t err_cap);
int  dijun_ctrl_set_5stage_switch(const dijun_ctrl_cfg_t *cfg,
                                  const char *req_payload,
                                  char *resp_json, size_t resp_cap,
                                  char *err_out, size_t err_cap);
int  dijun_ctrl_rollback_5stage(const dijun_ctrl_cfg_t *cfg,
                                const char *req_payload,
                                char *resp_json, size_t resp_cap,
                                char *err_out, size_t err_cap);
int  dijun_ctrl_sync_gpu_mirror(const dijun_ctrl_cfg_t *cfg);

/* Standalone AF_UNIX SOCK_STREAM bind using umask (ZERO chmod/fchmod). */
int dijun_ctrl_bind_unix_socket(const char *sock_path, mode_t mode);

/* Adopt OpenHarmony init-created socket fd from env (OHOS_SOCKET_dijun_ctrl_agent). */
int dijun_ctrl_adopt_env_socket(const char *env_name);

dijun_ctrl_server_t *dijun_ctrl_server_create(const dijun_ctrl_cfg_t *cfg,
                                              int listen_fd,
                                              int owns_listen_fd);
int  dijun_ctrl_server_run(dijun_ctrl_server_t *srv);
void dijun_ctrl_server_stop(dijun_ctrl_server_t *srv);
void dijun_ctrl_server_destroy(dijun_ctrl_server_t *srv);

void dijun_ctrl_server_get_stats(dijun_ctrl_server_t *srv,
                                 uint64_t *accepted_out,
                                 uint64_t *rejected_cred_out,
                                 uint64_t *handled_ok_out,
                                 uint64_t *poll_wakeups_out);
/* Format compact SET_TORCH JSON reply strictly < 256 B (returns byte len or -EMSGSIZE). */
int dijun_ctrl_format_torch_reply_json(const dijun_torch_solution_t *sol,
                                       int is_probe, int is_sync_off,
                                       int is_force_off, int is_restore,
                                       uint32_t owner, char *out, size_t cap);

uint64_t dijun_ctrl_server_get_torch_ticks(dijun_ctrl_server_t *srv);
uint64_t dijun_ctrl_server_get_torch_epoch_aborts(dijun_ctrl_server_t *srv);
uint64_t dijun_ctrl_server_get_ext_torch_restores(dijun_ctrl_server_t *srv);
int      dijun_ctrl_server_is_torch_active(dijun_ctrl_server_t *srv);
/* Process an external torch OFF/ON transition (event-driven, zero polling/I2C churn). */
int      dijun_ctrl_server_handle_external_torch_transition(dijun_ctrl_server_t *srv,
                                                            int ext_powered,
                                                            uint32_t ext_level_hint,
                                                            dijun_torch_solution_t *sol_out);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_CTRL_AGENT_H */
