/* SPDX-License-Identifier: Apache-2.0
 * dijun_ctrl_agent.h - On-demand oneshot privileged control agent for
 * UniOHOSDeviceServices.hap (org.uniohos.device.services) - R4P10-W4 slimmed & upgraded.
 *
 * Security & Architecture Contract:
 *   - On-demand socket-activated via OpenHarmony init (OHOS_SOCKET_dijun_ctrl_agent)
 *     using flat AF_UNIX SOCK_STREAM (/dev/unix/socket/dijun_ctrl_agent).
 *   - Zero resident background daemon: poll(listen_fd, wake_efd, idle_timeout_ms)
 *     auto-exits cleanly after <= 30s idle with fd_delta == 0.
 *   - Zero networking (no AF_INET/AF_INET6), zero chmod/fchmod/abort/emutls.
 *   - Multi-layer peer authentication:
 *       1. Kernel SELinux dijun_ctrl_socket (only org.uniohos.device.services domain allowed)
 *       2. SO_PEERCRED + pinned /proc/<pid> dirfd (stat starttime anti-PID-reuse,
 *          status ruid/euid/suid/fsuid match, exact argv[0] == org.uniohos.device.services)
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

typedef struct {
    char  proc_root[256];              /* Default "/proc" */
    char  allowed_cmdline[128];        /* Default "org.uniohos.device.services" */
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

/* Read board-level torch dual-CCT verification flag (read-only; never writable via WRITE_CONF). */
void dijun_ctrl_read_torch_capability(const dijun_ctrl_cfg_t *cfg,
                                      uint32_t *dual_cct_verified_out,
                                      uint32_t *led_polarity_out);

/* Read flash_therm temperature in millidegrees Celsius (-1 if unavailable). */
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
uint64_t dijun_ctrl_server_get_torch_ticks(dijun_ctrl_server_t *srv);
uint64_t dijun_ctrl_server_get_torch_epoch_aborts(dijun_ctrl_server_t *srv);
int      dijun_ctrl_server_is_torch_active(dijun_ctrl_server_t *srv);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_CTRL_AGENT_H */
