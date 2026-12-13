/* SPDX-License-Identifier: Apache-2.0
 * dijun_ctrl_agent.h - On-demand oneshot privileged control agent for
 * DijunControl.hap (com.dijun.control).
 *
 * Security & Architecture Contract (MOD11-W6 / #11.1):
 *   - On-demand socket-activated via OpenHarmony init (OHOS_SOCKET_dijun_ctrl_agent)
 *     using flat AF_UNIX SOCK_STREAM (/dev/unix/socket/dijun_ctrl_agent).
 *   - Zero resident background daemon: poll(listen_fd, wake_efd, idle_timeout_ms)
 *     auto-exits cleanly after <= 30s idle with fd_delta == 0.
 *   - Zero networking (no AF_INET/AF_INET6), zero chmod/fchmod/abort/emutls.
 *   - Multi-layer peer authentication:
 *       1. Kernel SELinux dijun_ctrl_socket (only com.dijun.control domain allowed)
 *       2. SO_PEERCRED + pinned /proc/<pid> dirfd (stat starttime anti-PID-reuse,
 *          status ruid/euid/suid/fsuid match, exact argv[0] == com.dijun.control)
 *       3. SO_PEERSEC context verification (u:r:system_basic_hap:s0 / u:r:dijun_control_hap:s0)
 *   - Absorbs legitimate hardware controls from retired dijun_sovereign_daemon
 *     (fp_mode.conf, charging_policy.conf/bypass_80, privacy_state.conf).
 *   - Strictly decoupled from UniSU (kernel privilege / HDC Root) and read-only
 *     dijun_log_collector_agent (log opcodes 2..7 rejected -ENOTSUP).
 */
#ifndef DIJUN_CTRL_AGENT_H
#define DIJUN_CTRL_AGENT_H

#include "dijun_log_ipc.h"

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

typedef struct {
    char  proc_root[256];              /* Default "/proc" */
    char  allowed_cmdline[128];        /* Default "com.dijun.control" */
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
    char                       pkg_installer_bin[256];/* Default "/vendor/bin/dijun_pkg_direct_install" */
    char                       pkg_allowed_root[256]; /* Optional extra allowed root (tests) */
    char                       ota_allowed_root[256]; /* Default "/data/ota_package" */
    uint32_t                   idle_timeout_ms;       /* Default 30000 ms (capped at 30000) */
    uint32_t                   io_timeout_ms;         /* Default 120000 ms (for large APK installs) */
    uint32_t                   install_timeout_ms;    /* Default 115000 ms */
    uint32_t                   max_workers;           /* Default 4 (capped at 8) */
    dijun_ctrl_install_hook_fn install_hook;          /* NULL = execv pkg_installer_bin */
    void                      *install_hook_ctx;
} dijun_ctrl_cfg_t;

typedef struct dijun_ctrl_server dijun_ctrl_server_t;

void dijun_ctrl_policy_defaults(dijun_ctrl_peer_policy_t *pol);
void dijun_ctrl_cfg_defaults(dijun_ctrl_cfg_t *cfg);

/* Multi-layer peer authentication (SO_PEERCRED + /proc/<pid> + SO_PEERSEC).
 * Returns 0 if authorized, negative errno on Fail-Closed denial. */
int dijun_ctrl_verify_peer(int client_fd, const dijun_ctrl_peer_policy_t *pol,
                           dijun_ctrl_peer_cred_t *out_cred,
                           char *reason_out, size_t reason_cap);

/* Validate allowlisted config filename and hardware-safe key=value body. */
int dijun_ctrl_validate_conf(const char *filename, const char *body,
                             char *err_out, size_t err_cap);

/* Validate & canonicalize target package path against symlinks & allowed roots. */
int dijun_ctrl_resolve_pkg_path(const dijun_ctrl_cfg_t *cfg, const char *req_path,
                                char *resolved_out, size_t resolved_cap,
                                char *err_out, size_t err_cap);

/* Validate AUTO_OTA package path against allowed root, suffix, final & intermediate symlinks. */
int dijun_ctrl_validate_ota_path(const dijun_ctrl_cfg_t *cfg, const char *ota_p,
                                 int enforce_djbc_max40,
                                 char *err_out, size_t err_cap);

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

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_CTRL_AGENT_H */
