/* SPDX-License-Identifier: Apache-2.0
 * dijun_log_agent_server.h - On-demand oneshot Unix Domain Socket server
 * with strict SO_PEERCRED + /proc/<pid> anti-PID-reuse authentication and
 * zero idle polling (poll + eventfd, auto-exit after idle timeout).
 */
#ifndef DIJUN_LOG_AGENT_SERVER_H
#define DIJUN_LOG_AGENT_SERVER_H

#include "dijun_log_collector.h"
#include "dijun_log_ipc.h"

#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    pid_t pid;
    uid_t uid;
    gid_t gid;
} dijun_peer_cred_t;

typedef int (*dijun_get_peer_cred_fn)(int client_fd, dijun_peer_cred_t *out, void *ctx);
typedef int (*dijun_get_peer_sec_fn)(int client_fd, char *sec_out, size_t sec_cap, void *ctx);

typedef struct {
    char     proc_root[256];              /* Default "/proc" */
    char     allowed_cmdline[128];        /* Default "org.paeoniaos.device.services" */
    int      allow_root_uid;              /* Default 1 (uid 0 local diagnostics) */
    int      require_cmdline_for_root;    /* Default 0 */
    int      allow_ohos_app_uid_range;    /* Default 1 (user*200000 + 10000..65535) */
    int      has_explicit_uid;            /* Optional exact UID allow (host tests) */
    uid_t    explicit_uid;
    int      require_cmdline_for_explicit;/* Default 1 */
    int      require_peersec;             /* Fail-Closed SO_PEERSEC check (1 on OHOS/Android) */
    int      require_peersec_for_root;    /* Enforce SO_PEERSEC for uid 0 on device */
    dijun_get_peer_cred_fn peer_cred_fn;  /* Optional hook for unit testing */
    void    *peer_cred_ctx;
    dijun_get_peer_sec_fn  peer_sec_fn;   /* Optional SO_PEERSEC hook for unit testing */
    void    *peer_sec_ctx;
} dijun_peer_policy_t;

typedef struct {
    dijun_collector_cfg_t collector;
    dijun_peer_policy_t   policy;
    uint32_t              idle_timeout_ms; /* Default 30000 ms (30s) */
    uint32_t              io_timeout_ms;   /* Default 15000 ms */
    uint32_t              max_workers;     /* Default 4 (capped at 8) */
} dijun_agent_cfg_t;

typedef struct dijun_agent_server dijun_agent_server_t;

void dijun_peer_policy_defaults(dijun_peer_policy_t *pol);
void dijun_agent_cfg_defaults(dijun_agent_cfg_t *cfg);

/* Verify a connected AF_UNIX client socket against policy.
 * Returns 0 if authorized, -EACCES/-EINVAL on reject, filling reason_out. */
int dijun_verify_peer_socket(int client_fd, const dijun_peer_policy_t *pol,
                             dijun_peer_cred_t *out_cred,
                             char *reason_out, size_t reason_cap);

/* Create/bind a standalone AF_UNIX SOCK_STREAM listener (mode 0660).
 * Removes stale socket file only if it is an existing S_ISSOCK. */
int dijun_agent_bind_unix_socket(const char *sock_path, mode_t mode);

/* Acquire an init-passed socket fd from environment variable (e.g. OHOS_SOCKET_dijun_log_agent).
 * Returns fd >= 0 on success, negative errno on error. */
int dijun_agent_adopt_env_socket(const char *env_name);

/* Server lifecycle (for main binary and multi-threaded host tests). */
dijun_agent_server_t *dijun_agent_server_create(const dijun_agent_cfg_t *cfg,
                                                int listen_fd,
                                                int owns_listen_fd);
int  dijun_agent_server_run(dijun_agent_server_t *srv);
void dijun_agent_server_stop(dijun_agent_server_t *srv);
void dijun_agent_server_destroy(dijun_agent_server_t *srv);

/* Read exact telemetry counters for verification/testing */
void dijun_agent_server_get_stats(dijun_agent_server_t *srv,
                                  uint64_t *accepted_out,
                                  uint64_t *rejected_cred_out,
                                  uint64_t *handled_ok_out,
                                  uint64_t *poll_wakeups_out);

/* Utility: framing read/write helpers shared in tests */
int dijun_ipc_send_frame(int fd, uint16_t opcode, uint32_t flags, int32_t status,
                         const void *payload, uint32_t payload_len);
int dijun_ipc_recv_frame(int fd, dijun_ipc_hdr_t *hdr_out,
                         uint8_t *payload_out, uint32_t payload_cap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_LOG_AGENT_SERVER_H */
