/* SPDX-License-Identifier: Apache-2.0
 * dijun_anco_lease_ctl.h - Zero-Daemon Multi-Tenant flock Lease Manager for OS4 Android 17 Container.
 *
 * Guarantees:
 *   - 0 resident background processes, 0 idle CPU when no tenant holds an active lease.
 *   - Unified lock order: always acquire <lease_dir>/.master.lock (flock LOCK_EX with timeout)
 *     before probing/mutating individual <owner>.lease files (LOCK_EX | LOCK_NB only -> 0 deadlock).
 *   - Multi-tenant reference counting across hald8_color_cam, app_session, apk_install, and safe custom owners.
 *   - Dual orphan-reclaim protection:
 *       (1) Kernel flock automatic release on process crash/SIGKILL (for held/supervised leases);
 *       (2) /proc/<pid>/stat starttime verification against PID reuse (for CLI acquire/release leases).
 *   - Zero fchmod(), zero abort(), zero system()/popen(), zero emutls, fd_delta == 0.
 */
#ifndef DIJUN_ANCO_LEASE_CTL_H
#define DIJUN_ANCO_LEASE_CTL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ANCO_LEASE_PATH_MAX         512u
#define ANCO_LEASE_OWNER_MAX        32u
#define ANCO_LEASE_MAX_OWNERS       32u
#define ANCO_LEASE_DEFAULT_DIR      "/data/vendor/dijun/anco_leases"
#define ANCO_LEASE_DEFAULT_IMG      "/data/dijun-ext/anco_os4_gms_rootfs.erofs"
#define ANCO_LEASE_DEFAULT_MNT      "/data/virt_service/anco_os4_ro"
#define ANCO_LEASE_DEFAULT_MOUNTER  "/vendor/bin/dijun_vfs_share_mounter"
#define ANCO_LEASE_LOCK_TIMEOUT_MS  5000u

#define ANCO_LEASE_OK               0
#define ANCO_LEASE_ERR_ARG         -22
#define ANCO_LEASE_ERR_IO          -5
#define ANCO_LEASE_ERR_NOENT       -2
#define ANCO_LEASE_ERR_ACCESS      -13
#define ANCO_LEASE_ERR_BUSY        -16
#define ANCO_LEASE_ERR_TIMEOUT     -110
#define ANCO_LEASE_ERR_NAMETOOLONG -36
#define ANCO_LEASE_ERR_MOUNT       -19
#define ANCO_LEASE_ERR_NOMEM       -12

typedef enum {
    ANCO_LEASE_MODE_PID   = 0, /* Short-lived acquire/release CLI tied to holder PID + starttime */
    ANCO_LEASE_MODE_FLOCK = 1  /* Long-lived kernel flock held on <owner>.lease fd (auto-reclaim on SIGKILL) */
} anco_lease_mode_t;

typedef struct {
    int (*mount_container)(void *user_ctx, const char *img_path, const char *mnt_dir);
    int (*umount_container)(void *user_ctx, const char *mnt_dir);
    void *user_ctx;
} anco_lease_ops_t;

typedef struct {
    char lease_dir[ANCO_LEASE_PATH_MAX];
    char img_path[ANCO_LEASE_PATH_MAX];
    char mnt_dir[ANCO_LEASE_PATH_MAX];
    char mounter_bin[ANCO_LEASE_PATH_MAX];
    uint32_t lock_timeout_ms;
    bool dry_run;
    bool skip_mount_ops;
    anco_lease_ops_t ops;
} anco_lease_cfg_t;

typedef struct {
    char owner[ANCO_LEASE_OWNER_MAX + 1u];
    pid_t pid;
    uint64_t start_ticks;
    uint32_t refcount;
    anco_lease_mode_t mode;
    uint64_t acquired_ms;
} anco_lease_entry_t;

typedef struct {
    uint32_t active_owners;
    uint32_t total_refs;
    uint32_t cleaned_stale;
    bool container_mounted;
    bool did_mount;
    bool did_umount;
    anco_lease_entry_t entries[ANCO_LEASE_MAX_OWNERS];
} anco_lease_status_t;

void anco_lease_cfg_init_defaults(anco_lease_cfg_t *cfg);
bool anco_lease_is_valid_owner(const char *owner);
int  anco_lease_read_proc_starttime(pid_t pid, uint64_t *out_ticks, char *out_state);

int anco_lease_acquire(const anco_lease_cfg_t *cfg,
                       const char *owner,
                       pid_t holder_pid,
                       anco_lease_mode_t mode,
                       int *out_held_fd,
                       anco_lease_status_t *out_status);

int anco_lease_release(const anco_lease_cfg_t *cfg,
                       const char *owner,
                       pid_t holder_pid,
                       bool force_zero,
                       int held_fd,
                       anco_lease_status_t *out_status);

int anco_lease_query_status(const anco_lease_cfg_t *cfg,
                            bool run_gc,
                            anco_lease_status_t *out_status);

int anco_lease_run_supervised(const anco_lease_cfg_t *cfg,
                              const char *owner,
                              char *const cmd_argv[],
                              int *out_child_exit_code,
                              anco_lease_status_t *out_final_status);

int anco_lease_format_status_json(const anco_lease_status_t *st,
                                  const char *action,
                                  const char *owner,
                                  int rc,
                                  char *out_buf,
                                  size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_ANCO_LEASE_CTL_H */
