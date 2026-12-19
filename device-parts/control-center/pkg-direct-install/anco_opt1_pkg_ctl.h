/* SPDX-License-Identifier: Apache-2.0
 * anco_opt1_pkg_ctl.h - Option 1 Native Android Container (rgm_hmos) APK Sideload,
 * Uninstall & Live Query Controller via Native Huawei isulad (/ContainerService/Exec).
 *
 * Security & Architecture Contract:
 *   - Runs in existing least-privilege domain u:r:dijun_anco_container:s0 (0 new domains,
 *     0 resident daemons, 0 CAP_SYS_ADMIN, 0 CAP_DAC_OVERRIDE).
 *   - Communicates exclusively over local AF_UNIX SOCK_STREAM with native Huawei isulad
 *     (/data/service/el1/public/rgm_engine/isula/isulad.sock) and best-effort
 *     dijun_anco_freezer (/data/vendor/dijun/anco_freezer.sock).
 *   - Inside rgm_hmos, invokes stock /system/bin/sh (ohos_lxc -> aoco_shell transition)
 *     with compile-time constant -c wrapper and validated positional parameters ($1, $2)
 *     calling /system/bin/cmd package install -r / uninstall / list packages -3, so
 *     Android PackageManagerService natively triggers AncoBmsBrokerAdapter -> host
 *     bms_broker (SA 66816) SyncAncoNewData / SyncAncoAbilityInfo / Uninstall.
 *   - ZERO system()/popen()/chmod()/fchmod()/abort()/bcmp()/AF_INET/whole-file malloc.
 *   - Guaranteed symlink rejection (O_NOFOLLOW walk), staging rollback, and fd_delta == 0.
 */
#ifndef DIJUN_ANCO_OPT1_PKG_CTL_H
#define DIJUN_ANCO_OPT1_PKG_CTL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ANCO_OPT1_DEFAULT_ISULAD_SOCK    "/data/service/el1/public/rgm_engine/isula/isulad.sock"
#define ANCO_OPT1_DEFAULT_FREEZER_SOCK   "/data/vendor/dijun/anco_freezer.sock"
#define ANCO_OPT1_DEFAULT_STAGE_HOST_DIR "/data/virt_service/rgm_hmos/anco_hmos_data/local/tmp/dijun_pkg_stage"
#define ANCO_OPT1_DEFAULT_STAGE_CONT_DIR "/data/local/tmp/dijun_pkg_stage"
#define ANCO_OPT1_DEFAULT_INSTALLED_DIR  "/data/virt_service/installed"
#define ANCO_OPT1_DEFAULT_CONTAINER_NAME "rgm_hmos"
#define ANCO_OPT1_MAX_APK_BYTES          (4095ULL * 1024ULL * 1024ULL) /* 4095 MiB = 4,293,918,720 B */
#define ANCO_OPT1_MIN_APK_BYTES          (64ULL)
#define ANCO_OPT1_ISULA_STATUS_RUNNING   (3)             /* isulad container_state_get_status RUNNING */
#define ANCO_OPT1_EXIT_CONTAINER_STOPPED (4)             /* Dedicated CLI exit code for CONTAINER_NOT_RUNNING */

typedef struct {
    const char *isulad_sock;     /* Default ANCO_OPT1_DEFAULT_ISULAD_SOCK */
    const char *freezer_sock;    /* Default ANCO_OPT1_DEFAULT_FREEZER_SOCK (optional) */
    const char *stage_host_dir;  /* Default ANCO_OPT1_DEFAULT_STAGE_HOST_DIR */
    const char *stage_cont_dir;  /* Default ANCO_OPT1_DEFAULT_STAGE_CONT_DIR */
    const char *installed_dir;   /* Default ANCO_OPT1_DEFAULT_INSTALLED_DIR */
    const char *container_name;  /* Default ANCO_OPT1_DEFAULT_CONTAINER_NAME */
    uint32_t    exec_timeout_sec;/* Default 90s (install), 30s (uninstall), 10s (query) */
    uint64_t    min_free_bytes;  /* Safety headroom above APK size (default 64 MiB) */
    uint64_t    space_budget_override_bytes; /* 0 = real fstatvfs; >0 = capped budget for tests */
    const char *stage_token; /* Optional single-use parent request, validated before any I/O. */
} anco_opt1_pkg_cfg_t;

/* Both sides name exactly two files. A standalone install uses its local sequence. */
#define ANCO_STAGE_APK_FMT "dijun_direct_%ld_%s.apk"
#define ANCO_STAGE_OUT_FMT "dijun_out_%ld_%s.txt"

typedef struct {
    int      http_status;
    int      isula_cc;
    int      exec_exit_code;
    uint8_t  freezer_thawed;           /* 1 ONLY when active Freezer UDS explicitly ACKed thaw */
    uint8_t  freezer_lease_acquired;   /* 1 ONLY when active Freezer UDS confirmed thaw lease */
    uint8_t  container_running;        /* 1 ONLY when isulad List confirmed RUNNING + pid > 0 */
    uint8_t  pms_installed;            /* 1 ONLY when isulad Exec exit==0 and pm emitted Success */
    uint8_t  installed_record_written; /* 1 ONLY when local record atomic write+fsync succeeded */
    uint8_t  staging_cleaned;          /* 1 ONLY when all temporary staging unlinks succeeded */
    uint8_t  has_warnings;             /* 1 when record write or staging cleanup reported failure */
    uint64_t apk_bytes_staged;
    char     container_id[128];
    char     package_name[192];
    char     installed_record_path[384];
    char     bms_sync_state[32];       /* "pending_bms_sync" when host BMS was not queried */
    char     pm_output[512];
    char     record_write_error[128];
    char     cleanup_error[128];
} anco_opt1_pkg_res_t;

void anco_opt1_pkg_cfg_defaults(anco_opt1_pkg_cfg_t *cfg);
void anco_opt1_pkg_request_cancel(void);
void anco_opt1_pkg_reset_cancel(void);

/* Strict validators (Fail-Closed): return 0 on valid, negative errno otherwise. */
int anco_opt1_validate_pkg_name(const char *pkg, int forbid_protected_system,
                                char *err_buf, size_t err_cap);
int anco_opt1_validate_abs_path(const char *path, size_t max_len,
                                char *err_buf, size_t err_cap);
int anco_opt1_validate_container_id(const char *cid);

/* Install an APK from either apk_path (if non-NULL) OR apk_src_fd (e.g. STDIN_FILENO pipe)
 * into Option 1 rgm_hmos container via native isulad /ContainerService/Exec.
 * record_json_path is optional metadata JSON (produced by dijun_anco_v2_run) copied
 * atomically into <installed_dir>/<pkg>.json ONLY after container install succeeds. */
int anco_opt1_pkg_install(const anco_opt1_pkg_cfg_t *cfg,
                          const char *pkg_name,
                          const char *apk_path,
                          int apk_src_fd,
                          const char *record_json_path,
                          anco_opt1_pkg_res_t *out_res,
                          char *err_buf, size_t err_cap);

/* Uninstall a user APK from Option 1 rgm_hmos container via native isulad /ContainerService/Exec
 * and unlink <installed_dir>/<pkg>.json ONLY after container uninstall succeeds. */
int anco_opt1_pkg_uninstall(const anco_opt1_pkg_cfg_t *cfg,
                            const char *pkg_name,
                            anco_opt1_pkg_res_t *out_res,
                            char *err_buf, size_t err_cap);

/* Query installed 3rd-party APKs live from Option 1 rgm_hmos container via native isulad
 * /ContainerService/Exec (`cmd package list packages -3`), enriching metadata from
 * <installed_dir>/<pkg>.json and formatting exact DijunControl list_apks JSON. */
int anco_opt1_pkg_query_json(const anco_opt1_pkg_cfg_t *cfg,
                             char *resp_json, size_t resp_cap,
                             char *err_buf, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_ANCO_OPT1_PKG_CTL_H */
