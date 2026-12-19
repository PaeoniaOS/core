/* SPDX-License-Identifier: Apache-2.0
 * pkg_direct_core.h - On-Demand Smart Direct Package Inspector, 4096B .so
 * Store-Aligner, v3.2 Sovereign Signer & Multi-Runtime (.hap/.hsp/.app/.apk)
 * Dispatcher (Zero Resident Background Daemon).
 */
#ifndef DIJUN_PKG_DIRECT_CORE_H
#define DIJUN_PKG_DIRECT_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* P1-20: Unified 4095 MiB (4,293,918,720 B) upper bound across all APK/HAP validators */
#define PKG_DIRECT_MAX_APK_BYTES (4095ULL * 1024ULL * 1024ULL)
#define PKG_DIRECT_ERR_CONTAINER_NOT_RUNNING (-35)
#define PKG_DIRECT_EXIT_CONTAINER_STOPPED    (4)

typedef enum {
    PKG_KIND_INVALID             = 0,
    PKG_KIND_HMOS_COMMERCIAL_HAP = 1, /* Valid non-dijun v3.2 signed .hap/.hsp -> direct bm install */
    PKG_KIND_HMOS_SIDELOAD_HAP   = 2, /* Unsigned / debug / unaligned .hap -> align 4K + v3.2 sign + bm */
    PKG_KIND_HMOS_SIDELOAD_HSP   = 3, /* Shared .hsp -> align 4K + v3.2 sign + bm install -s */
    PKG_KIND_HMOS_MULTI_APP      = 4, /* Multi-module .app -> unpack .hsp+.hap + align + sign + bm */
    PKG_KIND_ANDROID_APK         = 5, /* Android .apk -> unfreeze Anco + pm install + SA 66816 icon sync */
} pkg_direct_kind_t;

typedef struct {
    pkg_direct_kind_t kind;
    char              bundle_or_pkg[192];
    char              module_type[32];    /* "entry", "feature", "shared", "multi", "apk" */
    uint32_t          entry_count;
    uint32_t          so_count;
    uint32_t          unaligned_or_compressed_so_count;
    uint32_t          child_hap_count;
    uint32_t          child_hsp_count;
    uint8_t           has_valid_codesign;
    uint8_t           signed_by_dijun_ca;
    uint32_t          apk_sig_scheme;     /* 0=none/v1, 2=APK v2, 3=APK v3 */
    uint64_t          archive_size_bytes; /* Streaming 64-bit size up to 4 GiB */
    char              bundle_type[32];    /* "app", "atomicService", "shared", or "" */
    uint8_t           has_code_protect_enc; /* 1 if encrypt/metadata.info (codeProtect) present */
} pkg_direct_info_t;

typedef struct {
    pkg_direct_kind_t kind;
    char              bundle_or_pkg[192];
    uint32_t          realigned_entries;
    uint32_t          signed_modules;
    uint32_t          bm_invocations;
    uint32_t          pm_invocations;
    uint8_t           anco_unfrozen;
    uint8_t           sa66816_synced;
    uint8_t           lease_acquired;
    uint8_t           lease_released;
    uint8_t           sa66816_parcel_ready;
    /* P1-22: Explicit honest sub-status fields (zero unconditional fabrication) */
    uint8_t           container_running;
    uint8_t           pms_installed;
    uint8_t           installed_record_written;
    uint8_t           staging_cleaned;
    uint8_t           has_warnings;
    char              bms_sync_state[32];    /* "pending_bms_sync" | "verified_synced" | "unknown" */
    char              warning_detail[256];
    uint32_t          apk_sig_scheme;
    char              apk_sha256[65];
    char              staged_output_path[384];
    char              sa66816_record_path[384];
    uint32_t          passthrough_modules; /* Pre-signed modules passed directly to bm without re-signing */
} pkg_direct_result_t;

typedef int (*pkg_exec_hook_t)(const char *const argv[], void *user_ctx);

typedef struct {
    const char     *cert_dir;          /* e.g. /data/service/el1/public/dijun_hap_installd/certs */
    const char     *work_root;         /* e.g. /data/service/el1/public/dijun_pkg_stage */
    const char     *anco_freezer_path; /* e.g. /sys/fs/cgroup/unified/anco_hmos/cgroup.freeze */
    const char     *sa66816_sync_dir;  /* Deprecated legacy field; unused by Route 5 v3 sync */
    const char     *signing_time_utc;  /* fixed 13-char YYMMDDHHMMSSZ or NULL for wallclock */
    pkg_exec_hook_t exec_hook;         /* NULL = fork+execv on device; non-NULL = host test mock */
    void           *exec_user;
    /* Option 1 Native Android Container (rgm_hmos) APK sideload overrides (NULL = device defaults).
     * Replaces defunct LXC dijun-anco-ctl / dijun_anco_lease_ctl / direct sqlite3 hack
     * with /vendor/bin/dijun_anco_opt1_pkg_ctl -> native isulad /ContainerService/Exec ->
     * Android PackageManagerService -> AncoBmsBrokerAdapter -> host bms_broker (SA 66816). */
    const char     *opt1_pkg_ctl_bin;    /* Default /vendor/bin/dijun_anco_opt1_pkg_ctl */
    const char     *isulad_sock_path;    /* Default /data/service/el1/public/rgm_engine/isula/isulad.sock */
    const char     *anco_freezer_sock;   /* Default /data/vendor/dijun/anco_freezer.sock */
    const char     *anco_stage_host_dir; /* Default /data/virt_service/rgm_hmos/anco_hmos_data/local/tmp/dijun_pkg_stage */
    const char     *anco_stage_cont_dir; /* Default /data/local/tmp/dijun_pkg_stage */
    const char     *anco_container_name; /* Default rgm_hmos */
    const char     *installed_reg_dir;   /* Default /data/virt_service/installed */
    uint8_t         require_apk_v2v3_sig;/* 1 = reject APKs lacking v2/v3 signing block */
    uint32_t        opt1_timeout_ms; /* zero selects the 110 s production deadline */
} pkg_direct_cfg_t;

int pkg_direct_inspect(const char *pkg_path, const char *cert_dir_opt,
                       pkg_direct_info_t *out_info,
                       char *err_buf, size_t err_cap);

/* Repack a ZIP/HAP/HSP so all .so and ets/modules.abc are ZIP_STORED and 4096-byte aligned,
 * stripping any stale signing block so fresh v3.2 CodeSign succeeds cleanly. */
int pkg_direct_repack_align_4k(const char *in_zip_path, const char *out_zip_path,
                               uint32_t *out_realigned_count,
                               char *err_buf, size_t err_cap);

/* Sign a 4K-aligned .hap/.hsp in-process with v3.2 CodeSign + Profile + AppSig */
int pkg_direct_sign_hmos_module(const char *aligned_in_path, const char *signed_out_path,
                                const char *cert_dir, const char *bundle_override,
                                const char *signing_time_utc,
                                char *err_buf, size_t err_cap);

/* Full end-to-end one-tap smart package installation router */
int pkg_direct_install_file(const pkg_direct_cfg_t *cfg, const char *pkg_path,
                            pkg_direct_result_t *out_res,
                            char *err_buf, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif
