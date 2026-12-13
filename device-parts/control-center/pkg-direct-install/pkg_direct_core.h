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
    uint32_t          apk_sig_scheme;
    char              apk_sha256[65];
    char              staged_output_path[384];
    char              sa66816_record_path[384];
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
    /* MOD11-W6 Route 5 streaming 4 GiB + lease + real SA 66816 sync overrides (NULL = device defaults) */
    const char     *lease_ctl_bin;     /* Default /vendor/bin/dijun_anco_lease_ctl */
    const char     *anco_ctl_bin;      /* Default /vendor/bin/dijun-anco-ctl */
    const char     *anco_stage_host_dir;/* Default /data/virt_service/anco_data/local/tmp */
    const char     *sa66816_broker_db; /* Default /data/service/el1/public/bundle_framework_broker/bundle_framework_broker.db */
    const char     *sa66816_res_db;    /* Default /data/service/el1/public/bms/bundle_resources/bundleResource.db */
    const char     *sa66816_res_slave_db;/* Default /data/service/el1/public/bms/bundle_resources/bundleResource_slave.db */
    const char     *installed_reg_dir; /* Default /data/virt_service/installed */
    const char     *sqlite3_bin;       /* Default /system/bin/sqlite3 */
    const char     *cem_bin;           /* Default /system/bin/cem */
    uint8_t         require_apk_v2v3_sig;/* 1 = reject APKs lacking v2/v3 signing block */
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
