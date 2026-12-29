/* SPDX-License-Identifier: Apache-2.0
 * dijun_log_collector.h - Safe Read-Only 3-Tier Log Collector, Size Estimator,
 * Persistent Recording Session Manager & Streaming .tar.gz Packager.
 *
 * Security invariants:
 *   - Strict source path allowlist + forbidden privacy directory denylist
 *   - Component-by-component openat(..., O_NOFOLLOW | O_CLOEXEC) anti-symlink
 *   - S_ISREG fstat check + O_NONBLOCK anti-FIFO
 *   - On-the-fly .gz inflate + decompression bomb cap (never emits raw .gz!)
 *   - 100% mandatory local sanitization across minimal / record / full tiers
 *   - statvfs() free-space protection before archive creation
 *   - Atomic .tmp + fsync + renameat output (no partial .tar.gz left behind)
 *   - Zero network operations, zero background polling threads
 */
#ifndef DIJUN_LOG_COLLECTOR_H
#define DIJUN_LOG_COLLECTOR_H

#include "dijun_log_sanitizer.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    DIJUN_TIER_MINIMAL = 0,
    DIJUN_TIER_RECORD  = 1,
    DIJUN_TIER_FULL    = 2
} dijun_log_tier_t;

typedef enum {
    DIJUN_CAT_GENERAL = 0,
    DIJUN_CAT_CAMERA  = 1,
    DIJUN_CAT_DISPLAY = 2,
    DIJUN_CAT_AUDIO   = 3,
    DIJUN_CAT_GNSS    = 4,
    DIJUN_CAT_NETWORK = 5,
    DIJUN_CAT_BATTERY = 6,
    DIJUN_CAT_CRASH   = 7,
    DIJUN_CAT_ANCO    = 8,
    DIJUN_CAT_COUNT
} dijun_log_cat_t;

#define DIJUN_MAX_HEALTH_PROCS 8U
#define DIJUN_MAX_LIST_EXPORTS 32U

typedef int64_t (*dijun_clock_fn)(void *ctx);

typedef struct {
    char     fs_root[256];           /* Default "/" */
    char     out_dir[256];           /* Explicit output dir; empty => probe Download/DijunLogs */
    char     state_dir[256];         /* Default "/data/vendor/dijun/log_agent_state" */
    char     dmesg_override[256];    /* Optional relative path under fs_root for host tests */
    uint64_t min_free_bytes;         /* Default DIJUN_LOG_MIN_FREE_BYTES (256 MiB) */
    uint32_t record_max_sec;         /* Default DIJUN_LOG_RECORD_MAX_SEC (600 s = 10 min) */
    uint64_t max_gz_inflate_file;    /* Default 64 MiB per .gz file */
    uint64_t max_gz_inflate_total;   /* Default 256 MiB total inflated per pack */
    uint64_t max_full_raw_bytes;     /* Default 512 MiB raw ceiling */
    uint32_t max_files;              /* Default 4096 */
    dijun_clock_fn mono_sec_fn;      /* Optional deterministic clock for tests */
    dijun_clock_fn wall_sec_fn;      /* Optional deterministic wall clock for tests */
    void    *clock_ctx;
    int      force_fake_free_valid;  /* Optional host test override for statvfs avail bytes */
    uint64_t force_fake_free_bytes;
} dijun_collector_cfg_t;

typedef struct {
    dijun_log_tier_t tier;
    dijun_log_cat_t  category;
    uint64_t raw_bytes;
    uint64_t est_archive_bytes;
    uint32_t file_count;
    uint32_t skipped_count;
    uint32_t symlink_rejected;
    uint32_t denied_rejected;
    uint64_t free_bytes;
    uint64_t min_free_bytes;
    int      enough_space;
    char     resolved_out_dir[256];
} dijun_estimate_res_t;

typedef struct {
    int      active;
    int      auto_stopped;
    dijun_log_cat_t category;
    int64_t  start_wall_sec;
    int64_t  start_mono_sec;
    uint32_t elapsed_sec;
    uint32_t max_sec;
    uint32_t remaining_sec;
    uint32_t baseline_hilog_count;
    uint32_t baseline_fault_count;
} dijun_record_status_t;

typedef struct {
    dijun_log_tier_t  tier;
    dijun_log_cat_t   category;
    char              archive_name[128];
    char              archive_path[384];
    char              rom_version[128];
    uint64_t          archive_bytes;
    uint64_t          raw_bytes;
    uint32_t          file_count;
    uint32_t          skipped_count;
    uint32_t          symlink_rejected;
    uint32_t          denied_rejected;
    int               record_auto_stopped;
    uint32_t          record_elapsed_sec;
    dijun_san_stats_t san;
    char              err_msg[256];
} dijun_export_res_t;

typedef struct {
    char     rom_version[128];
    char     kernel_version[192];
    char     selinux_mode[32];
    uint32_t pstore_count;
    uint32_t faultlogger_count;
    uint32_t recent_fault_proc_count;
    char     recent_fault_procs[DIJUN_MAX_HEALTH_PROCS][64];
    int64_t  latest_fault_epoch;
    int64_t  latest_pstore_epoch;
    uint32_t avc_denied_count;
    char     out_dir[256];
    uint64_t free_bytes;
} dijun_health_summary_t;

typedef struct {
    char     name[128];
    uint64_t bytes;
    int64_t  mtime_epoch;
} dijun_export_item_t;

typedef struct {
    char                out_dir[256];
    uint64_t            free_bytes;
    uint32_t            count;
    uint32_t            total_count;
    dijun_export_item_t items[DIJUN_MAX_LIST_EXPORTS];
} dijun_export_list_t;

typedef struct {
    char     deleted_name[128];
    char     out_dir[256];
    uint64_t freed_bytes;
    uint64_t free_bytes;
    char     err_msg[256];
} dijun_delete_export_res_t;

void dijun_collector_cfg_defaults(dijun_collector_cfg_t *cfg);
int  dijun_tier_from_str(const char *s, dijun_log_tier_t *out_tier);
const char *dijun_tier_to_str(dijun_log_tier_t tier);
int  dijun_cat_from_str(const char *s, dijun_log_cat_t *out_cat);
const char *dijun_cat_to_str(dijun_log_cat_t cat);
int  dijun_parse_tier_and_category(const char *payload,
                                   dijun_log_tier_t *out_tier,
                                   dijun_log_cat_t *out_cat);
int  dijun_parse_record_category(const char *payload, dijun_log_cat_t *out_cat);

void dijun_collector_read_rom_version(const dijun_collector_cfg_t *cfg,
                                      char *out, size_t cap);

typedef struct {
    int      pass;       /* 0=explicit, 1=Pass1 existing Download, 2=Pass2 existing grandparent */
    int      cand_idx;   /* 0-based candidate index, or -1 if explicit/none */
    int      err_no;     /* positive POSIX errno */
    int      has_fstat;  /* 1 if fstat() succeeded on inspected dirfd */
    uint32_t mode;       /* st_mode & 07777 */
    uint32_t uid;        /* st_uid */
    uint32_t gid;        /* st_gid */
    char     stage[24];  /* sanitized stage token (zero paths) */
} dijun_out_dir_diag_t;

/* Format sanitized failure diagnostic without absolute paths or PII. */
int dijun_format_out_dir_diag(const dijun_out_dir_diag_t *diag,
                              char *out, size_t cap);

/* Resolve target Download/DijunLogs directory without symlink traversal. */
int dijun_collector_resolve_out_dir(const dijun_collector_cfg_t *cfg,
                                    char *out_path, size_t out_cap,
                                    int create_leaf);

int dijun_collector_resolve_out_dir_diag(const dijun_collector_cfg_t *cfg,
                                         char *out_path, size_t out_cap,
                                         int create_leaf,
                                         dijun_out_dir_diag_t *diag_out);

int dijun_collector_estimate(const dijun_collector_cfg_t *cfg,
                             dijun_log_tier_t tier,
                             dijun_estimate_res_t *res);

int dijun_collector_estimate_ex(const dijun_collector_cfg_t *cfg,
                                dijun_log_tier_t tier,
                                dijun_log_cat_t category,
                                dijun_estimate_res_t *res);

int dijun_collector_export(const dijun_collector_cfg_t *cfg,
                           dijun_log_tier_t tier,
                           dijun_export_res_t *res);

int dijun_collector_export_ex(const dijun_collector_cfg_t *cfg,
                              dijun_log_tier_t tier,
                              dijun_log_cat_t category,
                              dijun_export_res_t *res);

int dijun_collector_start_record(const dijun_collector_cfg_t *cfg,
                                 dijun_record_status_t *out_st,
                                 char *err_msg, size_t err_cap);

int dijun_collector_start_record_ex(const dijun_collector_cfg_t *cfg,
                                    dijun_log_cat_t category,
                                    dijun_record_status_t *out_st,
                                    char *err_msg, size_t err_cap);

int dijun_collector_record_status(const dijun_collector_cfg_t *cfg,
                                  dijun_record_status_t *out_st);

int dijun_collector_stop_and_pack(const dijun_collector_cfg_t *cfg,
                                  dijun_export_res_t *res);

int dijun_collector_cancel_record(const dijun_collector_cfg_t *cfg);

int dijun_collector_health_summary(const dijun_collector_cfg_t *cfg,
                                   dijun_health_summary_t *out_hs);

int dijun_collector_list_exports(const dijun_collector_cfg_t *cfg,
                                 dijun_export_list_t *out_list);

int dijun_collector_delete_export(const dijun_collector_cfg_t *cfg,
                                  const char *req_payload,
                                  dijun_delete_export_res_t *out_res);

/* Safe JSON serializers for IPC responses */
int dijun_estimate_to_json(const dijun_estimate_res_t *res, char *out, size_t cap);
int dijun_record_status_to_json(const dijun_record_status_t *st, char *out, size_t cap);
int dijun_export_to_json(const dijun_export_res_t *res, char *out, size_t cap);
int dijun_health_summary_to_json(const dijun_health_summary_t *hs, char *out, size_t cap);
int dijun_export_list_to_json(const dijun_export_list_t *list, char *out, size_t cap);
int dijun_delete_export_to_json(const dijun_delete_export_res_t *res, char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_LOG_COLLECTOR_H */
