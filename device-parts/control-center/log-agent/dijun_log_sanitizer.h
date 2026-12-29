/* SPDX-License-Identifier: Apache-2.0
 * dijun_log_sanitizer.h - Mandatory Offline Local Privacy Sanitizer.
 *
 * Design invariants:
 *   - ALWAYS enabled (zero bypass switch across minimal/record/full tiers).
 *   - Linear-time deterministic C11 scanning (zero regex backtracking / ReDoS).
 *   - Cross-chunk boundary safe via stateful line + overlap buffering.
 *   - Binary safe (handles embedded NUL bytes without truncating buffer scans).
 *   - Preview excerpts store ONLY already-sanitized text + category tag,
 *     NEVER raw unredacted PII.
 */
#ifndef DIJUN_LOG_SANITIZER_H
#define DIJUN_LOG_SANITIZER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SAN_CAT_IMEI = 0,
    SAN_CAT_IMSI,
    SAN_CAT_ICCID,
    SAN_CAT_SN,
    SAN_CAT_UDID,
    SAN_CAT_PHONE,
    SAN_CAT_EMAIL,
    SAN_CAT_WIFI_SSID,
    SAN_CAT_WIFI_BSSID,
    SAN_CAT_WIFI_PSK,
    SAN_CAT_PASSWORD,
    SAN_CAT_MAC,
    SAN_CAT_PUBLIC_IP,
    SAN_CAT_IPV6,
    SAN_CAT_GPS_COORD,
    SAN_CAT_TOKEN,
    SAN_CAT_COOKIE,
    SAN_CAT_PRIVATE_KEY,
    SAN_CAT_SNO,
    SAN_CAT_CTA,
    SAN_CAT_FP_UID,
    SAN_CAT_CAM_FUSE_ID,
    SAN_CAT_COUNT
} dijun_san_cat_t;

#define DIJUN_SAN_MAX_PREVIEWS     24U
#define DIJUN_SAN_PREVIEW_LINE_CAP 208U
#define DIJUN_SAN_PREVIEW_SRC_CAP  96U
#define DIJUN_SAN_LINE_FLUSH_CAP   16384U
#define DIJUN_SAN_OVERLAP_BYTES    512U

typedef struct {
    char     source[DIJUN_SAN_PREVIEW_SRC_CAP];
    char     categories[96];
    char     sanitized_line[DIJUN_SAN_PREVIEW_LINE_CAP];
} dijun_san_preview_t;

typedef struct {
    uint64_t counts[SAN_CAT_COUNT];
    uint64_t total_redactions;
    uint64_t bytes_in;
    uint64_t bytes_out;
    uint32_t preview_count;
    dijun_san_preview_t previews[DIJUN_SAN_MAX_PREVIEWS];
    uint8_t  preview_cat_seen[SAN_CAT_COUNT];
} dijun_san_stats_t;

typedef int (*dijun_san_emit_fn)(const uint8_t *data, size_t len, void *ctx);

typedef struct {
    dijun_san_stats_t *stats;
    char               cur_source[DIJUN_SAN_PREVIEW_SRC_CAP];
    int                in_private_key;
    int                in_hdr_cat; /* >=0 if continuing an oversized unquoted Cookie/Auth header */
    uint8_t            pending[DIJUN_SAN_LINE_FLUSH_CAP + DIJUN_SAN_OVERLAP_BYTES + 64U];
    size_t             pending_len;
} dijun_san_stream_t;

const char *dijun_san_cat_key(dijun_san_cat_t cat);
const char *dijun_san_cat_label_zh(dijun_san_cat_t cat);

void dijun_san_stats_init(dijun_san_stats_t *stats);
void dijun_san_stream_init(dijun_san_stream_t *st, dijun_san_stats_t *stats,
                           const char *source_name);

/* Feed arbitrary bytes (including embedded NULs or partial lines). */
int dijun_san_stream_feed(dijun_san_stream_t *st, const uint8_t *data, size_t len,
                          dijun_san_emit_fn emit, void *emit_ctx);

/* Flush trailing partial line / unclosed PEM block at EOF. */
int dijun_san_stream_finish(dijun_san_stream_t *st,
                            dijun_san_emit_fn emit, void *emit_ctx);

/* Convenience one-shot helper for strings/buffers in tests and small metadata.
 * Returns 0 on success, negative on error. Always NUL-terminates if out_cap > 0. */
int dijun_san_buffer(const char *source_name, const uint8_t *in, size_t in_len,
                     uint8_t *out, size_t out_cap, size_t *out_len,
                     dijun_san_stats_t *stats);

/* Format category counts as a JSON object string: {"imei":0,...} */
int dijun_san_counts_to_json(const dijun_san_stats_t *stats, char *out, size_t cap);

/* Format PREVIEW-EXCERPT.txt (contains ONLY already-redacted lines + rule tags). */
int dijun_san_format_preview_txt(const dijun_san_stats_t *stats, char *out, size_t cap);

/* Helper: JSON-escape a UTF-8 string into out (without outer quotes). */
size_t dijun_json_escape(const char *src, char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_LOG_SANITIZER_H */
