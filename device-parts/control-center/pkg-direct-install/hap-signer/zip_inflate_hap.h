/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_ZIP_INFLATE_HAP_H
#define DIJUN_ZIP_INFLATE_HAP_H

#include <stddef.h>
#include <stdint.h>

#define HAP_SUBBLOCK_APP_SIG      0x20000000U
#define HAP_SUBBLOCK_PROPERTY     0x20000001U
#define HAP_SUBBLOCK_PROFILE      0x20000002U
#define HAP_SUBBLOCK_CODESIGN     0x20000003U
#define HAP_MAX_SUBBLOCKS         16U

#define HAP_MAX_ARCHIVE_BYTES     (4095ULL * 1024ULL * 1024ULL)
#define HAP_MAX_SINGLE_ENTRY      (4095ULL * 1024ULL * 1024ULL)
#define HAP_MAX_CD_BYTES          (32U * 1024U * 1024U)
#define HAP_MAX_SIGN_BLOCK_BYTES  (32U * 1024U * 1024U)
#define HAP_MAX_JSON_META_BYTES   (16U * 1024U * 1024U)
#define HAP_STREAM_CHUNK_BYTES    65536U

typedef struct {
    uint32_t type;
    uint32_t length;
    uint32_t offset; /* relative to sb_start */
} hap_subblock_desc_t;

typedef struct {
    uint64_t file_size;
    uint64_t eocd_off;
    uint64_t eocd_size;
    uint64_t cd_off;
    uint64_t cd_size;
    uint64_t sb_start;
    int has_sb;
    uint32_t sb_version;
    uint32_t sub_count;
    hap_subblock_desc_t subs[HAP_MAX_SUBBLOCKS];
} hap_layout_t;

/* Streaming random-access reader abstraction (supports both in-memory buffer and 64-bit fd pread) */
typedef struct {
    void *ctx;
    uint64_t size;
    int (*read_at)(void *ctx, void *buf, size_t len, uint64_t off);
} hap_reader_t;

typedef struct {
    const uint8_t *data;
    uint64_t size;
} hap_mem_reader_ctx_t;

typedef struct {
    int fd;
    uint64_t size;
} hap_fd_reader_ctx_t;

void hap_reader_init_mem(hap_reader_t *r, hap_mem_reader_ctx_t *mctx,
                         const uint8_t *data, size_t len);
void hap_reader_init_fd(hap_reader_t *r, hap_fd_reader_ctx_t *fctx,
                        int fd, uint64_t size);

/* Parse ZIP EOCD + CD bounds + optional HAP v2/v3 signing block header via streaming reader.
 * Returns 0 on success, -1 on structural ZIP error, -2 on corrupted/oversized HAP signing block. */
int hap_parse_layout_reader(const hap_reader_t *r, hap_layout_t *out);
int hap_parse_layout_fd(int fd, uint64_t file_size, hap_layout_t *out);
int hap_parse_layout(const uint8_t *data, size_t len, hap_layout_t *out);

const hap_subblock_desc_t *hap_find_subblock(const hap_layout_t *lay, uint32_t type);

/* Extract small bounded entry from ZIP Central Directory (STORE=0 or DEFLATE=8, max_uncomp <= 16 MiB) */
int hap_extract_entry_reader(const hap_reader_t *r, const hap_layout_t *lay,
                             const char *entry_name, size_t max_uncomp,
                             uint8_t **out_buf, size_t *out_len);
int hap_extract_entry_fd(int fd, uint64_t file_size, const hap_layout_t *lay,
                         const char *entry_name, size_t max_uncomp,
                         uint8_t **out_buf, size_t *out_len);
int hap_extract_entry(const uint8_t *data, const hap_layout_t *lay,
                      const char *entry_name, size_t max_uncomp,
                      uint8_t **out_buf, size_t *out_len);

typedef int (*hap_inflate_sink_fn)(void *ctx, const uint8_t *chunk, size_t len);

/* Streaming RFC 1951 inflate using fixed 32 KiB sliding window + 64 KiB IO buffers (<192 KiB heap) */
int rfc1951_inflate_reader_to_sink(const hap_reader_t *r,
                                   uint64_t comp_off, uint64_t comp_len,
                                   uint64_t max_uncomp,
                                   hap_inflate_sink_fn sink_fn, void *sink_ctx,
                                   uint64_t *written_out);

/* Exposed for direct RFC 1951 inflate unit testing (bounded memory) */
int rfc1951_inflate(const uint8_t *src, size_t src_len, size_t expected_or_max,
                    uint8_t **dst_out, size_t *dst_len_out);

/* Streaming OHOS HAP Signing Block v3 Merkle SHA-256 digest.
 * If codesign_bytes != NULL, hashes caller buffer; else if codesign_len > 0, streams
 * codesign_len bytes from reader starting at codesign_file_off (for zero-copy verify). */
int hap_compute_merkle_sha256_reader(const hap_reader_t *r, const hap_layout_t *lay,
                                     const uint8_t *codesign_bytes,
                                     uint64_t codesign_file_off, size_t codesign_len,
                                     const uint8_t *p7b_bytes, size_t p7b_len,
                                     uint8_t digest_out[32]);

int hap_compute_merkle_sha256_ex(const uint8_t *data, const hap_layout_t *lay,
                                 const uint8_t *codesign_bytes, size_t codesign_len,
                                 const uint8_t *p7b_bytes, size_t p7b_len,
                                 uint8_t digest_out[32]);

int hap_compute_merkle_sha256(const uint8_t *data, const hap_layout_t *lay,
                              const uint8_t *p7b_bytes, size_t p7b_len,
                              uint8_t digest_out[32]);

/* Encode 52-byte HAP digest header for AppSignature eContent */
void hap_encode_econtent_52(const uint8_t digest[32], uint8_t out[52]);
int hap_decode_econtent_52(const uint8_t *buf, size_t len, uint8_t digest_out[32]);

/* Streaming assembly of signed HAP atomically via temp file + fsync + rename */
int hap_write_signed_reader(const char *out_path,
                            const hap_reader_t *orig_r, const hap_layout_t *lay,
                            const uint8_t *codesign_der, size_t codesign_len,
                            const uint8_t *p7b_der, size_t p7b_len,
                            const uint8_t *appsig_der, size_t appsig_len);

int hap_write_signed_fd(const char *out_path,
                        int orig_fd, uint64_t orig_size, const hap_layout_t *lay,
                        const uint8_t *codesign_der, size_t codesign_len,
                        const uint8_t *p7b_der, size_t p7b_len,
                        const uint8_t *appsig_der, size_t appsig_len);

int hap_write_signed_ex(const char *out_path,
                        const uint8_t *orig_data, const hap_layout_t *lay,
                        const uint8_t *codesign_der, size_t codesign_len,
                        const uint8_t *p7b_der, size_t p7b_len,
                        const uint8_t *appsig_der, size_t appsig_len);

int hap_write_signed(const char *out_path,
                     const uint8_t *orig_data, const hap_layout_t *lay,
                     const uint8_t *p7b_der, size_t p7b_len,
                     const uint8_t *appsig_der, size_t appsig_len);

#endif /* DIJUN_ZIP_INFLATE_HAP_H */
