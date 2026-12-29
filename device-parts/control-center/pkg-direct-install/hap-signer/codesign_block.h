/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_CODESIGN_BLOCK_H
#define DIJUN_CODESIGN_BLOCK_H

#include "sha256_p256.h"
#include "zip_inflate_hap.h"
#include <stddef.h>
#include <stdint.h>

#define CSB_TLV_TYPE_CODESIGN    0x30000001U
#define CSB_HEADER_MAGIC         0xe046c8c65389fccdULL
#define CSB_VERSION_1            1U
#define CSB_FLAG_MERKLE_INLINED  0x1U
#define CSB_FLAG_NATIVE_LIB      0x2U

#define CSB_SEG_FSVERITY         1U
#define CSB_SEG_HAP_INFO         2U
#define CSB_SEG_NATIVE_LIB       3U

#define CSB_FSVERITY_MAGIC       0x1e3831abU
#define CSB_HAP_INFO_MAGIC       0xc1b5cc66U
#define CSB_NATIVE_LIB_MAGIC     0x0ed2e720U

#define CSB_MAX_NATIVE_LIBS      2048U

/* Compute Linux fs-verity SHA-256 (4096B block) Merkle root and 44B formatted digest:
 * "FSVerity" (8B) || LE16(1) || LE16(32) || SHA256(fsverity_descriptor_256B).
 */
int fsverity_compute_formatted_digest(const uint8_t *data, size_t data_len,
                                      uint8_t formatted_out[44]);

int fsverity_compute_formatted_digest_reader(const hap_reader_t *r,
                                             uint64_t start_off, uint64_t data_len,
                                             uint32_t desc_flags, uint64_t merkle_tree_off,
                                             uint8_t formatted_out[44]);

/* Build OpenHarmony HAP v3 0x20000003 CODE_SIGN_BLOCK subblock payload
 * (12B PropertyBlobHeader TLV 0x30000001 + CodeSignBlockHeader + 3 segments).
 *
 * csb_file_off_hint is the absolute file offset where the CodeSignBlockHeader
 * will reside in the output HAP (sb_start + 3*12 + 12).
 */
int codesign_build_block_reader(const hap_reader_t *r, const hap_layout_t *lay,
                                uint32_t csb_file_off_hint,
                                const x509_cert_info_t *app_cert,
                                const x509_cert_info_t *sub_cert,
                                const uint8_t app_priv[32],
                                const char *signing_time_utc13,
                                uint8_t **block_out, size_t *block_len_out,
                                size_t *native_lib_count_out);

int codesign_build_block_fd(int fd, uint64_t file_size, const hap_layout_t *lay,
                            uint32_t csb_file_off_hint,
                            const x509_cert_info_t *app_cert,
                            const x509_cert_info_t *sub_cert,
                            const uint8_t app_priv[32],
                            const char *signing_time_utc13,
                            uint8_t **block_out, size_t *block_len_out,
                            size_t *native_lib_count_out);

int codesign_build_block(const uint8_t *orig_data, const hap_layout_t *lay,
                         uint32_t csb_file_off_hint,
                         const x509_cert_info_t *app_cert,
                         const x509_cert_info_t *sub_cert,
                         const uint8_t app_priv[32],
                         const char *signing_time_utc13,
                         uint8_t **block_out, size_t *block_len_out,
                         size_t *native_lib_count_out);

/* Verify a 0x20000003 CODE_SIGN_BLOCK subblock via bounded streaming reader
 * without allocating any inlined Merkle tree payload (only Seg 1 & Seg 2 metadata).
 * verify_crypto: 0 = structural only, 1 = HAP + all .so crypto verify, 2 = HAP + .so size/coverage.
 */
int codesign_verify_block_reader(const hap_reader_t *r, const hap_layout_t *lay,
                                 uint64_t blk_off, uint32_t blk_len,
                                 int verify_crypto,
                                 const x509_cert_info_t *trusted_root,
                                 size_t *native_lib_count_out);

int codesign_verify_block_fd(int fd, uint64_t file_size, const hap_layout_t *lay,
                             uint64_t blk_off, uint32_t blk_len,
                             int verify_crypto,
                             const x509_cert_info_t *trusted_root,
                             size_t *native_lib_count_out);

int codesign_verify_block(const uint8_t *hap_data, const hap_layout_t *lay,
                          const uint8_t *blk, size_t blk_len,
                          int verify_crypto,
                          const x509_cert_info_t *trusted_root,
                          size_t *native_lib_count_out);

#endif /* DIJUN_CODESIGN_BLOCK_H */
