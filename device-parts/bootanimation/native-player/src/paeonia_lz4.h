/* SPDX-License-Identifier: Apache-2.0
 * paeonia_lz4.h - Strictly bounds-checked pure C11 LZ4 raw block decompressor.
 */
#ifndef PAEONIA_LZ4_H
#define PAEONIA_LZ4_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Decompress a raw LZ4 block (without frame header or size prefix).
 * Returns exact number of bytes written (== dst_cap) on success, or -1 on
 * truncated/malformed/overflow input. Zero heap allocation.
 */
int paeonia_lz4_decompress_safe(const uint8_t *src, size_t src_len,
                                uint8_t *dst, size_t dst_cap);

#ifdef __cplusplus
}
#endif

#endif /* PAEONIA_LZ4_H */
