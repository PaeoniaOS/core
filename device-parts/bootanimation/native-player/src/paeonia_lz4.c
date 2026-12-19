/* SPDX-License-Identifier: Apache-2.0
 * paeonia_lz4.c - Strictly bounds-checked pure C11 LZ4 raw block decompressor.
 */
#include "paeonia_lz4.h"

#include <limits.h>
#include <string.h>

int paeonia_lz4_decompress_safe(const uint8_t *src, size_t src_len,
                                uint8_t *dst, size_t dst_cap)
{
    if (!src || !dst || src_len == 0u || dst_cap == 0u) {
        return -1;
    }

    size_t ip = 0u;
    size_t op = 0u;

    for (;;) {
        if (ip >= src_len) {
            return -1;
        }
        const uint8_t token = src[ip++];

        /* 1. Decode literal run length */
        size_t lit_len = (size_t)(token >> 4);
        if (lit_len == 15u) {
            for (;;) {
                if (ip >= src_len) {
                    return -1;
                }
                const uint8_t s = src[ip++];
                if (lit_len >= dst_cap || s > dst_cap - lit_len) {
                    return -1;
                }
                lit_len += (size_t)s;
                if (s != 255u) {
                    break;
                }
            }
        }
        if (lit_len > src_len - ip || lit_len > dst_cap - op) {
            return -1;
        }
        if (lit_len > 0u) {
            memcpy(dst + op, src + ip, lit_len);
            ip += lit_len;
            op += lit_len;
        }

        /* End of block is reached right after the final literals sequence */
        if (ip == src_len) {
            break;
        }

        /* 2. Decode 16-bit little-endian match offset */
        if (src_len - ip < 2u) {
            return -1;
        }
        const size_t offset = (size_t)src[ip] | ((size_t)src[ip + 1u] << 8);
        ip += 2u;
        if (offset == 0u || offset > op) {
            return -1;
        }

        /* 3. Decode match length (minimum match is 4 bytes) */
        size_t match_len = (size_t)(token & 0x0fu) + 4u;
        if ((token & 0x0fu) == 15u) {
            for (;;) {
                if (ip >= src_len) {
                    return -1;
                }
                const uint8_t s = src[ip++];
                if (match_len >= dst_cap || s > dst_cap - match_len) {
                    return -1;
                }
                match_len += (size_t)s;
                if (s != 255u) {
                    break;
                }
            }
        }
        if (match_len > dst_cap - op) {
            return -1;
        }

        /* Byte-wise copy handles overlapping RLE-style LZ4 matches safely */
        size_t mpos = op - offset;
        for (size_t k = 0u; k < match_len; ++k) {
            dst[op++] = dst[mpos++];
        }
    }

    return (op == dst_cap && dst_cap <= (size_t)INT_MAX) ? (int)op : -1;
}
