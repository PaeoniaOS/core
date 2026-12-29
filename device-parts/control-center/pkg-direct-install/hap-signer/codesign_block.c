/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "codesign_block.h"
#include "cms_pkcs7.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void wr_le64(uint8_t *p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xffffffffULL));
    wr_le32(p + 4, (uint32_t)((v >> 32) & 0xffffffffULL));
}

static size_t align4(size_t v) {
    return (v + 3U) & ~3U;
}

/* ---------- O(1)-Memory Streaming 4096B fs-verity Merkle Tree ---------- */

#define FSVERITY_MAX_LEVELS 8

typedef struct {
    uint8_t *backing;
    uint8_t *page_buf;
    size_t   page_len;
    uint8_t *lvl_buf[FSVERITY_MAX_LEVELS];
    size_t   lvl_len[FSVERITY_MAX_LEVELS];
    uint64_t lvl_emitted[FSVERITY_MAX_LEVELS];
    uint64_t total_data_len;
} fsverity_stream_t;

static int fsv_stream_init(fsverity_stream_t *s) {
    memset(s, 0, sizeof(*s));
    s->backing = (uint8_t *)calloc(1U + FSVERITY_MAX_LEVELS, 4096U);
    if (!s->backing) return -1;
    s->page_buf = s->backing;
    for (int i = 0; i < FSVERITY_MAX_LEVELS; ++i) {
        s->lvl_buf[i] = s->backing + (size_t)(i + 1) * 4096U;
    }
    return 0;
}

static void fsv_stream_free(fsverity_stream_t *s) {
    free(s->backing);
    memset(s, 0, sizeof(*s));
}

static int fsv_push_hash(fsverity_stream_t *s, int start_lvl, const uint8_t hash32[32]) {
    uint8_t cur[32];
    memcpy(cur, hash32, 32U);
    for (int l = start_lvl; l < FSVERITY_MAX_LEVELS; ++l) {
        memcpy(s->lvl_buf[l] + s->lvl_len[l], cur, 32U);
        s->lvl_len[l] += 32U;
        if (s->lvl_len[l] < 4096U) return 0;
        sha256_oneshot(s->lvl_buf[l], 4096U, cur);
        s->lvl_len[l] = 0U;
        s->lvl_emitted[l]++;
    }
    return -1;
}

static int fsv_stream_update(fsverity_stream_t *s, const uint8_t *data, size_t len) {
    if (len == 0U) return 0;
    s->total_data_len += (uint64_t)len;
    size_t off = 0U;

    if (s->page_len > 0U) {
        size_t take = 4096U - s->page_len;
        if (take > len) take = len;
        memcpy(s->page_buf + s->page_len, data, take);
        s->page_len += take;
        off += take;
        if (s->page_len == 4096U) {
            uint8_t h[32];
            sha256_oneshot(s->page_buf, 4096U, h);
            s->page_len = 0U;
            if (fsv_push_hash(s, 0, h) != 0) return -1;
        }
    }

    while (len - off >= 4096U) {
        uint8_t h[32];
        sha256_oneshot(data + off, 4096U, h);
        if (fsv_push_hash(s, 0, h) != 0) return -1;
        off += 4096U;
    }

    if (off < len) {
        size_t rem = len - off;
        memcpy(s->page_buf, data + off, rem);
        s->page_len = rem;
    }
    return 0;
}

static int fsv_stream_final(fsverity_stream_t *s,
                            uint32_t desc_flags, uint64_t merkle_tree_off,
                            uint8_t formatted_out[44]) {
    uint8_t root_hash[32];
    memset(root_hash, 0, sizeof(root_hash));

    if (s->total_data_len > 0ULL) {
        if (s->page_len > 0U) {
            memset(s->page_buf + s->page_len, 0, 4096U - s->page_len);
            uint8_t h[32];
            sha256_oneshot(s->page_buf, 4096U, h);
            s->page_len = 0U;
            if (fsv_push_hash(s, 0, h) != 0) return -1;
        }
        int found = 0;
        for (int l = 0; l < FSVERITY_MAX_LEVELS; ++l) {
            if (s->lvl_len[l] == 0U) continue;
            if (s->lvl_emitted[l] == 0ULL && s->lvl_len[l] == 32U) {
                memcpy(root_hash, s->lvl_buf[l], 32U);
                found = 1;
                break;
            }
            if (s->lvl_len[l] < 4096U) {
                memset(s->lvl_buf[l] + s->lvl_len[l], 0, 4096U - s->lvl_len[l]);
            }
            uint8_t h[32];
            sha256_oneshot(s->lvl_buf[l], 4096U, h);
            s->lvl_len[l] = 0U;
            s->lvl_emitted[l]++;
            if (l + 1 >= FSVERITY_MAX_LEVELS) return -1;
            if (fsv_push_hash(s, l + 1, h) != 0) return -1;
        }
        if (!found) return -1;
    }

    uint8_t desc[256];
    memset(desc, 0, sizeof(desc));
    desc[0] = 1U;  /* version = 1 */
    desc[1] = 1U;  /* hash_algorithm = FS_VERITY_HASH_ALG_SHA256 */
    desc[2] = 12U; /* log_blocksize = 12 (4096B) */
    desc[3] = 0U;  /* salt_size = 0 */
    wr_le64(desc + 8, s->total_data_len);
    memcpy(desc + 16, root_hash, 32U);
    if (desc_flags != 0U) {
        wr_le32(desc + 112, desc_flags);
        wr_le64(desc + 120, merkle_tree_off);
    }

    uint8_t desc_digest[32];
    sha256_oneshot(desc, sizeof(desc), desc_digest);

    memcpy(formatted_out, "FSVerity", 8U);
    wr_le16(formatted_out + 8, 1U);   /* SHA-256 */
    wr_le16(formatted_out + 10, 32U); /* digest_size */
    memcpy(formatted_out + 12, desc_digest, 32U);
    return 0;
}

int fsverity_compute_formatted_digest_reader(const hap_reader_t *r,
                                             uint64_t start_off, uint64_t data_len,
                                             uint32_t desc_flags, uint64_t merkle_tree_off,
                                             uint8_t formatted_out[44]) {
    if (!formatted_out || (!r && data_len > 0ULL)) return -1;
    if (data_len > 0ULL && (!r->read_at || start_off > r->size || data_len > r->size - start_off)) {
        return -1;
    }

    fsverity_stream_t fsv;
    if (fsv_stream_init(&fsv) != 0) return -1;

    uint8_t *io_buf = (data_len > 0ULL) ? (uint8_t *)malloc(HAP_STREAM_CHUNK_BYTES) : NULL;
    if (data_len > 0ULL && !io_buf) {
        fsv_stream_free(&fsv);
        return -1;
    }

    int rc = 0;
    uint64_t off = 0ULL;
    while (off < data_len) {
        uint64_t rem = data_len - off;
        size_t take = (rem > HAP_STREAM_CHUNK_BYTES) ? HAP_STREAM_CHUNK_BYTES : (size_t)rem;
        if (r->read_at(r->ctx, io_buf, take, start_off + off) != 0 ||
            fsv_stream_update(&fsv, io_buf, take) != 0) {
            rc = -1;
            break;
        }
        off += (uint64_t)take;
    }
    free(io_buf);

    if (rc == 0) {
        rc = fsv_stream_final(&fsv, desc_flags, merkle_tree_off, formatted_out);
    }
    fsv_stream_free(&fsv);
    return rc;
}

int fsverity_compute_formatted_digest(const uint8_t *data, size_t data_len,
                                      uint8_t formatted_out[44]) {
    if (!formatted_out || (!data && data_len > 0U)) return -1;
    hap_reader_t r;
    hap_mem_reader_ctx_t mctx;
    hap_reader_init_mem(&r, &mctx, data ? data : (const uint8_t *)"", data_len);
    return fsverity_compute_formatted_digest_reader(&r, 0ULL, (uint64_t)data_len,
                                                    0U, 0ULL, formatted_out);
}

/* ---------- Native Lib Enumeration & Streaming Verification ---------- */

typedef struct {
    char    *name;
    size_t   name_len;
    uint64_t data_size;
    uint8_t *sig_der;
    size_t   sig_len;
} native_lib_sig_t;

typedef struct {
    char    *name;
    size_t   name_len;
    uint16_t method;
    uint32_t comp_size;
    uint32_t uncomp_size;
    uint64_t data_off;
} cs_zip_lib_t;

static void free_native_libs(native_lib_sig_t *libs, size_t n) {
    if (!libs) return;
    for (size_t i = 0U; i < n; ++i) {
        free(libs[i].name);
        free(libs[i].sig_der);
    }
    free(libs);
}

static void free_cs_zip_libs(cs_zip_lib_t *libs, size_t n) {
    if (!libs) return;
    for (size_t i = 0U; i < n; ++i) {
        free(libs[i].name);
    }
    free(libs);
}

static int is_native_lib_entry(const char *name, size_t len) {
    if (len < 9U) return 0; /* "libs/a.so" */
    if (memcmp(name, "libs/", 5U) != 0) return 0;
    if (memcmp(name + len - 3U, ".so", 3U) != 0) return 0;
    return 1;
}

/* Write a packed 60-byte SignInfo header + signature + 4B alignment padding */
static size_t write_sign_info(uint8_t *dst, uint64_t data_size,
                              const uint8_t *sig_der, size_t sig_len) {
    size_t padded_sig = align4(sig_len);
    size_t total = 60U + padded_sig;
    memset(dst, 0, total);
    wr_le32(dst + 0, 0U);                /* saltSize = 0 */
    wr_le32(dst + 4, (uint32_t)sig_len); /* sigSize */
    wr_le32(dst + 8, 0U);                /* flags = 0 (no inline merkle ext) */
    wr_le64(dst + 12, data_size);        /* dataSize */
    /* +20..+51: salt[32] = 0 */
    wr_le32(dst + 52, 0U);               /* extensionNum = 0 */
    wr_le32(dst + 56, (uint32_t)total);  /* extensionOffset = 60 + align4(sigLen) */
    if (sig_len > 0U) memcpy(dst + 60, sig_der, sig_len);
    return total;
}

static int collect_zip_native_libs_reader(const hap_reader_t *r, const hap_layout_t *lay,
                                          cs_zip_lib_t **libs_out, size_t *count_out) {
    *libs_out = NULL;
    *count_out = 0U;
    if (!r || !r->read_at || !lay) return -1;
    if (lay->cd_size > HAP_MAX_CD_BYTES || lay->cd_off > r->size ||
        lay->cd_size > r->size - lay->cd_off) {
        return -1;
    }

    uint8_t *cd_buf = (uint8_t *)malloc(lay->cd_size ? (size_t)lay->cd_size : 1U);
    if (!cd_buf) return -1;
    if (lay->cd_size > 0ULL && r->read_at(r->ctx, cd_buf, (size_t)lay->cd_size, lay->cd_off) != 0) {
        free(cd_buf);
        return -1;
    }

    cs_zip_lib_t *libs = NULL;
    size_t cnt = 0U, cap = 0U;
    size_t pos = 0U, end = (size_t)lay->cd_size;

    while (pos + 46U <= end) {
        const uint8_t *cd = cd_buf + pos;
        if (rd_le32(cd) != 0x02014b50U) {
            free_cs_zip_libs(libs, cnt);
            free(cd_buf);
            return -1;
        }
        uint16_t method    = rd_le16(cd + 10);
        uint32_t comp_sz   = rd_le32(cd + 20);
        uint32_t uncomp_sz = rd_le32(cd + 24);
        uint16_t fn_len    = rd_le16(cd + 28);
        uint16_t ex_len    = rd_le16(cd + 30);
        uint16_t cm_len    = rd_le16(cd + 32);
        uint32_t loc_off   = rd_le32(cd + 42);

        size_t next = pos + 46U + (size_t)fn_len + (size_t)ex_len + (size_t)cm_len;
        if (next > end) {
            free_cs_zip_libs(libs, cnt);
            free(cd_buf);
            return -1;
        }
        const char *fn = (const char *)(cd + 46U);
        if (is_native_lib_entry(fn, fn_len)) {
            if (cnt >= CSB_MAX_NATIVE_LIBS) {
                free_cs_zip_libs(libs, cnt);
                free(cd_buf);
                return -1;
            }
            if ((uint64_t)loc_off + 30ULL > lay->sb_start) {
                free_cs_zip_libs(libs, cnt);
                free(cd_buf);
                return -1;
            }
            uint8_t lh[30];
            if (r->read_at(r->ctx, lh, 30U, (uint64_t)loc_off) != 0 ||
                rd_le32(lh) != 0x04034b50U) {
                free_cs_zip_libs(libs, cnt);
                free(cd_buf);
                return -1;
            }
            uint16_t lfn = rd_le16(lh + 26);
            uint16_t lex = rd_le16(lh + 28);
            uint64_t data_off = (uint64_t)loc_off + 30ULL + (uint64_t)lfn + (uint64_t)lex;
            if (data_off > lay->sb_start ||
                (uint64_t)comp_sz > lay->sb_start - data_off ||
                (uint64_t)uncomp_sz > HAP_MAX_SINGLE_ENTRY ||
                (method == 0U && comp_sz != uncomp_sz)) {
                free_cs_zip_libs(libs, cnt);
                free(cd_buf);
                return -1;
            }

            if (cnt == cap) {
                size_t ncap = cap ? cap * 2U : 16U;
                if (ncap > CSB_MAX_NATIVE_LIBS) ncap = CSB_MAX_NATIVE_LIBS;
                cs_zip_lib_t *nl = (cs_zip_lib_t *)realloc(libs, ncap * sizeof(cs_zip_lib_t));
                if (!nl) {
                    free_cs_zip_libs(libs, cnt);
                    free(cd_buf);
                    return -1;
                }
                libs = nl;
                cap = ncap;
            }
            char *dup = (char *)malloc((size_t)fn_len + 1U);
            if (!dup) {
                free_cs_zip_libs(libs, cnt);
                free(cd_buf);
                return -1;
            }
            memcpy(dup, fn, fn_len);
            dup[fn_len] = '\0';
            libs[cnt].name = dup;
            libs[cnt].name_len = (size_t)fn_len;
            libs[cnt].method = method;
            libs[cnt].comp_size = comp_sz;
            libs[cnt].uncomp_size = uncomp_sz;
            libs[cnt].data_off = data_off;
            cnt++;
        }
        pos = next;
    }

    free(cd_buf);
    *libs_out = libs;
    *count_out = cnt;
    return 0;
}

static int fsv_inflate_sink(void *ctx, const uint8_t *chunk, size_t len) {
    return fsv_stream_update((fsverity_stream_t *)ctx, chunk, len);
}

static int compute_zip_lib_fsverity_reader(const hap_reader_t *r, const cs_zip_lib_t *lib,
                                           uint32_t desc_flags, uint64_t merkle_tree_off,
                                           uint8_t formatted_out[44]) {
    if (lib->method == 0U) {
        return fsverity_compute_formatted_digest_reader(r, lib->data_off,
                                                        (uint64_t)lib->uncomp_size,
                                                        desc_flags, merkle_tree_off,
                                                        formatted_out);
    }
    if (lib->method == 8U) {
        fsverity_stream_t fsv;
        if (fsv_stream_init(&fsv) != 0) return -1;
        uint64_t written = 0ULL;
        int irc = rfc1951_inflate_reader_to_sink(r, lib->data_off, (uint64_t)lib->comp_size,
                                                 (uint64_t)lib->uncomp_size ? (uint64_t)lib->uncomp_size : 1ULL,
                                                 fsv_inflate_sink, &fsv, &written);
        if (irc != 0 || written != (uint64_t)lib->uncomp_size ||
            fsv_stream_final(&fsv, desc_flags, merkle_tree_off, formatted_out) != 0) {
            fsv_stream_free(&fsv);
            return -1;
        }
        fsv_stream_free(&fsv);
        return 0;
    }
    return -1;
}

int codesign_build_block_reader(const hap_reader_t *r, const hap_layout_t *lay,
                                uint32_t csb_file_off_hint,
                                const x509_cert_info_t *app_cert,
                                const x509_cert_info_t *sub_cert,
                                const uint8_t app_priv[32],
                                const char *signing_time_utc13,
                                uint8_t **block_out, size_t *block_len_out,
                                size_t *native_lib_count_out) {
    if (!r || !r->read_at || !lay || !app_cert || !sub_cert || !app_priv ||
        !signing_time_utc13 || !block_out || !block_len_out) {
        return -1;
    }
    *block_out = NULL;
    *block_len_out = 0U;
    if (native_lib_count_out) *native_lib_count_out = 0U;

    /* 1. Sign HAP itself (data = [0 .. lay->sb_start)) via O(1)-memory streaming fs-verity */
    uint8_t hap_fsv[44];
    if (fsverity_compute_formatted_digest_reader(r, 0ULL, lay->sb_start,
                                                 0U, 0ULL, hap_fsv) != 0) {
        return -1;
    }
    uint8_t *hap_sig = NULL;
    size_t hap_sig_len = 0U;
    if (cms_build_detached_signed_data(hap_fsv, sizeof(hap_fsv),
                                       app_cert, sub_cert, 1U, app_priv, signing_time_utc13,
                                       &hap_sig, &hap_sig_len) != 0) {
        return -1;
    }

    /* 2. Enumerate & sign all native .so files under libs/ via streaming fs-verity */
    cs_zip_lib_t *zip_libs = NULL;
    size_t nlibs = 0U;
    if (collect_zip_native_libs_reader(r, lay, &zip_libs, &nlibs) != 0) {
        free(hap_sig);
        return -1;
    }

    native_lib_sig_t *libs = NULL;
    if (nlibs > 0U) {
        libs = (native_lib_sig_t *)calloc(nlibs, sizeof(native_lib_sig_t));
        if (!libs) {
            free_cs_zip_libs(zip_libs, nlibs);
            free(hap_sig);
            return -1;
        }
        for (size_t i = 0U; i < nlibs; ++i) {
            libs[i].name = zip_libs[i].name;
            libs[i].name_len = zip_libs[i].name_len;
            zip_libs[i].name = NULL;

            uint8_t so_fsv[44];
            if (compute_zip_lib_fsverity_reader(r, &zip_libs[i], 0U, 0ULL, so_fsv) != 0 ||
                cms_build_detached_signed_data(so_fsv, sizeof(so_fsv),
                                               app_cert, sub_cert, 1U, app_priv,
                                               signing_time_utc13,
                                               &libs[i].sig_der, &libs[i].sig_len) != 0) {
                free_cs_zip_libs(zip_libs, nlibs);
                free_native_libs(libs, nlibs);
                free(hap_sig);
                return -1;
            }
            libs[i].data_size = (uint64_t)zip_libs[i].uncomp_size;
        }
    }
    free_cs_zip_libs(zip_libs, nlibs);

    /* 3. Compute exact segment sizes and offsets (overflow-safe & bounded) */
    const size_t csb_hdr_size = 32U + 3U * 12U; /* 68 bytes (4B aligned) */
    const size_t seg0_off = csb_hdr_size;
    const size_t seg0_size = 64U;

    if (hap_sig_len > HAP_MAX_SIGN_BLOCK_BYTES - 68U) {
        free_native_libs(libs, nlibs);
        free(hap_sig);
        return -1;
    }
    const size_t seg1_off = seg0_off + seg0_size;
    const size_t seg1_size = 4U + 60U + align4(hap_sig_len);

    const size_t seg2_off = seg1_off + seg1_size;
    if (nlibs > (HAP_MAX_SIGN_BLOCK_BYTES - 12U) / 16U) {
        free_native_libs(libs, nlibs);
        free(hap_sig);
        return -1;
    }
    size_t seg2_names_off = 12U + nlibs * 16U;
    size_t seg2_names_bytes = 0U;
    for (size_t i = 0U; i < nlibs; ++i) {
        if (libs[i].name_len > HAP_MAX_SIGN_BLOCK_BYTES - seg2_names_bytes) {
            free_native_libs(libs, nlibs);
            free(hap_sig);
            return -1;
        }
        seg2_names_bytes += libs[i].name_len;
    }
    if (seg2_names_off > HAP_MAX_SIGN_BLOCK_BYTES - seg2_names_bytes ||
        seg2_names_off + seg2_names_bytes > HAP_MAX_SIGN_BLOCK_BYTES - 3U) {
        free_native_libs(libs, nlibs);
        free(hap_sig);
        return -1;
    }
    size_t seg2_si_base = align4(seg2_names_off + seg2_names_bytes);
    size_t seg2_si_bytes = 0U;
    for (size_t i = 0U; i < nlibs; ++i) {
        if (libs[i].sig_len > HAP_MAX_SIGN_BLOCK_BYTES - 64U) {
            free_native_libs(libs, nlibs);
            free(hap_sig);
            return -1;
        }
        size_t si_sz = 60U + align4(libs[i].sig_len);
        if (si_sz > HAP_MAX_SIGN_BLOCK_BYTES - seg2_si_bytes) {
            free_native_libs(libs, nlibs);
            free(hap_sig);
            return -1;
        }
        seg2_si_bytes += si_sz;
    }
    if (nlibs > 0U && seg2_si_base > HAP_MAX_SIGN_BLOCK_BYTES - seg2_si_bytes) {
        free_native_libs(libs, nlibs);
        free(hap_sig);
        return -1;
    }
    const size_t seg2_size = (nlibs == 0U) ? 12U : (seg2_si_base + seg2_si_bytes);

    if (seg2_off > HAP_MAX_SIGN_BLOCK_BYTES - seg2_size) {
        free_native_libs(libs, nlibs);
        free(hap_sig);
        return -1;
    }
    const size_t csb_total = seg2_off + seg2_size;
    if (csb_total > SIZE_MAX - 12U || csb_total > UINT32_MAX - 12U) {
        free_native_libs(libs, nlibs);
        free(hap_sig);
        return -1;
    }
    const size_t tlv_total = 12U + csb_total;

    uint8_t *buf = (uint8_t *)calloc(1U, tlv_total);
    if (!buf) {
        free_native_libs(libs, nlibs);
        free(hap_sig);
        return -1;
    }

    /* Outer 12B PropertyBlobHeader */
    wr_le32(buf + 0, CSB_TLV_TYPE_CODESIGN);
    wr_le32(buf + 4, (uint32_t)csb_total);
    wr_le32(buf + 8, csb_file_off_hint);

    uint8_t *csb = buf + 12U;

    /* CodeSignBlockHeader (32B) */
    wr_le64(csb + 0, CSB_HEADER_MAGIC);
    wr_le32(csb + 8, CSB_VERSION_1);
    wr_le32(csb + 12, (uint32_t)csb_total);
    wr_le32(csb + 16, 3U); /* segmentNum = 3 */
    wr_le32(csb + 20, (nlibs > 0U) ? CSB_FLAG_NATIVE_LIB : 0U);
    wr_le64(csb + 24, 0ULL);

    /* 3 SegmentHeaders (36B) */
    wr_le32(csb + 32, CSB_SEG_FSVERITY);
    wr_le32(csb + 36, (uint32_t)seg0_off);
    wr_le32(csb + 40, (uint32_t)seg0_size);

    wr_le32(csb + 44, CSB_SEG_HAP_INFO);
    wr_le32(csb + 48, (uint32_t)seg1_off);
    wr_le32(csb + 52, (uint32_t)seg1_size);

    wr_le32(csb + 56, CSB_SEG_NATIVE_LIB);
    wr_le32(csb + 60, (uint32_t)seg2_off);
    wr_le32(csb + 64, (uint32_t)seg2_size);

    /* Segment 0: FsVerityInfoSegment (64B) */
    uint8_t *s0 = csb + seg0_off;
    wr_le32(s0 + 0, CSB_FSVERITY_MAGIC);
    s0[4] = 1U;  /* version = 1 */
    s0[5] = 1U;  /* hashAlgorithm = SHA-256 */
    s0[6] = 12U; /* log2BlockSize = 12 (4096) */

    /* Segment 1: HapInfoSegment */
    uint8_t *s1 = csb + seg1_off;
    wr_le32(s1 + 0, CSB_HAP_INFO_MAGIC);
    (void)write_sign_info(s1 + 4, lay->sb_start, hap_sig, hap_sig_len);

    /* Segment 2: NativeLibInfoSegment */
    uint8_t *s2 = csb + seg2_off;
    wr_le32(s2 + 0, CSB_NATIVE_LIB_MAGIC);
    wr_le32(s2 + 4, (uint32_t)seg2_size);
    wr_le32(s2 + 8, (uint32_t)nlibs);

    size_t cur_fn = seg2_names_off;
    size_t cur_si = seg2_si_base;
    for (size_t i = 0U; i < nlibs; ++i) {
        size_t si_sz = 60U + align4(libs[i].sig_len);
        uint8_t *ent = s2 + 12U + i * 16U;
        wr_le32(ent + 0, (uint32_t)cur_fn);
        wr_le32(ent + 4, (uint32_t)libs[i].name_len);
        wr_le32(ent + 8, (uint32_t)cur_si);
        wr_le32(ent + 12, (uint32_t)si_sz);

        memcpy(s2 + cur_fn, libs[i].name, libs[i].name_len);
        (void)write_sign_info(s2 + cur_si, libs[i].data_size,
                              libs[i].sig_der, libs[i].sig_len);
        cur_fn += libs[i].name_len;
        cur_si += si_sz;
    }

    free_native_libs(libs, nlibs);
    free(hap_sig);

    *block_out = buf;
    *block_len_out = tlv_total;
    if (native_lib_count_out) *native_lib_count_out = nlibs;
    return 0;
}

int codesign_build_block_fd(int fd, uint64_t file_size, const hap_layout_t *lay,
                            uint32_t csb_file_off_hint,
                            const x509_cert_info_t *app_cert,
                            const x509_cert_info_t *sub_cert,
                            const uint8_t app_priv[32],
                            const char *signing_time_utc13,
                            uint8_t **block_out, size_t *block_len_out,
                            size_t *native_lib_count_out) {
    hap_reader_t r;
    hap_fd_reader_ctx_t fctx;
    hap_reader_init_fd(&r, &fctx, fd, file_size);
    return codesign_build_block_reader(&r, lay, csb_file_off_hint, app_cert, sub_cert,
                                       app_priv, signing_time_utc13,
                                       block_out, block_len_out, native_lib_count_out);
}

int codesign_build_block(const uint8_t *orig_data, const hap_layout_t *lay,
                         uint32_t csb_file_off_hint,
                         const x509_cert_info_t *app_cert,
                         const x509_cert_info_t *sub_cert,
                         const uint8_t app_priv[32],
                         const char *signing_time_utc13,
                         uint8_t **block_out, size_t *block_len_out,
                         size_t *native_lib_count_out) {
    if (!orig_data || !lay) return -1;
    hap_reader_t r;
    hap_mem_reader_ctx_t mctx;
    hap_reader_init_mem(&r, &mctx, orig_data, (size_t)lay->file_size);
    return codesign_build_block_reader(&r, lay, csb_file_off_hint, app_cert, sub_cert,
                                       app_priv, signing_time_utc13,
                                       block_out, block_len_out, native_lib_count_out);
}

static void parse_signinfo_merkle_ext(const uint8_t *si, size_t si_avail,
                                      uint32_t sig_sz, uint32_t *out_flags,
                                      uint64_t *out_mt_off) {
    *out_flags = 0U;
    *out_mt_off = 0ULL;
    uint32_t si_flags = rd_le32(si + 8);
    uint32_t ext_num = rd_le32(si + 52);
    if ((si_flags & 1U) == 0U || ext_num == 0U) return;
    size_t epos = 60U + align4((size_t)sig_sz);
    for (uint32_t e = 0U; e < ext_num && epos + 8U <= si_avail; ++e) {
        uint32_t et = rd_le32(si + epos);
        uint32_t esz = rd_le32(si + epos + 4U);
        if (esz > si_avail - (epos + 8U)) break;
        if (et == 1U && esz >= 16U) {
            *out_flags = 1U;
            *out_mt_off = rd_le64(si + epos + 16U);
            break;
        }
        epos += 8U + (size_t)esz;
    }
}

int codesign_verify_block_reader(const hap_reader_t *r, const hap_layout_t *lay,
                                 uint64_t blk_off, uint32_t blk_len,
                                 int verify_crypto,
                                 const x509_cert_info_t *trusted_root,
                                 size_t *native_lib_count_out) {
    if (!r || !r->read_at || !lay || blk_len < 13U) return -1;
    if (blk_off > r->size || (uint64_t)blk_len > r->size - blk_off) return -1;

    /* 1. Locate outer TLV 0x30000001 without reading any inlined Merkle tree */
    uint64_t csb_off = 0ULL;
    uint32_t csb_len = 0U;
    int found_csb = 0;
    uint32_t pos = 0U;
    while ((uint64_t)pos + 12ULL <= (uint64_t)blk_len) {
        uint8_t tlv[12];
        if (r->read_at(r->ctx, tlv, sizeof(tlv), blk_off + (uint64_t)pos) != 0) return -2;
        uint32_t t = rd_le32(tlv + 0);
        uint32_t l = rd_le32(tlv + 4);
        if (l > blk_len - (pos + 12U)) return -2;
        if (t == CSB_TLV_TYPE_CODESIGN) {
            if (l == 0U) return -3;
            csb_off = blk_off + (uint64_t)pos + 12ULL;
            csb_len = l;
            found_csb = 1;
            break;
        }
        pos += 12U + l;
    }
    if (!found_csb || csb_len < 68U) return -4;

    /* 2. CodeSignBlockHeader + 3 SegmentHeaders (68B) */
    uint8_t hdr[68];
    if (r->read_at(r->ctx, hdr, sizeof(hdr), csb_off) != 0) return -4;
    if (rd_le64(hdr + 0) != CSB_HEADER_MAGIC) return -5;
    if (rd_le32(hdr + 8) != CSB_VERSION_1) return -6;
    if (rd_le32(hdr + 12) != csb_len) return -7;
    uint32_t seg_num = rd_le32(hdr + 16);
    if (seg_num != 3U) return -8;
    uint32_t csb_flags = rd_le32(hdr + 20);
    if ((csb_flags & CSB_FLAG_MERKLE_INLINED) == 0U && csb_len > HAP_MAX_SIGN_BLOCK_BYTES) {
        return -7;
    }

    /* Seg 0: FsVerityInfoSegment (bounded small header read) */
    if (rd_le32(hdr + 32) != CSB_SEG_FSVERITY) return -9;
    uint32_t s0_off = rd_le32(hdr + 36);
    if (s0_off >= csb_len || csb_len - s0_off < 9U) return -10;
    uint8_t s0[9];
    if (r->read_at(r->ctx, s0, sizeof(s0), csb_off + (uint64_t)s0_off) != 0) return -10;
    if (rd_le32(s0 + 0) != CSB_FSVERITY_MAGIC) return -11;
    if (s0[4] != 1U || s0[5] != 1U || s0[6] != 12U) return -12;

    /* Seg 1: HapInfoSegment (bounded <= 32 MiB) */
    if (rd_le32(hdr + 44) != CSB_SEG_HAP_INFO) return -13;
    uint32_t s1_off = rd_le32(hdr + 48);
    uint32_t s1_sz  = rd_le32(hdr + 52);
    if (s1_off >= csb_len || csb_len - s1_off < 65U) return -14;
    if (s1_sz < 64U || s1_sz > csb_len - s1_off || s1_sz > HAP_MAX_SIGN_BLOCK_BYTES) return -14;

    uint8_t *s1 = (uint8_t *)malloc((size_t)s1_sz);
    if (!s1) return -14;
    if (r->read_at(r->ctx, s1, (size_t)s1_sz, csb_off + (uint64_t)s1_off) != 0) {
        free(s1);
        return -14;
    }
    if (rd_le32(s1 + 0) != CSB_HAP_INFO_MAGIC) {
        free(s1);
        return -15;
    }
    if ((csb_flags & CSB_FLAG_MERKLE_INLINED) != 0U) {
        uint32_t ext_off = rd_le32(s1 + 60);
        if (ext_off >= csb_len) {
            free(s1);
            return -16;
        }
    }

    const uint8_t *hap_si = s1 + 4;
    uint32_t hap_sig_sz = rd_le32(hap_si + 4);
    uint64_t hap_data_sz = rd_le64(hap_si + 12);
    if ((uint64_t)hap_sig_sz > (uint64_t)s1_sz - 64ULL) {
        free(s1);
        return -17;
    }
    if (verify_crypto >= 1) {
        if (hap_data_sz == 0ULL || hap_data_sz > lay->sb_start) {
            free(s1);
            return -18;
        }
        uint32_t fsv_flags = 0U;
        uint64_t fsv_mt_off = 0ULL;
        parse_signinfo_merkle_ext(hap_si, (size_t)s1_sz - 4U, hap_sig_sz, &fsv_flags, &fsv_mt_off);
        uint8_t hap_fsv[44];
        if (fsverity_compute_formatted_digest_reader(r, 0ULL, hap_data_sz,
                                                     fsv_flags, fsv_mt_off, hap_fsv) != 0) {
            free(s1);
            return -19;
        }
        if (cms_verify_detached_signed_data(hap_si + 60, hap_sig_sz,
                                            hap_fsv, sizeof(hap_fsv),
                                            trusted_root) != 0) {
            free(s1);
            return -20;
        }
    }
    free(s1);
    s1 = NULL;

    /* Seg 2: NativeLibInfoSegment (bounded <= 32 MiB) */
    if (rd_le32(hdr + 56) != CSB_SEG_NATIVE_LIB) return -21;
    uint32_t s2_off = rd_le32(hdr + 60);
    if (s2_off >= csb_len || csb_len - s2_off < 12U) return -22;
    uint8_t s2_hdr[12];
    if (r->read_at(r->ctx, s2_hdr, sizeof(s2_hdr), csb_off + (uint64_t)s2_off) != 0) return -22;
    if (rd_le32(s2_hdr + 0) != CSB_NATIVE_LIB_MAGIC) return -23;
    uint32_t s2_seg_sz = rd_le32(s2_hdr + 4);
    uint32_t sec_num   = rd_le32(s2_hdr + 8);
    if (s2_seg_sz < 12U || s2_seg_sz > csb_len - s2_off || s2_seg_sz > HAP_MAX_SIGN_BLOCK_BYTES) {
        return -24;
    }
    if ((csb_flags & CSB_FLAG_NATIVE_LIB) != 0U && sec_num == 0U) return -25;
    if (sec_num > CSB_MAX_NATIVE_LIBS || sec_num > (s2_seg_sz - 12U) / 16U) return -26;

    uint8_t *s2 = (uint8_t *)malloc((size_t)s2_seg_sz);
    if (!s2) return -24;
    if (r->read_at(r->ctx, s2, (size_t)s2_seg_sz, csb_off + (uint64_t)s2_off) != 0) {
        free(s2);
        return -24;
    }

    /* Enumerate ZIP native .so entries under libs/ to verify 100% coverage */
    cs_zip_lib_t *zip_libs = NULL;
    size_t zip_nlibs = 0U;
    if (collect_zip_native_libs_reader(r, lay, &zip_libs, &zip_nlibs) != 0) {
        free(s2);
        return -27;
    }
    uint8_t *matched = zip_nlibs ? (uint8_t *)calloc(zip_nlibs, 1U) : NULL;
    if (zip_nlibs && !matched) {
        free_cs_zip_libs(zip_libs, zip_nlibs);
        free(s2);
        return -28;
    }

    int rc = 0;
    for (uint32_t i = 0U; i < sec_num; ++i) {
        const uint8_t *ent = s2 + 12U + (size_t)i * 16U;
        uint32_t fn_off = rd_le32(ent + 0);
        uint32_t fn_sz  = rd_le32(ent + 4);
        uint32_t si_off = rd_le32(ent + 8);
        uint32_t si_sz  = rd_le32(ent + 12);

        if (fn_off >= s2_seg_sz || fn_sz >= s2_seg_sz - fn_off) { rc = -29; break; }
        if (si_off >= s2_seg_sz || si_sz < 60U || si_sz >= s2_seg_sz || si_off > s2_seg_sz - si_sz) {
            rc = -30;
            break;
        }
        const char *fn = (const char *)(s2 + fn_off);
        const uint8_t *si = s2 + si_off;
        uint32_t sig_sz = rd_le32(si + 4);
        if ((uint64_t)sig_sz > (uint64_t)si_sz - 60ULL) { rc = -31; break; }

        for (size_t j = 0U; j < zip_nlibs; ++j) {
            if (!matched[j] && zip_libs[j].name_len == (size_t)fn_sz &&
                memcmp(zip_libs[j].name, fn, fn_sz) == 0) {
                matched[j] = 1U;
                if (verify_crypto >= 1) {
                    if (rd_le64(si + 12) != (uint64_t)zip_libs[j].uncomp_size) {
                        rc = -33;
                        break;
                    }
                    if (verify_crypto == 1) {
                        uint32_t sf = 0U;
                        uint64_t smt = 0ULL;
                        parse_signinfo_merkle_ext(si, (size_t)si_sz, sig_sz, &sf, &smt);
                        uint8_t so_fsv[44];
                        if (compute_zip_lib_fsverity_reader(r, &zip_libs[j], sf, smt, so_fsv) != 0 ||
                            cms_verify_detached_signed_data(si + 60, sig_sz,
                                                            so_fsv, sizeof(so_fsv),
                                                            trusted_root) != 0) {
                            rc = -34;
                            break;
                        }
                    }
                }
                break;
            }
        }
        if (rc != 0) break;
    }

    if (rc == 0) {
        for (size_t j = 0U; j < zip_nlibs; ++j) {
            if (!matched[j]) {
                rc = -35; /* ZIP native .so missing from NativeLibInfoSegment */
                break;
            }
        }
    }

    free(matched);
    free_cs_zip_libs(zip_libs, zip_nlibs);
    free(s2);

    if (rc == 0 && native_lib_count_out) *native_lib_count_out = (size_t)sec_num;
    return rc;
}

int codesign_verify_block_fd(int fd, uint64_t file_size, const hap_layout_t *lay,
                             uint64_t blk_off, uint32_t blk_len,
                             int verify_crypto,
                             const x509_cert_info_t *trusted_root,
                             size_t *native_lib_count_out) {
    hap_reader_t r;
    hap_fd_reader_ctx_t fctx;
    hap_reader_init_fd(&r, &fctx, fd, file_size);
    return codesign_verify_block_reader(&r, lay, blk_off, blk_len,
                                        verify_crypto, trusted_root,
                                        native_lib_count_out);
}

int codesign_verify_block(const uint8_t *hap_data, const hap_layout_t *lay,
                          const uint8_t *blk, size_t blk_len,
                          int verify_crypto,
                          const x509_cert_info_t *trusted_root,
                          size_t *native_lib_count_out) {
    if (!hap_data || !lay || !blk || blk_len < 13U || blk_len > UINT32_MAX) return -1;
    if ((uintptr_t)blk >= (uintptr_t)hap_data &&
        (uintptr_t)blk <= (uintptr_t)hap_data + (size_t)lay->file_size &&
        (size_t)((const uint8_t *)blk - hap_data) + blk_len <= (size_t)lay->file_size) {
        hap_reader_t r;
        hap_mem_reader_ctx_t mctx;
        hap_reader_init_mem(&r, &mctx, hap_data, (size_t)lay->file_size);
        return codesign_verify_block_reader(&r, lay, (uint64_t)(blk - hap_data),
                                            (uint32_t)blk_len, verify_crypto,
                                            trusted_root, native_lib_count_out);
    }
    return -1;
}
