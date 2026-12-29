/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "zip_inflate_hap.h"
#include "sha256_p256.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

_Static_assert(sizeof(off_t) == 8, "64-bit off_t is required for 4 GiB HAP streaming");

static uint32_t g_hap_sign_tmp_seq = 0U;

static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void wr_le64(uint8_t *p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xffffffffU));
    wr_le32(p + 4, (uint32_t)(v >> 32));
}

/* ---------- Streaming Reader Abstraction ---------- */

static int mem_read_at(void *ctx, void *buf, size_t len, uint64_t off) {
    const hap_mem_reader_ctx_t *m = (const hap_mem_reader_ctx_t *)ctx;
    if (!m) return -1;
    if (off > m->size || (uint64_t)len > m->size - off) return -1;
    if (len > 0U) memcpy(buf, m->data + off, len);
    return 0;
}

static int fd_read_at(void *ctx, void *buf, size_t len, uint64_t off) {
    const hap_fd_reader_ctx_t *f = (const hap_fd_reader_ctx_t *)ctx;
    if (!f || f->fd < 0) return -1;
    if (off > f->size || (uint64_t)len > f->size - off) return -1;
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0U;
    while (got < len) {
        uint64_t cur = off + (uint64_t)got;
        if (cur > (uint64_t)INT64_MAX) return -1;
        ssize_t r = pread(f->fd, p + got, len - got, (off_t)cur);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

void hap_reader_init_mem(hap_reader_t *r, hap_mem_reader_ctx_t *mctx,
                         const uint8_t *data, size_t len) {
    mctx->data = data;
    mctx->size = (uint64_t)len;
    r->ctx = mctx;
    r->size = (uint64_t)len;
    r->read_at = mem_read_at;
}

void hap_reader_init_fd(hap_reader_t *r, hap_fd_reader_ctx_t *fctx,
                        int fd, uint64_t size) {
    fctx->fd = fd;
    fctx->size = size;
    r->ctx = fctx;
    r->size = size;
    r->read_at = fd_read_at;
}

/* ---------- Pure C11 Streaming RFC 1951 Inflate (32 KiB Window + 64 KiB IO) ---------- */

typedef struct {
    const hap_reader_t *r;
    uint64_t start_off;
    uint64_t comp_len;
    uint64_t consumed;
    uint8_t *in_buf;
    size_t in_pos;
    size_t in_len;
    uint64_t bit_buf;
    int bit_cnt;
} bit_stream_t;

static int bs_refill(bit_stream_t *bs) {
    if (bs->consumed >= bs->comp_len) return -1;
    uint64_t rem = bs->comp_len - bs->consumed;
    size_t take = (rem > HAP_STREAM_CHUNK_BYTES) ? HAP_STREAM_CHUNK_BYTES : (size_t)rem;
    if (bs->r->read_at(bs->r->ctx, bs->in_buf, take, bs->start_off + bs->consumed) != 0) {
        return -1;
    }
    bs->consumed += (uint64_t)take;
    bs->in_pos = 0U;
    bs->in_len = take;
    return 0;
}

static int bs_ensure(bit_stream_t *bs, int n) {
    while (bs->bit_cnt < n) {
        if (bs->in_pos >= bs->in_len) {
            if (bs_refill(bs) != 0) return -1;
        }
        bs->bit_buf |= ((uint64_t)bs->in_buf[bs->in_pos++]) << bs->bit_cnt;
        bs->bit_cnt += 8;
    }
    return 0;
}

static int bs_read(bit_stream_t *bs, int n, uint32_t *out) {
    if (n == 0) {
        *out = 0U;
        return 0;
    }
    if (bs_ensure(bs, n) != 0) return -1;
    *out = (uint32_t)(bs->bit_buf & ((1ULL << n) - 1ULL));
    bs->bit_buf >>= n;
    bs->bit_cnt -= n;
    return 0;
}

static void bs_align(bit_stream_t *bs) {
    int drop = bs->bit_cnt & 7;
    bs->bit_buf >>= drop;
    bs->bit_cnt -= drop;
}

static int bs_read_bytes(bit_stream_t *bs, uint8_t *dst, size_t n) {
    bs_align(bs);
    while (n > 0U && bs->bit_cnt >= 8) {
        *dst++ = (uint8_t)(bs->bit_buf & 0xffU);
        bs->bit_buf >>= 8;
        bs->bit_cnt -= 8;
        n--;
    }
    while (n > 0U) {
        if (bs->in_pos >= bs->in_len) {
            if (bs_refill(bs) != 0) return -1;
        }
        size_t avail = bs->in_len - bs->in_pos;
        size_t take = (n < avail) ? n : avail;
        memcpy(dst, bs->in_buf + bs->in_pos, take);
        bs->in_pos += take;
        dst += take;
        n -= take;
    }
    return 0;
}

#define HUFF_MAXBITS 15
#define HUFF_MAXSYMS 320

typedef struct {
    int count[HUFF_MAXBITS + 1];
    int symbol[HUFF_MAXSYMS];
    int max_sym;
} huff_tree_t;

static int huff_build(huff_tree_t *t, const int *lengths, int num_syms) {
    if (num_syms <= 0 || num_syms > HUFF_MAXSYMS) return -1;
    memset(t, 0, sizeof(*t));
    t->max_sym = num_syms;

    int offs[HUFF_MAXBITS + 1];
    for (int i = 0; i < num_syms; ++i) {
        if (lengths[i] < 0 || lengths[i] > HUFF_MAXBITS) return -1;
        t->count[lengths[i]]++;
    }
    if (t->count[0] == num_syms) return 0;

    int left = 1;
    for (int len = 1; len <= HUFF_MAXBITS; ++len) {
        left <<= 1;
        left -= t->count[len];
        if (left < 0) return -1;
    }

    offs[1] = 0;
    for (int len = 1; len < HUFF_MAXBITS; ++len) {
        offs[len + 1] = offs[len] + t->count[len];
    }
    for (int sym = 0; sym < num_syms; ++sym) {
        if (lengths[sym] != 0) {
            t->symbol[offs[lengths[sym]]++] = sym;
        }
    }
    return 0;
}

static int huff_decode(bit_stream_t *bs, const huff_tree_t *t, int *sym_out) {
    int code = 0;
    int first = 0;
    int index = 0;
    for (int len = 1; len <= HUFF_MAXBITS; ++len) {
        uint32_t bit = 0;
        if (bs_read(bs, 1, &bit) != 0) return -1;
        code |= (int)bit;
        int count = t->count[len];
        if (code - count < first) {
            int pos = index + (code - first);
            if (pos < 0 || pos >= t->max_sym) return -1;
            *sym_out = t->symbol[pos];
            return 0;
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

typedef struct {
    uint8_t *win;
    uint8_t *out_buf;
    size_t out_pos;
    uint64_t total_out;
    uint64_t max_out;
    hap_inflate_sink_fn sink_fn;
    void *sink_ctx;
} inf_out_t;

static int inf_flush(inf_out_t *o) {
    if (o->out_pos == 0U) return 0;
    if (o->sink_fn(o->sink_ctx, o->out_buf, o->out_pos) != 0) return -1;
    o->out_pos = 0U;
    return 0;
}

static int inf_push(inf_out_t *o, uint8_t b) {
    if (o->total_out >= o->max_out) return -1;
    o->win[o->total_out & 32767ULL] = b;
    o->total_out++;
    o->out_buf[o->out_pos++] = b;
    if (o->out_pos == HAP_STREAM_CHUNK_BYTES) {
        return inf_flush(o);
    }
    return 0;
}

static int inflate_huffman_block(bit_stream_t *bs, const huff_tree_t *lt,
                                 const huff_tree_t *dt, inf_out_t *out) {
    static const int len_base[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static const int len_extra[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static const int dist_base[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
    };
    static const int dist_extra[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };

    for (;;) {
        int sym = 0;
        if (huff_decode(bs, lt, &sym) != 0) return -1;
        if (sym < 256) {
            if (inf_push(out, (uint8_t)sym) != 0) return -1;
        } else if (sym == 256) {
            return 0;
        } else {
            int lidx = sym - 257;
            if (lidx < 0 || lidx >= 29) return -1;
            uint32_t ex = 0;
            if (bs_read(bs, len_extra[lidx], &ex) != 0) return -1;
            size_t match_len = (size_t)len_base[lidx] + (size_t)ex;

            int dsym = 0;
            if (huff_decode(bs, dt, &dsym) != 0) return -1;
            if (dsym < 0 || dsym >= 30) return -1;
            uint32_t dex = 0;
            if (bs_read(bs, dist_extra[dsym], &dex) != 0) return -1;
            size_t dist = (size_t)dist_base[dsym] + (size_t)dex;
            if (dist == 0U || dist > 32768U || (uint64_t)dist > out->total_out) return -1;

            for (size_t k = 0U; k < match_len; ++k) {
                uint8_t b = out->win[(out->total_out - (uint64_t)dist) & 32767ULL];
                if (inf_push(out, b) != 0) return -1;
            }
        }
    }
}

int rfc1951_inflate_reader_to_sink(const hap_reader_t *r,
                                   uint64_t comp_off, uint64_t comp_len,
                                   uint64_t max_uncomp,
                                   hap_inflate_sink_fn sink_fn, void *sink_ctx,
                                   uint64_t *written_out) {
    if (!r || !r->read_at || !sink_fn) return -1;
    if (comp_off > r->size || comp_len > r->size - comp_off) return -1;
    if (max_uncomp == 0ULL) max_uncomp = (16ULL * 1024ULL * 1024ULL);

    uint8_t *in_buf = (uint8_t *)malloc(HAP_STREAM_CHUNK_BYTES);
    uint8_t *win = (uint8_t *)calloc(1U, 32768U);
    uint8_t *out_buf = (uint8_t *)malloc(HAP_STREAM_CHUNK_BYTES);
    if (!in_buf || !win || !out_buf) {
        free(in_buf);
        free(win);
        free(out_buf);
        return -1;
    }

    bit_stream_t bs;
    memset(&bs, 0, sizeof(bs));
    bs.r = r;
    bs.start_off = comp_off;
    bs.comp_len = comp_len;
    bs.in_buf = in_buf;

    inf_out_t out;
    memset(&out, 0, sizeof(out));
    out.win = win;
    out.out_buf = out_buf;
    out.max_out = max_uncomp;
    out.sink_fn = sink_fn;
    out.sink_ctx = sink_ctx;

    int rc = 0;
    uint32_t bfinal = 0;
    do {
        uint32_t btype = 0;
        if (bs_read(&bs, 1, &bfinal) != 0 || bs_read(&bs, 2, &btype) != 0) {
            rc = -1;
            break;
        }
        if (btype == 0U) {
            uint8_t hdr[4];
            if (bs_read_bytes(&bs, hdr, 4U) != 0) { rc = -1; break; }
            uint16_t slen = rd_le16(hdr);
            uint16_t nlen = rd_le16(hdr + 2);
            if ((uint16_t)(slen ^ 0xffffU) != nlen) { rc = -1; break; }
            size_t rem = (size_t)slen;
            while (rem > 0U) {
                uint8_t tmp[4096];
                size_t chunk = (rem > sizeof(tmp)) ? sizeof(tmp) : rem;
                if (bs_read_bytes(&bs, tmp, chunk) != 0) { rc = -1; break; }
                for (size_t i = 0U; i < chunk; ++i) {
                    if (inf_push(&out, tmp[i]) != 0) { rc = -1; break; }
                }
                if (rc != 0) break;
                rem -= chunk;
            }
            if (rc != 0) break;
        } else if (btype == 1U) {
            int l_lens[288], d_lens[32];
            for (int i = 0; i <= 143; ++i) l_lens[i] = 8;
            for (int i = 144; i <= 255; ++i) l_lens[i] = 9;
            for (int i = 256; i <= 279; ++i) l_lens[i] = 7;
            for (int i = 280; i <= 287; ++i) l_lens[i] = 8;
            for (int i = 0; i < 32; ++i) d_lens[i] = 5;
            huff_tree_t lt, dt;
            if (huff_build(&lt, l_lens, 288) != 0 || huff_build(&dt, d_lens, 32) != 0 ||
                inflate_huffman_block(&bs, &lt, &dt, &out) != 0) {
                rc = -1;
                break;
            }
        } else if (btype == 2U) {
            static const int cl_order[19] = {
                16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
            };
            uint32_t hlit_r = 0, hdist_r = 0, hclen_r = 0;
            if (bs_read(&bs, 5, &hlit_r) != 0 ||
                bs_read(&bs, 5, &hdist_r) != 0 ||
                bs_read(&bs, 4, &hclen_r) != 0) {
                rc = -1;
                break;
            }
            int hlit = 257 + (int)hlit_r;
            int hdist = 1 + (int)hdist_r;
            int hclen = 4 + (int)hclen_r;
            if (hlit > 286 || hdist > 30) { rc = -1; break; }

            int cl_lens[19];
            memset(cl_lens, 0, sizeof(cl_lens));
            for (int i = 0; i < hclen; ++i) {
                uint32_t v = 0;
                if (bs_read(&bs, 3, &v) != 0) { rc = -1; break; }
                cl_lens[cl_order[i]] = (int)v;
            }
            if (rc != 0) break;
            huff_tree_t ct;
            if (huff_build(&ct, cl_lens, 19) != 0) { rc = -1; break; }

            int lens[320];
            memset(lens, 0, sizeof(lens));
            int total = hlit + hdist;
            int idx = 0;
            while (idx < total) {
                int sym = 0;
                if (huff_decode(&bs, &ct, &sym) != 0) { rc = -1; break; }
                if (sym < 16) {
                    lens[idx++] = sym;
                } else {
                    int rep = 0, fill = 0;
                    uint32_t ex = 0;
                    if (sym == 16) {
                        if (idx == 0 || bs_read(&bs, 2, &ex) != 0) { rc = -1; break; }
                        fill = lens[idx - 1];
                        rep = 3 + (int)ex;
                    } else if (sym == 17) {
                        if (bs_read(&bs, 3, &ex) != 0) { rc = -1; break; }
                        fill = 0;
                        rep = 3 + (int)ex;
                    } else if (sym == 18) {
                        if (bs_read(&bs, 7, &ex) != 0) { rc = -1; break; }
                        fill = 0;
                        rep = 11 + (int)ex;
                    } else {
                        rc = -1;
                        break;
                    }
                    if (idx + rep > total) { rc = -1; break; }
                    for (int r_i = 0; r_i < rep; ++r_i) lens[idx++] = fill;
                }
            }
            if (rc != 0 || lens[256] == 0) { rc = -1; break; }

            huff_tree_t lt, dt;
            if (huff_build(&lt, lens, hlit) != 0 ||
                huff_build(&dt, lens + hlit, hdist) != 0 ||
                inflate_huffman_block(&bs, &lt, &dt, &out) != 0) {
                rc = -1;
                break;
            }
        } else {
            rc = -1;
            break;
        }
    } while (!bfinal);

    if (rc == 0 && inf_flush(&out) != 0) rc = -1;
    if (rc == 0 && written_out) *written_out = out.total_out;

    free(in_buf);
    free(win);
    free(out_buf);
    return rc;
}

typedef struct {
    uint8_t *buf;
    size_t len;
    size_t cap;
    size_t max_cap;
} mem_inf_ctx_t;

static int mem_inf_sink(void *ctx, const uint8_t *chunk, size_t len) {
    mem_inf_ctx_t *m = (mem_inf_ctx_t *)ctx;
    if (len == 0U) return 0;
    if (len > m->max_cap - m->len) return -1;
    if (m->len + len > m->cap) {
        size_t ncap = m->cap ? m->cap : 4096U;
        while (ncap < m->len + len) {
            if (ncap > m->max_cap / 2U) {
                ncap = m->max_cap;
                break;
            }
            ncap *= 2U;
        }
        if (ncap < m->len + len) return -1;
        uint8_t *nb = (uint8_t *)realloc(m->buf, ncap);
        if (!nb) return -1;
        m->buf = nb;
        m->cap = ncap;
    }
    memcpy(m->buf + m->len, chunk, len);
    m->len += len;
    return 0;
}

int rfc1951_inflate(const uint8_t *src, size_t src_len, size_t expected_or_max,
                    uint8_t **dst_out, size_t *dst_len_out) {
    if ((!src && src_len > 0U) || !dst_out || !dst_len_out) return -1;
    hap_reader_t r;
    hap_mem_reader_ctx_t mctx;
    hap_reader_init_mem(&r, &mctx, src ? src : (const uint8_t *)"", src_len);

    size_t max_cap = expected_or_max ? expected_or_max : (16U * 1024U * 1024U);
    mem_inf_ctx_t out = { NULL, 0U, 0U, max_cap };
    uint64_t written = 0ULL;
    if (rfc1951_inflate_reader_to_sink(&r, 0ULL, (uint64_t)src_len, (uint64_t)max_cap,
                                       mem_inf_sink, &out, &written) != 0) {
        free(out.buf);
        return -1;
    }
    if (!out.buf) {
        out.buf = (uint8_t *)calloc(1U, 1U);
        if (!out.buf) return -1;
    }
    *dst_out = out.buf;
    *dst_len_out = out.len;
    return 0;
}

/* ---------- Streaming ZIP & HAP Signing Block Layout ---------- */

int hap_parse_layout_reader(const hap_reader_t *r, hap_layout_t *out) {
    if (!r || !r->read_at || !out || r->size < 22ULL || r->size > HAP_MAX_ARCHIVE_BYTES) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->file_size = r->size;

    size_t tail_len = (r->size > 65557ULL) ? 65557U : (size_t)r->size;
    uint64_t tail_off = r->size - (uint64_t)tail_len;
    uint8_t *tail = (uint8_t *)malloc(tail_len);
    if (!tail) return -1;
    if (r->read_at(r->ctx, tail, tail_len, tail_off) != 0) {
        free(tail);
        return -1;
    }

    int found_eocd = 0;
    size_t eocd_rel = 0U;
    for (size_t pos = tail_len - 22U; ; --pos) {
        if (tail[pos] == 0x50U && tail[pos + 1] == 0x4bU &&
            tail[pos + 2] == 0x05U && tail[pos + 3] == 0x06U) {
            uint16_t clen = rd_le16(tail + pos + 20);
            if (pos + 22U + (size_t)clen == tail_len) {
                eocd_rel = pos;
                found_eocd = 1;
                break;
            }
        }
        if (pos == 0U) break;
    }
    if (!found_eocd) {
        free(tail);
        return -1;
    }

    uint16_t disk_num = rd_le16(tail + eocd_rel + 4);
    uint16_t cd_disk  = rd_le16(tail + eocd_rel + 6);
    uint32_t cd_size  = rd_le32(tail + eocd_rel + 12);
    uint32_t cd_off   = rd_le32(tail + eocd_rel + 16);
    free(tail);

    if (disk_num != 0U || cd_disk != 0U) return -1;

    out->eocd_off  = tail_off + (uint64_t)eocd_rel;
    out->eocd_size = r->size - out->eocd_off;
    if ((uint64_t)cd_off > out->eocd_off ||
        (uint64_t)cd_size > out->eocd_off - (uint64_t)cd_off ||
        cd_size > HAP_MAX_CD_BYTES) {
        return -1;
    }
    out->cd_off   = (uint64_t)cd_off;
    out->cd_size  = (uint64_t)cd_size;
    out->sb_start = out->cd_off;

    static const uint8_t MAGIC[16] = { '<','h','a','p',' ','s','i','g','n',' ','b','l','o','c','k','>' };
    if (out->cd_off >= 32ULL) {
        uint8_t ftr[32];
        if (r->read_at(r->ctx, ftr, sizeof(ftr), out->cd_off - 32ULL) != 0) return -1;
        if (memcmp(ftr + 12, MAGIC, 16U) == 0) {
            uint32_t cnt = rd_le32(ftr);
            uint64_t total_sz = rd_le64(ftr + 4);
            uint32_t ver = rd_le32(ftr + 28);
            /* Fail-Closed (-2) if signing block magic is present but header is tampered or oversized */
            if ((ver != 2U && ver != 3U) || cnt == 0U || cnt > HAP_MAX_SUBBLOCKS ||
                total_sz < 32ULL + (uint64_t)cnt * 12ULL ||
                total_sz > out->cd_off ||
                total_sz > (64ULL * 1024ULL * 1024ULL)) {
                return -2;
            }
            uint64_t sb_start = out->cd_off - total_sz;
            uint8_t hdrs[HAP_MAX_SUBBLOCKS * 12U];
            if (r->read_at(r->ctx, hdrs, (size_t)cnt * 12U, sb_start) != 0) {
                return -2;
            }
            for (uint32_t i = 0U; i < cnt; ++i) {
                const uint8_t *hd = hdrs + (size_t)i * 12U;
                uint32_t stype = rd_le32(hd);
                uint32_t slen  = rd_le32(hd + 4);
                uint32_t soff  = rd_le32(hd + 8);
                if (soff < cnt * 12U || (uint64_t)soff + (uint64_t)slen > total_sz - 32ULL) {
                    return -2;
                }
                if (stype == HAP_SUBBLOCK_PROFILE && slen > HAP_MAX_JSON_META_BYTES) {
                    return -2;
                }
                if (stype == HAP_SUBBLOCK_APP_SIG && slen > HAP_MAX_SIGN_BLOCK_BYTES) {
                    return -2;
                }
                if (stype != HAP_SUBBLOCK_CODESIGN && slen > HAP_MAX_SIGN_BLOCK_BYTES) {
                    return -2;
                }
                out->subs[i].type = stype;
                out->subs[i].length = slen;
                out->subs[i].offset = soff;
            }
            out->has_sb = 1;
            out->sb_start = sb_start;
            out->sb_version = ver;
            out->sub_count = cnt;
        }
    }
    return 0;
}

int hap_parse_layout_fd(int fd, uint64_t file_size, hap_layout_t *out) {
    hap_reader_t r;
    hap_fd_reader_ctx_t fctx;
    hap_reader_init_fd(&r, &fctx, fd, file_size);
    return hap_parse_layout_reader(&r, out);
}

int hap_parse_layout(const uint8_t *data, size_t len, hap_layout_t *out) {
    if (!data || !out || len < 22U) return -1;
    hap_reader_t r;
    hap_mem_reader_ctx_t mctx;
    hap_reader_init_mem(&r, &mctx, data, len);
    return hap_parse_layout_reader(&r, out) == 0 ? 0 : -1;
}

const hap_subblock_desc_t *hap_find_subblock(const hap_layout_t *lay, uint32_t type) {
    if (!lay || !lay->has_sb) return NULL;
    for (uint32_t i = 0; i < lay->sub_count; ++i) {
        if (lay->subs[i].type == type) return &lay->subs[i];
    }
    return NULL;
}

int hap_extract_entry_reader(const hap_reader_t *r, const hap_layout_t *lay,
                             const char *entry_name, size_t max_uncomp,
                             uint8_t **out_buf, size_t *out_len) {
    if (!r || !r->read_at || !lay || !entry_name || !out_buf || !out_len) return -1;
    if (lay->cd_size > HAP_MAX_CD_BYTES || lay->cd_off > r->size ||
        lay->cd_size > r->size - lay->cd_off) {
        return -1;
    }
    if (max_uncomp > HAP_MAX_JSON_META_BYTES && max_uncomp > HAP_MAX_SIGN_BLOCK_BYTES) {
        max_uncomp = HAP_MAX_SIGN_BLOCK_BYTES;
    }

    uint8_t *cd_buf = (uint8_t *)malloc(lay->cd_size ? (size_t)lay->cd_size : 1U);
    if (!cd_buf) return -1;
    if (lay->cd_size > 0ULL && r->read_at(r->ctx, cd_buf, (size_t)lay->cd_size, lay->cd_off) != 0) {
        free(cd_buf);
        return -1;
    }

    size_t target_len = strlen(entry_name);
    size_t pos = 0U;
    size_t end = (size_t)lay->cd_size;
    int rc = -1;

    while (pos + 46U <= end) {
        const uint8_t *cd = cd_buf + pos;
        if (rd_le32(cd) != 0x02014b50U) break;
        uint16_t method    = rd_le16(cd + 10);
        uint32_t comp_sz   = rd_le32(cd + 20);
        uint32_t uncomp_sz = rd_le32(cd + 24);
        uint16_t fn_len    = rd_le16(cd + 28);
        uint16_t ex_len    = rd_le16(cd + 30);
        uint16_t cm_len    = rd_le16(cd + 32);
        uint32_t loc_off   = rd_le32(cd + 42);

        size_t next = pos + 46U + (size_t)fn_len + (size_t)ex_len + (size_t)cm_len;
        if (next > end) break;

        if ((size_t)fn_len == target_len && memcmp(cd + 46U, entry_name, target_len) == 0) {
            if ((uint64_t)loc_off + 30ULL > lay->sb_start) break;
            uint8_t lh[30];
            if (r->read_at(r->ctx, lh, 30U, (uint64_t)loc_off) != 0) break;
            if (rd_le32(lh) != 0x04034b50U) break;
            uint16_t lfn = rd_le16(lh + 26);
            uint16_t lex = rd_le16(lh + 28);
            uint64_t data_off = (uint64_t)loc_off + 30ULL + (uint64_t)lfn + (uint64_t)lex;
            if (data_off > lay->sb_start || (uint64_t)comp_sz > lay->sb_start - data_off) break;
            if ((size_t)uncomp_sz > max_uncomp) break;

            if (method == 0U) {
                if (comp_sz != uncomp_sz) break;
                uint8_t *buf = (uint8_t *)malloc((size_t)uncomp_sz + 1U);
                if (!buf) break;
                if (uncomp_sz > 0U && r->read_at(r->ctx, buf, uncomp_sz, data_off) != 0) {
                    free(buf);
                    break;
                }
                buf[uncomp_sz] = '\0';
                *out_buf = buf;
                *out_len = (size_t)uncomp_sz;
                rc = 0;
                break;
            } else if (method == 8U) {
                if ((uint64_t)comp_sz > (uint64_t)max_uncomp + 65536ULL) break;
                mem_inf_ctx_t out = { NULL, 0U, 0U, max_uncomp };
                uint64_t written = 0ULL;
                if (rfc1951_inflate_reader_to_sink(r, data_off, (uint64_t)comp_sz,
                                                   (uint64_t)max_uncomp,
                                                   mem_inf_sink, &out, &written) != 0) {
                    free(out.buf);
                    break;
                }
                if (uncomp_sz != 0U && written != (uint64_t)uncomp_sz) {
                    free(out.buf);
                    break;
                }
                uint8_t *buf = (uint8_t *)realloc(out.buf ? out.buf : NULL, out.len + 1U);
                if (!buf) {
                    free(out.buf);
                    break;
                }
                buf[out.len] = '\0';
                *out_buf = buf;
                *out_len = out.len;
                rc = 0;
                break;
            }
            break;
        }
        pos = next;
    }

    free(cd_buf);
    return rc;
}

int hap_extract_entry_fd(int fd, uint64_t file_size, const hap_layout_t *lay,
                         const char *entry_name, size_t max_uncomp,
                         uint8_t **out_buf, size_t *out_len) {
    hap_reader_t r;
    hap_fd_reader_ctx_t fctx;
    hap_reader_init_fd(&r, &fctx, fd, file_size);
    return hap_extract_entry_reader(&r, lay, entry_name, max_uncomp, out_buf, out_len);
}

int hap_extract_entry(const uint8_t *data, const hap_layout_t *lay,
                      const char *entry_name, size_t max_uncomp,
                      uint8_t **out_buf, size_t *out_len) {
    if (!data || !lay) return -1;
    hap_reader_t r;
    hap_mem_reader_ctx_t mctx;
    hap_reader_init_mem(&r, &mctx, data, (size_t)lay->file_size);
    return hap_extract_entry_reader(&r, lay, entry_name, max_uncomp, out_buf, out_len);
}

/* ---------- Streaming HAP Merkle SHA-256 ---------- */

static int stream_merkle_range(const hap_reader_t *r, uint64_t start_off, uint64_t seg_len,
                               uint8_t *io_buf, sha256_ctx_t *top_ctx) {
    uint64_t off = 0ULL;
    while (off < seg_len) {
        uint64_t remain = seg_len - off;
        uint32_t chunk_len = (remain > 1048576ULL) ? 1048576U : (uint32_t)remain;

        uint8_t hdr[5];
        hdr[0] = 0xa5U;
        wr_le32(hdr + 1, chunk_len);
        sha256_ctx_t cctx;
        sha256_init(&cctx);
        sha256_update(&cctx, hdr, 5U);

        uint32_t sub_off = 0U;
        while (sub_off < chunk_len) {
            uint32_t piece = chunk_len - sub_off;
            if (piece > HAP_STREAM_CHUNK_BYTES) piece = HAP_STREAM_CHUNK_BYTES;
            if (r->read_at(r->ctx, io_buf, (size_t)piece,
                           start_off + off + (uint64_t)sub_off) != 0) {
                return -1;
            }
            sha256_update(&cctx, io_buf, (size_t)piece);
            sub_off += piece;
        }
        uint8_t chash[32];
        sha256_final(&cctx, chash);
        sha256_update(top_ctx, chash, 32U);
        off += (uint64_t)chunk_len;
    }
    return 0;
}

static int stream_merkle_mem(const uint8_t *buf, size_t seg_len, sha256_ctx_t *top_ctx) {
    size_t off = 0U;
    while (off < seg_len) {
        size_t remain = seg_len - off;
        uint32_t chunk_len = (remain > 1048576U) ? 1048576U : (uint32_t)remain;
        uint8_t hdr[5];
        hdr[0] = 0xa5U;
        wr_le32(hdr + 1, chunk_len);
        sha256_ctx_t cctx;
        sha256_init(&cctx);
        sha256_update(&cctx, hdr, 5U);
        sha256_update(&cctx, buf + off, (size_t)chunk_len);
        uint8_t chash[32];
        sha256_final(&cctx, chash);
        sha256_update(top_ctx, chash, 32U);
        off += (size_t)chunk_len;
    }
    return 0;
}

int hap_compute_merkle_sha256_reader(const hap_reader_t *r, const hap_layout_t *lay,
                                     const uint8_t *codesign_bytes,
                                     uint64_t codesign_file_off, size_t codesign_len,
                                     const uint8_t *p7b_bytes, size_t p7b_len,
                                     uint8_t digest_out[32]) {
    if (!r || !r->read_at || !lay || !digest_out) return -1;
    if (lay->eocd_size < 22ULL || lay->eocd_size > 65557ULL) return -1;
    if (lay->sb_start > 0xFFFFFFFFULL || lay->cd_off > lay->eocd_off) return -1;

    uint64_t seg1_len = lay->sb_start;
    uint64_t seg2_len = lay->eocd_off - lay->cd_off;
    uint64_t seg3_len = lay->eocd_size;

    uint64_t n1 = (seg1_len + 1048575ULL) / 1048576ULL;
    uint64_t n2 = (seg2_len + 1048575ULL) / 1048576ULL;
    uint64_t n3 = (seg3_len + 1048575ULL) / 1048576ULL;
    if (n1 + n2 + n3 > 0xFFFFFFFFULL) return -1;
    uint32_t num_chunks = (uint32_t)(n1 + n2 + n3);

    uint8_t *mod_eocd = (uint8_t *)malloc((size_t)lay->eocd_size);
    uint8_t *io_buf = (uint8_t *)malloc(HAP_STREAM_CHUNK_BYTES);
    if (!mod_eocd || !io_buf) {
        free(mod_eocd);
        free(io_buf);
        return -1;
    }
    if (r->read_at(r->ctx, mod_eocd, (size_t)lay->eocd_size, lay->eocd_off) != 0) {
        free(mod_eocd);
        free(io_buf);
        return -1;
    }
    wr_le32(mod_eocd + 16, (uint32_t)lay->sb_start);

    uint8_t top_hdr[5];
    top_hdr[0] = 0x5aU;
    wr_le32(top_hdr + 1, num_chunks);

    sha256_ctx_t top_ctx;
    sha256_init(&top_ctx);
    sha256_update(&top_ctx, top_hdr, 5U);

    int rc = -1;
    if (stream_merkle_range(r, 0ULL, seg1_len, io_buf, &top_ctx) != 0 ||
        stream_merkle_range(r, lay->cd_off, seg2_len, io_buf, &top_ctx) != 0 ||
        stream_merkle_mem(mod_eocd, (size_t)seg3_len, &top_ctx) != 0) {
        goto done;
    }

    if (codesign_bytes && codesign_len > 0U) {
        sha256_update(&top_ctx, codesign_bytes, codesign_len);
    } else if (codesign_len > 0U) {
        if (codesign_file_off > r->size || (uint64_t)codesign_len > r->size - codesign_file_off) {
            goto done;
        }
        uint64_t rem = (uint64_t)codesign_len;
        uint64_t off = 0ULL;
        while (rem > 0ULL) {
            size_t piece = (rem > HAP_STREAM_CHUNK_BYTES) ? HAP_STREAM_CHUNK_BYTES : (size_t)rem;
            if (r->read_at(r->ctx, io_buf, piece, codesign_file_off + off) != 0) goto done;
            sha256_update(&top_ctx, io_buf, piece);
            off += (uint64_t)piece;
            rem -= (uint64_t)piece;
        }
    }
    if (p7b_bytes && p7b_len > 0U) {
        sha256_update(&top_ctx, p7b_bytes, p7b_len);
    }

    sha256_final(&top_ctx, digest_out);
    rc = 0;

done:
    free(mod_eocd);
    free(io_buf);
    return rc;
}

int hap_compute_merkle_sha256_ex(const uint8_t *data, const hap_layout_t *lay,
                                 const uint8_t *codesign_bytes, size_t codesign_len,
                                 const uint8_t *p7b_bytes, size_t p7b_len,
                                 uint8_t digest_out[32]) {
    if (!data || !lay) return -1;
    hap_reader_t r;
    hap_mem_reader_ctx_t mctx;
    hap_reader_init_mem(&r, &mctx, data, (size_t)lay->file_size);
    return hap_compute_merkle_sha256_reader(&r, lay, codesign_bytes, 0ULL, codesign_len,
                                            p7b_bytes, p7b_len, digest_out);
}

int hap_compute_merkle_sha256(const uint8_t *data, const hap_layout_t *lay,
                              const uint8_t *p7b_bytes, size_t p7b_len,
                              uint8_t digest_out[32]) {
    return hap_compute_merkle_sha256_ex(data, lay, NULL, 0U, p7b_bytes, p7b_len, digest_out);
}

void hap_encode_econtent_52(const uint8_t digest[32], uint8_t out[52]) {
    wr_le32(out + 0, 2U);       /* version = 2 */
    wr_le32(out + 4, 1U);       /* blockCount = 1 */
    wr_le32(out + 8, 40U);      /* size = 4 + 4 + 32 = 40 */
    wr_le32(out + 12, 0x0201U); /* signAlg = SHA256withECDSA */
    wr_le32(out + 16, 32U);     /* digest len */
    memcpy(out + 20, digest, 32U);
}

int hap_decode_econtent_52(const uint8_t *buf, size_t len, uint8_t digest_out[32]) {
    if (!buf || len != 52U) return -1;
    uint32_t ver  = rd_le32(buf + 0);
    uint32_t cnt  = rd_le32(buf + 4);
    uint32_t sz   = rd_le32(buf + 8);
    uint32_t alg  = rd_le32(buf + 12);
    uint32_t dlen = rd_le32(buf + 16);
    if (ver != 2U || cnt != 1U || sz != 40U || dlen != 32U) return -1;
    (void)alg;
    memcpy(digest_out, buf + 20, 32U);
    return 0;
}

/* ---------- Streaming Signed HAP Assembly ---------- */

static int write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static int copy_reader_range_to_fd(const hap_reader_t *r, uint64_t start_off, uint64_t len,
                                   int out_fd, uint8_t *io_buf) {
    uint64_t off = 0ULL;
    while (off < len) {
        uint64_t rem = len - off;
        size_t take = (rem > HAP_STREAM_CHUNK_BYTES) ? HAP_STREAM_CHUNK_BYTES : (size_t)rem;
        if (r->read_at(r->ctx, io_buf, take, start_off + off) != 0) return -1;
        if (write_all_fd(out_fd, io_buf, take) != 0) return -1;
        off += (uint64_t)take;
    }
    return 0;
}

int hap_write_signed_reader(const char *out_path,
                            const hap_reader_t *orig_r, const hap_layout_t *lay,
                            const uint8_t *codesign_der, size_t codesign_len,
                            const uint8_t *p7b_der, size_t p7b_len,
                            const uint8_t *appsig_der, size_t appsig_len) {
    if (!out_path || !orig_r || !orig_r->read_at || !lay || !p7b_der || !appsig_der) return -1;
    if (codesign_len > 0x10000000ULL || p7b_len > 0x10000000ULL || appsig_len > 0x10000000ULL) return -1;
    if (lay->eocd_size < 22ULL || lay->eocd_size > 65557ULL || lay->cd_off > lay->eocd_off) return -1;

    int has_cs = (codesign_der != NULL && codesign_len > 0U);
    uint32_t sub_cnt = has_cs ? 3U : 2U;
    size_t hdr_bytes = (size_t)sub_cnt * 12U;
    uint64_t total_sb = (uint64_t)hdr_bytes + (has_cs ? (uint64_t)codesign_len : 0ULL) +
                        (uint64_t)p7b_len + (uint64_t)appsig_len + 32ULL;

    if (lay->sb_start + total_sb > 0xFFFFFFFFULL) return -1;
    uint64_t final_sz = lay->sb_start + total_sb + (lay->eocd_off - lay->cd_off) + lay->eocd_size;
    if (final_sz > HAP_MAX_ARCHIVE_BYTES) return -1;

    size_t tmp_cap = strlen(out_path) + 64U;
    char *tmp_path = (char *)malloc(tmp_cap);
    uint8_t *io_buf = (uint8_t *)malloc(HAP_STREAM_CHUNK_BYTES);
    uint8_t *mod_eocd = (uint8_t *)malloc((size_t)lay->eocd_size);
    if (!tmp_path || !io_buf || !mod_eocd) {
        free(tmp_path);
        free(io_buf);
        free(mod_eocd);
        return -1;
    }

    uint32_t seq = __atomic_fetch_add(&g_hap_sign_tmp_seq, 1U, __ATOMIC_RELAXED);
    int tn = snprintf(tmp_path, tmp_cap, "%s.tmp_sign.%ld.%u", out_path, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= tmp_cap) {
        free(tmp_path);
        free(io_buf);
        free(mod_eocd);
        return -1;
    }

    if (orig_r->read_at(orig_r->ctx, mod_eocd, (size_t)lay->eocd_size, lay->eocd_off) != 0) {
        free(tmp_path);
        free(io_buf);
        free(mod_eocd);
        return -1;
    }
    wr_le32(mod_eocd + 16, (uint32_t)(lay->sb_start + total_sb));

    int out_fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (out_fd < 0) {
        free(tmp_path);
        free(io_buf);
        free(mod_eocd);
        return -1;
    }

    uint8_t sub_hdr[36];
    memset(sub_hdr, 0, sizeof(sub_hdr));
    size_t cur_off = hdr_bytes;
    size_t idx = 0U;
    if (has_cs) {
        wr_le32(sub_hdr + idx * 12U + 0, HAP_SUBBLOCK_CODESIGN);
        wr_le32(sub_hdr + idx * 12U + 4, (uint32_t)codesign_len);
        wr_le32(sub_hdr + idx * 12U + 8, (uint32_t)cur_off);
        cur_off += codesign_len;
        idx++;
    }
    wr_le32(sub_hdr + idx * 12U + 0, HAP_SUBBLOCK_PROFILE);
    wr_le32(sub_hdr + idx * 12U + 4, (uint32_t)p7b_len);
    wr_le32(sub_hdr + idx * 12U + 8, (uint32_t)cur_off);
    cur_off += p7b_len;
    idx++;

    wr_le32(sub_hdr + idx * 12U + 0, HAP_SUBBLOCK_APP_SIG);
    wr_le32(sub_hdr + idx * 12U + 4, (uint32_t)appsig_len);
    wr_le32(sub_hdr + idx * 12U + 8, (uint32_t)cur_off);

    uint8_t footer[32];
    wr_le32(footer + 0, sub_cnt);
    wr_le64(footer + 4, total_sb);
    memcpy(footer + 12, "<hap sign block>", 16U);
    wr_le32(footer + 28, 3U);

    int err = 0;
    if (copy_reader_range_to_fd(orig_r, 0ULL, lay->sb_start, out_fd, io_buf) != 0 ||
        write_all_fd(out_fd, sub_hdr, hdr_bytes) != 0 ||
        (has_cs && write_all_fd(out_fd, codesign_der, codesign_len) != 0) ||
        write_all_fd(out_fd, p7b_der, p7b_len) != 0 ||
        write_all_fd(out_fd, appsig_der, appsig_len) != 0 ||
        write_all_fd(out_fd, footer, sizeof(footer)) != 0 ||
        copy_reader_range_to_fd(orig_r, lay->cd_off, lay->eocd_off - lay->cd_off, out_fd, io_buf) != 0 ||
        write_all_fd(out_fd, mod_eocd, (size_t)lay->eocd_size) != 0) {
        err = -1;
    }

    if (err == 0 && fsync(out_fd) != 0) err = -1;
    if (close(out_fd) != 0) err = -1;
    if (err == 0 && rename(tmp_path, out_path) != 0) err = -1;
    if (err != 0) (void)unlink(tmp_path);

    free(mod_eocd);
    free(io_buf);
    free(tmp_path);
    return err;
}

int hap_write_signed_fd(const char *out_path,
                        int orig_fd, uint64_t orig_size, const hap_layout_t *lay,
                        const uint8_t *codesign_der, size_t codesign_len,
                        const uint8_t *p7b_der, size_t p7b_len,
                        const uint8_t *appsig_der, size_t appsig_len) {
    hap_reader_t r;
    hap_fd_reader_ctx_t fctx;
    hap_reader_init_fd(&r, &fctx, orig_fd, orig_size);
    return hap_write_signed_reader(out_path, &r, lay, codesign_der, codesign_len,
                                   p7b_der, p7b_len, appsig_der, appsig_len);
}

int hap_write_signed_ex(const char *out_path,
                        const uint8_t *orig_data, const hap_layout_t *lay,
                        const uint8_t *codesign_der, size_t codesign_len,
                        const uint8_t *p7b_der, size_t p7b_len,
                        const uint8_t *appsig_der, size_t appsig_len) {
    if (!orig_data || !lay) return -1;
    hap_reader_t r;
    hap_mem_reader_ctx_t mctx;
    hap_reader_init_mem(&r, &mctx, orig_data, (size_t)lay->file_size);
    return hap_write_signed_reader(out_path, &r, lay, codesign_der, codesign_len,
                                   p7b_der, p7b_len, appsig_der, appsig_len);
}

int hap_write_signed(const char *out_path,
                     const uint8_t *orig_data, const hap_layout_t *lay,
                     const uint8_t *p7b_der, size_t p7b_len,
                     const uint8_t *appsig_der, size_t appsig_len) {
    return hap_write_signed_ex(out_path, orig_data, lay, NULL, 0U,
                               p7b_der, p7b_len, appsig_der, appsig_len);
}
