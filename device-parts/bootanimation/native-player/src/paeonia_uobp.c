/* SPDX-License-Identifier: Apache-2.0
 * paeonia_uobp.c - Bounds-checked pure C11 UOB1 ROI + QOI-RGB 120Hz sequence decoder.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "paeonia_uobp.h"

#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static inline uint16_t rd_u16(const uint8_t *p)
{
    return (uint16_t)((unsigned)p[0] | ((unsigned)p[1] << 8));
}

static inline uint32_t rd_u32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int qoi_rgb_decode(const uint8_t *in, size_t in_len, uint8_t *rgb, size_t npx)
{
    uint8_t index[64][3];
    memset(index, 0, sizeof(index));
    uint8_t r = 0, g = 0, b = 0;
    size_t p = 0, run = 0;

    for (size_t i = 0; i < npx; ++i) {
        if (run > 0) {
            run--;
        } else if (p < in_len) {
            uint8_t b1 = in[p++];
            if (b1 == 0xfeu) {
                if (p + 3u > in_len) return -1;
                r = in[p++];
                g = in[p++];
                b = in[p++];
            } else if ((b1 & 0xc0u) == 0x00u) {
                r = index[b1][0];
                g = index[b1][1];
                b = index[b1][2];
            } else if ((b1 & 0xc0u) == 0x40u) {
                r = (uint8_t)(r + ((int)((b1 >> 4) & 0x03u) - 2));
                g = (uint8_t)(g + ((int)((b1 >> 2) & 0x03u) - 2));
                b = (uint8_t)(b + ((int)(b1 & 0x03u) - 2));
            } else if ((b1 & 0xc0u) == 0x80u) {
                if (p >= in_len) return -1;
                uint8_t b2 = in[p++];
                int vg = (int)(b1 & 0x3fu) - 32;
                r = (uint8_t)(r + vg - 8 + (int)((b2 >> 4) & 0x0fu));
                g = (uint8_t)(g + vg);
                b = (uint8_t)(b + vg - 8 + (int)(b2 & 0x0fu));
            } else {
                run = (size_t)(b1 & 0x3fu);
            }
            unsigned h = ((unsigned)r * 3u + (unsigned)g * 5u + (unsigned)b * 7u + 255u * 11u) & 63u;
            index[h][0] = r;
            index[h][1] = g;
            index[h][2] = b;
        } else {
            return -1;
        }
        rgb[i * 3u + 0u] = r;
        rgb[i * 3u + 1u] = g;
        rgb[i * 3u + 2u] = b;
    }
    return 0;
}

int paeonia_uobp_load(const char *path, paeonia_uobp_pack_t *out)
{
    if (!path || !path[0] || !out) return -1;
    memset(out, 0, sizeof(*out));

    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 32 ||
        (uint64_t)st.st_size > (uint64_t)PAEONIA_UOBP_MAX_FILE_BYTES) {
        close(fd);
        return -1;
    }
    size_t flen = (size_t)st.st_size;
    void *mapped = mmap(NULL, flen, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (mapped == MAP_FAILED) {
        return -1;
    }
#ifdef MADV_SEQUENTIAL
    (void)madvise(mapped, flen, MADV_SEQUENTIAL);
#endif
    uint8_t *buf = (uint8_t *)mapped;

    if (memcmp(buf, "UOB1", 4u) != 0) {
        (void)munmap(mapped, flen);
        return -1;
    }

    uint16_t cw     = rd_u16(buf + 4);
    uint16_t ch     = rd_u16(buf + 6);
    uint16_t fps    = rd_u16(buf + 8);
    uint16_t flags  = rd_u16(buf + 10);
    uint32_t nframe = rd_u32(buf + 12);
    uint32_t lstart = rd_u32(buf + 16);
    uint16_t max_tw = rd_u16(buf + 20);
    uint16_t max_th = rd_u16(buf + 22);
    uint32_t st_off = rd_u32(buf + 24);

    if (cw == 0 || ch == 0 || fps == 0 || nframe == 0 || nframe > 100000u ||
        max_tw == 0 || max_th == 0 || max_tw > 4096u || max_th > 4096u) {
        (void)munmap(mapped, flen);
        return -1;
    }
    size_t dir_end = 32u + (size_t)nframe * 16u;
    if (dir_end > flen) {
        (void)munmap(mapped, flen);
        return -1;
    }
    if (lstart >= nframe) lstart = nframe - 1u;

    uint64_t scratch_cap64 = (uint64_t)max_tw * (uint64_t)max_th * 3ull;
    if (scratch_cap64 == 0ull || scratch_cap64 > (uint64_t)PAEONIA_UOBP_MAX_SCRATCH_BYTES) {
        (void)munmap(mapped, flen);
        return -1;
    }
    size_t scratch_cap = (size_t)scratch_cap64;
    uint8_t *scratch = (uint8_t *)malloc(scratch_cap);
    if (!scratch) {
        (void)munmap(mapped, flen);
        return -1;
    }

    out->file_buf        = buf;
    out->file_len        = flen;
    out->is_mmap         = 1;
    out->canvas_w        = cw;
    out->canvas_h        = ch;
    out->fps             = fps;
    out->flags           = flags;
    out->total_frames    = nframe;
    out->loop_start      = lstart;
    out->max_tex_w       = max_tw;
    out->max_tex_h       = max_th;
    out->scratch_rgb     = scratch;
    out->scratch_cap     = scratch_cap;
    out->cached_blob_off = 0xFFFFFFFFu;

    if (st_off > 0u) {
        if ((size_t)st_off > flen || flen - (size_t)st_off < 12u) {
            paeonia_uobp_free(out);
            return -1;
        }
        const uint8_t *sp = buf + st_off;
        uint16_t sx = rd_u16(sp + 0);
        uint16_t sy = rd_u16(sp + 2);
        uint16_t sw = rd_u16(sp + 4);
        uint16_t sh = rd_u16(sp + 6);
        uint32_t slen = rd_u32(sp + 8);
        if (sw == 0 || sh == 0 || sw > 4096u || sh > 4096u ||
            (size_t)slen > flen - (size_t)st_off - 12u) {
            paeonia_uobp_free(out);
            return -1;
        }
        uint64_t snpx64 = (uint64_t)sw * (uint64_t)sh;
        if (snpx64 == 0ull || snpx64 * 3ull > (uint64_t)PAEONIA_UOBP_MAX_SCRATCH_BYTES) {
            paeonia_uobp_free(out);
            return -1;
        }
        size_t snpx = (size_t)snpx64;
        uint8_t *srgb = (uint8_t *)malloc(snpx * 3u);
        if (!srgb || qoi_rgb_decode(sp + 12u, slen, srgb, snpx) != 0) {
            free(srgb);
            paeonia_uobp_free(out);
            return -1;
        }
        out->has_static = 1;
        out->static_x   = sx;
        out->static_y   = sy;
        out->static_w   = sw;
        out->static_h   = sh;
        out->static_rgb = srgb;
    }

    /* Pre-validate entire frame directory & trial-decode first non-empty QOI payload
     * so truncated/corrupt .uobp triggers clean silent fallback to built-in paeonia. */
    int first_decoded = 0;
    for (uint32_t i = 0; i < nframe; ++i) {
        const uint8_t *ep = buf + 32u + (size_t)i * 16u;
        uint16_t w_enc = rd_u16(ep + 4);
        uint16_t dh    = rd_u16(ep + 6);
        uint32_t boff  = rd_u32(ep + 8);
        uint32_t blen  = rd_u32(ep + 12);
        if (blen == 0u) continue;
        uint16_t dw   = (uint16_t)(w_enc & 0x7FFFu);
        uint16_t sdiv = (w_enc & 0x8000u) ? 2u : 1u;
        if (dw == 0u || dh == 0u || (dw % sdiv) != 0u || (dh % sdiv) != 0u) {
            paeonia_uobp_free(out);
            return -1;
        }
        uint16_t tw = (uint16_t)(dw / sdiv);
        uint16_t th = (uint16_t)(dh / sdiv);
        if (tw == 0u || th == 0u || tw > max_tw || th > max_th ||
            (size_t)boff < dir_end || (size_t)boff > flen ||
            (size_t)blen > flen - (size_t)boff) {
            paeonia_uobp_free(out);
            return -1;
        }
        if (!first_decoded) {
            size_t npx = (size_t)tw * (size_t)th;
            if (npx * 3u > scratch_cap ||
                qoi_rgb_decode(buf + boff, blen, scratch, npx) != 0) {
                paeonia_uobp_free(out);
                return -1;
            }
            first_decoded = 1;
        }
    }
    return 0;
}

void paeonia_uobp_free(paeonia_uobp_pack_t *pack)
{
    if (!pack) return;
    free(pack->static_rgb);
    free(pack->scratch_rgb);
    if (pack->file_buf) {
        if (pack->is_mmap && pack->file_len > 0u) {
            (void)munmap(pack->file_buf, pack->file_len);
        } else {
            free(pack->file_buf);
        }
    }
    memset(pack, 0, sizeof(*pack));
}

uint32_t paeonia_uobp_map_time(const paeonia_uobp_pack_t *pack, double sec, int *finished_out)
{
    if (finished_out) *finished_out = 0;
    if (!pack || pack->total_frames == 0u || pack->fps == 0u) return 0u;
    if (!(pack->flags & 1u) && isinf(sec) && sec > 0.0) {
        if (finished_out) *finished_out = 1;
        return pack->total_frames - 1u;
    }
    if (!isfinite(sec) || !(sec > 0.0)) return 0u;

    const double fps_d = (double)pack->fps;
    const double total_dur = (double)pack->total_frames / fps_d;

    if (!(pack->flags & 1u)) {
        if (sec >= total_dur) {
            if (finished_out) *finished_out = 1;
            return pack->total_frames - 1u;
        }
        double idx_d = sec * fps_d + 1e-6;
        if (!isfinite(idx_d) || !(idx_d >= 0.0)) return 0u;
        if (idx_d >= (double)pack->total_frames) {
            if (finished_out) *finished_out = 1;
            return pack->total_frames - 1u;
        }
        return (uint32_t)idx_d;
    }

    if (sec < total_dur) {
        double idx_d = sec * fps_d + 1e-6;
        if (!isfinite(idx_d) || !(idx_d >= 0.0)) return 0u;
        if (idx_d >= (double)pack->total_frames) return pack->total_frames - 1u;
        return (uint32_t)idx_d;
    }

    uint32_t lstart = (pack->loop_start < pack->total_frames) ? pack->loop_start : (pack->total_frames - 1u);
    uint32_t span = pack->total_frames - lstart;
    if (span <= 1u) return lstart;
    const double loop_base_d = (double)lstart / fps_d;
    const double loop_dur = (double)span / fps_d;
    double rem = fmod(sec - loop_base_d, loop_dur);
    if (!isfinite(rem) || rem < 0.0) rem = 0.0;
    double off_d = rem * fps_d + 1e-6;
    if (!isfinite(off_d) || !(off_d >= 0.0)) off_d = 0.0;
    if (off_d >= (double)span) return lstart + span - 1u;
    return lstart + (uint32_t)off_d;
}

int paeonia_uobp_get_frame(paeonia_uobp_pack_t *pack,
                           uint32_t frame_idx,
                           paeonia_uobp_frame_t *f_out,
                           int *need_upload_out)
{
    if (!pack || !pack->file_buf || !f_out || !need_upload_out) return -1;
    if (frame_idx >= pack->total_frames) frame_idx = pack->total_frames - 1u;

    const uint8_t *ep = pack->file_buf + 32u + (size_t)frame_idx * 16u;
    uint16_t dx    = rd_u16(ep + 0);
    uint16_t dy    = rd_u16(ep + 2);
    uint16_t w_enc = rd_u16(ep + 4);
    uint16_t dh    = rd_u16(ep + 6);
    uint32_t boff  = rd_u32(ep + 8);
    uint32_t blen  = rd_u32(ep + 12);

    uint16_t dw   = (uint16_t)(w_enc & 0x7FFFu);
    uint16_t sdiv = (w_enc & 0x8000u) ? 2u : 1u;
    uint16_t tw   = (uint16_t)(dw / sdiv);
    uint16_t th   = (uint16_t)(dh / sdiv);

    memset(f_out, 0, sizeof(*f_out));
    *need_upload_out = 0;

    if (blen == 0 || dw == 0 || dh == 0 || tw == 0 || th == 0) {
        return 0;
    }
    if (tw > pack->max_tex_w || th > pack->max_tex_h ||
        (size_t)boff > pack->file_len ||
        (size_t)blen > pack->file_len - (size_t)boff) {
        return -1;
    }

    f_out->dst_x    = dx;
    f_out->dst_y    = dy;
    f_out->dst_w    = dw;
    f_out->dst_h    = dh;
    f_out->tex_w    = tw;
    f_out->tex_h    = th;
    f_out->blob_off = boff;
    f_out->blob_len = blen;

    if (pack->cached_blob_off == boff &&
        pack->cached_tex_w == tw &&
        pack->cached_tex_h == th) {
        *need_upload_out = 0;
        return 0;
    }

    size_t npx = (size_t)tw * (size_t)th;
    if (npx * 3u > pack->scratch_cap) return -1;
    if (qoi_rgb_decode(pack->file_buf + boff, blen, pack->scratch_rgb, npx) != 0) {
        return -1;
    }

    pack->cached_blob_off = boff;
    pack->cached_tex_w    = tw;
    pack->cached_tex_h    = th;
    *need_upload_out      = 1;
    return 0;
}
