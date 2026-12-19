/* SPDX-License-Identifier: Apache-2.0
 * paeonia_vec_raster.c - Pure C11 scanline evenodd vector rasterizer.
 */
#include "paeonia_vec_raster.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#define VR_SUB_Y 16
#define VR_CMD_M 0u
#define VR_CMD_L 1u
#define VR_CMD_C 2u
#define VR_CMD_Z 3u

static inline uint16_t vr_rd_u16(const uint8_t *p)
{
    return (uint16_t)((unsigned)p[0] | ((unsigned)p[1] << 8));
}

static inline int16_t vr_rd_i16(const uint8_t *p)
{
    uint16_t u = vr_rd_u16(p);
    int16_t s = 0;
    memcpy(&s, &u, sizeof(s));
    return s;
}

static inline uint32_t vr_rd_u32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

int paeonia_vec_raster_init(paeonia_vec_raster_t *vr, int width, int height, int max_edges)
{
    if (!vr || width <= 0 || height <= 0 || width > 4096 || height > 4096 || max_edges < 64) {
        return -1;
    }
    memset(vr, 0, sizeof(*vr));
    vr->width = width;
    vr->height = height;
    vr->max_edges = max_edges;
    vr->bucket_count = height * VR_SUB_Y;
    vr->max_cross = 512;

    vr->edges = (paeonia_vec_edge_t *)malloc((size_t)max_edges * sizeof(*vr->edges));
    vr->bucket_head = (int32_t *)malloc((size_t)vr->bucket_count * sizeof(*vr->bucket_head));
    vr->x_cross = (float *)malloc((size_t)vr->max_cross * sizeof(*vr->x_cross));
    vr->row_cov = (float *)malloc((size_t)width * sizeof(*vr->row_cov));
    if (!vr->edges || !vr->bucket_head || !vr->x_cross || !vr->row_cov) {
        paeonia_vec_raster_free(vr);
        return -1;
    }
    return 0;
}

void paeonia_vec_raster_free(paeonia_vec_raster_t *vr)
{
    if (!vr) return;
    free(vr->edges);
    free(vr->bucket_head);
    free(vr->x_cross);
    free(vr->row_cov);
    memset(vr, 0, sizeof(*vr));
}

static void vr_add_edge(paeonia_vec_raster_t *vr, float x0, float y0, float x1, float y1)
{
    if (y0 == y1) return; /* horizontal segments never cross sub-scanlines */
    if (y0 > y1) {
        float tx = x0, ty = y0;
        x0 = x1; y0 = y1;
        x1 = tx; y1 = ty;
    }
    if (y1 <= 0.0f || y0 >= (float)vr->height) return;
    if (vr->edge_count >= vr->max_edges) return;

    /* Find first sub-scanline y_sub = (b + 0.5) / 4 >= y0 */
    float s0 = y0 * (float)VR_SUB_Y - 0.5f;
    int b0 = (int)ceilf(s0);
    if (b0 < 0) b0 = 0;
    if (b0 >= vr->bucket_count) return;
    float yb0 = ((float)b0 + 0.5f) / (float)VR_SUB_Y;
    if (yb0 >= y1) return; /* lies strictly between two sub-scanlines */

    int32_t idx = vr->edge_count++;
    paeonia_vec_edge_t *e = &vr->edges[idx];
    e->x0 = x0;
    e->y0 = y0;
    e->x1 = x1;
    e->y1 = y1;
    e->next = vr->bucket_head[b0];
    vr->bucket_head[b0] = idx;
}

static void vr_flatten_cubic(paeonia_vec_raster_t *vr,
                             float x0, float y0,
                             float x1, float y1,
                             float x2, float y2,
                             float x3, float y3,
                             int depth)
{
    /* Exact Wang/Hain flatness test: 16 * tol^2 <= 0.25 corresponds to tol = 0.125 px */
    float ux = 3.0f * x1 - 2.0f * x0 - x3;
    float uy = 3.0f * y1 - 2.0f * y0 - y3;
    float vx = 3.0f * x2 - x0 - 2.0f * x3;
    float vy = 3.0f * y2 - y0 - 2.0f * y3;
    float mx = ux * ux > vx * vx ? ux * ux : vx * vx;
    float my = uy * uy > vy * vy ? uy * uy : vy * vy;
    if (depth >= 12 || (mx + my) <= 0.25f) {
        vr_add_edge(vr, x0, y0, x3, y3);
        return;
    }

    float x01 = 0.5f * (x0 + x1), y01 = 0.5f * (y0 + y1);
    float x12 = 0.5f * (x1 + x2), y12 = 0.5f * (y1 + y2);
    float x23 = 0.5f * (x2 + x3), y23 = 0.5f * (y2 + y3);
    float x012 = 0.5f * (x01 + x12), y012 = 0.5f * (y01 + y12);
    float x123 = 0.5f * (x12 + x23), y123 = 0.5f * (y12 + y23);
    float xm = 0.5f * (x012 + x123), ym = 0.5f * (y012 + y123);

    vr_flatten_cubic(vr, x0, y0, x01, y01, x012, y012, xm, ym, depth + 1);
    vr_flatten_cubic(vr, xm, ym, x123, y123, x23, y23, x3, y3, depth + 1);
}

static void vr_raster_evenodd_composite(paeonia_vec_raster_t *vr,
                                        uint8_t cr, uint8_t cg, uint8_t cb,
                                        uint8_t *dst_rgba_premul)
{
    const int W = vr->width;
    const int H = vr->height;
    /* Active edge pool: small fixed-size intrusive linked list (edge indices) */
    int32_t active_head = -1;

    for (int y = 0; y < H; ++y) {
        int any_cov = 0;
        memset(vr->row_cov, 0, (size_t)W * sizeof(float));

        for (int s = 0; s < VR_SUB_Y; ++s) {
            const int b = y * VR_SUB_Y + s;
            const float y_sub = ((float)b + 0.5f) / (float)VR_SUB_Y;

            /* Move newly starting edges from bucket b into active list */
            int32_t eidx = vr->bucket_head[b];
            while (eidx >= 0) {
                int32_t nxt = vr->edges[eidx].next;
                vr->edges[eidx].next = active_head;
                active_head = eidx;
                eidx = nxt;
            }
            vr->bucket_head[b] = -1;

            /* Intersect active edges and drop finished ones */
            int ncross = 0;
            int32_t *pp = &active_head;
            while (*pp >= 0) {
                int32_t cur = *pp;
                const paeonia_vec_edge_t *e = &vr->edges[cur];
                if (y_sub >= e->y1) {
                    *pp = e->next;
                    continue;
                }
                if (y_sub >= e->y0 && ncross < vr->max_cross) {
                    double t = ((double)y_sub - (double)e->y0) / ((double)e->y1 - (double)e->y0);
                    float x = (float)((double)e->x0 + t * ((double)e->x1 - (double)e->x0));
                    vr->x_cross[ncross++] = x;
                }
                pp = &vr->edges[cur].next;
            }

            if (ncross < 2) continue;

            /* Insertion sort crossings ascending */
            for (int i = 1; i < ncross; ++i) {
                float key = vr->x_cross[i];
                int j = i - 1;
                while (j >= 0 && vr->x_cross[j] > key) {
                    vr->x_cross[j + 1] = vr->x_cross[j];
                    j--;
                }
                vr->x_cross[j + 1] = key;
            }

            /* Even-odd analytic span accumulation */
            for (int i = 0; i + 1 < ncross; i += 2) {
                float xl = vr->x_cross[i];
                float xr = vr->x_cross[i + 1];
                if (xr <= 0.0f || xl >= (float)W) continue;
                if (xl < 0.0f) xl = 0.0f;
                if (xr > (float)W) xr = (float)W;
                if (xr <= xl) continue;
                any_cov = 1;
                int ix0 = (int)floorf(xl);
                int ix1 = (int)floorf(xr);
                if (ix0 < 0) ix0 = 0;
                if (ix0 >= W) continue;
                if (ix1 >= W) ix1 = W - 1;
                if (ix0 == ix1) {
                    vr->row_cov[ix0] += (xr - xl);
                } else {
                    vr->row_cov[ix0] += ((float)(ix0 + 1) - xl);
                    for (int x = ix0 + 1; x < ix1; ++x) {
                        vr->row_cov[x] += 1.0f;
                    }
                    float tail = xr - (float)ix1;
                    if (tail > 0.0f) {
                        vr->row_cov[ix1] += tail;
                    }
                }
            }
        }

        if (!any_cov) continue;

        uint8_t *row = dst_rgba_premul + (size_t)y * (size_t)W * 4u;
        const float inv_sub = 1.0f / (float)VR_SUB_Y;
        const float rf = (float)cr;
        const float gf = (float)cg;
        const float bf = (float)cb;
        for (int x = 0; x < W; ++x) {
            float sa = vr->row_cov[x] * inv_sub;
            if (sa <= 0.0005f) continue;
            if (sa > 1.0f) sa = 1.0f;
            float inv_a = 1.0f - sa;
            /* Premultiplied SrcOver */
            float nr = rf * sa + (float)row[x * 4 + 0] * inv_a;
            float ng = gf * sa + (float)row[x * 4 + 1] * inv_a;
            float nb = bf * sa + (float)row[x * 4 + 2] * inv_a;
            float na = 255.0f * sa + (float)row[x * 4 + 3] * inv_a;
            row[x * 4 + 0] = (uint8_t)(nr > 255.0f ? 255.0f : (nr + 0.5f));
            row[x * 4 + 1] = (uint8_t)(ng > 255.0f ? 255.0f : (ng + 0.5f));
            row[x * 4 + 2] = (uint8_t)(nb > 255.0f ? 255.0f : (nb + 0.5f));
            row[x * 4 + 3] = (uint8_t)(na > 255.0f ? 255.0f : (na + 0.5f));
        }
    }
}

int paeonia_vec_raster_layer_delta(paeonia_vec_raster_t *vr,
                                   const uint8_t *stream,
                                   size_t stream_len,
                                   size_t *out_consumed,
                                   float coord_scale,
                                   float src_x0,
                                   float src_y0,
                                   float src_span,
                                   uint8_t cr,
                                   uint8_t cg,
                                   uint8_t cb,
                                   uint8_t *dst_rgba_premul)
{
    if (!vr || !stream || stream_len < 2u || !dst_rgba_premul ||
        !isfinite(coord_scale) || !isfinite(src_x0) || !isfinite(src_y0) || !isfinite(src_span) ||
        !(coord_scale > 0.0f) || !(src_span > 0.0f)) {
        return -1;
    }

    const uint16_t cmd_count = vr_rd_u16(stream);
    size_t ops_end = 2u + (size_t)cmd_count;
    if (ops_end & 1u) ops_end++;
    if (ops_end > stream_len) return -1;

    const uint8_t *ops = stream + 2u;
    size_t coord_pairs = 0u;
    for (uint16_t i = 0; i < cmd_count; ++i) {
        switch (ops[i]) {
            case VR_CMD_M:
            case VR_CMD_L:
                coord_pairs += 1u;
                break;
            case VR_CMD_C:
                coord_pairs += 3u;
                break;
            case VR_CMD_Z:
                break;
            default:
                return -1;
        }
    }

    const size_t coord_bytes = coord_pairs * 4u;
    if (coord_bytes > stream_len - ops_end) return -1;
    if (out_consumed) *out_consumed = ops_end + coord_bytes;

    if (cmd_count == 0u) return 0;

    /* Reset edge buckets */
    vr->edge_count = 0;
    for (int b = 0; b < vr->bucket_count; ++b) {
        vr->bucket_head[b] = -1;
    }

    const float px_scale_x = (float)vr->width / src_span;
    const float px_scale_y = (float)vr->height / src_span;
    const float inv_q = 1.0f / coord_scale;

    int64_t qx = 0, qy = 0;
    float cur_x = 0.0f, cur_y = 0.0f;
    float start_x = 0.0f, start_y = 0.0f;
    int has_subpath = 0;

    const uint8_t *cp = stream + ops_end;
    for (uint16_t i = 0; i < cmd_count; ++i) {
        const uint8_t op = ops[i];
        if (op == VR_CMD_M) {
            if (has_subpath) {
                vr_add_edge(vr, cur_x, cur_y, start_x, start_y);
            }
            qx += (int64_t)vr_rd_i16(cp);
            qy += (int64_t)vr_rd_i16(cp + 2);
            cp += 4;
            cur_x = ((float)qx * inv_q - src_x0) * px_scale_x;
            cur_y = ((float)qy * inv_q - src_y0) * px_scale_y;
            start_x = cur_x;
            start_y = cur_y;
            has_subpath = 1;
        } else if (op == VR_CMD_L) {
            qx += (int64_t)vr_rd_i16(cp);
            qy += (int64_t)vr_rd_i16(cp + 2);
            cp += 4;
            float nx = ((float)qx * inv_q - src_x0) * px_scale_x;
            float ny = ((float)qy * inv_q - src_y0) * px_scale_y;
            if (has_subpath) {
                vr_add_edge(vr, cur_x, cur_y, nx, ny);
            }
            cur_x = nx;
            cur_y = ny;
        } else if (op == VR_CMD_C) {
            qx += (int64_t)vr_rd_i16(cp);
            qy += (int64_t)vr_rd_i16(cp + 2);
            float x1 = ((float)qx * inv_q - src_x0) * px_scale_x;
            float y1 = ((float)qy * inv_q - src_y0) * px_scale_y;
            cp += 4;

            qx += (int64_t)vr_rd_i16(cp);
            qy += (int64_t)vr_rd_i16(cp + 2);
            float x2 = ((float)qx * inv_q - src_x0) * px_scale_x;
            float y2 = ((float)qy * inv_q - src_y0) * px_scale_y;
            cp += 4;

            qx += (int64_t)vr_rd_i16(cp);
            qy += (int64_t)vr_rd_i16(cp + 2);
            float x3 = ((float)qx * inv_q - src_x0) * px_scale_x;
            float y3 = ((float)qy * inv_q - src_y0) * px_scale_y;
            cp += 4;

            if (has_subpath) {
                vr_flatten_cubic(vr, cur_x, cur_y, x1, y1, x2, y2, x3, y3, 0);
            }
            cur_x = x3;
            cur_y = y3;
        } else if (op == VR_CMD_Z) {
            if (has_subpath) {
                vr_add_edge(vr, cur_x, cur_y, start_x, start_y);
                cur_x = start_x;
                cur_y = start_y;
                has_subpath = 0;
            }
        }
    }
    if (has_subpath) {
        vr_add_edge(vr, cur_x, cur_y, start_x, start_y);
    }

    if (vr->edge_count > 0) {
        vr_raster_evenodd_composite(vr, cr, cg, cb, dst_rgba_premul);
    }
    return 0;
}

int paeonia_vec_raster_bloom_frame(paeonia_vec_raster_t *vr,
                                   const uint8_t *raw_buf,
                                   size_t raw_len,
                                   uint32_t frame_count,
                                   uint32_t frame_idx,
                                   float coord_scale,
                                   float src_x0,
                                   float src_y0,
                                   float src_span,
                                   uint8_t *dst_rgba_premul)
{
    if (!vr || !raw_buf || !dst_rgba_premul || frame_count == 0u) return -1;
    const size_t hdr_bytes = ((size_t)frame_count + 1u) * 4u;
    if (raw_len < hdr_bytes) return -1;
    if (frame_idx >= frame_count) frame_idx = frame_count - 1u;

    const uint32_t off0 = vr_rd_u32(raw_buf + (size_t)frame_idx * 4u);
    const uint32_t off1 = vr_rd_u32(raw_buf + ((size_t)frame_idx + 1u) * 4u);
    if (off0 < hdr_bytes || off1 < off0 || (size_t)off1 > raw_len) {
        return -1;
    }

    memset(dst_rgba_premul, 0, (size_t)vr->width * (size_t)vr->height * 4u);

    /* Exact V23-Final layer order & brand colors:
     *   0: green  #23644C (35, 100, 76)
     *   1: red    #D62846 (214, 40, 70)
     *   2: pink   #F38FA3 (243, 143, 163)
     */
    static const uint8_t k_rgb[3][3] = {
        { 0x23u, 0x64u, 0x4Cu },
        { 0xD6u, 0x28u, 0x46u },
        { 0xF3u, 0x8Fu, 0xA3u },
    };

    const uint8_t *p = raw_buf + off0;
    size_t rem = (size_t)(off1 - off0);
    for (int li = 0; li < 3; ++li) {
        size_t used = 0u;
        if (paeonia_vec_raster_layer_delta(vr, p, rem, &used,
                                           coord_scale, src_x0, src_y0, src_span,
                                           k_rgb[li][0], k_rgb[li][1], k_rgb[li][2],
                                           dst_rgba_premul) != 0) {
            return -1;
        }
        p += used;
        rem -= used;
    }
    return 0;
}
