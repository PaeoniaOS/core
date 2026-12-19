/* SPDX-License-Identifier: Apache-2.0
 * paeonia_vec_raster.h - Pure C11 scanline evenodd vector rasterizer.
 *
 * Features:
 *   - Analytic X coverage + 16x Y supersampling (subpixel smooth AA)
 *   - Adaptive cubic Bezier flattening (0.125 px flatness tolerance)
 *   - Strict even-odd fill rule (zero self-intersection black holes)
 *   - Zero malloc in the per-frame raster loop
 */
#ifndef PAEONIA_VEC_RASTER_H
#define PAEONIA_VEC_RASTER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    float x0, y0, x1, y1;
    int32_t next;
} paeonia_vec_edge_t;

typedef struct {
    int width;
    int height;
    int max_edges;
    int edge_count;
    paeonia_vec_edge_t *edges;
    int32_t *bucket_head;   /* height * 16 sub-scanlines */
    int bucket_count;
    float *x_cross;         /* max crossings per sub-scanline */
    int max_cross;
    float *row_cov;         /* width analytic coverage accumulator */
} paeonia_vec_raster_t;

/* Initialize rasterizer with fixed pre-allocated scratch buffers. Returns 0 on success. */
int paeonia_vec_raster_init(paeonia_vec_raster_t *vr, int width, int height, int max_edges);
void paeonia_vec_raster_free(paeonia_vec_raster_t *vr);

/* Decode one compact layer from delta-encoded M/L/C/Z stream and composite it
 * onto premultiplied RGBA8 framebuffer (w * h * 4) using strict even-odd fill.
 * On success returns 0 and sets *out_consumed to bytes read from stream.
 */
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
                                   uint8_t *dst_rgba_premul);

/* Rasterize one complete Bloom frame (3 layers: green, red, pink) from the
 * decompressed Bloom vector buffer. Clears dst_rgba_premul to pure transparent black.
 * Returns 0 on success, -1 on bounds/format error. Zero malloc.
 */
int paeonia_vec_raster_bloom_frame(paeonia_vec_raster_t *vr,
                                   const uint8_t *raw_buf,
                                   size_t raw_len,
                                   uint32_t frame_count,
                                   uint32_t frame_idx,
                                   float coord_scale,
                                   float src_x0,
                                   float src_y0,
                                   float src_span,
                                   uint8_t *dst_rgba_premul);

#ifdef __cplusplus
}
#endif

#endif /* PAEONIA_VEC_RASTER_H */
