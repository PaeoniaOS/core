/* SPDX-License-Identifier: Apache-2.0
 * uniohos_uobp.h - Zero-dependency 120Hz ROI-cropped QOI sequence container (UOB1).
 */
#ifndef UNIOHOS_UOBP_H
#define UNIOHOS_UOBP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint16_t dst_x;
    uint16_t dst_y;
    uint16_t dst_w;
    uint16_t dst_h;
    uint16_t tex_w;
    uint16_t tex_h;
    uint32_t blob_off;
    uint32_t blob_len;
} uniohos_uobp_frame_t;

typedef struct {
    uint8_t *file_buf;
    size_t   file_len;

    uint16_t canvas_w;
    uint16_t canvas_h;
    uint16_t fps;
    uint16_t flags;
    uint32_t total_frames;
    uint32_t loop_start;
    uint16_t max_tex_w;
    uint16_t max_tex_h;

    int      has_static;
    uint16_t static_x;
    uint16_t static_y;
    uint16_t static_w;
    uint16_t static_h;
    uint8_t *static_rgb;
    int      static_uploaded;

    uint8_t *scratch_rgb;
    size_t   scratch_cap;
    uint32_t cached_blob_off;
    uint16_t cached_tex_w;
    uint16_t cached_tex_h;
} uniohos_uobp_pack_t;

int  uniohos_uobp_load(const char *path, uniohos_uobp_pack_t *out);
void uniohos_uobp_free(uniohos_uobp_pack_t *pack);

uint32_t uniohos_uobp_map_time(const uniohos_uobp_pack_t *pack, double sec, int *finished_out);
int      uniohos_uobp_get_frame(uniohos_uobp_pack_t *pack,
                                uint32_t frame_idx,
                                uniohos_uobp_frame_t *f_out,
                                int *need_upload_out);

#ifdef __cplusplus
}
#endif

#endif /* UNIOHOS_UOBP_H */
