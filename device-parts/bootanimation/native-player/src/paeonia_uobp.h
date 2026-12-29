/* SPDX-License-Identifier: Apache-2.0
 * paeonia_uobp.h - Zero-dependency 120Hz ROI-cropped QOI sequence container (UOB1).
 * Preserved intact for legacy hyperos and custom .uobp compatibility.
 */
#ifndef PAEONIA_UOBP_H
#define PAEONIA_UOBP_H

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
} paeonia_uobp_frame_t;

#define PAEONIA_UOBP_MAX_FILE_BYTES    (256u * 1024u * 1024u)
#define PAEONIA_UOBP_MAX_SCRATCH_BYTES (48u * 1024u * 1024u)

typedef struct {
    uint8_t *file_buf;
    size_t   file_len;
    int      is_mmap;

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
} paeonia_uobp_pack_t;

int  paeonia_uobp_load(const char *path, paeonia_uobp_pack_t *out);
void paeonia_uobp_free(paeonia_uobp_pack_t *pack);

uint32_t paeonia_uobp_map_time(const paeonia_uobp_pack_t *pack, double sec, int *finished_out);
int      paeonia_uobp_get_frame(paeonia_uobp_pack_t *pack,
                                uint32_t frame_idx,
                                paeonia_uobp_frame_t *f_out,
                                int *need_upload_out);

#ifdef __cplusplus
}
#endif

#endif /* PAEONIA_UOBP_H */
