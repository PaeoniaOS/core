/* SPDX-License-Identifier: Apache-2.0
 * paeonia_renderer_gles.h - Option-C dynamic-dispatch OpenGL ES 3.0 renderer.
 * Zero hard GL linkage; supports built-in paeonia theme + 1:1 UOB1 playback.
 */
#ifndef PAEONIA_RENDERER_GLES_H
#define PAEONIA_RENDERER_GLES_H

#include <stdint.h>
#include "paeonia_uobp.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void *(*paeonia_gl_loader_fn)(const char *name, void *user);

typedef struct paeonia_gles_renderer paeonia_gles_renderer_t;

paeonia_gles_renderer_t *paeonia_gles_create(paeonia_gl_loader_fn loader,
                                             void *loader_user,
                                             char *err_buf,
                                             uint32_t err_cap);

void paeonia_gles_clear_black(paeonia_gles_renderer_t *r, int width, int height);

/* Theme 1 (default): PaeoniaOS V23-Final pure-realtime L1 Velvet Sheen */
void paeonia_gles_render_paeonia(paeonia_gles_renderer_t *r,
                                 int width,
                                 int height,
                                 double anim_t,
                                 double exit_prog,
                                 int color_mode);

/* UOB1 1:1 streaming playback (hmos-ring, hmos-stardust, hyperos & custom .uobp packs) */
void paeonia_gles_render_uobp(paeonia_gles_renderer_t *r,
                              int width,
                              int height,
                              paeonia_uobp_pack_t *pack,
                              uint32_t frame_idx,
                              float fade_alpha,
                              int color_mode);

void paeonia_gles_destroy(paeonia_gles_renderer_t *r);

#ifdef __cplusplus
}
#endif

#endif /* PAEONIA_RENDERER_GLES_H */
