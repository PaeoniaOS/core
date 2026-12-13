/* SPDX-License-Identifier: Apache-2.0
 * uniohos_renderer_gles.h - Dynamic-dispatch OpenGL ES 3.0 renderer (zero hard GL link).
 */
#ifndef UNIOHOS_RENDERER_GLES_H
#define UNIOHOS_RENDERER_GLES_H

#include <stdint.h>
#include "uniohos_scene.h"
#include "uniohos_uobp.h"
#include "uniohos_wordmark.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void *(*uniohos_gl_loader_fn)(const char *name, void *user);

typedef struct uniohos_gles_renderer uniohos_gles_renderer_t;

uniohos_gles_renderer_t *uniohos_gles_create(uniohos_gl_loader_fn loader,
                                             void *loader_user,
                                             const uniohos_wordmark_atlas_t *atlas,
                                             char *err_buf,
                                             uint32_t err_cap);

void uniohos_gles_render(uniohos_gles_renderer_t *r,
                         int width,
                         int height,
                         const uniohos_scene_state_t *st,
                         const uniohos_wordmark_atlas_t *atlas);

void uniohos_gles_render_uobp(uniohos_gles_renderer_t *r,
                              int width,
                              int height,
                              uniohos_uobp_pack_t *pack,
                              uint32_t frame_idx,
                              float fade_alpha);

void uniohos_gles_clear_black(uniohos_gles_renderer_t *r, int width, int height);

void uniohos_gles_destroy(uniohos_gles_renderer_t *r);

#ifdef __cplusplus
}
#endif

#endif /* UNIOHOS_RENDERER_GLES_H */
