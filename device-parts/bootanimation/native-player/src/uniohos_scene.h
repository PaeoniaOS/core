/* SPDX-License-Identifier: Apache-2.0
 * uniohos_scene.h - Deterministic 120Hz OLED choreography solver for UniOHOS.
 */
#ifndef UNIOHOS_SCENE_H
#define UNIOHOS_SCENE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UNIOHOS_GLYPH_COUNT 7

typedef enum {
    UNIOHOS_PALETTE_HARMONY = 0,
    UNIOHOS_PALETTE_SILICON = 1,
    UNIOHOS_PALETTE_OPEN    = 2
} uniohos_palette_id_t;

typedef struct {
    int   demo_id;       /* 0: yurun, 1: tide, 2: star_wake (locked default) */
    int   palette_id;    /* uniohos_palette_id_t (default: HARMONY) */
    float speed;         /* default 0.65 (Plan C damped-spring cadence) */
    float glow_gain;     /* default 0.00 (pure #000000 OLED) */
    float range_scale;   /* default 0.50 */
    float flash_gain;    /* default 1.00 */
    float zoom_scale;    /* default 0.74 (74% approved scale on 1440x3200 dijun) */
    int   opt_bounce;    /* default 1 */
    int   opt_caustic;   /* default 1 */
} uniohos_config_t;

typedef struct {
    float alpha;
    float dx_upm;        /* horizontal offset relative to baseline origin in UPM */
    float dy_upm;        /* downward shift in UPM (+ = down in SVG coords) */
    float blur_upm;      /* Gaussian optical blur sigma in UPM */
} uniohos_glyph_pose_t;

typedef struct {
    float eff_time;

    float ring_center_y;
    float ring_radius;
    float ring_hw;
    float ring_alpha;
    float ring_blur;

    float y_bot;
    float mid_half_len;
    float mid_hw;
    float bend_alpha;
    float mid_alpha;
    float blue_blur;

    float side_dist;
    float side_half_len;
    float side_stretch;
    float side_hw;
    float side_alpha;
    float smooth_k;
    float color_unify;
    float ripple_amp;

    float col_left[3];
    float col_mid[3];
    float col_right[3];
    float col_final[3];

    float glow_gain;
    float range_scale;
    float zoom_scale;
    float breath;

    int   demo_id;
    float flash_amp;
    float flash_prog;

    float fluid_time;
    float fluid_amp;
    float caustic_opt;

    float word_y;
    float exit_alpha;
    float exit_blur;
    float exit_lift;

    uniohos_glyph_pose_t glyphs[UNIOHOS_GLYPH_COUNT];
} uniohos_scene_state_t;

void uniohos_config_default(uniohos_config_t *cfg);
void uniohos_solve_scene(const uniohos_config_t *cfg,
                         double story_t,
                         double exit_progress, /* 0.0 = normal, (0..1] = spatial defocus fade-out */
                         const float glyph_base_x_upm[UNIOHOS_GLYPH_COUNT],
                         uniohos_scene_state_t *out);

#ifdef __cplusplus
}
#endif

#endif /* UNIOHOS_SCENE_H */
