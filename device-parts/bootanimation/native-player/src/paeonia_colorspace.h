/* SPDX-License-Identifier: Apache-2.0
 * paeonia_colorspace.h - Safe 10-bit (RGBA_1010102) + Display-P3 negotiation & color math.
 *
 * Official HarmonyOS constants verified from SDK buffer_common.h & screen_types.h:
 *   NATIVEBUFFER_PIXEL_FMT_RGBA_8888    = 12
 *   NATIVEBUFFER_PIXEL_FMT_RGBA_1010102 = 34
 *   OH_COLORSPACE_SRGB_FULL             = 11
 *   OH_COLORSPACE_P3_FULL               = 12
 *   OH_COLORSPACE_DISPLAY_P3_SRGB       = 26
 *   COLOR_GAMUT_SRGB                    = 4
 *   COLOR_GAMUT_DISPLAY_P3              = 6
 *   EGL_GL_COLORSPACE_KHR               = 0x309D
 *   EGL_GL_COLORSPACE_DISPLAY_P3_EXT    = 0x3363
 *   EGL_GL_COLORSPACE_DISPLAY_P3_PASSTHROUGH_EXT = 0x3490
 */
#ifndef PAEONIA_COLORSPACE_H
#define PAEONIA_COLORSPACE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    PAEONIA_COLOR_MODE_8BIT_SRGB  = 0,
    PAEONIA_COLOR_MODE_10BIT_SRGB = 1,
    PAEONIA_COLOR_MODE_10BIT_P3   = 2,
};

enum {
    PAEONIA_NW_OP_SET_BUFFER_GEOMETRY = 0,
    PAEONIA_NW_OP_SET_FORMAT          = 3,
    PAEONIA_NW_OP_SET_USAGE           = 5,
    PAEONIA_NW_OP_SET_COLOR_GAMUT     = 12,
};

enum {
    PAEONIA_FMT_RGBA_8888    = 12,
    PAEONIA_FMT_RGBA_1010102 = 34,
};

enum {
    PAEONIA_OH_CS_SRGB_FULL        = 11,
    PAEONIA_OH_CS_P3_FULL          = 12,
    PAEONIA_OH_CS_DISPLAY_P3_SRGB  = 26,
};

enum {
    PAEONIA_GAMUT_SRGB       = 4,
    PAEONIA_GAMUT_DISPLAY_P3 = 6,
};

#define PAEONIA_EGL_GL_COLORSPACE_KHR                    0x309D
#define PAEONIA_EGL_GL_COLORSPACE_SRGB_KHR               0x3089
#define PAEONIA_EGL_GL_COLORSPACE_DISPLAY_P3_EXT         0x3363
#define PAEONIA_EGL_GL_COLORSPACE_DISPLAY_P3_PASSTHROUGH 0x3490

typedef struct {
    int  allow_10bit;
    int  has_egl_p3_passthrough;
    int  has_egl_p3;
    int  nw_set_fmt_10bit_ok;
    int  egl_choose_10bit_ok;
    int  egl_config_verified_1010102;
    int  p3_colorspace_set_ok;
    int  egl_surface_p3_ok;
    int  egl_surface_10bit_ok;
    int  egl_surface_8bit_ok;
} paeonia_cs_probe_t;

typedef struct {
    int         mode;            /* PAEONIA_COLOR_MODE_* */
    int         nw_format;       /* 34 or 12 */
    int         oh_colorspace;   /* 26, 12, or 11 */
    int         gamut;           /* 6 or 4 */
    int         egl_colorspace;  /* 0x3490, 0x3363, or 0 */
    const char *mode_name;
    const char *gamut_name;
    const char *dither_name;
    const char *fallback_reason;
} paeonia_cs_decision_t;

/* Check token presence in space-separated EGL_EXTENSIONS string. */
int paeonia_has_egl_ext(const char *exts, const char *target);

/* Pure deterministic 3-tier negotiation state machine (Mode 2 -> Mode 1 -> Mode 0). */
void paeonia_negotiate_color_mode(const paeonia_cs_probe_t *probe,
                                  paeonia_cs_decision_t *out);

/* Exact D65 linear sRGB -> Display-P3 3x3 row-major matrix (each row sums to 1.000000). */
extern const float k_paeonia_srgb_to_p3[9];

void paeonia_linear_srgb_to_p3(const float in_rgb[3], float out_rgb[3]);
float paeonia_linear_to_srgb_oetf(float c);
float paeonia_srgb_to_linear_eotf(float c);

#ifdef __cplusplus
}
#endif

#endif /* PAEONIA_COLORSPACE_H */
