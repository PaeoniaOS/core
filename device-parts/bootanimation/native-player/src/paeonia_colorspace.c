/* SPDX-License-Identifier: Apache-2.0
 * paeonia_colorspace.c - 3-tier 10-bit/Display-P3 negotiation & exact CIE D65 math.
 */
#include "paeonia_colorspace.h"

#include <math.h>
#include <string.h>

/* Derived analytically from CIE 1931 xy primaries (sRGB & Display-P3, D65 white):
 *   row 0 sum = 0.822462 + 0.177538 + 0.000000 = 1.000000
 *   row 1 sum = 0.033194 + 0.966806 + 0.000000 = 1.000000
 *   row 2 sum = 0.017083 + 0.072397 + 0.910520 = 1.000000
 */
const float k_paeonia_srgb_to_p3[9] = {
    0.822462f, 0.177538f, 0.000000f,
    0.033194f, 0.966806f, 0.000000f,
    0.017083f, 0.072397f, 0.910520f,
};

int paeonia_has_egl_ext(const char *exts, const char *target)
{
    if (!exts || !target || !target[0]) return 0;
    const size_t tlen = strlen(target);
    const char *p = exts;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (!*p) break;
        const size_t n = strcspn(p, " \t\r\n");
        if (n == tlen && strncmp(p, target, n) == 0) {
            return 1;
        }
        p += n;
    }
    return 0;
}

void paeonia_negotiate_color_mode(const paeonia_cs_probe_t *probe,
                                  paeonia_cs_decision_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->mode            = PAEONIA_COLOR_MODE_8BIT_SRGB;
    out->nw_format       = PAEONIA_FMT_RGBA_8888;
    out->oh_colorspace   = PAEONIA_OH_CS_SRGB_FULL;
    out->gamut           = PAEONIA_GAMUT_SRGB;
    out->egl_colorspace  = 0;
    out->mode_name       = "8bit-srgb";
    out->gamut_name      = "srgb";
    out->dither_name     = "ign-8bit";
    out->fallback_reason = "disabled";

    if (!probe) {
        out->fallback_reason = "null-probe";
        return;
    }
    if (!probe->allow_10bit) {
        out->fallback_reason = "disabled-by-flag";
        return;
    }
    if (!probe->egl_choose_10bit_ok || !probe->egl_config_verified_1010102) {
        out->fallback_reason = "no-r10g10b10a2-config";
        return;
    }
    if (!probe->nw_set_fmt_10bit_ok) {
        out->fallback_reason = "nw-set-fmt34-fail";
        return;
    }

    /* Only passthrough (0x3490) avoids double-gamma with GLSL linearToSrgb().
     * Standard 0x3363 enables hardware sRGB OETF and would wash out brand colors
     * and break perceptual black fade-to-zero, so fall back cleanly to 10bit-srgb. */
    const int p3_ext_ok = probe->has_egl_p3_passthrough;
    if (p3_ext_ok && probe->p3_colorspace_set_ok && probe->egl_surface_p3_ok) {
        out->mode           = PAEONIA_COLOR_MODE_10BIT_P3;
        out->nw_format      = PAEONIA_FMT_RGBA_1010102;
        out->gamut          = PAEONIA_GAMUT_DISPLAY_P3;
        out->oh_colorspace  = PAEONIA_OH_CS_DISPLAY_P3_SRGB;
        out->egl_colorspace = PAEONIA_EGL_GL_COLORSPACE_DISPLAY_P3_PASSTHROUGH;
        out->gamut_name     = "display-p3-passthrough";
        out->mode_name      = "10bit-p3";
        out->dither_name    = "ign-10bit";
        out->fallback_reason = "none";
        return;
    }

    if (probe->egl_surface_10bit_ok) {
        out->mode           = PAEONIA_COLOR_MODE_10BIT_SRGB;
        out->nw_format      = PAEONIA_FMT_RGBA_1010102;
        out->oh_colorspace  = PAEONIA_OH_CS_SRGB_FULL;
        out->gamut          = PAEONIA_GAMUT_SRGB;
        out->egl_colorspace = 0;
        out->mode_name      = "10bit-srgb";
        out->gamut_name     = "srgb";
        out->dither_name    = "ign-10bit";
        if (!p3_ext_ok) {
            out->fallback_reason = probe->has_egl_p3 ? "p3-srgb-only-no-passthrough" : "no-p3-ext";
        } else if (!probe->p3_colorspace_set_ok) {
            out->fallback_reason = "p3-cs-set-fail";
        } else {
            out->fallback_reason = "p3-surface-fail";
        }
        return;
    }

    out->fallback_reason = "10bit-surface-fail";
}

void paeonia_linear_srgb_to_p3(const float in_rgb[3], float out_rgb[3])
{
    const float r = in_rgb[0], g = in_rgb[1], b = in_rgb[2];
    out_rgb[0] = k_paeonia_srgb_to_p3[0] * r + k_paeonia_srgb_to_p3[1] * g + k_paeonia_srgb_to_p3[2] * b;
    out_rgb[1] = k_paeonia_srgb_to_p3[3] * r + k_paeonia_srgb_to_p3[4] * g + k_paeonia_srgb_to_p3[5] * b;
    out_rgb[2] = k_paeonia_srgb_to_p3[6] * r + k_paeonia_srgb_to_p3[7] * g + k_paeonia_srgb_to_p3[8] * b;
}

float paeonia_linear_to_srgb_oetf(float c)
{
    if (c <= 0.0f) return 0.0f;
    if (c >= 1.0f) return 1.0f;
    return (c <= 0.0031308f) ? (12.92f * c) : (1.055f * powf(c, 1.0f / 2.4f) - 0.055f);
}

float paeonia_srgb_to_linear_eotf(float c)
{
    if (c <= 0.0f) return 0.0f;
    if (c >= 1.0f) return 1.0f;
    return (c <= 0.04045f) ? (c / 12.92f) : powf((c + 0.055f) / 1.055f, 2.4f);
}
