/* SPDX-License-Identifier: Apache-2.0
 * host_gles_verify.c - Real-GPU Host 1440x3200 EGL+GLES3 Option-C Verification & Streamer.
 *
 * Modes:
 *   (default)                  : Render keyframe gates for all 3 themes, verify centers/bboxes/
 *                                OLED #000000 borders/L1 seam/E2 zero-black, and benchmark 120 frames each.
 *   --stream-theme <name>      : Stream raw RGB24 1440x3200@120fps frames to stdout for ffmpeg MP4 export.
 *                                Names: paeonia | hmos-ring | hmos-stardust
 *   --dump-bloom-frames <dir>  : Dump all 143 pure C11 Bloom frames as 448x448 RGBA PNG-ready raw/.bin
 *                                for exact per-frame IoU comparison against resvg.
 */
#define _GNU_SOURCE
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl3.h>
#include <dlfcn.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "paeonia_assets_data.h"
#include "paeonia_bloom_vec_data.h"
#include "paeonia_colorspace.h"
#include "paeonia_kinematics.h"
#include "paeonia_lz4.h"
#include "paeonia_renderer_gles.h"
#include "paeonia_uobp.h"
#include "paeonia_vec_raster.h"

static void *host_gl_loader(const char *name, void *user)
{
    void *h = user;
    void *p = h ? dlsym(h, name) : NULL;
    if (!p) p = (void *)eglGetProcAddress(name);
    if (!p) p = dlsym(RTLD_DEFAULT, name);
    return p;
}

static void *host_gl_loader_no_fbo(const char *name, void *user)
{
    if (name && strcmp(name, "glGenFramebuffers") == 0) return NULL;
    return host_gl_loader(name, user);
}

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

static void write_rgb24_flip_stream(FILE *fp, const uint8_t *rgba, int w, int h, uint8_t *row)
{
    for (int y = h - 1; y >= 0; --y) {
        const uint8_t *src = rgba + (size_t)y * (size_t)w * 4u;
        for (int x = 0; x < w; ++x) {
            row[x * 3 + 0] = src[x * 4 + 0];
            row[x * 3 + 1] = src[x * 4 + 1];
            row[x * 3 + 2] = src[x * 4 + 2];
        }
        fwrite(row, 1, (size_t)w * 3u, fp);
    }
}

static int write_ppm_flip(const char *path, const uint8_t *rgba, int w, int h)
{
    FILE *fp = fopen(path, "wb");
    if (!fp) return -1;
    fprintf(fp, "P6\n%d %d\n255\n", w, h);
    uint8_t *row = (uint8_t *)malloc((size_t)w * 3u);
    if (!row) { fclose(fp); return -1; }
    write_rgb24_flip_stream(fp, rgba, w, h, row);
    free(row);
    fclose(fp);
    return 0;
}

typedef struct {
    int x0, y0, x1, y1;
    int w, h;
    double cx, cy;
    int corner_max;
    int peak;
} frame_metrics_t;

static frame_metrics_t measure_frame(const uint8_t *rgba, int w, int h, int y_min, int y_max, int thresh)
{
    frame_metrics_t m;
    memset(&m, 0, sizeof(m));
    m.x0 = w; m.y0 = h; m.x1 = -1; m.y1 = -1;
    for (int y = 0; y < h; ++y) {
        const int sy = (h - 1) - y; /* top-down y */
        const uint8_t *row = rgba + (size_t)y * (size_t)w * 4u;
        for (int x = 0; x < w; ++x) {
            int r = row[x * 4 + 0], g = row[x * 4 + 1], b = row[x * 4 + 2];
            int mx = r > g ? r : g;
            if (b > mx) mx = b;
            if (mx > m.peak) m.peak = mx;
            if ((x < 24 || x >= w - 24) && (sy < 24 || sy >= h - 24)) {
                if (mx > m.corner_max) m.corner_max = mx;
            }
            if (sy >= y_min && sy <= y_max && mx > thresh) {
                if (x < m.x0) m.x0 = x;
                if (x > m.x1) m.x1 = x;
                if (sy < m.y0) m.y0 = sy;
                if (sy > m.y1) m.y1 = sy;
            }
        }
    }
    if (m.x1 >= m.x0 && m.y1 >= m.y0) {
        m.w = m.x1 - m.x0 + 1;
        m.h = m.y1 - m.y0 + 1;
        m.cx = 0.5 * (double)(m.x0 + m.x1);
        m.cy = 0.5 * (double)(m.y0 + m.y1);
    }
    return m;
}

static int max_abs_diff(const uint8_t *a, const uint8_t *b, int w, int h)
{
    int md = 0;
    size_t npx = (size_t)w * (size_t)h;
    for (size_t i = 0; i < npx; ++i) {
        for (int c = 0; c < 3; ++c) {
            int d = abs((int)a[i * 4 + c] - (int)b[i * 4 + c]);
            if (d > md) md = d;
        }
    }
    return md;
}

static int dump_bloom_frames(const char *out_dir)
{
    uint8_t *raw = (uint8_t *)malloc(PAEONIA_BLOOM_RAW_BYTES);
    uint8_t *rgba = (uint8_t *)calloc(448u * 448u * 4u, 1u);
    if (!raw || !rgba) { free(raw); free(rgba); return 1; }
    if (paeonia_lz4_decompress_safe(k_paeonia_bloom_lz4, PAEONIA_BLOOM_LZ4_BYTES,
                                    raw, PAEONIA_BLOOM_RAW_BYTES) != (int)PAEONIA_BLOOM_RAW_BYTES) {
        free(raw); free(rgba); return 1;
    }
    paeonia_vec_raster_t vr;
    if (paeonia_vec_raster_init(&vr, 448, 448, 8192) != 0) {
        free(raw); free(rgba); return 1;
    }
    char path[512];
    for (uint32_t f = 0; f < PAEONIA_BLOOM_FRAME_COUNT; ++f) {
        if (paeonia_vec_raster_bloom_frame(&vr, raw, PAEONIA_BLOOM_RAW_BYTES,
                                           PAEONIA_BLOOM_FRAME_COUNT, f,
                                           PAEONIA_BLOOM_COORD_SCALE,
                                           510.5f - 380.0f, 510.5f - 380.0f, 760.0f,
                                           rgba) != 0) {
            paeonia_vec_raster_free(&vr); free(raw); free(rgba); return 1;
        }
        snprintf(path, sizeof(path), "%s/c_frame_%03u.rgba", out_dir, f);
        FILE *fp = fopen(path, "wb");
        if (!fp) { paeonia_vec_raster_free(&vr); free(raw); free(rgba); return 1; }
        fwrite(rgba, 1, 448u * 448u * 4u, fp);
        fclose(fp);
    }
    paeonia_vec_raster_free(&vr);
    free(raw);
    free(rgba);
    printf("DUMP_BLOOM_FRAMES_OK count=%u sz=448x448\n", PAEONIA_BLOOM_FRAME_COUNT);
    return 0;
}

int main(int argc, char **argv)
{
    const char *mode_arg  = (argc > 1) ? argv[1] : "--verify";
    const char *out_dir   = (argc > 2) ? argv[2] : ".";
    const char *theme_arg = (argc > 3) ? argv[3] : "paeonia";
    const char *arg4      = (argc > 4) ? argv[4] : NULL;

    if (strcmp(mode_arg, "--dump-bloom-frames") == 0) {
        return dump_bloom_frames(out_dir);
    }

    const int W = 1440, H = 3200;

    EGLDisplay dpy = EGL_NO_DISPLAY;
    PFNEGLGETPLATFORMDISPLAYEXTPROC get_plat =
        (PFNEGLGETPLATFORMDISPLAYEXTPROC)eglGetProcAddress("eglGetPlatformDisplayEXT");
    PFNEGLQUERYDEVICESEXTPROC query_devs =
        (PFNEGLQUERYDEVICESEXTPROC)eglGetProcAddress("eglQueryDevicesEXT");
    if (get_plat && query_devs) {
        EGLDeviceEXT devs[8];
        EGLint ndev = 0;
        if (query_devs(8, devs, &ndev) && ndev > 0) {
            dpy = get_plat(EGL_PLATFORM_DEVICE_EXT, devs[0], NULL);
        }
    }
    if (dpy == EGL_NO_DISPLAY && get_plat) {
        dpy = get_plat(EGL_PLATFORM_SURFACELESS_MESA, EGL_DEFAULT_DISPLAY, NULL);
    }
    if (dpy == EGL_NO_DISPLAY) dpy = eglGetDisplay(EGL_DEFAULT_DISPLAY);

    EGLint maj = 0, min = 0;
    if (dpy == EGL_NO_DISPLAY || !eglInitialize(dpy, &maj, &min)) {
        fprintf(stderr, "FAIL: eglInitialize failed\n");
        return 1;
    }
    eglBindAPI(EGL_OPENGL_ES_API);
    static const EGLint cfg_a[] = {
        EGL_SURFACE_TYPE, EGL_PBUFFER_BIT,
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8,
        EGL_NONE
    };
    EGLConfig ecfg = NULL;
    EGLint ncfg = 0;
    if (!eglChooseConfig(dpy, cfg_a, &ecfg, 1, &ncfg) || ncfg < 1) {
        fprintf(stderr, "FAIL: eglChooseConfig failed\n");
        return 1;
    }
    static const EGLint pb_a[] = { EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE };
    EGLSurface surf = eglCreatePbufferSurface(dpy, ecfg, pb_a);
    static const EGLint ctx_a[] = { EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE };
    EGLContext ctx = eglCreateContext(dpy, ecfg, EGL_NO_CONTEXT, ctx_a);
    if (ctx == EGL_NO_CONTEXT || !eglMakeCurrent(dpy, surf, surf, ctx)) {
        fprintf(stderr, "FAIL: eglMakeCurrent failed\n");
        return 1;
    }

    void *h_gles = dlopen("libGLESv2.so.2", RTLD_LAZY | RTLD_LOCAL);
    if (!h_gles) h_gles = dlopen("libGLESv2.so", RTLD_LAZY | RTLD_LOCAL);

    char err[256] = {0};
    paeonia_gles_renderer_t *r = paeonia_gles_create(host_gl_loader, h_gles, err, sizeof(err));
    if (!r) {
        fprintf(stderr, "FAIL: paeonia_gles_create: %s\n", err);
        return 1;
    }

    GLuint fbo = 0, tex = 0;
    glGenFramebuffers(1, &fbo);
    glBindFramebuffer(GL_FRAMEBUFFER, fbo);
    glGenTextures(1, &tex);
    glBindTexture(GL_TEXTURE_2D, tex);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, W, H, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex, 0);
    if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE) {
        fprintf(stderr, "FAIL: FBO incomplete\n");
        return 1;
    }

    uint8_t *rgba = (uint8_t *)malloc((size_t)W * (size_t)H * 4u);
    if (!rgba) return 1;

    if (strcmp(mode_arg, "--stream-theme") == 0) {
        uint8_t *row = (uint8_t *)malloc((size_t)W * 3u);
        if (!row) return 1;
        if (strcmp(theme_arg, "paeonia") == 0) {
            /* Match V23-Final reference duration: 6.70s = 804 frames (2.95 intro + 3.20 L1 + 0.55 E2) */
            const int total = 804;
            for (int f = 0; f < total; ++f) {
                double t = (double)f / 120.0;
                double ep = 0.0;
                double ta = t;
                if (t >= 6.15) {
                    ta = 6.15;
                    ep = (t - 6.15) / 0.45;
                    if (ep > 1.0) ep = 1.0;
                }
                paeonia_gles_render_paeonia(r, W, H, ta, ep, PAEONIA_COLOR_MODE_8BIT_SRGB);
                glFinish();
                glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
                write_rgb24_flip_stream(stdout, rgba, W, H, row);
            }
        } else if (strcmp(theme_arg, "hmos-ring") == 0 || strcmp(theme_arg, "hmos-stardust") == 0) {
            if (!arg4 || !arg4[0]) { fprintf(stderr, "FAIL: missing .uobp path for %s\n", theme_arg); return 1; }
            paeonia_uobp_pack_t pk;
            if (paeonia_uobp_load(arg4, &pk) != 0) {
                fprintf(stderr, "FAIL: paeonia_uobp_load(%s) failed\n", arg4);
                return 1;
            }
            for (uint32_t f = 0; f < pk.total_frames; ++f) {
                paeonia_gles_render_uobp(r, W, H, &pk, f, 1.0f, PAEONIA_COLOR_MODE_8BIT_SRGB);
                glFinish();
                glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
                write_rgb24_flip_stream(stdout, rgba, W, H, row);
            }
            paeonia_uobp_free(&pk);
        }
        fflush(stdout);
        free(row);
        free(rgba);
        glDeleteTextures(1, &tex);
        glDeleteFramebuffers(1, &fbo);
        paeonia_gles_destroy(r);
        eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        eglDestroySurface(dpy, surf);
        eglDestroyContext(dpy, ctx);
        eglTerminate(dpy);
        return 0;
    }

    /* Verification + Keyframe dumps + 120fps Benchmarks */
    int ok = 1;
    char pbuf[512];
    uint8_t *rgba_b = (uint8_t *)malloc((size_t)W * (size_t)H * 4u);
    if (!rgba_b) return 1;

    /* 1. Theme Paeonia full timeline dumps + core checks */
    const double p_extra_ts[5] = { 0.35, 0.75, 1.45, 2.05, 4.45 };
    const char *p_extra_ns[5] = { "t035", "t075", "t145", "t205", "t445" };
    for (int i = 0; i < 5; ++i) {
        paeonia_gles_render_paeonia(r, W, H, p_extra_ts[i], 0.0, PAEONIA_COLOR_MODE_8BIT_SRGB);
        glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
        snprintf(pbuf, sizeof(pbuf), "%s/paeonia_%s.ppm", out_dir, p_extra_ns[i]);
        write_ppm_flip(pbuf, rgba, W, H);
    }

    paeonia_gles_render_paeonia(r, W, H, 1.00, 0.0, PAEONIA_COLOR_MODE_8BIT_SRGB);
    glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
    frame_metrics_t m_icon = measure_frame(rgba, W, H, 0, H - 1, 15);
    snprintf(pbuf, sizeof(pbuf), "%s/paeonia_t100.ppm", out_dir);
    write_ppm_flip(pbuf, rgba, W, H);
    printf("PAEONIA_ICON_T100 %dx%d x=[%d..%d] y=[%d..%d] cx=%.2f cy=%.2f corner=%d\n",
           m_icon.w, m_icon.h, m_icon.x0, m_icon.x1, m_icon.y0, m_icon.y1, m_icon.cx, m_icon.cy, m_icon.corner_max);
    if (fabs(m_icon.cx - 719.5) > 1.5 || fabs(m_icon.cy - 1600.0) > 1.5 || m_icon.corner_max != 0) ok = 0;

    paeonia_gles_render_paeonia(r, W, H, 2.95, 0.0, PAEONIA_COLOR_MODE_8BIT_SRGB);
    glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
    frame_metrics_t m_p0 = measure_frame(rgba, W, H, 0, H - 1, 15);
    snprintf(pbuf, sizeof(pbuf), "%s/paeonia_t295.ppm", out_dir);
    write_ppm_flip(pbuf, rgba, W, H);
    printf("PAEONIA_LOCK_T295 %dx%d x=[%d..%d] y=[%d..%d] cx=%.2f cy=%.2f corner=%d\n",
           m_p0.w, m_p0.h, m_p0.x0, m_p0.x1, m_p0.y0, m_p0.y1, m_p0.cx, m_p0.cy, m_p0.corner_max);
    if (abs(m_p0.w - 1046) > 3 || abs(m_p0.h - 216) > 3 ||
        fabs(m_p0.cx - 719.5) > 1.5 || fabs(m_p0.cy - 1599.5) > 1.5 || m_p0.corner_max != 0) ok = 0;

    /* Exact raw GL 'P' stroke interior check (screen x=488..558, zero red petal contamination) */
    int p_hist[256];
    memset(p_hist, 0, sizeof(p_hist));
    int p_cnt = 0;
    for (int y = 0; y < H; ++y) {
        const int sy = (H - 1) - y;
        if (sy < 1520 || sy > 1670) continue;
        const uint8_t *row_p = rgba + (size_t)y * (size_t)W * 4u;
        for (int x = 488; x < 558; ++x) {
            int r0 = row_p[x * 4 + 0], g0 = row_p[x * 4 + 1], b0 = row_p[x * 4 + 2];
            int mx = r0 > g0 ? r0 : g0;
            if (b0 > mx) mx = b0;
            if (mx > 200) { p_hist[mx]++; p_cnt++; }
        }
    }
    int p_p99 = 0, acc_p = 0, target_p = (p_cnt * 99 + 99) / 100;
    for (int v = 0; v < 256; ++v) {
        acc_p += p_hist[v];
        if (acc_p >= target_p) { p_p99 = v; break; }
    }
    printf("PAEONIA_RAW_P_INTERIOR samples=%d p99=%d\n", p_cnt, p_p99);
    if (p_cnt < 1000 || p_p99 != 238) ok = 0;

    /* L1 loop seam check */
    paeonia_gles_render_paeonia(r, W, H, 2.95 + 3.20, 0.0, PAEONIA_COLOR_MODE_8BIT_SRGB);
    glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba_b);
    int seam = max_abs_diff(rgba, rgba_b, W, H);
    printf("PAEONIA_L1_SEAM max_rgb_diff=%d\n", seam);
    if (seam > 1) ok = 0;

    /* L1 peak sheen frame dump */
    paeonia_gles_render_paeonia(r, W, H, 3.85, 0.0, PAEONIA_COLOR_MODE_8BIT_SRGB);
    glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
    snprintf(pbuf, sizeof(pbuf), "%s/paeonia_t385_sheen.ppm", out_dir);
    write_ppm_flip(pbuf, rgba, W, H);

    /* E2 mid-exit (t=6.38s) & zero check (t=6.65s) */
    paeonia_gles_render_paeonia(r, W, H, 6.15, (6.38 - 6.15) / 0.45, PAEONIA_COLOR_MODE_8BIT_SRGB);
    glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
    snprintf(pbuf, sizeof(pbuf), "%s/paeonia_t638_exit.ppm", out_dir);
    write_ppm_flip(pbuf, rgba, W, H);

    paeonia_gles_render_paeonia(r, W, H, 6.15, 1.0, PAEONIA_COLOR_MODE_8BIT_SRGB);
    glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
    snprintf(pbuf, sizeof(pbuf), "%s/paeonia_t665_zero.ppm", out_dir);
    write_ppm_flip(pbuf, rgba, W, H);
    frame_metrics_t m_ex = measure_frame(rgba, W, H, 0, H - 1, 0);
    printf("PAEONIA_E2_EXIT_END peak=%d corner=%d\n", m_ex.peak, m_ex.corner_max);
    if (m_ex.peak != 0) ok = 0;

    /* Perceptual E2 tail curve gate for ALL 3 themes (verify a~0.05 renders ~13/255, NEVER linear->sRGB 64/255!) */
    double ep_tail = 0.0;
    {
        double lo = 0.0, hi = 1.0;
        for (int it = 0; it < 28; ++it) {
            double mid = 0.5 * (lo + hi);
            paeonia_exit_state_t es;
            pk_solve_e2_exit(mid, &es);
            if (es.alpha > 0.05) lo = mid; else hi = mid;
        }
        ep_tail = 0.5 * (lo + hi);
    }
    const char *ring_uobp_path = (argc > 3) ? argv[3] : NULL;
    const char *star_uobp_path = (argc > 4) ? argv[4] : NULL;
    paeonia_uobp_pack_t pk_ring, pk_star;
    memset(&pk_ring, 0, sizeof(pk_ring));
    memset(&pk_star, 0, sizeof(pk_star));
    int has_ring = (ring_uobp_path && paeonia_uobp_load(ring_uobp_path, &pk_ring) == 0);
    int has_star = (star_uobp_path && paeonia_uobp_load(star_uobp_path, &pk_star) == 0);
    if (!has_ring || !has_star) {
        fprintf(stderr, "FAIL: required UOB1 packs failed to load ring=%d star=%d\n", has_ring, has_star);
        ok = 0;
    }

    paeonia_exit_state_t ex_tail;
    pk_solve_e2_exit(ep_tail, &ex_tail);
    paeonia_gles_render_paeonia(r, W, H, 6.15, ep_tail, PAEONIA_COLOR_MODE_8BIT_SRGB);
    glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
    frame_metrics_t mp_t = measure_frame(rgba, W, H, 0, H - 1, 0);
    frame_metrics_t mr_t = {0}, ms_t = {0}, mr_z = {0}, ms_z = {0};
    if (has_ring) {
        paeonia_gles_render_uobp(r, W, H, &pk_ring, 420u, (float)ex_tail.alpha, PAEONIA_COLOR_MODE_8BIT_SRGB);
        glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
        mr_t = measure_frame(rgba, W, H, 0, H - 1, 0);
        paeonia_gles_render_uobp(r, W, H, &pk_ring, 420u, 0.0f, PAEONIA_COLOR_MODE_8BIT_SRGB);
        glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
        mr_z = measure_frame(rgba, W, H, 0, H - 1, 0);
    }
    if (has_star) {
        paeonia_gles_render_uobp(r, W, H, &pk_star, 420u, (float)ex_tail.alpha, PAEONIA_COLOR_MODE_8BIT_SRGB);
        glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
        ms_t = measure_frame(rgba, W, H, 0, H - 1, 0);
        paeonia_gles_render_uobp(r, W, H, &pk_star, 420u, 0.0f, PAEONIA_COLOR_MODE_8BIT_SRGB);
        glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
        ms_z = measure_frame(rgba, W, H, 0, H - 1, 0);
    }
    printf("E2_PERCEPTUAL_TAIL ep=%.4f (a=%.4f): paeonia=%d hmos_ring_uobp=%d hmos_star_uobp=%d\n",
           ep_tail, ex_tail.alpha, mp_t.peak, mr_t.peak, ms_t.peak);
    if (mp_t.peak > 16 || mr_t.peak > 16 || ms_t.peak > 16 || mr_t.peak < 10 || ms_t.peak < 10) ok = 0;
    printf("E2_ALL_THEMES_END paeonia=%d hmos_ring_uobp=%d hmos_star_uobp=%d\n", m_ex.peak, mr_z.peak, ms_z.peak);
    if (mr_z.peak != 0 || ms_z.peak != 0) ok = 0;

    /* Also exercise 10-bit P3 shader branch for paeonia & UOB1 */
    paeonia_gles_render_paeonia(r, W, H, 2.95, 0.0, PAEONIA_COLOR_MODE_10BIT_P3);
    glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
    frame_metrics_t m_p3 = measure_frame(rgba, W, H, 0, H - 1, 15);
    printf("PAEONIA_MODE2_P3 peak=%d corner=%d\n", m_p3.peak, m_p3.corner_max);
    if (m_p3.corner_max != 0 || m_p3.peak < 200) ok = 0;
    if (has_ring) {
        paeonia_gles_render_uobp(r, W, H, &pk_ring, 420u, 1.0f, PAEONIA_COLOR_MODE_10BIT_P3);
        glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
        frame_metrics_t mr_p3 = measure_frame(rgba, W, H, 0, H - 1, 15);
        printf("HMOS_RING_MODE2_P3 peak=%d corner=%d\n", mr_p3.peak, mr_p3.corner_max);
        if (mr_p3.corner_max != 0 || mr_p3.peak < 200) ok = 0;
    }

    /* 2. Theme hmos-ring 1:1 UOB1 keyframes */
    const double ring_ts[8] = { 0.20, 0.35, 0.70, 1.20, 1.50, 2.20, 2.75, 3.50 };
    const char *ring_ns[8] = { "t020", "t035", "t070", "t120", "t150", "t220", "t275", "t350" };
    if (has_ring) {
        for (int i = 0; i < 8; ++i) {
            uint32_t fi = paeonia_uobp_map_time(&pk_ring, ring_ts[i], NULL);
            paeonia_gles_render_uobp(r, W, H, &pk_ring, fi, 1.0f, PAEONIA_COLOR_MODE_8BIT_SRGB);
            glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
            snprintf(pbuf, sizeof(pbuf), "%s/hmos_ring_%s.ppm", out_dir, ring_ns[i]);
            write_ppm_flip(pbuf, rgba, W, H);
            if (i == 7) {
                frame_metrics_t mh = measure_frame(rgba, W, H, 0, H - 1, 20);
                printf("HMOS_RING_UOBP_SETTLED %dx%d x=[%d..%d] y=[%d..%d] cx=%.2f cy=%.2f corner=%d\n",
                       mh.w, mh.h, mh.x0, mh.x1, mh.y0, mh.y1, mh.cx, mh.cy, mh.corner_max);
                if (mh.corner_max != 0 || mh.w < 875 || mh.w > 910) ok = 0;
            }
        }
    }

    /* 3. Theme hmos-stardust 1:1 UOB1 keyframes */
    const double star_ts[6] = { 0.20, 0.40, 1.30, 2.00, 2.70, 3.50 };
    const char *star_ns[6] = { "t020", "t040", "t130", "t200", "t270", "t350" };
    if (has_star) {
        for (int i = 0; i < 6; ++i) {
            uint32_t fi = paeonia_uobp_map_time(&pk_star, star_ts[i], NULL);
            paeonia_gles_render_uobp(r, W, H, &pk_star, fi, 1.0f, PAEONIA_COLOR_MODE_8BIT_SRGB);
            glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
            snprintf(pbuf, sizeof(pbuf), "%s/hmos_star_%s.ppm", out_dir, star_ns[i]);
            write_ppm_flip(pbuf, rgba, W, H);
            if (i == 5) {
                frame_metrics_t mt = measure_frame(rgba, W, H, 0, 2200, 20);
                frame_metrics_t mb = measure_frame(rgba, W, H, 2500, H - 1, 20);
                printf("HMOS_STAR_UOBP_SETTLED top=%dx%d x=[%d..%d] y=[%d..%d] bot=%dx%d x=[%d..%d] y=[%d..%d] corner=%d\n",
                       mt.w, mt.h, mt.x0, mt.x1, mt.y0, mt.y1, mb.w, mb.h, mb.x0, mb.x1, mb.y0, mb.y1, mb.corner_max);
                if (mt.w < 875 || mt.w > 910 || mb.w < 455 || mb.w > 475) ok = 0;
            }
        }
    }

    /* 4. 120-frame GPU benchmarks for all 3 themes */
    printf("HOST_GPU_RENDERER=%s\n", (const char *)glGetString(GL_RENDERER));
    glFinish();
    double t0 = now_ms();
    for (int f = 0; f < 120; ++f) {
        paeonia_gles_render_paeonia(r, W, H, (double)f / 120.0, 0.0, PAEONIA_COLOR_MODE_10BIT_P3);
    }
    glFinish();
    double ms_bloom = (now_ms() - t0) / 120.0;

    glFinish();
    t0 = now_ms();
    for (int f = 0; f < 120; ++f) {
        paeonia_gles_render_paeonia(r, W, H, 2.95 + (double)f / 120.0, 0.0, PAEONIA_COLOR_MODE_10BIT_P3);
    }
    glFinish();
    double ms_l1 = (now_ms() - t0) / 120.0;

    glFinish();
    t0 = now_ms();
    for (int f = 0; f < 60; ++f) {
        paeonia_gles_render_paeonia(r, W, H, 1.75 + (double)f * 0.012, 0.0, PAEONIA_COLOR_MODE_10BIT_P3);
    }
    glFinish();
    double ms_dof = (now_ms() - t0) / 60.0;

    glFinish();
    t0 = now_ms();
    for (int f = 0; f < 60; ++f) {
        double ep = 0.05 + 0.85 * ((double)f / 59.0);
        paeonia_gles_render_paeonia(r, W, H, 6.15, ep, PAEONIA_COLOR_MODE_10BIT_P3);
    }
    glFinish();
    double ms_e2_fbo = (now_ms() - t0) / 60.0;

    double ms_ring = 0.0, ms_star = 0.0;
    if (has_ring) {
        glFinish();
        t0 = now_ms();
        for (int f = 0; f < 120; ++f) {
            paeonia_gles_render_uobp(r, W, H, &pk_ring, (uint32_t)(f * 3), 1.0f, PAEONIA_COLOR_MODE_10BIT_P3);
        }
        glFinish();
        ms_ring = (now_ms() - t0) / 120.0;
    }
    if (has_star) {
        glFinish();
        t0 = now_ms();
        for (int f = 0; f < 120; ++f) {
            paeonia_gles_render_uobp(r, W, H, &pk_star, (uint32_t)(f * 3), 1.0f, PAEONIA_COLOR_MODE_10BIT_P3);
        }
        glFinish();
        ms_star = (now_ms() - t0) / 120.0;
    }

    printf("BENCH_PAEONIA_BLOOM    avg_ms=%.3f est_fps=%.1f\n", ms_bloom, 1000.0 / fmax(ms_bloom, 1e-4));
    printf("BENCH_PAEONIA_L1       avg_ms=%.3f est_fps=%.1f\n", ms_l1, 1000.0 / fmax(ms_l1, 1e-4));
    printf("BENCH_PAEONIA_DOF_FBO  avg_ms=%.3f est_fps=%.1f\n", ms_dof, 1000.0 / fmax(ms_dof, 1e-4));
    printf("BENCH_PAEONIA_E2_FBO   avg_ms=%.3f est_fps=%.1f\n", ms_e2_fbo, 1000.0 / fmax(ms_e2_fbo, 1e-4));
    printf("BENCH_HMOS_RING_UOBP   avg_ms=%.3f est_fps=%.1f\n", ms_ring, 1000.0 / fmax(ms_ring, 1e-4));
    printf("BENCH_HMOS_STAR_UOBP   avg_ms=%.3f est_fps=%.1f\n", ms_star, 1000.0 / fmax(ms_star, 1e-4));
    if (ms_e2_fbo >= 8.33 || ms_dof >= 8.33) ok = 0;
    /* 4K fit=1.2 (2160x3840) zero-clipping regression test for DOF (t=2.30s) & E2 (t=6.30s, ep=0.333) */
    {
        const int W4 = 2160, H4 = 3840;
        GLuint fbo4 = 0, tex4 = 0;
        glGenFramebuffers(1, &fbo4);
        glBindFramebuffer(GL_FRAMEBUFFER, fbo4);
        glGenTextures(1, &tex4);
        glBindTexture(GL_TEXTURE_2D, tex4);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, W4, H4, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex4, 0);
        uint8_t *rgba4 = (glCheckFramebufferStatus(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE)
                         ? (uint8_t *)malloc((size_t)W4 * (size_t)H4 * 4u) : NULL;
        if (!rgba4) {
            fprintf(stderr, "FAIL: 2160x3840 FBO alloc\n");
            ok = 0;
        } else {
            while (glGetError() != GL_NO_ERROR) {}
            paeonia_gles_render_paeonia(r, W4, H4, 2.30, 0.0, PAEONIA_COLOR_MODE_8BIT_SRGB);
            glFinish(); glReadPixels(0, 0, W4, H4, GL_RGBA, GL_UNSIGNED_BYTE, rgba4);
            frame_metrics_t m4_dof = measure_frame(rgba4, W4, H4, 0, H4 - 1, 15);
            GLenum e_dof = glGetError();

            paeonia_gles_render_paeonia(r, W4, H4, 6.15, 0.15 / 0.45, PAEONIA_COLOR_MODE_8BIT_SRGB);
            glFinish(); glReadPixels(0, 0, W4, H4, GL_RGBA, GL_UNSIGNED_BYTE, rgba4);
            frame_metrics_t m4_e2 = measure_frame(rgba4, W4, H4, 0, H4 - 1, 15);
            GLenum e_e2 = glGetError();

            printf("PAEONIA_4K_2160x3840_DOF x=[%d..%d] y=[%d..%d] w=%d h=%d corner=%d glerr=%u\n",
                   m4_dof.x0, m4_dof.x1, m4_dof.y0, m4_dof.y1, m4_dof.w, m4_dof.h, m4_dof.corner_max, (unsigned)e_dof);
            printf("PAEONIA_4K_2160x3840_E2  x=[%d..%d] y=[%d..%d] w=%d h=%d corner=%d glerr=%u\n",
                   m4_e2.x0, m4_e2.x1, m4_e2.y0, m4_e2.y1, m4_e2.w, m4_e2.h, m4_e2.corner_max, (unsigned)e_e2);
            /* Previously hard-clipped at x=1592; full 'S' spans ~x=1690 at E2 ep=0.333 and ~x=1670+ at DOF t=2.30s */
            if (m4_dof.x1 < 1660 || m4_dof.y1 < 2010 || m4_dof.corner_max != 0 || e_dof != 0) ok = 0;
            if (m4_e2.x1 < 1675 || m4_e2.y1 < 2010 || m4_e2.corner_max != 0 || e_e2 != 0) ok = 0;
            free(rgba4);
        }
        glBindFramebuffer(GL_FRAMEBUFFER, fbo);
        glDeleteTextures(1, &tex4);
        glDeleteFramebuffers(1, &fbo4);
    }

    /* Missing optional FBO symbol (glGenFramebuffers=NULL) graceful degradation test */
    {
        char err_fb[256] = {0};
        paeonia_gles_renderer_t *r_nofbo = paeonia_gles_create(host_gl_loader_no_fbo, h_gles, err_fb, sizeof(err_fb));
        if (!r_nofbo) {
            fprintf(stderr, "FAIL: missing glGenFramebuffers should degrade safely, not fail: %s\n", err_fb);
            ok = 0;
        } else {
            glBindFramebuffer(GL_FRAMEBUFFER, fbo);
            while (glGetError() != GL_NO_ERROR) {}
            paeonia_gles_render_paeonia(r_nofbo, W, H, 2.00, 0.0, PAEONIA_COLOR_MODE_8BIT_SRGB);
            glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
            frame_metrics_t mn_dof = measure_frame(rgba, W, H, 0, H - 1, 15);
            paeonia_gles_render_paeonia(r_nofbo, W, H, 6.15, 0.15 / 0.45, PAEONIA_COLOR_MODE_8BIT_SRGB);
            glFinish(); glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
            frame_metrics_t mn_e2 = measure_frame(rgba, W, H, 0, H - 1, 15);
            GLenum e_fb = glGetError();
            printf("PAEONIA_NO_FBO_DEGRADE dof_peak=%d dof_corner=%d e2_peak=%d e2_corner=%d glerr=%u\n",
                   mn_dof.peak, mn_dof.corner_max, mn_e2.peak, mn_e2.corner_max, (unsigned)e_fb);
            if (mn_dof.peak < 150 || mn_dof.corner_max != 0 || mn_e2.peak < 100 || mn_e2.corner_max != 0 || e_fb != 0) ok = 0;
            paeonia_gles_destroy(r_nofbo);
        }
    }

    printf("HOST_GLES_VERIFY=%s\n", ok ? "PASS" : "FAIL");

    paeonia_uobp_free(&pk_ring);
    paeonia_uobp_free(&pk_star);

    free(rgba_b);
    free(rgba);
    glDeleteTextures(1, &tex);
    glDeleteFramebuffers(1, &fbo);
    paeonia_gles_destroy(r);
    eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    eglDestroySurface(dpy, surf);
    eglDestroyContext(dpy, ctx);
    eglTerminate(dpy);
    return ok ? 0 : 1;
}
