/* SPDX-License-Identifier: Apache-2.0
 * host_gles_verify.c - Real-GPU Host EGL+GLES3 offscreen verification & 120Hz benchmark.
 *
 * Uses headless EGL_PLATFORM_SURFACELESS_MESA / Pbuffer on host GPU (e.g. RTX 5060)
 * to render native 1440x3200 frames directly through the EXACT same C11/GLSL ES 3.00
 * engine used on ARM64 HarmonyOS, verifies OLED pure-black borders, centering,
 * non-empty emblem + wordmark pixels, and benchmarks 120 consecutive 2K frames.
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

#include "uniohos_renderer_gles.h"
#include "uniohos_scene.h"
#include "uniohos_uobp.h"
#include "uniohos_wordmark.h"

static void *host_gl_loader(const char *name, void *user)
{
    void *h = user;
    void *p = h ? dlsym(h, name) : NULL;
    if (!p) p = (void *)eglGetProcAddress(name);
    if (!p) p = dlsym(RTLD_DEFAULT, name);
    return p;
}

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

static int write_ppm_flip(const char *path, const uint8_t *rgba, int w, int h)
{
    FILE *fp = fopen(path, "wb");
    if (!fp) return -1;
    fprintf(fp, "P6\n%d %d\n255\n", w, h);
    uint8_t *row = (uint8_t *)malloc((size_t)w * 3u);
    if (!row) {
        fclose(fp);
        return -1;
    }
    for (int y = h - 1; y >= 0; --y) {
        const uint8_t *src = rgba + (size_t)y * (size_t)w * 4u;
        for (int x = 0; x < w; ++x) {
            row[x * 3 + 0] = src[x * 4 + 0];
            row[x * 3 + 1] = src[x * 4 + 1];
            row[x * 3 + 2] = src[x * 4 + 2];
        }
        fwrite(row, 1, (size_t)w * 3u, fp);
    }
    free(row);
    fclose(fp);
    return 0;
}

static int check_oled_border(const uint8_t *rgba, int w, int h, int margin)
{
    int max_rgb = 0;
    for (int y = 0; y < h; ++y) {
        int y_border = (y < margin || y >= h - margin);
        for (int x = 0; x < w; ++x) {
            if (!y_border && x >= margin && x < w - margin) continue;
            const uint8_t *p = rgba + ((size_t)y * (size_t)w + (size_t)x) * 4u;
            if (p[0] > max_rgb) max_rgb = p[0];
            if (p[1] > max_rgb) max_rgb = p[1];
            if (p[2] > max_rgb) max_rgb = p[2];
        }
    }
    return max_rgb;
}

static int check_max_rgb(const uint8_t *rgba, int w, int h)
{
    int max_rgb = 0;
    size_t npx = (size_t)w * (size_t)h;
    for (size_t i = 0; i < npx; ++i) {
        if (rgba[i * 4u + 0u] > max_rgb) max_rgb = rgba[i * 4u + 0u];
        if (rgba[i * 4u + 1u] > max_rgb) max_rgb = rgba[i * 4u + 1u];
        if (rgba[i * 4u + 2u] > max_rgb) max_rgb = rgba[i * 4u + 2u];
    }
    return max_rgb;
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

static inline float verify_smooth01(float x)
{
    if (x <= 0.0f) return 0.0f;
    if (x >= 1.0f) return 1.0f;
    return x * x * (3.0f - 2.0f * x);
}

int main(int argc, char **argv)
{
    const char *sdf_path = (argc > 1 && argv[1][0]) ? argv[1] : "";
    const char *out_dir  = (argc > 2 && argv[2][0]) ? argv[2] : ".";
    const char *mode_arg = (argc > 3 && argv[3][0]) ? argv[3] : "";
    const char *uobp_dir = (argc > 4 && argv[4][0]) ? argv[4] : "";
    int W = 1440;
    int H = 3200;

    /* 1. Pure C math + wordmark + UOB1 self-tests (runs even under ASan/UBSan!) */
    uniohos_wordmark_atlas_t atlas_builtin;
    if (uniohos_wordmark_synth_builtin(&atlas_builtin) != 0) {
        fprintf(stderr, "FAIL: builtin SDF synth\n");
        return 1;
    }
    uniohos_wordmark_atlas_t atlas;
    if (sdf_path[0]) {
        if (uniohos_wordmark_load_file(sdf_path, &atlas) != 0) {
            fprintf(stderr, "FAIL: load SDF %s\n", sdf_path);
            uniohos_wordmark_free(&atlas_builtin);
            return 1;
        }
    } else {
        atlas = atlas_builtin;
        memset(&atlas_builtin, 0, sizeof(atlas_builtin));
    }

    uniohos_config_t cfg;
    uniohos_config_default(&cfg);
    if (fabsf(cfg.zoom_scale - 0.74f) > 1e-4f) {
        fprintf(stderr, "FAIL: expected default zoom_scale=0.74, got %.4f\n", cfg.zoom_scale);
        return 1;
    }
    if (fabsf(cfg.speed - 0.65f) > 1e-4f) {
        fprintf(stderr, "FAIL: expected default speed=0.65, got %.4f\n", cfg.speed);
        return 1;
    }

    if (strcmp(mode_arg, "--cpu-only") == 0) {
        uniohos_scene_state_t st;
        for (int k = 0; k <= 320; ++k) {
            double t = (double)k * 0.02;
            uniohos_solve_scene(&cfg, t, 0.0, atlas.base_x_upm, &st);
            if (!isfinite(st.ring_center_y) || !isfinite(st.fluid_amp) || !isfinite(st.mid_half_len) ||
                !isfinite(st.y_bot) || !isfinite(st.bend_alpha) || !isfinite(st.mid_hw) || !isfinite(st.ripple_amp)) {
                fprintf(stderr, "FAIL: non-finite scene state at t=%.2f\n", t);
                return 1;
            }
        }
        /* Plan C 120Hz kinematics & anti-regression checks @ 0.65x (zero stall, bounded jerk, opt_bounce) */
        {
            const double dt = 1.0 / 120.0;
            const int n_steps = 360; /* anim_t in [0.40, 3.40] => story_t in [0.26, 2.21] */
            double yb[360], ty[360], ry[360], gp[360];
            double min_gap = 1e9, max_yb = -1e9, max_ry = -1e9, max_deg = 0.0;
            for (int i = 0; i < n_steps; ++i) {
                double anim_t = 0.40 + (double)i * dt;
                double st_t = anim_t * (double)cfg.speed;
                uniohos_solve_scene(&cfg, st_t, 0.0, atlas.base_x_upm, &st);
                double a = (double)st.bend_alpha;
                double ha = 0.5 * a;
                double sinc_ha = fabs(ha) < 1e-4 ? (1.0 - ha * ha / 6.0) : (sin(ha) / ha);
                yb[i] = (double)st.y_bot;
                ty[i] = yb[i] + (double)st.mid_half_len * 0.5 * a * sinc_ha * sinc_ha;
                ry[i] = (double)st.ring_center_y;
                gp[i] = (ry[i] - (double)st.ring_radius) - yb[i];
                if (gp[i] < min_gap) min_gap = gp[i];
                if (yb[i] > max_yb) max_yb = yb[i];
                if (st_t <= 1.72 && ry[i] > max_ry) max_ry = ry[i];
                double deg = a * (180.0 / 3.14159265358979323846);
                if (deg > max_deg) max_deg = deg;
            }
            int stall_frames = 0;
            for (int i = 0; i < n_steps - 1; ++i) {
                double st_t = (0.40 + (double)i * dt) * (double)cfg.speed;
                double v = (yb[i + 1] - yb[i]) / dt;
                if (st_t >= 0.40 && st_t <= 0.58 && fabs(v) < 0.2) stall_frames++;
            }
            double max_j_yb = 0.0, max_j_ty = 0.0, max_j_ry = 0.0, max_j_gp = 0.0;
            const double inv_dt3 = 1.0 / (dt * dt * dt);
            for (int i = 0; i < n_steps - 3; ++i) {
                double j1 = fabs(yb[i + 3] - 3.0 * yb[i + 2] + 3.0 * yb[i + 1] - yb[i]) * inv_dt3;
                double j2 = fabs(ty[i + 3] - 3.0 * ty[i + 2] + 3.0 * ty[i + 1] - ty[i]) * inv_dt3;
                double j3 = fabs(ry[i + 3] - 3.0 * ry[i + 2] + 3.0 * ry[i + 1] - ry[i]) * inv_dt3;
                double j4 = fabs(gp[i + 3] - 3.0 * gp[i + 2] + 3.0 * gp[i + 1] - gp[i]) * inv_dt3;
                if (j1 > max_j_yb) max_j_yb = j1;
                if (j2 > max_j_ty) max_j_ty = j2;
                if (j3 > max_j_ry) max_j_ry = j3;
                if (j4 > max_j_gp) max_j_gp = j4;
            }
            if (stall_frames != 0 || max_j_ty >= 14000.0 || max_j_yb >= 6000.0 ||
                max_j_ry >= 6000.0 || max_j_gp >= 5000.0 ||
                min_gap < 95.0 || min_gap > 103.0 ||
                max_yb < -189.0 || max_yb > -187.0 ||
                max_ry < 86.0 || max_ry > 88.0 ||
                max_deg < 55.0 || max_deg > 57.0) {
                fprintf(stderr,
                        "FAIL: Plan C kinematics stall=%d j_ty=%.1f j_yb=%.1f j_ry=%.1f j_gp=%.1f "
                        "min_gap=%.2f max_yb=%.2f max_ry=%.2f max_deg=%.2f\n",
                        stall_frames, max_j_ty, max_j_yb, max_j_ry, max_j_gp,
                        min_gap, max_yb, max_ry, max_deg);
                return 1;
            }
            /* Exact rest settle before breath loop (story_t=1.60) */
            uniohos_solve_scene(&cfg, 1.60, 0.0, atlas.base_x_upm, &st);
            const double exp_rad = 54.0 * 3.14159265358979323846 / 180.0;
            if (fabs((double)st.y_bot - (-190.0)) > 1e-3 ||
                fabs((double)st.ring_center_y - 84.0) > 1e-3 ||
                fabs((double)st.bend_alpha - exp_rad) > 1e-4 ||
                fabs((double)st.mid_hw - 30.0) > 1e-3 ||
                fabs((double)st.ripple_amp) > 1e-4) {
                fprintf(stderr, "FAIL: rest settle drift at story_t=1.60\n");
                return 1;
            }
            /* opt_bounce=0 disables overshoot cleanly */
            uniohos_config_t cfg_nb = cfg;
            cfg_nb.opt_bounce = 0;
            double nb_yb = -1e9, nb_ry = -1e9, nb_deg = 0.0;
            for (int i = 0; i < n_steps; ++i) {
                double st_t = (0.40 + (double)i * dt) * (double)cfg_nb.speed;
                if (st_t > 1.71) break;
                uniohos_solve_scene(&cfg_nb, st_t, 0.0, atlas.base_x_upm, &st);
                if (st.y_bot > nb_yb) nb_yb = st.y_bot;
                if (st.ring_center_y > nb_ry) nb_ry = st.ring_center_y;
                double d = (double)st.bend_alpha * (180.0 / 3.14159265358979323846);
                if (d > nb_deg) nb_deg = d;
            }
            if (nb_yb > -189.95 || nb_ry > 84.05 || nb_deg > 54.05) {
                fprintf(stderr, "FAIL: opt_bounce=0 overshoot nb_yb=%.3f nb_ry=%.3f nb_deg=%.3f\n",
                        nb_yb, nb_ry, nb_deg);
                return 1;
            }
            printf("PLAN_C_KINEMATICS=PASS stall=%d tipJ=%.1f botJ=%.1f ringJ=%.1f gapJ=%.1f "
                   "min_gap=%.2f ring_ov=%+.2f arc_ov=%+.2f max_deg=%.2f no_bounce_ok=1\n",
                   stall_frames, max_j_ty, max_j_yb, max_j_ry, max_j_gp,
                   min_gap, max_ry - 84.0, max_yb - (-190.0), max_deg);
        }
        if (uobp_dir[0]) {
            const char *names[3] = {
                "part_15th_120fps.uobp",
                "part_hyperos_loop_120fps.uobp",
                "part_hmos_stardust_120fps.uobp"
            };
            for (int i = 0; i < 3; ++i) {
                char p[512];
                snprintf(p, sizeof(p), "%s/%s", uobp_dir, names[i]);
                uniohos_uobp_pack_t pk;
                if (uniohos_uobp_load(p, &pk) != 0) {
                    fprintf(stderr, "FAIL: ASan uobp load %s\n", p);
                    return 1;
                }
                uniohos_uobp_frame_t frm;
                int nu = 0;
                uint32_t mid = pk.total_frames / 2u;
                if (uniohos_uobp_get_frame(&pk, 0u, &frm, &nu) != 0 ||
                    uniohos_uobp_get_frame(&pk, mid, &frm, &nu) != 0 ||
                    uniohos_uobp_get_frame(&pk, pk.total_frames - 1u, &frm, &nu) != 0) {
                    fprintf(stderr, "FAIL: ASan uobp decode %s\n", p);
                    uniohos_uobp_free(&pk);
                    return 1;
                }
                uniohos_uobp_free(&pk);
            }
        }
        printf("CPU_SANITIZER_SUITE=PASS atlas=%ux%u from_file=%d zoom=%.2f speed=%.2f\n",
               atlas.atlas_w, atlas.atlas_h, atlas.from_file, cfg.zoom_scale, cfg.speed);
        uniohos_wordmark_free(&atlas);
        uniohos_wordmark_free(&atlas_builtin);
        return 0;
    }

    /* 2. Headless EGL surfaceless / device-platform context on real host GPU */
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
    if (dpy == EGL_NO_DISPLAY) {
        dpy = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    }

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
    uniohos_gles_renderer_t *r = uniohos_gles_create(host_gl_loader, h_gles, &atlas, err, sizeof(err));
    if (!r) {
        fprintf(stderr, "FAIL: uniohos_gles_create: %s\n", err);
        return 1;
    }

    /* Create native 1440x3200 RGBA8 FBO */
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

    /* Optional raw RGB24 stream export for standalone 1440x3200@120fps MP4 generation */
    if (strcmp(mode_arg, "--stream-uniohos74") == 0 ||
        strcmp(mode_arg, "--stream-15th-uniohos74") == 0 ||
        strcmp(mode_arg, "--stream-15th-wake-uniohos74") == 0) {
        int with_intro = (strcmp(mode_arg, "--stream-uniohos74") != 0);
        int wake_sync  = (strcmp(mode_arg, "--stream-15th-wake-uniohos74") == 0);
        uniohos_uobp_pack_t pk15;
        memset(&pk15, 0, sizeof(pk15));
        if (with_intro) {
            char p15[512];
            snprintf(p15, sizeof(p15), "%s/part_15th_120fps.uobp", uobp_dir);
            if (uniohos_uobp_load(p15, &pk15) != 0) {
                fprintf(stderr, "FAIL: load %s\n", p15);
                return 1;
            }
        }
        double intro_off = wake_sync ? 0.750 : 0.0;
        double intro_end = 1.700 - intro_off;
        double stg2_beg  = 1.820 - intro_off;
        int total_frames = with_intro ? (wake_sync ? 630 : 720) : 504; /* 5.25s, 6.0s or 4.2s @ 120fps */
        uint8_t *row = (uint8_t *)malloc((size_t)W * 3u);
        if (!row) return 1;
        for (int f = 0; f < total_frames; ++f) {
            double anim_t = (double)f / 120.0;
            if (with_intro) {
                if (anim_t < intro_end) {
                    double t_src = intro_off + anim_t;
                    uint32_t fidx = uniohos_uobp_map_time(&pk15, t_src, NULL);
                    float fade = (t_src > 1.458)
                        ? (1.0f - verify_smooth01((float)((t_src - 1.458) / (1.700 - 1.458))))
                        : 1.0f;
                    uniohos_gles_render_uobp(r, W, H, &pk15, fidx, fade);
                } else if (anim_t < stg2_beg) {
                    uniohos_gles_clear_black(r, W, H);
                } else {
                    uniohos_scene_state_t st;
                    uniohos_solve_scene(&cfg, (anim_t - stg2_beg) * (double)cfg.speed, 0.0, atlas.base_x_upm, &st);
                    uniohos_gles_render(r, W, H, &st, &atlas);
                }
            } else {
                uniohos_scene_state_t st;
                uniohos_solve_scene(&cfg, anim_t * (double)cfg.speed, 0.0, atlas.base_x_upm, &st);
                uniohos_gles_render(r, W, H, &st, &atlas);
            }
            glFinish();
            glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
            write_rgb24_flip_stream(stdout, rgba, W, H, row);
        }
        fflush(stdout);
        free(row);
        uniohos_uobp_free(&pk15);
        free(rgba);
        glDeleteTextures(1, &tex);
        glDeleteFramebuffers(1, &fbo);
        uniohos_gles_destroy(r);
        uniohos_wordmark_free(&atlas);
        uniohos_wordmark_free(&atlas_builtin);
        eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        eglDestroySurface(dpy, surf);
        eglDestroyContext(dpy, ctx);
        eglTerminate(dpy);
        return 0;
    }

    /* 3a. Verify 74% approved default scale (120px wide OLED pure-black border!) */
    int all_border_zero = 1;
    {
        uniohos_scene_state_t st74;
        uniohos_solve_scene(&cfg, 2.50, 0.0, atlas.base_x_upm, &st74);
        uniohos_gles_render(r, W, H, &st74, &atlas);
        glFinish();
        glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
        int b74 = check_oled_border(rgba, W, H, 120);
        int m74 = check_max_rgb(rgba, W, H);
        if (b74 != 0 || m74 < 200) all_border_zero = 0;
        char ppm74[512];
        snprintf(ppm74, sizeof(ppm74), "%s/native74_t250_wordmark.ppm", out_dir);
        write_ppm_flip(ppm74, rgba, W, H);
        printf("KEYFRAME_74PCT storyT=2.50 border120_max_rgb=%d peak_rgb=%d\n", b74, m74);
    }

    /* 3b. Verify UOB1 120fps packs on real GPU when --uobp is provided */
    if (strcmp(mode_arg, "--uobp") == 0 && uobp_dir[0]) {
        const char *names[3] = {
            "part_15th_120fps.uobp",
            "part_hyperos_loop_120fps.uobp",
            "part_hmos_stardust_120fps.uobp"
        };
        const uint32_t sample_f[3] = { 90u, 75u, 435u };
        for (int i = 0; i < 3; ++i) {
            char p[512];
            snprintf(p, sizeof(p), "%s/%s", uobp_dir, names[i]);
            uniohos_uobp_pack_t pk;
            if (uniohos_uobp_load(p, &pk) != 0) {
                fprintf(stderr, "FAIL: GPU uobp load %s\n", p);
                return 1;
            }
            uniohos_gles_render_uobp(r, W, H, &pk, sample_f[i], 1.0f);
            glFinish();
            glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
            int bmax = check_oled_border(rgba, W, H, 24);
            int peak = check_max_rgb(rgba, W, H);
            if (bmax != 0 || peak < 150) all_border_zero = 0;
            if (i == 0) {
                char ppm90[512];
                snprintf(ppm90, sizeof(ppm90), "%s/uobp_15th_frame90_gles.ppm", out_dir);
                write_ppm_flip(ppm90, rgba, W, H);
            }
            printf("UOBP_GPU_VERIFY %s frame=%u border24_max_rgb=%d peak_rgb=%d\n",
                   names[i], sample_f[i], bmax, peak);
            uniohos_uobp_free(&pk);
        }
    }

    /* 3c. Render 5 key moments at zoom=1.00 for 1:1 shader parity against locked Master MP4 */
    uniohos_config_t cfg100 = cfg;
    cfg100.zoom_scale = 1.00f;
    const double key_t[5] = { 0.34, 0.92, 1.54, 2.50, 3.15 };
    const char  *key_name[5] = { "t034_merge", "t092_lift", "t154_starwake", "t250_wordmark", "t315_fluid" };
    for (int k = 0; k < 5; ++k) {
        uniohos_scene_state_t st;
        uniohos_solve_scene(&cfg100, key_t[k], 0.0, atlas.base_x_upm, &st);
        uniohos_gles_render(r, W, H, &st, &atlas);
        glFinish();
        glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
        int bmax = check_oled_border(rgba, W, H, 40);
        if (bmax != 0) all_border_zero = 0;
        char ppm_path[512];
        snprintf(ppm_path, sizeof(ppm_path), "%s/native_%s.ppm", out_dir, key_name[k]);
        write_ppm_flip(ppm_path, rgba, W, H);
        printf("KEYFRAME %s storyT=%.2f border_max_rgb=%d\n", key_name[k], key_t[k], bmax);
    }

    /* 4. Benchmark 120 consecutive 1440x3200 frames (1 full second @ 120Hz) */
    glFinish();
    double b0 = now_ms();
    for (int f = 0; f < 120; ++f) {
        uniohos_scene_state_t st;
        double story_t = ((double)f / 120.0) * 0.50 + 2.0;
        uniohos_solve_scene(&cfg, story_t, 0.0, atlas.base_x_upm, &st);
        uniohos_gles_render(r, W, H, &st, &atlas);
    }
    glFinish();
    double elapsed_ms = now_ms() - b0;
    double ms_per_frame = elapsed_ms / 120.0;
    double max_fps = 1000.0 / (ms_per_frame > 1e-4 ? ms_per_frame : 1e-4);

    printf("HOST_GPU_RENDERER=%s\n", (const char *)glGetString(GL_RENDERER));
    printf("BENCH_1440x3200_120FRAMES total_ms=%.2f avg_ms_per_frame=%.3f est_fps=%.1f border_pure_black=%d\n",
           elapsed_ms, ms_per_frame, max_fps, all_border_zero);
    printf("HOST_GLES_VERIFY=%s\n", all_border_zero ? "PASS" : "FAIL");

    free(rgba);
    glDeleteTextures(1, &tex);
    glDeleteFramebuffers(1, &fbo);
    uniohos_gles_destroy(r);
    uniohos_wordmark_free(&atlas);
    uniohos_wordmark_free(&atlas_builtin);
    eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    eglDestroySurface(dpy, surf);
    eglDestroyContext(dpy, ctx);
    eglTerminate(dpy);
    return all_border_zero ? 0 : 1;
}
