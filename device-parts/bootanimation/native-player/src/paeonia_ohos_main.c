/* SPDX-License-Identifier: Apache-2.0
 * paeonia_ohos_main.c - Independent Option-C Native 120Hz GPU Bootanimation (paeonia-bootanim).
 *
 * Design contract:
 *   - Pure C11 with DT_NEEDED = [libc.so] ONLY; zero hard link to C++ / GL / audio system libs.
 *   - Built-in zero-.uobp real-time 'paeonia' theme (default) plus true 1:1 lossless UOB1
 *     playback for optional 'hmos-ring', 'hmos-stardust' (alias 'hmos'), and 'hyperos'.
 *   - Safe 10-bit (RGBA_1010102 = 34) + Display-P3 runtime negotiation with automatic fallback
 *     to 10bit-srgb and 8bit-srgb (RGBA_8888 = 12) + IGN dithering.
 *   - Non-blocking RIFF/WAVE PCM16 boot sound via dlopen("libohaudio.z.so") (zero DT_NEEDED).
 *   - Per owner directive, exits cleanly with /dev/kmsg error log on fatal
 *     initialization failure (zero legacy binary fallback).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "paeonia_audio.h"
#include "paeonia_colorspace.h"
#include "paeonia_kinematics.h"
#include "paeonia_renderer_gles.h"
#include "paeonia_uobp.h"

/* ---------- Minimal EGL 1.4/1.5 C Types & Constants (Zero Header Dependency) ---------- */
typedef int32_t  EGLint;
typedef uint32_t EGLBoolean;
typedef uint32_t EGLenum;
typedef void    *EGLDisplay;
typedef void    *EGLConfig;
typedef void    *EGLSurface;
typedef void    *EGLContext;
typedef void    *EGLNativeDisplayType;
typedef void    *EGLNativeWindowType;

#define EGL_FALSE                  0u
#define EGL_TRUE                   1u
#define EGL_DEFAULT_DISPLAY        ((EGLNativeDisplayType)0)
#define EGL_NO_DISPLAY             ((EGLDisplay)0)
#define EGL_NO_SURFACE             ((EGLSurface)0)
#define EGL_NO_CONTEXT             ((EGLContext)0)
#define EGL_SURFACE_TYPE           0x3033
#define EGL_WINDOW_BIT             0x0004
#define EGL_RENDERABLE_TYPE        0x3040
#define EGL_OPENGL_ES3_BIT         0x0040
#define EGL_RED_SIZE               0x3024
#define EGL_GREEN_SIZE             0x3023
#define EGL_BLUE_SIZE              0x3022
#define EGL_ALPHA_SIZE             0x3021
#define EGL_NONE                   0x3038
#define EGL_EXTENSIONS             0x3055
#define EGL_CONTEXT_CLIENT_VERSION 0x3098
#define EGL_OPENGL_ES_API          0x30A0

/* ---------- Exact Disassembly-Verified OHOS ABI Structs ---------- */
typedef struct {
    void *ptr;
    void *ctrl;
} rs_shared_ptr_t;

typedef struct {
    void *ptr;
} ohos_sptr_t;

typedef struct {
    uint8_t  surface_node_name_sso[24];
    void    *additional_data;
    uint8_t  is_texture_export_node;
    uint8_t  pad_21[7];
    uint64_t surface_id;
    uint8_t  is_sync;
    uint8_t  pad_31[7];
    uint64_t reserved_38;
    uint64_t reserved_40;
    uint8_t  flag_48;
    uint8_t  pad_49[7];
    uint64_t reserved_50;
} rs_surface_node_config_t;

typedef struct {
    uint64_t screen_id;
    uint8_t  is_mirrored;
    uint8_t  pad_09[7];
    uint64_t mirror_node_id;
    uint8_t  is_sync;
    uint8_t  pad_19[3];
    uint32_t mirror_source_rotation;
    uint64_t reserved_20;
} rs_display_node_config_t;

_Static_assert(sizeof(rs_shared_ptr_t) == 16u, "shared_ptr must be 16B");
_Static_assert(sizeof(ohos_sptr_t) == 8u, "sptr must be 8B");
_Static_assert(sizeof(rs_display_node_config_t) == 40u, "RSDisplayNodeConfig must be 40B");
_Static_assert(offsetof(rs_display_node_config_t, mirror_source_rotation) == 0x1cu, "mirror_source_rotation @ +0x1c");
_Static_assert(sizeof(rs_surface_node_config_t) == 88u, "RSSurfaceNodeConfig must be 88B");
_Static_assert(offsetof(rs_surface_node_config_t, is_sync) == 0x30u, "is_sync @ +0x30");
_Static_assert(offsetof(rs_surface_node_config_t, flag_48) == 0x48u, "flag_48 @ +0x48");

typedef struct {
    _Alignas(16) uint8_t storage[128];
} rs_screen_mode_box_t;

#define OH_USAGE_HW_RENDER  (1ull << 1)
#define OH_USAGE_HW_TEXTURE (1ull << 2)
#define OH_USAGE_MEM_DMA    (1ull << 3)
#define INVALID_SCREEN_ID   (~(uint64_t)0ull)

#if defined(__aarch64__)
static volatile sig_atomic_t g_stop_req = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop_req = 1;
}

static void log_msg(const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    fprintf(stderr, "[paeonia-bootanim] %s\n", buf);
    fflush(stderr);
    int kfd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (kfd >= 0) {
        char kbuf[560];
        int kn = snprintf(kbuf, sizeof(kbuf), "<6>paeonia-bootanim: %s\n", buf);
        if (kn > 0) {
            ssize_t wr = write(kfd, kbuf, (size_t)kn);
            (void)wr;
        }
        close(kfd);
    }
}

static double mono_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void sleep_ms(int ms)
{
    if (ms <= 0) return;
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        if (g_stop_req) break;
    }
}

/* ---------- In-Process GameServicePlugin Zero-Block Fast-Path ---------- */
typedef void *(*musl_dlopen_impl_fn)(const char *file, int mode,
                                     const char *ns_name,
                                     const void *caller_addr,
                                     const void *extinfo);

static int is_gameservice_graphic_plugin(const char *file)
{
    if (!file) return 0;
    if (strcmp(file, "libgameservice_graphic_plugin.z.so") == 0) return 1;
    const char *slash = strrchr(file, '/');
    return (slash != NULL && strcmp(slash + 1, "libgameservice_graphic_plugin.z.so") == 0);
}

__attribute__((visibility("default"), noinline, used))
void *dlopen(const char *file, int mode)
{
    const void *caller = __builtin_extract_return_addr(__builtin_return_address(0));
    if (is_gameservice_graphic_plugin(file)) {
        static volatile int s_bypass_logged = 0;
        if (__atomic_exchange_n(&s_bypass_logged, 1, __ATOMIC_RELAXED) == 0) {
            log_msg("bypassed %s (zero-block IGameServicePlugin fast-path)", file);
        }
        return NULL;
    }
    static musl_dlopen_impl_fn s_real_impl = NULL;
    musl_dlopen_impl_fn fn = __atomic_load_n(&s_real_impl, __ATOMIC_ACQUIRE);
    if (!fn) {
        void *p = dlsym((void *)(intptr_t)-1, "dlopen_impl");
        if (!p) p = dlsym(RTLD_DEFAULT, "dlopen_impl");
        if (p) {
            memcpy(&fn, &p, sizeof(p));
            __atomic_store_n(&s_real_impl, fn, __ATOMIC_RELEASE);
        }
    }
    return fn ? fn(file, mode, NULL, caller, NULL) : NULL;
}
#endif /* __aarch64__ */

static void make_libcxx_sso(uint8_t out[24], const char *s)
{
    memset(out, 0, 24u);
    size_t n = strlen(s);
    if (n > 22u) n = 22u;
    out[0] = (uint8_t)(n << 1);
    memcpy(out + 1, s, n);
    out[1 + n] = '\0';
}

#if defined(__aarch64__)
static inline void aarch64_call_x8_1(void *fn, void *x8_out, void *a0)
{
    register void *r8 __asm__("x8") = x8_out;
    register void *r0 __asm__("x0") = a0;
    register void *r16 __asm__("x16") = fn;
    __asm__ volatile(
        "blr x16"
        : "+r"(r0), "+r"(r8), "+r"(r16)
        :
        : "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x17", "x30",
          "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "cc", "memory"
    );
}

static inline void aarch64_call_x8_2(void *fn, void *x8_out, void *a0, uint64_t a1)
{
    register void    *r8  __asm__("x8")  = x8_out;
    register void    *r0  __asm__("x0")  = a0;
    register uint64_t r1  __asm__("x1")  = a1;
    register void    *r16 __asm__("x16") = fn;
    __asm__ volatile(
        "blr x16"
        : "+r"(r0), "+r"(r1), "+r"(r8), "+r"(r16)
        :
        : "x2", "x3", "x4", "x5", "x6", "x7",
          "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x17", "x30",
          "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "cc", "memory"
    );
}

static inline void aarch64_call_x8_create_surface_node(void *fn,
                                                       void *x8_out,
                                                       const void *cfg_ptr,
                                                       uint32_t node_type,
                                                       uint32_t is_window,
                                                       uint32_t is_tex_export,
                                                       void *ui_ctx_ptr)
{
    register void       *r8  __asm__("x8")  = x8_out;
    register const void *r0  __asm__("x0")  = cfg_ptr;
    register uint64_t    r1  __asm__("x1")  = (uint64_t)node_type;
    register uint64_t    r2  __asm__("x2")  = (uint64_t)is_window;
    register uint64_t    r3  __asm__("x3")  = (uint64_t)is_tex_export;
    register void       *r4  __asm__("x4")  = ui_ctx_ptr;
    register void       *r16 __asm__("x16") = fn;
    __asm__ volatile(
        "blr x16"
        : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3), "+r"(r4), "+r"(r8), "+r"(r16)
        :
        : "x5", "x6", "x7",
          "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x17", "x30",
          "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "cc", "memory"
    );
}

static inline void rs_shared_ptr_addref(rs_shared_ptr_t sp)
{
    if (sp.ctrl) {
        int64_t *cnt = (int64_t *)((char *)sp.ctrl + 8);
        __atomic_fetch_add(cnt, 1, __ATOMIC_RELAXED);
    }
}

/* ---------- Dynamic Symbol Tables ---------- */
typedef struct {
    void *h_beget;
    void *h_rs_client;
    void *h_rs_base;
    void *h_surface;
    void *h_dm_lite;
    void *h_egl;
    void *h_gles;

    int (*GetParameter)(const char *key, const char *def, char *value, uint32_t len);
    int (*SetParameter)(const char *key, const char *value);

    void    *(*RSInterfaces_GetInstance)(void);
    uint64_t (*RSInterfaces_GetDefaultScreenId)(void *self);
    void    *RSInterfaces_GetScreenActiveMode_raw;
    int32_t  (*RSScreenModeInfo_GetScreenWidth)(const void *self);
    int32_t  (*RSScreenModeInfo_GetScreenHeight)(const void *self);
    uint32_t (*RSScreenModeInfo_GetScreenRefreshRate)(const void *self);

    void    *RSUIDirector_Create_raw;
    void    *RSUIDirector_GetRSUIContext_raw;
    void     (*RSUIDirector_SendMessages)(void *self);

    void    *RSDisplayNode_Create_raw;
    void     (*RSDisplayNode_SetBootAnimation)(void *self, uint8_t val);
    void     (*RSNode_RemoveFromTree)(void *self);

    void    *RSSurfaceNode_Create_raw;
    void    *RSSurfaceNode_GetSurface_raw;
    void     (*RSSurfaceNode_SetBootAnimation)(void *self, uint8_t val);
    void     (*RSSurfaceNode_AttachToDisplay)(void *self, uint64_t screen_id);
    void     (*RSSurfaceNode_DetachToDisplay)(void *self, uint64_t screen_id);
    void     (*RSNode_SetBounds)(void *self, float x, float y, float w, float h);
    void     (*RSNode_SetFrame)(void *self, float x, float y, float w, float h);
    void     (*RSNode_SetPositionZ)(void *self, float z);
    void     (*RSNode_SetBackgroundColor)(void *self, uint32_t argb);
    void     (*RSNode_SetFrameGravity)(void *self, int32_t gravity);

    void    *(*CreateNativeWindowFromSurface)(void *p_surface);
    void     (*DestoryNativeWindow)(void *nw);
    int32_t  (*NativeWindowHandleOpt)(void *nw, int code, ...);
    int32_t  (*OH_NativeWindow_SetColorSpace)(void *nw, int32_t colorSpace);

    void    *(*DisplayManagerLite_GetInstance)(void);
    void     (*DisplayManagerLite_NotifyBootAnimationFinished)(void *self);

    EGLDisplay  (*eglGetDisplay)(EGLNativeDisplayType dpy);
    EGLBoolean  (*eglInitialize)(EGLDisplay dpy, EGLint *major, EGLint *minor);
    EGLBoolean  (*eglBindAPI)(EGLenum api);
    EGLBoolean  (*eglChooseConfig)(EGLDisplay dpy, const EGLint *attribs,
                                   EGLConfig *configs, EGLint cfg_size, EGLint *num_cfg);
    EGLBoolean  (*eglGetConfigAttrib)(EGLDisplay dpy, EGLConfig cfg, EGLint attr, EGLint *val);
    const char *(*eglQueryString)(EGLDisplay dpy, EGLint name);
    EGLSurface  (*eglCreateWindowSurface)(EGLDisplay dpy, EGLConfig cfg,
                                          EGLNativeWindowType win, const EGLint *attribs);
    EGLContext  (*eglCreateContext)(EGLDisplay dpy, EGLConfig cfg,
                                    EGLContext share, const EGLint *attribs);
    EGLBoolean  (*eglMakeCurrent)(EGLDisplay dpy, EGLSurface draw,
                                  EGLSurface read, EGLContext ctx);
    EGLBoolean  (*eglSwapInterval)(EGLDisplay dpy, EGLint interval);
    EGLBoolean  (*eglSwapBuffers)(EGLDisplay dpy, EGLSurface surface);
    EGLBoolean  (*eglDestroySurface)(EGLDisplay dpy, EGLSurface surface);
    EGLBoolean  (*eglDestroyContext)(EGLDisplay dpy, EGLContext ctx);
    EGLBoolean  (*eglTerminate)(EGLDisplay dpy);
    void       *(*eglGetProcAddress)(const char *procname);
} ohos_rt_t;

static void *try_dlopen_any(const char *const *names, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        void *h = dlopen(names[i], RTLD_NOW | RTLD_GLOBAL);
        if (h) return h;
    }
    return NULL;
}

static int resolve_ohos_runtime(ohos_rt_t *rt, char *err_buf, size_t err_cap)
{
    memset(rt, 0, sizeof(*rt));

    static const char *const k_beget[] = { "libbegetutil.z.so", "/system/lib64/chipset-pub-sdk/libbegetutil.z.so" };
    static const char *const k_rsc[]   = { "librender_service_client.z.so", "/system/lib64/librender_service_client.z.so" };
    static const char *const k_rsb[]   = { "librender_service_base.z.so", "/system/lib64/librender_service_base.z.so" };
    static const char *const k_surf[]  = { "libsurface.z.so", "/system/lib64/platformsdk/libsurface.z.so", "libnative_window.so", "/system/lib64/chipset-pub-sdk/libsurface.z.so" };
    static const char *const k_dml[]   = { "libdm_lite.z.so", "/system/lib64/libdm_lite.z.so", "/system/lib64/platformsdk/libdm_lite.z.so" };
    static const char *const k_egl[]   = { "libEGL.so", "/system/lib64/platformsdk/libEGL.so", "/system/lib64/libEGL.so" };
    static const char *const k_gles[]  = { "libGLESv3.so", "/system/lib64/platformsdk/libGLESv3.so", "/system/lib64/libGLESv3.so" };

    rt->h_beget     = try_dlopen_any(k_beget, 2);
    rt->h_rs_client = try_dlopen_any(k_rsc, 2);
    rt->h_rs_base   = try_dlopen_any(k_rsb, 2);
    rt->h_surface   = try_dlopen_any(k_surf, 4);
    rt->h_dm_lite   = try_dlopen_any(k_dml, 3);
    rt->h_egl       = try_dlopen_any(k_egl, 3);
    rt->h_gles      = try_dlopen_any(k_gles, 3);

    if (!rt->h_rs_client || !rt->h_surface || !rt->h_egl || !rt->h_gles) {
        snprintf(err_buf, err_cap, "dlopen fail rsc=%p surf=%p egl=%p gles=%p",
                 rt->h_rs_client, rt->h_surface, rt->h_egl, rt->h_gles);
        return -1;
    }

#define REQ_SYM(h, field, sym) do { \
    void *p_ = dlsym((h), (sym)); \
    if (!p_) p_ = dlsym(RTLD_DEFAULT, (sym)); \
    if (!p_) { \
        snprintf(err_buf, err_cap, "missing sym: %s", (sym)); \
        return -1; \
    } \
    memcpy(&rt->field, &p_, sizeof(p_)); \
} while (0)

#define OPT_SYM(h, field, sym) do { \
    void *p_ = (h) ? dlsym((h), (sym)) : NULL; \
    if (!p_) p_ = dlsym(RTLD_DEFAULT, (sym)); \
    if (p_) memcpy(&rt->field, &p_, sizeof(p_)); \
} while (0)

    OPT_SYM(rt->h_beget, GetParameter, "GetParameter");
    OPT_SYM(rt->h_beget, SetParameter, "SetParameter");

    REQ_SYM(rt->h_rs_client, RSInterfaces_GetInstance,
            "_ZN4OHOS5Rosen12RSInterfaces11GetInstanceEv");
    REQ_SYM(rt->h_rs_client, RSInterfaces_GetDefaultScreenId,
            "_ZN4OHOS5Rosen12RSInterfaces18GetDefaultScreenIdEv");
    OPT_SYM(rt->h_rs_client, RSInterfaces_GetScreenActiveMode_raw,
            "_ZN4OHOS5Rosen12RSInterfaces19GetScreenActiveModeEm");
    OPT_SYM(rt->h_rs_base, RSScreenModeInfo_GetScreenWidth,
            "_ZNK4OHOS5Rosen16RSScreenModeInfo14GetScreenWidthEv");
    OPT_SYM(rt->h_rs_base, RSScreenModeInfo_GetScreenHeight,
            "_ZNK4OHOS5Rosen16RSScreenModeInfo15GetScreenHeightEv");
    OPT_SYM(rt->h_rs_base, RSScreenModeInfo_GetScreenRefreshRate,
            "_ZNK4OHOS5Rosen16RSScreenModeInfo20GetScreenRefreshRateEv");

    REQ_SYM(rt->h_rs_client, RSUIDirector_Create_raw,
            "_ZN4OHOS5Rosen12RSUIDirector6CreateENS_4sptrINS_13IRemoteObjectEEENSt3__h10shared_ptrINS0_11RSUIContextEEE");
    REQ_SYM(rt->h_rs_client, RSUIDirector_GetRSUIContext_raw,
            "_ZNK4OHOS5Rosen12RSUIDirector14GetRSUIContextEv");
    REQ_SYM(rt->h_rs_client, RSUIDirector_SendMessages,
            "_ZN4OHOS5Rosen12RSUIDirector12SendMessagesEv");

    REQ_SYM(rt->h_rs_client, RSDisplayNode_Create_raw,
            "_ZN4OHOS5Rosen13RSDisplayNode6CreateERKNS0_19RSDisplayNodeConfigENSt3__h10shared_ptrINS0_11RSUIContextEEE");
    REQ_SYM(rt->h_rs_client, RSDisplayNode_SetBootAnimation,
            "_ZN4OHOS5Rosen13RSDisplayNode16SetBootAnimationEb");
    OPT_SYM(rt->h_rs_client, RSNode_RemoveFromTree,
            "_ZN4OHOS5Rosen6RSNode14RemoveFromTreeEv");

    REQ_SYM(rt->h_rs_client, RSSurfaceNode_Create_raw,
            "_ZN4OHOS5Rosen13RSSurfaceNode6CreateERKNS0_19RSSurfaceNodeConfigENS0_17RSSurfaceNodeTypeEbbNSt3__h10shared_ptrINS0_11RSUIContextEEE");
    REQ_SYM(rt->h_rs_client, RSSurfaceNode_GetSurface_raw,
            "_ZNK4OHOS5Rosen13RSSurfaceNode10GetSurfaceEv");
    REQ_SYM(rt->h_rs_client, RSSurfaceNode_SetBootAnimation,
            "_ZN4OHOS5Rosen13RSSurfaceNode16SetBootAnimationEb");
    REQ_SYM(rt->h_rs_client, RSSurfaceNode_AttachToDisplay,
            "_ZN4OHOS5Rosen13RSSurfaceNode15AttachToDisplayEm");
    OPT_SYM(rt->h_rs_client, RSSurfaceNode_DetachToDisplay,
            "_ZN4OHOS5Rosen13RSSurfaceNode15DetachToDisplayEm");
    REQ_SYM(rt->h_rs_client, RSNode_SetBounds,
            "_ZN4OHOS5Rosen6RSNode9SetBoundsEffff");
    REQ_SYM(rt->h_rs_client, RSNode_SetFrame,
            "_ZN4OHOS5Rosen6RSNode8SetFrameEffff");
    REQ_SYM(rt->h_rs_client, RSNode_SetPositionZ,
            "_ZN4OHOS5Rosen6RSNode12SetPositionZEf");
    REQ_SYM(rt->h_rs_client, RSNode_SetBackgroundColor,
            "_ZN4OHOS5Rosen6RSNode18SetBackgroundColorEj");
    REQ_SYM(rt->h_rs_client, RSNode_SetFrameGravity,
            "_ZN4OHOS5Rosen6RSNode15SetFrameGravityENS0_7GravityE");

    REQ_SYM(rt->h_surface, CreateNativeWindowFromSurface, "CreateNativeWindowFromSurface");
    OPT_SYM(rt->h_surface, DestoryNativeWindow, "DestoryNativeWindow");
    OPT_SYM(rt->h_surface, NativeWindowHandleOpt, "NativeWindowHandleOpt");
    if (!rt->NativeWindowHandleOpt) {
        OPT_SYM(rt->h_surface, NativeWindowHandleOpt, "OH_NativeWindow_NativeWindowHandleOpt");
    }
    OPT_SYM(rt->h_surface, OH_NativeWindow_SetColorSpace, "OH_NativeWindow_SetColorSpace");

    OPT_SYM(rt->h_dm_lite, DisplayManagerLite_GetInstance,
            "_ZN4OHOS5Rosen18DisplayManagerLite11GetInstanceEv");
    OPT_SYM(rt->h_dm_lite, DisplayManagerLite_NotifyBootAnimationFinished,
            "_ZN4OHOS5Rosen18DisplayManagerLite27NotifyBootAnimationFinishedEv");

    REQ_SYM(rt->h_egl, eglGetDisplay,          "eglGetDisplay");
    REQ_SYM(rt->h_egl, eglInitialize,          "eglInitialize");
    OPT_SYM(rt->h_egl, eglBindAPI,             "eglBindAPI");
    REQ_SYM(rt->h_egl, eglChooseConfig,        "eglChooseConfig");
    OPT_SYM(rt->h_egl, eglGetConfigAttrib,     "eglGetConfigAttrib");
    OPT_SYM(rt->h_egl, eglQueryString,         "eglQueryString");
    REQ_SYM(rt->h_egl, eglCreateWindowSurface, "eglCreateWindowSurface");
    REQ_SYM(rt->h_egl, eglCreateContext,       "eglCreateContext");
    REQ_SYM(rt->h_egl, eglMakeCurrent,         "eglMakeCurrent");
    OPT_SYM(rt->h_egl, eglSwapInterval,        "eglSwapInterval");
    REQ_SYM(rt->h_egl, eglSwapBuffers,         "eglSwapBuffers");
    OPT_SYM(rt->h_egl, eglDestroySurface,      "eglDestroySurface");
    OPT_SYM(rt->h_egl, eglDestroyContext,      "eglDestroyContext");
    OPT_SYM(rt->h_egl, eglTerminate,           "eglTerminate");
    OPT_SYM(rt->h_egl, eglGetProcAddress,      "eglGetProcAddress");

#undef REQ_SYM
#undef OPT_SYM
    return 0;
}

static void *ohos_gl_loader(const char *name, void *user)
{
    ohos_rt_t *rt = (ohos_rt_t *)user;
    void *p = rt->h_gles ? dlsym(rt->h_gles, name) : NULL;
    if (!p && rt->eglGetProcAddress) p = rt->eglGetProcAddress(name);
    if (!p) p = dlsym(RTLD_DEFAULT, name);
    return p;
}

static int param_is_true(const ohos_rt_t *rt, const char *key)
{
    if (!rt->GetParameter) return 0;
    char val[64];
    memset(val, 0, sizeof(val));
    int rc = rt->GetParameter(key, "false", val, (uint32_t)sizeof(val));
    if (rc < 0) return 0;
    return (strcmp(val, "true") == 0 || strcmp(val, "1") == 0);
}

static int param_is_false_explicit(const ohos_rt_t *rt, const char *key)
{
    if (!rt->GetParameter) return 0;
    char val[64];
    memset(val, 0, sizeof(val));
    int rc = rt->GetParameter(key, "", val, (uint32_t)sizeof(val));
    if (rc <= 0) return 0;
    return (strcmp(val, "0") == 0 || strcmp(val, "false") == 0);
}

static void param_set_str(const ohos_rt_t *rt, const char *key, const char *val)
{
    if (rt->SetParameter) {
        (void)rt->SetParameter(key, val);
    }
}

/* Safe 3-tier EGL 10-bit/Display-P3 runtime negotiation (Mode 2 -> Mode 1 -> Mode 0) */
static int negotiate_and_create_egl(const ohos_rt_t *rt,
                                    void *nw,
                                    EGLDisplay dpy,
                                    int allow_10bit,
                                    EGLConfig *out_cfg,
                                    EGLSurface *out_surf,
                                    EGLContext *out_ctx,
                                    paeonia_cs_decision_t *out_dec)
{
    static const EGLint ctx_attribs[] = { EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE };
    static const EGLint cfg10_attribs[] = {
        EGL_SURFACE_TYPE,    EGL_WINDOW_BIT,
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
        EGL_RED_SIZE,        10,
        EGL_GREEN_SIZE,      10,
        EGL_BLUE_SIZE,       10,
        EGL_ALPHA_SIZE,      2,
        EGL_NONE
    };
    static const EGLint cfg8_attribs[] = {
        EGL_SURFACE_TYPE,    EGL_WINDOW_BIT,
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
        EGL_RED_SIZE,        8,
        EGL_GREEN_SIZE,      8,
        EGL_BLUE_SIZE,       8,
        EGL_ALPHA_SIZE,      8,
        EGL_NONE
    };

    paeonia_cs_probe_t probe;
    memset(&probe, 0, sizeof(probe));
    probe.allow_10bit = allow_10bit;

    const char *exts = rt->eglQueryString ? rt->eglQueryString(dpy, EGL_EXTENSIONS) : NULL;
    probe.has_egl_p3_passthrough = paeonia_has_egl_ext(exts, "EGL_EXT_gl_colorspace_display_p3_passthrough");
    probe.has_egl_p3             = paeonia_has_egl_ext(exts, "EGL_EXT_gl_colorspace_display_p3");

    EGLConfig cfg10 = NULL;
    EGLSurface surf = EGL_NO_SURFACE;
    EGLContext ctx = EGL_NO_CONTEXT;

    if (allow_10bit) {
        /* Batch-query up to 32 configs and pick the first fixed-point RGBA1010102 config,
         * avoiding RGBA16F (EGL_COLOR_COMPONENT_TYPE_FLOAT_EXT = 0x333B) sorted at slot 0. */
        EGLConfig cfgs10[32];
        EGLint ncfg = 0;
        if (rt->eglChooseConfig(dpy, cfg10_attribs, cfgs10, 32, &ncfg) && ncfg >= 1) {
            probe.egl_choose_10bit_ok = 1;
            if (rt->eglGetConfigAttrib) {
                for (EGLint ci = 0; ci < ncfg; ++ci) {
                    if (!cfgs10[ci]) continue;
                    EGLint rs = 0, gs = 0, bs = 0, as = 0, ctype = 0x333A;
                    rt->eglGetConfigAttrib(dpy, cfgs10[ci], EGL_RED_SIZE, &rs);
                    rt->eglGetConfigAttrib(dpy, cfgs10[ci], EGL_GREEN_SIZE, &gs);
                    rt->eglGetConfigAttrib(dpy, cfgs10[ci], EGL_BLUE_SIZE, &bs);
                    rt->eglGetConfigAttrib(dpy, cfgs10[ci], EGL_ALPHA_SIZE, &as);
                    if (rs != 10 || gs != 10 || bs != 10 || as < 2) continue;
                    /* Reject float configs (0x333B) when EGL_EXT_pixel_format_float is exposed */
                    if (rt->eglGetConfigAttrib(dpy, cfgs10[ci], 0x3339, &ctype) && ctype == 0x333B) {
                        continue;
                    }
                    cfg10 = cfgs10[ci];
                    probe.egl_config_verified_1010102 = 1;
                    break;
                }
            }
        }
        if (probe.egl_choose_10bit_ok && probe.egl_config_verified_1010102) {
            int fmt_rc = rt->NativeWindowHandleOpt
                ? rt->NativeWindowHandleOpt(nw, PAEONIA_NW_OP_SET_FORMAT, PAEONIA_FMT_RGBA_1010102)
                : -1;
            probe.nw_set_fmt_10bit_ok = (fmt_rc == 0);
        }

        /* Attempt Mode 2: 10bit + Display-P3 PASSTHROUGH ONLY (0x3490, OH_CS=26).
         * Standard 0x3363 enables hardware sRGB OETF and would double-gamma GLSL output. */
        if (probe.nw_set_fmt_10bit_ok && probe.has_egl_p3_passthrough) {
            const int oh_cs = PAEONIA_OH_CS_DISPLAY_P3_SRGB;
            const EGLint egl_cs = PAEONIA_EGL_GL_COLORSPACE_DISPLAY_P3_PASSTHROUGH;
            int cs_ok = 0;
            if (rt->OH_NativeWindow_SetColorSpace) {
                cs_ok = (rt->OH_NativeWindow_SetColorSpace(nw, oh_cs) == 0);
                if (cs_ok && rt->NativeWindowHandleOpt) {
                    (void)rt->NativeWindowHandleOpt(nw, PAEONIA_NW_OP_SET_COLOR_GAMUT, PAEONIA_GAMUT_DISPLAY_P3);
                }
            } else if (rt->NativeWindowHandleOpt) {
                cs_ok = (rt->NativeWindowHandleOpt(nw, PAEONIA_NW_OP_SET_COLOR_GAMUT, PAEONIA_GAMUT_DISPLAY_P3) == 0);
            }
            probe.p3_colorspace_set_ok = cs_ok;
            if (cs_ok) {
                const EGLint s_att[] = { PAEONIA_EGL_GL_COLORSPACE_KHR, egl_cs, EGL_NONE };
                surf = rt->eglCreateWindowSurface(dpy, cfg10, (EGLNativeWindowType)nw, s_att);
                if (surf != EGL_NO_SURFACE) {
                    ctx = rt->eglCreateContext(dpy, cfg10, EGL_NO_CONTEXT, ctx_attribs);
                    if (ctx != EGL_NO_CONTEXT && rt->eglMakeCurrent(dpy, surf, surf, ctx)) {
                        probe.egl_surface_p3_ok = 1;
                        paeonia_negotiate_color_mode(&probe, out_dec);
                        *out_cfg = cfg10; *out_surf = surf; *out_ctx = ctx;
                        return 0;
                    }
                    if (ctx != EGL_NO_CONTEXT && rt->eglDestroyContext) rt->eglDestroyContext(dpy, ctx);
                    if (rt->eglDestroySurface) rt->eglDestroySurface(dpy, surf);
                    surf = EGL_NO_SURFACE; ctx = EGL_NO_CONTEXT;
                }
            }
        }

        /* Attempt Mode 1: 10bit + sRGB */
        if (probe.nw_set_fmt_10bit_ok) {
            if (rt->OH_NativeWindow_SetColorSpace) {
                (void)rt->OH_NativeWindow_SetColorSpace(nw, PAEONIA_OH_CS_SRGB_FULL);
            }
            if (rt->NativeWindowHandleOpt) {
                (void)rt->NativeWindowHandleOpt(nw, PAEONIA_NW_OP_SET_COLOR_GAMUT, PAEONIA_GAMUT_SRGB);
            }
            surf = rt->eglCreateWindowSurface(dpy, cfg10, (EGLNativeWindowType)nw, NULL);
            if (surf != EGL_NO_SURFACE) {
                ctx = rt->eglCreateContext(dpy, cfg10, EGL_NO_CONTEXT, ctx_attribs);
                if (ctx != EGL_NO_CONTEXT && rt->eglMakeCurrent(dpy, surf, surf, ctx)) {
                    probe.egl_surface_10bit_ok = 1;
                    paeonia_negotiate_color_mode(&probe, out_dec);
                    *out_cfg = cfg10; *out_surf = surf; *out_ctx = ctx;
                    return 0;
                }
                if (ctx != EGL_NO_CONTEXT && rt->eglDestroyContext) rt->eglDestroyContext(dpy, ctx);
                if (rt->eglDestroySurface) rt->eglDestroySurface(dpy, surf);
                surf = EGL_NO_SURFACE; ctx = EGL_NO_CONTEXT;
            }
        }
    }

    /* Mode 0: Safe 8-bit RGBA_8888 + sRGB automatic fallback */
    if (rt->NativeWindowHandleOpt) {
        (void)rt->NativeWindowHandleOpt(nw, PAEONIA_NW_OP_SET_FORMAT, PAEONIA_FMT_RGBA_8888);
        (void)rt->NativeWindowHandleOpt(nw, PAEONIA_NW_OP_SET_COLOR_GAMUT, PAEONIA_GAMUT_SRGB);
    }
    if (rt->OH_NativeWindow_SetColorSpace) {
        (void)rt->OH_NativeWindow_SetColorSpace(nw, PAEONIA_OH_CS_SRGB_FULL);
    }
    EGLConfig cfg8 = NULL;
    EGLint ncfg8 = 0;
    if (!rt->eglChooseConfig(dpy, cfg8_attribs, &cfg8, 1, &ncfg8) || ncfg8 < 1 || !cfg8) {
        paeonia_negotiate_color_mode(&probe, out_dec);
        return -1;
    }
    surf = rt->eglCreateWindowSurface(dpy, cfg8, (EGLNativeWindowType)nw, NULL);
    if (surf == EGL_NO_SURFACE) {
        paeonia_negotiate_color_mode(&probe, out_dec);
        return -1;
    }
    ctx = rt->eglCreateContext(dpy, cfg8, EGL_NO_CONTEXT, ctx_attribs);
    if (ctx == EGL_NO_CONTEXT || !rt->eglMakeCurrent(dpy, surf, surf, ctx)) {
        if (ctx != EGL_NO_CONTEXT && rt->eglDestroyContext) rt->eglDestroyContext(dpy, ctx);
        if (rt->eglDestroySurface) rt->eglDestroySurface(dpy, surf);
        paeonia_negotiate_color_mode(&probe, out_dec);
        return -1;
    }
    probe.egl_surface_8bit_ok = 1;
    paeonia_negotiate_color_mode(&probe, out_dec);
    *out_cfg = cfg8; *out_surf = surf; *out_ctx = ctx;
    return 0;
}
#endif /* __aarch64__ */

static const char *theme_id_name(int id)
{
    switch (id) {
        case PAEONIA_THEME_PAEONIA:       return "paeonia";
        case PAEONIA_THEME_HMOS_RING:     return "hmos-ring";
        case PAEONIA_THEME_HMOS_STARDUST: return "hmos-stardust";
        case PAEONIA_THEME_HYPEROS:       return "hyperos";
        default:                          return "paeonia";
    }
}

static int parse_theme_name(const char *s, int *out_id)
{
    if (!s || !s[0] || !out_id) return -1;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') ++s;
    char tok[48];
    size_t n = 0;
    while (s[n] && s[n] != ' ' && s[n] != '\t' && s[n] != '\r' && s[n] != '\n' &&
           s[n] != '#' && n + 1u < sizeof(tok)) {
        char c = s[n];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (c == '_') c = '-';
        tok[n++] = c;
    }
    tok[n] = '\0';
    if (n == 0) return -1;

    if (strcmp(tok, "paeonia") == 0 || strcmp(tok, "paeoniaos") == 0 ||
        strcmp(tok, "uniohos") == 0 || strcmp(tok, "uniohos-74") == 0) {
        *out_id = PAEONIA_THEME_PAEONIA;
        return 0;
    }
    if (strcmp(tok, "hmos-ring") == 0 || strcmp(tok, "ring") == 0 ||
        strcmp(tok, "harmonyos-ring") == 0) {
        *out_id = PAEONIA_THEME_HMOS_RING;
        return 0;
    }
    if (strcmp(tok, "hmos-stardust") == 0 || strcmp(tok, "hmos") == 0 ||
        strcmp(tok, "harmonyos") == 0 || strcmp(tok, "stardust") == 0) {
        *out_id = PAEONIA_THEME_HMOS_STARDUST;
        return 0;
    }
    if (strcmp(tok, "hyperos") == 0 || strcmp(tok, "os4") == 0) {
        *out_id = PAEONIA_THEME_HYPEROS;
        return 0;
    }
    return -1;
}

static int read_theme_conf_file(const char *path, int *out_id)
{
    if (!path || !path[0] || !out_id) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[256];
    ssize_t r = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (r <= 0) return -1;
    buf[r] = '\0';

    const char *p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (*p == '#') {
            while (*p && *p != '\n') ++p;
            continue;
        }
        return parse_theme_name(p, out_id);
    }
    return -1;
}

static const char *resolve_theme_uobp_name(int theme_id)
{
    switch (theme_id) {
        case PAEONIA_THEME_HMOS_RING:     return "part_hmos_pure_ring_120fps.uobp";
        case PAEONIA_THEME_HMOS_STARDUST: return "part_hmos_stardust_phone_120fps.uobp";
        case PAEONIA_THEME_HYPEROS:       return "part_hyperos_loop_120fps.uobp";
        default:                          return NULL;
    }
}

static const char *resolve_theme_wav_path(int theme_id,
                                          const char *asset_dir,
                                          const char *explicit_audio,
                                          char out_buf[320])
{
    if (explicit_audio && explicit_audio[0]) {
        snprintf(out_buf, 320, "%s", explicit_audio);
        return out_buf;
    }
    const char *wav_name = NULL;
    if (theme_id == PAEONIA_THEME_HMOS_RING) {
        wav_name = "hmos_v1_pure_ring_audio.wav";
    } else if (theme_id == PAEONIA_THEME_HMOS_STARDUST) {
        wav_name = "hmos_v2_stardust_audio.wav";
    } else {
        return NULL; /* paeonia is muted by default */
    }
    const char *dirs[4] = {
        asset_dir ? asset_dir : "/sys_prod/etc/bootanimation",
        "/sys_prod/etc/bootanimation_themes",
        "/sys_prod/etc/bootanimation",
        "/system/etc/bootanimation",
    };
    for (int i = 0; i < 4; ++i) {
        snprintf(out_buf, 320, "%s/%s", dirs[i], wav_name);
        if (access(out_buf, R_OK) == 0) {
            return out_buf;
        }
    }
    return NULL;
}

static inline float smooth_01(float x)
{
    if (x <= 0.0f) return 0.0f;
    if (x >= 1.0f) return 1.0f;
    return x * x * (3.0f - 2.0f * x);
}

static double default_min_duration_for_theme(int theme_id)
{
    switch (theme_id) {
        case PAEONIA_THEME_PAEONIA:       return 3.10;
        case PAEONIA_THEME_HMOS_RING:     return 3.85;
        case PAEONIA_THEME_HMOS_STARDUST: return 3.85;
        case PAEONIA_THEME_HYPEROS:       return 3.75;
        default:                          return 3.10;
    }
}

typedef struct {
    double anim_t;
    double min_dur;
    double wall_elapsed;
    double max_duration;
    int    boot_done;
    int    launcher_ready;
    int    lockscreen_ready;
    int    huks_ready;
    int    useriam_ready;
    int    sent_finished_early;
} bootanim_exit_input_t;

typedef struct {
    int auth_ready;
    int fail_open;
    int unlock_finished_barrier;
    int enter_exit;
} bootanim_exit_decision_t;

static bootanim_exit_decision_t evaluate_exit_barrier(const bootanim_exit_input_t *in)
{
    bootanim_exit_decision_t d;
    memset(&d, 0, sizeof(d));
    if (!in) return d;

    const double fail_open_at = (in->max_duration > 1.5) ? (in->max_duration - 1.5) : in->max_duration;
    d.auth_ready = (in->huks_ready != 0 && in->useriam_ready != 0) ? 1 : 0;
    d.fail_open  = (in->wall_elapsed >= fail_open_at) ? 1 : 0;

    if (!in->sent_finished_early) {
        if (d.fail_open) {
            d.unlock_finished_barrier = 1;
        } else if (in->anim_t >= in->min_dur && d.auth_ready &&
                   (in->boot_done || (in->launcher_ready && in->lockscreen_ready))) {
            d.unlock_finished_barrier = 1;
        }
    }

    if (d.fail_open || in->wall_elapsed >= in->max_duration ||
        (in->boot_done && d.auth_ready && in->anim_t >= in->min_dur)) {
        d.enter_exit = 1;
    }
    return d;
}

typedef struct {
    const char *asset_dir;
    const char *audio_path;
    int    theme_id;
    int    theme_explicit;
    int    force_8bit;
    int    min_dur_explicit;
    int    target_fps;
    double speed;
    double min_duration;
    double max_duration;
    double exit_duration;
    int    self_test;
} cli_opts_t;

static int parse_cli(int argc, char **argv, cli_opts_t *opt)
{
    memset(opt, 0, sizeof(*opt));
    opt->asset_dir     = "/sys_prod/etc/bootanimation";
    opt->audio_path    = NULL;
    opt->theme_id      = PAEONIA_THEME_PAEONIA;
    opt->target_fps    = 0;
    opt->speed         = 1.0;
    opt->min_duration  = 3.10;
    opt->max_duration  = 45.0;
    opt->exit_duration = PAEONIA_EXIT_DUR;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) {
            opt->self_test = 1;
        } else if (strcmp(argv[i], "--force-8bit") == 0) {
            opt->force_8bit = 1;
        } else if (strcmp(argv[i], "--asset-dir") == 0 && i + 1 < argc) {
            opt->asset_dir = argv[++i];
        } else if (strcmp(argv[i], "--audio") == 0 && i + 1 < argc) {
            opt->audio_path = argv[++i];
        } else if (strcmp(argv[i], "--theme") == 0 && i + 1 < argc) {
            int tid = PAEONIA_THEME_PAEONIA;
            if (parse_theme_name(argv[++i], &tid) == 0) {
                opt->theme_id = tid;
                opt->theme_explicit = 1;
            }
        } else if (strcmp(argv[i], "--fps") == 0 && i + 1 < argc) {
            opt->target_fps = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--speed") == 0 && i + 1 < argc) {
            double sp = atof(argv[++i]);
            if (sp >= 0.25 && sp <= 4.0) opt->speed = sp;
        } else if (strcmp(argv[i], "--min-duration") == 0 && i + 1 < argc) {
            opt->min_duration = atof(argv[++i]);
            opt->min_dur_explicit = 1;
        } else if (strcmp(argv[i], "--max-duration") == 0 && i + 1 < argc) {
            opt->max_duration = atof(argv[++i]);
        } else if (strcmp(argv[i], "--exit-duration") == 0 && i + 1 < argc) {
            opt->exit_duration = atof(argv[++i]);
        }
    }
    return 0;
}

static int resolve_bootanim_target_fps(int opt_fps, int screen_hz)
{
    if (opt_fps >= 30 && opt_fps <= 240) return opt_fps;
    if (screen_hz >= 30 && screen_hz <= 240) return screen_hz;
    return 120;
}

typedef struct {
    int    anchored;
    int    paced_streak;
    double warmup_start_t;
    double anchor_t;
    double prev_swap_t;
    double anim_t;
    double exit_elapsed;
    double min_frame_sec;
    double max_paced_dt_sec;
    double max_warmup_sec;
} bootanim_timeline_state_t;

static void bootanim_timeline_init(bootanim_timeline_state_t *tl, double now_sec)
{
    if (!tl) return;
    memset(tl, 0, sizeof(*tl));
    tl->warmup_start_t   = now_sec;
    tl->anchor_t         = now_sec;
    tl->prev_swap_t      = now_sec;
    tl->min_frame_sec    = 0.003;
    tl->max_paced_dt_sec = 0.040;
    tl->max_warmup_sec   = 1.200;
}

static double bootanim_timeline_step(bootanim_timeline_state_t *tl,
                                     double post_swap_t,
                                     int exiting,
                                     int swap_was_fast,
                                     int *out_just_anchored)
{
    if (out_just_anchored) *out_just_anchored = 0;
    if (!tl) return 0.0;

    double raw_dt = post_swap_t - tl->prev_swap_t;
    if (raw_dt < 0.0) raw_dt = 0.0;
    tl->prev_swap_t = post_swap_t;

    if (!tl->anchored) {
        if (!swap_was_fast && raw_dt >= tl->min_frame_sec && raw_dt <= tl->max_paced_dt_sec) {
            tl->paced_streak++;
        } else {
            tl->paced_streak = 0;
        }
        double warmup_elapsed = post_swap_t - tl->warmup_start_t;
        if (warmup_elapsed < 0.0) warmup_elapsed = 0.0;
        if (exiting || tl->paced_streak >= 2 || warmup_elapsed >= tl->max_warmup_sec) {
            tl->anchored = 1;
            tl->anchor_t = post_swap_t;
            tl->anim_t   = 0.0;
            if (out_just_anchored) *out_just_anchored = 1;
        }
        return 0.0;
    }

    double step_dt = raw_dt;
    if (step_dt > (1.0 / 30.0)) step_dt = (1.0 / 30.0);
    tl->anim_t += step_dt;
    if (exiting) tl->exit_elapsed += step_dt;
    return step_dt;
}

static int run_self_test(const cli_opts_t *opt)
{
    int tp0 = -1, tp1 = -1, tp2 = -1, tp3 = -1, tp_alias = -1, tp_bad = -1;
    int theme_ok = (parse_theme_name("paeonia", &tp0) == 0 && tp0 == PAEONIA_THEME_PAEONIA) &&
                   (parse_theme_name("uniohos", &tp_alias) == 0 && tp_alias == PAEONIA_THEME_PAEONIA) &&
                   (parse_theme_name("hmos-ring", &tp1) == 0 && tp1 == PAEONIA_THEME_HMOS_RING) &&
                   (parse_theme_name("hmos-stardust", &tp2) == 0 && tp2 == PAEONIA_THEME_HMOS_STARDUST) &&
                   (parse_theme_name("hmos", &tp_alias) == 0 && tp_alias == PAEONIA_THEME_HMOS_STARDUST) &&
                   (parse_theme_name("hyperos", &tp3) == 0 && tp3 == PAEONIA_THEME_HYPEROS) &&
                   (strcmp(theme_id_name(PAEONIA_THEME_PAEONIA), "paeonia") == 0) &&
                   (resolve_theme_uobp_name(PAEONIA_THEME_PAEONIA) == NULL) &&
                   (strcmp(resolve_theme_uobp_name(PAEONIA_THEME_HMOS_RING), "part_hmos_pure_ring_120fps.uobp") == 0) &&
                   (strcmp(resolve_theme_uobp_name(PAEONIA_THEME_HMOS_STARDUST), "part_hmos_stardust_phone_120fps.uobp") == 0) &&
                   (strcmp(resolve_theme_uobp_name(PAEONIA_THEME_HYPEROS), "part_hyperos_loop_120fps.uobp") == 0) &&
                   (fabsf(smooth_01(0.5f) - 0.5f) < 1e-5f) &&
                   (default_min_duration_for_theme(PAEONIA_THEME_PAEONIA) >= 3.0) &&
                   (default_min_duration_for_theme(PAEONIA_THEME_HMOS_RING) >= 3.8) &&
                   (default_min_duration_for_theme(PAEONIA_THEME_HMOS_STARDUST) >= 3.8) &&
                   (read_theme_conf_file("/nonexistent_bootanim_theme.conf", &tp_bad) == -1) &&
                   (opt->theme_explicit || opt->theme_id == PAEONIA_THEME_PAEONIA);

    /* Color negotiation quick check */
    paeonia_cs_probe_t pr = { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 };
    paeonia_cs_decision_t dec;
    paeonia_negotiate_color_mode(&pr, &dec);
    int cs_ok = (dec.mode == PAEONIA_COLOR_MODE_10BIT_P3 && dec.nw_format == 34);
    pr.egl_surface_p3_ok = 0;
    paeonia_negotiate_color_mode(&pr, &dec);
    cs_ok = cs_ok && (dec.mode == PAEONIA_COLOR_MODE_10BIT_SRGB && dec.nw_format == 34);
    pr.egl_surface_10bit_ok = 0;
    paeonia_negotiate_color_mode(&pr, &dec);
    cs_ok = cs_ok && (dec.mode == PAEONIA_COLOR_MODE_8BIT_SRGB && dec.nw_format == 12);

    char wbuf[320];
    int audio_ok = (resolve_theme_wav_path(PAEONIA_THEME_PAEONIA, opt->asset_dir, NULL, wbuf) == NULL);

    /* Dual-event exit barrier check */
    bootanim_exit_input_t eb = {
        .anim_t = 3.20, .min_dur = 3.10, .wall_elapsed = 8.0, .max_duration = 45.0,
        .boot_done = 1, .launcher_ready = 1, .lockscreen_ready = 1,
        .huks_ready = 1, .useriam_ready = 1, .sent_finished_early = 0,
    };
    bootanim_exit_decision_t d = evaluate_exit_barrier(&eb);
    int eb_ok = (d.auth_ready && d.unlock_finished_barrier && d.enter_exit);

    int fps_ok = (resolve_bootanim_target_fps(0, 0) == 120) &&
                 (resolve_bootanim_target_fps(0, 60) == 60) &&
                 (resolve_bootanim_target_fps(0, 90) == 90) &&
                 (resolve_bootanim_target_fps(0, 120) == 120) &&
                 (resolve_bootanim_target_fps(0, 144) == 144);

    bootanim_timeline_state_t tl;
    bootanim_timeline_init(&tl, 10.0);
    int ja = 0;
    (void)bootanim_timeline_step(&tl, 10.008, 0, 1, &ja);
    int tl_ok = (!tl.anchored && !ja);
    (void)bootanim_timeline_step(&tl, 10.016, 0, 0, &ja);
    (void)bootanim_timeline_step(&tl, 10.024, 0, 0, &ja);
    tl_ok = tl_ok && (tl.anchored && ja == 1);

    uint8_t sso[24];
    make_libcxx_sso(sso, "BootAnimationNode");
    int sso_ok = (sso[0] == (uint8_t)(17u << 1)) && (memcmp(sso + 1, "BootAnimationNode", 18u) == 0);

    int ok = theme_ok && cs_ok && audio_ok && eb_ok && fps_ok && tl_ok && sso_ok;
    printf("PAEONIA_BOOTANIM_SELF_TEST=%s theme=%d cs=%d audio=%d barrier=%d fps=%d timeline=%d sso=%d\n",
           ok ? "PASS" : "FAIL", theme_ok, cs_ok, audio_ok, eb_ok, fps_ok, tl_ok, sso_ok);
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    cli_opts_t opt;
    parse_cli(argc, argv, &opt);
    if (opt.self_test) {
        return run_self_test(&opt);
    }

#if !defined(__aarch64__)
    fprintf(stderr, "paeonia-bootanim OHOS runtime requires AArch64; use --self-test on host.\n");
    return 2;
#else
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);

    ohos_rt_t rt;
    char err_buf[256];
    memset(err_buf, 0, sizeof(err_buf));
    if (resolve_ohos_runtime(&rt, err_buf, sizeof(err_buf)) != 0) {
        log_msg("fatal init failure (no legacy fallback): %s", err_buf);
        return 1;
    }

    /* 1. Wait for render_service readiness (up to 15s) */
    for (int wait_i = 0; wait_i < 750 && !g_stop_req; ++wait_i) {
        if (param_is_true(&rt, "bootevent.renderservice.ready")) break;
        sleep_ms(20);
    }
    param_set_str(&rt, "bootevent.bootanimation.started", "true");

    /* 2. Query active screen & native resolution / refresh rate */
    void *rsi = rt.RSInterfaces_GetInstance();
    if (!rsi) {
        log_msg("fatal: RSInterfaces::GetInstance null");
        return 1;
    }
    uint64_t screen_id = INVALID_SCREEN_ID;
    for (int wait_i = 0; wait_i < 250 && !g_stop_req; ++wait_i) {
        screen_id = rt.RSInterfaces_GetDefaultScreenId(rsi);
        if (screen_id != INVALID_SCREEN_ID) break;
        sleep_ms(20);
    }
    if (screen_id == INVALID_SCREEN_ID) screen_id = 0ull;

    int screen_w = 1440;
    int screen_h = 3200;
    int screen_hz = 120;
    if (rt.RSInterfaces_GetScreenActiveMode_raw &&
        rt.RSScreenModeInfo_GetScreenWidth &&
        rt.RSScreenModeInfo_GetScreenHeight) {
        rs_screen_mode_box_t mode_box;
        memset(&mode_box, 0, sizeof(mode_box));
        aarch64_call_x8_2(rt.RSInterfaces_GetScreenActiveMode_raw, &mode_box, rsi, screen_id);
        int32_t mw = rt.RSScreenModeInfo_GetScreenWidth(&mode_box);
        int32_t mh = rt.RSScreenModeInfo_GetScreenHeight(&mode_box);
        uint32_t mhz = rt.RSScreenModeInfo_GetScreenRefreshRate
            ? rt.RSScreenModeInfo_GetScreenRefreshRate(&mode_box)
            : 120u;
        if (mw >= 320 && mw <= 8192 && mh >= 320 && mh <= 8192) {
            screen_w = (int)mw;
            screen_h = (int)mh;
        }
        if (mhz >= 30u && mhz <= 240u) {
            screen_hz = (int)mhz;
        }
    }
    int target_fps = resolve_bootanim_target_fps(opt.target_fps, screen_hz);
    log_msg("screen_id=%llu mode=%dx%d@%dHz target_fps=%d",
            (unsigned long long)screen_id, screen_w, screen_h, screen_hz, target_fps);

    /* 3. Create RSUIDirector + RSDisplayNode + BootAnimation RSSurfaceNode */
    ohos_sptr_t null_sptr = { NULL };
    rs_shared_ptr_t null_sp = { NULL, NULL };
    rs_shared_ptr_t director = { NULL, NULL };
    aarch64_call_x8_2(rt.RSUIDirector_Create_raw, &director, &null_sptr, (uint64_t)(uintptr_t)&null_sp);
    if (!director.ptr) {
        log_msg("fatal: RSUIDirector::Create null");
        return 1;
    }

    rs_shared_ptr_t ui_ctx = { NULL, NULL };
    aarch64_call_x8_1(rt.RSUIDirector_GetRSUIContext_raw, &ui_ctx, director.ptr);

    rs_display_node_config_t dcfg;
    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.screen_id = screen_id;
    dcfg.mirror_source_rotation = 4u;

    rs_shared_ptr_t ui_ctx_disp = ui_ctx;
    rs_shared_ptr_addref(ui_ctx_disp);
    rs_shared_ptr_t display_node = { NULL, NULL };
    aarch64_call_x8_2(rt.RSDisplayNode_Create_raw, &display_node, &dcfg, (uint64_t)(uintptr_t)&ui_ctx_disp);
    if (display_node.ptr) {
        rt.RSNode_SetFrame(display_node.ptr, 0.0f, 0.0f, (float)screen_w, (float)screen_h);
        rt.RSNode_SetBounds(display_node.ptr, 0.0f, 0.0f, (float)screen_w, (float)screen_h);
        rt.RSDisplayNode_SetBootAnimation(display_node.ptr, 1u);
        rt.RSNode_SetBackgroundColor(display_node.ptr, 0xFF000000u);
        rt.RSUIDirector_SendMessages(director.ptr);
        log_msg("created RSDisplayNode ptr=%p screen_id=%llu bootanim=1",
                display_node.ptr, (unsigned long long)screen_id);
    }

    rs_surface_node_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    make_libcxx_sso(cfg.surface_node_name_sso, "BootAnimationNode");
    cfg.flag_48 = 1u;

    rs_shared_ptr_t ui_ctx_arg = ui_ctx;
    rs_shared_ptr_addref(ui_ctx_arg);
    rs_shared_ptr_t surface_node = { NULL, NULL };
    aarch64_call_x8_create_surface_node(rt.RSSurfaceNode_Create_raw,
                                        &surface_node, &cfg, 3u, 1u, 0u, &ui_ctx_arg);
    if (!surface_node.ptr) {
        log_msg("fatal: RSSurfaceNode::Create null");
        return 1;
    }

    rt.RSNode_SetBounds(surface_node.ptr, 0.0f, 0.0f, (float)screen_w, (float)screen_h);
    rt.RSNode_SetFrame(surface_node.ptr, 0.0f, 0.0f, (float)screen_w, (float)screen_h);
    rt.RSNode_SetPositionZ(surface_node.ptr, 1000000.0f);
    rt.RSNode_SetBackgroundColor(surface_node.ptr, 0xFF000000u);
    rt.RSNode_SetFrameGravity(surface_node.ptr, 10);
    rt.RSSurfaceNode_SetBootAnimation(surface_node.ptr, 1u);
    rt.RSUIDirector_SendMessages(director.ptr);
    rt.RSSurfaceNode_AttachToDisplay(surface_node.ptr, screen_id);
    rt.RSUIDirector_SendMessages(director.ptr);

    /* 4. Acquire OHNativeWindow */
    ohos_sptr_t surf_sptr = { NULL };
    aarch64_call_x8_1(rt.RSSurfaceNode_GetSurface_raw, &surf_sptr, surface_node.ptr);
    if (!surf_sptr.ptr) {
        log_msg("fatal: RSSurfaceNode::GetSurface null");
        return 1;
    }
    void *nw = rt.CreateNativeWindowFromSurface(&surf_sptr);
    if (!nw) {
        log_msg("fatal: CreateNativeWindowFromSurface null");
        return 1;
    }
    if (rt.NativeWindowHandleOpt) {
        (void)rt.NativeWindowHandleOpt(nw, PAEONIA_NW_OP_SET_BUFFER_GEOMETRY, screen_w, screen_h);
        (void)rt.NativeWindowHandleOpt(nw, PAEONIA_NW_OP_SET_USAGE,
                                       (uint64_t)(OH_USAGE_HW_RENDER | OH_USAGE_HW_TEXTURE | OH_USAGE_MEM_DMA));
    }

    /* 5. Safe 10-bit (RGBA_1010102) + Display-P3 negotiation with auto-fallback */
    EGLDisplay dpy = rt.eglGetDisplay(EGL_DEFAULT_DISPLAY);
    EGLint maj = 0, min = 0;
    if (dpy == EGL_NO_DISPLAY || !rt.eglInitialize(dpy, &maj, &min)) {
        log_msg("fatal: eglInitialize failed");
        return 1;
    }
    if (rt.eglBindAPI) (void)rt.eglBindAPI(EGL_OPENGL_ES_API);

    const int allow_10bit = (!opt.force_8bit && !param_is_false_explicit(&rt, "bootevent.bootanimation.10bit"));
    EGLConfig egl_cfg = NULL;
    EGLSurface egl_surf = EGL_NO_SURFACE;
    EGLContext egl_ctx = EGL_NO_CONTEXT;
    paeonia_cs_decision_t cs_dec;
    if (negotiate_and_create_egl(&rt, nw, dpy, allow_10bit,
                                 &egl_cfg, &egl_surf, &egl_ctx, &cs_dec) != 0) {
        log_msg("fatal: EGL surface/context negotiation failed reason=%s", cs_dec.fallback_reason);
        return 1;
    }
    if (rt.eglSwapInterval) (void)rt.eglSwapInterval(dpy, 1);
    log_msg("color_negotiation mode=%s fmt=%d gamut=%s dither=%s fallback_reason=%s",
            cs_dec.mode_name, cs_dec.nw_format, cs_dec.gamut_name, cs_dec.dither_name, cs_dec.fallback_reason);

    /* 6. Initialize Option-C built-in GLES3 renderer */
    paeonia_gles_renderer_t *renderer = paeonia_gles_create(
        ohos_gl_loader, &rt, err_buf, (uint32_t)sizeof(err_buf));
    if (!renderer) {
        log_msg("fatal: renderer create failed: %s", err_buf);
        return 1;
    }

    /* 6b. Resolve active theme (CLI -> bootevent param -> conf -> default 'paeonia') */
    int active_theme = opt.theme_id;
    if (!opt.theme_explicit) {
        int tid = active_theme;
        int resolved = 0;
        if (rt.GetParameter) {
            char tval[64];
            memset(tval, 0, sizeof(tval));
            if (rt.GetParameter("bootevent.bootanimation.theme", "", tval, (uint32_t)sizeof(tval)) > 0 &&
                parse_theme_name(tval, &tid) == 0) {
                active_theme = tid;
                resolved = 1;
            }
        }
        if (!resolved) {
            char cpath[256];
            snprintf(cpath, sizeof(cpath), "%s/bootanim_theme.conf", opt.asset_dir);
            if (read_theme_conf_file(cpath, &tid) == 0) {
                active_theme = tid;
            } else if (read_theme_conf_file("/sys_prod/etc/bootanimation_themes/bootanim_theme.conf", &tid) == 0) {
                active_theme = tid;
            } else if (read_theme_conf_file("/sys_prod/etc/bootanimation/bootanim_theme.conf", &tid) == 0) {
                active_theme = tid;
            } else if (read_theme_conf_file("/system/etc/bootanimation/bootanim_theme.conf", &tid) == 0) {
                active_theme = tid;
            }
        }
    }

    /* Optional 1:1 UOB1 themes: hmos-ring, hmos-stardust (alias hmos), hyperos */
    paeonia_uobp_pack_t pack_main;
    memset(&pack_main, 0, sizeof(pack_main));
    int has_main = 0;
    int fell_back_paeonia = 0;
    const char *uobp_name = resolve_theme_uobp_name(active_theme);
    if (uobp_name != NULL) {
        const char *search_dirs[4] = {
            opt.asset_dir,
            "/sys_prod/etc/bootanimation_themes",
            "/sys_prod/etc/bootanimation",
            "/system/etc/bootanimation",
        };
        for (int di = 0; di < 4 && !has_main; ++di) {
            if (!search_dirs[di] || !search_dirs[di][0]) continue;
            char upath[320];
            snprintf(upath, sizeof(upath), "%s/%s", search_dirs[di], uobp_name);
            if (paeonia_uobp_load(upath, &pack_main) == 0) {
                has_main = 1;
                log_msg("loaded 1:1 UOB1 theme=%s %ux%u@%ufps frames=%u from %s",
                        theme_id_name(active_theme),
                        pack_main.canvas_w, pack_main.canvas_h, pack_main.fps,
                        pack_main.total_frames, upath);
            }
        }
        if (!has_main) {
            log_msg("optional theme '%s' UOB1 (%s) missing or invalid; falling back cleanly to built-in 'paeonia' (audio muted)",
                    theme_id_name(active_theme), uobp_name);
            active_theme = PAEONIA_THEME_PAEONIA;
            fell_back_paeonia = 1;
        }
    }

    double min_dur = opt.min_dur_explicit ? opt.min_duration : default_min_duration_for_theme(active_theme);

    /* 7. Present Frame 0 immediately, start non-blocking audio, signal ready */
    if (active_theme == PAEONIA_THEME_PAEONIA) {
        paeonia_gles_render_paeonia(renderer, screen_w, screen_h, 0.0, 0.0, cs_dec.mode);
    } else {
        paeonia_gles_render_uobp(renderer, screen_w, screen_h, &pack_main, 0u, 1.0f, cs_dec.mode);
    }
    (void)rt.eglSwapBuffers(dpy, egl_surf);
    param_set_str(&rt, "bootevent.bootanimation.ready", "true");

    char wav_buf[320];
    const char *eff_audio = fell_back_paeonia ? NULL : opt.audio_path;
    const char *wav_path = resolve_theme_wav_path(active_theme, opt.asset_dir, eff_audio, wav_buf);
    paeonia_audio_player_t *audio = wav_path ? paeonia_audio_start(wav_path, NULL) : NULL;
    log_msg("active theme=%s color=%s audio=%s min_dur=%.2fs (EGL %d.%d)",
            theme_id_name(active_theme), cs_dec.mode_name,
            wav_path ? wav_path : "muted", min_dur, (int)maj, (int)min);

    /* 8. Hardware-VBlank-Paced 120Hz Loop with VSync-Anchored t=0 Start */
    const double t0 = mono_sec();
    bootanim_timeline_state_t tl;
    bootanim_timeline_init(&tl, t0);
    const int fallback_sleep_ms = (target_fps >= 30) ? (1000 / target_fps) : 8;

    uint64_t frames = 1u;
    int exiting = 0;
    int sent_finished_early = 0;

    while (!g_stop_req) {
        const double anim_t       = tl.anim_t * opt.speed;
        const double wall_elapsed = tl.prev_swap_t - t0;

        if (!exiting && (sent_finished_early || (frames % 10u) == 0u)) {
            int boot_done = param_is_true(&rt, "bootevent.boot.completed");
            int launcher_ready = param_is_true(&rt, "bootevent.launcher.ready");
            int lockscreen_ready = param_is_true(&rt, "bootevent.lockscreen.ready");
            int huks_ready = param_is_true(&rt, "bootevent.huksService.ready");
            int useriam_ready = param_is_true(&rt, "bootevent.useriam.fwkready");
            bootanim_exit_input_t ein = {
                .anim_t              = anim_t,
                .min_dur             = min_dur,
                .wall_elapsed        = wall_elapsed,
                .max_duration        = opt.max_duration,
                .boot_done           = boot_done,
                .launcher_ready      = launcher_ready,
                .lockscreen_ready    = lockscreen_ready,
                .huks_ready          = huks_ready,
                .useriam_ready       = useriam_ready,
                .sent_finished_early = sent_finished_early,
            };
            bootanim_exit_decision_t edec = evaluate_exit_barrier(&ein);
            if (edec.unlock_finished_barrier) {
                param_set_str(&rt, "bootevent.bootanimation.finished", "true");
                sent_finished_early = 1;
                log_msg("unlocked init barrier bootevent.bootanimation.finished=true anim=%.2fs wall=%.2fs huks=%d useriam=%d fail_open=%d",
                        anim_t, wall_elapsed, huks_ready, useriam_ready, edec.fail_open);
                if (!boot_done) {
                    boot_done = param_is_true(&rt, "bootevent.boot.completed");
                    ein.boot_done = boot_done;
                    ein.sent_finished_early = sent_finished_early;
                    edec = evaluate_exit_barrier(&ein);
                }
            }
            if (edec.enter_exit) {
                exiting = 1;
                tl.exit_elapsed = 0.0;
                /* Start 80ms audio fade-out immediately in parallel with 450ms E2 visual fade */
                paeonia_audio_begin_fade(audio);
                log_msg("entering E2 exit theme=%s anim=%.2fs wall=%.2fs frames=%llu boot_done=%d fail_open=%d",
                        theme_id_name(active_theme), anim_t, wall_elapsed,
                        (unsigned long long)frames, boot_done, edec.fail_open);
            }
        }

        double exit_prog = 0.0;
        if (exiting) {
            exit_prog = (opt.exit_duration > 0.01) ? (tl.exit_elapsed / opt.exit_duration) : 1.0;
            if (exit_prog >= 1.0) break;
        }
        paeonia_exit_state_t ex_st;
        pk_solve_e2_exit(exit_prog, &ex_st);

        if (active_theme == PAEONIA_THEME_PAEONIA) {
            paeonia_gles_render_paeonia(renderer, screen_w, screen_h, anim_t, exit_prog, cs_dec.mode);
        } else {
            uint32_t fidx = paeonia_uobp_map_time(&pack_main, anim_t, NULL);
            float in_fade = (active_theme == PAEONIA_THEME_HYPEROS && anim_t < 0.22)
                          ? smooth_01((float)(anim_t / 0.22)) : 1.0f;
            paeonia_gles_render_uobp(renderer, screen_w, screen_h, &pack_main,
                                     fidx, in_fade * (float)ex_st.alpha, cs_dec.mode);
        }

        (void)rt.eglSwapBuffers(dpy, egl_surf);
        frames++;

        double post_swap_t = mono_sec();
        double raw_dt = post_swap_t - tl.prev_swap_t;
        const int swap_was_fast = (raw_dt < tl.min_frame_sec) ? 1 : 0;
        if (swap_was_fast) {
            sleep_ms(fallback_sleep_ms);
            post_swap_t = mono_sec();
        }
        int just_anchored = 0;
        (void)bootanim_timeline_step(&tl, post_swap_t, exiting, swap_was_fast, &just_anchored);
        if (just_anchored) {
            log_msg("timeline anchored at t=0 after warmup=%.3fs frames=%llu streak=%d target_fps=%d",
                    tl.anchor_t - tl.warmup_start_t, (unsigned long long)frames,
                    tl.paced_streak, target_fps);
        }
    }

    /* 9. Pure-black final frames + Anti-White-Flash RS Tree Detach + Audio Fade-out */
    paeonia_gles_clear_black(renderer, screen_w, screen_h);
    (void)rt.eglSwapBuffers(dpy, egl_surf);
    paeonia_gles_clear_black(renderer, screen_w, screen_h);
    (void)rt.eglSwapBuffers(dpy, egl_surf);

    paeonia_audio_stop_and_free(audio);
    audio = NULL;

    double total_wall = mono_sec() - t0;
    log_msg("finished theme=%s color=%s frames=%llu anim=%.2fs wall=%.2fs avg_fps=%.1f",
            theme_id_name(active_theme), cs_dec.mode_name, (unsigned long long)frames,
            tl.anim_t, total_wall, total_wall > 0.01 ? ((double)frames / total_wall) : 0.0);

    if (rt.RSSurfaceNode_DetachToDisplay) {
        rt.RSSurfaceNode_DetachToDisplay(surface_node.ptr, screen_id);
    }
    if (rt.RSNode_RemoveFromTree) {
        rt.RSNode_RemoveFromTree(surface_node.ptr);
        if (display_node.ptr) {
            rt.RSNode_RemoveFromTree(display_node.ptr);
        }
    }
    rt.RSUIDirector_SendMessages(director.ptr);
    sleep_ms(40);

    if (rt.DisplayManagerLite_GetInstance && rt.DisplayManagerLite_NotifyBootAnimationFinished) {
        void *dml = rt.DisplayManagerLite_GetInstance();
        if (dml) rt.DisplayManagerLite_NotifyBootAnimationFinished(dml);
    }
    param_set_str(&rt, "bootevent.bootanimation.finished", "true");

    paeonia_gles_destroy(renderer);
    paeonia_uobp_free(&pack_main);
    (void)rt.eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    if (rt.eglDestroySurface) (void)rt.eglDestroySurface(dpy, egl_surf);
    if (rt.eglDestroyContext) (void)rt.eglDestroyContext(dpy, egl_ctx);
    if (rt.eglTerminate) (void)rt.eglTerminate(dpy);
    if (rt.DestoryNativeWindow) rt.DestoryNativeWindow(nw);
    return 0;
#endif /* __aarch64__ */
}
