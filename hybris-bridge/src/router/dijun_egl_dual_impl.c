/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "dijun_bionic_abi.h"
#include "dijun_bionic_loader.h"
#include "dijun_gpu_router.h"
#include "dijun_hybris_lazy.h"
#include "dijun_mali_trace.h"
#include "dijun_ohos_wsi_bridge.h"
#include "dijun_tcb.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int32_t EGLint;
typedef unsigned int EGLBoolean;
typedef unsigned int EGLenum;
typedef intptr_t EGLAttrib;
typedef intptr_t EGLsizeiANDROID;
typedef uint64_t EGLTimeKHR;
typedef void *EGLDisplay;
typedef void *EGLConfig;
typedef void *EGLSurface;
typedef void *EGLContext;
typedef void *EGLClientBuffer;
typedef void *EGLImage;
typedef void *EGLSync;
typedef void *EGLLabelKHR;
typedef void *EGLNativeDisplayType;
typedef void *EGLNativeWindowType;
typedef void *EGLNativePixmapType;
typedef void (*__eglMustCastToProperFunctionPointerType)(void);
typedef void (*EGLSetBlobFuncANDROID)(const void *key, EGLsizeiANDROID keySize,
                                      const void *value, EGLsizeiANDROID valueSize);
typedef EGLsizeiANDROID (*EGLGetBlobFuncANDROID)(const void *key, EGLsizeiANDROID keySize,
                                                 void *value, EGLsizeiANDROID valueSize);
typedef void (*EGLDEBUGPROCKHR)(EGLenum error, const char *command, EGLint messageType,
                                EGLLabelKHR threadLabel, EGLLabelKHR objectLabel,
                                const char *message);
typedef void (*dijun_egl_gl_debug_proc_t)(uint32_t source, uint32_t type, uint32_t id,
                                          uint32_t severity, int32_t length,
                                          const char *message, const void *userParam);

#define EGL_FALSE                       0
#define EGL_TRUE                        1
#define EGL_SUCCESS                     0x3000
#define EGL_BAD_ALLOC                   0x3003
#define EGL_NONE                        0x3038
#define EGL_NO_DISPLAY                  ((EGLDisplay)0)
#define EGL_NO_CONTEXT                  ((EGLContext)0)
#define EGL_NO_SURFACE                  ((EGLSurface)0)
#define EGL_NO_IMAGE                    ((EGLImage)0)
#define EGL_NO_SYNC                     ((EGLSync)0)
#define EGL_DEFAULT_DISPLAY             ((EGLNativeDisplayType)0)
#define EGL_PLATFORM_DEVICE_EXT         0x313F
#define EGL_NATIVE_BUFFER_ANDROID       0x3140
#define EGL_PLATFORM_ANDROID_KHR        0x3141
#define EGL_PLATFORM_SURFACELESS_MESA   0x31DD
#define EGL_NATIVE_BUFFER_OHOS          0x34e1
#define EGL_PLATFORM_OHOS_KHR           0x34e0

struct egl_dispatch {
    EGLBoolean (*BindAPI)(EGLenum);
    EGLBoolean (*BindTexImage)(EGLDisplay, EGLSurface, EGLint);
    EGLBoolean (*ChooseConfig)(EGLDisplay, const EGLint *, EGLConfig *, EGLint, EGLint *);
    EGLint     (*ClientWaitSync)(EGLDisplay, EGLSync, EGLint, uint64_t);
    EGLBoolean (*CopyBuffers)(EGLDisplay, EGLSurface, EGLNativePixmapType);
    EGLContext (*CreateContext)(EGLDisplay, EGLConfig, EGLContext, const EGLint *);
    EGLImage   (*CreateImage)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLAttrib *);
    EGLSurface (*CreatePbufferFromClientBuffer)(EGLDisplay, EGLenum, EGLClientBuffer, EGLConfig, const EGLint *);
    EGLSurface (*CreatePbufferSurface)(EGLDisplay, EGLConfig, const EGLint *);
    EGLSurface (*CreatePixmapSurface)(EGLDisplay, EGLConfig, EGLNativePixmapType, const EGLint *);
    EGLSurface (*CreatePlatformPixmapSurface)(EGLDisplay, EGLConfig, void *, const EGLAttrib *);
    EGLSurface (*CreatePlatformWindowSurface)(EGLDisplay, EGLConfig, void *, const EGLAttrib *);
    EGLSync    (*CreateSync)(EGLDisplay, EGLenum, const EGLAttrib *);
    EGLSurface (*CreateWindowSurface)(EGLDisplay, EGLConfig, EGLNativeWindowType, const EGLint *);
    EGLBoolean (*DestroyContext)(EGLDisplay, EGLContext);
    EGLBoolean (*DestroyImage)(EGLDisplay, EGLImage);
    EGLBoolean (*DestroySurface)(EGLDisplay, EGLSurface);
    EGLBoolean (*DestroySync)(EGLDisplay, EGLSync);
    EGLBoolean (*GetConfigAttrib)(EGLDisplay, EGLConfig, EGLint, EGLint *);
    EGLBoolean (*GetConfigs)(EGLDisplay, EGLConfig *, EGLint, EGLint *);
    EGLContext (*GetCurrentContext)(void);
    EGLDisplay (*GetCurrentDisplay)(void);
    EGLSurface (*GetCurrentSurface)(EGLint);
    EGLDisplay (*GetDisplay)(EGLNativeDisplayType);
    EGLint     (*GetError)(void);
    EGLDisplay (*GetPlatformDisplay)(EGLenum, void *, const EGLAttrib *);
    __eglMustCastToProperFunctionPointerType (*GetProcAddress)(const char *);
    EGLBoolean (*GetSyncAttrib)(EGLDisplay, EGLSync, EGLint, EGLAttrib *);
    EGLBoolean (*Initialize)(EGLDisplay, EGLint *, EGLint *);
    EGLBoolean (*MakeCurrent)(EGLDisplay, EGLSurface, EGLSurface, EGLContext);
    EGLenum    (*QueryAPI)(void);
    EGLBoolean (*QueryContext)(EGLDisplay, EGLContext, EGLint, EGLint *);
    const char *(*QueryString)(EGLDisplay, EGLint);
    EGLBoolean (*QuerySurface)(EGLDisplay, EGLSurface, EGLint, EGLint *);
    EGLBoolean (*ReleaseTexImage)(EGLDisplay, EGLSurface, EGLint);
    EGLBoolean (*ReleaseThread)(void);
    EGLBoolean (*SurfaceAttrib)(EGLDisplay, EGLSurface, EGLint, EGLint);
    EGLBoolean (*SwapBuffers)(EGLDisplay, EGLSurface);
    EGLBoolean (*SwapInterval)(EGLDisplay, EGLint);
    EGLBoolean (*Terminate)(EGLDisplay);
    EGLBoolean (*WaitClient)(void);
    EGLBoolean (*WaitGL)(void);
    EGLBoolean (*WaitNative)(EGLint);
    EGLBoolean (*WaitSync)(EGLDisplay, EGLSync, EGLint);
    int        (*MesaExport)(EGLDisplay, EGLContext, void *, const void *);
    int        (*MesaFlush)(EGLDisplay, EGLContext, void *);
    int        (*MesaQuery)(EGLDisplay, EGLContext, void *);
};

static pthread_once_t g_egl_once = PTHREAD_ONCE_INIT;
static dijun_router_decision_t g_egl_dec;
static int g_use_mali = 0;
static int g_use_angle = 0;
static int g_egl_triad_owned_by_hybris = 0;
static int g_egl_test_mock_mode = 0;
static void *g_fb_egl_hdl = NULL;
static void *g_angle_gles_hdl = NULL;
static void *g_angle_vk_hdl = NULL;
static struct egl_dispatch g_d;

#ifdef DIJUN_LAZY_HYBRIS_DLOPEN
static dijun_hybris_api_t g_egl_hybris;
#define EGL_HYB_ROUTER_EVAL(a, b, c)            g_egl_hybris.router_eval((a), (b), (c))
#define EGL_HYB_ROUTER_MARK_FB(a, b)            do { if (g_egl_hybris.router_mark_fallback) g_egl_hybris.router_mark_fallback((a), (b)); } while (0)
#define EGL_HYB_ROUTER_ENGINE_NAME(a)           g_egl_hybris.router_engine_name((a))
#define EGL_HYB_ROUTER_BEGIN_MALI(a)            g_egl_hybris.router_begin_mali_init((a))
#define EGL_HYB_ROUTER_END_MALI(a, b, c)        g_egl_hybris.router_end_mali_init((a), (b), (c))
#define EGL_HYB_ANGLE_TRIAD_RESOLVE(a, b, c, d, e, f, g, h) \
    (g_egl_hybris.angle_triad_resolve_once \
        ? g_egl_hybris.angle_triad_resolve_once((a), (b), (c), (d), (e), (f), (g), (h)) \
        : ((dijun_angle_open_triad((b), (c), (d), (e), (f), (g), (h)) == 0) \
            ? DIJUN_ANGLE_TRIAD_READY \
            : ((a) ? DIJUN_ANGLE_TRIAD_FALLBACK_MALI : DIJUN_ANGLE_TRIAD_FAIL_CLOSED)))
#define EGL_HYB_RUNTIME_ACQUIRE(a, b)           g_egl_hybris.mali_runtime_acquire((a), (b))
#define EGL_HYB_DLSYM_WRAPPED(a, b, c)          g_egl_hybris.bionic_ns_dlsym_wrapped((a), (b), (c))
#define EGL_HYB_TRAMP_WRAP(a)                   (g_egl_hybris.tramp_wrap_bionic_fn ? g_egl_hybris.tramp_wrap_bionic_fn((a)) : NULL)
#define EGL_HYB_TRAMP_WRAP_HOST(a)              (g_egl_hybris.tramp_wrap_host_fn ? g_egl_hybris.tramp_wrap_host_fn((a)) : NULL)
#define EGL_HYB_TRACE(cat, code, ...)           do { if (g_egl_hybris.trace_logf) g_egl_hybris.trace_logf((cat), (code), __VA_ARGS__); } while (0)
#define EGL_HYB_WRAP_WINDOW(w)                  g_egl_hybris.ohos_wrap_window((w))
#define EGL_HYB_RELEASE_WINDOW(w)               g_egl_hybris.ohos_release_wrapped_window((w))
#define EGL_HYB_WRAP_BUF_NWB(b)                 g_egl_hybris.ohos_wrap_buffer_to_nwb((b))
#define EGL_HYB_RELEASE_NWB(b)                  g_egl_hybris.ohos_release_nwb((b))
#else
#define EGL_HYB_ROUTER_EVAL(a, b, c)            dijun_router_eval((a), (b), (c))
#define EGL_HYB_ROUTER_MARK_FB(a, b)            dijun_router_mark_fallback((a), (b))
#define EGL_HYB_ROUTER_ENGINE_NAME(a)           dijun_router_engine_name((a))
#define EGL_HYB_ROUTER_BEGIN_MALI(a)            dijun_router_begin_mali_init((a))
#define EGL_HYB_ROUTER_END_MALI(a, b, c)        dijun_router_end_mali_init((a), (b), (c))
#define EGL_HYB_ANGLE_TRIAD_RESOLVE(a, b, c, d, e, f, g, h) \
    dijun_angle_triad_resolve_once((a), (b), (c), (d), (e), (f), (g), (h))
#define EGL_HYB_RUNTIME_ACQUIRE(a, b)           dijun_mali_runtime_acquire((a), (b))
#define EGL_HYB_DLSYM_WRAPPED(a, b, c)          dijun_bionic_ns_dlsym_wrapped((a), (b), (c))
#define EGL_HYB_TRAMP_WRAP(a)                   dijun_tramp_wrap_bionic_fn((a))
#define EGL_HYB_TRAMP_WRAP_HOST(a)              dijun_tramp_wrap_host_fn((a))
#define EGL_HYB_TRACE(cat, code, ...)           dijun_trace_logf((cat), (code), __VA_ARGS__)
#define EGL_HYB_WRAP_WINDOW(w)                  dijun_ohos_wrap_window((w))
#define EGL_HYB_RELEASE_WINDOW(w)               dijun_ohos_release_wrapped_window((w))
#define EGL_HYB_WRAP_BUF_NWB(b)                 dijun_ohos_wrap_buffer_to_nwb((b))
#define EGL_HYB_RELEASE_NWB(b)                  dijun_ohos_release_nwb((b))
#endif

typedef EGLDisplay (*pfn_egl_get_platform_display_ext_t)(EGLenum, void *, const EGLint *);
static pfn_egl_get_platform_display_ext_t g_mali_egl_get_plat_dpy_ext = NULL;
static pfn_egl_get_platform_display_ext_t g_fb_egl_get_plat_dpy_ext = NULL;

EGLDisplay eglGetDisplay(EGLNativeDisplayType nd);
EGLDisplay eglGetPlatformDisplay(EGLenum plat, void *nd, const EGLAttrib *al);
EGLDisplay eglGetPlatformDisplayEXT(EGLenum plat, void *nd, const EGLint *al);
EGLBoolean eglInitialize(EGLDisplay dpy, EGLint *maj, EGLint *min);
const char *eglQueryString(EGLDisplay dpy, EGLint name);

#define MAX_WIN_SURFS 256U
typedef struct win_surf_rec {
    EGLSurface surf;
    bionic_ANativeWindow_t *anw;
    int used;
} win_surf_rec_t;

static pthread_mutex_t g_win_lock = PTHREAD_MUTEX_INITIALIZER;
static win_surf_rec_t g_win_surfs[MAX_WIN_SURFS];

static void record_win_surf(EGLSurface s, bionic_ANativeWindow_t *anw) {
    if (!s || !anw) return;
    pthread_mutex_lock(&g_win_lock);
    for (size_t i = 0; i < MAX_WIN_SURFS; ++i) {
        if (!g_win_surfs[i].used) {
            g_win_surfs[i].surf = s;
            g_win_surfs[i].anw = anw;
            g_win_surfs[i].used = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_win_lock);
}

static bionic_ANativeWindow_t *pop_win_surf(EGLSurface s) {
    if (!s) return NULL;
    bionic_ANativeWindow_t *anw = NULL;
    pthread_mutex_lock(&g_win_lock);
    for (size_t i = 0; i < MAX_WIN_SURFS; ++i) {
        if (g_win_surfs[i].used && g_win_surfs[i].surf == s) {
            anw = g_win_surfs[i].anw;
            memset(&g_win_surfs[i], 0, sizeof(g_win_surfs[i]));
            break;
        }
    }
    pthread_mutex_unlock(&g_win_lock);
    return anw;
}

static void populate_egl_dispatch_from_handle(void *h, int load_mesa_interop) {
#define FB_SYM(field, sym) *(void **)(&g_d.field) = dlsym(h, sym)
    FB_SYM(BindAPI, "eglBindAPI");
    FB_SYM(BindTexImage, "eglBindTexImage");
    FB_SYM(ChooseConfig, "eglChooseConfig");
    FB_SYM(ClientWaitSync, "eglClientWaitSync");
    FB_SYM(CopyBuffers, "eglCopyBuffers");
    FB_SYM(CreateContext, "eglCreateContext");
    FB_SYM(CreateImage, "eglCreateImage");
    if (!g_d.CreateImage) FB_SYM(CreateImage, "eglCreateImageKHR");
    FB_SYM(CreatePbufferFromClientBuffer, "eglCreatePbufferFromClientBuffer");
    FB_SYM(CreatePbufferSurface, "eglCreatePbufferSurface");
    FB_SYM(CreatePixmapSurface, "eglCreatePixmapSurface");
    FB_SYM(CreatePlatformPixmapSurface, "eglCreatePlatformPixmapSurface");
    FB_SYM(CreatePlatformWindowSurface, "eglCreatePlatformWindowSurface");
    FB_SYM(CreateSync, "eglCreateSync");
    FB_SYM(CreateWindowSurface, "eglCreateWindowSurface");
    FB_SYM(DestroyContext, "eglDestroyContext");
    FB_SYM(DestroyImage, "eglDestroyImage");
    if (!g_d.DestroyImage) FB_SYM(DestroyImage, "eglDestroyImageKHR");
    FB_SYM(DestroySurface, "eglDestroySurface");
    FB_SYM(DestroySync, "eglDestroySync");
    FB_SYM(GetConfigAttrib, "eglGetConfigAttrib");
    FB_SYM(GetConfigs, "eglGetConfigs");
    FB_SYM(GetCurrentContext, "eglGetCurrentContext");
    FB_SYM(GetCurrentDisplay, "eglGetCurrentDisplay");
    FB_SYM(GetCurrentSurface, "eglGetCurrentSurface");
    FB_SYM(GetDisplay, "eglGetDisplay");
    FB_SYM(GetError, "eglGetError");
    FB_SYM(GetPlatformDisplay, "eglGetPlatformDisplay");
    FB_SYM(GetProcAddress, "eglGetProcAddress");
    FB_SYM(GetSyncAttrib, "eglGetSyncAttrib");
    FB_SYM(Initialize, "eglInitialize");
    FB_SYM(MakeCurrent, "eglMakeCurrent");
    FB_SYM(QueryAPI, "eglQueryAPI");
    FB_SYM(QueryContext, "eglQueryContext");
    FB_SYM(QueryString, "eglQueryString");
    FB_SYM(QuerySurface, "eglQuerySurface");
    FB_SYM(ReleaseTexImage, "eglReleaseTexImage");
    FB_SYM(ReleaseThread, "eglReleaseThread");
    FB_SYM(SurfaceAttrib, "eglSurfaceAttrib");
    FB_SYM(SwapBuffers, "eglSwapBuffers");
    FB_SYM(SwapInterval, "eglSwapInterval");
    FB_SYM(Terminate, "eglTerminate");
    FB_SYM(WaitClient, "eglWaitClient");
    FB_SYM(WaitGL, "eglWaitGL");
    FB_SYM(WaitNative, "eglWaitNative");
    FB_SYM(WaitSync, "eglWaitSync");
    if (load_mesa_interop) {
        FB_SYM(MesaExport, "MesaGLInteropEGLExportObject");
        FB_SYM(MesaFlush, "MesaGLInteropEGLFlushObjects");
        FB_SYM(MesaQuery, "MesaGLInteropEGLQueryDeviceInfo");
    }
#undef FB_SYM
    void *fb_gpde = dlsym(h, "eglGetPlatformDisplayEXT");
    if (fb_gpde && fb_gpde != (void *)eglGetPlatformDisplayEXT) {
        __atomic_store_n(&g_fb_egl_get_plat_dpy_ext,
                         (pfn_egl_get_platform_display_ext_t)fb_gpde,
                         __ATOMIC_RELEASE);
    }
}

static void load_fallback_egl(const char *why) {
    __atomic_store_n(&g_mali_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_fb_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);
    if (why && why[0]) {
        EGL_HYB_ROUTER_MARK_FB(&g_egl_dec, why);
    }
    void *h = dijun_open_panvk_fallback_so(
        "DIJUN_EGL_FALLBACK_PATH",
        DIJUN_EGL_FALLBACK_DEFAULT,
        "libEGL_panvk_fallback.so",
        "/vendor/lib64/passthrough/libEGL_impl.so",
        "eglGetDisplay",
        (const void *)eglGetDisplay);
    if (!h) {
        EGL_HYB_TRACE("EGL_FB", -1, "dlopen fallback EGL unavailable");
        return;
    }
    g_fb_egl_hdl = h;
    g_use_mali = 0;
    g_use_angle = 0;
    populate_egl_dispatch_from_handle(h, 1);
}

static void populate_egl_dispatch_from_angle_gles(void *gles_h) {
#define ANG_SYM(field, sym) *(void **)(&g_d.field) = dlsym(gles_h, sym)
    ANG_SYM(BindAPI, "EGL_BindAPI");
    ANG_SYM(BindTexImage, "EGL_BindTexImage");
    ANG_SYM(ChooseConfig, "EGL_ChooseConfig");
    ANG_SYM(ClientWaitSync, "EGL_ClientWaitSync");
    ANG_SYM(CopyBuffers, "EGL_CopyBuffers");
    ANG_SYM(CreateContext, "EGL_CreateContext");
    ANG_SYM(CreateImage, "EGL_CreateImage");
    if (!g_d.CreateImage) ANG_SYM(CreateImage, "EGL_CreateImageKHR");
    ANG_SYM(CreatePbufferFromClientBuffer, "EGL_CreatePbufferFromClientBuffer");
    ANG_SYM(CreatePbufferSurface, "EGL_CreatePbufferSurface");
    ANG_SYM(CreatePixmapSurface, "EGL_CreatePixmapSurface");
    ANG_SYM(CreatePlatformPixmapSurface, "EGL_CreatePlatformPixmapSurface");
    ANG_SYM(CreatePlatformWindowSurface, "EGL_CreatePlatformWindowSurface");
    ANG_SYM(CreateSync, "EGL_CreateSync");
    ANG_SYM(CreateWindowSurface, "EGL_CreateWindowSurface");
    ANG_SYM(DestroyContext, "EGL_DestroyContext");
    ANG_SYM(DestroyImage, "EGL_DestroyImage");
    if (!g_d.DestroyImage) ANG_SYM(DestroyImage, "EGL_DestroyImageKHR");
    ANG_SYM(DestroySurface, "EGL_DestroySurface");
    ANG_SYM(DestroySync, "EGL_DestroySync");
    ANG_SYM(GetConfigAttrib, "EGL_GetConfigAttrib");
    ANG_SYM(GetConfigs, "EGL_GetConfigs");
    ANG_SYM(GetCurrentContext, "EGL_GetCurrentContext");
    ANG_SYM(GetCurrentDisplay, "EGL_GetCurrentDisplay");
    ANG_SYM(GetCurrentSurface, "EGL_GetCurrentSurface");
    ANG_SYM(GetDisplay, "EGL_GetDisplay");
    ANG_SYM(GetError, "EGL_GetError");
    ANG_SYM(GetPlatformDisplay, "EGL_GetPlatformDisplay");
    ANG_SYM(GetProcAddress, "EGL_GetProcAddress");
    ANG_SYM(GetSyncAttrib, "EGL_GetSyncAttrib");
    ANG_SYM(Initialize, "EGL_Initialize");
    ANG_SYM(MakeCurrent, "EGL_MakeCurrent");
    ANG_SYM(QueryAPI, "EGL_QueryAPI");
    ANG_SYM(QueryContext, "EGL_QueryContext");
    ANG_SYM(QueryString, "EGL_QueryString");
    ANG_SYM(QuerySurface, "EGL_QuerySurface");
    ANG_SYM(ReleaseTexImage, "EGL_ReleaseTexImage");
    ANG_SYM(ReleaseThread, "EGL_ReleaseThread");
    ANG_SYM(SurfaceAttrib, "EGL_SurfaceAttrib");
    ANG_SYM(SwapBuffers, "EGL_SwapBuffers");
    ANG_SYM(SwapInterval, "EGL_SwapInterval");
    ANG_SYM(Terminate, "EGL_Terminate");
    ANG_SYM(WaitClient, "EGL_WaitClient");
    ANG_SYM(WaitGL, "EGL_WaitGL");
    ANG_SYM(WaitNative, "EGL_WaitNative");
    ANG_SYM(WaitSync, "EGL_WaitSync");
#undef ANG_SYM
    void *gpde = dlsym(gles_h, "EGL_GetPlatformDisplayEXT");
    if (gpde && gpde != (void *)eglGetPlatformDisplayEXT) {
        __atomic_store_n(&g_fb_egl_get_plat_dpy_ext,
                         (pfn_egl_get_platform_display_ext_t)gpde,
                         __ATOMIC_RELEASE);
    }
}

static int load_angle_egl(int auto_fallback_allowed, char *reason_out, size_t reason_cap) {
    __atomic_store_n(&g_mali_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_fb_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);

    void *vk_h = NULL;
    void *gles_h = NULL;
    void *egl_h = NULL;
    int st = EGL_HYB_ANGLE_TRIAD_RESOLVE(auto_fallback_allowed,
                                         "eglGetDisplay", (const void *)eglGetDisplay,
                                         &vk_h, &gles_h, &egl_h,
                                         reason_out, reason_cap);
    if (st != DIJUN_ANGLE_TRIAD_READY || !vk_h || !gles_h || !egl_h) {
        return st;
    }

    memset(&g_d, 0, sizeof(g_d));
    /* P0-3: Prefer direct single-instance EGL_* dispatch from libGLESv2_angle.so so
     * libEGL_angle.so's EnsureEGLLoaded() never splits TLS or gets hijacked by legacy env. */
    if (dijun_angle_gles_has_core_egl_exports(gles_h)) {
        populate_egl_dispatch_from_angle_gles(gles_h);
    } else {
        populate_egl_dispatch_from_handle(egl_h, 0);
    }
    if (!g_d.GetDisplay || !g_d.Initialize || !g_d.GetProcAddress ||
        !g_d.QueryString || !g_d.CreateWindowSurface) {
        memset(&g_d, 0, sizeof(g_d));
        __atomic_store_n(&g_fb_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);
        if (reason_out && reason_cap) {
            snprintf(reason_out, reason_cap, "angle_egl_syms_incomplete");
        }
        return auto_fallback_allowed
            ? DIJUN_ANGLE_TRIAD_FALLBACK_MALI
            : DIJUN_ANGLE_TRIAD_FAIL_CLOSED;
    }
#ifdef DIJUN_LAZY_HYBRIS_DLOPEN
    g_egl_triad_owned_by_hybris = (g_egl_hybris.angle_triad_resolve_once != NULL) ? 1 : 0;
#else
    g_egl_triad_owned_by_hybris = 1;
#endif
    g_fb_egl_hdl = egl_h;
    g_angle_gles_hdl = gles_h;
    g_angle_vk_hdl = vk_h;
    g_use_mali = 0;
    g_use_angle = 1;
    return DIJUN_ANGLE_TRIAD_READY;
}

static void init_mali_egl_unlocked(void) {
    if (EGL_HYB_ROUTER_BEGIN_MALI(&g_egl_dec) != 0) {
        load_fallback_egl(NULL);
        return;
    }

    char err[256] = {};
    dijun_mali_runtime_t *rt = EGL_HYB_RUNTIME_ACQUIRE(err, sizeof(err));
    if (!rt) {
        EGL_HYB_TRACE("EGL_INIT", -1, "mali_runtime_acquire failed: %s",
                      err[0] ? err : "mali_runtime_acquire_failed");
        if (g_egl_dec.fallback_triggered) {
            EGL_HYB_TRACE("EGL_ANGLE_FB", -1, "mali_fallback_acquire_failed action=fail_closed");
            return;
        }
        if (g_egl_dec.auto_fallback_allowed) {
            EGL_HYB_ROUTER_END_MALI(&g_egl_dec, 0, err[0] ? err : "mali_runtime_acquire_failed");
            load_fallback_egl(NULL);
        } else {
            EGL_HYB_ROUTER_END_MALI(&g_egl_dec, 0, "mali_only_acquire_failed");
        }
        return;
    }

#define MALI_SYM(field, sym) *(void **)(&g_d.field) = EGL_HYB_DLSYM_WRAPPED(rt->ns, rt->mali_dso, sym)
    MALI_SYM(BindAPI, "eglBindAPI");
    MALI_SYM(BindTexImage, "eglBindTexImage");
    MALI_SYM(ChooseConfig, "eglChooseConfig");
    MALI_SYM(ClientWaitSync, "eglClientWaitSync");
    MALI_SYM(CopyBuffers, "eglCopyBuffers");
    MALI_SYM(CreateContext, "eglCreateContext");
    MALI_SYM(CreateImage, "eglCreateImage");
    if (!g_d.CreateImage) MALI_SYM(CreateImage, "eglCreateImageKHR");
    MALI_SYM(CreatePbufferFromClientBuffer, "eglCreatePbufferFromClientBuffer");
    MALI_SYM(CreatePbufferSurface, "eglCreatePbufferSurface");
    MALI_SYM(CreatePixmapSurface, "eglCreatePixmapSurface");
    MALI_SYM(CreatePlatformPixmapSurface, "eglCreatePlatformPixmapSurface");
    MALI_SYM(CreatePlatformWindowSurface, "eglCreatePlatformWindowSurface");
    MALI_SYM(CreateSync, "eglCreateSync");
    MALI_SYM(CreateWindowSurface, "eglCreateWindowSurface");
    MALI_SYM(DestroyContext, "eglDestroyContext");
    MALI_SYM(DestroyImage, "eglDestroyImage");
    if (!g_d.DestroyImage) MALI_SYM(DestroyImage, "eglDestroyImageKHR");
    MALI_SYM(DestroySurface, "eglDestroySurface");
    MALI_SYM(DestroySync, "eglDestroySync");
    MALI_SYM(GetConfigAttrib, "eglGetConfigAttrib");
    MALI_SYM(GetConfigs, "eglGetConfigs");
    MALI_SYM(GetCurrentContext, "eglGetCurrentContext");
    MALI_SYM(GetCurrentDisplay, "eglGetCurrentDisplay");
    MALI_SYM(GetCurrentSurface, "eglGetCurrentSurface");
    MALI_SYM(GetDisplay, "eglGetDisplay");
    MALI_SYM(GetError, "eglGetError");
    MALI_SYM(GetPlatformDisplay, "eglGetPlatformDisplay");
    MALI_SYM(GetProcAddress, "eglGetProcAddress");
    MALI_SYM(GetSyncAttrib, "eglGetSyncAttrib");
    MALI_SYM(Initialize, "eglInitialize");
    MALI_SYM(MakeCurrent, "eglMakeCurrent");
    MALI_SYM(QueryAPI, "eglQueryAPI");
    MALI_SYM(QueryContext, "eglQueryContext");
    MALI_SYM(QueryString, "eglQueryString");
    MALI_SYM(QuerySurface, "eglQuerySurface");
    MALI_SYM(ReleaseTexImage, "eglReleaseTexImage");
    MALI_SYM(ReleaseThread, "eglReleaseThread");
    MALI_SYM(SurfaceAttrib, "eglSurfaceAttrib");
    MALI_SYM(SwapBuffers, "eglSwapBuffers");
    MALI_SYM(SwapInterval, "eglSwapInterval");
    MALI_SYM(Terminate, "eglTerminate");
    MALI_SYM(WaitClient, "eglWaitClient");
    MALI_SYM(WaitGL, "eglWaitGL");
    MALI_SYM(WaitNative, "eglWaitNative");
    MALI_SYM(WaitSync, "eglWaitSync");
#undef MALI_SYM

    if (!g_d.GetDisplay || !g_d.Initialize || !g_d.CreateWindowSurface || !g_d.GetProcAddress) {
        if (g_egl_dec.auto_fallback_allowed) {
            EGL_HYB_ROUTER_END_MALI(&g_egl_dec, 0, "mali_egl_symbols_incomplete");
            load_fallback_egl(NULL);
        } else {
            EGL_HYB_ROUTER_END_MALI(&g_egl_dec, 0, "mali_only_symbols_incomplete");
        }
        return;
    }
    g_use_mali = 1;
    g_use_angle = 0;
}

static void init_egl_dual_once(void) {
    memset(&g_d, 0, sizeof(g_d));
    g_use_mali = 0;
    g_use_angle = 0;
#ifdef DIJUN_LAZY_HYBRIS_DLOPEN
    void *hybris_h = dijun_hybris_lazy_dlopen();
    if (!hybris_h || dijun_hybris_api_bind(hybris_h, &g_egl_hybris, 1, 0) != 0) {
        /* isolated_gpu / /data/vendor absent: silent lossless PanVK passthrough */
        load_fallback_egl(NULL);
        return;
    }
#endif
    EGL_HYB_ROUTER_EVAL(NULL, NULL, &g_egl_dec);
    EGL_HYB_TRACE("EGL_INIT", (int32_t)g_egl_dec.selected_engine,
                  "proc=%s engine=%s reason=%s",
                  g_egl_dec.proc_name,
                  EGL_HYB_ROUTER_ENGINE_NAME(g_egl_dec.selected_engine),
                  g_egl_dec.reason);

    if (g_egl_dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK) {
        load_fallback_egl(NULL);
        return;
    }

    if (g_egl_dec.selected_engine == DIJUN_ENGINE_ANGLE_PANVK) {
        char areason[64] = {0};
        int ast = load_angle_egl(g_egl_dec.auto_fallback_allowed, areason, sizeof(areason));
        if (ast == DIJUN_ANGLE_TRIAD_READY) {
            EGL_HYB_TRACE("EGL_INIT", (int32_t)DIJUN_ENGINE_ANGLE_PANVK, "angle_panvk_ready");
            return;
        }
        if (ast == DIJUN_ANGLE_TRIAD_FALLBACK_MALI || g_egl_dec.auto_fallback_allowed) {
            g_egl_dec.selected_engine = DIJUN_ENGINE_MALI_HYBRIS;
            g_egl_dec.fallback_triggered = 1;
            g_egl_dec.auto_fallback_allowed = 0; /* single-hop angle -> mali only */
            snprintf(g_egl_dec.reason, sizeof(g_egl_dec.reason), "fallback_mali:%s",
                     areason[0] ? areason : "angle_load_failed");
            EGL_HYB_TRACE("EGL_ANGLE_FB", 0, "reason=%s action=fallback_mali",
                          areason[0] ? areason : "angle_load_failed");
            init_mali_egl_unlocked();
            return;
        }
        EGL_HYB_TRACE("EGL_ANGLE_FAIL", -1, "reason=%s action=fail_closed",
                      areason[0] ? areason : "angle_load_failed");
        return;
    }

    init_mali_egl_unlocked();
}

static void ensure_init(void) {
    pthread_once(&g_egl_once, init_egl_dual_once);
}

#define CALL_D(fn, defret, ...) (ensure_init(), (g_d.fn ? g_d.fn(__VA_ARGS__) : (defret)))

EGLBoolean eglBindAPI(EGLenum api) { return CALL_D(BindAPI, EGL_FALSE, api); }
EGLBoolean eglBindTexImage(EGLDisplay dpy, EGLSurface surf, EGLint buf) { return CALL_D(BindTexImage, EGL_FALSE, dpy, surf, buf); }
EGLBoolean eglChooseConfig(EGLDisplay dpy, const EGLint *al, EGLConfig *cfgs, EGLint sz, EGLint *num) {
    return CALL_D(ChooseConfig, EGL_FALSE, dpy, al, cfgs, sz, num);
}
EGLint eglClientWaitSync(EGLDisplay dpy, EGLSync sync, EGLint flags, uint64_t timeout) {
    return CALL_D(ClientWaitSync, 0x3000, dpy, sync, flags, timeout);
}
EGLBoolean eglCopyBuffers(EGLDisplay dpy, EGLSurface s, EGLNativePixmapType t) {
    return CALL_D(CopyBuffers, EGL_FALSE, dpy, s, t);
}
EGLContext eglCreateContext(EGLDisplay dpy, EGLConfig cfg, EGLContext share, const EGLint *al) {
    return CALL_D(CreateContext, EGL_NO_CONTEXT, dpy, cfg, share, al);
}

static int is_bionic_nwb_ptr(const void *p) {
    if (!p) return 0;
    const bionic_android_native_base_t *base = (const bionic_android_native_base_t *)p;
    return base->magic == BIONIC_NATIVE_BUFFER_MAGIC;
}

static int is_bionic_anw_ptr(const void *p) {
    if (!p) return 0;
    const bionic_android_native_base_t *base = (const bionic_android_native_base_t *)p;
    return base->magic == BIONIC_NATIVE_WINDOW_MAGIC;
}

EGLImage eglCreateImage(EGLDisplay dpy, EGLContext ctx, EGLenum target, EGLClientBuffer buf, const EGLAttrib *al) {
    if (!g_egl_test_mock_mode) ensure_init();
    if (!g_d.CreateImage) return EGL_NO_IMAGE;
    if (g_use_mali && (target == EGL_NATIVE_BUFFER_OHOS || target == EGL_NATIVE_BUFFER_ANDROID)) {
        if (!buf) return EGL_NO_IMAGE;
        if (is_bionic_nwb_ptr(buf)) {
            return g_d.CreateImage(dpy, ctx, EGL_NATIVE_BUFFER_ANDROID, buf, al);
        }
        bionic_ANativeWindowBuffer_t *nwb = EGL_HYB_WRAP_BUF_NWB(buf);
        if (!nwb) return EGL_NO_IMAGE;
        /* Mali retains nwb via common.incRef (+0x28) until eglDestroyImage calls common.decRef (+0x30) */
        EGLImage img = g_d.CreateImage(dpy, ctx, EGL_NATIVE_BUFFER_ANDROID, (EGLClientBuffer)nwb, al);
        EGL_HYB_RELEASE_NWB(nwb);
        return img;
    }
    if (!g_use_mali && target == EGL_NATIVE_BUFFER_ANDROID) {
        EGLImage img = g_d.CreateImage(dpy, ctx, EGL_NATIVE_BUFFER_OHOS, buf, al);
        if (img != EGL_NO_IMAGE) return img;
    }
    return g_d.CreateImage(dpy, ctx, target, buf, al);
}

static const EGLAttrib *egl_convert_int_attribs_to_eglattrib(const EGLint *in,
                                                             EGLAttrib *out,
                                                             size_t cap) {
    if (!in || !out || cap == 0U) return NULL;
    if (cap > 64U) cap = 64U;
    size_t i = 0U;
    while (i + 2U < cap && in[i] != EGL_NONE) {
        out[i] = (EGLAttrib)in[i];
        out[i + 1U] = (EGLAttrib)in[i + 1U];
        i += 2U;
    }
    out[i] = (EGLAttrib)EGL_NONE;
    return out;
}

static EGLenum translate_mali_egl_platform(EGLenum plat) {
    if (plat == EGL_PLATFORM_OHOS_KHR ||
        plat == EGL_PLATFORM_SURFACELESS_MESA ||
        plat == 0U) {
        return EGL_PLATFORM_ANDROID_KHR;
    }
    return plat;
}

static int is_panvk_default_display_platform(EGLenum plat) {
    return (plat == EGL_PLATFORM_OHOS_KHR ||
            plat == EGL_PLATFORM_SURFACELESS_MESA ||
            plat == 0U) ? 1 : 0;
}

/* Mesa libEGL_panvk_fallback.so only accepts EGL_PLATFORM_SURFACELESS_MESA (0x31DD)
 * and EGL_PLATFORM_DEVICE_EXT (0x313F); OHOS OpenGLWrapper passes 0x34e0
 * (EGL_PLATFORM_OHOS_KHR), which Mesa rejects with EGL_BAD_PARAMETER / EGL_NO_DISPLAY.
 * Surfaceless also requires native_display == EGL_DEFAULT_DISPLAY (NULL), whereas
 * EGL_PLATFORM_DEVICE_EXT requires the caller's EGLDeviceEXT handle intact. */
static EGLenum translate_panvk_egl_platform(EGLenum plat) {
    if (plat == EGL_PLATFORM_OHOS_KHR || plat == 0U) {
        return EGL_PLATFORM_SURFACELESS_MESA;
    }
    return plat;
}

static void *normalize_panvk_native_display(EGLenum orig_plat, void *nd) {
    if (is_panvk_default_display_platform(orig_plat)) {
        return (void *)EGL_DEFAULT_DISPLAY;
    }
    return nd;
}

static int is_empty_egl_attrib_list(const EGLAttrib *al) {
    return (!al || al[0] == (EGLAttrib)EGL_NONE) ? 1 : 0;
}

static int is_empty_egl_int_attrib_list(const EGLint *al) {
    return (!al || al[0] == EGL_NONE) ? 1 : 0;
}

static EGLImage egl_create_image_khr_wrap(EGLDisplay dpy, EGLContext ctx, EGLenum target,
                                          EGLClientBuffer buf, const EGLint *al) {
    if (!g_egl_test_mock_mode) ensure_init();
    if (!g_use_mali) {
        typedef EGLImage (*pfn_khr)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLint *);
        void *raw = g_d.GetProcAddress ? (void *)g_d.GetProcAddress("eglCreateImageKHR") : NULL;
        pfn_khr fn = (raw && raw != (void *)egl_create_image_khr_wrap) ? (pfn_khr)raw : NULL;
        if (fn) {
            if (target == EGL_NATIVE_BUFFER_ANDROID) {
                EGLImage img = fn(dpy, ctx, EGL_NATIVE_BUFFER_OHOS, buf, al);
                if (img != EGL_NO_IMAGE) return img;
            }
            return fn(dpy, ctx, target, buf, al);
        }
        if (g_d.CreateImage) {
            EGLAttrib conv[64];
            const EGLAttrib *alp = egl_convert_int_attribs_to_eglattrib(al, conv, 64U);
            return eglCreateImage(dpy, ctx, target, buf, alp);
        }
        return EGL_NO_IMAGE;
    }
    EGLAttrib conv[64];
    const EGLAttrib *alp = egl_convert_int_attribs_to_eglattrib(al, conv, 64U);
    return eglCreateImage(dpy, ctx, target, buf, alp);
}

EGLSurface eglCreatePbufferFromClientBuffer(EGLDisplay dpy, EGLenum buftype, EGLClientBuffer buf,
                                            EGLConfig cfg, const EGLint *al) {
    return CALL_D(CreatePbufferFromClientBuffer, EGL_NO_SURFACE, dpy, buftype, buf, cfg, al);
}
EGLSurface eglCreatePbufferSurface(EGLDisplay dpy, EGLConfig cfg, const EGLint *al) {
    return CALL_D(CreatePbufferSurface, EGL_NO_SURFACE, dpy, cfg, al);
}
EGLSurface eglCreatePixmapSurface(EGLDisplay dpy, EGLConfig cfg, EGLNativePixmapType pix, const EGLint *al) {
    return CALL_D(CreatePixmapSurface, EGL_NO_SURFACE, dpy, cfg, pix, al);
}
EGLSurface eglCreatePlatformPixmapSurface(EGLDisplay dpy, EGLConfig cfg, void *npix, const EGLAttrib *al) {
    return CALL_D(CreatePlatformPixmapSurface, EGL_NO_SURFACE, dpy, cfg, npix, al);
}

typedef int32_t (*pfn_oh_nw_handle_opt_t)(void *window, int code, ...);
static pfn_oh_nw_handle_opt_t g_panvk_nw_opt_resolved = NULL;
static pthread_mutex_t g_panvk_nw_opt_lock = PTHREAD_MUTEX_INITIALIZER;
static pfn_oh_nw_handle_opt_t g_egl_test_nw_opt_hook = NULL;
static void *(*g_egl_test_wrap_host_hook)(void *) = NULL;
static int g_egl_test_wrap_host_override = 0;

typedef void (*pfn_egl_set_blob_cache_funcs_t)(EGLDisplay, EGLSetBlobFuncANDROID, EGLGetBlobFuncANDROID);
typedef EGLint (*pfn_egl_debug_msg_ctrl_khr_t)(EGLDEBUGPROCKHR, const EGLAttrib *);
typedef void (*pfn_egl_gl_debug_msg_cb_t)(dijun_egl_gl_debug_proc_t, const void *);

static pfn_egl_set_blob_cache_funcs_t g_mali_egl_set_blob = NULL;
static pfn_egl_debug_msg_ctrl_khr_t g_mali_egl_debug_ctrl = NULL;
static pfn_egl_gl_debug_msg_cb_t g_mali_gl_debug_cb[3] = { NULL, NULL, NULL };

static void *egl_wrap_host_fn(void *fn) {
    if (!fn) return NULL;
    if (g_egl_test_mock_mode && __atomic_load_n(&g_egl_test_wrap_host_override, __ATOMIC_ACQUIRE)) {
        void *(*hook)(void *) = __atomic_load_n(&g_egl_test_wrap_host_hook, __ATOMIC_ACQUIRE);
        return hook ? hook(fn) : NULL;
    }
    return EGL_HYB_TRAMP_WRAP_HOST(fn);
}

static void *egl_wrap_bionic_fn(void *fn) {
    if (!fn) return NULL;
    if (g_egl_test_mock_mode) {
        return fn;
    }
    return EGL_HYB_TRAMP_WRAP(fn);
}

/* Intercept EGL_ANDROID_blob_cache callback registration so host musl callbacks
 * invoked by Bionic libGLES_mali.so always cross the Bionic->Host TPIDR_EL0
 * trampoline pool. Strictly Fail-Closed if wrapping returns NULL. */
void eglSetBlobCacheFuncsANDROID(EGLDisplay dpy,
                                 EGLSetBlobFuncANDROID set,
                                 EGLGetBlobFuncANDROID get) {
    if (!g_egl_test_mock_mode) ensure_init();
    const char *dis = getenv("DIJUN_EGL_DISABLE_BLOB_CACHE");
    if (dis && strcmp(dis, "1") == 0) {
        return;
    }
    if (!g_d.GetProcAddress) {
        return;
    }
    if (!g_use_mali) {
        void *raw_fn = (void *)g_d.GetProcAddress("eglSetBlobCacheFuncsANDROID");
        if (!raw_fn) {
            return;
        }
        pfn_egl_set_blob_cache_funcs_t fb_fn = (pfn_egl_set_blob_cache_funcs_t)raw_fn;
        fb_fn(dpy, set, get);
        return;
    }
    pfn_egl_set_blob_cache_funcs_t mali_fn =
        __atomic_load_n(&g_mali_egl_set_blob, __ATOMIC_ACQUIRE);
    if (!mali_fn) {
        void *raw_fn = (void *)g_d.GetProcAddress("eglSetBlobCacheFuncsANDROID");
        if (!raw_fn) {
            return;
        }
        mali_fn = (pfn_egl_set_blob_cache_funcs_t)egl_wrap_bionic_fn(raw_fn);
        if (!mali_fn) {
            EGL_HYB_TRACE("EGL_BLOB", -1, "Fail-Closed: bionic trampoline wrap failed for eglSetBlobCacheFuncsANDROID");
            return;
        }
        __atomic_store_n(&g_mali_egl_set_blob, mali_fn, __ATOMIC_RELEASE);
    }
    EGLSetBlobFuncANDROID wrapped_set = NULL;
    EGLGetBlobFuncANDROID wrapped_get = NULL;
    if (set) {
        void *w = egl_wrap_host_fn((void *)set);
        if (!w) {
            EGL_HYB_TRACE("EGL_BLOB", -1, "Fail-Closed: host trampoline wrap failed for SetBlobFunc");
            return;
        }
        wrapped_set = (EGLSetBlobFuncANDROID)w;
    }
    if (get) {
        void *w = egl_wrap_host_fn((void *)get);
        if (!w) {
            EGL_HYB_TRACE("EGL_BLOB", -1, "Fail-Closed: host trampoline wrap failed for GetBlobFunc");
            return;
        }
        wrapped_get = (EGLGetBlobFuncANDROID)w;
    }
    mali_fn(dpy, wrapped_set, wrapped_get);
}

static EGLint egl_debug_message_control_khr_wrap(EGLDEBUGPROCKHR callback,
                                                 const EGLAttrib *attrib_list) {
    if (!g_egl_test_mock_mode) ensure_init();
    pfn_egl_debug_msg_ctrl_khr_t mali_fn =
        __atomic_load_n(&g_mali_egl_debug_ctrl, __ATOMIC_ACQUIRE);
    if (!mali_fn && g_d.GetProcAddress) {
        void *raw = (void *)g_d.GetProcAddress("eglDebugMessageControlKHR");
        if (raw) {
            mali_fn = (pfn_egl_debug_msg_ctrl_khr_t)(g_use_mali ? egl_wrap_bionic_fn(raw) : raw);
            if (mali_fn) {
                __atomic_store_n(&g_mali_egl_debug_ctrl, mali_fn, __ATOMIC_RELEASE);
            }
        }
    }
    if (!mali_fn) {
        return EGL_BAD_ALLOC;
    }
    if (!g_use_mali) {
        return mali_fn(callback, attrib_list);
    }
    EGLDEBUGPROCKHR wrapped_cb = NULL;
    if (callback) {
        void *w = egl_wrap_host_fn((void *)callback);
        if (!w) {
            EGL_HYB_TRACE("EGL_DBG", -1, "Fail-Closed: host trampoline wrap failed for eglDebugMessageControlKHR");
            return EGL_BAD_ALLOC;
        }
        wrapped_cb = (EGLDEBUGPROCKHR)w;
    }
    return mali_fn(wrapped_cb, attrib_list);
}

static void egl_gl_debug_cb_common(int kind, const char *sym,
                                   dijun_egl_gl_debug_proc_t callback,
                                   const void *userParam) {
    if (!g_egl_test_mock_mode) ensure_init();
    pfn_egl_gl_debug_msg_cb_t mali_fn =
        __atomic_load_n(&g_mali_gl_debug_cb[kind], __ATOMIC_ACQUIRE);
    if (!mali_fn && g_d.GetProcAddress) {
        void *raw = (void *)g_d.GetProcAddress(sym);
        if (raw) {
            mali_fn = (pfn_egl_gl_debug_msg_cb_t)(g_use_mali ? egl_wrap_bionic_fn(raw) : raw);
            if (mali_fn) {
                __atomic_store_n(&g_mali_gl_debug_cb[kind], mali_fn, __ATOMIC_RELEASE);
            }
        }
    }
    if (!mali_fn) {
        return;
    }
    if (!g_use_mali) {
        mali_fn(callback, userParam);
        return;
    }
    dijun_egl_gl_debug_proc_t wrapped_cb = NULL;
    if (callback) {
        void *w = egl_wrap_host_fn((void *)callback);
        if (!w) {
            EGL_HYB_TRACE("EGL_GLDBG", -1, "Fail-Closed: host trampoline wrap failed for %s", sym);
            return;
        }
        wrapped_cb = (dijun_egl_gl_debug_proc_t)w;
    }
    mali_fn(wrapped_cb, userParam);
}

static void egl_gl_debug_cb_core_wrap(dijun_egl_gl_debug_proc_t cb, const void *up) {
    egl_gl_debug_cb_common(0, "glDebugMessageCallback", cb, up);
}

static void egl_gl_debug_cb_khr_wrap(dijun_egl_gl_debug_proc_t cb, const void *up) {
    egl_gl_debug_cb_common(1, "glDebugMessageCallbackKHR", cb, up);
}

static void egl_gl_debug_cb_arb_wrap(dijun_egl_gl_debug_proc_t cb, const void *up) {
    egl_gl_debug_cb_common(2, "glDebugMessageCallbackARB", cb, up);
}

static pfn_oh_nw_handle_opt_t resolve_panvk_nw_handle_opt(void) {
    pfn_oh_nw_handle_opt_t hook = __atomic_load_n(&g_egl_test_nw_opt_hook, __ATOMIC_ACQUIRE);
    if (hook) return hook;
    pfn_oh_nw_handle_opt_t fn = __atomic_load_n(&g_panvk_nw_opt_resolved, __ATOMIC_ACQUIRE);
    if (fn) return fn;
    pthread_mutex_lock(&g_panvk_nw_opt_lock);
    fn = g_panvk_nw_opt_resolved;
    if (!fn) {
        void *sym = dlsym(RTLD_DEFAULT, "OH_NativeWindow_NativeWindowHandleOpt");
        if (!sym) {
            const char *libs[2] = { "libnative_window.so", "libsurface.z.so" };
            for (size_t i = 0; i < 2U && !sym; ++i) {
                void *lh = dlopen(libs[i], RTLD_LAZY | RTLD_LOCAL);
                if (lh) sym = dlsym(lh, "OH_NativeWindow_NativeWindowHandleOpt");
            }
        }
        fn = (pfn_oh_nw_handle_opt_t)sym;
        __atomic_store_n(&g_panvk_nw_opt_resolved, fn, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&g_panvk_nw_opt_lock);
    return fn;
}

/* W48-P1 Defense Gate: When !g_use_mali falls back to PanVK / Mesa Gallium,
 * inject BUFFER_USAGE_CPU_READ (DIJUN_HBM_USE_CPU_READ = 1ULL << 0) onto the
 * OHNativeWindow BEFORE surface creation so allocator_host (dijun_buffer_vdi)
 * strips AFBC 0x71 + scramble=1 and guarantees 100% LINEAR (mod=0, scramble=0).
 * U-2 opt-in: setting DIJUN_PANVK_ALLOW_AFBC=1 skips this override so
 * Mesa 27.0 + Kraid can negotiate native hardware AFBC surfaces. */
static void panvk_force_linear_window_usage(void *oh_nw) {
    if (!oh_nw || is_bionic_anw_ptr(oh_nw)) return;
    if (dijun_panvk_allow_afbc_enabled()) return;
    pfn_oh_nw_handle_opt_t nw_opt = resolve_panvk_nw_handle_opt();
    if (!nw_opt) return;
    uint64_t cur_usage = 0ULL;
    (void)nw_opt(oh_nw, DIJUN_OHOS_GET_USAGE, &cur_usage);
    uint64_t linear_usage = cur_usage | DIJUN_HBM_USE_CPU_READ;
    (void)nw_opt(oh_nw, DIJUN_OHOS_SET_USAGE, linear_usage);
}

EGLSurface eglCreateWindowSurface(EGLDisplay dpy, EGLConfig cfg, EGLNativeWindowType win, const EGLint *al) {
    if (!g_egl_test_mock_mode) ensure_init();
    if (!g_d.CreateWindowSurface) return EGL_NO_SURFACE;
    if (!g_use_mali) {
        panvk_force_linear_window_usage((void *)win);
        return g_d.CreateWindowSurface(dpy, cfg, win, al);
    }
    if (!win || is_bionic_anw_ptr(win)) {
        return g_d.CreateWindowSurface(dpy, cfg, win, al);
    }
    bionic_ANativeWindow_t *anw = EGL_HYB_WRAP_WINDOW(win);
    if (!anw) return EGL_NO_SURFACE;
    EGLSurface s = g_d.CreateWindowSurface(dpy, cfg, (EGLNativeWindowType)anw, al);
    if (s == EGL_NO_SURFACE) {
        EGL_HYB_RELEASE_WINDOW(anw);
        return EGL_NO_SURFACE;
    }
    record_win_surf(s, anw);
    return s;
}

EGLSurface eglCreatePlatformWindowSurface(EGLDisplay dpy, EGLConfig cfg, void *nwin, const EGLAttrib *al) {
    if (!g_egl_test_mock_mode) ensure_init();
    if (!g_use_mali) {
        if (!nwin) return EGL_NO_SURFACE;
        panvk_force_linear_window_usage(nwin);
        if (g_d.CreatePlatformWindowSurface) {
            return g_d.CreatePlatformWindowSurface(dpy, cfg, nwin, al);
        }
        if (g_d.CreateWindowSurface && is_empty_egl_attrib_list(al)) {
            return g_d.CreateWindowSurface(dpy, cfg, (EGLNativeWindowType)nwin, NULL);
        }
        return EGL_NO_SURFACE;
    }
    if (!nwin) return EGL_NO_SURFACE;
    if (is_bionic_anw_ptr(nwin)) {
        return g_d.CreatePlatformWindowSurface
            ? g_d.CreatePlatformWindowSurface(dpy, cfg, nwin, al)
            : (g_d.CreateWindowSurface ? g_d.CreateWindowSurface(dpy, cfg, (EGLNativeWindowType)nwin, NULL) : EGL_NO_SURFACE);
    }
    bionic_ANativeWindow_t *anw = EGL_HYB_WRAP_WINDOW(nwin);
    if (!anw) return EGL_NO_SURFACE;
    EGLSurface s = g_d.CreatePlatformWindowSurface
        ? g_d.CreatePlatformWindowSurface(dpy, cfg, (void *)anw, al)
        : (g_d.CreateWindowSurface ? g_d.CreateWindowSurface(dpy, cfg, (EGLNativeWindowType)anw, NULL) : EGL_NO_SURFACE);
    if (s == EGL_NO_SURFACE) {
        EGL_HYB_RELEASE_WINDOW(anw);
        return EGL_NO_SURFACE;
    }
    record_win_surf(s, anw);
    return s;
}

static EGLSurface egl_create_platform_window_surface_ext_wrap(EGLDisplay dpy,
                                                             EGLConfig cfg,
                                                             void *nwin,
                                                             const EGLint *al) {
    if (!g_egl_test_mock_mode) ensure_init();
    if (!g_use_mali && !g_d.CreatePlatformWindowSurface && g_d.CreateWindowSurface) {
        if (!nwin) return EGL_NO_SURFACE;
        return eglCreateWindowSurface(dpy, cfg, (EGLNativeWindowType)nwin, al);
    }
    EGLAttrib conv[64];
    const EGLAttrib *alp = egl_convert_int_attribs_to_eglattrib(al, conv, 64U);
    return eglCreatePlatformWindowSurface(dpy, cfg, nwin, alp);
}

EGLSync eglCreateSync(EGLDisplay dpy, EGLenum type, const EGLAttrib *al) { return CALL_D(CreateSync, EGL_NO_SYNC, dpy, type, al); }
EGLBoolean eglDestroyContext(EGLDisplay dpy, EGLContext ctx) { return CALL_D(DestroyContext, EGL_FALSE, dpy, ctx); }
EGLBoolean eglDestroyImage(EGLDisplay dpy, EGLImage img) {
    if (!g_egl_test_mock_mode) ensure_init();
    return g_d.DestroyImage ? g_d.DestroyImage(dpy, img) : EGL_FALSE;
}
EGLBoolean eglDestroySurface(EGLDisplay dpy, EGLSurface surf) {
    if (!g_egl_test_mock_mode) ensure_init();
    EGLBoolean ok = g_d.DestroySurface ? g_d.DestroySurface(dpy, surf) : EGL_FALSE;
    bionic_ANativeWindow_t *anw = pop_win_surf(surf);
    if (anw) EGL_HYB_RELEASE_WINDOW(anw);
    return ok;
}
EGLBoolean eglDestroySync(EGLDisplay dpy, EGLSync sync) { return CALL_D(DestroySync, EGL_FALSE, dpy, sync); }
EGLBoolean eglGetConfigAttrib(EGLDisplay dpy, EGLConfig cfg, EGLint attr, EGLint *val) {
    return CALL_D(GetConfigAttrib, EGL_FALSE, dpy, cfg, attr, val);
}
EGLBoolean eglGetConfigs(EGLDisplay dpy, EGLConfig *cfgs, EGLint sz, EGLint *num) {
    return CALL_D(GetConfigs, EGL_FALSE, dpy, cfgs, sz, num);
}
EGLContext eglGetCurrentContext(void) { return CALL_D(GetCurrentContext, EGL_NO_CONTEXT); }
EGLDisplay eglGetCurrentDisplay(void) { return CALL_D(GetCurrentDisplay, EGL_NO_DISPLAY); }
EGLSurface eglGetCurrentSurface(EGLint r) { return CALL_D(GetCurrentSurface, EGL_NO_SURFACE, r); }
EGLDisplay eglGetDisplay(EGLNativeDisplayType nd) {
    (void)nd;
    if (!g_egl_test_mock_mode) ensure_init();
    return g_d.GetDisplay ? g_d.GetDisplay(EGL_DEFAULT_DISPLAY) : EGL_NO_DISPLAY;
}
EGLint eglGetError(void) { return CALL_D(GetError, 0x3001); }
EGLDisplay eglGetPlatformDisplay(EGLenum plat, void *nd, const EGLAttrib *al) {
    if (!g_egl_test_mock_mode) ensure_init();
    if (!g_use_mali) {
        const int is_default_plat = is_panvk_default_display_platform(plat);
        /* ANGLE-on-PanVK natively handles EGL_PLATFORM_OHOS_KHR (0x34E0) via DisplayVkOhos;
         * preserve it intact instead of downgrading to EGL_PLATFORM_SURFACELESS_MESA. */
        const EGLenum fplat = g_use_angle
            ? ((plat == 0U) ? EGL_PLATFORM_OHOS_KHR : plat)
            : translate_panvk_egl_platform(plat);
        void *const fnd = g_use_angle ? nd : normalize_panvk_native_display(plat, nd);
        if (fplat == EGL_PLATFORM_DEVICE_EXT && !fnd) {
            return EGL_NO_DISPLAY;
        }
        if (g_d.GetPlatformDisplay) {
            EGLDisplay d = g_d.GetPlatformDisplay(fplat, fnd, al);
            if (d != EGL_NO_DISPLAY) return d;
        }
        if (is_default_plat && is_empty_egl_attrib_list(al) && g_d.GetDisplay) {
            return g_d.GetDisplay(EGL_DEFAULT_DISPLAY);
        }
        return EGL_NO_DISPLAY;
    }
    EGLenum mplat = translate_mali_egl_platform(plat);
    if (g_d.GetPlatformDisplay) {
        EGLDisplay d = g_d.GetPlatformDisplay(mplat, EGL_DEFAULT_DISPLAY, al);
        if (d != EGL_NO_DISPLAY) return d;
    }
    return g_d.GetDisplay ? g_d.GetDisplay(EGL_DEFAULT_DISPLAY) : EGL_NO_DISPLAY;
}

EGLDisplay eglGetPlatformDisplayEXT(EGLenum plat, void *nd, const EGLint *al) {
    if (!g_egl_test_mock_mode) ensure_init();
    if (g_use_mali) {
        EGLenum mplat = translate_mali_egl_platform(plat);
        pfn_egl_get_platform_display_ext_t mali_fn =
            __atomic_load_n(&g_mali_egl_get_plat_dpy_ext, __ATOMIC_ACQUIRE);
        if (!mali_fn && g_d.GetProcAddress) {
            void *raw = (void *)g_d.GetProcAddress("eglGetPlatformDisplayEXT");
            if (raw && raw != (void *)eglGetPlatformDisplayEXT) {
                mali_fn = (pfn_egl_get_platform_display_ext_t)egl_wrap_bionic_fn(raw);
                if (mali_fn) {
                    __atomic_store_n(&g_mali_egl_get_plat_dpy_ext, mali_fn, __ATOMIC_RELEASE);
                }
            }
        }
        if (mali_fn) {
            EGLDisplay d = mali_fn(mplat, EGL_DEFAULT_DISPLAY, al);
            if (d != EGL_NO_DISPLAY) return d;
        }
        if (g_d.GetPlatformDisplay) {
            EGLAttrib conv[64];
            const EGLAttrib *alp = egl_convert_int_attribs_to_eglattrib(al, conv, 64U);
            EGLDisplay d = g_d.GetPlatformDisplay(mplat, EGL_DEFAULT_DISPLAY, alp);
            if (d != EGL_NO_DISPLAY) return d;
        }
        return g_d.GetDisplay ? g_d.GetDisplay(EGL_DEFAULT_DISPLAY) : EGL_NO_DISPLAY;
    }
    const int is_default_plat = is_panvk_default_display_platform(plat);
    const EGLenum fplat = g_use_angle
        ? ((plat == 0U) ? EGL_PLATFORM_OHOS_KHR : plat)
        : translate_panvk_egl_platform(plat);
    void *const fnd = g_use_angle ? nd : normalize_panvk_native_display(plat, nd);
    if (fplat == EGL_PLATFORM_DEVICE_EXT && !fnd) {
        return EGL_NO_DISPLAY;
    }
    pfn_egl_get_platform_display_ext_t fb_fn =
        __atomic_load_n(&g_fb_egl_get_plat_dpy_ext, __ATOMIC_ACQUIRE);
    if (!fb_fn && g_d.GetProcAddress) {
        void *raw = (void *)g_d.GetProcAddress("eglGetPlatformDisplayEXT");
        if (raw && raw != (void *)eglGetPlatformDisplayEXT) {
            fb_fn = (pfn_egl_get_platform_display_ext_t)raw;
            __atomic_store_n(&g_fb_egl_get_plat_dpy_ext, fb_fn, __ATOMIC_RELEASE);
        }
    }
    if (fb_fn) {
        EGLDisplay d = fb_fn(fplat, fnd, al);
        if (d != EGL_NO_DISPLAY) return d;
    }
    if (g_d.GetPlatformDisplay) {
        EGLAttrib conv[64];
        const EGLAttrib *alp = egl_convert_int_attribs_to_eglattrib(al, conv, 64U);
        EGLDisplay d = g_d.GetPlatformDisplay(fplat, fnd, alp);
        if (d != EGL_NO_DISPLAY) return d;
    }
    if (is_default_plat && is_empty_egl_int_attrib_list(al) && g_d.GetDisplay) {
        return g_d.GetDisplay(EGL_DEFAULT_DISPLAY);
    }
    return EGL_NO_DISPLAY;
}

__eglMustCastToProperFunctionPointerType eglGetProcAddress(const char *procname) {
    if (!g_egl_test_mock_mode) ensure_init();
    if (!procname) return NULL;
    /* Intercept platform display, window surface, and query entrypoints in BOTH Mali and PanVK modes
     * before g_d.GetProcAddress NULL check or g_use_mali branching. */
    if (strcmp(procname, "eglGetPlatformDisplayEXT") == 0) {
        return (__eglMustCastToProperFunctionPointerType)(void *)eglGetPlatformDisplayEXT;
    }
    if (strcmp(procname, "eglGetPlatformDisplay") == 0) {
        return (__eglMustCastToProperFunctionPointerType)(void *)eglGetPlatformDisplay;
    }
    if (strcmp(procname, "eglGetDisplay") == 0) {
        return (__eglMustCastToProperFunctionPointerType)(void *)eglGetDisplay;
    }
    if (strcmp(procname, "eglCreateWindowSurface") == 0) {
        return (__eglMustCastToProperFunctionPointerType)(void *)eglCreateWindowSurface;
    }
    if (strcmp(procname, "eglCreatePlatformWindowSurfaceEXT") == 0) {
        return (__eglMustCastToProperFunctionPointerType)(void *)egl_create_platform_window_surface_ext_wrap;
    }
    if (strcmp(procname, "eglCreatePlatformWindowSurface") == 0) {
        return (__eglMustCastToProperFunctionPointerType)(void *)eglCreatePlatformWindowSurface;
    }
    if (strcmp(procname, "eglQueryString") == 0) {
        return (__eglMustCastToProperFunctionPointerType)(void *)eglQueryString;
    }
    if (strcmp(procname, "eglInitialize") == 0) {
        return (__eglMustCastToProperFunctionPointerType)(void *)eglInitialize;
    }
    if (!g_d.GetProcAddress) return NULL;
    if (strcmp(procname, "eglSetBlobCacheFuncsANDROID") == 0) {
        void *raw = (void *)g_d.GetProcAddress(procname);
        if (!raw) return NULL;
        if (g_use_mali) {
            pfn_egl_set_blob_cache_funcs_t w = (pfn_egl_set_blob_cache_funcs_t)egl_wrap_bionic_fn(raw);
            if (!w) return NULL;
            __atomic_store_n(&g_mali_egl_set_blob, w, __ATOMIC_RELEASE);
        }
        return (__eglMustCastToProperFunctionPointerType)(void *)eglSetBlobCacheFuncsANDROID;
    }
    /* Intercept image and surface lifecycle entrypoints in BOTH Mali and PanVK modes
     * so 32-bit EGLint* eglCreateImageKHR and ANDROID<->OHOS buffer target translation
     * work symmetrically under !g_use_mali. */
    if (strcmp(procname, "eglCreateImageKHR") == 0) {
        return (__eglMustCastToProperFunctionPointerType)egl_create_image_khr_wrap;
    }
    if (strcmp(procname, "eglCreateImage") == 0) {
        return (__eglMustCastToProperFunctionPointerType)eglCreateImage;
    }
    if (strcmp(procname, "eglDestroyImageKHR") == 0 ||
        strcmp(procname, "eglDestroyImage") == 0) {
        return (__eglMustCastToProperFunctionPointerType)eglDestroyImage;
    }
    if (strcmp(procname, "eglDestroySurface") == 0) {
        return (__eglMustCastToProperFunctionPointerType)eglDestroySurface;
    }
    if (g_use_mali) {
        if (strcmp(procname, "eglDebugMessageControlKHR") == 0) {
            void *raw = (void *)g_d.GetProcAddress(procname);
            if (!raw) return NULL;
            pfn_egl_debug_msg_ctrl_khr_t w = (pfn_egl_debug_msg_ctrl_khr_t)egl_wrap_bionic_fn(raw);
            if (!w) return NULL;
            __atomic_store_n(&g_mali_egl_debug_ctrl, w, __ATOMIC_RELEASE);
            return (__eglMustCastToProperFunctionPointerType)(void *)egl_debug_message_control_khr_wrap;
        }
        if (strcmp(procname, "glDebugMessageCallback") == 0 ||
            strcmp(procname, "glDebugMessageCallbackKHR") == 0 ||
            strcmp(procname, "glDebugMessageCallbackARB") == 0) {
            void *raw = (void *)g_d.GetProcAddress(procname);
            if (!raw) return NULL;
            pfn_egl_gl_debug_msg_cb_t w = (pfn_egl_gl_debug_msg_cb_t)egl_wrap_bionic_fn(raw);
            if (!w) return NULL;
            if (strcmp(procname, "glDebugMessageCallback") == 0) {
                __atomic_store_n(&g_mali_gl_debug_cb[0], w, __ATOMIC_RELEASE);
                return (__eglMustCastToProperFunctionPointerType)(void *)egl_gl_debug_cb_core_wrap;
            }
            if (strcmp(procname, "glDebugMessageCallbackKHR") == 0) {
                __atomic_store_n(&g_mali_gl_debug_cb[1], w, __ATOMIC_RELEASE);
                return (__eglMustCastToProperFunctionPointerType)(void *)egl_gl_debug_cb_khr_wrap;
            }
            __atomic_store_n(&g_mali_gl_debug_cb[2], w, __ATOMIC_RELEASE);
            return (__eglMustCastToProperFunctionPointerType)(void *)egl_gl_debug_cb_arb_wrap;
        }
        /* eglGetProcAddress returns a raw Bionic function pointer that MUST go through
         * the Host->Bionic TPIDR_EL0 trampoline pool! */
        void *raw = (void *)g_d.GetProcAddress(procname);
        return (__eglMustCastToProperFunctionPointerType)egl_wrap_bionic_fn(raw);
    }
    return g_d.GetProcAddress(procname);
}

EGLBoolean eglGetSyncAttrib(EGLDisplay dpy, EGLSync sync, EGLint attr, EGLAttrib *val) {
    return CALL_D(GetSyncAttrib, EGL_FALSE, dpy, sync, attr, val);
}
EGLBoolean eglInitialize(EGLDisplay dpy, EGLint *maj, EGLint *min) {
    if (!g_egl_test_mock_mode) ensure_init();
    if (!g_d.Initialize) return EGL_FALSE;
    EGLBoolean ok = g_d.Initialize(dpy, maj, min);
    if (g_use_mali) {
        if (ok == EGL_TRUE) {
            EGL_HYB_ROUTER_END_MALI(&g_egl_dec, 1, NULL);
        } else if (g_egl_dec.auto_fallback_allowed) {
            EGL_HYB_ROUTER_END_MALI(&g_egl_dec, 0, "mali_eglInitialize_failed");
        }
    }
    return ok;
}
EGLBoolean eglMakeCurrent(EGLDisplay dpy, EGLSurface draw, EGLSurface read, EGLContext ctx) {
    return CALL_D(MakeCurrent, EGL_FALSE, dpy, draw, read, ctx);
}
EGLenum eglQueryAPI(void) { return CALL_D(QueryAPI, 0x30A0); }
EGLBoolean eglQueryContext(EGLDisplay dpy, EGLContext ctx, EGLint a, EGLint *v) {
    return CALL_D(QueryContext, EGL_FALSE, dpy, ctx, a, v);
}
const char *eglQueryString(EGLDisplay dpy, EGLint name) {
    if (!g_egl_test_mock_mode) ensure_init();
    if (!g_d.QueryString) return "";
    const char *raw = g_d.QueryString(dpy, name);
    if (!raw) return "";
    if (g_use_mali && name == 0x3055 && dpy != EGL_NO_DISPLAY) {
        static pthread_mutex_t s_ext_lock = PTHREAD_MUTEX_INITIALIZER;
        static char s_ext_slots[4][4096];
        static size_t s_ext_raw_lens[4];
        static uint32_t s_ext_count = 0U;
        if (strstr(raw, "EGL_OHOS_image_native_buffer") != NULL) {
            return raw;
        }
        size_t len = strlen(raw);
        uint32_t cnt = __atomic_load_n(&s_ext_count, __ATOMIC_ACQUIRE);
        for (uint32_t i = 0; i < cnt && i < 4U; ++i) {
            if (s_ext_raw_lens[i] == len && memcmp(s_ext_slots[i], raw, len) == 0) {
                return s_ext_slots[i];
            }
        }
        pthread_mutex_lock(&s_ext_lock);
        cnt = __atomic_load_n(&s_ext_count, __ATOMIC_RELAXED);
        for (uint32_t i = 0; i < cnt && i < 4U; ++i) {
            if (s_ext_raw_lens[i] == len && memcmp(s_ext_slots[i], raw, len) == 0) {
                pthread_mutex_unlock(&s_ext_lock);
                return s_ext_slots[i];
            }
        }
        const char *extra = " EGL_OHOS_image_native_buffer";
        size_t elen = strlen(extra);
        if (cnt < 4U && len + elen + 1U <= sizeof(s_ext_slots[0])) {
            memcpy(s_ext_slots[cnt], raw, len);
            memcpy(s_ext_slots[cnt] + len, extra, elen + 1U);
            s_ext_raw_lens[cnt] = len;
            __atomic_store_n(&s_ext_count, cnt + 1U, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&s_ext_lock);
            return s_ext_slots[cnt];
        }
        pthread_mutex_unlock(&s_ext_lock);
    }
    return raw;
}
EGLBoolean eglQuerySurface(EGLDisplay dpy, EGLSurface surf, EGLint a, EGLint *v) {
    return CALL_D(QuerySurface, EGL_FALSE, dpy, surf, a, v);
}
EGLBoolean eglReleaseTexImage(EGLDisplay dpy, EGLSurface surf, EGLint buf) {
    return CALL_D(ReleaseTexImage, EGL_FALSE, dpy, surf, buf);
}
EGLBoolean eglReleaseThread(void) { return CALL_D(ReleaseThread, EGL_TRUE); }
EGLBoolean eglSurfaceAttrib(EGLDisplay dpy, EGLSurface surf, EGLint a, EGLint v) {
    return CALL_D(SurfaceAttrib, EGL_FALSE, dpy, surf, a, v);
}
EGLBoolean eglSwapBuffers(EGLDisplay dpy, EGLSurface surf) {
    return CALL_D(SwapBuffers, EGL_FALSE, dpy, surf);
}
EGLBoolean eglSwapInterval(EGLDisplay dpy, EGLint interval) {
    return CALL_D(SwapInterval, EGL_FALSE, dpy, interval);
}
EGLBoolean eglTerminate(EGLDisplay dpy) { return CALL_D(Terminate, EGL_FALSE, dpy); }
EGLBoolean eglWaitClient(void) { return CALL_D(WaitClient, EGL_TRUE); }
EGLBoolean eglWaitGL(void) { return CALL_D(WaitGL, EGL_TRUE); }
EGLBoolean eglWaitNative(EGLint eng) { return CALL_D(WaitNative, EGL_TRUE, eng); }
EGLBoolean eglWaitSync(EGLDisplay dpy, EGLSync sync, EGLint fl) { return CALL_D(WaitSync, EGL_FALSE, dpy, sync, fl); }

int MesaGLInteropEGLExportObject(EGLDisplay dpy, EGLContext ctx, void *in, void *out) {
    ensure_init();
    if (!g_use_mali && g_d.MesaExport) return g_d.MesaExport(dpy, ctx, in, out);
    return 1;
}
int MesaGLInteropEGLFlushObjects(EGLDisplay dpy, EGLContext ctx, void *count, void *obs) {
    ensure_init();
    (void)count;
    if (!g_use_mali && g_d.MesaFlush) return g_d.MesaFlush(dpy, ctx, obs);
    return 1;
}
int MesaGLInteropEGLQueryDeviceInfo(EGLDisplay dpy, EGLContext ctx, void *out) {
    ensure_init();
    if (!g_use_mali && g_d.MesaQuery) return g_d.MesaQuery(dpy, ctx, out);
    return 1;
}

/* Host unit-test hook for W48-P1 PanVK fallback LINEAR usage gate */
void dijun_egl_test_bind_panvk_mock(
    int enable_mock_panvk,
    int32_t (*nw_opt_hook)(void *window, int code, ...),
    EGLSurface (*create_win_fn)(EGLDisplay, EGLConfig, EGLNativeWindowType, const EGLint *),
    EGLSurface (*create_plat_win_fn)(EGLDisplay, EGLConfig, void *, const EGLAttrib *),
    __eglMustCastToProperFunctionPointerType (*gpa_fn)(const char *)) {
    g_egl_test_mock_mode = enable_mock_panvk ? 1 : 0;
    __atomic_store_n(&g_egl_test_nw_opt_hook, nw_opt_hook, __ATOMIC_RELEASE);
    __atomic_store_n(&g_egl_test_wrap_host_override, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_egl_test_wrap_host_hook, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mali_egl_set_blob, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mali_egl_debug_ctrl, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mali_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_fb_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);
    for (int i = 0; i < 3; ++i) {
        __atomic_store_n(&g_mali_gl_debug_cb[i], NULL, __ATOMIC_RELEASE);
    }
    if (enable_mock_panvk) {
        g_use_mali = 0;
        memset(&g_d, 0, sizeof(g_d));
        g_d.CreateWindowSurface = create_win_fn;
        g_d.CreatePlatformWindowSurface = create_plat_win_fn;
        g_d.GetProcAddress = gpa_fn;
    } else {
        memset(&g_d, 0, sizeof(g_d));
    }
}

void dijun_egl_test_bind_mali_mock(
    int enable_mock_mali,
    __eglMustCastToProperFunctionPointerType (*gpa_fn)(const char *),
    int override_wrap_host,
    void *(*wrap_host_hook)(void *)) {
    g_egl_test_mock_mode = enable_mock_mali ? 1 : 0;
    __atomic_store_n(&g_egl_test_nw_opt_hook, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_egl_test_wrap_host_hook, wrap_host_hook, __ATOMIC_RELEASE);
    __atomic_store_n(&g_egl_test_wrap_host_override, override_wrap_host ? 1 : 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mali_egl_set_blob, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mali_egl_debug_ctrl, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mali_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_fb_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);
    for (int i = 0; i < 3; ++i) {
        __atomic_store_n(&g_mali_gl_debug_cb[i], NULL, __ATOMIC_RELEASE);
    }
    memset(&g_d, 0, sizeof(g_d));
    if (enable_mock_mali) {
        g_use_mali = 1;
        g_d.GetProcAddress = gpa_fn;
    } else {
        g_use_mali = 0;
    }
}

#if !defined(__aarch64__)
const dijun_router_decision_t *dijun_egl_test_get_decision(void) {
    return &g_egl_dec;
}

int dijun_egl_test_is_angle_active(void) {
    return g_use_angle;
}

void dijun_egl_test_reset_state(void) {
    if (!g_egl_triad_owned_by_hybris) {
        if (g_fb_egl_hdl) dlclose(g_fb_egl_hdl);
        if (g_angle_gles_hdl) dlclose(g_angle_gles_hdl);
        if (g_angle_vk_hdl) dlclose(g_angle_vk_hdl);
    }
    g_fb_egl_hdl = NULL;
    g_angle_gles_hdl = NULL;
    g_angle_vk_hdl = NULL;
    g_egl_triad_owned_by_hybris = 0;
    memset(&g_d, 0, sizeof(g_d));
    memset(&g_egl_dec, 0, sizeof(g_egl_dec));
    g_use_mali = 0;
    g_use_angle = 0;
    g_egl_test_mock_mode = 0;
    g_egl_once = PTHREAD_ONCE_INIT;
    __atomic_store_n(&g_mali_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_fb_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);
}

void dijun_egl_test_bind_platform_mock(
    int enable_mock,
    int use_mali,
    EGLDisplay (*get_display_fn)(EGLNativeDisplayType),
    EGLDisplay (*get_plat_display_fn)(EGLenum, void *, const EGLAttrib *),
    EGLSurface (*create_plat_win_fn)(EGLDisplay, EGLConfig, void *, const EGLAttrib *),
    EGLBoolean (*destroy_surf_fn)(EGLDisplay, EGLSurface),
    const char *(*query_str_fn)(EGLDisplay, EGLint),
    __eglMustCastToProperFunctionPointerType (*gpa_fn)(const char *),
    int32_t (*nw_opt_hook)(void *window, int code, ...)) {
    g_egl_test_mock_mode = enable_mock ? 1 : 0;
    __atomic_store_n(&g_egl_test_nw_opt_hook, nw_opt_hook, __ATOMIC_RELEASE);
    __atomic_store_n(&g_egl_test_wrap_host_override, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_egl_test_wrap_host_hook, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mali_egl_set_blob, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mali_egl_debug_ctrl, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mali_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_fb_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);
    for (int i = 0; i < 3; ++i) {
        __atomic_store_n(&g_mali_gl_debug_cb[i], NULL, __ATOMIC_RELEASE);
    }
    memset(&g_d, 0, sizeof(g_d));
    if (enable_mock) {
        g_use_mali = use_mali ? 1 : 0;
        g_d.GetDisplay = get_display_fn;
        g_d.GetPlatformDisplay = get_plat_display_fn;
        g_d.CreatePlatformWindowSurface = create_plat_win_fn;
        g_d.DestroySurface = destroy_surf_fn;
        g_d.QueryString = query_str_fn;
        g_d.GetProcAddress = gpa_fn;
    } else {
        g_use_mali = 0;
    }
}

void dijun_egl_test_bind_panvk_full_mock(
    int enable_mock,
    EGLDisplay (*get_display_fn)(EGLNativeDisplayType),
    EGLDisplay (*get_plat_display_fn)(EGLenum, void *, const EGLAttrib *),
    EGLBoolean (*init_fn)(EGLDisplay, EGLint *, EGLint *),
    EGLSurface (*create_win_fn)(EGLDisplay, EGLConfig, EGLNativeWindowType, const EGLint *),
    EGLSurface (*create_plat_win_fn)(EGLDisplay, EGLConfig, void *, const EGLAttrib *),
    EGLBoolean (*destroy_surf_fn)(EGLDisplay, EGLSurface),
    EGLImage (*create_img_fn)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLAttrib *),
    EGLBoolean (*destroy_img_fn)(EGLDisplay, EGLImage),
    const char *(*query_str_fn)(EGLDisplay, EGLint),
    __eglMustCastToProperFunctionPointerType (*gpa_fn)(const char *),
    int32_t (*nw_opt_hook)(void *window, int code, ...)) {
    g_egl_test_mock_mode = enable_mock ? 1 : 0;
    __atomic_store_n(&g_egl_test_nw_opt_hook, nw_opt_hook, __ATOMIC_RELEASE);
    __atomic_store_n(&g_egl_test_wrap_host_override, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_egl_test_wrap_host_hook, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mali_egl_set_blob, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mali_egl_debug_ctrl, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mali_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_fb_egl_get_plat_dpy_ext, NULL, __ATOMIC_RELEASE);
    for (int i = 0; i < 3; ++i) {
        __atomic_store_n(&g_mali_gl_debug_cb[i], NULL, __ATOMIC_RELEASE);
    }
    memset(&g_d, 0, sizeof(g_d));
    g_use_mali = 0;
    if (enable_mock) {
        g_d.GetDisplay = get_display_fn;
        g_d.GetPlatformDisplay = get_plat_display_fn;
        g_d.Initialize = init_fn;
        g_d.CreateWindowSurface = create_win_fn;
        g_d.CreatePlatformWindowSurface = create_plat_win_fn;
        g_d.DestroySurface = destroy_surf_fn;
        g_d.CreateImage = create_img_fn;
        g_d.DestroyImage = destroy_img_fn;
        g_d.QueryString = query_str_fn;
        g_d.GetProcAddress = gpa_fn;
    }
}
#endif
