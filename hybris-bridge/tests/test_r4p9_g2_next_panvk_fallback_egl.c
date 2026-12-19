/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
/*
 * test_r4p9_g2_next_panvk_fallback_egl.c - Dedicated !g_use_mali (Mesa PanVK fallback)
 * positive + negative + 32-bit EGLint* + eglGetProcAddress + 8T TSan regression suite.
 *
 * Mirrors the exact binary behavior of on-device Mesa libEGL_panvk_fallback.so
 * (eglGetPlatformDisplay / eglGetPlatformDisplayEXT / _eglGetSurfacelessDisplay /
 * _eglGetDeviceDisplay) and OHOS .130 libEGL.so OpenGLWrapper:
 *   - T1: 0x34e0 (EGL_PLATFORM_OHOS_KHR), 0x31DD, and 0 -> 0x31DD + EGL_DEFAULT_DISPLAY,
 *         plus eglGetDisplay normalization and EGL_PLATFORM_DEVICE_EXT (0x313F) preservation.
 *   - T2: 32-bit EGLint* attribute widening (exact heap sizes under ASan, EGL_DONT_CARE,
 *         >64 clamp), 3-tier display fallback, and CreatePlatformWindowSurface* fallback.
 *   - T3: !g_use_mali eglGetProcAddress unified interception (13 managed symbols) and
 *         eglCreateImageKHR 32-bit EGLint* + ANDROID->OHOS translation (direct + fallback).
 *   - T4: Strict Fail-Closed negative tests (unknown platform 0xDEAD/GBM, 0x313F+NULL,
 *         rejected device handle, invalid attrib list, NULL nwin, NULL backend tables).
 *   - T5: 8-thread concurrent TSan stress across display, image, and proc address paths.
 */

#include "dijun_gpu_router.h"
#include "dijun_ohos_wsi_bridge.h"

#include <assert.h>
#include <dirent.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int32_t EGLint;
typedef unsigned int EGLBoolean;
typedef unsigned int EGLenum;
typedef intptr_t EGLAttrib;
typedef void *EGLDisplay;
typedef void *EGLConfig;
typedef void *EGLSurface;
typedef void *EGLContext;
typedef void *EGLClientBuffer;
typedef void *EGLImage;
typedef void *EGLNativeDisplayType;
typedef void *EGLNativeWindowType;
typedef void (*__eglMustCastToProperFunctionPointerType)(void);

#define EGL_FALSE                       0U
#define EGL_TRUE                        1U
#define EGL_NONE                        0x3038
#define EGL_EXTENSIONS                  0x3055
#define EGL_VENDOR                      0x3053
#define EGL_DONT_CARE                   ((EGLint)-1)
#define EGL_NO_DISPLAY                  ((EGLDisplay)0)
#define EGL_NO_SURFACE                  ((EGLSurface)0)
#define EGL_NO_IMAGE                    ((EGLImage)0)
#define EGL_DEFAULT_DISPLAY             ((EGLNativeDisplayType)0)
#define EGL_PLATFORM_DEVICE_EXT         0x313F
#define EGL_NATIVE_BUFFER_ANDROID       0x3140
#define EGL_PLATFORM_GBM_KHR            0x31D7
#define EGL_PLATFORM_SURFACELESS_MESA   0x31DD
#define EGL_DEVICE_EXT                  0x322C
#define EGL_PLATFORM_OHOS_KHR           0x34e0
#define EGL_NATIVE_BUFFER_OHOS          0x34e1

extern EGLDisplay eglGetDisplay(EGLNativeDisplayType nd);
extern EGLDisplay eglGetPlatformDisplay(EGLenum plat, void *nd, const EGLAttrib *al);
extern EGLDisplay eglGetPlatformDisplayEXT(EGLenum plat, void *nd, const EGLint *al);
extern EGLBoolean eglInitialize(EGLDisplay dpy, EGLint *maj, EGLint *min);
extern EGLSurface eglCreateWindowSurface(EGLDisplay dpy, EGLConfig cfg, EGLNativeWindowType win, const EGLint *al);
extern EGLSurface eglCreatePlatformWindowSurface(EGLDisplay dpy, EGLConfig cfg, void *nwin, const EGLAttrib *al);
extern EGLBoolean eglDestroySurface(EGLDisplay dpy, EGLSurface surf);
extern EGLImage eglCreateImage(EGLDisplay dpy, EGLContext ctx, EGLenum target, EGLClientBuffer buf, const EGLAttrib *al);
extern EGLBoolean eglDestroyImage(EGLDisplay dpy, EGLImage img);
extern const char *eglQueryString(EGLDisplay dpy, EGLint name);
extern __eglMustCastToProperFunctionPointerType eglGetProcAddress(const char *procname);

extern void dijun_egl_test_bind_panvk_full_mock(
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
    int32_t (*nw_opt_hook)(void *window, int code, ...));

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

static void *const k_valid_device = (void *)(uintptr_t)0xDE71CE01ULL;
static void *const k_bad_device = (void *)(uintptr_t)0xDE71BAD0ULL;
static const EGLDisplay k_dpy_surfaceless_ext = (EGLDisplay)(uintptr_t)0x50F1E870ULL;
static const EGLDisplay k_dpy_surfaceless_core = (EGLDisplay)(uintptr_t)0x50F16400ULL;
static const EGLDisplay k_dpy_device_ext = (EGLDisplay)(uintptr_t)0xDE71E870ULL;
static const EGLDisplay k_dpy_device_core = (EGLDisplay)(uintptr_t)0xDE716400ULL;
static const EGLDisplay k_dpy_legacy = (EGLDisplay)(uintptr_t)0x1E6AC701ULL;
static const EGLSurface k_surf_win = (EGLSurface)(uintptr_t)0x50AF0101ULL;
static const EGLSurface k_surf_plat = (EGLSurface)(uintptr_t)0x50AF0202ULL;
static const EGLImage k_img_khr = (EGLImage)(uintptr_t)0x1A6E0101ULL;
static const EGLImage k_img_core = (EGLImage)(uintptr_t)0x1A6E0202ULL;

static int g_mesa_ext_enable = 1;
static int g_mesa_ext_fail = 0;
static int g_mesa_core_fail = 0;
static int g_mesa_img_khr_enable = 1;
static int g_mesa_ext_calls = 0;
static int g_mesa_core_calls = 0;
static int g_mesa_getdpy_calls = 0;
static int g_mesa_init_calls = 0;
static int g_mesa_win_calls = 0;
static int g_mesa_img_khr_calls = 0;
static int g_mesa_img_core_calls = 0;
static int g_mesa_destroy_img_calls = 0;
static int g_mesa_destroy_surf_calls = 0;
static EGLenum g_last_plat = 0U;
static uintptr_t g_last_nd = 0U;
static EGLenum g_last_img_target = 0U;
static EGLint g_last_win_attr0 = 0;
static pthread_mutex_t g_cap_lock = PTHREAD_MUTEX_INITIALIZER;
static EGLAttrib g_cap_attrs[64];
static size_t g_cap_attr_cnt = 0U;
static uint64_t g_mock_nw_usage = 0ULL;
static int g_mock_nw_set_calls = 0;

static void reset_counters(void) {
    __atomic_store_n(&g_mesa_ext_calls, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_mesa_core_calls, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_mesa_getdpy_calls, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_mesa_init_calls, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_mesa_win_calls, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_mesa_img_khr_calls, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_mesa_img_core_calls, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_mesa_destroy_img_calls, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_mesa_destroy_surf_calls, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_last_plat, 0U, __ATOMIC_RELAXED);
    __atomic_store_n(&g_last_nd, (uintptr_t)0xFEEDFACEULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_last_img_target, 0U, __ATOMIC_RELAXED);
    __atomic_store_n(&g_last_win_attr0, 0, __ATOMIC_RELAXED);
    pthread_mutex_lock(&g_cap_lock);
    memset(g_cap_attrs, 0, sizeof(g_cap_attrs));
    g_cap_attr_cnt = 0U;
    pthread_mutex_unlock(&g_cap_lock);
    g_mock_nw_usage = 0ULL;
    g_mock_nw_set_calls = 0;
}

static int mesa_validate_surfaceless_attribs64(const EGLAttrib *al) {
    if (!al) return 1;
    for (size_t i = 0; i < 64U; i += 2U) {
        if (al[i] == (EGLAttrib)EGL_NONE) return 1;
        if (al[i] == (EGLAttrib)EGL_DEVICE_EXT) {
            if (al[i + 1U] == 0) return 0;
            continue;
        }
        /* Reject unknown attributes (mirrors Mesa _eglGetSurfacelessDisplay 0x31db8) */
        if (al[i] == (EGLAttrib)0x3142 || al[i] == (EGLAttrib)EGL_DONT_CARE) {
            /* Test sentinel attributes permitted for widening tests */
            continue;
        }
        if ((al[i] & 0xFF00) == 0x3100) {
            continue;
        }
        return 0;
    }
    return 1;
}

static int mesa_validate_surfaceless_attribs32(const EGLint *al) {
    if (!al) return 1;
    for (size_t i = 0; i < 64U; i += 2U) {
        if (al[i] == EGL_NONE) return 1;
        if (al[i] == EGL_DEVICE_EXT) {
            if (al[i + 1U] == 0) return 0;
            continue;
        }
        if (al[i] == 0x3142 || al[i] == EGL_DONT_CARE || (al[i] & 0xFF00) == 0x3100) {
            continue;
        }
        return 0;
    }
    return 1;
}

/* Strictly mirrors Mesa libEGL_panvk_fallback.so::eglGetPlatformDisplay (0x25794) */
static EGLDisplay strict_mesa_get_platform_display(EGLenum plat, void *nd, const EGLAttrib *al) {
    __atomic_fetch_add(&g_mesa_core_calls, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&g_last_plat, plat, __ATOMIC_RELAXED);
    __atomic_store_n(&g_last_nd, (uintptr_t)nd, __ATOMIC_RELAXED);
    pthread_mutex_lock(&g_cap_lock);
    g_cap_attr_cnt = 0U;
    if (al) {
        for (size_t i = 0; i < 64U; ++i) {
            g_cap_attrs[i] = al[i];
            g_cap_attr_cnt++;
            if (al[i] == (EGLAttrib)EGL_NONE) break;
        }
    }
    pthread_mutex_unlock(&g_cap_lock);
    if (__atomic_load_n(&g_mesa_core_fail, __ATOMIC_ACQUIRE)) {
        return EGL_NO_DISPLAY;
    }
    if (plat == EGL_PLATFORM_SURFACELESS_MESA) {
        if (nd != EGL_DEFAULT_DISPLAY) return EGL_NO_DISPLAY;
        if (!mesa_validate_surfaceless_attribs64(al)) return EGL_NO_DISPLAY;
        return k_dpy_surfaceless_core;
    }
    if (plat == EGL_PLATFORM_DEVICE_EXT) {
        if (nd != k_valid_device) return EGL_NO_DISPLAY;
        return k_dpy_device_core;
    }
    /* Mesa rejects 0x34e0 (OHOS) and all other platforms with EGL_BAD_PARAMETER */
    return EGL_NO_DISPLAY;
}

/* Strictly mirrors Mesa libEGL_panvk_fallback.so::eglGetPlatformDisplayEXT (0x2c760) */
static EGLDisplay strict_mesa_get_platform_display_ext(EGLenum plat, void *nd, const EGLint *al) {
    __atomic_fetch_add(&g_mesa_ext_calls, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&g_last_plat, plat, __ATOMIC_RELAXED);
    __atomic_store_n(&g_last_nd, (uintptr_t)nd, __ATOMIC_RELAXED);
    if (__atomic_load_n(&g_mesa_ext_fail, __ATOMIC_ACQUIRE)) {
        return EGL_NO_DISPLAY;
    }
    if (plat == EGL_PLATFORM_SURFACELESS_MESA) {
        if (nd != EGL_DEFAULT_DISPLAY) return EGL_NO_DISPLAY;
        if (!mesa_validate_surfaceless_attribs32(al)) return EGL_NO_DISPLAY;
        return k_dpy_surfaceless_ext;
    }
    if (plat == EGL_PLATFORM_DEVICE_EXT) {
        if (nd != k_valid_device) return EGL_NO_DISPLAY;
        return k_dpy_device_ext;
    }
    return EGL_NO_DISPLAY;
}

static EGLDisplay strict_mesa_get_display(EGLNativeDisplayType nd) {
    __atomic_fetch_add(&g_mesa_getdpy_calls, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&g_last_nd, (uintptr_t)nd, __ATOMIC_RELAXED);
    if (nd != EGL_DEFAULT_DISPLAY) return EGL_NO_DISPLAY;
    return k_dpy_legacy;
}

static EGLBoolean strict_mesa_initialize(EGLDisplay dpy, EGLint *maj, EGLint *min) {
    __atomic_fetch_add(&g_mesa_init_calls, 1, __ATOMIC_RELAXED);
    if (dpy != k_dpy_surfaceless_ext && dpy != k_dpy_surfaceless_core &&
        dpy != k_dpy_device_ext && dpy != k_dpy_device_core && dpy != k_dpy_legacy) {
        return EGL_FALSE;
    }
    if (maj) *maj = 1;
    if (min) *min = 5;
    return EGL_TRUE;
}

static EGLSurface strict_mesa_create_window_surface(EGLDisplay dpy, EGLConfig cfg,
                                                    EGLNativeWindowType win, const EGLint *al) {
    (void)dpy; (void)cfg;
    __atomic_fetch_add(&g_mesa_win_calls, 1, __ATOMIC_RELAXED);
    if (!win) return EGL_NO_SURFACE;
    __atomic_store_n(&g_last_win_attr0, al ? al[0] : 0, __ATOMIC_RELAXED);
    return k_surf_win;
}

static EGLSurface strict_mesa_create_plat_window_surface(EGLDisplay dpy, EGLConfig cfg,
                                                         void *nwin, const EGLAttrib *al) {
    (void)dpy; (void)cfg; (void)al;
    if (!nwin) return EGL_NO_SURFACE;
    return k_surf_plat;
}

static EGLBoolean strict_mesa_destroy_surface(EGLDisplay dpy, EGLSurface surf) {
    (void)dpy;
    __atomic_fetch_add(&g_mesa_destroy_surf_calls, 1, __ATOMIC_RELAXED);
    return (surf == k_surf_win || surf == k_surf_plat) ? EGL_TRUE : EGL_FALSE;
}

static EGLImage strict_mesa_create_image_core(EGLDisplay dpy, EGLContext ctx, EGLenum target,
                                              EGLClientBuffer buf, const EGLAttrib *al) {
    (void)dpy; (void)ctx;
    __atomic_fetch_add(&g_mesa_img_core_calls, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&g_last_img_target, target, __ATOMIC_RELAXED);
    pthread_mutex_lock(&g_cap_lock);
    g_cap_attr_cnt = 0U;
    if (al) {
        for (size_t i = 0; i < 64U; ++i) {
            g_cap_attrs[i] = al[i];
            g_cap_attr_cnt++;
            if (al[i] == (EGLAttrib)EGL_NONE) break;
        }
    }
    pthread_mutex_unlock(&g_cap_lock);
    if (!buf || target != EGL_NATIVE_BUFFER_OHOS) return EGL_NO_IMAGE;
    return k_img_core;
}

static EGLImage strict_mesa_create_image_khr(EGLDisplay dpy, EGLContext ctx, EGLenum target,
                                             EGLClientBuffer buf, const EGLint *al) {
    (void)dpy; (void)ctx; (void)al;
    __atomic_fetch_add(&g_mesa_img_khr_calls, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&g_last_img_target, target, __ATOMIC_RELAXED);
    if (!buf || target != EGL_NATIVE_BUFFER_OHOS) return EGL_NO_IMAGE;
    return k_img_khr;
}

static EGLBoolean strict_mesa_destroy_image(EGLDisplay dpy, EGLImage img) {
    (void)dpy;
    __atomic_fetch_add(&g_mesa_destroy_img_calls, 1, __ATOMIC_RELAXED);
    return (img == k_img_khr || img == k_img_core) ? EGL_TRUE : EGL_FALSE;
}

static const char *strict_mesa_query_string(EGLDisplay dpy, EGLint name) {
    if (dpy == EGL_NO_DISPLAY && name == EGL_EXTENSIONS) {
        return "EGL_EXT_client_extensions EGL_EXT_platform_base EGL_MESA_platform_surfaceless EGL_EXT_platform_device";
    }
    if (dpy == EGL_NO_DISPLAY) return NULL;
    if (name == EGL_VENDOR) return "Mesa Project";
    if (name == EGL_EXTENSIONS) return "EGL_KHR_image_base EGL_KHR_surfaceless_context";
    return NULL;
}

static void strict_mesa_extra_ext(void) {}

static __eglMustCastToProperFunctionPointerType strict_mesa_gpa(const char *name) {
    if (!name) return NULL;
    if (strcmp(name, "eglGetPlatformDisplayEXT") == 0) {
        return __atomic_load_n(&g_mesa_ext_enable, __ATOMIC_ACQUIRE)
            ? (__eglMustCastToProperFunctionPointerType)(void *)strict_mesa_get_platform_display_ext
            : NULL;
    }
    if (strcmp(name, "eglCreateImageKHR") == 0) {
        return __atomic_load_n(&g_mesa_img_khr_enable, __ATOMIC_ACQUIRE)
            ? (__eglMustCastToProperFunctionPointerType)(void *)strict_mesa_create_image_khr
            : NULL;
    }
    if (strcmp(name, "eglQueryDevicesEXT") == 0) {
        return strict_mesa_extra_ext;
    }
    return NULL;
}

static int32_t mock_nw_opt(void *window, int code, ...) {
    assert(window != NULL);
    va_list ap;
    va_start(ap, code);
    if (code == DIJUN_OHOS_GET_USAGE) {
        uint64_t *pu = va_arg(ap, uint64_t *);
        if (pu) *pu = g_mock_nw_usage;
        va_end(ap);
        return 0;
    }
    if (code == DIJUN_OHOS_SET_USAGE) {
        g_mock_nw_usage = va_arg(ap, uint64_t);
        g_mock_nw_set_calls++;
        va_end(ap);
        return 0;
    }
    va_end(ap);
    return -1;
}

static void test_t1_panvk_platform_translation_and_display_norm(void) {
    const int fd0 = count_open_fds();
    void *bogus_ohos_nd = (void *)(uintptr_t)0xCAFEBABE1234ULL;
    EGLint maj = 0, min = 0;

    __atomic_store_n(&g_mesa_ext_enable, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mesa_ext_fail, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mesa_core_fail, 0, __ATOMIC_RELEASE);
    dijun_egl_test_bind_panvk_full_mock(
        1, strict_mesa_get_display, strict_mesa_get_platform_display,
        strict_mesa_initialize, strict_mesa_create_window_surface,
        strict_mesa_create_plat_window_surface, strict_mesa_destroy_surface,
        strict_mesa_create_image_core, strict_mesa_destroy_image,
        strict_mesa_query_string, strict_mesa_gpa, mock_nw_opt);
    reset_counters();

    /* 1a. Core eglGetPlatformDisplay: 0x34e0 / 0x31DD / 0 -> 0x31DD + EGL_DEFAULT_DISPLAY */
    EGLDisplay d1 = eglGetPlatformDisplay(EGL_PLATFORM_OHOS_KHR, bogus_ohos_nd, NULL);
    assert(d1 == k_dpy_surfaceless_core);
    assert(__atomic_load_n(&g_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_SURFACELESS_MESA);
    assert((void *)__atomic_load_n(&g_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);
    assert(eglInitialize(d1, &maj, &min) == EGL_TRUE && maj == 1 && min == 5);
    assert(strcmp(eglQueryString(d1, EGL_VENDOR), "Mesa Project") == 0);

    EGLAttrib empty64[] = { (EGLAttrib)EGL_NONE };
    assert(eglGetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA, bogus_ohos_nd, empty64) == k_dpy_surfaceless_core);
    assert(__atomic_load_n(&g_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_SURFACELESS_MESA);
    assert((void *)__atomic_load_n(&g_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);

    assert(eglGetPlatformDisplay(0U, bogus_ohos_nd, NULL) == k_dpy_surfaceless_core);
    assert(__atomic_load_n(&g_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_SURFACELESS_MESA);
    assert((void *)__atomic_load_n(&g_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);

    /* 1b. eglGetPlatformDisplayEXT direct + via eglGetProcAddress */
    typedef EGLDisplay (*pfn_gpde_t)(EGLenum, void *, const EGLint *);
    pfn_gpde_t fn_gpde = (pfn_gpde_t)(void *)eglGetProcAddress("eglGetPlatformDisplayEXT");
    assert(fn_gpde == eglGetPlatformDisplayEXT);

    EGLint empty32[] = { EGL_NONE };
    EGLDisplay d2 = fn_gpde(EGL_PLATFORM_OHOS_KHR, bogus_ohos_nd, empty32);
    assert(d2 == k_dpy_surfaceless_ext);
    assert(__atomic_load_n(&g_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_SURFACELESS_MESA);
    assert((void *)__atomic_load_n(&g_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);
    assert(eglInitialize(d2, &maj, &min) == EGL_TRUE && maj == 1 && min == 5);

    assert(eglGetPlatformDisplayEXT(0U, bogus_ohos_nd, NULL) == k_dpy_surfaceless_ext);
    assert(__atomic_load_n(&g_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_SURFACELESS_MESA);
    assert((void *)__atomic_load_n(&g_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);

    /* 1c. eglGetDisplay normalizes non-NULL OHOS nd -> EGL_DEFAULT_DISPLAY */
    EGLDisplay d3 = eglGetDisplay(bogus_ohos_nd);
    assert(d3 == k_dpy_legacy);
    assert((void *)__atomic_load_n(&g_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);
    assert(eglInitialize(d3, &maj, &min) == EGL_TRUE);

    /* 1d. EGL_PLATFORM_DEVICE_EXT (0x313F) MUST preserve plat AND non-NULL EGLDeviceEXT handle */
    assert(eglGetPlatformDisplay(EGL_PLATFORM_DEVICE_EXT, k_valid_device, NULL) == k_dpy_device_core);
    assert(__atomic_load_n(&g_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_DEVICE_EXT);
    assert((void *)__atomic_load_n(&g_last_nd, __ATOMIC_RELAXED) == k_valid_device);

    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_DEVICE_EXT, k_valid_device, empty32) == k_dpy_device_ext);
    assert(__atomic_load_n(&g_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_DEVICE_EXT);
    assert((void *)__atomic_load_n(&g_last_nd, __ATOMIC_RELAXED) == k_valid_device);

    dijun_egl_test_bind_panvk_full_mock(0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    assert(count_open_fds() == fd0);
    printf("[OK] G2NEXT-T1 panvk_platform_translation_and_display_norm (0x34e0/0x31DD/0->0x31DD+DEFAULT_DISPLAY, 0x313F preserved, fd_delta=0)\n");
}

static void test_t2_panvk_32bit_attribs_and_fallback_tiers(void) {
    const int fd0 = count_open_fds();
    void *bogus_nd = (void *)(uintptr_t)0x98765432ULL;

    /* Disable EXT to force 32-bit EGLint* -> 64-bit EGLAttrib[64] widening into core GetPlatformDisplay */
    __atomic_store_n(&g_mesa_ext_enable, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mesa_ext_fail, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mesa_core_fail, 0, __ATOMIC_RELEASE);
    dijun_egl_test_bind_panvk_full_mock(
        1, strict_mesa_get_display, strict_mesa_get_platform_display,
        strict_mesa_initialize, strict_mesa_create_window_surface,
        strict_mesa_create_plat_window_surface, strict_mesa_destroy_surface,
        strict_mesa_create_image_core, strict_mesa_destroy_image,
        strict_mesa_query_string, strict_mesa_gpa, mock_nw_opt);
    reset_counters();

    /* 2a. Exact 4-byte [EGL_NONE] heap allocation (ASan OOB detector) */
    EGLint *a_none = (EGLint *)malloc(sizeof(EGLint));
    assert(a_none != NULL);
    a_none[0] = EGL_NONE;
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_OHOS_KHR, bogus_nd, a_none) == k_dpy_surfaceless_core);
    assert(g_cap_attr_cnt == 1U && g_cap_attrs[0] == (EGLAttrib)EGL_NONE);
    free(a_none);

    /* 2b. Exact 5-EGLint [0x3142, 7, EGL_DONT_CARE, -1, EGL_NONE] sign-extension check */
    EGLint *a_pairs = (EGLint *)malloc(sizeof(EGLint) * 5U);
    assert(a_pairs != NULL);
    a_pairs[0] = 0x3142;
    a_pairs[1] = 7;
    a_pairs[2] = EGL_DONT_CARE;
    a_pairs[3] = -1;
    a_pairs[4] = EGL_NONE;
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_OHOS_KHR, bogus_nd, a_pairs) == k_dpy_surfaceless_core);
    assert(g_cap_attr_cnt == 5U);
    assert(g_cap_attrs[0] == (EGLAttrib)0x3142 && g_cap_attrs[1] == (EGLAttrib)7);
    assert(g_cap_attrs[2] == (EGLAttrib)-1 && g_cap_attrs[3] == (EGLAttrib)-1);
    assert(g_cap_attrs[4] == (EGLAttrib)EGL_NONE);
    free(a_pairs);

    /* 2c. Oversized 36 pairs + EGL_NONE (73 EGLints) clamps safely to 31 pairs + EGL_NONE (63) */
    EGLint *a_big = (EGLint *)malloc(sizeof(EGLint) * 73U);
    assert(a_big != NULL);
    for (int i = 0; i < 36; ++i) {
        a_big[2 * i] = 0x3100 + i;
        a_big[2 * i + 1] = 200 + i;
    }
    a_big[72] = EGL_NONE;
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_OHOS_KHR, bogus_nd, a_big) == k_dpy_surfaceless_core);
    assert(g_cap_attr_cnt == 63U && g_cap_attrs[62] == (EGLAttrib)EGL_NONE);
    assert(g_cap_attrs[60] == (EGLAttrib)(0x3100 + 30) && g_cap_attrs[61] == (EGLAttrib)230);
    free(a_big);

    /* 2d. Tier 3 fallback to eglGetDisplay(EGL_DEFAULT_DISPLAY) ONLY on default plat + empty/NULL attrs */
    __atomic_store_n(&g_mesa_core_fail, 1, __ATOMIC_RELEASE);
    reset_counters();
    EGLint empty32[] = { EGL_NONE };
    EGLAttrib empty64[] = { (EGLAttrib)EGL_NONE };
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_OHOS_KHR, bogus_nd, NULL) == k_dpy_legacy);
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_OHOS_KHR, bogus_nd, empty32) == k_dpy_legacy);
    assert(eglGetPlatformDisplay(EGL_PLATFORM_OHOS_KHR, bogus_nd, empty64) == k_dpy_legacy);
    assert(__atomic_load_n(&g_mesa_getdpy_calls, __ATOMIC_RELAXED) == 3);
    assert((void *)__atomic_load_n(&g_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);

    /* 2e. CreatePlatformWindowSurface* fallback to CreateWindowSurface when CreatePlatformWindowSurface==NULL */
    dijun_egl_test_bind_panvk_full_mock(
        1, strict_mesa_get_display, strict_mesa_get_platform_display,
        strict_mesa_initialize, strict_mesa_create_window_surface,
        NULL, strict_mesa_destroy_surface,
        strict_mesa_create_image_core, strict_mesa_destroy_image,
        strict_mesa_query_string, strict_mesa_gpa, mock_nw_opt);
    reset_counters();
    int fake_win = 0x11223344;
    g_mock_nw_usage = DIJUN_HBM_USE_HW_RENDER;
    unsetenv(DIJUN_PANVK_ALLOW_AFBC_ENV);
    assert(eglCreatePlatformWindowSurface(k_dpy_legacy, (EGLConfig)1, &fake_win, NULL) == k_surf_win);
    assert((g_mock_nw_usage & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);

    typedef EGLSurface (*pfn_pws_ext_t)(EGLDisplay, EGLConfig, void *, const EGLint *);
    pfn_pws_ext_t fn_pws_ext = (pfn_pws_ext_t)(void *)eglGetProcAddress("eglCreatePlatformWindowSurfaceEXT");
    assert(fn_pws_ext != NULL);
    EGLint win_attrs[] = { 0x3080, 0x3089, EGL_NONE };
    g_mock_nw_usage = DIJUN_HBM_USE_HW_RENDER;
    assert(fn_pws_ext(k_dpy_legacy, (EGLConfig)1, &fake_win, win_attrs) == k_surf_win);
    assert(__atomic_load_n(&g_last_win_attr0, __ATOMIC_RELAXED) == 0x3080);
    assert((g_mock_nw_usage & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);

    dijun_egl_test_bind_panvk_full_mock(0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    assert(count_open_fds() == fd0);
    printf("[OK] G2NEXT-T2 panvk_32bit_attribs_and_fallback_tiers (ASan exact-size, sign-ext, clamp, 3-tier dpy, win fallback, fd_delta=0)\n");
}

static void test_t3_panvk_gpa_interception_and_image_khr(void) {
    const int fd0 = count_open_fds();
    __atomic_store_n(&g_mesa_ext_enable, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mesa_img_khr_enable, 1, __ATOMIC_RELEASE);
    dijun_egl_test_bind_panvk_full_mock(
        1, strict_mesa_get_display, strict_mesa_get_platform_display,
        strict_mesa_initialize, strict_mesa_create_window_surface,
        strict_mesa_create_plat_window_surface, strict_mesa_destroy_surface,
        strict_mesa_create_image_core, strict_mesa_destroy_image,
        strict_mesa_query_string, strict_mesa_gpa, mock_nw_opt);
    reset_counters();

    /* All 13 managed EGL symbols intercepted cleanly in !g_use_mali mode */
    assert((void *)eglGetProcAddress("eglGetPlatformDisplayEXT") == (void *)eglGetPlatformDisplayEXT);
    assert((void *)eglGetProcAddress("eglGetPlatformDisplay") == (void *)eglGetPlatformDisplay);
    assert((void *)eglGetProcAddress("eglGetDisplay") == (void *)eglGetDisplay);
    assert((void *)eglGetProcAddress("eglInitialize") == (void *)eglInitialize);
    assert((void *)eglGetProcAddress("eglQueryString") == (void *)eglQueryString);
    assert((void *)eglGetProcAddress("eglCreateWindowSurface") == (void *)eglCreateWindowSurface);
    assert((void *)eglGetProcAddress("eglCreatePlatformWindowSurface") == (void *)eglCreatePlatformWindowSurface);
    void *pws_ext = (void *)eglGetProcAddress("eglCreatePlatformWindowSurfaceEXT");
    assert(pws_ext != NULL && pws_ext != (void *)eglCreatePlatformWindowSurface);
    void *img_khr = (void *)eglGetProcAddress("eglCreateImageKHR");
    assert(img_khr != NULL && img_khr != (void *)strict_mesa_create_image_khr);
    assert((void *)eglGetProcAddress("eglCreateImage") == (void *)eglCreateImage);
    assert((void *)eglGetProcAddress("eglDestroyImageKHR") == (void *)eglDestroyImage);
    assert((void *)eglGetProcAddress("eglDestroyImage") == (void *)eglDestroyImage);
    assert((void *)eglGetProcAddress("eglDestroySurface") == (void *)eglDestroySurface);
    assert((void *)eglGetProcAddress("eglQueryDevicesEXT") == (void *)strict_mesa_extra_ext);

    /* Client extensions query eglQueryString(EGL_NO_DISPLAY, EGL_EXTENSIONS) forwards cleanly */
    const char *cext = eglQueryString(EGL_NO_DISPLAY, EGL_EXTENSIONS);
    assert(cext != NULL && strstr(cext, "EGL_MESA_platform_surfaceless") != NULL);

    /* eglCreateImageKHR in !g_use_mali translates ANDROID(0x3140)->OHOS(0x34e1) via direct KHR */
    typedef EGLImage (*pfn_img_khr_t)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLint *);
    pfn_img_khr_t fn_img = (pfn_img_khr_t)img_khr;
    int fake_buf = 42;
    EGLint img_attrs[] = { 0x30D2, 1, EGL_NONE };
    EGLImage i1 = fn_img(k_dpy_surfaceless_ext, NULL, EGL_NATIVE_BUFFER_ANDROID, &fake_buf, img_attrs);
    assert(i1 == k_img_khr);
    assert(__atomic_load_n(&g_mesa_img_khr_calls, __ATOMIC_RELAXED) == 1);
    assert(__atomic_load_n(&g_last_img_target, __ATOMIC_RELAXED) == EGL_NATIVE_BUFFER_OHOS);
    assert(eglDestroyImage(k_dpy_surfaceless_ext, i1) == EGL_TRUE);
    assert(__atomic_load_n(&g_mesa_destroy_img_calls, __ATOMIC_RELAXED) == 1);

    /* When backend lacks eglCreateImageKHR, falls back by widening 32-bit EGLint* -> eglCreateImage */
    __atomic_store_n(&g_mesa_img_khr_enable, 0, __ATOMIC_RELEASE);
    EGLImage i2 = fn_img(k_dpy_surfaceless_ext, NULL, EGL_NATIVE_BUFFER_ANDROID, &fake_buf, img_attrs);
    assert(i2 == k_img_core);
    assert(__atomic_load_n(&g_mesa_img_core_calls, __ATOMIC_RELAXED) == 1);
    assert(__atomic_load_n(&g_last_img_target, __ATOMIC_RELAXED) == EGL_NATIVE_BUFFER_OHOS);
    assert(g_cap_attr_cnt == 3U && g_cap_attrs[0] == (EGLAttrib)0x30D2 && g_cap_attrs[1] == (EGLAttrib)1);
    assert(eglDestroyImage(k_dpy_surfaceless_ext, i2) == EGL_TRUE);

    dijun_egl_test_bind_panvk_full_mock(0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    assert(count_open_fds() == fd0);
    printf("[OK] G2NEXT-T3 panvk_gpa_interception_and_image_khr (13 symbols, client ext, KHR ANDROID->OHOS + core widening, fd_delta=0)\n");
}

static void test_t4_panvk_fail_closed_negatives(void) {
    const int fd0 = count_open_fds();
    void *bogus_nd = (void *)(uintptr_t)0xABCDEF01ULL;
    __atomic_store_n(&g_mesa_ext_enable, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mesa_ext_fail, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mesa_core_fail, 0, __ATOMIC_RELEASE);

    dijun_egl_test_bind_panvk_full_mock(
        1, strict_mesa_get_display, strict_mesa_get_platform_display,
        strict_mesa_initialize, strict_mesa_create_window_surface,
        strict_mesa_create_plat_window_surface, strict_mesa_destroy_surface,
        strict_mesa_create_image_core, strict_mesa_destroy_image,
        strict_mesa_query_string, strict_mesa_gpa, mock_nw_opt);
    reset_counters();

    /* 4a. Unknown / unsupported platform MUST Fail-Closed (0 fallback to eglGetDisplay!) */
    assert(eglGetPlatformDisplay(0xDEADU, bogus_nd, NULL) == EGL_NO_DISPLAY);
    assert(eglGetPlatformDisplayEXT(0xDEADU, bogus_nd, NULL) == EGL_NO_DISPLAY);
    assert(eglGetPlatformDisplay(EGL_PLATFORM_GBM_KHR, bogus_nd, NULL) == EGL_NO_DISPLAY);
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_GBM_KHR, bogus_nd, NULL) == EGL_NO_DISPLAY);
    assert(__atomic_load_n(&g_mesa_getdpy_calls, __ATOMIC_RELAXED) == 0);

    /* 4b. EGL_PLATFORM_DEVICE_EXT with NULL nd MUST Fail-Closed immediately (0 backend calls) */
    reset_counters();
    assert(eglGetPlatformDisplay(EGL_PLATFORM_DEVICE_EXT, NULL, NULL) == EGL_NO_DISPLAY);
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_DEVICE_EXT, NULL, NULL) == EGL_NO_DISPLAY);
    assert(__atomic_load_n(&g_mesa_ext_calls, __ATOMIC_RELAXED) == 0);
    assert(__atomic_load_n(&g_mesa_core_calls, __ATOMIC_RELAXED) == 0);
    assert(__atomic_load_n(&g_mesa_getdpy_calls, __ATOMIC_RELAXED) == 0);

    /* 4c. EGL_PLATFORM_DEVICE_EXT with invalid device handle MUST Fail-Closed (0 GetDisplay fallback) */
    assert(eglGetPlatformDisplay(EGL_PLATFORM_DEVICE_EXT, k_bad_device, NULL) == EGL_NO_DISPLAY);
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_DEVICE_EXT, k_bad_device, NULL) == EGL_NO_DISPLAY);
    assert(__atomic_load_n(&g_mesa_getdpy_calls, __ATOMIC_RELAXED) == 0);

    /* 4d. OHOS/SURFACELESS with invalid non-empty attribute list MUST Fail-Closed (0 GetDisplay mask) */
    EGLAttrib bad_al64[] = { (EGLAttrib)0xBAD0, 1, (EGLAttrib)EGL_NONE };
    EGLint bad_al32[] = { 0xBAD0, 1, EGL_NONE };
    assert(eglGetPlatformDisplay(EGL_PLATFORM_OHOS_KHR, bogus_nd, bad_al64) == EGL_NO_DISPLAY);
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_OHOS_KHR, bogus_nd, bad_al32) == EGL_NO_DISPLAY);
    assert(eglGetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA, NULL, bad_al64) == EGL_NO_DISPLAY);
    assert(__atomic_load_n(&g_mesa_getdpy_calls, __ATOMIC_RELAXED) == 0);

    /* 4e. NULL native window MUST Fail-Closed */
    typedef EGLSurface (*pfn_pws_ext_t)(EGLDisplay, EGLConfig, void *, const EGLint *);
    pfn_pws_ext_t fn_pws_ext = (pfn_pws_ext_t)(void *)eglGetProcAddress("eglCreatePlatformWindowSurfaceEXT");
    assert(eglCreatePlatformWindowSurface(k_dpy_surfaceless_core, (EGLConfig)1, NULL, NULL) == EGL_NO_SURFACE);
    assert(fn_pws_ext(k_dpy_surfaceless_core, (EGLConfig)1, NULL, NULL) == EGL_NO_SURFACE);
    assert(g_mock_nw_set_calls == 0);

    /* 4f. NULL procname and all-NULL backend dispatch table Fail-Closed */
    assert(eglGetProcAddress(NULL) == NULL);
    dijun_egl_test_bind_panvk_full_mock(1, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    assert(eglGetDisplay(bogus_nd) == EGL_NO_DISPLAY);
    assert(eglGetPlatformDisplay(EGL_PLATFORM_OHOS_KHR, bogus_nd, NULL) == EGL_NO_DISPLAY);
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_OHOS_KHR, bogus_nd, NULL) == EGL_NO_DISPLAY);
    assert(eglInitialize(k_dpy_surfaceless_core, NULL, NULL) == EGL_FALSE);
    assert(strcmp(eglQueryString(k_dpy_surfaceless_core, EGL_EXTENSIONS), "") == 0);
    assert(eglCreateImage(k_dpy_surfaceless_core, NULL, EGL_NATIVE_BUFFER_OHOS, &fd0, NULL) == EGL_NO_IMAGE);
    assert(eglDestroyImage(k_dpy_surfaceless_core, k_img_core) == EGL_FALSE);
    assert(eglGetProcAddress("eglUnknownExt") == NULL);

    dijun_egl_test_bind_panvk_full_mock(0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    assert(count_open_fds() == fd0);
    printf("[OK] G2NEXT-T4 panvk_fail_closed_negatives (0xDEAD/GBM, 0x313F+NULL/bad, bad attrs, NULL nwin/backend, fd_delta=0)\n");
}

static void *t5_concurrent_worker(void *arg) {
    (void)arg;
    typedef EGLDisplay (*pfn_gpde_t)(EGLenum, void *, const EGLint *);
    typedef EGLImage (*pfn_img_khr_t)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLint *);
    pfn_gpde_t fn_gpde = (pfn_gpde_t)(void *)eglGetProcAddress("eglGetPlatformDisplayEXT");
    pfn_img_khr_t fn_img = (pfn_img_khr_t)(void *)eglGetProcAddress("eglCreateImageKHR");
    assert(fn_gpde == eglGetPlatformDisplayEXT && fn_img != NULL);

    int fake_buf = 7;
    const EGLint empty32[] = { EGL_NONE };
    for (int i = 0; i < 64; ++i) {
        EGLenum p = (i % 3 == 0) ? EGL_PLATFORM_OHOS_KHR
                  : ((i % 3 == 1) ? EGL_PLATFORM_SURFACELESS_MESA : 0U);
        assert(fn_gpde(p, (void *)(uintptr_t)0x555ULL, empty32) == k_dpy_surfaceless_ext);
        assert(eglGetPlatformDisplay(p, (void *)(uintptr_t)0x666ULL, NULL) == k_dpy_surfaceless_core);
        assert(eglGetPlatformDisplay(EGL_PLATFORM_DEVICE_EXT, k_valid_device, NULL) == k_dpy_device_core);
        assert(eglGetPlatformDisplay(0xDEADU, NULL, NULL) == EGL_NO_DISPLAY);
        assert(eglGetDisplay((void *)(uintptr_t)0x777ULL) == k_dpy_legacy);
        assert(fn_img(k_dpy_surfaceless_ext, NULL, EGL_NATIVE_BUFFER_ANDROID, &fake_buf, empty32) == k_img_khr);
    }
    return NULL;
}

static void test_t5_panvk_8thread_tsan_stress(void) {
    const int fd0 = count_open_fds();
    __atomic_store_n(&g_mesa_ext_enable, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mesa_ext_fail, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mesa_core_fail, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mesa_img_khr_enable, 1, __ATOMIC_RELEASE);
    dijun_egl_test_bind_panvk_full_mock(
        1, strict_mesa_get_display, strict_mesa_get_platform_display,
        strict_mesa_initialize, strict_mesa_create_window_surface,
        strict_mesa_create_plat_window_surface, strict_mesa_destroy_surface,
        strict_mesa_create_image_core, strict_mesa_destroy_image,
        strict_mesa_query_string, strict_mesa_gpa, NULL);
    reset_counters();

    pthread_t th[8];
    for (int i = 0; i < 8; ++i) {
        assert(pthread_create(&th[i], NULL, t5_concurrent_worker, NULL) == 0);
    }
    for (int i = 0; i < 8; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    assert(__atomic_load_n(&g_mesa_ext_calls, __ATOMIC_RELAXED) == 8 * 64);
    assert(__atomic_load_n(&g_mesa_getdpy_calls, __ATOMIC_RELAXED) == 8 * 64);
    assert(__atomic_load_n(&g_mesa_img_khr_calls, __ATOMIC_RELAXED) == 8 * 64);

    dijun_egl_test_bind_panvk_full_mock(0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    assert(count_open_fds() == fd0);
    printf("[OK] G2NEXT-T5 panvk_8thread_tsan_stress (8Tx64 mixed positive+negative+image, fd_delta=0)\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    test_t1_panvk_platform_translation_and_display_norm();
    test_t2_panvk_32bit_attribs_and_fallback_tiers();
    test_t3_panvk_gpa_interception_and_image_khr();
    test_t4_panvk_fail_closed_negatives();
    test_t5_panvk_8thread_tsan_stress();
    printf("TEST_R4P9_G2_NEXT_PANVK_FALLBACK_EGL=PASS\n");
    return 0;
}
