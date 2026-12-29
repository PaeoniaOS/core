/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
/*
 * dijun_gles_lazy_loader.c - Self-contained isolated_gpu-safe GLESv2/v3 dual dispatcher.
 *
 * Linked directly into libGLESv2_dijun_dual.so and libGLESv3_dijun_dual.so with
 * ZERO DT_NEEDED on libdijun_mali_hybris.so (libc.so only).
 *
 * - Normal / appspawn processes: lazily dlopen()s libdijun_mali_hybris.so, delegates
 *   router + Mali/PanVK dispatch table population to hybris, and copies all 358 slots
 *   into local hidden g_dijun_gles_targets[] for zero-overhead subsequent calls.
 * - isolated_gpu sandboxes (no /data/vendor): dlopen(libdijun_mali_hybris.so) fails
 *   cleanly and this loader silently binds all 358 slots directly to stock PanVK
 *   libGLESv{2,3}_panvk_fallback.so (from /data/vendor/.../fallback or /dev/dijun_gpu_fb/).
 */
#include "dijun_gpu_router.h"
#include "dijun_hybris_lazy.h"

#include "dijun_gles_syms.inc"

#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(DIJUN_GLES_GENERATED_SYM_COUNT == DIJUN_GLES_DUAL_SYM_COUNT,
               "GLES symbol count must match header constant 358");

#ifdef DIJUN_GLES_LAZY_HOST_EXPORT
#define DIJUN_GLES_VIS __attribute__((visibility("default")))
#define DIJUN_GLES_SELF_PROBE_SYM "dijun_gles_ensure_slot"
#else
#define DIJUN_GLES_VIS __attribute__((visibility("hidden")))
#define DIJUN_GLES_SELF_PROBE_SYM "glClear"
#endif

DIJUN_GLES_VIS void *g_dijun_gles_targets[DIJUN_GLES_DUAL_SYM_COUNT];

static pthread_mutex_t g_lazy_gles_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_lazy_gles_inited = 0;
static void *g_lazy_fb_hdl = NULL;

static uintptr_t dijun_lazy_gles_noop_stub(void) {
#if defined(__aarch64__)
    __asm__ volatile("movi v0.2d, #0" ::: "v0");
#endif
    return 0U;
}

static void *open_stock_gles_fallback(int gles_ver) {
    const char *env_pri = (gles_ver == 3) ? "DIJUN_GLESV3_FALLBACK_PATH" : "DIJUN_GLESV2_FALLBACK_PATH";
    const char *env_sec = (gles_ver == 3) ? "DIJUN_GLESV2_FALLBACK_PATH" : "DIJUN_GLESV3_FALLBACK_PATH";
    const char *data_pri = (gles_ver == 3) ? DIJUN_GLESV3_FALLBACK_DEFAULT : DIJUN_GLESV2_FALLBACK_DEFAULT;
    const char *data_sec = (gles_ver == 3) ? DIJUN_GLESV2_FALLBACK_DEFAULT : DIJUN_GLESV3_FALLBACK_DEFAULT;
    const char *sb_pri = (gles_ver == 3) ? "libGLESv3_panvk_fallback.so" : "libGLESv2_panvk_fallback.so";
    const char *sb_sec = (gles_ver == 3) ? "libGLESv2_panvk_fallback.so" : "libGLESv3_panvk_fallback.so";
    const char *ven_pri = (gles_ver == 3)
        ? "/vendor/lib64/passthrough/libGLESv3_impl.so"
        : "/vendor/lib64/passthrough/libGLESv2_impl.so";
    const char *ven_sec = (gles_ver == 3)
        ? "/vendor/lib64/passthrough/libGLESv2_impl.so"
        : "/vendor/lib64/passthrough/libGLESv3_impl.so";

    void *h = dijun_open_panvk_fallback_so(
        env_pri, data_pri, sb_pri, ven_pri, DIJUN_GLES_SELF_PROBE_SYM, (const void *)dijun_lazy_gles_noop_stub);
    if (!h) {
        h = dijun_open_panvk_fallback_so(
            env_sec, data_sec, sb_sec, ven_sec, DIJUN_GLES_SELF_PROBE_SYM, (const void *)dijun_lazy_gles_noop_stub);
    }
    return h;
}

static void populate_from_stock_fallback_unlocked(int gles_ver) {
    void *h = open_stock_gles_fallback(gles_ver);
    if (!h) {
        for (size_t i = 0; i < DIJUN_GLES_DUAL_SYM_COUNT; ++i) {
            __atomic_store_n(&g_dijun_gles_targets[i], (void *)dijun_lazy_gles_noop_stub, __ATOMIC_RELEASE);
        }
        return;
    }
    g_lazy_fb_hdl = h;
    for (size_t i = 0; i < DIJUN_GLES_DUAL_SYM_COUNT; ++i) {
        void *fn = dlsym(h, g_dijun_gles_sym_names[i]);
        __atomic_store_n(&g_dijun_gles_targets[i], fn ? fn : (void *)dijun_lazy_gles_noop_stub, __ATOMIC_RELEASE);
    }
}

static void init_gles_lazy_unlocked(uint32_t slot_idx, int gles_ver) {
    void *hybris_h = dijun_hybris_lazy_dlopen();
    if (hybris_h) {
        typedef void *(*pfn_ensure_t)(uint32_t, int);
        pfn_ensure_t fn_ensure = (pfn_ensure_t)dlsym(hybris_h, "dijun_gles_ensure_slot");
        void **hybris_tbl = (void **)dlsym(hybris_h, "g_dijun_gles_targets");
        if (fn_ensure && hybris_tbl) {
            (void)fn_ensure(slot_idx, gles_ver);
            for (size_t i = 0; i < DIJUN_GLES_DUAL_SYM_COUNT; ++i) {
                void *t = __atomic_load_n(&hybris_tbl[i], __ATOMIC_ACQUIRE);
                __atomic_store_n(&g_dijun_gles_targets[i], t ? t : (void *)dijun_lazy_gles_noop_stub, __ATOMIC_RELEASE);
            }
            __atomic_store_n(&g_lazy_gles_inited, 1, __ATOMIC_RELEASE);
            return;
        }
    }
    /* isolated_gpu or unavailable /data/vendor: silent lossless PanVK passthrough */
    populate_from_stock_fallback_unlocked(gles_ver);
    __atomic_store_n(&g_lazy_gles_inited, 1, __ATOMIC_RELEASE);
}

DIJUN_GLES_VIS void *dijun_gles_ensure_slot(uint32_t slot_idx, int gles_ver) {
    if (slot_idx >= DIJUN_GLES_DUAL_SYM_COUNT) {
        return (void *)dijun_lazy_gles_noop_stub;
    }
    if (__atomic_load_n(&g_lazy_gles_inited, __ATOMIC_ACQUIRE) != 0) {
        void *cur = __atomic_load_n(&g_dijun_gles_targets[slot_idx], __ATOMIC_ACQUIRE);
        if (cur) return cur;
    }

    pthread_mutex_lock(&g_lazy_gles_lock);
    if (__atomic_load_n(&g_lazy_gles_inited, __ATOMIC_RELAXED) == 0) {
        init_gles_lazy_unlocked(slot_idx, gles_ver);
    }
    void *cur = __atomic_load_n(&g_dijun_gles_targets[slot_idx], __ATOMIC_RELAXED);
    pthread_mutex_unlock(&g_lazy_gles_lock);
    return cur ? cur : (void *)dijun_lazy_gles_noop_stub;
}

#ifdef DIJUN_GLES_LAZY_HOST_EXPORT
DIJUN_GLES_VIS void *dijun_gles_lazy_lookup_by_name_for_test(const char *sym_name, int gles_ver) {
    if (!sym_name) return NULL;
    for (uint32_t i = 0; i < DIJUN_GLES_DUAL_SYM_COUNT; ++i) {
        if (strcmp(g_dijun_gles_sym_names[i], sym_name) == 0) {
            return dijun_gles_ensure_slot(i, gles_ver);
        }
    }
    return NULL;
}

DIJUN_GLES_VIS int dijun_gles_lazy_is_noop_for_test(const void *fn) {
    return fn == (const void *)dijun_lazy_gles_noop_stub;
}

DIJUN_GLES_VIS void dijun_gles_lazy_reset_for_test(void) {
    pthread_mutex_lock(&g_lazy_gles_lock);
    for (size_t i = 0; i < DIJUN_GLES_DUAL_SYM_COUNT; ++i) {
        __atomic_store_n(&g_dijun_gles_targets[i], NULL, __ATOMIC_RELEASE);
    }
    if (g_lazy_fb_hdl) {
        dlclose(g_lazy_fb_hdl);
        g_lazy_fb_hdl = NULL;
    }
    __atomic_store_n(&g_lazy_gles_inited, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_lazy_gles_lock);
}
#endif
