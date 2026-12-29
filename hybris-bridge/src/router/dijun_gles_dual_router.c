/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "dijun_bionic_loader.h"
#include "dijun_gpu_router.h"
#include "dijun_hybris_lazy.h"
#include "dijun_mali_trace.h"
#include "dijun_tcb.h"

#include "dijun_gles_syms.inc"

#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(DIJUN_GLES_GENERATED_SYM_COUNT == DIJUN_GLES_DUAL_SYM_COUNT,
               "GLES symbol count must match header constant 358");

void *g_dijun_gles_targets[DIJUN_GLES_DUAL_SYM_COUNT];

static pthread_mutex_t g_gles_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_gles_inited = 0;
static void *g_fb_gles_hdl = NULL;

typedef void (*dijun_gles_debug_proc_t)(uint32_t source, uint32_t type, uint32_t id,
                                        uint32_t severity, int32_t length,
                                        const char *message, const void *userParam);
typedef void (*pfn_gles_debug_msg_cb_t)(dijun_gles_debug_proc_t, const void *);

static pfn_gles_debug_msg_cb_t g_mali_gles_debug_cb_core = NULL;
static pfn_gles_debug_msg_cb_t g_mali_gles_debug_cb_khr = NULL;
static void *(*g_gles_test_wrap_host_hook)(void *) = NULL;
static int g_gles_test_wrap_host_override = 0;

static void *gles_wrap_host_fn(void *fn) {
    if (!fn) return NULL;
    if (__atomic_load_n(&g_gles_test_wrap_host_override, __ATOMIC_ACQUIRE)) {
        void *(*hook)(void *) = __atomic_load_n(&g_gles_test_wrap_host_hook, __ATOMIC_ACQUIRE);
        return hook ? hook(fn) : NULL;
    }
    return dijun_tramp_wrap_host_fn(fn);
}

static void gles_debug_cb_common(pfn_gles_debug_msg_cb_t mali_fn, const char *sym,
                                 dijun_gles_debug_proc_t callback, const void *userParam) {
    if (!mali_fn) {
        return;
    }
    dijun_gles_debug_proc_t wrapped_cb = NULL;
    if (callback) {
        void *w = gles_wrap_host_fn((void *)callback);
        if (!w) {
            dijun_trace_logf("GLES_DBG", -1, "Fail-Closed: host trampoline wrap failed for %s", sym);
            return;
        }
        wrapped_cb = (dijun_gles_debug_proc_t)w;
    }
    mali_fn(wrapped_cb, userParam);
}

static void dijun_gles_wrap_debug_message_callback(dijun_gles_debug_proc_t cb, const void *up) {
    pfn_gles_debug_msg_cb_t fn = __atomic_load_n(&g_mali_gles_debug_cb_core, __ATOMIC_ACQUIRE);
    gles_debug_cb_common(fn, "glDebugMessageCallback", cb, up);
}

static void dijun_gles_wrap_debug_message_callback_khr(dijun_gles_debug_proc_t cb, const void *up) {
    pfn_gles_debug_msg_cb_t fn = __atomic_load_n(&g_mali_gles_debug_cb_khr, __ATOMIC_ACQUIRE);
    gles_debug_cb_common(fn, "glDebugMessageCallbackKHR", cb, up);
}

/* BH#13 Null-Safe Stub: MUST explicitly return 0 (clearing AArch64 x0 and v0) so pointer-returning
 * GLES entrypoints such as glGetString(0x1f01) safely return NULL instead of leaving the caller's
 * first argument in x0 and crashing in printf("%s") with SIGSEGV@0x1f00! */
static uintptr_t gles_noop_stub(void) {
#if defined(__aarch64__)
    __asm__ volatile("movi v0.2d, #0" ::: "v0");
#endif
    return 0U;
}

static void publish_gles_table_unlocked(void *const tmp[DIJUN_GLES_DUAL_SYM_COUNT]) {
    for (size_t i = 0; i < DIJUN_GLES_DUAL_SYM_COUNT; ++i) {
        __atomic_store_n(&g_dijun_gles_targets[i],
                         tmp[i] ? tmp[i] : (void *)gles_noop_stub,
                         __ATOMIC_RELEASE);
    }
}

static void publish_gles_noop_unlocked(void) {
    for (size_t i = 0; i < DIJUN_GLES_DUAL_SYM_COUNT; ++i) {
        __atomic_store_n(&g_dijun_gles_targets[i], (void *)gles_noop_stub, __ATOMIC_RELEASE);
    }
}

static void load_fallback_gles_unlocked(dijun_router_decision_t *dec, int gles_ver, const char *why) {
    if (why && why[0]) {
        dijun_router_mark_fallback(dec, why);
    }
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
        env_pri, data_pri, sb_pri, ven_pri, "dijun_gles_ensure_slot", (const void *)dijun_gles_ensure_slot);
    if (!h) {
        h = dijun_open_panvk_fallback_so(
            env_sec, data_sec, sb_sec, ven_sec, "dijun_gles_ensure_slot", (const void *)dijun_gles_ensure_slot);
    }
    if (!h) {
        dijun_trace_logf("GLES_FB", -1, "dlopen fallback GLESv%d unavailable", gles_ver);
        publish_gles_noop_unlocked();
        return;
    }
    g_fb_gles_hdl = h;
    void *tmp[DIJUN_GLES_DUAL_SYM_COUNT];
    for (size_t i = 0; i < DIJUN_GLES_DUAL_SYM_COUNT; ++i) {
        tmp[i] = dlsym(h, g_dijun_gles_sym_names[i]);
    }
    publish_gles_table_unlocked(tmp);
}

static int load_angle_gles_unlocked(int auto_fallback_allowed, char *reason_out, size_t reason_cap) {
    void *vk_h = NULL;
    void *gles_h = NULL;
    void *egl_h = NULL;
    /* P0-2: Share the exact process-level atomic triad latch (validates VK+GLES+EGL). */
    int st = dijun_angle_triad_resolve_once(auto_fallback_allowed,
                                            "dijun_gles_ensure_slot",
                                            (const void *)dijun_gles_ensure_slot,
                                            &vk_h, &gles_h, &egl_h,
                                            reason_out, reason_cap);
    if (st != DIJUN_ANGLE_TRIAD_READY || !gles_h) {
        return st;
    }
    /* P0-5: Stage all 358 lookups locally BEFORE publishing to g_dijun_gles_targets[]. */
    void *tmp[DIJUN_GLES_DUAL_SYM_COUNT];
    size_t resolved = 0U;
    for (size_t i = 0; i < DIJUN_GLES_DUAL_SYM_COUNT; ++i) {
        tmp[i] = dlsym(gles_h, g_dijun_gles_sym_names[i]);
        if (tmp[i]) resolved++;
    }
    if (resolved == 0U) {
        if (reason_out && reason_cap) {
            snprintf(reason_out, reason_cap, "angle_gles_syms_missing");
        }
        return auto_fallback_allowed
            ? DIJUN_ANGLE_TRIAD_FALLBACK_MALI
            : DIJUN_ANGLE_TRIAD_FAIL_CLOSED;
    }
    publish_gles_table_unlocked(tmp);
    return DIJUN_ANGLE_TRIAD_READY;
}

static void init_gles_dual_unlocked(int gles_ver) {
    dijun_router_decision_t dec;
    dijun_router_eval(NULL, NULL, &dec);
    dijun_trace_logf("GLES_INIT", (int32_t)dec.selected_engine,
                     "ver=%d proc=%s engine=%s reason=%s",
                     gles_ver, dec.proc_name,
                     dijun_router_engine_name(dec.selected_engine),
                     dec.reason);

    if (dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK) {
        load_fallback_gles_unlocked(&dec, gles_ver, NULL);
        __atomic_store_n(&g_gles_inited, 1, __ATOMIC_RELEASE);
        return;
    }

    if (dec.selected_engine == DIJUN_ENGINE_ANGLE_PANVK) {
        char areason[64] = {0};
        int ast = load_angle_gles_unlocked(dec.auto_fallback_allowed, areason, sizeof(areason));
        if (ast == DIJUN_ANGLE_TRIAD_READY) {
            dijun_trace_logf("GLES_INIT", (int32_t)DIJUN_ENGINE_ANGLE_PANVK,
                             "ver=%d angle_panvk_ready", gles_ver);
            __atomic_store_n(&g_gles_inited, 1, __ATOMIC_RELEASE);
            return;
        }
        if (ast == DIJUN_ANGLE_TRIAD_FALLBACK_MALI || dec.auto_fallback_allowed) {
            dijun_router_mark_mali_fallback(&dec, areason[0] ? areason : "angle_load_failed");
            dec.auto_fallback_allowed = 0; /* single-hop angle -> mali only */
            /* Fall through directly into Mali initialization below */
        } else {
            dijun_trace_logf("GLES_ANGLE_FAIL", -1, "ver=%d reason=%s action=fail_closed",
                             gles_ver, areason[0] ? areason : "angle_load_failed");
            publish_gles_noop_unlocked();
            __atomic_store_n(&g_gles_inited, 1, __ATOMIC_RELEASE);
            return;
        }
    }

    if (dijun_router_begin_mali_init(&dec) != 0) {
        load_fallback_gles_unlocked(&dec, gles_ver, NULL);
        __atomic_store_n(&g_gles_inited, 1, __ATOMIC_RELEASE);
        return;
    }

    char err[256] = {};
    dijun_mali_runtime_t *rt = dijun_mali_runtime_acquire(err, sizeof(err));
    if (!rt) {
        dijun_trace_logf("GLES_INIT", -1, "ver=%d mali_runtime_acquire failed: %s",
                         gles_ver, err[0] ? err : "mali_runtime_acquire_failed");
        if (dec.fallback_triggered) {
            dijun_trace_logf("GLES_ANGLE_FB", -1, "ver=%d mali_fallback_acquire_failed action=fail_closed", gles_ver);
            publish_gles_noop_unlocked();
            __atomic_store_n(&g_gles_inited, 1, __ATOMIC_RELEASE);
            return;
        }
        if (dec.auto_fallback_allowed) {
            dijun_router_end_mali_init(&dec, 0, err[0] ? err : "mali_runtime_acquire_failed");
            load_fallback_gles_unlocked(&dec, gles_ver, NULL);
        } else {
            dijun_router_end_mali_init(&dec, 0, "mali_only_acquire_failed");
            publish_gles_noop_unlocked();
        }
        __atomic_store_n(&g_gles_inited, 1, __ATOMIC_RELEASE);
        return;
    }

    typedef void *(*gpa_fn_t)(const char *);
    gpa_fn_t fn_gpa = (gpa_fn_t)dijun_bionic_ns_dlsym_wrapped(rt->ns, rt->mali_dso, "eglGetProcAddress");
    void *tmp[DIJUN_GLES_DUAL_SYM_COUNT];
    size_t resolved = 0;
    for (size_t i = 0; i < DIJUN_GLES_DUAL_SYM_COUNT; ++i) {
        const char *nm = g_dijun_gles_sym_names[i];
        void *w = dijun_bionic_ns_dlsym_wrapped(rt->ns, rt->mali_dso, nm);
        if (!w && fn_gpa) {
            void *raw = fn_gpa(nm);
            if (raw) w = dijun_tramp_wrap_bionic_fn(raw);
        }
        if (w) {
            resolved++;
            if (strcmp(nm, "glDebugMessageCallback") == 0) {
                __atomic_store_n(&g_mali_gles_debug_cb_core, (pfn_gles_debug_msg_cb_t)w, __ATOMIC_RELEASE);
                w = (void *)dijun_gles_wrap_debug_message_callback;
            } else if (strcmp(nm, "glDebugMessageCallbackKHR") == 0) {
                __atomic_store_n(&g_mali_gles_debug_cb_khr, (pfn_gles_debug_msg_cb_t)w, __ATOMIC_RELEASE);
                w = (void *)dijun_gles_wrap_debug_message_callback_khr;
            }
        }
        tmp[i] = w;
    }

    if (resolved == 0) {
        if (dec.auto_fallback_allowed) {
            dijun_router_end_mali_init(&dec, 0, "mali_gles_symbols_missing");
            load_fallback_gles_unlocked(&dec, gles_ver, NULL);
            __atomic_store_n(&g_gles_inited, 1, __ATOMIC_RELEASE);
            return;
        }
    }

    publish_gles_table_unlocked(tmp);
    dijun_router_end_mali_init(&dec, 1, NULL);
    __atomic_store_n(&g_gles_inited, 1, __ATOMIC_RELEASE);
}

void *dijun_gles_ensure_slot(uint32_t slot_idx, int gles_ver) {
    if (slot_idx >= DIJUN_GLES_DUAL_SYM_COUNT) {
        return (void *)gles_noop_stub;
    }
    /* P0-5: NEVER read g_dijun_gles_targets[] lock-free before g_gles_inited is released! */
    if (__atomic_load_n(&g_gles_inited, __ATOMIC_ACQUIRE) != 0) {
        void *cur = __atomic_load_n(&g_dijun_gles_targets[slot_idx], __ATOMIC_ACQUIRE);
        if (cur) return cur;
    }

    pthread_mutex_lock(&g_gles_lock);
    if (__atomic_load_n(&g_gles_inited, __ATOMIC_RELAXED) == 0) {
        init_gles_dual_unlocked(gles_ver);
    }
    void *cur = __atomic_load_n(&g_dijun_gles_targets[slot_idx], __ATOMIC_RELAXED);
    pthread_mutex_unlock(&g_gles_lock);
    return cur ? cur : (void *)gles_noop_stub;
}

const char *dijun_gles_slot_name(uint32_t slot_idx) {
    if (slot_idx >= DIJUN_GLES_DUAL_SYM_COUNT) return NULL;
    return g_dijun_gles_sym_names[slot_idx];
}

void dijun_gles_reset_for_test(void) {
    pthread_mutex_lock(&g_gles_lock);
    for (size_t i = 0; i < DIJUN_GLES_DUAL_SYM_COUNT; ++i) {
        __atomic_store_n(&g_dijun_gles_targets[i], NULL, __ATOMIC_RELEASE);
    }
    if (g_fb_gles_hdl) {
        dlclose(g_fb_gles_hdl);
        g_fb_gles_hdl = NULL;
    }
    dijun_angle_triad_reset_for_test();
    __atomic_store_n(&g_mali_gles_debug_cb_core, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mali_gles_debug_cb_khr, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_gles_test_wrap_host_override, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_gles_test_wrap_host_hook, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_gles_inited, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_gles_lock);
}

void dijun_gles_test_bind_mali_debug_mock(
    pfn_gles_debug_msg_cb_t raw_core,
    pfn_gles_debug_msg_cb_t raw_khr,
    int override_wrap_host,
    void *(*wrap_host_hook)(void *)) {
    pthread_mutex_lock(&g_gles_lock);
    for (size_t i = 0; i < DIJUN_GLES_DUAL_SYM_COUNT; ++i) {
        if (raw_core && strcmp(g_dijun_gles_sym_names[i], "glDebugMessageCallback") == 0) {
            __atomic_store_n(&g_dijun_gles_targets[i],
                             (void *)dijun_gles_wrap_debug_message_callback,
                             __ATOMIC_RELEASE);
        } else {
            __atomic_store_n(&g_dijun_gles_targets[i], (void *)gles_noop_stub, __ATOMIC_RELEASE);
        }
    }
    __atomic_store_n(&g_mali_gles_debug_cb_core, raw_core, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mali_gles_debug_cb_khr, raw_khr, __ATOMIC_RELEASE);
    __atomic_store_n(&g_gles_test_wrap_host_hook, wrap_host_hook, __ATOMIC_RELEASE);
    __atomic_store_n(&g_gles_test_wrap_host_override, override_wrap_host ? 1 : 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_gles_inited, (raw_core || raw_khr) ? 1 : 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_gles_lock);
}

void *dijun_gles_test_get_debug_khr_wrapper(void) {
    return (void *)dijun_gles_wrap_debug_message_callback_khr;
}
