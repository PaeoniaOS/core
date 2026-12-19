/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_HYBRIS_LAZY_H
#define DIJUN_HYBRIS_LAZY_H

/*
 * Stage P3 isolated_gpu-safe lazy dlopen loader for libdijun_mali_hybris.so.
 *
 * Real-device precheck (#85/#87) confirmed nwebspawn isolated_gpu sandboxes
 * (appdata-sandbox-isolated.json) do NOT mount /data/vendor, while mapping
 * /vendor/lib64/passthrough/lib{EGL,GLESv2,GLESv3}_impl.so & libvulkan_panfrost.so
 * and recursively bind-mounting /dev.
 *
 * Therefore none of the 4 routing .so overlays may carry a hard DT_NEEDED
 * on libdijun_mali_hybris.so. Instead they lazily dlopen() it and, whenever
 * unavailable, silently and losslessly pass through to stock PanVK via
 * /data/vendor/dijun/mali_hybris/fallback/ or /dev/dijun_gpu_fb/.
 */

#include "dijun_bionic_abi.h"
#include "dijun_bionic_loader.h"
#include "dijun_gpu_router.h"
#include "dijun_ohos_wsi_bridge.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DIJUN_HYBRIS_SO_DEFAULT      "/data/vendor/dijun/mali_hybris/lib64/libdijun_mali_hybris.so"
#define DIJUN_HYBRIS_SO_VENDOR_SUB   "/vendor/lib64/mali_hybris/libdijun_mali_hybris.so"
#define DIJUN_HYBRIS_SO_VENDOR_ROOT  "/vendor/lib64/libdijun_mali_hybris.so"
#define DIJUN_SANDBOX_FB_DIR_DEFAULT "/dev/dijun_gpu_fb"

/* BH#13 Guard: Reject 0-byte / truncated (< 4096B) / non-ELF shadow files in writable
 * Tier-1 (/data/vendor/dijun/mali_hybris/...) so stale empty files never mask real
 * /vendor/lib64/mali_hybris/fallback/ libraries! */
static inline int dijun_is_usable_dso_file(const char *path) {
    if (!path || !path[0]) return 0;
    if (strchr(path, '/') == NULL) {
        return 1; /* Bare library name searched via DT_RUNPATH */
    }
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    if (!S_ISREG(st.st_mode) || st.st_size <= 4096) return 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    unsigned char hdr[4] = {0, 0, 0, 0};
    ssize_t n = read(fd, hdr, sizeof(hdr));
    close(fd);
    return (n == 4 && hdr[0] == 0x7fU && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F') ? 1 : 0;
}

/* W49F BUG-GFX-00 Guard: Hotbind paths under /data/vendor are NEVER probed by default;
 * only when explicit debug env DIJUN_MALI_ALLOW_HOTBIND=1 is set AND faccessat(..., X_OK)==0! */
static inline int dijun_hotbind_debug_enabled(void) {
    const char *v = getenv("DIJUN_MALI_ALLOW_HOTBIND");
    return (v && (strcmp(v, "1") == 0 || strcmp(v, "true") == 0)) ? 1 : 0;
}

static inline int dijun_is_hotbind_exec_dso_file(const char *path) {
    if (!dijun_is_usable_dso_file(path)) return 0;
    if (strchr(path, '/') != NULL && faccessat(AT_FDCWD, path, X_OK, 0) != 0) {
        return 0;
    }
    return 1;
}

typedef struct dijun_hybris_api {
    void *hdl;

    /* Router + runtime + Bionic loader + trampolines + trace */
    void (*router_eval)(const char *, const char *, dijun_router_decision_t *);
    void (*router_mark_fallback)(dijun_router_decision_t *, const char *);
    const char *(*router_engine_name)(dijun_gpu_engine_t);
    int (*router_begin_mali_init)(dijun_router_decision_t *);
    void (*router_end_mali_init)(dijun_router_decision_t *, int, const char *);
    dijun_mali_runtime_t *(*mali_runtime_acquire)(char *, size_t);
    void *(*bionic_ns_dlsym_wrapped)(dijun_bionic_namespace_t *, dijun_bionic_dso_t *, const char *);
    void *(*bionic_ns_dlsym_raw)(dijun_bionic_namespace_t *, dijun_bionic_dso_t *, const char *);
    void *(*tramp_wrap_bionic_fn)(void *);
    void *(*tramp_wrap_host_fn)(void *);
    void (*trace_logf)(const char *, int32_t, const char *, ...);

    /* EGL WSI bridge */
    bionic_ANativeWindow_t *(*ohos_wrap_window)(void *);
    void (*ohos_release_wrapped_window)(bionic_ANativeWindow_t *);
    bionic_ANativeWindowBuffer_t *(*ohos_wrap_buffer_to_nwb)(void *);
    void (*ohos_release_nwb)(bionic_ANativeWindowBuffer_t *);

    /* Vulkan WSI + DPU modifier + semaphore ledger bridge */
    bionic_native_handle_t *(*ohos_native_handle_from_oh)(void *, bionic_AHardwareBuffer_t **);
    int (*ohos_query_handle_meta)(const bionic_native_handle_t *, dijun_shim_buffer_meta_t *);
    bionic_AHardwareBuffer_t *(*ohos_wrap_native_buffer)(void *, const dijun_ohos_buffer_handle_t *);
    void *(*ohos_unwrap_native_buffer)(bionic_AHardwareBuffer_t *);
    void *(*ohos_wsi_lookup_symbol)(const char *);
    uint64_t (*usage_android_to_ohos)(uint64_t);
    int (*dpu_d1p_is_mod_supported)(int32_t, uint64_t);
    void (*sem_ledger_track_create)(uint64_t, int);
    void (*sem_ledger_track_destroy)(uint64_t);
    void (*sem_ledger_on_submit)(const uint64_t *, uint32_t, const uint64_t *, uint32_t);
    int (*sem_ledger_export_or_synth_fd)(uint64_t,
                                         int (*)(uint64_t, int *, void *),
                                         void *,
                                         int *,
                                         int *);
} dijun_hybris_api_t;

static inline void *dijun_hybris_lazy_dlopen(void) {
    const char *env_p = getenv("DIJUN_MALI_HYBRIS_SO_PATH");
    if (env_p && env_p[0]) {
        if (strcmp(env_p, "none") == 0) {
            return NULL;
        }
        if (!dijun_is_usable_dso_file(env_p)) {
            return NULL;
        }
        return dlopen(env_p, RTLD_NOW | RTLD_LOCAL);
    }
    void *h = NULL;
    /* Optional debug hotbind ONLY when DIJUN_MALI_ALLOW_HOTBIND=1 AND faccessat(..., X_OK)==0;
     * if dlopen fails (e.g. SELinux PROT_EXEC EACCES), automatically fall back to /vendor/lib64! */
    if (dijun_hotbind_debug_enabled()) {
        const char *staged_p = getenv("DIJUN_HYBRIS_STAGED_SO_PATH");
        if (!staged_p || !staged_p[0]) {
            staged_p = DIJUN_HYBRIS_SO_DEFAULT;
        }
        if (dijun_is_hotbind_exec_dso_file(staged_p)) {
            h = dlopen(staged_p, RTLD_NOW | RTLD_LOCAL);
            if (h) {
                return h;
            }
        }
    }
    /* Tier 1 (Default Primary): Solidified /vendor/lib64/mali_hybris/ (100% empty-/data & Enforcing=1 safe) */
    const char *vdir = getenv("DIJUN_MALI_VENDOR_DIR");
    if (vdir && vdir[0]) {
        if (strcmp(vdir, "none") == 0) {
            return NULL;
        }
        char vsub[512];
        char vroot[512];
        snprintf(vsub, sizeof(vsub), "%s/mali_hybris/libdijun_mali_hybris.so", vdir);
        snprintf(vroot, sizeof(vroot), "%s/libdijun_mali_hybris.so", vdir);
        if (dijun_is_usable_dso_file(vsub)) {
            h = dlopen(vsub, RTLD_NOW | RTLD_LOCAL);
            if (h) return h;
        }
        if (dijun_is_usable_dso_file(vroot)) {
            h = dlopen(vroot, RTLD_NOW | RTLD_LOCAL);
            if (h) return h;
        }
    } else {
        if (dijun_is_usable_dso_file(DIJUN_HYBRIS_SO_VENDOR_SUB)) {
            h = dlopen(DIJUN_HYBRIS_SO_VENDOR_SUB, RTLD_NOW | RTLD_LOCAL);
            if (h) return h;
        }
        if (dijun_is_usable_dso_file(DIJUN_HYBRIS_SO_VENDOR_ROOT)) {
            h = dlopen(DIJUN_HYBRIS_SO_VENDOR_ROOT, RTLD_NOW | RTLD_LOCAL);
            if (h) return h;
        }
    }
    /* Tier 2: DT_RUNPATH ($ORIGIN:/vendor/lib64/mali_hybris:/vendor/lib64) */
    return dlopen("libdijun_mali_hybris.so", RTLD_NOW | RTLD_LOCAL);
}

static inline int dijun_hybris_api_bind(void *h, dijun_hybris_api_t *api, int need_egl, int need_vk) {
    if (!h || !api) return -1;
    memset(api, 0, sizeof(*api));
    api->hdl = h;

#define DJ_BIND(field, sym) do { *(void **)(&api->field) = dlsym(h, sym); } while (0)
    DJ_BIND(router_eval, "dijun_router_eval");
    DJ_BIND(router_mark_fallback, "dijun_router_mark_fallback");
    DJ_BIND(router_engine_name, "dijun_router_engine_name");
    DJ_BIND(router_begin_mali_init, "dijun_router_begin_mali_init");
    DJ_BIND(router_end_mali_init, "dijun_router_end_mali_init");
    DJ_BIND(mali_runtime_acquire, "dijun_mali_runtime_acquire");
    DJ_BIND(bionic_ns_dlsym_wrapped, "dijun_bionic_ns_dlsym_wrapped");
    DJ_BIND(bionic_ns_dlsym_raw, "dijun_bionic_ns_dlsym_raw");
    DJ_BIND(tramp_wrap_bionic_fn, "dijun_tramp_wrap_bionic_fn");
    DJ_BIND(tramp_wrap_host_fn, "dijun_tramp_wrap_host_fn");
    DJ_BIND(trace_logf, "dijun_trace_logf");

    if (!api->router_eval || !api->router_mark_fallback || !api->router_engine_name ||
        !api->router_begin_mali_init || !api->router_end_mali_init ||
        !api->mali_runtime_acquire || !api->tramp_wrap_bionic_fn ||
        !api->tramp_wrap_host_fn || !api->trace_logf) {
        memset(api, 0, sizeof(*api));
        return -1;
    }

    if (need_egl) {
        DJ_BIND(ohos_wrap_window, "dijun_ohos_wrap_window");
        DJ_BIND(ohos_release_wrapped_window, "dijun_ohos_release_wrapped_window");
        DJ_BIND(ohos_wrap_buffer_to_nwb, "dijun_ohos_wrap_buffer_to_nwb");
        DJ_BIND(ohos_release_nwb, "dijun_ohos_release_nwb");
        if (!api->bionic_ns_dlsym_wrapped || !api->ohos_wrap_window ||
            !api->ohos_release_wrapped_window || !api->ohos_wrap_buffer_to_nwb ||
            !api->ohos_release_nwb) {
            memset(api, 0, sizeof(*api));
            return -1;
        }
    }

    if (need_vk) {
        DJ_BIND(ohos_native_handle_from_oh, "dijun_ohos_native_handle_from_oh");
        DJ_BIND(ohos_query_handle_meta, "dijun_ohos_query_handle_meta");
        DJ_BIND(ohos_wrap_native_buffer, "dijun_ohos_wrap_native_buffer");
        DJ_BIND(ohos_unwrap_native_buffer, "dijun_ohos_unwrap_native_buffer");
        DJ_BIND(ohos_wsi_lookup_symbol, "dijun_ohos_wsi_lookup_symbol");
        DJ_BIND(usage_android_to_ohos, "dijun_usage_android_to_ohos");
        DJ_BIND(dpu_d1p_is_mod_supported, "dijun_dpu_d1p_is_mod_supported");
        DJ_BIND(sem_ledger_track_create, "dijun_sem_ledger_track_create");
        DJ_BIND(sem_ledger_track_destroy, "dijun_sem_ledger_track_destroy");
        DJ_BIND(sem_ledger_on_submit, "dijun_sem_ledger_on_submit");
        DJ_BIND(sem_ledger_export_or_synth_fd, "dijun_sem_ledger_export_or_synth_fd");
        if (!api->bionic_ns_dlsym_raw || !api->ohos_native_handle_from_oh ||
            !api->ohos_query_handle_meta || !api->ohos_wrap_native_buffer ||
            !api->ohos_unwrap_native_buffer || !api->ohos_wsi_lookup_symbol ||
            !api->usage_android_to_ohos || !api->dpu_d1p_is_mod_supported ||
            !api->sem_ledger_track_create || !api->sem_ledger_track_destroy ||
            !api->sem_ledger_on_submit || !api->sem_ledger_export_or_synth_fd) {
            memset(api, 0, sizeof(*api));
            return -1;
        }
    }
#undef DJ_BIND
    return 0;
}

static inline int dijun_handle_is_self(void *h, const char *probe_sym, const void *addr_in_self) {
    if (!h || !probe_sym || !addr_in_self) return 0;
    void *sym = dlsym(h, probe_sym);
    if (!sym) return 0;
    if (sym == addr_in_self) return 1;
    Dl_info self_di, sym_di;
    memset(&self_di, 0, sizeof(self_di));
    memset(&sym_di, 0, sizeof(sym_di));
    if (dladdr(addr_in_self, &self_di) != 0 && self_di.dli_fbase != NULL &&
        dladdr(sym, &sym_di) != 0 && sym_di.dli_fbase == self_di.dli_fbase) {
        return 1;
    }
    return 0;
}

/* Pre-pin OHOS musl libc++.so into ld-musl's loaded DSO list BEFORE dlopen'ing any
 * PanVK fallback library (which has NEEDED: libc++.so). Prevents musl DT_RUNPATH /
 * LD_LIBRARY_PATH from ever accidentally binding a Bionic libc++.so in mali_hybris/,
 * which causes symbol relocation failure + ld-musl dlopen_impl+2056 SIGSEGV. */
static inline int dijun_buf_contains_bytes(const unsigned char *buf, size_t len,
                                           const char *needle, size_t nlen) {
    if (!buf || !needle || nlen == 0 || len < nlen) return 0;
    for (size_t i = 0; i + nlen <= len; ++i) {
        if (memcmp(buf + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

static inline int dijun_is_ohos_cxx_dso(const char *path) {
    if (!dijun_is_usable_dso_file(path)) return 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    unsigned char buf[8192];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n < 64) return 0;
    if (dijun_buf_contains_bytes(buf, (size_t)n, "Android\0", 8U)) return 0;
    return 1;
}

static inline void dijun_prepin_ohos_libcxx_once(void) {
    static pthread_mutex_t s_pin_lock = PTHREAD_MUTEX_INITIALIZER;
    static int s_pin_done = 0;
    if (__atomic_load_n(&s_pin_done, __ATOMIC_ACQUIRE) != 0) return;
    pthread_mutex_lock(&s_pin_lock);
    if (__atomic_load_n(&s_pin_done, __ATOMIC_RELAXED) == 0) {
        static const char *const k_cxx_cands[2] = {
            "/system/lib64/chipset-sdk-sp/libc++.so",
            "/system/lib64/libc++.so"
        };
        for (size_t i = 0; i < 2U; ++i) {
            if (dijun_is_ohos_cxx_dso(k_cxx_cands[i])) {
                (void)dlopen(k_cxx_cands[i], RTLD_NOW | RTLD_LOCAL);
                break;
            }
        }
        __atomic_store_n(&s_pin_done, 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&s_pin_lock);
}

static inline void *dijun_open_panvk_fallback_so(const char *env_key,
                                                 const char *data_fb_path,
                                                 const char *sandbox_fb_filename,
                                                 const char *stock_vendor_path,
                                                 const char *self_probe_sym,
                                                 const void *addr_in_self) {
    dijun_prepin_ohos_libcxx_once();
    char sb_buf[256];
    char vp_buf[256];
    const char *sb_dir = getenv("DIJUN_SANDBOX_FALLBACK_DIR");
    if (!sb_dir || !sb_dir[0]) sb_dir = DIJUN_SANDBOX_FB_DIR_DEFAULT;
    snprintf(sb_buf, sizeof(sb_buf), "%s/%s", sb_dir,
             sandbox_fb_filename ? sandbox_fb_filename : "");

    const char *vp_dir = getenv("DIJUN_VENDOR_PASSTHROUGH_DIR");
    if (!vp_dir || !vp_dir[0]) vp_dir = "/vendor/lib64/passthrough";
    snprintf(vp_buf, sizeof(vp_buf), "%s/%s", vp_dir,
             sandbox_fb_filename ? sandbox_fb_filename : "");

    char vfb_buf[256];
    const char *vroot_dir = getenv("DIJUN_MALI_VENDOR_DIR");
    if (!vroot_dir || !vroot_dir[0]) vroot_dir = "/vendor/lib64";
    snprintf(vfb_buf, sizeof(vfb_buf), "%s/mali_hybris/fallback/%s", vroot_dir,
             sandbox_fb_filename ? sandbox_fb_filename : "");

    const char *cands[8];
    size_t n = 0U;
    const char *ep = env_key ? getenv(env_key) : NULL;
    if (ep && ep[0]) {
        cands[n++] = ep;
    }
    if (dijun_hotbind_debug_enabled() && data_fb_path && data_fb_path[0] &&
        dijun_is_hotbind_exec_dso_file(data_fb_path)) {
        cands[n++] = data_fb_path;
    }
    if (sandbox_fb_filename && sandbox_fb_filename[0]) {
        cands[n++] = vfb_buf;
        cands[n++] = sb_buf;
        cands[n++] = vp_buf;
    }
    if (stock_vendor_path && stock_vendor_path[0]) {
        cands[n++] = stock_vendor_path;
    }

    for (size_t i = 0; i < n; ++i) {
        if (!dijun_is_usable_dso_file(cands[i])) continue;
        void *h = dlopen(cands[i], RTLD_NOW | RTLD_LOCAL);
        if (!h) continue;
        if (dijun_handle_is_self(h, self_probe_sym, addr_in_self)) {
            dlclose(h);
            continue;
        }
        return h;
    }
    return NULL;
}

#endif /* DIJUN_HYBRIS_LAZY_H */
