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
#include <errno.h>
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

/* Validate strict UTF-8 encoding (rejects overlong sequences, UTF-16 surrogates,
 * codepoints > U+10FFFF, truncated sequences, and stray continuation bytes). */
static inline int dijun_dso_utf8_valid(const char *s, size_t len) {
    if (!s) return 0;
    const unsigned char *p = (const unsigned char *)s;
    size_t i = 0U;
    while (i < len) {
        unsigned char c = p[i];
        if (c < 0x80U) {
            i++;
        } else if (c >= 0xC2U && c <= 0xDFU) {
            if (i + 1U >= len || (p[i + 1U] & 0xC0U) != 0x80U) return 0;
            i += 2U;
        } else if (c >= 0xE0U && c <= 0xEFU) {
            if (i + 2U >= len) return 0;
            unsigned char c1 = p[i + 1U];
            unsigned char c2 = p[i + 2U];
            if ((c1 & 0xC0U) != 0x80U || (c2 & 0xC0U) != 0x80U) return 0;
            if (c == 0xE0U && c1 < 0xA0U) return 0; /* overlong */
            if (c == 0xEDU && c1 >= 0xA0U) return 0; /* surrogate U+D800..U+DFFF */
            i += 3U;
        } else if (c >= 0xF0U && c <= 0xF4U) {
            if (i + 3U >= len) return 0;
            unsigned char c1 = p[i + 1U];
            unsigned char c2 = p[i + 2U];
            unsigned char c3 = p[i + 3U];
            if ((c1 & 0xC0U) != 0x80U || (c2 & 0xC0U) != 0x80U || (c3 & 0xC0U) != 0x80U) return 0;
            if (c == 0xF0U && c1 < 0x90U) return 0; /* overlong */
            if (c == 0xF4U && c1 > 0x8FU) return 0; /* > U+10FFFF */
            i += 4U;
        } else {
            return 0;
        }
    }
    return 1;
}

/* Reject path traversal ("..", "."), double slashes, trailing slash, control chars,
 * and invalid UTF-8 in DSO paths. Accepts bare sonames without '/' or clean abs paths. */
static inline int dijun_is_safe_dso_path(const char *path) {
    if (!path || !path[0]) return 0;
    size_t len = strlen(path);
    if (len >= 512U) return 0;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20U || c == 0x7fU) return 0;
    }
    if (!dijun_dso_utf8_valid(path, len)) return 0;
    if (strchr(path, '/') == NULL) {
        if (strcmp(path, ".") == 0 || strcmp(path, "..") == 0) return 0;
        return 1;
    }
    if (path[0] != '/' || len < 2U || path[len - 1U] == '/') return 0;
    const char *p = path + 1;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t clen = slash ? (size_t)(slash - p) : strlen(p);
        if (clen == 0U || clen > 255U) return 0;
        if ((clen == 1U && p[0] == '.') ||
            (clen == 2U && p[0] == '.' && p[1] == '.')) {
            return 0;
        }
        if (!slash) break;
        p = slash + 1;
    }
    return 1;
}

/* BH#13 Guard: Reject 0-byte / truncated (< 4096B) / non-ELF shadow files in writable
 * Tier-1 (/data/vendor/dijun/mali_hybris/...) so stale empty files never mask real
 * /vendor/lib64/mali_hybris/fallback/ libraries! */
static inline int dijun_is_usable_dso_file(const char *path) {
    if (!dijun_is_safe_dso_path(path)) return 0;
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
    /* Optional process-level atomic ANGLE triad latch (P3-2C R2) */
    int (*angle_triad_resolve_once)(int, const char *, const void *,
                                    void **, void **, void **, char *, size_t);
    /* Optional Mali /dev/mali0..9 character-device Fail-Closed preflight (b000044) */
    int (*mali_devnode_preflight)(char *, size_t);
} dijun_hybris_api_t;

static inline int dijun_inline_mali_devnode_preflight(char *err_buf, size_t err_cap) {
    int last_err = ENOENT;
    for (unsigned i = 0U; i < 10U; ++i) {
        char path[32];
        snprintf(path, sizeof(path), "/dev/mali%u", i);
        struct stat st;
        if (lstat(path, &st) != 0) {
            if (errno && errno != ENOENT) last_err = errno;
            continue;
        }
        if (!S_ISCHR(st.st_mode)) {
            last_err = ENODEV;
            continue;
        }
        if (access(path, R_OK | W_OK) == 0) {
            return 0;
        }
        last_err = errno ? errno : EACCES;
    }
    if (err_buf && err_cap) {
        snprintf(err_buf, err_cap, "mali_devnode_unavailable:/dev/mali0..9 errno=%d", last_err);
    }
    return -1;
}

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
    DJ_BIND(angle_triad_resolve_once, "dijun_angle_triad_resolve_once");
    DJ_BIND(mali_devnode_preflight, "dijun_mali_devnode_preflight");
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

/* =========================================================================
 * P3-2C Open-Source GPU Triad (ANGLE-on-PanVK + Mesa 27.0 PanVK ICD) loader
 * Strictly isolates native musl libraries via RTLD_NOW | RTLD_LOCAL, rejects
 * Bionic ELFs (Android/LIBC/HMI), path traversal, symlinks, and self handles.
 * Any partial open failure cleans up every opened handle (zero leak).
 * ========================================================================= */

/* Detect any of our 4 dual-engine router shells (even stripped or -fvisibility=hidden
 * ARM64 builds) by scanning <= 8 MiB ELF files for unique hybris lazy-loader markers. */
static inline int dijun_is_router_shell_file(const char *path, size_t file_size) {
    if (!path || file_size == 0U || file_size > 8U * 1024U * 1024U) return 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 0;
    static const char k_m1[] = "libdijun_mali_hybris.so";
    static const char k_m2[] = "DIJUN_MALI_HYBRIS_SO_PATH";
    const size_t k_m1_len = sizeof(k_m1); /* includes NUL */
    const size_t k_m2_len = sizeof(k_m2); /* includes NUL */
    unsigned char buf[16384 + 64];
    size_t carry = 0U;
    int hit = 0;
    for (;;) {
        ssize_t n = read(fd, buf + carry, 16384U);
        if (n <= 0) break;
        size_t total = carry + (size_t)n;
        if (dijun_buf_contains_bytes(buf, total, k_m1, k_m1_len) ||
            dijun_buf_contains_bytes(buf, total, k_m2, k_m2_len)) {
            hit = 1;
            break;
        }
        carry = (total > 64U) ? 64U : total;
        memmove(buf, buf + (total - carry), carry);
    }
    close(fd);
    return hit;
}

static inline int dijun_is_non_bionic_oss_dso(const char *path, int *out_is_bionic, int *out_is_router) {
    if (out_is_bionic) *out_is_bionic = 0;
    if (out_is_router) *out_is_router = 0;
    if (!dijun_is_safe_dso_path(path)) return 0;
    if (strchr(path, '/') == NULL) return 0; /* OSS triad requires explicit absolute paths */

    struct stat pre_st;
    if (lstat(path, &pre_st) != 0) return 0;
    if (!S_ISREG(pre_st.st_mode) || pre_st.st_size <= 4096) return 0;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 4096) {
        close(fd);
        return 0;
    }
    unsigned char buf[8192];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n < 64) return 0;
    if (buf[0] != 0x7fU || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F') return 0;
    if (dijun_buf_contains_bytes(buf, (size_t)n, "Android\0", 8U) ||
        dijun_buf_contains_bytes(buf, (size_t)n, "LIBC\0", 5U)) {
        if (out_is_bionic) *out_is_bionic = 1;
        return 0;
    }
    if (dijun_is_router_shell_file(path, (size_t)st.st_size)) {
        if (out_is_router) *out_is_router = 1;
        return 0;
    }
    return 1;
}

static inline void *dijun_open_single_oss_dso(const char *const *cands,
                                              size_t count,
                                              int authoritative_first,
                                              const char *self_probe_sym,
                                              const void *addr_in_self,
                                              const char *tag,
                                              char *out_path,
                                              size_t out_path_cap,
                                              char *err_reason,
                                              size_t err_cap) {
    dijun_prepin_ohos_libcxx_once();
    if (out_path && out_path_cap) out_path[0] = '\0';
    int saw_bionic = 0;
    int saw_router = 0;
    int saw_bad_path = 0;
    for (size_t i = 0U; i < count; ++i) {
        const char *p = cands[i];
        if (!p || !p[0]) continue;
        if (authoritative_first && i == 0U && strcmp(p, "none") == 0) {
            if (err_reason && err_cap) snprintf(err_reason, err_cap, "%s_disabled", tag);
            return NULL;
        }
        if (!dijun_is_safe_dso_path(p)) {
            saw_bad_path = 1;
            if (authoritative_first && i == 0U) {
                if (err_reason && err_cap) snprintf(err_reason, err_cap, "%s_bad_path", tag);
                return NULL;
            }
            continue;
        }
        int is_bionic = 0;
        int is_router = 0;
        if (!dijun_is_non_bionic_oss_dso(p, &is_bionic, &is_router)) {
            if (is_bionic) saw_bionic = 1;
            if (is_router) saw_router = 1;
            if (authoritative_first && i == 0U) {
                if (err_reason && err_cap) {
                    const char *why = is_bionic ? "bionic_rejected" : (is_router ? "self_rejected" : "missing");
                    snprintf(err_reason, err_cap, "%s_%s", tag, why);
                }
                return NULL;
            }
            continue;
        }
        void *h = dlopen(p, RTLD_NOW | RTLD_LOCAL);
        if (!h) {
            if (authoritative_first && i == 0U) {
                if (err_reason && err_cap) snprintf(err_reason, err_cap, "%s_dlopen_failed", tag);
                return NULL;
            }
            continue;
        }
        if (dijun_handle_is_self(h, self_probe_sym, addr_in_self) ||
            dlsym(h, "dijun_gles_ensure_slot") != NULL ||
            dlsym(h, "dijun_router_eval") != NULL ||
            dlsym(h, "dijun_egl_test_get_decision") != NULL) {
            dlclose(h);
            saw_router = 1;
            if (authoritative_first && i == 0U) {
                if (err_reason && err_cap) snprintf(err_reason, err_cap, "%s_self_rejected", tag);
                return NULL;
            }
            continue;
        }
        /* Reject closed-source Android hwvulkan modules (libGLES_mali.so exports HMI). */
        if (dlsym(h, "HMI") != NULL) {
            dlclose(h);
            saw_bionic = 1;
            if (authoritative_first && i == 0U) {
                if (err_reason && err_cap) snprintf(err_reason, err_cap, "%s_bionic_rejected", tag);
                return NULL;
            }
            continue;
        }
        if (out_path && out_path_cap) snprintf(out_path, out_path_cap, "%s", p);
        return h;
    }
    if (err_reason && err_cap) {
        if (saw_bionic) {
            snprintf(err_reason, err_cap, "%s_bionic_rejected", tag);
        } else if (saw_router) {
            snprintf(err_reason, err_cap, "%s_self_rejected", tag);
        } else if (saw_bad_path) {
            snprintf(err_reason, err_cap, "%s_bad_path", tag);
        } else {
            snprintf(err_reason, err_cap, "%s_missing", tag);
        }
    }
    return NULL;
}

static inline int dijun_same_file_inode(const char *path_a, const char *path_b) {
    if (!path_a || !path_b || !dijun_is_safe_dso_path(path_a) || !dijun_is_safe_dso_path(path_b)) {
        return 0;
    }
    struct stat sa, sb;
    if (stat(path_a, &sa) != 0 || stat(path_b, &sb) != 0) return 0;
    return (sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino) ? 1 : 0;
}

/* Legacy fallback check when libGLESv2_angle.so does NOT directly export EGL_*.
 * Guarantees libEGL_angle.so's EnsureEGLLoaded() resolves the exact same file instance. */
static inline int dijun_angle_check_legacy_egl_pairing(const char *egl_path,
                                                       const char *gles_path,
                                                       char *err_reason,
                                                       size_t err_cap) {
    const char *egl_sl = strrchr(egl_path, '/');
    const char *gles_sl = strrchr(gles_path, '/');
    if (!egl_sl || !gles_sl) {
        if (err_reason && err_cap) snprintf(err_reason, err_cap, "angle_dir_mismatch");
        return -1;
    }
    size_t egl_dir_len = (size_t)(egl_sl - egl_path);
    size_t gles_dir_len = (size_t)(gles_sl - gles_path);
    if (egl_dir_len != gles_dir_len || memcmp(egl_path, gles_path, egl_dir_len) != 0 ||
        strcmp(gles_sl + 1, "libGLESv2_angle.so") != 0) {
        if (err_reason && err_cap) snprintf(err_reason, err_cap, "angle_dir_mismatch");
        return -1;
    }
    const char *ev_ang = getenv("ANGLE_GLESV2_LIB");
    if (ev_ang && ev_ang[0] && !dijun_same_file_inode(ev_ang, gles_path)) {
        if (err_reason && err_cap) snprintf(err_reason, err_cap, "angle_gles_env_conflict");
        return -1;
    }
    const char *ev_fb = getenv("DIJUN_GLESV2_FALLBACK_PATH");
    if ((!ev_ang || !ev_ang[0]) && ev_fb && ev_fb[0] && !dijun_same_file_inode(ev_fb, gles_path)) {
        if (err_reason && err_cap) snprintf(err_reason, err_cap, "angle_gles_env_conflict");
        return -1;
    }
    return 0;
}

static inline int dijun_angle_gles_has_core_egl_exports(void *gles_h) {
    if (!gles_h) return 0;
    return (dlsym(gles_h, "EGL_GetDisplay") != NULL &&
            dlsym(gles_h, "EGL_Initialize") != NULL &&
            dlsym(gles_h, "EGL_GetProcAddress") != NULL &&
            dlsym(gles_h, "EGL_QueryString") != NULL &&
            dlsym(gles_h, "EGL_CreateWindowSurface") != NULL) ? 1 : 0;
}

static inline void *dijun_open_panvk_icd_for_angle(const char *self_probe_sym,
                                                   const void *addr_in_self,
                                                   char *err_reason,
                                                   size_t err_cap) {
    char vfb[512], sb_p[512];
    const char *cands[5];
    size_t n = 0U;
    int auth = 0;

    const char *ev_ang = getenv("DIJUN_ANGLE_VULKAN_LIB");
    const char *ev_vk = getenv("DIJUN_VK_FALLBACK_PATH");
    if (ev_ang && ev_ang[0]) {
        cands[n++] = ev_ang;
        auth = 1;
    } else if (ev_vk && ev_vk[0]) {
        cands[n++] = ev_vk;
        auth = 1;
    } else {
        if (dijun_hotbind_debug_enabled()) {
            cands[n++] = DIJUN_PANVK_ICD_HOTBIND_DEFAULT;
        }
        const char *vdir = getenv("DIJUN_MALI_VENDOR_DIR");
        if (!vdir || !vdir[0]) vdir = "/vendor/lib64";
        if (strcmp(vdir, "none") != 0) {
            /* NEVER probe <vdir>/libvulkan_panfrost.so (occupied by libvulkan_dijun_dual.so router shell!) */
            snprintf(vfb, sizeof(vfb), "%s/mali_hybris/fallback/libvulkan_panfrost_fallback.so", vdir);
            cands[n++] = vfb;
        }
        const char *sb_dir = getenv("DIJUN_SANDBOX_FALLBACK_DIR");
        if (!sb_dir || !sb_dir[0]) sb_dir = DIJUN_SANDBOX_FB_DIR_DEFAULT;
        snprintf(sb_p, sizeof(sb_p), "%s/libvulkan_panfrost_fallback.so", sb_dir);
        cands[n++] = sb_p;
    }

    void *h = dijun_open_single_oss_dso(cands, n, auth, self_probe_sym, addr_in_self,
                                        "angle_vk", NULL, 0U, err_reason, err_cap);
    if (!h) return NULL;
    if (!dlsym(h, "vk_icdGetInstanceProcAddr") && !dlsym(h, "vkGetInstanceProcAddr")) {
        dlclose(h);
        if (err_reason && err_cap) snprintf(err_reason, err_cap, "angle_vk_syms_missing");
        return NULL;
    }
    return h;
}

static inline int dijun_angle_open_gles_with_icd_path(const char *self_probe_sym,
                                                      const void *addr_in_self,
                                                      void **out_vk_hdl,
                                                      void **out_gles_hdl,
                                                      char *out_gles_path,
                                                      size_t out_gles_cap,
                                                      char *err_reason,
                                                      size_t err_cap) {
    if (!out_vk_hdl || !out_gles_hdl) return -1;
    *out_vk_hdl = NULL;
    *out_gles_hdl = NULL;
    if (out_gles_path && out_gles_cap) out_gles_path[0] = '\0';

    void *vk_h = dijun_open_panvk_icd_for_angle(self_probe_sym, addr_in_self, err_reason, err_cap);
    if (!vk_h) return -1;

    char v1[512], v2[512], v3[512], sb_p[512];
    const char *cands[6];
    size_t n = 0U;
    int auth = 0;

    const char *ev_gl = getenv("DIJUN_ANGLE_GLESV2_PATH");
    if (ev_gl && ev_gl[0]) {
        cands[n++] = ev_gl;
        auth = 1;
    } else {
        if (dijun_hotbind_debug_enabled()) {
            cands[n++] = DIJUN_ANGLE_GLESV2_HOTBIND_DEFAULT;
        }
        const char *vdir = getenv("DIJUN_MALI_VENDOR_DIR");
        if (!vdir || !vdir[0]) vdir = "/vendor/lib64";
        if (strcmp(vdir, "none") != 0) {
            snprintf(v1, sizeof(v1), "%s/angle/libGLESv2_angle.so", vdir);
            snprintf(v2, sizeof(v2), "%s/mali_hybris/angle/libGLESv2_angle.so", vdir);
            snprintf(v3, sizeof(v3), "%s/libGLESv2_angle.so", vdir);
            cands[n++] = v1;
            cands[n++] = v2;
            cands[n++] = v3;
        }
        const char *sb_dir = getenv("DIJUN_SANDBOX_FALLBACK_DIR");
        if (!sb_dir || !sb_dir[0]) sb_dir = DIJUN_SANDBOX_FB_DIR_DEFAULT;
        snprintf(sb_p, sizeof(sb_p), "%s/libGLESv2_angle.so", sb_dir);
        cands[n++] = sb_p;
    }

    char gles_path[512] = {0};
    void *gles_h = dijun_open_single_oss_dso(cands, n, auth, self_probe_sym, addr_in_self,
                                             "angle_gles", gles_path, sizeof(gles_path),
                                             err_reason, err_cap);
    if (!gles_h) {
        dlclose(vk_h);
        return -1;
    }
    void *gs_sym = dlsym(gles_h, "glGetString");
    if (!gs_sym) {
        dlclose(gles_h);
        dlclose(vk_h);
        if (err_reason && err_cap) snprintf(err_reason, err_cap, "angle_gles_syms_missing");
        return -1;
    }
    /* P0-4 extra guard: ensure glGetString never lands inside caller's own mapping */
    if (addr_in_self) {
        Dl_info self_di, gs_di;
        memset(&self_di, 0, sizeof(self_di));
        memset(&gs_di, 0, sizeof(gs_di));
        if (dladdr(addr_in_self, &self_di) != 0 && self_di.dli_fbase != NULL &&
            dladdr(gs_sym, &gs_di) != 0 && gs_di.dli_fbase == self_di.dli_fbase) {
            dlclose(gles_h);
            dlclose(vk_h);
            if (err_reason && err_cap) snprintf(err_reason, err_cap, "angle_gles_self_rejected");
            return -1;
        }
    }
    *out_vk_hdl = vk_h;
    *out_gles_hdl = gles_h;
    if (out_gles_path && out_gles_cap) snprintf(out_gles_path, out_gles_cap, "%s", gles_path);
    return 0;
}

static inline int dijun_angle_open_gles_with_icd(const char *self_probe_sym,
                                                 const void *addr_in_self,
                                                 void **out_vk_hdl,
                                                 void **out_gles_hdl,
                                                 char *err_reason,
                                                 size_t err_cap) {
    return dijun_angle_open_gles_with_icd_path(self_probe_sym, addr_in_self,
                                               out_vk_hdl, out_gles_hdl,
                                               NULL, 0U, err_reason, err_cap);
}

static inline int dijun_angle_open_triad(const char *self_probe_sym,
                                         const void *addr_in_self,
                                         void **out_vk_hdl,
                                         void **out_gles_hdl,
                                         void **out_egl_hdl,
                                         char *err_reason,
                                         size_t err_cap) {
    if (!out_vk_hdl || !out_gles_hdl || !out_egl_hdl) return -1;
    *out_vk_hdl = NULL;
    *out_gles_hdl = NULL;
    *out_egl_hdl = NULL;

    void *vk_h = NULL;
    void *gles_h = NULL;
    char gles_path[512] = {0};
    if (dijun_angle_open_gles_with_icd_path(self_probe_sym, addr_in_self,
                                            &vk_h, &gles_h,
                                            gles_path, sizeof(gles_path),
                                            err_reason, err_cap) != 0) {
        return -1;
    }

    char v1[512], v2[512], v3[512], sb_p[512];
    const char *cands[6];
    size_t n = 0U;
    int auth = 0;

    const char *ev_egl = getenv("DIJUN_ANGLE_EGL_PATH");
    if (ev_egl && ev_egl[0]) {
        cands[n++] = ev_egl;
        auth = 1;
    } else {
        if (dijun_hotbind_debug_enabled()) {
            cands[n++] = DIJUN_ANGLE_EGL_HOTBIND_DEFAULT;
        }
        const char *vdir = getenv("DIJUN_MALI_VENDOR_DIR");
        if (!vdir || !vdir[0]) vdir = "/vendor/lib64";
        if (strcmp(vdir, "none") != 0) {
            snprintf(v1, sizeof(v1), "%s/angle/libEGL_angle.so", vdir);
            snprintf(v2, sizeof(v2), "%s/mali_hybris/angle/libEGL_angle.so", vdir);
            snprintf(v3, sizeof(v3), "%s/libEGL_angle.so", vdir);
            cands[n++] = v1;
            cands[n++] = v2;
            cands[n++] = v3;
        }
        const char *sb_dir = getenv("DIJUN_SANDBOX_FALLBACK_DIR");
        if (!sb_dir || !sb_dir[0]) sb_dir = DIJUN_SANDBOX_FB_DIR_DEFAULT;
        snprintf(sb_p, sizeof(sb_p), "%s/libEGL_angle.so", sb_dir);
        cands[n++] = sb_p;
    }

    char egl_path[512] = {0};
    void *egl_h = dijun_open_single_oss_dso(cands, n, auth, self_probe_sym, addr_in_self,
                                            "angle_egl", egl_path, sizeof(egl_path),
                                            err_reason, err_cap);
    if (!egl_h) {
        dlclose(gles_h);
        dlclose(vk_h);
        return -1;
    }
    /* Validate core EGL entrypoints exist on libEGL_angle.so AND either gles_h exports
     * EGL_* directly (single-instance zero-TLS-split bind) or legacy same-dir/env checks pass. */
    if (!dlsym(egl_h, "eglGetDisplay") || !dlsym(egl_h, "eglInitialize") ||
        !dlsym(egl_h, "eglGetProcAddress") || !dlsym(egl_h, "eglQueryString") ||
        !dlsym(egl_h, "eglCreateWindowSurface")) {
        dlclose(egl_h);
        dlclose(gles_h);
        dlclose(vk_h);
        if (err_reason && err_cap) snprintf(err_reason, err_cap, "angle_egl_syms_incomplete");
        return -1;
    }
    if (!dijun_angle_gles_has_core_egl_exports(gles_h)) {
        if (dijun_angle_check_legacy_egl_pairing(egl_path, gles_path, err_reason, err_cap) != 0) {
            dlclose(egl_h);
            dlclose(gles_h);
            dlclose(vk_h);
            return -1;
        }
    }
    *out_vk_hdl = vk_h;
    *out_gles_hdl = gles_h;
    *out_egl_hdl = egl_h;
    return 0;
}

#endif /* DIJUN_HYBRIS_LAZY_H */
