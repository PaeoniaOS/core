/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "dijun_bionic_loader.h"
#include "dijun_gpu_router.h"
#include "dijun_host_shim_abi.h"
#include "dijun_mali_trace.h"
#include "dijun_tcb.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern void *dijun_bionic_bridge_resolve_unified(const char *name, void *user);

static pthread_mutex_t g_rt_lock = PTHREAD_MUTEX_INITIALIZER;
static dijun_mali_runtime_t g_mali_rt;
static int g_rt_refcount = 0;

typedef int (*dijun_mali_dev_probe_internal_fn)(const char *path, uint32_t *out_mode, int *out_rw_errno);

static int default_mali_dev_probe(const char *path, uint32_t *out_mode, int *out_rw_errno) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (out_mode) *out_mode = 0U;
        if (out_rw_errno) *out_rw_errno = errno ? errno : ENOENT;
        return -1;
    }
    if (out_mode) *out_mode = (uint32_t)st.st_mode;
    if (!S_ISCHR(st.st_mode)) {
        if (out_rw_errno) *out_rw_errno = ENODEV;
        return -1;
    }
    if (access(path, R_OK | W_OK) != 0) {
        if (out_rw_errno) *out_rw_errno = errno ? errno : EACCES;
        return -1;
    }
    if (out_rw_errno) *out_rw_errno = 0;
    return 0;
}

static int dijun_mali_devnode_check_impl(const char *dev_dir,
                                         dijun_mali_dev_probe_internal_fn probe,
                                         char *err_buf,
                                         size_t err_cap) {
    if (!dev_dir || !dev_dir[0] || !probe) {
        if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "mali_devnode_unavailable:invalid_dir");
        }
        return -1;
    }
    int best_err = ENOENT;
    for (unsigned i = 0U; i < 10U; ++i) {
        char path[512];
        int n = snprintf(path, sizeof(path), "%s/mali%u", dev_dir, i);
        if (n <= 0 || (size_t)n >= sizeof(path)) {
            best_err = ENAMETOOLONG;
            continue;
        }
        uint32_t mode = 0U;
        int rw_err = ENOENT;
        if (probe(path, &mode, &rw_err) == 0 && S_ISCHR(mode)) {
            return 0;
        }
        if (rw_err != 0 && rw_err != ENOENT && best_err == ENOENT) {
            best_err = rw_err;
        }
    }
    if (err_buf && err_cap) {
        snprintf(err_buf, err_cap, "mali_devnode_unavailable:%s/mali0..9 errno=%d",
                 dev_dir, best_err);
    }
    return -1;
}

#if !defined(__aarch64__)
static pthread_mutex_t g_dev_policy_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_dev_policy_enforce = 0;
static char g_dev_policy_dir[256] = "/dev";
static dijun_mali_dev_probe_fn g_dev_policy_probe = NULL;

void dijun_mali_test_set_devnode_policy(int enforce,
                                        const char *opt_dev_dir,
                                        dijun_mali_dev_probe_fn opt_probe) {
    pthread_mutex_lock(&g_dev_policy_lock);
    g_dev_policy_enforce = enforce ? 1 : 0;
    if (opt_dev_dir && opt_dev_dir[0]) {
        snprintf(g_dev_policy_dir, sizeof(g_dev_policy_dir), "%s", opt_dev_dir);
    } else {
        snprintf(g_dev_policy_dir, sizeof(g_dev_policy_dir), "/dev");
    }
    g_dev_policy_probe = opt_probe;
    pthread_mutex_unlock(&g_dev_policy_lock);
}
#endif

int dijun_mali_devnode_preflight(char *err_buf, size_t err_cap) {
#if defined(__aarch64__)
    /* Production ARM64: strictly verify /dev/mali0..9 chrdev R/W accessibility with zero env bypass. */
    return dijun_mali_devnode_check_impl("/dev", default_mali_dev_probe, err_buf, err_cap);
#else
    int enforce = 0;
    char dev_dir[256];
    dijun_mali_dev_probe_fn probe = NULL;
    pthread_mutex_lock(&g_dev_policy_lock);
    enforce = g_dev_policy_enforce;
    snprintf(dev_dir, sizeof(dev_dir), "%s", g_dev_policy_dir);
    probe = g_dev_policy_probe;
    pthread_mutex_unlock(&g_dev_policy_lock);

    if (!enforce) {
        const char *env_dir = getenv("DIJUN_MALI_TEST_DEV_DIR");
        if (env_dir && env_dir[0]) {
            enforce = 1;
            snprintf(dev_dir, sizeof(dev_dir), "%s", env_dir);
        }
    }
    if (!enforce) {
        return 0;
    }
    return dijun_mali_devnode_check_impl(dev_dir,
                                         probe ? probe : default_mali_dev_probe,
                                         err_buf, err_cap);
#endif
}

/* Verify candidate DSO in shared /vendor/lib64 root is genuinely an Android Bionic ELF
 * (.note.android.ident "Android" or DT_NEEDED "libc.so") so an OHOS musl libc++.so / libz.so
 * in /vendor/lib64 is never loaded into the isolated Bionic linker. */
static int is_bionic_elf_file(const char *path) {
    if (!path || !path[0]) return 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    uint8_t buf[8192];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n < 64) return 0;
    if (buf[0] != 0x7fU || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F') {
        return 0;
    }
    if (memmem(buf, (size_t)n, "ld-musl-", 8) != NULL) {
        return 0;
    }
    if (memmem(buf, (size_t)n, "Android\0", 8) != NULL ||
        memmem(buf, (size_t)n, "LIBC\0", 5) != NULL ||
        memmem(buf, (size_t)n, "libc.so\0", 8) != NULL) {
        return 1;
    }
    return 0;
}

/* W49F BUG-GFX-00: /vendor/lib64/mali_hybris/ is default absolute primary path!
 * Hotbind paths (/data/vendor/...) are ONLY probed when DIJUN_MALI_ALLOW_HOTBIND=1
 * AND faccessat(AT_FDCWD, cand, X_OK, 0) == 0; if Bionic loader mmap(PROT_EXEC)
 * fails on any non-vendor candidate, dijun_mali_runtime_acquire() 100% automatically
 * retries /vendor/lib64/mali_hybris/os4_lib64/ without dropping to PanVK+Zink! */
static int is_hotbind_runtime_enabled(void) {
    const char *v = getenv("DIJUN_MALI_ALLOW_HOTBIND");
    return (v && (strcmp(v, "1") == 0 || strcmp(v, "true") == 0)) ? 1 : 0;
}

static int is_hotbind_exec_ok(const char *path) {
    if (!path || !path[0]) return 0;
    return (faccessat(AT_FDCWD, path, R_OK | X_OK, 0) == 0) ? 1 : 0;
}

static int resolve_vendor_so_path_only(const char *vdir, char *out_buf, size_t cap) {
    if (!vdir || !vdir[0] || strcmp(vdir, "none") == 0) return -1;
    char cand[512];
    /* Prefer isolated mali_hybris/bionic/ subdir (outside musl DT_RUNPATH) first,
     * preserving os4_lib64/ and mali_hybris/ backward-compatible fallbacks. */
    const char *rel_cands[5] = {
        "mali_hybris/bionic/libGLES_mali.so",
        "mali_hybris/os4_lib64/libGLES_mali.so",
        "mali_hybris/libGLES_mali.so",
        "egl/libGLES_mali.so",
        "libGLES_mali.so"
    };
    for (size_t i = 0; i < 5U; ++i) {
        snprintf(cand, sizeof(cand), "%s/%s", vdir, rel_cands[i]);
        if (access(cand, R_OK) == 0 && (i < 4U || is_bionic_elf_file(cand))) {
            snprintf(out_buf, cap, "%s", cand);
            return 0;
        }
    }
    return -1;
}

const char *dijun_mali_resolve_so_path(char *out_buf, size_t cap) {
    if (!out_buf || cap == 0) return DIJUN_MALI_SO_VENDOR_OS4;
    const char *env_so = getenv("DIJUN_MALI_SO_PATH");
    if (env_so && env_so[0]) {
        snprintf(out_buf, cap, "%s", env_so);
        return out_buf;
    }
    if (is_hotbind_runtime_enabled()) {
        const char *staged_so = getenv("DIJUN_MALI_SO_STAGED_PATH");
        if (!staged_so || !staged_so[0]) {
            staged_so = DIJUN_MALI_SO_STAGED;
        }
        if (is_hotbind_exec_ok(staged_so)) {
            snprintf(out_buf, cap, "%s", staged_so);
            return out_buf;
        }
        const char *hyb_dir = getenv("DIJUN_MALI_HYBRIS_DIR");
        if (!hyb_dir || !hyb_dir[0]) hyb_dir = DIJUN_MALI_HYBRIS_DIR;
        char cand[512];
        snprintf(cand, sizeof(cand), "%s/libGLES_mali.so", hyb_dir);
        if (is_hotbind_exec_ok(cand)) {
            snprintf(out_buf, cap, "%s", cand);
            return out_buf;
        }
    }

    const char *vdir = getenv("DIJUN_MALI_VENDOR_DIR");
    if (!vdir || !vdir[0]) vdir = DIJUN_MALI_VENDOR_ROOT_DIR;
    if (resolve_vendor_so_path_only(vdir, out_buf, cap) == 0) {
        return out_buf;
    }
    if (access(DIJUN_MALI_SO_DEFAULT, R_OK) == 0) {
        snprintf(out_buf, cap, "%s", DIJUN_MALI_SO_DEFAULT);
        return out_buf;
    }
    if (vdir && vdir[0] && strcmp(vdir, "none") != 0) {
        snprintf(out_buf, cap, "%s/mali_hybris/os4_lib64/libGLES_mali.so", vdir);
        return out_buf;
    }
    snprintf(out_buf, cap, "%s", DIJUN_MALI_SO_VENDOR_OS4);
    return out_buf;
}

static void pick_vendor_dep_only(const char *vendor_dir, const char *fname,
                                 const char *bionic_alias, char *out_buf, size_t cap) {
    if (!out_buf || cap == 0) return;
    char cand[512];
    if (vendor_dir && vendor_dir[0] && strcmp(vendor_dir, "none") != 0) {
        /* Tier 1: Dedicated isolated Bionic guest subdir (NEVER in musl DT_RUNPATH) */
        snprintf(cand, sizeof(cand), "%s/mali_hybris/bionic/%s", vendor_dir, fname);
        if (access(cand, R_OK) == 0 && is_bionic_elf_file(cand)) {
            snprintf(out_buf, cap, "%s", cand);
            return;
        }
        snprintf(cand, sizeof(cand), "%s/mali_hybris/os4_lib64/%s", vendor_dir, fname);
        if (access(cand, R_OK) == 0 && is_bionic_elf_file(cand)) {
            snprintf(out_buf, cap, "%s", cand);
            return;
        }
        snprintf(cand, sizeof(cand), "%s/mali_hybris/%s", vendor_dir, fname);
        if (access(cand, R_OK) == 0 && is_bionic_elf_file(cand)) {
            snprintf(out_buf, cap, "%s", cand);
            return;
        }
        if (bionic_alias && bionic_alias[0]) {
            snprintf(cand, sizeof(cand), "%s/%s", vendor_dir, bionic_alias);
            if (access(cand, R_OK) == 0) {
                snprintf(out_buf, cap, "%s", cand);
                return;
            }
        }
        snprintf(cand, sizeof(cand), "%s/%s", vendor_dir, fname);
        if (access(cand, R_OK) == 0 && is_bionic_elf_file(cand)) {
            snprintf(out_buf, cap, "%s", cand);
            return;
        }
    }
    snprintf(cand, sizeof(cand), "/mnt/mali_drv/lib64/%s", fname);
    if (access(cand, R_OK) == 0) {
        snprintf(out_buf, cap, "%s", cand);
        return;
    }
    const char *fb_vdir = (vendor_dir && vendor_dir[0] && strcmp(vendor_dir, "none") != 0)
        ? vendor_dir
        : DIJUN_MALI_VENDOR_ROOT_DIR;
    snprintf(out_buf, cap, "%s/mali_hybris/os4_lib64/%s", fb_vdir, fname);
}

static void pick_vendor_shim_only(const char *vendor_dir, char *out_buf, size_t cap) {
    if (!out_buf || cap == 0) return;
    char cand[512];
    if (vendor_dir && vendor_dir[0] && strcmp(vendor_dir, "none") != 0) {
        snprintf(cand, sizeof(cand), "%s/mali_hybris/bionic/libdijun_mali_bionic_shim.so", vendor_dir);
        if (access(cand, R_OK) == 0) {
            snprintf(out_buf, cap, "%s", cand);
            return;
        }
        snprintf(cand, sizeof(cand), "%s/mali_hybris/libdijun_mali_bionic_shim.so", vendor_dir);
        if (access(cand, R_OK) == 0) {
            snprintf(out_buf, cap, "%s", cand);
            return;
        }
        snprintf(cand, sizeof(cand), "%s/libdijun_mali_bionic_shim.so", vendor_dir);
        if (access(cand, R_OK) == 0) {
            snprintf(out_buf, cap, "%s", cand);
            return;
        }
    }
    const char *fb_vdir = (vendor_dir && vendor_dir[0] && strcmp(vendor_dir, "none") != 0)
        ? vendor_dir
        : DIJUN_MALI_VENDOR_ROOT_DIR;
    snprintf(out_buf, cap, "%s/mali_hybris/libdijun_mali_bionic_shim.so", fb_vdir);
}

static void pick_dep_file(const char *primary_dir, const char *os4_dir, const char *vendor_dir,
                          const char *fname, const char *bionic_alias, char *out_buf, size_t cap,
                          int allow_hotbind) {
    if (!out_buf || cap == 0) return;
    if (allow_hotbind) {
        char cand[512];
        snprintf(cand, sizeof(cand), "%s/%s", primary_dir, fname);
        if (is_hotbind_exec_ok(cand)) {
            snprintf(out_buf, cap, "%s", cand);
            return;
        }
        snprintf(cand, sizeof(cand), "%s/%s", os4_dir, fname);
        if (is_hotbind_exec_ok(cand)) {
            snprintf(out_buf, cap, "%s", cand);
            return;
        }
    }
    pick_vendor_dep_only(vendor_dir, fname, bionic_alias, out_buf, cap);
}

static void pick_shim_file(const char *primary_dir, const char *vendor_dir,
                           char *out_buf, size_t cap, int allow_hotbind) {
    if (!out_buf || cap == 0) return;
    if (allow_hotbind) {
        char cand[512];
        snprintf(cand, sizeof(cand), "%s/libdijun_mali_bionic_shim.so", primary_dir);
        if (is_hotbind_exec_ok(cand)) {
            snprintf(out_buf, cap, "%s", cand);
            return;
        }
    }
    pick_vendor_shim_only(vendor_dir, out_buf, cap);
}

void dijun_mali_resolve_vendor_dep_paths(char *p_libz, size_t zcap,
                                         char *p_libcpp, size_t ccap,
                                         char *p_shim, size_t scap,
                                         char *p_mali, size_t mcap) {
    const char *vdir = getenv("DIJUN_MALI_VENDOR_DIR");
    if (!vdir || !vdir[0]) vdir = DIJUN_MALI_VENDOR_ROOT_DIR;
    pick_vendor_dep_only(vdir, "libz.so", "libz_mali_bionic.so", p_libz, zcap);
    pick_vendor_dep_only(vdir, "libc++.so", "libc++_mali_bionic.so", p_libcpp, ccap);
    pick_vendor_shim_only(vdir, p_shim, scap);
    if (p_mali && mcap > 0) {
        if (resolve_vendor_so_path_only(vdir, p_mali, mcap) != 0) {
            const char *fb_vdir = (vdir && vdir[0] && strcmp(vdir, "none") != 0)
                ? vdir
                : DIJUN_MALI_VENDOR_ROOT_DIR;
            snprintf(p_mali, mcap, "%s/mali_hybris/os4_lib64/libGLES_mali.so", fb_vdir);
        }
    }
}

void dijun_mali_resolve_dep_paths(char *p_libz, size_t zcap,
                                  char *p_libcpp, size_t ccap,
                                  char *p_shim, size_t scap,
                                  char *p_mali, size_t mcap) {
    const int allow_hb = is_hotbind_runtime_enabled();
    const char *dir = getenv("DIJUN_MALI_HYBRIS_DIR");
    if (!dir || !dir[0]) dir = DIJUN_MALI_HYBRIS_DIR;
    const char *os4_dir = getenv("DIJUN_MALI_OS4_DIR");
    if (!os4_dir || !os4_dir[0]) os4_dir = DIJUN_MALI_OS4_LIB_DIR;
    const char *vdir = getenv("DIJUN_MALI_VENDOR_DIR");
    if (!vdir || !vdir[0]) vdir = DIJUN_MALI_VENDOR_ROOT_DIR;

    pick_dep_file(dir, os4_dir, vdir, "libz.so", "libz_mali_bionic.so", p_libz, zcap, allow_hb);
    pick_dep_file(dir, os4_dir, vdir, "libc++.so", "libc++_mali_bionic.so", p_libcpp, ccap, allow_hb);
    pick_shim_file(dir, vdir, p_shim, scap, allow_hb);
    if (p_mali && mcap > 0) {
        dijun_mali_resolve_so_path(p_mali, mcap);
    }
}

static void bind_shim_callbacks_once(dijun_bionic_namespace_t *ns) {
    typedef int (*bind_fn_t)(const dijun_host_shim_callbacks_t *);
    bind_fn_t bind_fn =
        (bind_fn_t)dijun_bionic_ns_dlsym_wrapped(ns, NULL, "dijun_bionic_shim_bind_callbacks");
    if (!bind_fn) {
        dijun_trace_logf("RUNTIME", -1, "missing dijun_bionic_shim_bind_callbacks");
        return;
    }
    dijun_host_shim_callbacks_t wrapped = *dijun_host_get_shim_callbacks();
    wrapped.query_buffer_meta = (int (*)(const void *, dijun_shim_buffer_meta_t *))
        dijun_tramp_wrap_host_fn((void *)wrapped.query_buffer_meta);
    wrapped.import_native_handle = (int (*)(const void *, void **))
        dijun_tramp_wrap_host_fn((void *)wrapped.import_native_handle);
    wrapped.free_native_handle = (int (*)(void *))
        dijun_tramp_wrap_host_fn((void *)wrapped.free_native_handle);
    wrapped.lock_native_handle = (int (*)(void *, uint64_t, int32_t, int32_t, int32_t, int32_t, int32_t, void **))
        dijun_tramp_wrap_host_fn((void *)wrapped.lock_native_handle);
    wrapped.unlock_native_handle = (int (*)(void *, int32_t *))
        dijun_tramp_wrap_host_fn((void *)wrapped.unlock_native_handle);
    wrapped.alloc_native_handle = (int (*)(uint32_t, uint32_t, uint32_t, uint64_t, uint32_t, void **, uint32_t *))
        dijun_tramp_wrap_host_fn((void *)wrapped.alloc_native_handle);
    wrapped.get_system_prop = (int (*)(const char *, char *, size_t))
        dijun_tramp_wrap_host_fn((void *)wrapped.get_system_prop);
    wrapped.trace_msg = (void (*)(const char *, int32_t, const char *))
        dijun_tramp_wrap_host_fn((void *)wrapped.trace_msg);
    bind_fn(&wrapped);
}

static int try_load_mali_ns_once(const char *p_libz, const char *p_libcpp,
                                 const char *p_shim, const char *mali_path,
                                 dijun_bionic_namespace_t **out_ns,
                                 dijun_bionic_dso_t **out_mali,
                                 char *err, size_t err_cap) {
    dijun_bionic_namespace_t *ns =
        dijun_bionic_ns_create(dijun_bionic_bridge_resolve_unified, NULL, 1);
    if (!ns) {
        snprintf(err, err_cap, "ns_create failed");
        return -1;
    }
    const char *deps[3] = { p_libz, p_libcpp, p_shim };
    char sub_err[256];
    sub_err[0] = '\0';
    if (dijun_bionic_ns_load_live_batch(ns, deps, 3, NULL, sub_err, sizeof(sub_err)) != 0) {
        snprintf(err, err_cap, "load %s", sub_err);
        dijun_bionic_ns_destroy(ns);
        return -1;
    }
    bind_shim_callbacks_once(ns);
    sub_err[0] = '\0';
    dijun_bionic_dso_t *mali = dijun_bionic_ns_load_live(ns, mali_path, sub_err, sizeof(sub_err));
    if (!mali) {
        snprintf(err, err_cap, "load %s", sub_err);
        dijun_bionic_ns_destroy(ns);
        return -1;
    }
    *out_ns = ns;
    *out_mali = mali;
    return 0;
}

dijun_mali_runtime_t *dijun_mali_runtime_acquire(char *err_buf, size_t err_cap) {
    pthread_mutex_lock(&g_rt_lock);
    if (g_mali_rt.initialized && g_mali_rt.ns && g_mali_rt.mali_dso) {
        g_rt_refcount++;
        pthread_mutex_unlock(&g_rt_lock);
        return &g_mali_rt;
    }

    /* Fail-Closed /dev/mali0..9 preflight BEFORE mapping libGLES_mali.so:
     * prevents OS4 libGLES_mali.so::0xf38a5c NULL-deref SIGSEGV when mali_kbase.ko
     * is unloaded or /dev/mali0 is absent/inaccessible. */
    char pre_err[256];
    pre_err[0] = '\0';
    if (dijun_mali_devnode_preflight(pre_err, sizeof(pre_err)) != 0) {
        dijun_trace_logf("RUNTIME", -1, "Fail-Closed: %s", pre_err);
        snprintf(g_mali_rt.last_err, sizeof(g_mali_rt.last_err), "%s", pre_err);
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "%s", g_mali_rt.last_err);
        pthread_mutex_unlock(&g_rt_lock);
        return NULL;
    }

    /* Install lock-free kernel-level TPIDR_EL0 signal guards ABOVE OHOS MUSL-SIGCHAIN
     * before executing any Bionic DT_INIT / Mali code so signals delivered in bionic_tp
     * switch cleanly back to musl_tp before DFX_SignalHandler / host handlers run. */
    dijun_tcb_install_host_signal_guards();

    char p_libz[512], p_libcpp[512], p_shim[512], mali_path[512];
    dijun_mali_resolve_dep_paths(p_libz, sizeof(p_libz),
                                 p_libcpp, sizeof(p_libcpp),
                                 p_shim, sizeof(p_shim),
                                 mali_path, sizeof(mali_path));

    dijun_bionic_namespace_t *ns = NULL;
    dijun_bionic_dso_t *mali = NULL;
    char err[256];
    err[0] = '\0';

    if (try_load_mali_ns_once(p_libz, p_libcpp, p_shim, mali_path,
                              &ns, &mali, err, sizeof(err)) != 0) {
        /* W49F BUG-GFX-00: 100% automatic retry against /vendor/lib64/mali_hybris/os4_lib64/
         * whenever any non-vendor / hotbind candidate fails mmap(PROT_READ|PROT_EXEC)!
         * Preserve explicit nonexistent DIJUN_MALI_SO_PATH fault injection for P3_3A tests. */
        const char *env_so = getenv("DIJUN_MALI_SO_PATH");
        const char *vdir = getenv("DIJUN_MALI_VENDOR_DIR");
        int explicit_nonexistent_fault = (env_so && env_so[0] && access(env_so, F_OK) != 0);
        int vendor_disabled = (vdir && strcmp(vdir, "none") == 0);
        if (!explicit_nonexistent_fault && !vendor_disabled) {
            char vz[512], vcpp[512], vshim[512], vmali[512];
            dijun_mali_resolve_vendor_dep_paths(vz, sizeof(vz),
                                                vcpp, sizeof(vcpp),
                                                vshim, sizeof(vshim),
                                                vmali, sizeof(vmali));
            if (strcmp(p_libz, vz) != 0 || strcmp(p_libcpp, vcpp) != 0 ||
                strcmp(p_shim, vshim) != 0 || strcmp(mali_path, vmali) != 0) {
                dijun_trace_logf("RUNTIME", -1,
                                 "hotbind load failed (%s), retrying vendor %s", err, vmali);
                char verr[256];
                verr[0] = '\0';
                if (try_load_mali_ns_once(vz, vcpp, vshim, vmali,
                                          &ns, &mali, verr, sizeof(verr)) == 0) {
                    snprintf(mali_path, sizeof(mali_path), "%s", vmali);
                    err[0] = '\0';
                }
            }
        }
        if (!ns || !mali) {
            snprintf(g_mali_rt.last_err, sizeof(g_mali_rt.last_err), "%s", err);
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "%s", g_mali_rt.last_err);
            pthread_mutex_unlock(&g_rt_lock);
            return NULL;
        }
    }

    g_mali_rt.ns = ns;
    g_mali_rt.mali_dso = mali;
    g_mali_rt.initialized = 1;
    g_mali_rt.last_err[0] = '\0';
    g_rt_refcount = 1;
    dijun_trace_logf("RUNTIME", 0, "loaded Mali primary runtime: %s", mali_path);
    pthread_mutex_unlock(&g_rt_lock);
    return &g_mali_rt;
}

void dijun_mali_runtime_release(void) {
    pthread_mutex_lock(&g_rt_lock);
    if (g_rt_refcount > 0) {
        g_rt_refcount--;
        if (g_rt_refcount == 0 && g_mali_rt.initialized) {
            dijun_bionic_ns_destroy(g_mali_rt.ns);
            g_mali_rt.ns = NULL;
            g_mali_rt.mali_dso = NULL;
            g_mali_rt.initialized = 0;
        }
    }
    pthread_mutex_unlock(&g_rt_lock);
}
