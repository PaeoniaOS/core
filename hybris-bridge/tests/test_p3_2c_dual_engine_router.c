/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
/*
 * test_p3_2c_dual_engine_router.c - Real-source P3-2C R2 dual-engine (Mali / PanVK / ANGLE)
 * router, security hardening, atomic triad latch, single-instance EGL_* dispatch, hidden-visibility
 * router-shell rejection, v2/v3 concurrent init race guard, and 8T TSan regression suite.
 *
 * Covers every R1 blind-audit probe: Probe 1A, 1B, 2 (incl. positive angle->mali), 3A, 3B,
 * 4 (-fvisibility=hidden self-ref), 5B (v2+v3 concurrent race), and 6d (auto_fallback=0 state).
 */
#include "dijun_gpu_router.h"
#include "dijun_mali_trace.h"

#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

typedef int32_t EGLint;
typedef unsigned int EGLBoolean;
typedef unsigned int EGLenum;
typedef intptr_t EGLAttrib;
typedef void *EGLDisplay;
typedef void *EGLSurface;
typedef void *EGLContext;
typedef void *EGLNativeDisplayType;
typedef void (*__eglMustCastToProperFunctionPointerType)(void);
typedef int32_t VkResult;
typedef void *VkInstance;
typedef void *(*PFN_vkVoidFunction)(void);

#define EGL_FALSE             0U
#define EGL_TRUE              1U
#define EGL_NO_DISPLAY        ((EGLDisplay)0)
#define EGL_VENDOR            0x3053
#define EGL_PLATFORM_OHOS_KHR 0x34e0
#define GL_RENDERER           0x1F01U

#if defined(__has_feature)
#  if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#    define P32C_RACE_ITERS 24
#  else
#    define P32C_RACE_ITERS 70
#  endif
#else
#  define P32C_RACE_ITERS 70
#endif

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

static void write_raw_file(const char *path, const void *data, size_t len, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    assert(fd >= 0);
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        assert(w > 0);
        off += (size_t)w;
    }
    assert(fchmod(fd, mode) == 0);
    close(fd);
}

static void write_str_file(const char *path, const char *s, mode_t mode) {
    write_raw_file(path, s, strlen(s), mode);
}

static void copy_file(const char *src, const char *dst, mode_t mode) {
    int in_fd = open(src, O_RDONLY | O_CLOEXEC);
    assert(in_fd >= 0);
    int out_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    assert(out_fd >= 0);
    char buf[16384];
    for (;;) {
        ssize_t r = read(in_fd, buf, sizeof(buf));
        assert(r >= 0);
        if (r == 0) break;
        ssize_t off = 0;
        while (off < r) {
            ssize_t w = write(out_fd, buf + off, (size_t)(r - off));
            assert(w > 0);
            off += w;
        }
    }
    assert(fchmod(out_fd, mode) == 0);
    close(out_fd);
    close(in_fd);
}

static int file_contains(const char *path, const char *needle) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char buf[16384];
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    return strstr(buf, needle) != NULL;
}

struct phdr_scan_ctx {
    const char *needle;
    int found;
};

static int phdr_cb(struct dl_phdr_info *info, size_t sz, void *data) {
    (void)sz;
    struct phdr_scan_ctx *ctx = (struct phdr_scan_ctx *)data;
    if (info && info->dlpi_name && strstr(info->dlpi_name, ctx->needle) != NULL) {
        ctx->found = 1;
        return 1;
    }
    return 0;
}

static int is_so_mapped(const char *needle) {
    struct phdr_scan_ctx ctx = { needle, 0 };
    dl_iterate_phdr(phdr_cb, &ctx);
    return ctx.found;
}

/* Intentionally invokes null-safe generic uintptr_t(void) noop stub via GLES signature */
__attribute__((no_sanitize("function")))
static const unsigned char *call_gl_str_maybe_noop(void *fn, unsigned int nm) {
    typedef const unsigned char *(*pfn_gl_str_fn)(unsigned int);
    return ((pfn_gl_str_fn)fn)(nm);
}

static void test_conf_security_and_hardening(const char *base, const char *repo_conf) {
    char conf[512], list_p[512], no_flag[512], sym_p[512], fifo_p[512], dir_p[512];
    snprintf(conf, sizeof(conf), "%s/sec.conf", base);
    snprintf(list_p, sizeof(list_p), "%s/autofb.list", base);
    snprintf(no_flag, sizeof(no_flag), "%s/no_fb_flag", base);
    snprintf(sym_p, sizeof(sym_p), "%s/sec_sym.conf", base);
    snprintf(fifo_p, sizeof(fifo_p), "%s/sec_fifo.conf", base);
    snprintf(dir_p, sizeof(dir_p), "%s/sec_dir.conf", base);

    unsetenv("DIJUN_GPU_ENGINE");
    unsetenv("DIJUN_GPU_CONF");
    unsetenv("DIJUN_MALI_TRACE");
    setenv("DIJUN_GPU_FALLBACK_FLAG", no_flag, 1);
    setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", list_p, 1);
    write_str_file(list_p, "render_service # old\n", 0644);

    dijun_router_decision_t dec;

    dijun_router_eval(repo_conf, "render_service", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dec.auto_fallback_allowed == 0);
    assert(dec.fallback_triggered == 0);
    assert(dijun_trace_is_enabled() == 0);

    write_str_file(conf, "# \xe5\x8f\x8c\xe5\xbc\x95\xe6\x93\x8e\xe9\x85\x8d\xe7\xbd\xae\ndefault=angle\nauto_fallback=1\n", 0644);
    dijun_router_eval(conf, "com.ohos.browser", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_ANGLE_PANVK);
    assert(dec.auto_fallback_allowed == 1);
    assert(strcmp(dijun_router_engine_name(dec.selected_engine), "angle_panvk") == 0);

    const unsigned char bad_overlong[] = "default=angle\nauto_fallback=1\n# \xC0\xAF\n";
    const unsigned char bad_surrog[]   = "default=angle\nauto_fallback=1\n# \xED\xA0\x80\n";
    const unsigned char bad_stray[]    = "default=angle\nauto_fallback=1\n# \xFF\n";
    const unsigned char bad_trunc[]    = "default=angle\nauto_fallback=1\n# \xE2\x82";
    const unsigned char bad_ctrl_esc[] = "default=angle\nauto_fallback=1\n# \x1B[31m\n";
    const unsigned char bad_ctrl_bel[] = "default=angle\nauto_fallback=1\n# \x07\n";
    const unsigned char bad_nul[]      = "default=angle\0hidden\n";
    struct { const unsigned char *buf; size_t len; } enc_cases[] = {
        { bad_overlong, sizeof(bad_overlong) - 1U },
        { bad_surrog,   sizeof(bad_surrog) - 1U },
        { bad_stray,    sizeof(bad_stray) - 1U },
        { bad_trunc,    sizeof(bad_trunc) - 1U },
        { bad_ctrl_esc, sizeof(bad_ctrl_esc) - 1U },
        { bad_ctrl_bel, sizeof(bad_ctrl_bel) - 1U },
        { bad_nul,      sizeof(bad_nul) - 1U },
    };
    for (size_t i = 0U; i < sizeof(enc_cases) / sizeof(enc_cases[0]); ++i) {
        write_raw_file(conf, enc_cases[i].buf, enc_cases[i].len, 0644);
        dijun_router_eval(conf, "com.ohos.browser", &dec);
        assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
        assert(dec.auto_fallback_allowed == 0);
        if (i < 6U) {
            assert(strcmp(dec.reason, "conf_invalid_encoding") == 0);
        }
    }

    char long_line[400];
    memset(long_line, 'a', 270U);
    memcpy(long_line, "unknown=", 8U);
    snprintf(long_line + 270U, sizeof(long_line) - 270U, "default=angle\n");
    write_str_file(conf, long_line, 0644);
    dijun_router_eval(conf, "com.ohos.browser", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);

    size_t big_sz = DIJUN_GPU_CONF_MAX_BYTES + 64U;
    char *big = (char *)malloc(big_sz);
    assert(big != NULL);
    memset(big, ' ', big_sz);
    memcpy(big, "default=angle\n", 14U);
    write_raw_file(conf, big, big_sz, 0644);
    free(big);
    dijun_router_eval(conf, "com.ohos.browser", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);

    write_str_file(conf, "default=angle\nauto_fallback=1\n", 0644);
    char trav_p[600], dot_p[600], dslash_p[600], trail_p[600];
    snprintf(trav_p, sizeof(trav_p), "%s/../%s", base, "sec.conf");
    snprintf(dot_p, sizeof(dot_p), "%s/./sec.conf", base);
    snprintf(dslash_p, sizeof(dslash_p), "%s//sec.conf", base);
    snprintf(trail_p, sizeof(trail_p), "%s/", base);
    assert(dijun_router_open_reg_nofollow_ro(trav_p) == -EINVAL);
    assert(dijun_router_open_reg_nofollow_ro(dot_p) == -EINVAL);
    assert(dijun_router_open_reg_nofollow_ro(dslash_p) == -EINVAL);
    assert(dijun_router_open_reg_nofollow_ro(trail_p) == -EINVAL);
    assert(dijun_router_open_reg_nofollow_ro("configs/gpu_engine.conf") == -EINVAL);

    dijun_router_eval(trav_p, "com.ohos.browser", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);

    assert(symlink(conf, sym_p) == 0);
    dijun_router_eval(sym_p, "com.ohos.browser", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);

    assert(mkfifo(fifo_p, 0644) == 0);
    dijun_router_eval(fifo_p, "com.ohos.browser", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);

    assert(mkdir(dir_p, 0755) == 0);
    dijun_router_eval(dir_p, "com.ohos.browser", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);

    write_str_file(conf, "default=angle\nauto_fallback=1\n", 0666);
    dijun_router_eval(conf, "com.ohos.browser", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);
    assert(strcmp(dec.reason, "conf_bad_mode") == 0);

    write_str_file(conf, "default=bogus\nauto_fallback=1\n", 0644);
    dijun_router_eval(conf, "any_app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);
    assert(strcmp(dec.reason, "conf_invalid_default") == 0);

    write_str_file(conf,
        "default=mali\nauto_fallback=yes\n"
        "proc=no_colon\nproc=app:auto\nproc=app:bogus\n"
        "angle_proc=../evil\nangle_proc=a*b\nangle_proc=foo/bar\n", 0644);
    dijun_router_eval(conf, "app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);
    dijun_router_eval(conf, "a1b", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);

    unlink(sym_p);
    unlink(fifo_p);
    rmdir(dir_p);
    unlink(conf);
    unlink(list_p);
    printf("[OK] test_conf_security_and_hardening\n");
}

static void test_per_process_routing_and_probe6d(const char *base) {
    char conf[512], list_p[512], no_flag[512];
    snprintf(conf, sizeof(conf), "%s/route.conf", base);
    snprintf(list_p, sizeof(list_p), "%s/autofb2.list", base);
    snprintf(no_flag, sizeof(no_flag), "%s/no_fb_flag2", base);

    unsetenv("DIJUN_GPU_ENGINE");
    setenv("DIJUN_GPU_FALLBACK_FLAG", no_flag, 1);
    setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", list_p, 1);
    write_str_file(list_p, "render_service # prior_mali_crash\n", 0644);

    dijun_router_decision_t dec;

    write_str_file(conf,
        "auto_fallback=1\n"
        "default=mali\n"
        "angle_proc=com.ohos.browser*\n"
        "proc=com.ohos.browser.legacy:mali\n"
        "proc=com.ohos.browser:render:angle\n"
        "angle_proc=render_service\n"
        "panvk_proc=vk_bench\n"
        "angle_proc=exact_only\n"
        "fallback_proc=safe_panvk\n"
        "angle_proc=safe_panvk\n"
        "primary_proc=*\n", 0644);

    dijun_router_eval(conf, "render_service", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_ANGLE_PANVK);
    assert(dec.auto_fallback_allowed == 1);
    assert(dijun_router_begin_mali_init(&dec) == 0);

    dijun_router_eval(conf, "com.ohos.browser", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_ANGLE_PANVK && dec.auto_fallback_allowed == 1);
    dijun_router_eval(conf, "com.ohos.browser.helper", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_ANGLE_PANVK && dec.auto_fallback_allowed == 1);

    dijun_router_eval(conf, "com.ohos.browser.legacy", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 1);

    dijun_router_eval(conf, "com.ohos.browser:render", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_ANGLE_PANVK);
    assert(strcmp(dec.reason, "conf_proc=com.ohos.browser:render:angle") == 0);

    dijun_router_eval(conf, "exact_only_plus", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    dijun_router_eval(conf, "exact_only", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_ANGLE_PANVK);

    dijun_router_eval(conf, "vk_bench", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK && dec.auto_fallback_allowed == 0);

    dijun_router_eval(conf, "safe_panvk", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK && dec.auto_fallback_allowed == 0);

    /* Probe 6d (P1-1): auto_fallback=0 failure MUST keep selected_engine=MALI_HYBRIS and fallback_triggered=0 */
    write_str_file(conf, "default=mali\nauto_fallback=0\n", 0644);
    dijun_router_eval(conf, "probe6d_app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);
    dijun_router_end_mali_init(&dec, 0, "mali_only_acquire_failed");
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dec.fallback_triggered == 0);
    assert(strcmp(dec.reason, "mali_fail:mali_only_acquire_failed") == 0);

    write_str_file(conf, "default=angle\nauto_fallback=1\n", 0644);
    dijun_router_eval(conf, "angle_clean_app", &dec);
    dijun_router_mark_mali_fallback(&dec, "angle_egl_missing");
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.fallback_triggered == 1);
    assert(dijun_router_is_auto_fallback_listed(list_p, "angle_clean_app") == 0);

    setenv("DIJUN_GPU_ENGINE", "angle", 1);
    dijun_router_eval(conf, "x", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_ANGLE_PANVK && dec.auto_fallback_allowed == 0);
    unsetenv("DIJUN_GPU_ENGINE");

    unlink(conf);
    unlink(list_p);
    printf("[OK] test_per_process_routing_and_probe6d\n");
}

struct triad_paths {
    const char *host_hybris;
    const char *host_egl;
    const char *host_gles2;
    const char *host_gles3;
    const char *host_vk;
    const char *angle_egl;
    const char *angle_gles;
    const char *panvk_icd;
    const char *bionic_fake;
    const char *broken_egl;
    const char *hmi_fake;
    const char *real_angle_egl;
    const char *real_angle_gles;
    const char *old_mesa_gles;
    const char *hidden_rtr_gles;
    const char *mali_pos_hybris;
    const char *base_tmp;
};

struct mt_angle_arg {
    void *egl_h;
    void *gles_h;
    void *vk_h;
    atomic_int *fail_flag;
};

static void *mt_angle_worker(void *arg) {
    struct mt_angle_arg *a = (struct mt_angle_arg *)arg;
    typedef EGLDisplay (*pfn_gpd)(EGLenum, void *, const EGLAttrib *);
    typedef EGLBoolean (*pfn_init)(EGLDisplay, EGLint *, EGLint *);
    typedef const char *(*pfn_qs)(EGLDisplay, EGLint);
    typedef __eglMustCastToProperFunctionPointerType (*pfn_gpa)(const char *);
    typedef void *(*pfn_gl_lookup)(const char *, int);
    typedef int (*pfn_gl_noop)(const void *);
    typedef VkResult (*pfn_neg)(uint32_t *);
    typedef PFN_vkVoidFunction (*pfn_gipa)(VkInstance, const char *);

    pfn_gpd egpd = (pfn_gpd)dlsym(a->egl_h, "eglGetPlatformDisplay");
    pfn_init einit = (pfn_init)dlsym(a->egl_h, "eglInitialize");
    pfn_qs eqs = (pfn_qs)dlsym(a->egl_h, "eglQueryString");
    pfn_gpa egpa = (pfn_gpa)dlsym(a->egl_h, "eglGetProcAddress");
    pfn_gl_lookup gl_lookup = (pfn_gl_lookup)dlsym(a->gles_h, "dijun_gles_lazy_lookup_by_name_for_test");
    pfn_gl_noop gl_noop = (pfn_gl_noop)dlsym(a->gles_h, "dijun_gles_lazy_is_noop_for_test");
    pfn_neg vneg = (pfn_neg)dlsym(a->vk_h, "vk_icdNegotiateLoaderICDInterfaceVersion");
    pfn_gipa vgipa = (pfn_gipa)dlsym(a->vk_h, "vk_icdGetInstanceProcAddr");
    assert(egpd && einit && eqs && egpa && gl_lookup && gl_noop && vneg && vgipa);

    void *fake_nd = (void *)(uintptr_t)0xA1B2C300ULL;
    for (int i = 0; i < 24; ++i) {
        EGLDisplay dpy = egpd(EGL_PLATFORM_OHOS_KHR, fake_nd, NULL);
        EGLint maj = 0, min = 0;
        const char *ven = eqs(dpy, EGL_VENDOR);
        if (dpy != (EGLDisplay)(uintptr_t)0xA461E001ULL ||
            einit(dpy, &maj, &min) != EGL_TRUE || maj != 1 || min != 5 ||
            !ven || strcmp(ven, "ANGLE (PanVK Mock)") != 0 ||
            egpa("eglGetPlatformDisplay") == NULL) {
            atomic_store(a->fail_flag, 1);
            return NULL;
        }
        typedef const unsigned char *(*pfn_gl_str)(unsigned int);
        pfn_gl_str gl_str = (pfn_gl_str)gl_lookup("glGetString", 2);
        if (!gl_str || gl_noop((const void *)gl_str) != 0 ||
            strcmp((const char *)gl_str(GL_RENDERER), "ANGLE PanVK GLES3.2 Mock") != 0) {
            atomic_store(a->fail_flag, 1);
            return NULL;
        }
        uint32_t v = 5U;
        typedef int (*pfn_ci)(void);
        pfn_ci fn_ci = (pfn_ci)(void *)vgipa(NULL, "vkCreateInstance");
        if (vneg(&v) != 0 || v != 5U || !fn_ci || fn_ci() != 0x50414E56) {
            atomic_store(a->fail_flag, 1);
            return NULL;
        }
    }
    return NULL;
}

static void run_child_angle_happy_and_tsan(const struct triad_paths *tp) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        char conf[512], trace_p[512], list_p[512], no_flag[512];
        snprintf(conf, sizeof(conf), "%s/happy_angle.conf", tp->base_tmp);
        snprintf(trace_p, sizeof(trace_p), "%s/happy_angle.trace", tp->base_tmp);
        snprintf(list_p, sizeof(list_p), "%s/happy_autofb.list", tp->base_tmp);
        snprintf(no_flag, sizeof(no_flag), "%s/happy_no_flag", tp->base_tmp);
        write_str_file(conf, "default=angle\nauto_fallback=0\ntrace=1\n", 0644);

        unsetenv("DIJUN_GPU_ENGINE");
        unsetenv("DIJUN_GLESV2_FALLBACK_PATH");
        unsetenv("ANGLE_GLESV2_LIB");
        setenv("DIJUN_GPU_CONF", conf, 1);
        setenv("DIJUN_GPU_FALLBACK_FLAG", no_flag, 1);
        setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", list_p, 1);
        setenv("DIJUN_MALI_TRACE", "1", 1);
        setenv("DIJUN_MALI_TRACE_PATH", trace_p, 1);
        setenv("DIJUN_MALI_HYBRIS_SO_PATH", tp->host_hybris, 1);
        setenv("DIJUN_MALI_VENDOR_DIR", "none", 1);
        setenv("DIJUN_MALI_SO_PATH", "/nonexistent/must_not_load_mali.so", 1);
        setenv("DIJUN_ANGLE_EGL_PATH", tp->angle_egl, 1);
        setenv("DIJUN_ANGLE_GLESV2_PATH", tp->angle_gles, 1);
        setenv("DIJUN_ANGLE_VULKAN_LIB", tp->panvk_icd, 1);

        int fd0 = count_open_fds();
        void *egl_h = dlopen(tp->host_egl, RTLD_NOW | RTLD_LOCAL);
        void *gles_h = dlopen(tp->host_gles2, RTLD_NOW | RTLD_LOCAL);
        void *vk_h = dlopen(tp->host_vk, RTLD_NOW | RTLD_LOCAL);
        assert(egl_h && gles_h && vk_h);

        atomic_int fail_flag = 0;
        struct mt_angle_arg arg = { egl_h, gles_h, vk_h, &fail_flag };
        pthread_t th[8];
        for (int i = 0; i < 8; ++i) assert(pthread_create(&th[i], NULL, mt_angle_worker, &arg) == 0);
        for (int i = 0; i < 8; ++i) assert(pthread_join(th[i], NULL) == 0);
        assert(atomic_load(&fail_flag) == 0);

        assert(dlsym(RTLD_DEFAULT, "angle_private_sentinel_sym") == NULL);
        assert(is_so_mapped("libGLES_mali") == 0);

        typedef int (*pfn_is_angle)(void);
        pfn_is_angle is_ang = (pfn_is_angle)dlsym(egl_h, "dijun_egl_test_is_angle_active");
        assert(is_ang && is_ang() == 1);
        typedef EGLDisplay (*pfn_gpde)(EGLenum, void *, const EGLint *);
        pfn_gpde egpde = (pfn_gpde)dlsym(egl_h, "eglGetPlatformDisplayEXT");
        assert(egpde && egpde(EGL_PLATFORM_OHOS_KHR, (void *)(uintptr_t)0xA1B2C300ULL, NULL) ==
               (EGLDisplay)(uintptr_t)0xA461E002ULL);

        assert(count_open_fds() == fd0);
        unlink(conf);
        unlink(trace_p);
        _exit(0);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    printf("[OK] test_p3_2c_angle_happy_8t_tsan_and_rtld_local_isolation\n");
}

/* Probe 1A & 1B: simulated /vendor/lib64 layout with libvulkan_dijun_dual.so at
 * <vdir>/libvulkan_panfrost.so and real PanVK at <vdir>/mali_hybris/fallback/libvulkan_panfrost_fallback.so */
static void run_child_probe1_vendor_layout(const struct triad_paths *tp, int mode) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        char vdir[512], fb_dir[560], ang_dir[560], shell_vk[600], real_vk[600], ang_egl[600], ang_gles[600];
        char conf[512], trace_p[512], no_flag[512], list_p[512];
        snprintf(vdir, sizeof(vdir), "%s/vlayout_%d", tp->base_tmp, mode);
        snprintf(fb_dir, sizeof(fb_dir), "%s/mali_hybris/fallback", vdir);
        snprintf(ang_dir, sizeof(ang_dir), "%s/angle", vdir);
        snprintf(shell_vk, sizeof(shell_vk), "%s/libvulkan_panfrost.so", vdir);
        snprintf(real_vk, sizeof(real_vk), "%s/libvulkan_panfrost_fallback.so", fb_dir);
        snprintf(ang_egl, sizeof(ang_egl), "%s/libEGL_angle.so", ang_dir);
        snprintf(ang_gles, sizeof(ang_gles), "%s/libGLESv2_angle.so", ang_dir);
        snprintf(conf, sizeof(conf), "%s/probe1_%d.conf", tp->base_tmp, mode);
        snprintf(trace_p, sizeof(trace_p), "%s/probe1_%d.trace", tp->base_tmp, mode);
        snprintf(no_flag, sizeof(no_flag), "%s/probe1_%d_no_flag", tp->base_tmp, mode);
        snprintf(list_p, sizeof(list_p), "%s/probe1_%d_autofb", tp->base_tmp, mode);

        char mh_dir[540];
        snprintf(mh_dir, sizeof(mh_dir), "%s/mali_hybris", vdir);
        assert(mkdir(vdir, 0755) == 0);
        assert(mkdir(mh_dir, 0755) == 0);
        assert(mkdir(fb_dir, 0755) == 0);
        assert(mkdir(ang_dir, 0755) == 0);
        copy_file(tp->host_vk, shell_vk, 0755);
        copy_file(tp->real_angle_egl, ang_egl, 0755);
        copy_file(tp->real_angle_gles, ang_gles, 0755);
        if (mode == 0 || mode == 1) {
            copy_file(tp->panvk_icd, real_vk, 0755);
        }

        write_str_file(conf, "default=angle\nauto_fallback=0\ntrace=1\n", 0644);
        unsetenv("DIJUN_GPU_ENGINE");
        unsetenv("DIJUN_VK_FALLBACK_PATH");
        unsetenv("DIJUN_ANGLE_EGL_PATH");
        unsetenv("DIJUN_ANGLE_GLESV2_PATH");
        unsetenv("DIJUN_GLESV2_FALLBACK_PATH");
        unsetenv("ANGLE_GLESV2_LIB");
        if (mode == 0) {
            /* Probe 1A (fixed): recommended path points to mali_hybris/fallback/libvulkan_panfrost_fallback.so */
            setenv("DIJUN_ANGLE_VULKAN_LIB", real_vk, 1);
        } else if (mode == 1) {
            /* Probe 1A (hostile): pointing DIJUN_ANGLE_VULKAN_LIB at router shell MUST self-reject 3/3 */
            setenv("DIJUN_ANGLE_VULKAN_LIB", shell_vk, 1);
        } else {
            /* Probe 1B: unset env + real PanVK deleted -> MUST NOT falsely bind <vdir>/libvulkan_panfrost.so */
            unsetenv("DIJUN_ANGLE_VULKAN_LIB");
        }
        setenv("DIJUN_MALI_VENDOR_DIR", vdir, 1);
        setenv("DIJUN_SANDBOX_FALLBACK_DIR", "/nonexistent/no_sb_fb", 1);
        setenv("DIJUN_MALI_HYBRIS_SO_PATH", tp->host_hybris, 1);
        setenv("DIJUN_MALI_SO_PATH", "/nonexistent/no_mali.so", 1);
        setenv("DIJUN_GPU_CONF", conf, 1);
        setenv("DIJUN_GPU_FALLBACK_FLAG", no_flag, 1);
        setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", list_p, 1);
        setenv("DIJUN_MALI_TRACE", "1", 1);
        setenv("DIJUN_MALI_TRACE_PATH", trace_p, 1);

        int fd0 = count_open_fds();
        void *egl_h = dlopen(tp->host_egl, RTLD_NOW | RTLD_LOCAL);
        void *gles_h = dlopen(tp->host_gles2, RTLD_NOW | RTLD_LOCAL);
        void *vk_h = dlopen(shell_vk, RTLD_NOW | RTLD_LOCAL);
        assert(egl_h && gles_h && vk_h);

        typedef EGLDisplay (*pfn_gd)(EGLNativeDisplayType);
        typedef void *(*pfn_gl_lookup)(const char *, int);
        typedef VkResult (*pfn_neg)(uint32_t *);
        typedef PFN_vkVoidFunction (*pfn_gipa)(VkInstance, const char *);
        pfn_gd egd = (pfn_gd)dlsym(egl_h, "eglGetDisplay");
        pfn_gl_lookup gl_lookup = (pfn_gl_lookup)dlsym(gles_h, "dijun_gles_lazy_lookup_by_name_for_test");
        pfn_neg vneg = (pfn_neg)dlsym(vk_h, "vk_icdNegotiateLoaderICDInterfaceVersion");
        pfn_gipa vgipa = (pfn_gipa)dlsym(vk_h, "vk_icdGetInstanceProcAddr");
        assert(egd && gl_lookup && vneg && vgipa);

        EGLDisplay dpy = egd(NULL);
        void *gl_str = gl_lookup("glGetString", 2);
        uint32_t v = 5U;
        VkResult vrc = vneg(&v);
        PFN_vkVoidFunction vci = vgipa(NULL, "vkCreateInstance");

        if (mode == 0) {
            assert(dpy == (EGLDisplay)(uintptr_t)0xA461E101ULL);
            assert(gl_str != NULL && call_gl_str_maybe_noop(gl_str, GL_RENDERER) != NULL);
            assert(vrc == 0 && vci != NULL);
        } else {
            /* Mode 1 (hostile shell_vk) & Mode 2 (missing real_vk): ALL 3 MUST Fail-Closed together! */
            assert(dpy == EGL_NO_DISPLAY);
            assert(gl_str != NULL && call_gl_str_maybe_noop(gl_str, GL_RENDERER) == NULL);
            assert(vrc != 0 && vci == NULL);
            if (mode == 1) {
                assert(file_contains(trace_p, "angle_vk_self_rejected"));
            } else {
                assert(file_contains(trace_p, "angle_vk_missing"));
            }
        }
        assert(count_open_fds() == fd0);
        unlink(shell_vk); unlink(real_vk); unlink(ang_egl); unlink(ang_gles);
        rmdir(ang_dir); rmdir(fb_dir); rmdir(mh_dir); rmdir(vdir);
        unlink(conf); unlink(trace_p);
        _exit(0);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

/* Probe 3A & 3B: split dirA/dirB + stray DIJUN_GLESV2_FALLBACK_PATH hijack */
static void run_child_probe3_single_instance(const struct triad_paths *tp, int legacy_conflict_mode) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        char dirA[512], dirB[512], eglA[600], glesB[600], conf[512], trace_p[512], no_flag[512], list_p[512];
        snprintf(dirA, sizeof(dirA), "%s/p3_dirA_%d", tp->base_tmp, legacy_conflict_mode);
        snprintf(dirB, sizeof(dirB), "%s/p3_dirB_%d", tp->base_tmp, legacy_conflict_mode);
        snprintf(eglA, sizeof(eglA), "%s/libEGL_angle.so", dirA);
        snprintf(glesB, sizeof(glesB), "%s/libGLESv2_angle.so", dirB);
        snprintf(conf, sizeof(conf), "%s/p3_%d.conf", tp->base_tmp, legacy_conflict_mode);
        snprintf(trace_p, sizeof(trace_p), "%s/p3_%d.trace", tp->base_tmp, legacy_conflict_mode);
        snprintf(no_flag, sizeof(no_flag), "%s/p3_%d_nf", tp->base_tmp, legacy_conflict_mode);
        snprintf(list_p, sizeof(list_p), "%s/p3_%d_af", tp->base_tmp, legacy_conflict_mode);
        assert(mkdir(dirA, 0755) == 0);
        assert(mkdir(dirB, 0755) == 0);

        if (legacy_conflict_mode == 0) {
            /* Real P3-2B: EGL_* exported in glesB -> single-instance zero-TLS-split, immune to hijack! */
            copy_file(tp->real_angle_egl, eglA, 0755);
            copy_file(tp->real_angle_gles, glesB, 0755);
            setenv("DIJUN_GLESV2_FALLBACK_PATH", tp->old_mesa_gles, 1);
        } else if (legacy_conflict_mode == 1) {
            /* Legacy mock without EGL_*, split dirA/dirB -> MUST reject angle_dir_mismatch */
            copy_file(tp->angle_egl, eglA, 0755);
            copy_file(tp->angle_gles, glesB, 0755);
            unsetenv("DIJUN_GLESV2_FALLBACK_PATH");
        } else {
            /* Legacy mock without EGL_*, same dir, conflicting DIJUN_GLESV2_FALLBACK_PATH -> reject */
            copy_file(tp->angle_egl, eglA, 0755);
            snprintf(glesB, sizeof(glesB), "%s/libGLESv2_angle.so", dirA);
            copy_file(tp->angle_gles, glesB, 0755);
            setenv("DIJUN_GLESV2_FALLBACK_PATH", tp->old_mesa_gles, 1);
        }
        unsetenv("ANGLE_GLESV2_LIB");
        write_str_file(conf, "default=angle\nauto_fallback=0\ntrace=1\n", 0644);
        unsetenv("DIJUN_GPU_ENGINE");
        setenv("DIJUN_GPU_CONF", conf, 1);
        setenv("DIJUN_GPU_FALLBACK_FLAG", no_flag, 1);
        setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", list_p, 1);
        setenv("DIJUN_MALI_TRACE", "1", 1);
        setenv("DIJUN_MALI_TRACE_PATH", trace_p, 1);
        setenv("DIJUN_MALI_HYBRIS_SO_PATH", tp->host_hybris, 1);
        setenv("DIJUN_MALI_VENDOR_DIR", "none", 1);
        setenv("DIJUN_ANGLE_EGL_PATH", eglA, 1);
        setenv("DIJUN_ANGLE_GLESV2_PATH", glesB, 1);
        setenv("DIJUN_ANGLE_VULKAN_LIB", tp->panvk_icd, 1);

        int fd0 = count_open_fds();
        void *egl_h = dlopen(tp->host_egl, RTLD_NOW | RTLD_LOCAL);
        void *gles_h = dlopen(tp->host_gles2, RTLD_NOW | RTLD_LOCAL);
        assert(egl_h && gles_h);

        typedef EGLDisplay (*pfn_gd)(EGLNativeDisplayType);
        typedef EGLBoolean (*pfn_mc)(EGLDisplay, EGLSurface, EGLSurface, EGLContext);
        typedef void *(*pfn_gl_lookup)(const char *, int);
        pfn_gd egd = (pfn_gd)dlsym(egl_h, "eglGetDisplay");
        pfn_mc emc = (pfn_mc)dlsym(egl_h, "eglMakeCurrent");
        pfn_gl_lookup gl_lookup = (pfn_gl_lookup)dlsym(gles_h, "dijun_gles_lazy_lookup_by_name_for_test");
        assert(egd && emc && gl_lookup);

        EGLDisplay dpy = egd(NULL);
        void *gl_str = gl_lookup("glGetString", 2);
        if (legacy_conflict_mode == 0) {
            assert(dpy == (EGLDisplay)(uintptr_t)0xA461E101ULL);
            assert(emc(dpy, NULL, NULL, (EGLContext)(uintptr_t)0xC07E5701ULL) == EGL_TRUE);
            const char *ren = (const char *)call_gl_str_maybe_noop(gl_str, GL_RENDERER);
            assert(ren && strcmp(ren, "ANGLE_CTX_OK_SINGLE_INSTANCE") == 0);
            assert(is_so_mapped("mock_old_mesa_gles") == 0);
        } else if (legacy_conflict_mode == 1) {
            assert(dpy == EGL_NO_DISPLAY);
            assert(call_gl_str_maybe_noop(gl_str, GL_RENDERER) == NULL);
            assert(file_contains(trace_p, "angle_dir_mismatch"));
        } else {
            assert(dpy == EGL_NO_DISPLAY);
            assert(call_gl_str_maybe_noop(gl_str, GL_RENDERER) == NULL);
            assert(file_contains(trace_p, "angle_gles_env_conflict"));
        }
        assert(count_open_fds() == fd0);
        unlink(eglA); unlink(glesB); rmdir(dirA); rmdir(dirB);
        unlink(conf); unlink(trace_p);
        _exit(0);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

/* Probe 2 positive: real angle -> mali single-hop fallback on BOTH EGL and GLES (zero split-brain) */
static void run_child_probe2_positive_angle_to_mali(const struct triad_paths *tp) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        char conf[512], trace_p[512], no_flag[512], list_p[512];
        snprintf(conf, sizeof(conf), "%s/p2pos.conf", tp->base_tmp);
        snprintf(trace_p, sizeof(trace_p), "%s/p2pos.trace", tp->base_tmp);
        snprintf(no_flag, sizeof(no_flag), "%s/p2pos_nf", tp->base_tmp);
        snprintf(list_p, sizeof(list_p), "%s/p2pos_af", tp->base_tmp);
        write_str_file(conf, "default=angle\nauto_fallback=1\ntrace=1\n", 0644);

        unsetenv("DIJUN_GPU_ENGINE");
        setenv("DIJUN_GPU_CONF", conf, 1);
        setenv("DIJUN_GPU_FALLBACK_FLAG", no_flag, 1);
        setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", list_p, 1);
        setenv("DIJUN_MALI_TRACE", "1", 1);
        setenv("DIJUN_MALI_TRACE_PATH", trace_p, 1);
        setenv("DIJUN_MALI_HYBRIS_SO_PATH", tp->mali_pos_hybris, 1);
        setenv("DIJUN_MALI_VENDOR_DIR", "none", 1);
        setenv("DIJUN_ANGLE_EGL_PATH", "/nonexistent/missing_angle_egl.so", 1);
        setenv("DIJUN_ANGLE_GLESV2_PATH", tp->angle_gles, 1);
        setenv("DIJUN_ANGLE_VULKAN_LIB", tp->panvk_icd, 1);

        int fd0 = count_open_fds();
        void *egl_h = dlopen(tp->host_egl, RTLD_NOW | RTLD_LOCAL);
        void *gles_h = dlopen(tp->host_gles2, RTLD_NOW | RTLD_LOCAL);
        assert(egl_h && gles_h);

        typedef EGLDisplay (*pfn_gd)(EGLNativeDisplayType);
        typedef const char *(*pfn_qs)(EGLDisplay, EGLint);
        typedef void *(*pfn_gl_lookup)(const char *, int);
        typedef const dijun_router_decision_t *(*pfn_get_dec)(void);
        pfn_gd egd = (pfn_gd)dlsym(egl_h, "eglGetDisplay");
        pfn_qs eqs = (pfn_qs)dlsym(egl_h, "eglQueryString");
        pfn_gl_lookup gl_lookup = (pfn_gl_lookup)dlsym(gles_h, "dijun_gles_lazy_lookup_by_name_for_test");
        pfn_get_dec get_dec = (pfn_get_dec)dlsym(egl_h, "dijun_egl_test_get_decision");
        assert(egd && eqs && gl_lookup && get_dec);

        EGLDisplay dpy = egd(NULL);
        assert(dpy == (EGLDisplay)(uintptr_t)0x0A11D001ULL);
        assert(strcmp(eqs(dpy, EGL_VENDOR), "MALI_POSITIVE_FALLBACK") == 0);

        void *gl_str = gl_lookup("glGetString", 2);
        assert(gl_str != NULL);
        assert(strcmp((const char *)call_gl_str_maybe_noop(gl_str, GL_RENDERER), "MALI_POSITIVE_FALLBACK") == 0);

        const dijun_router_decision_t *dec = get_dec();
        assert(dec->selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
        assert(dec->fallback_triggered == 1);
        assert(dec->auto_fallback_allowed == 0);
        assert(strncmp(dec->reason, "fallback_mali:angle_egl_missing", 30) == 0);
        assert(access(list_p, F_OK) != 0);
        assert(is_so_mapped("libGLESv2_angle") == 0);
        assert(is_so_mapped("libvulkan_panfrost") == 0);
        assert(count_open_fds() == fd0);
        unlink(conf); unlink(trace_p);
        _exit(0);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    printf("[OK] test_probe2_positive_single_hop_angle_to_mali (EGL+GLES aligned, 0 ANGLE mapped, fd_delta=0)\n");
}

/* Probe 5B: 2-thread concurrent first-init of libGLESv2 + libGLESv3 (0 noop_stub freezes) */
struct v23_arg {
    void *so_h;
    int ver;
    atomic_int *fail;
};

static void *v23_worker(void *p) {
    struct v23_arg *a = (struct v23_arg *)p;
    typedef void *(*pfn_gl_lookup)(const char *, int);
    typedef int (*pfn_gl_noop)(const void *);
    pfn_gl_lookup gl_lookup = (pfn_gl_lookup)dlsym(a->so_h, "dijun_gles_lazy_lookup_by_name_for_test");
    pfn_gl_noop gl_noop = (pfn_gl_noop)dlsym(a->so_h, "dijun_gles_lazy_is_noop_for_test");
    assert(gl_lookup && gl_noop);
    void *fn_gs = gl_lookup("glGetString", a->ver);
    void *fn_vp = gl_lookup("glViewport", a->ver);
    if (!fn_gs || !fn_vp || gl_noop(fn_gs) != 0 || gl_noop(fn_vp) != 0) {
        atomic_store(a->fail, 1);
        return NULL;
    }
    if (call_gl_str_maybe_noop(fn_gs, GL_RENDERER) == NULL) {
        atomic_store(a->fail, 1);
    }
    return NULL;
}

static void run_probe5b_v2_v3_concurrent_race(const struct triad_paths *tp) {
    for (int iter = 0; iter < P32C_RACE_ITERS; ++iter) {
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            char conf[512], no_flag[512], list_p[512];
            snprintf(conf, sizeof(conf), "%s/p5b.conf", tp->base_tmp);
            snprintf(no_flag, sizeof(no_flag), "%s/p5b_nf", tp->base_tmp);
            snprintf(list_p, sizeof(list_p), "%s/p5b_af", tp->base_tmp);
            if (iter == 0) {
                write_str_file(conf, "default=angle\nauto_fallback=0\ntrace=0\n", 0644);
            }
            unsetenv("DIJUN_GPU_ENGINE");
            setenv("DIJUN_GPU_CONF", conf, 1);
            setenv("DIJUN_GPU_FALLBACK_FLAG", no_flag, 1);
            setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", list_p, 1);
            setenv("DIJUN_MALI_HYBRIS_SO_PATH", tp->host_hybris, 1);
            setenv("DIJUN_MALI_VENDOR_DIR", "none", 1);
            setenv("DIJUN_ANGLE_EGL_PATH", tp->real_angle_egl, 1);
            setenv("DIJUN_ANGLE_GLESV2_PATH", tp->real_angle_gles, 1);
            setenv("DIJUN_ANGLE_VULKAN_LIB", tp->panvk_icd, 1);

            void *h2 = dlopen(tp->host_gles2, RTLD_NOW | RTLD_LOCAL);
            void *h3 = dlopen(tp->host_gles3, RTLD_NOW | RTLD_LOCAL);
            assert(h2 && h3);

            atomic_int fail = 0;
            struct v23_arg a2 = { h2, 2, &fail };
            struct v23_arg a3 = { h3, 3, &fail };
            pthread_t t2, t3;
            assert(pthread_create(&t2, NULL, v23_worker, &a2) == 0);
            assert(pthread_create(&t3, NULL, v23_worker, &a3) == 0);
            assert(pthread_join(t2, NULL) == 0);
            assert(pthread_join(t3, NULL) == 0);
            _exit(atomic_load(&fail) == 0 ? 0 : 1);
        }
        int st = 0;
        assert(waitpid(pid, &st, 0) == pid);
        assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
    char conf[512];
    snprintf(conf, sizeof(conf), "%s/p5b.conf", tp->base_tmp);
    unlink(conf);
    printf("[OK] test_probe5b_v2_v3_concurrent_first_init (%d/%d iters, 0 noop_stub freezes)\n",
           P32C_RACE_ITERS, P32C_RACE_ITERS);
}

/* Unified triad fault-injection matrix (P0-2: ALL 3 EGL/GLES/VK strictly agree on failure/fallback!) */
static void run_child_fault_case(const struct triad_paths *tp,
                                 const char *case_name,
                                 int auto_fallback,
                                 const char *bad_egl,
                                 const char *bad_gles,
                                 const char *bad_vk,
                                 const char *expect_trace_tag) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        char conf[512], trace_p[512], list_p[512], no_flag[512];
        snprintf(conf, sizeof(conf), "%s/fault_%s.conf", tp->base_tmp, case_name);
        snprintf(trace_p, sizeof(trace_p), "%s/fault_%s.trace", tp->base_tmp, case_name);
        snprintf(list_p, sizeof(list_p), "%s/fault_%s_autofb.list", tp->base_tmp, case_name);
        snprintf(no_flag, sizeof(no_flag), "%s/fault_%s_no_flag", tp->base_tmp, case_name);
        char cfg_buf[128];
        snprintf(cfg_buf, sizeof(cfg_buf), "default=angle\nauto_fallback=%d\ntrace=1\n", auto_fallback);
        write_str_file(conf, cfg_buf, 0644);

        unsetenv("DIJUN_GPU_ENGINE");
        unsetenv("DIJUN_GLESV2_FALLBACK_PATH");
        unsetenv("ANGLE_GLESV2_LIB");
        setenv("DIJUN_GPU_CONF", conf, 1);
        setenv("DIJUN_GPU_FALLBACK_FLAG", no_flag, 1);
        setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", list_p, 1);
        setenv("DIJUN_MALI_TRACE", "1", 1);
        setenv("DIJUN_MALI_TRACE_PATH", trace_p, 1);
        setenv("DIJUN_MALI_HYBRIS_SO_PATH", tp->host_hybris, 1);
        setenv("DIJUN_MALI_VENDOR_DIR", "none", 1);
        setenv("DIJUN_MALI_SO_PATH", "/nonexistent/secret_mali_probe/libGLES_mali.so", 1);
        setenv("DIJUN_SANDBOX_FALLBACK_DIR", "/nonexistent/no_sb_fb", 1);
        setenv("DIJUN_VENDOR_PASSTHROUGH_DIR", "/nonexistent/no_vp_fb", 1);
        setenv("DIJUN_ANGLE_EGL_PATH", bad_egl, 1);
        setenv("DIJUN_ANGLE_GLESV2_PATH", bad_gles, 1);
        setenv("DIJUN_ANGLE_VULKAN_LIB", bad_vk, 1);

        int fd0 = count_open_fds();
        void *egl_h = dlopen(tp->host_egl, RTLD_NOW | RTLD_LOCAL);
        void *gles_h = dlopen(tp->host_gles2, RTLD_NOW | RTLD_LOCAL);
        void *vk_h = dlopen(tp->host_vk, RTLD_NOW | RTLD_LOCAL);
        assert(egl_h && gles_h && vk_h);

        typedef EGLDisplay (*pfn_gd)(EGLNativeDisplayType);
        typedef EGLBoolean (*pfn_init)(EGLDisplay, EGLint *, EGLint *);
        typedef void *(*pfn_gl_lookup)(const char *, int);
        typedef VkResult (*pfn_neg)(uint32_t *);
        typedef PFN_vkVoidFunction (*pfn_gipa)(VkInstance, const char *);
        typedef const dijun_router_decision_t *(*pfn_get_dec)(void);

        pfn_gd egd = (pfn_gd)dlsym(egl_h, "eglGetDisplay");
        pfn_init einit = (pfn_init)dlsym(egl_h, "eglInitialize");
        pfn_get_dec get_dec = (pfn_get_dec)dlsym(egl_h, "dijun_egl_test_get_decision");
        pfn_gl_lookup gl_lookup = (pfn_gl_lookup)dlsym(gles_h, "dijun_gles_lazy_lookup_by_name_for_test");
        pfn_neg vneg = (pfn_neg)dlsym(vk_h, "vk_icdNegotiateLoaderICDInterfaceVersion");
        pfn_gipa vgipa = (pfn_gipa)dlsym(vk_h, "vk_icdGetInstanceProcAddr");
        assert(egd && einit && get_dec && gl_lookup && vneg && vgipa);

        /* P0-2: ALL THREE (EGL, GLES, VK) MUST fail closed / fall back together (zero split-brain!) */
        EGLDisplay dpy = egd(NULL);
        EGLint maj = 0, min = 0;
        assert(dpy == EGL_NO_DISPLAY);
        assert(einit(dpy, &maj, &min) == EGL_FALSE);

        void *gl_str = gl_lookup("glGetString", 2);
        assert(gl_str != NULL);
        assert(call_gl_str_maybe_noop(gl_str, GL_RENDERER) == NULL);

        uint32_t v = 5U;
        assert(vneg(&v) != 0);
        assert(vgipa(NULL, "vkCreateInstance") == NULL);

        const dijun_router_decision_t *dec = get_dec();
        assert(dec != NULL);
        if (auto_fallback) {
            assert(dec->selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
            assert(dec->fallback_triggered == 1);
            assert(dec->auto_fallback_allowed == 0);
            assert(strncmp(dec->reason, "fallback_mali:", 14) == 0);
            assert(access(list_p, F_OK) != 0);
        } else {
            assert(dec->selected_engine == DIJUN_ENGINE_ANGLE_PANVK);
            assert(dec->fallback_triggered == 0);
        }

        assert(file_contains(trace_p, expect_trace_tag));
        assert(!file_contains(trace_p, "secret_mali_probe"));
        assert(!file_contains(trace_p, "secret_angle_probe"));

        assert(is_so_mapped("libGLES_mali") == 0);
        assert(is_so_mapped("mock_broken_angle_egl") == 0);
        assert(is_so_mapped("mock_bionic_mali") == 0);
        assert(is_so_mapped("mock_hmi_mali") == 0);
        assert(is_so_mapped("prod_vis_libGLESv2_arm64layout") == 0);
        assert(count_open_fds() == fd0);
        unlink(conf);
        unlink(trace_p);
        unlink(list_p);
        _exit(0);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    assert(argc == 18);
    const char *repo_conf = argv[1];
    struct triad_paths tp = {
        .host_hybris     = argv[2],
        .host_egl        = argv[3],
        .host_gles2      = argv[4],
        .host_gles3      = argv[5],
        .host_vk         = argv[6],
        .angle_egl       = argv[7],
        .angle_gles      = argv[8],
        .panvk_icd       = argv[9],
        .bionic_fake     = argv[10],
        .broken_egl      = argv[11],
        .hmi_fake        = argv[12],
        .real_angle_egl  = argv[13],
        .real_angle_gles = argv[14],
        .old_mesa_gles   = argv[15],
        .hidden_rtr_gles = argv[16],
        .mali_pos_hybris = argv[17],
        .base_tmp        = getenv("DIJUN_TEST_TMPDIR") ? getenv("DIJUN_TEST_TMPDIR") : "/tmp",
    };

    char dir_tpl[512];
    snprintf(dir_tpl, sizeof(dir_tpl), "%s/p3_2c_router_XXXXXX", tp.base_tmp);
    assert(mkdtemp(dir_tpl) != NULL);
    tp.base_tmp = dir_tpl;

    int fd0 = count_open_fds();
    test_conf_security_and_hardening(dir_tpl, repo_conf);
    test_per_process_routing_and_probe6d(dir_tpl);
    assert(count_open_fds() == fd0);

    run_child_angle_happy_and_tsan(&tp);

    /* Probe 1A & 1B */
    run_child_probe1_vendor_layout(&tp, 0);
    run_child_probe1_vendor_layout(&tp, 1);
    run_child_probe1_vendor_layout(&tp, 2);
    printf("[OK] test_probe1_vendor_layout_collision_guard (1A ok, 1A shell reject, 1B missing real PanVK fail-closed)\n");

    /* Probe 3A & 3B */
    run_child_probe3_single_instance(&tp, 0);
    run_child_probe3_single_instance(&tp, 1);
    run_child_probe3_single_instance(&tp, 2);
    printf("[OK] test_probe3_single_instance_egl_dispatch_and_hijack_guard (3A+3B PASS)\n");

    /* Probe 2 positive */
    run_child_probe2_positive_angle_to_mali(&tp);

    /* Probe 5B */
    run_probe5b_v2_v3_concurrent_race(&tp);

    /* Unified 3/3 atomic triad fault-injection matrix (includes Probe 2 & Probe 4 hidden-vis self-ref!) */
    const char *missing_secret = "/nonexistent/secret_angle_probe/libEGL_angle.so";
    run_child_fault_case(&tp, "fc_missing_egl", 0, missing_secret, tp.angle_gles, tp.panvk_icd, "EGL_ANGLE_FAIL");
    run_child_fault_case(&tp, "fc_missing_gles", 0, tp.angle_egl, "/nonexistent/secret_angle_probe/libGLESv2_angle.so", tp.panvk_icd, "GLES_ANGLE_FAIL");
    run_child_fault_case(&tp, "fc_missing_vk", 0, tp.angle_egl, tp.angle_gles, "/nonexistent/secret_angle_probe/libvulkan_panfrost.so", "VK_ANGLE_FAIL");
    run_child_fault_case(&tp, "fc_traversal", 0, "/tmp/../secret_angle_probe/libEGL_angle.so", "/tmp/../x.so", "/tmp/../y.so", "angle_vk_bad_path");
    run_child_fault_case(&tp, "fc_traversal_egl", 0, "/tmp/../secret_angle_probe/libEGL_angle.so", tp.angle_gles, tp.panvk_icd, "angle_egl_bad_path");
    run_child_fault_case(&tp, "fc_bionic", 0, tp.bionic_fake, tp.bionic_fake, tp.bionic_fake, "bionic_rejected");
    run_child_fault_case(&tp, "fc_hmi", 0, tp.hmi_fake, tp.hmi_fake, tp.hmi_fake, "bionic_rejected");
    run_child_fault_case(&tp, "fc_hidden_rtr_p4", 0, tp.angle_egl, tp.hidden_rtr_gles, tp.panvk_icd, "angle_gles_self_rejected");
    run_child_fault_case(&tp, "fc_broken_egl", 0, tp.broken_egl, tp.angle_gles, tp.panvk_icd, "angle_egl_syms_incomplete");

    run_child_fault_case(&tp, "fb_missing_egl", 1, missing_secret, tp.angle_gles, tp.panvk_icd, "action=fallback_mali");
    run_child_fault_case(&tp, "fb_missing_gles", 1, tp.angle_egl, "/nonexistent/secret_angle_probe/libGLESv2_angle.so", tp.panvk_icd, "GLES_ANGLE_FB");
    run_child_fault_case(&tp, "fb_broken_egl", 1, tp.broken_egl, tp.angle_gles, tp.panvk_icd, "angle_egl_syms_incomplete");
    run_child_fault_case(&tp, "fb_bionic_vk", 1, tp.angle_egl, tp.angle_gles, tp.bionic_fake, "action=fallback_mali");
    printf("[OK] test_p3_2c_unified_triad_fault_injection (13/13 cases incl. Probe 2 & Probe 4, fd_delta=0)\n");

    assert(count_open_fds() == fd0);
    rmdir(dir_tpl);
    printf("TEST_P3_2C_DUAL_ENGINE_ROUTER=PASS\n");
    return 0;
}
