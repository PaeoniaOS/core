/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
/*
 * test_p3_isolated_gpu_passthrough.c - Host Normal + ASan/UBSan/LSan + TSan suite
 *
 * Verifies the REAL lazy-dlopen Stage P3 routing shared libraries
 * (host_libEGL_dijun_dual.so, host_libGLESv2_dijun_dual.so, host_libvulkan_dijun_dual.so)
 * compiled with -DDIJUN_LAZY_HYBRIS_DLOPEN=1 and ZERO DT_NEEDED on libdijun_mali_hybris.so:
 *
 *   1. isolated_gpu simulation: /data/vendor invisible (DIJUN_MALI_HYBRIS_SO_PATH nonexistent),
 *      fallback resolved cleanly via DIJUN_SANDBOX_FALLBACK_DIR (mirrors /dev/dijun_gpu_fb) ->
 *      100% lossless silent passthrough to stock PanVK EGL, GLESv2/v3, and Vulkan ICD.
 *   2. Self-recursion guard: DIJUN_*_FALLBACK_PATH pointing to the dual .so itself is rejected
 *      via dladdr() base check and seamlessly advances to DIJUN_SANDBOX_FALLBACK_DIR.
 *   3. Multi-threaded TSan concurrency: 4 threads simultaneously triggering first lazy init
 *      across EGL, GLESv2, and Vulkan in isolated_gpu mode with 0 races.
 *   4. Total absence fail-safe: neither hybris nor any fallback present -> safe error codes,
 *      zero SIGSEGV.
 */

#include <assert.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

typedef int32_t EGLint;
typedef unsigned int EGLBoolean;
typedef void *EGLDisplay;
typedef void *EGLNativeDisplayType;
typedef int32_t VkResult;
typedef void *VkInstance;
typedef void *(*PFN_vkVoidFunction)(void);

#define EGL_VENDOR 0x3053

typedef struct child_ctx {
    const char *egl_dual;
    const char *gles_dual;
    const char *vk_dual;
    const char *sb_dir;
    int test_self_guard;
    int test_missing_all;
    int test_vendor_pt;
} child_ctx_t;

typedef struct mt_arg {
    void *egl_h;
    void *gles_h;
    void *vk_h;
    int expect_missing_all;
} mt_arg_t;

static void *mt_isolated_worker(void *p) {
    mt_arg_t *a = (mt_arg_t *)p;

    typedef EGLDisplay (*pfn_gd)(EGLNativeDisplayType);
    typedef EGLBoolean (*pfn_init)(EGLDisplay, EGLint *, EGLint *);
    typedef const char *(*pfn_qs)(EGLDisplay, EGLint);
    typedef EGLBoolean (*pfn_term)(EGLDisplay);

    pfn_gd egd = (pfn_gd)dlsym(a->egl_h, "eglGetDisplay");
    pfn_init einit = (pfn_init)dlsym(a->egl_h, "eglInitialize");
    pfn_qs eqs = (pfn_qs)dlsym(a->egl_h, "eglQueryString");
    pfn_term eterm = (pfn_term)dlsym(a->egl_h, "eglTerminate");
    assert(egd && einit && eqs && eterm);

    typedef void *(*pfn_gles_lookup)(const char *, int);
    typedef int (*pfn_gles_is_noop)(const void *);
    pfn_gles_lookup gl_lookup = (pfn_gles_lookup)dlsym(a->gles_h, "dijun_gles_lazy_lookup_by_name_for_test");
    pfn_gles_is_noop gl_is_noop = (pfn_gles_is_noop)dlsym(a->gles_h, "dijun_gles_lazy_is_noop_for_test");
    assert(gl_lookup && gl_is_noop);

    typedef VkResult (*pfn_neg)(uint32_t *);
    typedef PFN_vkVoidFunction (*pfn_gipa)(VkInstance, const char *);
    typedef PFN_vkVoidFunction (*pfn_gppa)(VkInstance, const char *);
    pfn_neg vneg = (pfn_neg)dlsym(a->vk_h, "vk_icdNegotiateLoaderICDInterfaceVersion");
    pfn_gipa vgipa = (pfn_gipa)dlsym(a->vk_h, "vk_icdGetInstanceProcAddr");
    pfn_gppa vgppa = (pfn_gppa)dlsym(a->vk_h, "vk_icdGetPhysicalDeviceProcAddr");
    assert(vneg && vgipa && vgppa);

    for (int iter = 0; iter < 16; ++iter) {
        EGLDisplay dpy = egd((EGLNativeDisplayType)0);
        EGLint maj = 0, min = 0;
        if (a->expect_missing_all) {
            assert(dpy == NULL);
            assert(einit(dpy, &maj, &min) == 0U);

            void *fn_str = gl_lookup("glGetString", 2);
            assert(fn_str != NULL && gl_is_noop(fn_str) == 1);
            /* Bug-Hunt #13 regression: invoking glGetString(GL_RENDERER=0x1F01) on noop stub
             * MUST return NULL (0) and NEVER leave x0=0x1f01 intact causing SIGSEGV@0x1f00! */
            typedef const char *(*pfn_gl_str_null)(unsigned int);
            const char *null_ren = ((pfn_gl_str_null)fn_str)(0x1F01U);
            assert(null_ren == NULL);

            uint32_t ver = 5U;
            assert(vneg(&ver) != 0);
            assert(vgipa(NULL, "vkCreateInstance") == NULL);
        } else {
            assert(dpy == (EGLDisplay)(uintptr_t)0x45474C01ULL);
            assert(einit(dpy, &maj, &min) == 1U && maj == 1 && min == 5);
            const char *ven = eqs(dpy, EGL_VENDOR);
            assert(ven != NULL && strcmp(ven, "Mesa Project (PanVK Mock)") == 0);
            assert(eterm(dpy) == 1U);

            typedef const char *(*pfn_gl_str)(unsigned int);
            pfn_gl_str fn_str = (pfn_gl_str)gl_lookup("glGetString", 2);
            assert(fn_str != NULL && gl_is_noop((const void *)fn_str) == 0);
            const char *ren = fn_str(0x1F01U);
            assert(ren != NULL && strcmp(ren, "zink Vulkan (PanVK Mock)") == 0);

            uint32_t ver = 5U;
            assert(vneg(&ver) == 0 && ver == 5U);
            typedef int (*pfn_mock_ci)(void);
            pfn_mock_ci fn_ci = (pfn_mock_ci)vgipa(NULL, "vkCreateInstance");
            assert(fn_ci != NULL && fn_ci() == 0x50414E56);
            pfn_mock_ci fn_pd = (pfn_mock_ci)vgppa((VkInstance)(uintptr_t)0x1ULL, "vkGetPhysicalDeviceProperties");
            assert(fn_pd != NULL && fn_pd() == 0x4D433136);
        }
    }
    return NULL;
}

static int run_isolated_case_in_child(const child_ctx_t *ctx) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        /* Simulate isolated_gpu: /data/vendor completely invisible */
        setenv("DIJUN_MALI_HYBRIS_SO_PATH", "/nonexistent/isolated_gpu_no_data_vendor/libdijun_mali_hybris.so", 1);
        if (ctx->test_missing_all) {
            setenv("DIJUN_EGL_FALLBACK_PATH", "/nonexistent/no_fb_egl.so", 1);
            setenv("DIJUN_GLESV2_FALLBACK_PATH", "/nonexistent/no_fb_gles2.so", 1);
            setenv("DIJUN_GLESV3_FALLBACK_PATH", "/nonexistent/no_fb_gles3.so", 1);
            setenv("DIJUN_VK_FALLBACK_PATH", "/nonexistent/no_fb_vk.so", 1);
            setenv("DIJUN_SANDBOX_FALLBACK_DIR", "/nonexistent/no_dev_fb", 1);
            setenv("DIJUN_VENDOR_PASSTHROUGH_DIR", "/nonexistent/no_vp_fb", 1);
        } else if (ctx->test_vendor_pt) {
            /* Simulate isolated_gpu with empty /dev & absent /data/vendor -> /vendor/lib64/passthrough/ fallback! */
            setenv("DIJUN_EGL_FALLBACK_PATH", "/nonexistent/no_fb_egl.so", 1);
            setenv("DIJUN_GLESV2_FALLBACK_PATH", "/nonexistent/no_fb_gles2.so", 1);
            setenv("DIJUN_GLESV3_FALLBACK_PATH", "/nonexistent/no_fb_gles3.so", 1);
            setenv("DIJUN_VK_FALLBACK_PATH", "/nonexistent/no_fb_vk.so", 1);
            setenv("DIJUN_SANDBOX_FALLBACK_DIR", "/nonexistent/no_dev_fb", 1);
            setenv("DIJUN_VENDOR_PASSTHROUGH_DIR", ctx->sb_dir, 1);
        } else if (ctx->test_self_guard) {
            /* Point primary fallback directly at the dual .so itself -> dladdr guard must reject & advance */
            setenv("DIJUN_EGL_FALLBACK_PATH", ctx->egl_dual, 1);
            setenv("DIJUN_GLESV2_FALLBACK_PATH", ctx->gles_dual, 1);
            setenv("DIJUN_GLESV3_FALLBACK_PATH", ctx->gles_dual, 1);
            setenv("DIJUN_VK_FALLBACK_PATH", ctx->vk_dual, 1);
            setenv("DIJUN_SANDBOX_FALLBACK_DIR", ctx->sb_dir, 1);
            setenv("DIJUN_VENDOR_PASSTHROUGH_DIR", "/nonexistent/no_vp_fb", 1);
        } else {
            setenv("DIJUN_EGL_FALLBACK_PATH", "/nonexistent/no_data_vendor/libEGL_panvk_fallback.so", 1);
            setenv("DIJUN_GLESV2_FALLBACK_PATH", "/nonexistent/no_data_vendor/libGLESv2_panvk_fallback.so", 1);
            setenv("DIJUN_GLESV3_FALLBACK_PATH", "/nonexistent/no_data_vendor/libGLESv3_panvk_fallback.so", 1);
            setenv("DIJUN_VK_FALLBACK_PATH", "/nonexistent/no_data_vendor/libvulkan_panfrost_fallback.so", 1);
            setenv("DIJUN_SANDBOX_FALLBACK_DIR", ctx->sb_dir, 1);
            setenv("DIJUN_VENDOR_PASSTHROUGH_DIR", "/nonexistent/no_vp_fb", 1);
        }

        void *egl_h = dlopen(ctx->egl_dual, RTLD_NOW | RTLD_LOCAL);
        void *gles_h = dlopen(ctx->gles_dual, RTLD_NOW | RTLD_LOCAL);
        void *vk_h = dlopen(ctx->vk_dual, RTLD_NOW | RTLD_LOCAL);
        if (!egl_h || !gles_h || !vk_h) {
            fprintf(stderr, "dlopen dual .so failed: %s\n", dlerror());
            _exit(10);
        }

        mt_arg_t arg = { egl_h, gles_h, vk_h, ctx->test_missing_all };
        pthread_t th[4];
        for (int i = 0; i < 4; ++i) {
            assert(pthread_create(&th[i], NULL, mt_isolated_worker, &arg) == 0);
        }
        for (int i = 0; i < 4; ++i) {
            assert(pthread_join(th[i], NULL) == 0);
        }
        _exit(0);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    return 0;
}

static int run_vendor_hybris_load_in_child(const char *egl_dual, const char *hybris_so, const char *sb_dir) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        char tmp_tpl[] = "/tmp/dijun_w48_vendor_XXXXXX";
        char *vdir = mkdtemp(tmp_tpl);
        assert(vdir != NULL);
        char sub_dir[512], link_so[512];
        snprintf(sub_dir, sizeof(sub_dir), "%s/mali_hybris", vdir);
        snprintf(link_so, sizeof(link_so), "%s/libdijun_mali_hybris.so", sub_dir);
        assert(mkdir(sub_dir, 0755) == 0);
        assert(symlink(hybris_so, link_so) == 0);

        /* Simulate isolated_gpu: /data/vendor absent, /vendor/lib64/mali_hybris solidified! */
        unsetenv("DIJUN_MALI_HYBRIS_SO_PATH");
        setenv("DIJUN_HYBRIS_STAGED_SO_PATH", "/nonexistent/no_data_vendor/libdijun_mali_hybris.so", 1);
        setenv("DIJUN_MALI_VENDOR_DIR", vdir, 1);
        setenv("DIJUN_GPU_ENGINE", "panvk", 1);
        setenv("DIJUN_SANDBOX_FALLBACK_DIR", sb_dir, 1);

        void *hyb = dlopen(link_so, RTLD_NOW | RTLD_LOCAL);
        assert(hyb != NULL && dlsym(hyb, "dijun_router_eval") != NULL);
        dlclose(hyb);

        void *egl_h = dlopen(egl_dual, RTLD_NOW | RTLD_LOCAL);
        assert(egl_h != NULL);
        typedef EGLDisplay (*pfn_gd)(EGLNativeDisplayType);
        pfn_gd egd = (pfn_gd)dlsym(egl_h, "eglGetDisplay");
        assert(egd != NULL && egd((EGLNativeDisplayType)0) == (EGLDisplay)(uintptr_t)0x45474C01ULL);

        unlink(link_so);
        rmdir(sub_dir);
        rmdir(vdir);
        _exit(0);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    return 0;
}

static int run_zero_byte_tier1_skip_in_child(const char *egl_dual, const char *gles_dual,
                                              const char *vk_dual, const char *sb_dir) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        char tmp_tpl[] = "/tmp/dijun_bh13_0byte_XXXXXX";
        char *zdir = mkdtemp(tmp_tpl);
        assert(zdir != NULL);
        char z_egl[512], z_gles2[512], z_gles3[512], z_vk[512];
        snprintf(z_egl, sizeof(z_egl), "%s/libEGL_panvk_fallback.so", zdir);
        snprintf(z_gles2, sizeof(z_gles2), "%s/libGLESv2_panvk_fallback.so", zdir);
        snprintf(z_gles3, sizeof(z_gles3), "%s/libGLESv3_panvk_fallback.so", zdir);
        snprintf(z_vk, sizeof(z_vk), "%s/libvulkan_panfrost_fallback.so", zdir);

        /* Create 0-byte stale Tier-1 fallback files (exact Bug-Hunt #13 reproducer) */
        FILE *fp;
        fp = fopen(z_egl, "wb"); assert(fp != NULL); fclose(fp);
        fp = fopen(z_gles2, "wb"); assert(fp != NULL); fclose(fp);
        fp = fopen(z_gles3, "wb"); assert(fp != NULL); fclose(fp);
        fp = fopen(z_vk, "wb"); assert(fp != NULL); fclose(fp);

        setenv("DIJUN_MALI_HYBRIS_SO_PATH", "/nonexistent/no_hybris/libdijun_mali_hybris.so", 1);
        setenv("DIJUN_EGL_FALLBACK_PATH", z_egl, 1);
        setenv("DIJUN_GLESV2_FALLBACK_PATH", z_gles2, 1);
        setenv("DIJUN_GLESV3_FALLBACK_PATH", z_gles3, 1);
        setenv("DIJUN_VK_FALLBACK_PATH", z_vk, 1);
        setenv("DIJUN_SANDBOX_FALLBACK_DIR", sb_dir, 1);
        setenv("DIJUN_VENDOR_PASSTHROUGH_DIR", "/nonexistent/no_vp_fb", 1);

        void *egl_h = dlopen(egl_dual, RTLD_NOW | RTLD_LOCAL);
        void *gles_h = dlopen(gles_dual, RTLD_NOW | RTLD_LOCAL);
        void *vk_h = dlopen(vk_dual, RTLD_NOW | RTLD_LOCAL);
        assert(egl_h && gles_h && vk_h);

        mt_arg_t arg = { egl_h, gles_h, vk_h, 0 };
        mt_isolated_worker(&arg);

        unlink(z_egl);
        unlink(z_gles2);
        unlink(z_gles3);
        unlink(z_vk);
        rmdir(zdir);
        _exit(0);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    return 0;
}

static int run_u2_vk_fallback_ab_and_afbc_in_child(const char *vk_dual,
                                                   const char *sb_dir,
                                                   const char *hybris_so) {
    /* Verify non-root DIJUN_VK_FALLBACK_PATH A/B channel (DIJUN_MALI_ALLOW_HOTBIND unset)
     * in BOTH scenarios:
     *   mode 0: isolated sandbox / hybris absent (DIJUN_MALI_HYBRIS_SO_PATH=/nonexistent)
     *   mode 1: real-device non-root A/B with solidified libdijun_mali_hybris.so PRESENT
     *           and DIJUN_GPU_ENGINE=panvk routing directly to DIJUN_VK_FALLBACK_PATH
     * plus default LINEAR vs DIJUN_PANVK_ALLOW_AFBC=1 on the REAL lazy-dlopen libvulkan_dijun_dual.so! */
    int max_mode = (hybris_so && hybris_so[0]) ? 1 : 0;
    for (int mode = 0; mode <= max_mode; ++mode) {
        for (int allow_afbc = 0; allow_afbc <= 1; ++allow_afbc) {
            pid_t pid = fork();
            assert(pid >= 0);
            if (pid == 0) {
                char vk_ab_path[512];
                snprintf(vk_ab_path, sizeof(vk_ab_path), "%s/libvulkan_panfrost_fallback.so", sb_dir);

                unsetenv("DIJUN_MALI_ALLOW_HOTBIND");
                if (allow_afbc) {
                    setenv("DIJUN_PANVK_ALLOW_AFBC", "1", 1);
                } else {
                    unsetenv("DIJUN_PANVK_ALLOW_AFBC");
                }
                if (mode == 1) {
                    setenv("DIJUN_MALI_HYBRIS_SO_PATH", hybris_so, 1);
                    setenv("DIJUN_GPU_ENGINE", "panvk", 1);
                } else {
                    unsetenv("DIJUN_GPU_ENGINE");
                    setenv("DIJUN_MALI_HYBRIS_SO_PATH", "/nonexistent/no_hybris/libdijun_mali_hybris.so", 1);
                }
                setenv("DIJUN_MALI_VENDOR_DIR", "/nonexistent/no_vendor", 1);
                setenv("DIJUN_SANDBOX_FALLBACK_DIR", "/nonexistent/no_dev_fb", 1);
                setenv("DIJUN_VENDOR_PASSTHROUGH_DIR", "/nonexistent/no_vp_fb", 1);
                setenv("DIJUN_VK_FALLBACK_PATH", vk_ab_path, 1);

                void *vk_h = dlopen(vk_dual, RTLD_NOW | RTLD_LOCAL);
                assert(vk_h != NULL);

                typedef VkResult (*pfn_neg)(uint32_t *);
                typedef PFN_vkVoidFunction (*pfn_gipa)(VkInstance, const char *);
                typedef PFN_vkVoidFunction (*pfn_gdpa)(void *, const char *);
                typedef int32_t (*pfn_su_ohos)(void *, int32_t, uint32_t, uint64_t *);
                typedef int (*pfn_mock_ci)(void);

                pfn_neg vneg = (pfn_neg)dlsym(vk_h, "vk_icdNegotiateLoaderICDInterfaceVersion");
                pfn_gipa vgipa = (pfn_gipa)dlsym(vk_h, "vk_icdGetInstanceProcAddr");
                assert(vneg != NULL && vgipa != NULL);

                uint32_t ver = 5U;
                assert(vneg(&ver) == 0 && ver == 5U);
                pfn_mock_ci fn_ci = (pfn_mock_ci)vgipa(NULL, "vkCreateInstance");
                assert(fn_ci != NULL && fn_ci() == 0x50414E56);

                pfn_gdpa gdpa = (pfn_gdpa)vgipa((VkInstance)(uintptr_t)1ULL, "vkGetDeviceProcAddr");
                assert(gdpa != NULL);
                pfn_su_ohos su = (pfn_su_ohos)gdpa((void *)(uintptr_t)2ULL, "vkGetSwapchainGrallocUsageOHOS");
                pfn_su_ohos su_open = (pfn_su_ohos)gdpa((void *)(uintptr_t)2ULL, "vkGetSwapchainGrallocUsageOpenHarmony");
                pfn_su_ohos su_gipa = (pfn_su_ohos)vgipa((VkInstance)(uintptr_t)1ULL, "vkGetSwapchainGrallocUsageOHOS");
                assert(su != NULL && su_open == su && su_gipa == su);
                uint64_t ohos_u = 0ULL, ohos_u2 = 0ULL;
                assert(su((void *)(uintptr_t)2ULL, 37, 0x10U, &ohos_u) == 0);
                assert(su_gipa((void *)(uintptr_t)2ULL, 37, 0x10U, &ohos_u2) == 0);
                if (allow_afbc) {
                    assert(ohos_u == 0x6ULL && ohos_u2 == 0x6ULL); /* AFBC allowed: DIJUN_HBM_USE_CPU_READ (0x1) NOT injected */
                } else {
                    assert(ohos_u == 0x7ULL && ohos_u2 == 0x7ULL); /* Default: DIJUN_HBM_USE_CPU_READ (0x1) injected */
                }
                _exit(0);
            }
            int st = 0;
            assert(waitpid(pid, &st, 0) == pid);
            assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
        }
    }
    return 0;
}

static int run_mirror_conf_routing_in_child(const char *hybris_so) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        char tmp_tpl[] = "/tmp/dijun_b48_mirror_XXXXXX";
        char *mdir = mkdtemp(tmp_tpl);
        assert(mdir != NULL);
        char mconf[512], mtarget[512];
        snprintf(mconf, sizeof(mconf), "%s/gpu_engine.conf", mdir);
        snprintf(mtarget, sizeof(mtarget), "%s/target.conf", mdir);

        unsetenv("DIJUN_GPU_ENGINE");
        unsetenv("DIJUN_GPU_FALLBACK_FLAG");
        unsetenv("DIJUN_GPU_CONF");
        setenv("DIJUN_GPU_CONF_MIRROR", mconf, 1);

        void *hyb = dlopen(hybris_so, RTLD_NOW | RTLD_LOCAL);
        assert(hyb != NULL);
        typedef struct {
            int configured_mode;
            int selected_engine;
            int auto_fallback_allowed;
            int fallback_triggered;
            char proc_name[128];
            char reason[128];
            char config_path[256];
        } dec_t;
        typedef void (*pfn_eval)(const char *, const char *, dec_t *);
        pfn_eval fn_eval = (pfn_eval)dlsym(hyb, "dijun_router_eval");
        assert(fn_eval != NULL);

        /* Positive: mirror 0644 routes totemweather:gpu to ANGLE_PANVK (3), others stay Mali (1) */
        const char *good = "default=mali\nauto_fallback=0\ntrace=1\nangle_proc=com.huawei.hmsapp.totemweather*\n";
        FILE *fp = fopen(mconf, "wb");
        assert(fp != NULL && fwrite(good, 1U, strlen(good), fp) == strlen(good));
        fclose(fp);
        assert(chmod(mconf, 0644) == 0);

        dec_t d;
        fn_eval(NULL, "com.huawei.hmsapp.totemweather:gpu", &d);
        assert(d.selected_engine == 3 && d.auto_fallback_allowed == 0 && strcmp(d.config_path, mconf) == 0);
        fn_eval(NULL, "com.other.app:gpu", &d);
        assert(d.selected_engine == 1 && d.auto_fallback_allowed == 0);

        /* Negative 1: world-writable 0666 rejected */
        assert(chmod(mconf, 0666) == 0);
        fn_eval(NULL, "com.huawei.hmsapp.totemweather:gpu", &d);
        assert(d.selected_engine == 1 && d.auto_fallback_allowed == 0 && strcmp(d.reason, "conf_bad_mode") == 0);

        /* Negative 2: oversized (> 65536 B) rejected */
        assert(chmod(mconf, 0644) == 0);
        size_t big_sz = 65600U;
        char *big = (char *)malloc(big_sz);
        assert(big != NULL);
        memset(big, '#', big_sz);
        memcpy(big, good, strlen(good));
        fp = fopen(mconf, "wb");
        assert(fp != NULL && fwrite(big, 1U, big_sz, fp) == big_sz);
        fclose(fp);
        free(big);
        fn_eval(NULL, "com.huawei.hmsapp.totemweather:gpu", &d);
        assert(d.selected_engine == 1 && d.auto_fallback_allowed == 0 && strcmp(d.reason, "conf_too_large") == 0);

        /* Negative 3: illegal control character rejected */
        const char bad_ctrl[] = "default=mali\nangle_proc=com.huawei.hmsapp.totemweather*\x07\n";
        fp = fopen(mconf, "wb");
        assert(fp != NULL && fwrite(bad_ctrl, 1U, sizeof(bad_ctrl) - 1U, fp) == sizeof(bad_ctrl) - 1U);
        fclose(fp);
        fn_eval(NULL, "com.huawei.hmsapp.totemweather:gpu", &d);
        assert(d.selected_engine == 1 && d.auto_fallback_allowed == 0 && strcmp(d.reason, "conf_invalid_encoding") == 0);

        /* Negative 4: symlink rejected */
        assert(unlink(mconf) == 0);
        fp = fopen(mtarget, "wb");
        assert(fp != NULL && fwrite(good, 1U, strlen(good), fp) == strlen(good));
        fclose(fp);
        assert(chmod(mtarget, 0644) == 0);
        assert(symlink(mtarget, mconf) == 0);
        fn_eval(NULL, "com.huawei.hmsapp.totemweather:gpu", &d);
        assert(d.selected_engine == 1 && d.auto_fallback_allowed == 0 && strcmp(d.config_path, mconf) != 0);

        unlink(mconf);
        unlink(mtarget);
        rmdir(mdir);
        dlclose(hyb);
        _exit(0);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    return 0;
}

static int run_prod_mirror_env_ignored_in_child(const char *prod_hybris_so) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        char tmp_tpl[] = "/tmp/dijun_b48_prodenv_XXXXXX";
        char *mdir = mkdtemp(tmp_tpl);
        assert(mdir != NULL);
        char mconf[512];
        snprintf(mconf, sizeof(mconf), "%s/gpu_engine.conf", mdir);
        const char *good = "default=mali\nauto_fallback=0\nangle_proc=com.huawei.hmsapp.totemweather*\n";
        FILE *fp = fopen(mconf, "wb");
        assert(fp != NULL && fwrite(good, 1U, strlen(good), fp) == strlen(good));
        fclose(fp);
        assert(chmod(mconf, 0644) == 0);

        unsetenv("DIJUN_GPU_ENGINE");
        unsetenv("DIJUN_GPU_FALLBACK_FLAG");
        unsetenv("DIJUN_GPU_CONF");
        setenv("DIJUN_GPU_CONF_MIRROR", mconf, 1);

        void *hyb = dlopen(prod_hybris_so, RTLD_NOW | RTLD_LOCAL);
        assert(hyb != NULL);
        typedef struct {
            int configured_mode;
            int selected_engine;
            int auto_fallback_allowed;
            int fallback_triggered;
            char proc_name[128];
            char reason[128];
            char config_path[256];
        } dec_t;
        typedef void (*pfn_eval)(const char *, const char *, dec_t *);
        pfn_eval fn_eval = (pfn_eval)dlsym(hyb, "dijun_router_eval");
        assert(fn_eval != NULL);

        dec_t d;
        fn_eval(NULL, "com.huawei.hmsapp.totemweather:gpu", &d);
        /* Production build MUST completely ignore DIJUN_GPU_CONF_MIRROR */
        assert(d.selected_engine == 1 && d.auto_fallback_allowed == 0 && strcmp(d.config_path, mconf) != 0);

        unlink(mconf);
        rmdir(mdir);
        dlclose(hyb);
        _exit(0);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    assert(argc >= 5 && argc <= 7);
    child_ctx_t c1 = { argv[1], argv[2], argv[3], argv[4], 0, 0, 0 };
    assert(run_isolated_case_in_child(&c1) == 0);
    printf("[OK] test_p3_isolated_gpu_passthrough_sandbox_fb (no /data/vendor -> /dev/dijun_gpu_fb EGL+GLESv2+VK 4-thread PASS)\n");

    child_ctx_t c2 = { argv[1], argv[2], argv[3], argv[4], 1, 0, 0 };
    assert(run_isolated_case_in_child(&c2) == 0);
    printf("[OK] test_p3_isolated_gpu_self_recursion_guard (dladdr rejects self fallback & advances cleanly)\n");

    child_ctx_t c3 = { argv[1], argv[2], argv[3], argv[4], 0, 1, 0 };
    assert(run_isolated_case_in_child(&c3) == 0);
    printf("[OK] test_p3_isolated_gpu_missing_all_failsafe (zero hybris + zero fallback -> glGetString==NULL, 0 SIGSEGV)\n");

    child_ctx_t c4 = { argv[1], argv[2], argv[3], argv[4], 0, 0, 1 };
    assert(run_isolated_case_in_child(&c4) == 0);
    printf("[OK] test_p3_isolated_gpu_vendor_passthrough_fb (no /data/vendor + no /dev -> /vendor/lib64/passthrough PASS)\n");

    assert(run_zero_byte_tier1_skip_in_child(argv[1], argv[2], argv[3], argv[4]) == 0);
    printf("[OK] test_bh13_zero_byte_tier1_fallback_skip (0-byte Tier-1 .so skipped cleanly to valid fallback, 0 SIGSEGV)\n");

    if (argc >= 6) {
        assert(run_vendor_hybris_load_in_child(argv[1], argv[5], argv[4]) == 0);
        printf("[OK] test_w48_p1_isolated_gpu_vendor_hybris_load (no /data/vendor -> /vendor/lib64/mali_hybris PASS)\n");
        assert(run_prod_mirror_env_ignored_in_child(argv[5]) == 0);
        printf("[OK] test_b48_prod_mirror_env_ignored (prod build ignores DIJUN_GPU_CONF_MIRROR PASS)\n");
        assert(run_mirror_conf_routing_in_child((argc >= 7) ? argv[6] : argv[5]) == 0);
        printf("[OK] test_b48_isolated_gpu_mirror_conf_routing (mirror angle_proc + 0666/oversize/ctrl/symlink negatives PASS)\n");
    }

    assert(run_u2_vk_fallback_ab_and_afbc_in_child(argv[3], argv[4], (argc >= 6) ? argv[5] : NULL) == 0);
    printf("[OK] test_u2_vk_fallback_path_nonroot_ab_and_afbc (DIJUN_VK_FALLBACK_PATH non-root A/B hybris-absent+present + default LINEAR vs DIJUN_PANVK_ALLOW_AFBC=1 PASS)\n");

    printf("TEST_P3_ISOLATED_GPU_PASSTHROUGH=PASS\n");
    return 0;
}
