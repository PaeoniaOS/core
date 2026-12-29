/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
/*
 * test_b44_vk_mali_devnode_preflight.c - 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * regression suite for the b000044 render_service vkCreateInstance SIGSEGV@0x0
 * (OS4 libGLES_mali.so::0xf38a5c NULL dereference when /dev/mali0..9 is absent).
 *
 * Verifies:
 *   T1: dijun_mali_devnode_preflight() rejects empty dir, regular file, symlink->/dev/null,
 *       directory, FIFO, and EACCES chrdev; accepts S_IFCHR R/W on mali0 or mali3; fd_delta=0.
 *   T2: dijun_mali_runtime_acquire() fails closed BEFORE mapping libGLES_mali.so; fd_delta=0.
 *   T3: wrapped_CreateInstance() intercepts absent/EACCES /dev/mali0..9 and returns
 *       VK_ERROR_INITIALIZATION_FAILED without entering Mali (0 crash-trap hits), while
 *       forwarding cleanly to Mali (VK_SUCCESS) when /dev/mali0 is a valid R/W chrdev.
 *   T4: Real lazy-dlopen triad (EGL + GLESv2 + Vulkan + libdijun_mali_hybris.so) in forked
 *       children under default=mali/auto_fallback=0 (clean Fail-Closed, 0 SIGSEGV) and
 *       default=mali/auto_fallback=1 (clean PanVK fallback across all 3 APIs), fd_delta=0.
 *   T5: 8-thread concurrent TSan stress over preflight + wrapped_CreateInstance, fd_delta=0.
 */
#include "dijun_bionic_loader.h"
#include "dijun_gpu_router.h"

#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

typedef int32_t VkResult;
typedef void *VkInstance;
typedef void *(*PFN_vkVoidFunction)(void);

#define VK_SUCCESS                      0
#define VK_ERROR_INITIALIZATION_FAILED (-3)
#define GL_RENDERER                     0x1F01U
#define EGL_VENDOR                      0x3053

typedef struct vk_inst_create_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint32_t flags;
    const void *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
} test_vk_inst_ci_t;

__attribute__((no_sanitize("function")))
static VkResult call_vk_create_inst(PFN_vkVoidFunction fn,
                                    const test_vk_inst_ci_t *ci,
                                    const void *alloc,
                                    VkInstance *out_inst) {
    typedef VkResult (*pfn_ci_t)(const test_vk_inst_ci_t *, const void *, VkInstance *);
    return ((pfn_ci_t)(void *)fn)(ci, alloc, out_inst);
}

extern PFN_vkVoidFunction vk_icdGetInstanceProcAddr(VkInstance instance, const char *pName);
extern void dijun_vk_test_bind_instance_and_debug_mock(
    VkResult (*mock_create_inst)(const void *, const void *, void **),
    PFN_vkVoidFunction (*mock_gipa)(void *, const char *),
    int override_wrap_host,
    void *(*wrap_host_hook)(void *));
extern void dijun_vk_test_bind_mock_backend(
    VkResult (*mock_create_dev)(void *, const void *, const void *, void **),
    PFN_vkVoidFunction (*mock_gdpa)(void *, const char *));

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

static void write_str_file(const char *path, const char *s, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    assert(fd >= 0);
    size_t len = strlen(s);
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, s + off, len - off);
        assert(w > 0);
        off += (size_t)w;
    }
    assert(fchmod(fd, mode) == 0);
    close(fd);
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

/* Mock device-node probes */
static atomic_int g_probe_mode = 0; /* 0=absent, 1=eacces, 2=valid_mali0, 3=valid_mali3 */

static int mock_dev_probe(const char *path, uint32_t *out_mode, int *out_rw_errno) {
    int m = atomic_load(&g_probe_mode);
    if (m == 1 && strstr(path, "/mali0") != NULL) {
        if (out_mode) *out_mode = (uint32_t)(S_IFCHR | 0600U);
        if (out_rw_errno) *out_rw_errno = EACCES;
        return -1;
    }
    if (m == 2 && strstr(path, "/mali0") != NULL) {
        if (out_mode) *out_mode = (uint32_t)(S_IFCHR | 0666U);
        if (out_rw_errno) *out_rw_errno = 0;
        return 0;
    }
    if (m == 3 && strstr(path, "/mali3") != NULL) {
        if (out_mode) *out_mode = (uint32_t)(S_IFCHR | 0666U);
        if (out_rw_errno) *out_rw_errno = 0;
        return 0;
    }
    if (out_mode) *out_mode = 0U;
    if (out_rw_errno) *out_rw_errno = ENOENT;
    return -1;
}

/* Mock Mali vkCreateInstance modeling OS4 libGLES_mali.so::0xf38a5c crash trap */
static atomic_int g_mali_ci_calls = 0;
static atomic_int g_mali_ci_allow = 0;

static VkResult mock_mali_create_inst_trap(const void *ci_raw, const void *alloc, void **out_inst) {
    (void)alloc;
    const test_vk_inst_ci_t *ci = (const test_vk_inst_ci_t *)ci_raw;
    atomic_fetch_add(&g_mali_ci_calls, 1);
    /* If called when devnode is absent, mirror libGLES_mali.so::0xf38a5c fatal failure! */
    assert(atomic_load(&g_mali_ci_allow) == 1);
    assert(ci != NULL);
    for (uint32_t i = 0; i < ci->enabledExtensionCount; ++i) {
        assert(strcmp(ci->ppEnabledExtensionNames[i], "VK_OHOS_surface") != 0);
    }
    if (out_inst) *out_inst = (void *)(uintptr_t)0xA110C47EULL;
    return VK_SUCCESS;
}

static PFN_vkVoidFunction mock_mali_gipa_stub(void *inst, const char *name) {
    (void)inst;
    (void)name;
    return NULL;
}

static void test_t1_preflight_filetype_and_perm_matrix(const char *base_dir) {
    int fd0 = count_open_fds();
    char dpath[512], m0[560], err[256];
    snprintf(dpath, sizeof(dpath), "%s/t1_dev", base_dir);
    snprintf(m0, sizeof(m0), "%s/mali0", dpath);
    assert(mkdir(dpath, 0755) == 0);

    /* 1a. Empty dir -> ENOENT */
    dijun_mali_test_set_devnode_policy(1, dpath, NULL);
    memset(err, 0, sizeof(err));
    assert(dijun_mali_devnode_preflight(err, sizeof(err)) == -1);
    assert(strstr(err, "mali_devnode_unavailable:") != NULL);
    assert(strstr(err, "errno=2") != NULL);

    /* 1b. Regular file at mali0 -> ENODEV (not S_ISCHR) */
    write_str_file(m0, "fake", 0666);
    memset(err, 0, sizeof(err));
    assert(dijun_mali_devnode_preflight(err, sizeof(err)) == -1);
    assert(strstr(err, "errno=19") != NULL);
    assert(unlink(m0) == 0);

    /* 1c. Symlink mali0 -> /dev/null -> rejected by lstat (S_ISLNK != S_ISCHR) */
    assert(symlink("/dev/null", m0) == 0);
    memset(err, 0, sizeof(err));
    assert(dijun_mali_devnode_preflight(err, sizeof(err)) == -1);
    assert(strstr(err, "errno=19") != NULL);
    assert(unlink(m0) == 0);

    /* 1d. Directory at mali0 -> ENODEV */
    assert(mkdir(m0, 0755) == 0);
    memset(err, 0, sizeof(err));
    assert(dijun_mali_devnode_preflight(err, sizeof(err)) == -1);
    assert(strstr(err, "errno=19") != NULL);
    assert(rmdir(m0) == 0);

    /* 1e. FIFO at mali0 -> ENODEV */
    assert(mkfifo(m0, 0666) == 0);
    memset(err, 0, sizeof(err));
    assert(dijun_mali_devnode_preflight(err, sizeof(err)) == -1);
    assert(strstr(err, "errno=19") != NULL);
    assert(unlink(m0) == 0);

    /* 1f. EACCES chrdev -> rejected with errno=13 */
    atomic_store(&g_probe_mode, 1);
    dijun_mali_test_set_devnode_policy(1, "/dev", mock_dev_probe);
    memset(err, 0, sizeof(err));
    assert(dijun_mali_devnode_preflight(err, sizeof(err)) == -1);
    assert(strstr(err, "errno=13") != NULL);

    /* 1g. Valid chrdev on mali0 & mali3 -> PASS */
    atomic_store(&g_probe_mode, 2);
    assert(dijun_mali_devnode_preflight(err, sizeof(err)) == 0);
    atomic_store(&g_probe_mode, 3);
    assert(dijun_mali_devnode_preflight(err, sizeof(err)) == 0);

    dijun_mali_test_set_devnode_policy(0, NULL, NULL);
    assert(rmdir(dpath) == 0);
    assert(count_open_fds() == fd0);
    printf("[OK] B44-T1 preflight_filetype_and_perm_matrix (ENOENT/reg/symlink/dir/fifo/EACCES/chrdev, fd_delta=0)\n");
}

static void test_t2_runtime_acquire_fail_closed(const char *base_dir) {
    int fd0 = count_open_fds();
    char dpath[512], err[256];
    snprintf(dpath, sizeof(dpath), "%s/t2_empty_dev", base_dir);
    assert(mkdir(dpath, 0755) == 0);

    dijun_mali_test_set_devnode_policy(1, dpath, NULL);
    memset(err, 0, sizeof(err));
    dijun_mali_runtime_t *rt = dijun_mali_runtime_acquire(err, sizeof(err));
    assert(rt == NULL);
    assert(strstr(err, "mali_devnode_unavailable:") != NULL);

    dijun_mali_test_set_devnode_policy(0, NULL, NULL);
    assert(rmdir(dpath) == 0);
    assert(count_open_fds() == fd0);
    printf("[OK] B44-T2 runtime_acquire_fail_closed_before_bionic_load (fd_delta=0)\n");
}

static void test_t3_vk_create_instance_crash_trap_guard(void) {
    int fd0 = count_open_fds();
    dijun_vk_test_bind_instance_and_debug_mock(mock_mali_create_inst_trap, mock_mali_gipa_stub, 0, NULL);

    PFN_vkVoidFunction fn_ci = vk_icdGetInstanceProcAddr(NULL, "vkCreateInstance");
    assert(fn_ci != NULL);

    const char *exts[2] = { "VK_KHR_surface", "VK_OHOS_surface" };
    test_vk_inst_ci_t ici;
    memset(&ici, 0, sizeof(ici));
    ici.sType = 1;
    ici.enabledExtensionCount = 2U;
    ici.ppEnabledExtensionNames = exts;

    /* 3a. Absent /dev/mali0..9 -> VK_ERROR_INITIALIZATION_FAILED, Mali NEVER called */
    atomic_store(&g_mali_ci_calls, 0);
    atomic_store(&g_mali_ci_allow, 0);
    atomic_store(&g_probe_mode, 0);
    dijun_mali_test_set_devnode_policy(1, "/dev", mock_dev_probe);
    VkInstance inst = (VkInstance)(uintptr_t)0xDEADBEEFULL;
    assert(call_vk_create_inst(fn_ci, &ici, NULL, &inst) == VK_ERROR_INITIALIZATION_FAILED);
    assert(atomic_load(&g_mali_ci_calls) == 0);

    /* 3b. EACCES /dev/mali0 -> VK_ERROR_INITIALIZATION_FAILED, Mali NEVER called */
    atomic_store(&g_probe_mode, 1);
    assert(call_vk_create_inst(fn_ci, &ici, NULL, &inst) == VK_ERROR_INITIALIZATION_FAILED);
    assert(atomic_load(&g_mali_ci_calls) == 0);

    /* 3c. Valid R/W chrdev /dev/mali0 -> forwards cleanly to Mali, returns VK_SUCCESS */
    atomic_store(&g_mali_ci_allow, 1);
    atomic_store(&g_probe_mode, 2);
    inst = NULL;
    assert(call_vk_create_inst(fn_ci, &ici, NULL, &inst) == VK_SUCCESS);
    assert(atomic_load(&g_mali_ci_calls) == 1);
    assert(inst == (VkInstance)(uintptr_t)0xA110C47EULL);

    dijun_mali_test_set_devnode_policy(0, NULL, NULL);
    dijun_vk_test_bind_mock_backend(NULL, NULL);
    assert(count_open_fds() == fd0);
    printf("[OK] B44-T3 vk_create_instance_crash_trap_guard (absent/EACCES blocked, valid chrdev VK_SUCCESS, fd_delta=0)\n");
}

__attribute__((no_sanitize("function")))
static const unsigned char *call_gl_str_maybe_noop(void *fn, unsigned int nm) {
    typedef const unsigned char *(*pfn_gl_str_fn)(unsigned int);
    return ((pfn_gl_str_fn)fn)(nm);
}

static void run_t4_lazy_triad_child(const char *base_dir,
                                    const char *host_hybris,
                                    const char *host_egl,
                                    const char *host_gles,
                                    const char *host_vk,
                                    const char *sb_dir,
                                    int auto_fallback) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        char dev_dir[512], conf[512], trace_p[512], no_flag[512], list_p[512];
        snprintf(dev_dir, sizeof(dev_dir), "%s/t4_empty_dev_%d", base_dir, auto_fallback);
        snprintf(conf, sizeof(conf), "%s/t4_gpu_%d.conf", base_dir, auto_fallback);
        snprintf(trace_p, sizeof(trace_p), "%s/t4_gpu_%d.trace", base_dir, auto_fallback);
        snprintf(no_flag, sizeof(no_flag), "%s/t4_nf_%d", base_dir, auto_fallback);
        snprintf(list_p, sizeof(list_p), "%s/t4_af_%d.list", base_dir, auto_fallback);
        assert(mkdir(dev_dir, 0755) == 0);

        char cfg[128];
        snprintf(cfg, sizeof(cfg), "default=mali\nauto_fallback=%d\ntrace=1\n", auto_fallback);
        write_str_file(conf, cfg, 0644);

        unsetenv("DIJUN_GPU_ENGINE");
        setenv("DIJUN_GPU_CONF", conf, 1);
        setenv("DIJUN_GPU_FALLBACK_FLAG", no_flag, 1);
        setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", list_p, 1);
        setenv("DIJUN_MALI_TRACE", "1", 1);
        setenv("DIJUN_MALI_TRACE_PATH", trace_p, 1);
        setenv("DIJUN_MALI_HYBRIS_SO_PATH", host_hybris, 1);
        setenv("DIJUN_MALI_VENDOR_DIR", "none", 1);
        setenv("DIJUN_SANDBOX_FALLBACK_DIR", sb_dir, 1);
        setenv("DIJUN_VENDOR_PASSTHROUGH_DIR", "/nonexistent/no_vp_fb", 1);
        setenv("DIJUN_MALI_TEST_DEV_DIR", dev_dir, 1);

        int fd0 = count_open_fds();
        void *egl_h = dlopen(host_egl, RTLD_NOW | RTLD_LOCAL);
        void *gles_h = dlopen(host_gles, RTLD_NOW | RTLD_LOCAL);
        void *vk_h = dlopen(host_vk, RTLD_NOW | RTLD_LOCAL);
        assert(egl_h && gles_h && vk_h);

        typedef void *(*pfn_gd)(void *);
        typedef unsigned int (*pfn_init)(void *, int32_t *, int32_t *);
        typedef const char *(*pfn_qs)(void *, int32_t);
        typedef void *(*pfn_gl_lookup)(const char *, int);
        typedef VkResult (*pfn_neg)(uint32_t *);
        typedef PFN_vkVoidFunction (*pfn_gipa)(VkInstance, const char *);

        pfn_gd egd = (pfn_gd)dlsym(egl_h, "eglGetDisplay");
        pfn_init einit = (pfn_init)dlsym(egl_h, "eglInitialize");
        pfn_qs eqs = (pfn_qs)dlsym(egl_h, "eglQueryString");
        pfn_gl_lookup gl_lookup = (pfn_gl_lookup)dlsym(gles_h, "dijun_gles_lazy_lookup_by_name_for_test");
        pfn_neg vneg = (pfn_neg)dlsym(vk_h, "vk_icdNegotiateLoaderICDInterfaceVersion");
        pfn_gipa vgipa = (pfn_gipa)dlsym(vk_h, "vk_icdGetInstanceProcAddr");
        assert(egd && einit && eqs && gl_lookup && vneg && vgipa);

        uint32_t ver = 5U;
        VkResult vrc = vneg(&ver);
        PFN_vkVoidFunction vci = vgipa(NULL, "vkCreateInstance");
        void *dpy = egd(NULL);
        int32_t maj = 0, min = 0;
        unsigned int eok = einit(dpy, &maj, &min);
        void *gl_str = gl_lookup("glGetString", 2);
        assert(gl_str != NULL);
        const unsigned char *ren = call_gl_str_maybe_noop(gl_str, GL_RENDERER);

        if (auto_fallback == 0) {
            /* Conservative b000044 default: clean Fail-Closed across VK/EGL/GLES, 0 SIGSEGV */
            assert(vrc == VK_ERROR_INITIALIZATION_FAILED);
            assert(vci == NULL);
            assert(dpy == NULL && eok == 0U);
            assert(ren == NULL);
        } else {
            /* Opt-in auto_fallback=1: clean PanVK fallback across VK/EGL/GLES */
            assert(vrc == VK_SUCCESS && vci != NULL);
            typedef int (*pfn_mock_ci)(void);
            assert(((pfn_mock_ci)(void *)vci)() == 0x50414E56);
            assert(dpy != NULL && eok == 1U);
            assert(strcmp(eqs(dpy, EGL_VENDOR), "Mesa Project (PanVK Mock)") == 0);
            assert(ren != NULL && strcmp((const char *)ren, "zink Vulkan (PanVK Mock)") == 0);
        }
        assert(file_contains(trace_p, "mali_devnode_unavailable"));
        assert(count_open_fds() == fd0);
        unlink(conf);
        unlink(trace_p);
        unlink(list_p);
        rmdir(dev_dir);
        _exit(0);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

struct tsan_worker_arg {
    atomic_int *fail_flag;
    int tid;
};

static void *tsan_worker(void *arg) {
    struct tsan_worker_arg *a = (struct tsan_worker_arg *)arg;
    PFN_vkVoidFunction fn_ci = vk_icdGetInstanceProcAddr(NULL, "vkCreateInstance");
    if (!fn_ci) {
        atomic_store(a->fail_flag, 1);
        return NULL;
    }
    test_vk_inst_ci_t ici;
    memset(&ici, 0, sizeof(ici));
    ici.sType = 1;

    for (int i = 0; i < 64; ++i) {
        char err[128] = {0};
        int prc = dijun_mali_devnode_preflight(err, sizeof(err));
        VkInstance inst = NULL;
        VkResult vrc = call_vk_create_inst(fn_ci, &ici, NULL, &inst);
        if ((a->tid & 1) == 0) {
            /* Mode is locked to absent during phase 1 or valid during phase 2 */
            if (prc == 0 && vrc != VK_SUCCESS) {
                atomic_store(a->fail_flag, 1);
                return NULL;
            }
            if (prc != 0 && vrc != VK_ERROR_INITIALIZATION_FAILED) {
                atomic_store(a->fail_flag, 1);
                return NULL;
            }
        }
    }
    return NULL;
}

static void test_t5_tsan_8threads_concurrent(void) {
    int fd0 = count_open_fds();
    dijun_vk_test_bind_instance_and_debug_mock(mock_mali_create_inst_trap, mock_mali_gipa_stub, 0, NULL);

    /* Phase A: 8 threads concurrently blocked by missing /dev/mali0..9 */
    atomic_store(&g_mali_ci_calls, 0);
    atomic_store(&g_mali_ci_allow, 0);
    atomic_store(&g_probe_mode, 0);
    dijun_mali_test_set_devnode_policy(1, "/dev", mock_dev_probe);
    atomic_int fail_flag = 0;
    pthread_t th[8];
    struct tsan_worker_arg args[8];
    for (int i = 0; i < 8; ++i) {
        args[i].fail_flag = &fail_flag;
        args[i].tid = i;
        assert(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
    }
    for (int i = 0; i < 8; ++i) assert(pthread_join(th[i], NULL) == 0);
    assert(atomic_load(&fail_flag) == 0);
    assert(atomic_load(&g_mali_ci_calls) == 0);

    /* Phase B: 8 threads concurrently passing with valid chrdev /dev/mali0 */
    atomic_store(&g_mali_ci_allow, 1);
    atomic_store(&g_probe_mode, 2);
    for (int i = 0; i < 8; ++i) {
        assert(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
    }
    for (int i = 0; i < 8; ++i) assert(pthread_join(th[i], NULL) == 0);
    assert(atomic_load(&fail_flag) == 0);
    assert(atomic_load(&g_mali_ci_calls) == 8 * 64);

    dijun_mali_test_set_devnode_policy(0, NULL, NULL);
    dijun_vk_test_bind_mock_backend(NULL, NULL);
    assert(count_open_fds() == fd0);
    printf("[OK] B44-T5 tsan_8threads_concurrent (0 races, 512 blocked + 512 passed, fd_delta=0)\n");
}

int main(int argc, char **argv) {
    int unit_only = (argc == 2 && strcmp(argv[1], "--unit-only") == 0);
    if (!unit_only && argc != 6) {
        fprintf(stderr,
                "ERROR: B44-T4 requires 5 host artifact paths "
                "(<hybris.so> <egl.so> <glesv2.so> <vk.so> <dev_dijun_gpu_fb>); "
                "refusing silent skip (got argc=%d). Pass --unit-only to run "
                "only B44-T1..T3 and B44-T5.\n",
                argc);
        return 2;
    }

    setvbuf(stdout, NULL, _IONBF, 0);
    unsetenv("DIJUN_MALI_TRACE");
    unsetenv("DIJUN_MALI_TEST_DEV_DIR");
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char dir_tpl[512];
    snprintf(dir_tpl, sizeof(dir_tpl), "%s/b44_devnode_preflight_XXXXXX", base_tmp);
    assert(mkdtemp(dir_tpl) != NULL);

    int fd0 = count_open_fds();
    test_t1_preflight_filetype_and_perm_matrix(dir_tpl);
    test_t2_runtime_acquire_fail_closed(dir_tpl);
    test_t3_vk_create_instance_crash_trap_guard();
    if (!unit_only) {
        run_t4_lazy_triad_child(dir_tpl, argv[1], argv[2], argv[3], argv[4], argv[5], 0);
        run_t4_lazy_triad_child(dir_tpl, argv[1], argv[2], argv[3], argv[4], argv[5], 1);
        printf("[OK] B44-T4 lazy_triad_absent_devnode (auto_fallback=0 Fail-Closed + auto_fallback=1 PanVK, fd_delta=0)\n");
    } else {
        printf("[INFO] --unit-only specified: B44-T4 skipped explicitly\n");
    }
    test_t5_tsan_8threads_concurrent();
    assert(count_open_fds() == fd0);
    rmdir(dir_tpl);
    printf("TEST_B44_VK_MALI_DEVNODE_PREFLIGHT=PASS\n");
    return 0;
}
