/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
/*
 * test_r4p8_g2_vk_pres_fence_and_egl_abi.c
 * 3-mode (Normal / ASan+UBSan+LSan / TSan) regression suite for R4P8-G2:
 *   G2-T1: VK_STYPE_PHYS_DEV_PRESENTATION_PROPS_OHOS forced sharedImage=VK_FALSE (4B @ +0x10)
 *          without corrupting sType/pNext/tail padding or sibling pNext nodes + 8T TSan.
 *   G2-T2: vkQueueSignalReleaseImageOHOS / vkGetNativeFenceFdOpenHarmony export sync_fd
 *          sanitization (pending passthrough, signaled/errored/non-sync_file/EBADF close & -1,
 *          NULL / -1 / rc!=VK_SUCCESS preservation, semaphore submit accounting, 8T TSan, fd_delta=0).
 *   G2-T3: eglGetPlatformDisplayEXT (static + dynamic) & eglGetPlatformDisplay platform
 *          translation (OHOS 0x34e0 / SURFACELESS 0x31DD / 0 -> ANDROID 0x3141) + 3-tier
 *          fallback + atomic cache + PanVK passthrough + 8T TSan.
 *   G2-T4: egl_create_platform_window_surface_ext_wrap 32-bit EGLint * -> 64-bit EGLAttrib *
 *          conversion (exact-size heap buffers under ASan, >64 truncation, NULL passthrough,
 *          Mali EGL_HYB_WRAP_WINDOW + eglDestroySurface, PanVK W48-P1 LINEAR gate + ALLOW_AFBC=1).
 *   G2-T5: eglGetProcAddress unified Mali/PanVK interception for all 6 target entrypoints +
 *          eglQueryString OHOS extension injection/passthrough + unknown proc forwarding + 8T TSan.
 */

#include "dijun_bionic_abi.h"
#include "dijun_gpu_router.h"
#include "dijun_ohos_wsi_bridge.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/sync_file.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

/* ---- Vulkan ABI & test hooks ---- */
typedef int32_t VkResult;
typedef uint32_t VkFlags;
typedef uint32_t VkBool32;
typedef void *VkInstance;
typedef void *VkPhysicalDevice;
typedef void *VkDevice;
typedef void *VkQueue;
typedef uint64_t VkImage;
typedef uint64_t VkSemaphore;
typedef void *(*PFN_vkVoidFunction)(void);

#define VK_SUCCESS                               0
#define VK_ERROR_DEVICE_LOST                    (-4)
#define VK_STYPE_PHYS_DEV_PROPS2                 1000059001
#define VK_STYPE_PHYS_DEV_PRES_PROPS_ANDROID     1000010002
#define VK_STYPE_PHYS_DEV_PRES_PROPS_OHOS        1000453003
#define VK_STYPE_NATIVE_BUFFER_USAGE_OHOS        1000452000
#define VK_STYPE_AHB_USAGE_ANDROID               1000129000

typedef struct vk_const_hdr {
    int32_t sType;
    uint32_t pad;
    const void *pNext;
} vk_const_hdr_t;

typedef struct vk_device_create_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkFlags flags;
    uint32_t queueCreateInfoCount;
    const void *pQueueCreateInfos;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
    const void *pEnabledFeatures;
} vk_device_create_info_t;

typedef struct vk_submit_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint32_t waitSemaphoreCount;
    const VkSemaphore *pWaitSemaphores;
    const VkFlags *pWaitDstStageMask;
    uint32_t commandBufferCount;
    const void *pCommandBuffers;
    uint32_t signalSemaphoreCount;
    const VkSemaphore *pSignalSemaphores;
} vk_submit_info_t;

extern PFN_vkVoidFunction vk_icdGetInstanceProcAddr(VkInstance instance, const char *pName);
extern PFN_vkVoidFunction vk_icdGetPhysicalDeviceProcAddr(VkInstance instance, const char *pName);
extern void dijun_vk_test_bind_mock_backend(
    VkResult (*mock_create_dev)(VkPhysicalDevice, const void *, const void *, VkDevice *),
    PFN_vkVoidFunction (*mock_gdpa)(VkDevice, const char *));
extern void dijun_vk_test_bind_mock_physdev_fns(
    void (*mock_get_pd_props2)(VkPhysicalDevice, void *),
    void (*mock_get_pd_props2_khr)(VkPhysicalDevice, void *),
    VkResult (*mock_get_pd_img_fmt_props2)(VkPhysicalDevice, const void *, void *),
    VkResult (*mock_get_pd_img_fmt_props2_khr)(VkPhysicalDevice, const void *, void *));
extern void dijun_vk_test_set_sync_ioctl_hook(
    int (*hook)(int fd, struct sync_file_info *out_sfi, int *out_errno));

/* dijun_sem_ledger_* declared in dijun_gpu_router.h */

/* ---- EGL ABI & test hooks ---- */
typedef int32_t EGLint;
typedef unsigned int EGLBoolean;
typedef unsigned int EGLenum;
typedef intptr_t EGLAttrib;
typedef void *EGLDisplay;
typedef void *EGLConfig;
typedef void *EGLSurface;
typedef void *EGLNativeDisplayType;
typedef void (*__eglMustCastToProperFunctionPointerType)(void);

#define EGL_FALSE                      0
#define EGL_TRUE                       1
#define EGL_NONE                       0x3038
#define EGL_EXTENSIONS                 0x3055
#define EGL_NO_DISPLAY                 ((EGLDisplay)0)
#define EGL_NO_SURFACE                 ((EGLSurface)0)
#define EGL_DEFAULT_DISPLAY            ((EGLNativeDisplayType)0)
#define EGL_PLATFORM_ANDROID_KHR       0x3141
#define EGL_PLATFORM_GBM_KHR           0x31D7
#define EGL_PLATFORM_SURFACELESS_MESA  0x31DD
#define EGL_PLATFORM_OHOS_KHR          0x34e0

extern EGLDisplay eglGetDisplay(EGLNativeDisplayType nd);
extern EGLDisplay eglGetPlatformDisplay(EGLenum plat, void *nd, const EGLAttrib *al);
extern EGLDisplay eglGetPlatformDisplayEXT(EGLenum plat, void *nd, const EGLint *al);
extern EGLSurface eglCreatePlatformWindowSurface(EGLDisplay dpy, EGLConfig cfg, void *nwin, const EGLAttrib *al);
extern EGLBoolean eglDestroySurface(EGLDisplay dpy, EGLSurface surf);
extern const char *eglQueryString(EGLDisplay dpy, EGLint name);
extern __eglMustCastToProperFunctionPointerType eglGetProcAddress(const char *procname);
extern void dijun_egl_test_bind_platform_mock(
    int enable_mock,
    int use_mali,
    EGLDisplay (*get_display_fn)(EGLNativeDisplayType),
    EGLDisplay (*get_plat_display_fn)(EGLenum, void *, const EGLAttrib *),
    EGLSurface (*create_plat_win_fn)(EGLDisplay, EGLConfig, void *, const EGLAttrib *),
    EGLBoolean (*destroy_surf_fn)(EGLDisplay, EGLSurface),
    const char *(*query_str_fn)(EGLDisplay, EGLint),
    __eglMustCastToProperFunctionPointerType (*gpa_fn)(const char *),
    int32_t (*nw_opt_hook)(void *window, int code, ...));

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    assert(d != NULL);
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

/* =========================================================================
 * G2-T1: VK_STYPE_PHYS_DEV_PRESENTATION_PROPS_OHOS forced sharedImage=0
 * ========================================================================= */
typedef struct g2_vk_pd_props2 {
    int32_t sType;
    uint32_t pad0;
    void *pNext;
    uint8_t props[64];
} g2_vk_pd_props2_t;

typedef struct g2_vk_nb_usage {
    int32_t sType;
    uint32_t pad0;
    void *pNext;
    uint64_t usage;
} g2_vk_nb_usage_t;
_Static_assert(sizeof(g2_vk_nb_usage_t) == 24U, "nb_usage must be 24B");

typedef struct g2_vk_pres_props_24 {
    int32_t sType;
    uint32_t pad0;
    void *pNext;
    uint32_t sharedImage;
    uint32_t tail_sentinel;
} g2_vk_pres_props_24_t;
_Static_assert(sizeof(g2_vk_pres_props_24_t) == 24U, "pres_props must be 24B");
_Static_assert(offsetof(g2_vk_pres_props_24_t, sharedImage) == 16U, "sharedImage @ +0x10");

typedef struct g2_vk_sib_tail {
    int32_t sType;
    uint32_t pad0;
    void *pNext;
    uint64_t payload;
} g2_vk_sib_tail_t;

static int g_g2_t1_drv_calls = 0;

static void mock_g2_t1_pd_props2(VkPhysicalDevice pd, void *props_ptr) {
    (void)pd;
    g2_vk_pd_props2_t *p = (g2_vk_pd_props2_t *)props_ptr;
    assert(p != NULL && p->sType == VK_STYPE_PHYS_DEV_PROPS2);
    g2_vk_nb_usage_t *nbu = (g2_vk_nb_usage_t *)p->pNext;
    assert(nbu != NULL && nbu->sType == VK_STYPE_AHB_USAGE_ANDROID);
    nbu->usage = BIONIC_AHB_USAGE_GPU_SAMPLED | BIONIC_AHB_USAGE_COMPOSER_OVERLAY;

    g2_vk_pres_props_24_t *pp = (g2_vk_pres_props_24_t *)nbu->pNext;
    assert(pp != NULL && pp->sType == VK_STYPE_PHYS_DEV_PRES_PROPS_ANDROID);
    /* Simulate Mali driver reporting sharedImage=VK_TRUE and touching tail pad */
    pp->sharedImage = 1U;
    pp->tail_sentinel = 0xDEADDEADU;

    g2_vk_sib_tail_t *tail = (g2_vk_sib_tail_t *)pp->pNext;
    assert(tail != NULL && tail->sType == 999001 && tail->payload == 0xCAFEBABE12345678ULL);
    __atomic_fetch_add(&g_g2_t1_drv_calls, 1, __ATOMIC_RELAXED);
}

static VkResult mock_g2_t1_create_dev(VkPhysicalDevice pd, const struct vk_device_create_info *ci,
                                      const void *alloc, VkDevice *out_dev) {
    (void)pd; (void)ci; (void)alloc;
    if (out_dev) *out_dev = (VkDevice)(uintptr_t)0x564B4732ULL;
    return VK_SUCCESS;
}

static PFN_vkVoidFunction mock_g2_t1_gdpa(VkDevice dev, const char *pName) {
    (void)dev; (void)pName;
    return NULL;
}

static void verify_t1_chain_once(void (*fn)(VkPhysicalDevice, void *)) {
    g2_vk_sib_tail_t tail;
    memset(&tail, 0, sizeof(tail));
    tail.sType = 999001;
    tail.pad0 = 0x77U;
    tail.pNext = NULL;
    tail.payload = 0xCAFEBABE12345678ULL;

    g2_vk_pres_props_24_t pres;
    memset(&pres, 0, sizeof(pres));
    pres.sType = VK_STYPE_PHYS_DEV_PRES_PROPS_OHOS;
    pres.pad0 = 0x11223344U;
    pres.pNext = &tail;
    pres.sharedImage = 1U;
    pres.tail_sentinel = 0xA5A55A5AU;

    g2_vk_nb_usage_t nbu;
    memset(&nbu, 0, sizeof(nbu));
    nbu.sType = VK_STYPE_NATIVE_BUFFER_USAGE_OHOS;
    nbu.pNext = &pres;

    g2_vk_pd_props2_t pdp2;
    memset(&pdp2, 0, sizeof(pdp2));
    pdp2.sType = VK_STYPE_PHYS_DEV_PROPS2;
    pdp2.pNext = &nbu;

    fn((VkPhysicalDevice)(uintptr_t)0x1ULL, &pdp2);

    assert(pdp2.pNext == &nbu);
    assert(nbu.sType == VK_STYPE_NATIVE_BUFFER_USAGE_OHOS);
    assert(nbu.pNext == &pres);
    assert((nbu.usage & (DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_HW_COMPOSER)) ==
           (DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_HW_COMPOSER));
    assert(pres.sType == VK_STYPE_PHYS_DEV_PRES_PROPS_OHOS);
    assert(pres.pad0 == 0x11223344U);
    assert(pres.pNext == &tail);
    assert(pres.sharedImage == 0U);
    assert(pres.tail_sentinel == 0xA5A55A5AU);
    assert(tail.sType == 999001 && tail.pad0 == 0x77U && tail.pNext == NULL);
    assert(tail.payload == 0xCAFEBABE12345678ULL);
}

static void *t1_worker(void *arg) {
    void (*fn)(VkPhysicalDevice, void *) = (void (*)(VkPhysicalDevice, void *))arg;
    for (int i = 0; i < 64; ++i) {
        verify_t1_chain_once(fn);
    }
    return NULL;
}

static void test_g2_t1_vk_presentation_props_forced_false(void) {
    const int fd0 = count_open_fds();
    __atomic_store_n(&g_g2_t1_drv_calls, 0, __ATOMIC_RELAXED);

    dijun_vk_test_bind_mock_backend(
        (VkResult (*)(VkPhysicalDevice, const void *, const void *, VkDevice *))(void *)mock_g2_t1_create_dev,
        mock_g2_t1_gdpa);
    dijun_vk_test_bind_mock_physdev_fns(mock_g2_t1_pd_props2, mock_g2_t1_pd_props2, NULL, NULL);

    typedef void (*pfn_pd2_t)(VkPhysicalDevice, void *);
    pfn_pd2_t fn_gipa = (pfn_pd2_t)(void *)vk_icdGetInstanceProcAddr(NULL, "vkGetPhysicalDeviceProperties2");
    pfn_pd2_t fn_khr_gppa = (pfn_pd2_t)(void *)vk_icdGetPhysicalDeviceProcAddr(NULL, "vkGetPhysicalDeviceProperties2KHR");
    assert(fn_gipa != NULL && fn_khr_gppa != NULL);

    verify_t1_chain_once(fn_gipa);
    verify_t1_chain_once(fn_khr_gppa);
    assert(__atomic_load_n(&g_g2_t1_drv_calls, __ATOMIC_RELAXED) == 2);

    pthread_t th[8];
    for (int i = 0; i < 8; ++i) {
        pfn_pd2_t f = (i & 1) ? fn_khr_gppa : fn_gipa;
        assert(pthread_create(&th[i], NULL, t1_worker, (void *)f) == 0);
    }
    for (int i = 0; i < 8; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    assert(__atomic_load_n(&g_g2_t1_drv_calls, __ATOMIC_RELAXED) == 2 + 8 * 64);

    dijun_vk_test_bind_mock_backend(NULL, NULL);
    assert(count_open_fds() == fd0);
    printf("[OK] G2-T1 vk_presentation_props_forced_false (4B @ +0x10=0, tail_sentinel & pNext intact, 8T TSan, fd_delta=0)\n");
}

/* =========================================================================
 * G2-T2: vkQueueSignalReleaseImageOHOS export fence sanitization
 * ========================================================================= */
static int g_t2_mode = 0;
static int g_t2_raw_out_fd = -1;
static int g_t2_ioctl_status = 0;
static VkQueue g_t2_queue_ptr = NULL;
static void *g_t2_dummy_dev = (void *)(uintptr_t)0x44455632ULL;
static void *g_t2_dummy_q = (void *)(uintptr_t)0x51554532ULL;

/* T2 modes:
 *   0: export fresh eventfd (valid fd to sanitize)
 *   1: export fresh pipe read end (valid non-sync_file fd)
 *   2: export bad fd 987654
 *   3: export -1
 *   4: return VK_ERROR_DEVICE_LOST and write sentinel fd=42 (must remain untouched)
 */
static void mock_t2_get_dev_queue(VkDevice dev, uint32_t qfi, uint32_t qi, VkQueue *pq) {
    (void)dev; (void)qfi; (void)qi;
    if (pq) *pq = g_t2_dummy_q;
    __atomic_store_n(&g_t2_queue_ptr, g_t2_dummy_q, __ATOMIC_RELEASE);
}

static VkResult mock_t2_create_sem(VkDevice dev, const void *ci, const void *alloc, VkSemaphore *out) {
    (void)dev; (void)ci; (void)alloc;
    if (out) *out = 0x778801ULL;
    return VK_SUCCESS;
}

static VkResult mock_t2_q_submit(VkQueue q, uint32_t cnt, const struct vk_submit_info *sub, uint64_t fence) {
    (void)q; (void)cnt; (void)sub; (void)fence;
    return VK_SUCCESS;
}

static VkResult mock_t2_q_signal_release_android(VkQueue q, uint32_t waitCnt,
                                                 const VkSemaphore *pWaits,
                                                 VkImage img, int *pFenceFd) {
    (void)q; (void)waitCnt; (void)pWaits; (void)img;
    int m = __atomic_load_n(&g_t2_mode, __ATOMIC_ACQUIRE);
    if (m == 4) {
        if (pFenceFd) *pFenceFd = 42;
        return VK_ERROR_DEVICE_LOST;
    }
    if (!pFenceFd) {
        return VK_SUCCESS;
    }
    if (m == 0) {
        int fd = eventfd(0U, EFD_CLOEXEC | EFD_NONBLOCK);
        assert(fd >= 0);
        __atomic_store_n(&g_t2_raw_out_fd, fd, __ATOMIC_RELEASE);
        *pFenceFd = fd;
    } else if (m == 1) {
        int pfd[2] = { -1, -1 };
        assert(pipe2(pfd, O_CLOEXEC) == 0);
        close(pfd[1]);
        __atomic_store_n(&g_t2_raw_out_fd, pfd[0], __ATOMIC_RELEASE);
        *pFenceFd = pfd[0];
    } else if (m == 2) {
        *pFenceFd = 987654;
    } else {
        *pFenceFd = -1;
    }
    return VK_SUCCESS;
}

static PFN_vkVoidFunction mock_t2_gdpa(VkDevice dev, const char *pName) {
    (void)dev;
    if (!pName) return NULL;
    if (strcmp(pName, "vkGetDeviceQueue") == 0) return (PFN_vkVoidFunction)(void *)mock_t2_get_dev_queue;
    if (strcmp(pName, "vkCreateSemaphore") == 0) return (PFN_vkVoidFunction)(void *)mock_t2_create_sem;
    if (strcmp(pName, "vkQueueSubmit") == 0) return (PFN_vkVoidFunction)(void *)mock_t2_q_submit;
    if (strcmp(pName, "vkQueueSignalReleaseImageANDROID") == 0) {
        return (PFN_vkVoidFunction)(void *)mock_t2_q_signal_release_android;
    }
    return NULL;
}

static VkResult mock_t2_create_dev(VkPhysicalDevice pd, const struct vk_device_create_info *ci, const void *alloc, VkDevice *out_dev) {
    (void)pd; (void)ci; (void)alloc;
    if (out_dev) *out_dev = g_t2_dummy_dev;
    return VK_SUCCESS;
}

static int mock_t2_sync_ioctl(int fd, struct sync_file_info *out_sfi, int *out_errno) {
    (void)fd;
    if (out_sfi) {
        memset(out_sfi, 0, sizeof(*out_sfi));
        out_sfi->status = __atomic_load_n(&g_t2_ioctl_status, __ATOMIC_ACQUIRE);
    }
    if (out_errno) *out_errno = 0;
    return 0;
}

typedef VkResult (*pfn_vk_q_signal_release_ohos_t)(VkQueue, uint32_t, const VkSemaphore *, VkImage, int *);

static void *t2_concurrent_worker(void *arg) {
    pfn_vk_q_signal_release_ohos_t fn = (pfn_vk_q_signal_release_ohos_t)arg;
    VkQueue q = __atomic_load_n(&g_t2_queue_ptr, __ATOMIC_ACQUIRE);
    for (int i = 0; i < 64; ++i) {
        int fd = -99;
        assert(fn(q, 0U, NULL, 0x100ULL, &fd) == VK_SUCCESS);
        int st = __atomic_load_n(&g_t2_ioctl_status, __ATOMIC_ACQUIRE);
        if (st == 0) {
            assert(fd >= 0);
            close(fd);
        } else {
            assert(fd == -1);
        }
    }
    return NULL;
}

static void test_g2_t2_vk_queue_signal_release_image_fence_sanitize(void) {
    const int fd0 = count_open_fds();
    dijun_sem_ledger_reset_all();
    dijun_vk_test_set_sync_ioctl_hook(NULL);
    dijun_vk_test_bind_mock_backend(
        (VkResult (*)(VkPhysicalDevice, const void *, const void *, VkDevice *))(void *)mock_t2_create_dev,
        mock_t2_gdpa);

    typedef VkResult (*pfn_cdev_t)(VkPhysicalDevice, const struct vk_device_create_info *, const void *, VkDevice *);
    typedef PFN_vkVoidFunction (*pfn_gdpa_t)(VkDevice, const char *);
    typedef void (*pfn_ddev_t)(VkDevice, const void *);
    typedef void (*pfn_get_q_t)(VkDevice, uint32_t, uint32_t, VkQueue *);
    typedef VkResult (*pfn_csem_t)(VkDevice, const struct vk_const_hdr *, const void *, VkSemaphore *);
    typedef VkResult (*pfn_qsub_t)(VkQueue, uint32_t, const struct vk_submit_info *, uint64_t);

    pfn_cdev_t fn_cdev = (pfn_cdev_t)(void *)vk_icdGetInstanceProcAddr(NULL, "vkCreateDevice");
    pfn_gdpa_t fn_gdpa = (pfn_gdpa_t)(void *)vk_icdGetInstanceProcAddr(NULL, "vkGetDeviceProcAddr");
    assert(fn_cdev && fn_gdpa);

    struct vk_device_create_info dci = { 3, 0, NULL, 0, 0, NULL, 0, NULL, 0, NULL, NULL };
    VkDevice dev = NULL;
    assert(fn_cdev((VkPhysicalDevice)(uintptr_t)0x1ULL, &dci, NULL, &dev) == VK_SUCCESS && dev == g_t2_dummy_dev);

    pfn_get_q_t fn_gq = (pfn_get_q_t)(void *)fn_gdpa(dev, "vkGetDeviceQueue");
    pfn_csem_t fn_csem = (pfn_csem_t)(void *)fn_gdpa(dev, "vkCreateSemaphore");
    pfn_qsub_t fn_qsub = (pfn_qsub_t)(void *)fn_gdpa(dev, "vkQueueSubmit");
    pfn_vk_q_signal_release_ohos_t fn_rel =
        (pfn_vk_q_signal_release_ohos_t)(void *)fn_gdpa(dev, "vkQueueSignalReleaseImageOHOS");
    pfn_vk_q_signal_release_ohos_t fn_rel_alias =
        (pfn_vk_q_signal_release_ohos_t)(void *)fn_gdpa(dev, "vkGetNativeFenceFdOpenHarmony");
    assert(fn_gq && fn_csem && fn_qsub && fn_rel && fn_rel_alias == fn_rel);

    VkQueue q = NULL;
    fn_gq(dev, 0, 0, &q);
    assert(q == g_t2_dummy_q);

    /* 1. Real kernel ioctl ENOTTY on eventfd & pipe -> closed and *pFenceFd = -1 */
    __atomic_store_n(&g_t2_mode, 0, __ATOMIC_RELEASE);
    int fd = -99;
    assert(fn_rel(q, 0U, NULL, 0x1ULL, &fd) == VK_SUCCESS && fd == -1);
    errno = 0;
    assert(fcntl(__atomic_load_n(&g_t2_raw_out_fd, __ATOMIC_ACQUIRE), F_GETFD) == -1 && errno == EBADF);

    __atomic_store_n(&g_t2_mode, 1, __ATOMIC_RELEASE);
    fd = -99;
    assert(fn_rel_alias(q, 0U, NULL, 0x2ULL, &fd) == VK_SUCCESS && fd == -1);
    errno = 0;
    assert(fcntl(__atomic_load_n(&g_t2_raw_out_fd, __ATOMIC_ACQUIRE), F_GETFD) == -1 && errno == EBADF);

    /* 2. EBADF invalid fd -> *pFenceFd = -1 */
    __atomic_store_n(&g_t2_mode, 2, __ATOMIC_RELEASE);
    fd = -99;
    assert(fn_rel(q, 0U, NULL, 0x3ULL, &fd) == VK_SUCCESS && fd == -1);

    /* 3. Simulated sync_file states: pending(0), signaled(1), errored(-ETIMEDOUT) */
    dijun_vk_test_set_sync_ioctl_hook(mock_t2_sync_ioctl);
    __atomic_store_n(&g_t2_mode, 0, __ATOMIC_RELEASE);

    __atomic_store_n(&g_t2_ioctl_status, 0, __ATOMIC_RELEASE);
    fd = -99;
    assert(fn_rel(q, 0U, NULL, 0x4ULL, &fd) == VK_SUCCESS);
    int raw_pending = __atomic_load_n(&g_t2_raw_out_fd, __ATOMIC_ACQUIRE);
    assert(fd == raw_pending && fd >= 0);
    assert(fcntl(fd, F_GETFD) != -1);
    close(fd);

    __atomic_store_n(&g_t2_ioctl_status, 1, __ATOMIC_RELEASE);
    fd = -99;
    assert(fn_rel(q, 0U, NULL, 0x5ULL, &fd) == VK_SUCCESS && fd == -1);
    errno = 0;
    assert(fcntl(__atomic_load_n(&g_t2_raw_out_fd, __ATOMIC_ACQUIRE), F_GETFD) == -1 && errno == EBADF);

    __atomic_store_n(&g_t2_ioctl_status, -ETIMEDOUT, __ATOMIC_RELEASE);
    fd = -99;
    assert(fn_rel(q, 0U, NULL, 0x6ULL, &fd) == VK_SUCCESS && fd == -1);
    errno = 0;
    assert(fcntl(__atomic_load_n(&g_t2_raw_out_fd, __ATOMIC_ACQUIRE), F_GETFD) == -1 && errno == EBADF);

    /* 4. pFenceFd == NULL & *pFenceFd == -1 */
    assert(fn_rel(q, 0U, NULL, 0x7ULL, NULL) == VK_SUCCESS);
    __atomic_store_n(&g_t2_mode, 3, __ATOMIC_RELEASE);
    fd = 999;
    assert(fn_rel(q, 0U, NULL, 0x8ULL, &fd) == VK_SUCCESS && fd == -1);

    /* 5. Driver failure (rc != VK_SUCCESS) must NOT overwrite or close *pFenceFd */
    __atomic_store_n(&g_t2_mode, 4, __ATOMIC_RELEASE);
    fd = -99;
    assert(fn_rel(q, 0U, NULL, 0x9ULL, &fd) == VK_ERROR_DEVICE_LOST && fd == 42);

    /* 6. Wait semaphore accounting preserved on VK_SUCCESS */
    VkSemaphore sem = 0;
    assert(fn_csem(dev, NULL, NULL, &sem) == VK_SUCCESS && sem == 0x778801ULL);
    struct vk_submit_info sub = { 4, 0, NULL, 0, NULL, NULL, 0, NULL, 1, &sem };
    assert(fn_qsub(q, 1U, &sub, 0ULL) == VK_SUCCESS);
    assert(dijun_sem_ledger_query(sem, NULL) == DIJUN_SEM_SIGNALED);
    __atomic_store_n(&g_t2_mode, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t2_ioctl_status, 1, __ATOMIC_RELEASE);
    fd = -99;
    assert(fn_rel(q, 1U, &sem, 0xAULL, &fd) == VK_SUCCESS && fd == -1);
    assert(dijun_sem_ledger_query(sem, NULL) == DIJUN_SEM_RESET);

    /* 7. 8-thread concurrent stress under pending & signaled states */
    for (int st_phase = 0; st_phase <= 1; ++st_phase) {
        __atomic_store_n(&g_t2_ioctl_status, st_phase, __ATOMIC_RELEASE);
        pthread_t th[8];
        for (int i = 0; i < 8; ++i) {
            assert(pthread_create(&th[i], NULL, t2_concurrent_worker, (void *)fn_rel) == 0);
        }
        for (int i = 0; i < 8; ++i) {
            assert(pthread_join(th[i], NULL) == 0);
        }
    }

    ((pfn_ddev_t)(void *)fn_gdpa(dev, "vkDestroyDevice"))(dev, NULL);
    dijun_vk_test_set_sync_ioctl_hook(NULL);
    dijun_vk_test_bind_mock_backend(NULL, NULL);
    assert(count_open_fds() == fd0);
    printf("[OK] G2-T2 vkQueueSignalReleaseImageOHOS_fence_sanitize (pending/signaled/errored/non-sync_file/EBADF/NULL/-1/DEV_LOST, sem reset, 8T TSan, fd_delta=0)\n");
}

/* =========================================================================
 * G2-T3 / G2-T4 / G2-T5: EGL platform display, 32-bit EXT surface ABI & GPA
 * ========================================================================= */
static int g_egl_ext_enable = 1;
static int g_egl_ext_fail = 0;
static int g_egl_plat_enable = 1;
static int g_egl_plat_fail = 0;
static int g_egl_ext_calls = 0;
static int g_egl_plat_calls = 0;
static int g_egl_getdpy_calls = 0;
static int g_egl_gpa_ext_queries = 0;
static EGLenum g_egl_last_plat = 0;
static uintptr_t g_egl_last_nd = (uintptr_t)0xdeadULL;
static int g_egl_last_ext_attr0 = 0;
static EGLAttrib g_egl_captured_attribs[64];
static size_t g_egl_captured_attr_cnt = 0;
static void *g_egl_captured_nwin = NULL;
static uint64_t g_egl_nw_usage = 0ULL;
static int g_egl_nw_set_calls = 0;

static void reset_egl_mock_counters(void) {
    __atomic_store_n(&g_egl_ext_calls, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_egl_plat_calls, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_egl_getdpy_calls, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_egl_gpa_ext_queries, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_egl_last_plat, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_egl_last_nd, (uintptr_t)0xdeadULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_egl_last_ext_attr0, 0, __ATOMIC_RELAXED);
    memset(g_egl_captured_attribs, 0, sizeof(g_egl_captured_attribs));
    g_egl_captured_attr_cnt = 0;
    g_egl_captured_nwin = NULL;
}

static EGLDisplay mock_egl_get_platform_display_ext(EGLenum plat, void *nd, const EGLint *al) {
    __atomic_fetch_add(&g_egl_ext_calls, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&g_egl_last_plat, plat, __ATOMIC_RELAXED);
    __atomic_store_n(&g_egl_last_nd, (uintptr_t)nd, __ATOMIC_RELAXED);
    __atomic_store_n(&g_egl_last_ext_attr0, al ? al[0] : -1, __ATOMIC_RELAXED);
    if (__atomic_load_n(&g_egl_ext_fail, __ATOMIC_ACQUIRE)) {
        return EGL_NO_DISPLAY;
    }
    return (EGLDisplay)(uintptr_t)0xD150E870ULL;
}

static EGLDisplay mock_egl_get_platform_display(EGLenum plat, void *nd, const EGLAttrib *al) {
    __atomic_fetch_add(&g_egl_plat_calls, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&g_egl_last_plat, plat, __ATOMIC_RELAXED);
    __atomic_store_n(&g_egl_last_nd, (uintptr_t)nd, __ATOMIC_RELAXED);
    g_egl_captured_attr_cnt = 0;
    if (al) {
        for (size_t i = 0; i < 64U; ++i) {
            g_egl_captured_attribs[i] = al[i];
            g_egl_captured_attr_cnt++;
            if (al[i] == EGL_NONE) break;
        }
    }
    if (__atomic_load_n(&g_egl_plat_fail, __ATOMIC_ACQUIRE)) {
        return EGL_NO_DISPLAY;
    }
    return (EGLDisplay)(uintptr_t)0xD1506400ULL;
}

static EGLDisplay mock_egl_get_display(EGLNativeDisplayType nd) {
    __atomic_fetch_add(&g_egl_getdpy_calls, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&g_egl_last_nd, (uintptr_t)nd, __ATOMIC_RELAXED);
    return (EGLDisplay)(uintptr_t)0xD1500001ULL;
}

static EGLSurface mock_egl_create_plat_win(EGLDisplay dpy, EGLConfig cfg, void *nwin, const EGLAttrib *al) {
    (void)dpy; (void)cfg;
    g_egl_captured_nwin = nwin;
    g_egl_captured_attr_cnt = 0;
    memset(g_egl_captured_attribs, 0, sizeof(g_egl_captured_attribs));
    if (al) {
        for (size_t i = 0; i < 64U; ++i) {
            g_egl_captured_attribs[i] = al[i];
            g_egl_captured_attr_cnt++;
            if (al[i] == EGL_NONE) break;
        }
    }
    return (EGLSurface)(uintptr_t)0x50AF0001ULL;
}

static EGLBoolean mock_egl_destroy_surface(EGLDisplay dpy, EGLSurface surf) {
    (void)dpy; (void)surf;
    return EGL_TRUE;
}

static const char *mock_egl_query_string(EGLDisplay dpy, EGLint name) {
    (void)dpy;
    return (name == EGL_EXTENSIONS) ? "EGL_KHR_image EGL_KHR_surfaceless_context" : "MockVendor";
}

static void mock_egl_unknown_vendor_proc(void) {}

static __eglMustCastToProperFunctionPointerType mock_egl_gpa(const char *name) {
    if (!name) return NULL;
    if (strcmp(name, "eglGetPlatformDisplayEXT") == 0) {
        __atomic_fetch_add(&g_egl_gpa_ext_queries, 1, __ATOMIC_RELAXED);
        return __atomic_load_n(&g_egl_ext_enable, __ATOMIC_ACQUIRE)
            ? (__eglMustCastToProperFunctionPointerType)(void *)mock_egl_get_platform_display_ext
            : NULL;
    }
    if (strcmp(name, "eglVendorUnknownExt") == 0) {
        return mock_egl_unknown_vendor_proc;
    }
    return NULL;
}

static void *t3_mali_concurrent_worker(void *arg) {
    typedef EGLDisplay (*pfn_gpde_t)(EGLenum, void *, const EGLint *);
    pfn_gpde_t fn = (pfn_gpde_t)arg;
    const EGLint attrs[] = { 0x3142, 3, EGL_NONE };
    for (int i = 0; i < 64; ++i) {
        EGLenum p = (i % 3 == 0) ? EGL_PLATFORM_OHOS_KHR :
                    ((i % 3 == 1) ? EGL_PLATFORM_SURFACELESS_MESA : 0U);
        assert(fn(p, (void *)(uintptr_t)0x777ULL, attrs) == (EGLDisplay)(uintptr_t)0xD150E870ULL);
    }
    return NULL;
}

static void test_g2_t3_egl_get_platform_display_and_fallback(void) {
    const int fd0 = count_open_fds();
    void *fake_nd = (void *)(uintptr_t)0x12345678ULL;
    const EGLint attrs[] = { 0x3142, 7, EGL_NONE };

    typedef EGLDisplay (*pfn_gpde_t)(EGLenum, void *, const EGLint *);
    pfn_gpde_t dyn_gpde = (pfn_gpde_t)(void *)eglGetProcAddress("eglGetPlatformDisplayEXT");
    assert(dyn_gpde == eglGetPlatformDisplayEXT);

    /* 1. Mali mode: OHOS (0x34e0), SURFACELESS_MESA (0x31DD), and 0 -> ANDROID (0x3141) + EGL_DEFAULT_DISPLAY */
    __atomic_store_n(&g_egl_ext_enable, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_egl_ext_fail, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_egl_plat_enable, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_egl_plat_fail, 0, __ATOMIC_RELEASE);
    dijun_egl_test_bind_platform_mock(1, 1, mock_egl_get_display, mock_egl_get_platform_display,
                                      mock_egl_create_plat_win, mock_egl_destroy_surface,
                                      mock_egl_query_string, mock_egl_gpa, NULL);
    reset_egl_mock_counters();

    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_OHOS_KHR, fake_nd, attrs) == (EGLDisplay)(uintptr_t)0xD150E870ULL);
    assert(__atomic_load_n(&g_egl_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_ANDROID_KHR &&
           (void *)__atomic_load_n(&g_egl_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);
    assert(__atomic_load_n(&g_egl_last_ext_attr0, __ATOMIC_RELAXED) == 0x3142);

    assert(dyn_gpde(EGL_PLATFORM_SURFACELESS_MESA, fake_nd, attrs) == (EGLDisplay)(uintptr_t)0xD150E870ULL);
    assert(__atomic_load_n(&g_egl_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_ANDROID_KHR &&
           (void *)__atomic_load_n(&g_egl_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);

    assert(eglGetPlatformDisplayEXT(0U, fake_nd, attrs) == (EGLDisplay)(uintptr_t)0xD150E870ULL);
    assert(__atomic_load_n(&g_egl_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_ANDROID_KHR &&
           (void *)__atomic_load_n(&g_egl_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);
    /* Cached after first resolution */
    assert(__atomic_load_n(&g_egl_gpa_ext_queries, __ATOMIC_RELAXED) == 1);
    assert(__atomic_load_n(&g_egl_ext_calls, __ATOMIC_RELAXED) == 3);

    /* Unmapped platform preserves plat but still forces EGL_DEFAULT_DISPLAY on Mali */
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_GBM_KHR, fake_nd, attrs) == (EGLDisplay)(uintptr_t)0xD150E870ULL);
    assert(__atomic_load_n(&g_egl_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_GBM_KHR &&
           (void *)__atomic_load_n(&g_egl_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);

    /* 2. Mali 3-tier fallback: EXT fails -> GetPlatformDisplay(mplat, EGL_DEFAULT_DISPLAY, EGLAttrib[]) -> GetDisplay */
    __atomic_store_n(&g_egl_ext_fail, 1, __ATOMIC_RELEASE);
    reset_egl_mock_counters();
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_SURFACELESS_MESA, fake_nd, attrs) == (EGLDisplay)(uintptr_t)0xD1506400ULL);
    assert(__atomic_load_n(&g_egl_ext_calls, __ATOMIC_RELAXED) == 1);
    assert(__atomic_load_n(&g_egl_plat_calls, __ATOMIC_RELAXED) == 1);
    assert(__atomic_load_n(&g_egl_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_ANDROID_KHR &&
           (void *)__atomic_load_n(&g_egl_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);
    assert(g_egl_captured_attr_cnt == 3U &&
           g_egl_captured_attribs[0] == (EGLAttrib)0x3142 &&
           g_egl_captured_attribs[1] == (EGLAttrib)7 &&
           g_egl_captured_attribs[2] == (EGLAttrib)EGL_NONE);

    __atomic_store_n(&g_egl_plat_fail, 1, __ATOMIC_RELEASE);
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_OHOS_KHR, fake_nd, NULL) == (EGLDisplay)(uintptr_t)0xD1500001ULL);
    assert(__atomic_load_n(&g_egl_getdpy_calls, __ATOMIC_RELAXED) == 1 &&
           (void *)__atomic_load_n(&g_egl_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);

    /* eglGetPlatformDisplay also maps SURFACELESS_MESA -> ANDROID_KHR & falls back to GetDisplay */
    assert(eglGetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA, fake_nd, NULL) == (EGLDisplay)(uintptr_t)0xD1500001ULL);
    assert(__atomic_load_n(&g_egl_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_ANDROID_KHR);
    assert(__atomic_load_n(&g_egl_getdpy_calls, __ATOMIC_RELAXED) == 2 &&
           (void *)__atomic_load_n(&g_egl_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);

    /* 3. Mali 8-thread concurrent lazy resolve & execution under TSan */
    __atomic_store_n(&g_egl_ext_fail, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_egl_plat_fail, 0, __ATOMIC_RELEASE);
    dijun_egl_test_bind_platform_mock(1, 1, mock_egl_get_display, mock_egl_get_platform_display,
                                      mock_egl_create_plat_win, mock_egl_destroy_surface,
                                      mock_egl_query_string, mock_egl_gpa, NULL);
    reset_egl_mock_counters();
    pthread_t th[8];
    for (int i = 0; i < 8; ++i) {
        assert(pthread_create(&th[i], NULL, t3_mali_concurrent_worker, (void *)dyn_gpde) == 0);
    }
    for (int i = 0; i < 8; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    assert(__atomic_load_n(&g_egl_ext_calls, __ATOMIC_RELAXED) == 8 * 64);

    /* 4. PanVK mode (R4P9 G2-Next): translates OHOS(0x34e0)/0->SURFACELESS_MESA(0x31DD)
     *    and normalizes nd->EGL_DEFAULT_DISPLAY while preserving EGL_PLATFORM_DEVICE_EXT(0x313F) */
    dijun_egl_test_bind_platform_mock(1, 0, mock_egl_get_display, mock_egl_get_platform_display,
                                      mock_egl_create_plat_win, mock_egl_destroy_surface,
                                      mock_egl_query_string, mock_egl_gpa, NULL);
    reset_egl_mock_counters();
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_SURFACELESS_MESA, fake_nd, attrs) == (EGLDisplay)(uintptr_t)0xD150E870ULL);
    assert(__atomic_load_n(&g_egl_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_SURFACELESS_MESA &&
           (void *)__atomic_load_n(&g_egl_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);

    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_OHOS_KHR, fake_nd, attrs) == (EGLDisplay)(uintptr_t)0xD150E870ULL);
    assert(__atomic_load_n(&g_egl_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_SURFACELESS_MESA &&
           (void *)__atomic_load_n(&g_egl_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);

    __atomic_store_n(&g_egl_ext_fail, 1, __ATOMIC_RELEASE);
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_OHOS_KHR, fake_nd, attrs) == (EGLDisplay)(uintptr_t)0xD1506400ULL);
    assert(__atomic_load_n(&g_egl_last_plat, __ATOMIC_RELAXED) == EGL_PLATFORM_SURFACELESS_MESA &&
           (void *)__atomic_load_n(&g_egl_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);
    assert(g_egl_captured_attr_cnt == 3U && g_egl_captured_attribs[0] == (EGLAttrib)0x3142);

    __atomic_store_n(&g_egl_plat_fail, 1, __ATOMIC_RELEASE);
    assert(eglGetPlatformDisplayEXT(EGL_PLATFORM_OHOS_KHR, fake_nd, NULL) == (EGLDisplay)(uintptr_t)0xD1500001ULL);
    assert((void *)__atomic_load_n(&g_egl_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);
    assert(eglGetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA, fake_nd, NULL) == (EGLDisplay)(uintptr_t)0xD1500001ULL);
    assert((void *)__atomic_load_n(&g_egl_last_nd, __ATOMIC_RELAXED) == EGL_DEFAULT_DISPLAY);

    dijun_egl_test_bind_platform_mock(0, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    assert(count_open_fds() == fd0);
    printf("[OK] G2-T3 eglGetPlatformDisplayEXT_and_fallback (Mali OHOS/SURFACELESS/0->ANDROID+3tier+cache+8T TSan, PanVK OHOS->SURFACELESS+DEFAULT_DISPLAY, fd_delta=0)\n");
}

static int g_t4_nw_ref_calls = 0;
static int g_t4_nw_unref_calls = 0;

static int32_t mock_t4_nw_ref(void *obj) {
    (void)obj;
    __atomic_fetch_add(&g_t4_nw_ref_calls, 1, __ATOMIC_RELAXED);
    return 0;
}

static int32_t mock_t4_nw_unref(void *obj) {
    (void)obj;
    __atomic_fetch_add(&g_t4_nw_unref_calls, 1, __ATOMIC_RELAXED);
    return 0;
}

static int32_t mock_t4_nw_opt(void *window, int code, ...) {
    assert(window != NULL);
    va_list ap;
    va_start(ap, code);
    if (code == DIJUN_OHOS_GET_FORMAT) {
        int32_t *p = va_arg(ap, int32_t *);
        if (p) *p = DIJUN_OHOS_FMT_RGBA_8888;
        va_end(ap);
        return 0;
    }
    if (code == DIJUN_OHOS_GET_BUFFER_GEOMETRY) {
        int32_t *ph = va_arg(ap, int32_t *);
        int32_t *pw = va_arg(ap, int32_t *);
        if (ph) *ph = 1080;
        if (pw) *pw = 1920;
        va_end(ap);
        return 0;
    }
    if (code == DIJUN_OHOS_GET_TRANSFORM) {
        int32_t *pt = va_arg(ap, int32_t *);
        if (pt) *pt = 0;
        va_end(ap);
        return 0;
    }
    if (code == DIJUN_OHOS_GET_USAGE) {
        uint64_t *pu = va_arg(ap, uint64_t *);
        if (pu) *pu = g_egl_nw_usage;
        va_end(ap);
        return 0;
    }
    if (code == DIJUN_OHOS_SET_USAGE) {
        g_egl_nw_usage = va_arg(ap, uint64_t);
        g_egl_nw_set_calls++;
        va_end(ap);
        return 0;
    }
    va_end(ap);
    return -1;
}

static void test_g2_t4_egl_create_platform_window_surface_ext_32bit_abi(void) {
    const int fd0 = count_open_fds();
    typedef EGLSurface (*pfn_egl_pws_ext_t)(EGLDisplay, EGLConfig, void *, const EGLint *);
    pfn_egl_pws_ext_t fn_ext = (pfn_egl_pws_ext_t)(void *)eglGetProcAddress("eglCreatePlatformWindowSurfaceEXT");
    assert(fn_ext != NULL && (void *)fn_ext != (void *)eglCreatePlatformWindowSurface);

    /* 1. PanVK mode: exact-size heap 32-bit EGLint arrays (ASan bounds check), >64 clamp, NULL, W48-P1 LINEAR + ALLOW_AFBC=1 */
    dijun_egl_test_bind_platform_mock(1, 0, mock_egl_get_display, mock_egl_get_platform_display,
                                      mock_egl_create_plat_win, mock_egl_destroy_surface,
                                      mock_egl_query_string, mock_egl_gpa, mock_t4_nw_opt);
    int dummy_ohnw = 0x13579BDF;
    unsetenv(DIJUN_PANVK_ALLOW_AFBC_ENV);

    /* 1a. Exact 4-byte [EGL_NONE] allocation */
    EGLint *tiny_none = (EGLint *)malloc(sizeof(EGLint));
    assert(tiny_none != NULL);
    tiny_none[0] = EGL_NONE;
    g_egl_nw_usage = DIJUN_HBM_USE_HW_RENDER;
    g_egl_nw_set_calls = 0;
    assert(fn_ext((EGLDisplay)1, (EGLConfig)2, &dummy_ohnw, tiny_none) == (EGLSurface)(uintptr_t)0x50AF0001ULL);
    assert(g_egl_captured_nwin == &dummy_ohnw);
    assert(g_egl_captured_attr_cnt == 1U && g_egl_captured_attribs[0] == (EGLAttrib)EGL_NONE);
    assert(g_egl_nw_set_calls == 1 && (g_egl_nw_usage & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);
    free(tiny_none);

    /* 1b. Exact 3-EGLint [k, v, EGL_NONE] allocation */
    EGLint *pair_arr = (EGLint *)malloc(sizeof(EGLint) * 3U);
    assert(pair_arr != NULL);
    pair_arr[0] = 0x3080;
    pair_arr[1] = 0x3089;
    pair_arr[2] = EGL_NONE;
    assert(fn_ext((EGLDisplay)1, (EGLConfig)2, &dummy_ohnw, pair_arr) == (EGLSurface)(uintptr_t)0x50AF0001ULL);
    assert(g_egl_captured_attr_cnt == 3U &&
           g_egl_captured_attribs[0] == (EGLAttrib)0x3080 &&
           g_egl_captured_attribs[1] == (EGLAttrib)0x3089 &&
           g_egl_captured_attribs[2] == (EGLAttrib)EGL_NONE);
    free(pair_arr);

    /* 1c. Oversized 40 pairs + EGL_NONE (81 EGLints) safely clamps to 31 pairs + EGL_NONE (63 entries) */
    EGLint *big_arr = (EGLint *)malloc(sizeof(EGLint) * 81U);
    assert(big_arr != NULL);
    for (int i = 0; i < 40; ++i) {
        big_arr[2 * i] = 0x3100 + i;
        big_arr[2 * i + 1] = 100 + i;
    }
    big_arr[80] = EGL_NONE;
    assert(fn_ext((EGLDisplay)1, (EGLConfig)2, &dummy_ohnw, big_arr) == (EGLSurface)(uintptr_t)0x50AF0001ULL);
    assert(g_egl_captured_attr_cnt == 63U);
    assert(g_egl_captured_attribs[0] == (EGLAttrib)0x3100 && g_egl_captured_attribs[1] == (EGLAttrib)100);
    assert(g_egl_captured_attribs[60] == (EGLAttrib)(0x3100 + 30) && g_egl_captured_attribs[61] == (EGLAttrib)130);
    assert(g_egl_captured_attribs[62] == (EGLAttrib)EGL_NONE);
    free(big_arr);

    /* 1d. NULL attrib_list passthrough + DIJUN_PANVK_ALLOW_AFBC=1 bypass */
    setenv(DIJUN_PANVK_ALLOW_AFBC_ENV, "1", 1);
    g_egl_nw_usage = DIJUN_HBM_USE_HW_RENDER;
    g_egl_nw_set_calls = 0;
    assert(fn_ext((EGLDisplay)1, (EGLConfig)2, &dummy_ohnw, NULL) == (EGLSurface)(uintptr_t)0x50AF0001ULL);
    assert(g_egl_captured_attr_cnt == 0U && g_egl_nw_set_calls == 0 && g_egl_nw_usage == DIJUN_HBM_USE_HW_RENDER);
    unsetenv(DIJUN_PANVK_ALLOW_AFBC_ENV);

    /* 2. Mali mode: preserves EGL_HYB_WRAP_WINDOW & eglDestroySurface release */
    dijun_ohos_surface_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.nw_ref = mock_t4_nw_ref;
    ops.nw_unref = mock_t4_nw_unref;
    ops.nw_handle_opt = mock_t4_nw_opt;
    dijun_ohos_wsi_set_ops(&ops);
    __atomic_store_n(&g_t4_nw_ref_calls, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_t4_nw_unref_calls, 0, __ATOMIC_RELAXED);

    dijun_egl_test_bind_platform_mock(1, 1, mock_egl_get_display, mock_egl_get_platform_display,
                                      mock_egl_create_plat_win, mock_egl_destroy_surface,
                                      mock_egl_query_string, mock_egl_gpa, NULL);
    EGLint *mali_attrs = (EGLint *)malloc(sizeof(EGLint) * 3U);
    assert(mali_attrs != NULL);
    mali_attrs[0] = 0x309D;
    mali_attrs[1] = 0x308A;
    mali_attrs[2] = EGL_NONE;
    EGLSurface ms = fn_ext((EGLDisplay)1, (EGLConfig)2, &dummy_ohnw, mali_attrs);
    assert(ms == (EGLSurface)(uintptr_t)0x50AF0001ULL);
    assert(g_egl_captured_nwin != NULL && g_egl_captured_nwin != &dummy_ohnw);
    const bionic_android_native_base_t *base = (const bionic_android_native_base_t *)g_egl_captured_nwin;
    assert(base->magic == BIONIC_NATIVE_WINDOW_MAGIC);
    assert(g_egl_captured_attr_cnt == 3U &&
           g_egl_captured_attribs[0] == (EGLAttrib)0x309D &&
           g_egl_captured_attribs[1] == (EGLAttrib)0x308A &&
           g_egl_captured_attribs[2] == (EGLAttrib)EGL_NONE);
    assert(__atomic_load_n(&g_t4_nw_ref_calls, __ATOMIC_RELAXED) == 1);
    assert(eglDestroySurface((EGLDisplay)1, ms) == EGL_TRUE);
    assert(__atomic_load_n(&g_t4_nw_unref_calls, __ATOMIC_RELAXED) == 1);
    free(mali_attrs);

    dijun_ohos_wsi_set_ops(NULL);
    dijun_egl_test_bind_platform_mock(0, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    assert(count_open_fds() == fd0);
    printf("[OK] G2-T4 eglCreatePlatformWindowSurfaceEXT_32bit_abi (ASan exact-size, >64 clamp, NULL, Mali wrap/destroy, PanVK LINEAR+ALLOW_AFBC, fd_delta=0)\n");
}

static void *t5_gpa_worker(void *arg) {
    (void)arg;
    for (int i = 0; i < 64; ++i) {
        assert((void *)eglGetProcAddress("eglGetPlatformDisplayEXT") == (void *)eglGetPlatformDisplayEXT);
        assert((void *)eglGetProcAddress("eglGetPlatformDisplay") == (void *)eglGetPlatformDisplay);
        assert((void *)eglGetProcAddress("eglGetDisplay") == (void *)eglGetDisplay);
        void *pext = (void *)eglGetProcAddress("eglCreatePlatformWindowSurfaceEXT");
        assert(pext != NULL && pext != (void *)eglCreatePlatformWindowSurface);
        assert((void *)eglGetProcAddress("eglCreatePlatformWindowSurface") == (void *)eglCreatePlatformWindowSurface);
        assert((void *)eglGetProcAddress("eglQueryString") == (void *)eglQueryString);
    }
    return NULL;
}

static void test_g2_t5_egl_get_proc_address_unified_interception(void) {
    const int fd0 = count_open_fds();
    typedef const char *(*pfn_qs_t)(EGLDisplay, EGLint);

    for (int mode = 0; mode <= 1; ++mode) {
        /* Mode 0 = PanVK, Mode 1 = Mali; test both with GPA present and GPA=NULL */
        for (int with_gpa = 0; with_gpa <= 1; ++with_gpa) {
            dijun_egl_test_bind_platform_mock(
                1, mode, mock_egl_get_display, mock_egl_get_platform_display,
                mock_egl_create_plat_win, mock_egl_destroy_surface,
                mock_egl_query_string, with_gpa ? mock_egl_gpa : NULL, NULL);

            assert((void *)eglGetProcAddress("eglGetPlatformDisplayEXT") == (void *)eglGetPlatformDisplayEXT);
            assert((void *)eglGetProcAddress("eglGetPlatformDisplay") == (void *)eglGetPlatformDisplay);
            assert((void *)eglGetProcAddress("eglGetDisplay") == (void *)eglGetDisplay);
            void *pws_ext = (void *)eglGetProcAddress("eglCreatePlatformWindowSurfaceEXT");
            assert(pws_ext != NULL && pws_ext != (void *)eglCreatePlatformWindowSurface);
            assert((void *)eglGetProcAddress("eglCreatePlatformWindowSurface") == (void *)eglCreatePlatformWindowSurface);
            pfn_qs_t p_qs = (pfn_qs_t)(void *)eglGetProcAddress("eglQueryString");
            assert(p_qs == eglQueryString);

            const char *exts = p_qs((EGLDisplay)(uintptr_t)0xD150E870ULL, EGL_EXTENSIONS);
            assert(exts != NULL);
            if (mode == 1) {
                assert(strstr(exts, "EGL_OHOS_image_native_buffer") != NULL);
            } else {
                assert(strcmp(exts, "EGL_KHR_image EGL_KHR_surfaceless_context") == 0);
            }

            if (with_gpa) {
                assert((void *)eglGetProcAddress("eglVendorUnknownExt") == (void *)mock_egl_unknown_vendor_proc);
            } else {
                assert(eglGetProcAddress("eglVendorUnknownExt") == NULL);
            }

            pthread_t th[8];
            for (int i = 0; i < 8; ++i) {
                assert(pthread_create(&th[i], NULL, t5_gpa_worker, NULL) == 0);
            }
            for (int i = 0; i < 8; ++i) {
                assert(pthread_join(th[i], NULL) == 0);
            }
        }
    }

    dijun_egl_test_bind_platform_mock(0, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    assert(count_open_fds() == fd0);
    printf("[OK] G2-T5 eglGetProcAddress_unified_interception (Mali+PanVK 6 target symbols, QueryString, unknown forward, 8T TSan, fd_delta=0)\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    test_g2_t1_vk_presentation_props_forced_false();
    test_g2_t2_vk_queue_signal_release_image_fence_sanitize();
    test_g2_t3_egl_get_platform_display_and_fallback();
    test_g2_t4_egl_create_platform_window_surface_ext_32bit_abi();
    test_g2_t5_egl_get_proc_address_unified_interception();
    printf("TEST_R4P8_G2_VK_PRES_FENCE_AND_EGL_ABI=PASS\n");
    return 0;
}
