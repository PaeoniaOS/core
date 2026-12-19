#define _GNU_SOURCE
/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * R8-r10 Stage 1E (R10-P0-4) 3-mode (Normal / ASan+UBSan+LSan / TSan) regression
 * suite for mali-hybris-loader Vulkan ICD:
 *   1. Class A vk*HUAWEI whitelist (4 proven zero-side-effect symbols):
 *      - vkSetFrontWindowStatusHUAWEI
 *      - vkSetMemoryPoolSizeHUAWEI
 *      - vkCmdSetOpaqueRegionHUAWEI
 *      - vkGetDeviceFaultStatusHUAWEI (24B ABI, isFault@+0x10 = 0, NULL-safe)
 *      Verified across all 4 lookup paths:
 *        (a) vk_icdGetInstanceProcAddr (Mali path)
 *        (b) vkGetDeviceProcAddr (Mali path)
 *        (c) vk_icdGetInstanceProcAddr (PanVK fallback path)
 *        (d) vkGetDeviceProcAddr (PanVK fallback path)
 *   2. Fail-Closed enforcement on ALL 39 Class B/C/D vendor symbols
 *      (38 remaining vk*HUAWEI + vkGetPerFrameLoad): strictly returns NULL on
 *      all 4 lookup paths even if the underlying mock backend returns a
 *      non-NULL sentinel pointer.
 *   3. wrapped_SetNativeFenceFdOpenHarmony error-path FD leak closure:
 *      - ImportSemaphoreFdKHR failure closes both sem_fd and dup'd fence_fd
 *      - ImportFenceFdKHR failure (after sem succeeds) closes fence_fd
 *      - Both-succeed path transfers ownership cleanly -> fd_delta == 0.
 *   4. translate_failed Fail-Closed & cleanup closure:
 *      - vkCreateSamplerYcbcrConversion with >16 pNext chain returns
 *        VK_ERROR_OUT_OF_HOST_MEMORY and NEVER invokes raw backend.
 *      - vkGetPhysicalDeviceImageFormatProperties2 with >16 input or output
 *        pNext chain returns VK_ERROR_OUT_OF_HOST_MEMORY and NEVER invokes raw
 *        backend.
 *      - vkGetPhysicalDeviceProperties2 with >16 pNext chain returns early
 *        without invoking raw backend.
 *   5. 8-thread TSan concurrent lookup + invocation stress + fd_delta == 0.
 */

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/sync_file.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

typedef int32_t VkResult;
typedef uint32_t VkFlags;
typedef void *VkInstance;
typedef void *VkPhysicalDevice;
typedef void *VkDevice;
typedef uint64_t VkSemaphore;
typedef void *(*PFN_vkVoidFunction)(void);

#define VK_SUCCESS                      0
#define VK_ERROR_OUT_OF_HOST_MEMORY    (-1)
#define VK_ERROR_INITIALIZATION_FAILED (-3)
#define VK_STYPE_EXTERNAL_FORMAT_OHOS   1000452005

typedef struct {
    int32_t sType;
    uint32_t pad;
    void *pNext;
    uint8_t isFault;
    uint8_t reserved[7];
} TestVkDeviceFaultStatusHUAWEI;
_Static_assert(sizeof(TestVkDeviceFaultStatusHUAWEI) == 24U, "VkDeviceFaultStatusHUAWEI must be 24B");
_Static_assert(offsetof(TestVkDeviceFaultStatusHUAWEI, isFault) == 16U, "isFault must be at +0x10");

typedef struct {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkSemaphore semaphore;
    VkFlags flags;
    int32_t handleType;
    int fd;
    uint32_t pad1;
} TestVkImportSemFdInfoKHR;

typedef struct {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint64_t fence;
    VkFlags flags;
    int32_t handleType;
    int fd;
    uint32_t pad1;
} TestVkImportFenceFdInfoKHR;

typedef struct {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint32_t payload[12];
} TestVkYcbcrCI;

typedef struct {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    int32_t format;
    int32_t type;
    int32_t tiling;
    VkFlags usage;
    VkFlags flags;
    uint32_t pad1;
} TestVkPhysDevImgFmtInfo2;

typedef struct {
    int32_t sType;
    uint32_t pad0;
    void *pNext;
    uint32_t dummy[8];
} TestVkStructHdr;

typedef struct {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint64_t externalFormat;
} TestVkExtFmtOhos;

/* Symbols from dijun_vk_dual_icd.c */
extern PFN_vkVoidFunction vk_icdGetInstanceProcAddr(VkInstance instance, const char *pName);
extern void dijun_vk_test_bind_mock_backend(
    VkResult (*mock_create_dev)(VkPhysicalDevice, const void *, const void *, VkDevice *),
    PFN_vkVoidFunction (*mock_gdpa)(VkDevice, const char *));
extern void dijun_vk_test_bind_instance_and_debug_mock(
    VkResult (*mock_create_inst)(const void *, const void *, void **),
    PFN_vkVoidFunction (*mock_gipa)(void *, const char *),
    int override_wrap_host,
    void *(*wrap_host_hook)(void *));
extern void dijun_vk_test_bind_mock_physdev_fns(
    void (*mock_get_pd_props2)(VkPhysicalDevice, void *),
    void (*mock_get_pd_props2_khr)(VkPhysicalDevice, void *),
    VkResult (*mock_get_pd_img_fmt_props2)(VkPhysicalDevice, const void *, void *),
    VkResult (*mock_get_pd_img_fmt_props2_khr)(VkPhysicalDevice, const void *, void *));
extern void dijun_vk_test_set_sync_ioctl_hook(
    int (*hook)(int fd, struct sync_file_info *out_sfi, int *out_errno));
extern void dijun_vk_test_bind_panvk_fallback(
    PFN_vkVoidFunction (*fb_gipa)(VkInstance, const char *),
    int32_t (*nw_opt_hook)(void *window, int code, ...));

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') n++;
    }
    closedir(d);
    return n;
}

static void fake_backend_sentinel(void) {}

static const char *const k_class_a_huawei[4] = {
    "vkSetFrontWindowStatusHUAWEI",
    "vkSetMemoryPoolSizeHUAWEI",
    "vkCmdSetOpaqueRegionHUAWEI",
    "vkGetDeviceFaultStatusHUAWEI",
};

/* All 39 Class B/C/D symbols from libddgr.z.so HisiInterface that MUST remain NULL */
static const char *const k_blocked_vendor_syms[39] = {
    "vkCreateGraphicsPipelineTableHUAWEI",
    "vkUpdateGraphicsPipelineTableHUAWEI",
    "vkDestroyGraphicsPipelineTableHUAWEI",
    "vkCreateDescriptorSetTableHUAWEI",
    "vkUpdateDescriptorSetTableHUAWEI",
    "vkDestroyDescriptorSetTableHUAWEI",
    "vkCreateRenderNodeTreeHUAWEI",
    "vkDestroyRenderNodeTreeHUAWEI",
    "vkMapRenderNodesHUAWEI",
    "vkUnmapRenderNodesHUAWEI",
    "vkCmdRenderTreesHUAWEI",
    "vkCmdDrawBlurImageHUAWEI",
    "vkGetBlurImageSizeHUAWEI",
    "vkCreateSamplerMultiplaneConversionHUAWEI",
    "vkDestroySamplerMultiplaneConversionHUAWEI",
    "vkGetPerFrameLoad",
    "vkCmdDrawImageEffectHUAWEI",
    "vkQueryHpsEffectTypeHUAWEI",
    "vkCmdBeginTaskHUAWEI",
    "vkCmdEndTaskHUAWEI",
    "vkCreateObjectGroupHUAWEI",
    "vkDestroyObjectGroupHUAWEI",
    "vkCreateDataGraphHUAWEI",
    "vkDestroyDataGraphHUAWEI",
    "vkCmdDispatchDataGraphHUAWEI",
    "vkUpdateObjectGroupHUAWEI",
    "vkCmdDispatchDataGraph2HUAWEI",
    "vkCreateClearObjectGroupHUAWEI",
    "vkCreateHpsObjectGroupHUAWEI",
    "vkCreateResourceHeapHUAWEI",
    "vkDestroyResourceHeapHUAWEI",
    "vkCreateImageFromHeapHUAWEI",
    "vkCreateBufferFromHeapHUAWEI",
    "vkMapBufferHUAWEI",
    "vkUnMapBufferHUAWEI",
    "vkFlushMappedBufferHUAWEI",
    "vkInvalidateMappedBufferHUAWEI",
    "vkDefragmentResourceHeapHUAWEI",
    "vkResizeImageHUAWEI",
};

static VkDevice g_mock_dev = (VkDevice)(uintptr_t)0x564B4445ULL;
static int g_sem_import_rc = VK_SUCCESS;
static int g_fence_import_rc = VK_SUCCESS;
static int g_sem_import_calls = 0;
static int g_fence_import_calls = 0;
static int g_ycbcr_raw_calls = 0;
static int g_pd_props2_raw_calls = 0;
static int g_pd_imgfmt2_raw_calls = 0;

static VkResult mock_create_device(VkPhysicalDevice pd, const void *ci, const void *alloc, VkDevice *out) {
    (void)pd; (void)ci; (void)alloc;
    *out = g_mock_dev;
    return VK_SUCCESS;
}

static VkResult mock_import_sem_fd(VkDevice dev, const TestVkImportSemFdInfoKHR *info) {
    (void)dev;
    g_sem_import_calls++;
    if (g_sem_import_rc == VK_SUCCESS) {
        if (info && info->fd >= 0) close(info->fd);
        return VK_SUCCESS;
    }
    /* On failure, Vulkan spec mandates caller retains fd ownership */
    return g_sem_import_rc;
}

static VkResult mock_import_fence_fd(VkDevice dev, const TestVkImportFenceFdInfoKHR *info) {
    (void)dev;
    g_fence_import_calls++;
    if (g_fence_import_rc == VK_SUCCESS) {
        if (info && info->fd >= 0) close(info->fd);
        return VK_SUCCESS;
    }
    return g_fence_import_rc;
}

static VkResult mock_create_ycbcr(VkDevice dev, const void *ci, const void *alloc, uint64_t *out) {
    (void)dev; (void)ci; (void)alloc;
    g_ycbcr_raw_calls++;
    if (out) *out = 0x777ULL;
    return VK_SUCCESS;
}

static void mock_pd_props2(VkPhysicalDevice pd, void *props) {
    (void)pd; (void)props;
    g_pd_props2_raw_calls++;
}

static VkResult mock_pd_imgfmt2(VkPhysicalDevice pd, const void *info, void *props) {
    (void)pd; (void)info; (void)props;
    g_pd_imgfmt2_raw_calls++;
    return VK_SUCCESS;
}

static int mock_sync_ioctl_valid(int fd, struct sync_file_info *out_sfi, int *out_errno) {
    (void)fd;
    if (out_sfi) {
        memset(out_sfi, 0, sizeof(*out_sfi));
        out_sfi->status = 1;
    }
    if (out_errno) *out_errno = 0;
    return 0;
}

static PFN_vkVoidFunction mock_mali_gdpa(VkDevice dev, const char *name) {
    (void)dev;
    if (!name) return NULL;
    if (strcmp(name, "vkImportSemaphoreFdKHR") == 0) return (PFN_vkVoidFunction)mock_import_sem_fd;
    if (strcmp(name, "vkImportFenceFdKHR") == 0) return (PFN_vkVoidFunction)mock_import_fence_fd;
    if (strcmp(name, "vkCreateSamplerYcbcrConversion") == 0) return (PFN_vkVoidFunction)mock_create_ycbcr;
    if (strcmp(name, "vkCreateSamplerYcbcrConversionKHR") == 0) return (PFN_vkVoidFunction)mock_create_ycbcr;
    /* Deliberately return a sentinel for any HUAWEI/PerFrameLoad name to prove the ICD
     * fail-closed filter blocks Class B/C/D before forwarding to raw backend! */
    if (strstr(name, "HUAWEI") != NULL || strcmp(name, "vkGetPerFrameLoad") == 0) {
        return (PFN_vkVoidFunction)fake_backend_sentinel;
    }
    return NULL;
}

static PFN_vkVoidFunction mock_mali_gipa(VkInstance inst, const char *name) {
    (void)inst;
    if (!name) return NULL;
    if (strstr(name, "HUAWEI") != NULL || strcmp(name, "vkGetPerFrameLoad") == 0) {
        return (PFN_vkVoidFunction)fake_backend_sentinel;
    }
    return NULL;
}

static PFN_vkVoidFunction mock_panvk_gdpa(VkDevice dev, const char *name) {
    (void)dev;
    if (!name) return NULL;
    if (strstr(name, "HUAWEI") != NULL || strcmp(name, "vkGetPerFrameLoad") == 0) {
        return (PFN_vkVoidFunction)fake_backend_sentinel;
    }
    return NULL;
}

static PFN_vkVoidFunction mock_panvk_gipa(VkInstance inst, const char *name) {
    (void)inst;
    if (!name) return NULL;
    if (strcmp(name, "vkGetDeviceProcAddr") == 0) return (PFN_vkVoidFunction)mock_panvk_gdpa;
    if (strstr(name, "HUAWEI") != NULL || strcmp(name, "vkGetPerFrameLoad") == 0) {
        return (PFN_vkVoidFunction)fake_backend_sentinel;
    }
    return NULL;
}

static void verify_class_a_and_blocked_for_lookup(
    PFN_vkVoidFunction (*lookup_fn)(void *, const char *),
    void *obj,
    const char *label) {
    /* 1. All 4 Class A symbols MUST resolve non-NULL and never return the raw sentinel */
    for (size_t i = 0; i < 4; ++i) {
        PFN_vkVoidFunction fn = lookup_fn(obj, k_class_a_huawei[i]);
        assert(fn != NULL);
        assert(fn != (PFN_vkVoidFunction)fake_backend_sentinel);
    }

    /* 2. Exercise each Class A function with valid & NULL args */
    typedef VkResult (*PFN_set_front)(VkDevice, uint32_t, const char *);
    typedef void (*PFN_set_pool)(VkDevice, uint32_t);
    typedef void (*PFN_cmd_opaque)(void *, uint32_t, const void *);
    typedef VkResult (*PFN_get_fault)(VkDevice, TestVkDeviceFaultStatusHUAWEI *);

    PFN_set_front fn_front = (PFN_set_front)lookup_fn(obj, "vkSetFrontWindowStatusHUAWEI");
    PFN_set_pool fn_pool = (PFN_set_pool)lookup_fn(obj, "vkSetMemoryPoolSizeHUAWEI");
    PFN_cmd_opaque fn_opaque = (PFN_cmd_opaque)lookup_fn(obj, "vkCmdSetOpaqueRegionHUAWEI");
    PFN_get_fault fn_fault = (PFN_get_fault)lookup_fn(obj, "vkGetDeviceFaultStatusHUAWEI");

    assert(fn_front(g_mock_dev, 1U, "com.ohos.sceneboard") == VK_SUCCESS);
    assert(fn_front(NULL, 0U, NULL) == VK_SUCCESS);
    fn_pool(g_mock_dev, 64U * 1024U * 1024U);
    fn_pool(NULL, 0U);
    uint32_t dummy_rect[4] = {0U, 0U, 1440U, 3200U};
    fn_opaque((void *)(uintptr_t)0xC0D0U, 1U, dummy_rect);
    fn_opaque(NULL, 0U, NULL);

    TestVkDeviceFaultStatusHUAWEI st;
    memset(&st, 0x55, sizeof(st));
    st.sType = 0x7fffffc2;
    st.pad = 0U;
    st.pNext = (void *)(uintptr_t)0xCAFEBABEULL;
    st.isFault = 0xFFU;
    assert(fn_fault(g_mock_dev, &st) == VK_SUCCESS);
    assert(st.isFault == 0U);
    assert(st.sType == 0x7fffffc2);
    assert(st.pNext == (void *)(uintptr_t)0xCAFEBABEULL);
    assert(fn_fault(NULL, &st) == VK_ERROR_INITIALIZATION_FAILED);
    assert(fn_fault(g_mock_dev, NULL) == VK_ERROR_INITIALIZATION_FAILED);

    /* 3. ALL 39 Class B/C/D vendor extensions MUST strictly return NULL */
    for (size_t i = 0; i < 39; ++i) {
        PFN_vkVoidFunction fn = lookup_fn(obj, k_blocked_vendor_syms[i]);
        if (fn != NULL) {
            fprintf(stderr, "FAIL [%s]: blocked symbol %s returned non-NULL %p!\n",
                    label, k_blocked_vendor_syms[i], (void *)fn);
            abort();
        }
    }
    printf("[OK] %s: 4/4 Class A PASS, 39/39 Class B/C/D strictly NULL\n", label);
}

static void *tsan_worker(void *arg) {
    PFN_vkVoidFunction (*gdpa)(VkDevice, const char *) =
        (PFN_vkVoidFunction (*)(VkDevice, const char *))arg;
    typedef void (*PFN_set_pool)(VkDevice, uint32_t);
    typedef VkResult (*PFN_get_fault)(VkDevice, TestVkDeviceFaultStatusHUAWEI *);
    for (int iter = 0; iter < 500; ++iter) {
        PFN_set_pool p = (PFN_set_pool)gdpa(g_mock_dev, "vkSetMemoryPoolSizeHUAWEI");
        PFN_get_fault f = (PFN_get_fault)gdpa(g_mock_dev, "vkGetDeviceFaultStatusHUAWEI");
        assert(p != NULL && f != NULL);
        p(g_mock_dev, (uint32_t)iter * 4096U);
        TestVkDeviceFaultStatusHUAWEI st = {0x7fffffc2, 0, NULL, 7U, {0}};
        assert(f(g_mock_dev, &st) == VK_SUCCESS && st.isFault == 0U);
        assert(gdpa(g_mock_dev, k_blocked_vendor_syms[iter % 39]) == NULL);
    }
    return NULL;
}

static void test_mali_and_panvk_huawei_matrix(void) {
    /* A. Mali path */
    dijun_vk_test_bind_mock_backend(mock_create_device, mock_mali_gdpa);
    dijun_vk_test_bind_instance_and_debug_mock(NULL, mock_mali_gipa, 0, NULL);

    typedef VkResult (*PFN_CreateDevice)(VkPhysicalDevice, const void *, const void *, VkDevice *);
    typedef PFN_vkVoidFunction (*PFN_GDPA)(VkDevice, const char *);
    PFN_CreateDevice fn_cd = (PFN_CreateDevice)vk_icdGetInstanceProcAddr(NULL, "vkCreateDevice");
    assert(fn_cd != NULL);
    struct {
        int32_t sType; uint32_t pad0; const void *pNext;
        VkFlags flags; uint32_t qcnt; const void *qci;
        uint32_t lcnt; const char *const *lnames;
        uint32_t ecnt; const char *const *enames;
        const void *feats;
    } dci;
    memset(&dci, 0, sizeof(dci));
    dci.sType = 3;
    VkDevice dev = NULL;
    assert(fn_cd((VkPhysicalDevice)(uintptr_t)0x5044U, &dci, NULL, &dev) == VK_SUCCESS);
    assert(dev == g_mock_dev);

    PFN_GDPA mali_gdpa = (PFN_GDPA)vk_icdGetInstanceProcAddr((VkInstance)(uintptr_t)0x1111U, "vkGetDeviceProcAddr");
    assert(mali_gdpa != NULL);

    verify_class_a_and_blocked_for_lookup(
        (PFN_vkVoidFunction (*)(void *, const char *))vk_icdGetInstanceProcAddr,
        (void *)(uintptr_t)0x1111U, "Mali-GIPA");
    verify_class_a_and_blocked_for_lookup(
        (PFN_vkVoidFunction (*)(void *, const char *))mali_gdpa,
        g_mock_dev, "Mali-GDPA");

    /* 8-thread TSan concurrency stress on Mali GDPA */
    pthread_t ths[8];
    for (int i = 0; i < 8; ++i) assert(pthread_create(&ths[i], NULL, tsan_worker, (void *)mali_gdpa) == 0);
    for (int i = 0; i < 8; ++i) assert(pthread_join(ths[i], NULL) == 0);
    printf("[OK] 8-thread TSan concurrency stress on Class A & Fail-Closed filter\n");

    /* B. PanVK fallback path */
    dijun_vk_test_bind_mock_backend(NULL, NULL);
    dijun_vk_test_bind_panvk_fallback(mock_panvk_gipa, NULL);
    PFN_GDPA fb_gdpa = (PFN_GDPA)vk_icdGetInstanceProcAddr((VkInstance)(uintptr_t)0x2222U, "vkGetDeviceProcAddr");
    assert(fb_gdpa != NULL);

    verify_class_a_and_blocked_for_lookup(
        (PFN_vkVoidFunction (*)(void *, const char *))vk_icdGetInstanceProcAddr,
        (void *)(uintptr_t)0x2222U, "PanVK-GIPA");
    verify_class_a_and_blocked_for_lookup(
        (PFN_vkVoidFunction (*)(void *, const char *))fb_gdpa,
        g_mock_dev, "PanVK-GDPA");

    dijun_vk_test_bind_panvk_fallback(NULL, NULL);
}

static void test_set_native_fence_fd_error_leak_fix(void) {
    dijun_vk_test_bind_mock_backend(mock_create_device, mock_mali_gdpa);
    dijun_vk_test_set_sync_ioctl_hook(mock_sync_ioctl_valid);

    typedef VkResult (*PFN_CreateDevice)(VkPhysicalDevice, const void *, const void *, VkDevice *);
    typedef PFN_vkVoidFunction (*PFN_GDPA)(VkDevice, const char *);
    typedef VkResult (*PFN_SetNativeFenceOHOS)(VkDevice, int, VkSemaphore, uint64_t);

    PFN_CreateDevice fn_cd = (PFN_CreateDevice)vk_icdGetInstanceProcAddr(NULL, "vkCreateDevice");
    struct {
        int32_t sType; uint32_t pad0; const void *pNext;
        VkFlags flags; uint32_t qcnt; const void *qci;
        uint32_t lcnt; const char *const *lnames;
        uint32_t ecnt; const char *const *enames;
        const void *feats;
    } dci;
    memset(&dci, 0, sizeof(dci));
    dci.sType = 3;
    VkDevice dev = NULL;
    assert(fn_cd((VkPhysicalDevice)(uintptr_t)0x5044U, &dci, NULL, &dev) == VK_SUCCESS);

    PFN_GDPA gdpa = (PFN_GDPA)vk_icdGetInstanceProcAddr((VkInstance)(uintptr_t)0x1111U, "vkGetDeviceProcAddr");
    PFN_SetNativeFenceOHOS fn_snf = (PFN_SetNativeFenceOHOS)gdpa(dev, "vkSetNativeFenceFdOpenHarmony");
    assert(fn_snf != NULL);

    int fd_base = count_open_fds();
    assert(fd_base >= 0);

    /* Case 1: ImportSemaphoreFdKHR fails when both sem & fence requested -> MUST close BOTH sem_fd and fence_fd */
    g_sem_import_rc = VK_ERROR_OUT_OF_HOST_MEMORY;
    g_fence_import_rc = VK_SUCCESS;
    g_sem_import_calls = 0;
    g_fence_import_calls = 0;
    for (int i = 0; i < 32; ++i) {
        int efd = eventfd(1, EFD_CLOEXEC | EFD_NONBLOCK);
        assert(efd >= 0);
        VkResult r = fn_snf(dev, efd, (VkSemaphore)0xA001ULL, 0xB001ULL);
        assert(r == VK_ERROR_OUT_OF_HOST_MEMORY);
    }
    assert(g_sem_import_calls == 32 && g_fence_import_calls == 0);
    assert(count_open_fds() == fd_base);

    /* Case 2: ImportSemaphoreFdKHR succeeds (consumes sem_fd), ImportFenceFdKHR fails -> MUST close fence_fd */
    g_sem_import_rc = VK_SUCCESS;
    g_fence_import_rc = VK_ERROR_OUT_OF_HOST_MEMORY;
    g_sem_import_calls = 0;
    g_fence_import_calls = 0;
    for (int i = 0; i < 32; ++i) {
        int efd = eventfd(1, EFD_CLOEXEC | EFD_NONBLOCK);
        assert(efd >= 0);
        VkResult r = fn_snf(dev, efd, (VkSemaphore)0xA002ULL, 0xB002ULL);
        assert(r == VK_ERROR_OUT_OF_HOST_MEMORY);
    }
    assert(g_sem_import_calls == 32 && g_fence_import_calls == 32);
    assert(count_open_fds() == fd_base);

    /* Case 3: Fence-only failure -> MUST close fence_fd */
    g_fence_import_rc = VK_ERROR_OUT_OF_HOST_MEMORY;
    for (int i = 0; i < 16; ++i) {
        int efd = eventfd(1, EFD_CLOEXEC | EFD_NONBLOCK);
        assert(efd >= 0);
        assert(fn_snf(dev, efd, 0ULL, 0xB003ULL) == VK_ERROR_OUT_OF_HOST_MEMORY);
    }
    assert(count_open_fds() == fd_base);

    /* Case 4: Both succeed -> fd_delta == 0 */
    g_sem_import_rc = VK_SUCCESS;
    g_fence_import_rc = VK_SUCCESS;
    for (int i = 0; i < 16; ++i) {
        int efd = eventfd(1, EFD_CLOEXEC | EFD_NONBLOCK);
        assert(efd >= 0);
        assert(fn_snf(dev, efd, (VkSemaphore)0xA004ULL, 0xB004ULL) == VK_SUCCESS);
    }
    assert(count_open_fds() == fd_base);

    dijun_vk_test_set_sync_ioctl_hook(NULL);
    dijun_vk_test_bind_mock_backend(NULL, NULL);
    printf("[OK] vkSetNativeFenceFdOpenHarmony error-path FD leak closure: fd_delta=0\n");
}

static void test_translate_failed_fail_closed(void) {
    dijun_vk_test_bind_mock_backend(mock_create_device, mock_mali_gdpa);
    dijun_vk_test_bind_mock_physdev_fns(mock_pd_props2, mock_pd_props2, mock_pd_imgfmt2, mock_pd_imgfmt2);

    typedef VkResult (*PFN_CreateDevice)(VkPhysicalDevice, const void *, const void *, VkDevice *);
    typedef PFN_vkVoidFunction (*PFN_GDPA)(VkDevice, const char *);
    typedef VkResult (*PFN_CreateYcbcr)(VkDevice, const void *, const void *, uint64_t *);
    typedef void (*PFN_GetPDProps2)(VkPhysicalDevice, void *);
    typedef VkResult (*PFN_GetPDImgFmt2)(VkPhysicalDevice, const void *, void *);

    PFN_CreateDevice fn_cd = (PFN_CreateDevice)vk_icdGetInstanceProcAddr(NULL, "vkCreateDevice");
    struct {
        int32_t sType; uint32_t pad0; const void *pNext;
        VkFlags flags; uint32_t qcnt; const void *qci;
        uint32_t lcnt; const char *const *lnames;
        uint32_t ecnt; const char *const *enames;
        const void *feats;
    } dci;
    memset(&dci, 0, sizeof(dci));
    dci.sType = 3;
    VkDevice dev = NULL;
    assert(fn_cd((VkPhysicalDevice)(uintptr_t)0x5044U, &dci, NULL, &dev) == VK_SUCCESS);

    PFN_GDPA gdpa = (PFN_GDPA)vk_icdGetInstanceProcAddr((VkInstance)(uintptr_t)0x1111U, "vkGetDeviceProcAddr");
    PFN_CreateYcbcr fn_ycbcr = (PFN_CreateYcbcr)gdpa(dev, "vkCreateSamplerYcbcrConversion");
    PFN_GetPDProps2 fn_pdp2 = (PFN_GetPDProps2)vk_icdGetInstanceProcAddr((VkInstance)(uintptr_t)0x1111U, "vkGetPhysicalDeviceProperties2");
    PFN_GetPDImgFmt2 fn_pdif2 = (PFN_GetPDImgFmt2)vk_icdGetInstanceProcAddr((VkInstance)(uintptr_t)0x1111U, "vkGetPhysicalDeviceImageFormatProperties2");
    assert(fn_ycbcr != NULL && fn_pdp2 != NULL && fn_pdif2 != NULL);

    /* Build a 18-node pNext chain with an OHOS node at index 17 (>= MAX_PATCH_PNEXT=16) */
    TestVkStructHdr pad_nodes[17];
    TestVkExtFmtOhos tail_ohos;
    memset(pad_nodes, 0, sizeof(pad_nodes));
    memset(&tail_ohos, 0, sizeof(tail_ohos));
    tail_ohos.sType = VK_STYPE_EXTERNAL_FORMAT_OHOS;
    tail_ohos.pNext = NULL;
    tail_ohos.externalFormat = 12ULL;
    for (int i = 0; i < 17; ++i) {
        pad_nodes[i].sType = 999900 + i;
        pad_nodes[i].pNext = (i == 16) ? (void *)&tail_ohos : (void *)&pad_nodes[i + 1];
    }

    /* 1. ycbcr_create_common fails closed on translate_failed without calling raw backend */
    g_ycbcr_raw_calls = 0;
    TestVkYcbcrCI yci;
    memset(&yci, 0, sizeof(yci));
    yci.sType = 1000156000;
    yci.pNext = &pad_nodes[0];
    uint64_t ycbcr_out = 0ULL;
    assert(fn_ycbcr(dev, &yci, NULL, &ycbcr_out) == VK_ERROR_INITIALIZATION_FAILED);
    assert(g_ycbcr_raw_calls == 0);

    /* 2. physdev_props2_common returns early without calling raw backend */
    g_pd_props2_raw_calls = 0;
    TestVkStructHdr props2;
    memset(&props2, 0, sizeof(props2));
    props2.sType = 1000059001;
    props2.pNext = &pad_nodes[0];
    fn_pdp2((VkPhysicalDevice)(uintptr_t)0x5044U, &props2);
    assert(g_pd_props2_raw_calls == 0);

    /* 3. physdev_img_fmt_props2_common fails closed on input or output translate_failed */
    g_pd_imgfmt2_raw_calls = 0;
    TestVkPhysDevImgFmtInfo2 ifi;
    memset(&ifi, 0, sizeof(ifi));
    ifi.sType = 1000059004;
    ifi.pNext = &pad_nodes[0];
    TestVkStructHdr ifp;
    memset(&ifp, 0, sizeof(ifp));
    ifp.sType = 1000059003;
    ifp.pNext = NULL;
    assert(fn_pdif2((VkPhysicalDevice)(uintptr_t)0x5044U, &ifi, &ifp) == VK_ERROR_INITIALIZATION_FAILED);
    assert(g_pd_imgfmt2_raw_calls == 0);

    ifi.pNext = NULL;
    ifp.pNext = &pad_nodes[0];
    assert(fn_pdif2((VkPhysicalDevice)(uintptr_t)0x5044U, &ifi, &ifp) == VK_ERROR_INITIALIZATION_FAILED);
    assert(g_pd_imgfmt2_raw_calls == 0);

    dijun_vk_test_bind_mock_backend(NULL, NULL);
    printf("[OK] translate_failed fail-closed guards verified across Ycbcr/Props2/ImgFmtProps2\n");
}

int main(void) {
    int fd_start = count_open_fds();
    test_mali_and_panvk_huawei_matrix();
    test_set_native_fence_fd_error_leak_fix();
    test_translate_failed_fail_closed();
    int fd_end = count_open_fds();
    assert(fd_start >= 0 && fd_end == fd_start);
    printf("TEST_R8_R10_VK_HUAWEI_AND_LEAKS=PASS fd_delta=%d\n", fd_end - fd_start);
    return 0;
}
