/* SPDX-License-Identifier: Apache-2.0
 * R8-r9 Lane C regression suite: wrapped_GetMemoryNativeBufferOHOS ownership,
 * reference ordering (nb_ref strictly before AHardwareBuffer_release/nb_unref),
 * AHB wrapper & dup dmabuf fd release, NULL oh_nb / NULL ahb fail-closed handling,
 * nb_ref failure / missing ops->nb_ref fail-closed handling, and 4-thread TSan.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_ohos_wsi_bridge.h"

#include <assert.h>
#include <dirent.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef int32_t VkResult;
typedef void *(*pfn_vk_void)(void);

#define TEST_VK_SUCCESS                      0
#define TEST_VK_ERROR_OUT_OF_HOST_MEMORY    (-1)
#define TEST_VK_ERROR_INITIALIZATION_FAILED (-3)
#define TEST_VK_ERROR_INVALID_EXT_HANDLE    (-1000072003)

#define TEST_STYPE_DEVICE_CREATE_INFO        3
#define TEST_STYPE_MEM_GET_NB_OHOS           1000452004
#define TEST_STYPE_MEM_GET_AHB_ANDROID       1000129004

typedef struct vk_device_create_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint32_t flags;
    uint32_t queueCreateInfoCount;
    const void *pQueueCreateInfos;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
    const void *pEnabledFeatures;
} test_vk_dci_t;

typedef struct vk_mem_get_nb_node {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint64_t memory;
} test_vk_mem_get_info_t;

extern pfn_vk_void vk_icdGetInstanceProcAddr(void *instance, const char *pName);
extern void dijun_vk_test_bind_mock_backend(
    VkResult (*mock_create_dev)(void *, const void *, const void *, void **),
    pfn_vk_void (*mock_gdpa)(void *, const char *));

static int g_checks = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); \
        abort(); \
    } \
    g_checks++; \
} while (0)

static int count_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        if (atoi(e->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

typedef struct fake_nb {
    atomic_int refs;
    atomic_int min_refs;
    atomic_int ref_calls;
    atomic_int unref_calls;
    atomic_int ref_before_unref_ok;
    atomic_int fail_next_ref;
    dijun_ohos_buffer_handle_t bh;
} fake_nb_t;

static int32_t spy_nb_ref(void *obj) {
    fake_nb_t *nb = (fake_nb_t *)obj;
    if (!nb) return -1;
    if (atomic_load_explicit(&nb->fail_next_ref, memory_order_acquire)) {
        atomic_fetch_add_explicit(&nb->ref_calls, 1, memory_order_relaxed);
        return -1;
    }
    int prev = atomic_fetch_add_explicit(&nb->refs, 1, memory_order_acq_rel);
    atomic_fetch_add_explicit(&nb->ref_calls, 1, memory_order_relaxed);
    if (prev == 0) {
        atomic_store_explicit(&nb->ref_before_unref_ok, 0, memory_order_release);
    }
    return 0;
}

static int32_t spy_nb_unref(void *obj) {
    fake_nb_t *nb = (fake_nb_t *)obj;
    if (!nb) return -1;
    int prev = atomic_fetch_sub_explicit(&nb->refs, 1, memory_order_acq_rel);
    int cur = prev - 1;
    atomic_fetch_add_explicit(&nb->unref_calls, 1, memory_order_relaxed);
    int old_min = atomic_load_explicit(&nb->min_refs, memory_order_relaxed);
    while (cur < old_min &&
           !atomic_compare_exchange_weak_explicit(&nb->min_refs, &old_min, cur,
                                                  memory_order_acq_rel, memory_order_relaxed)) {
    }
    return 0;
}

static dijun_ohos_buffer_handle_t *spy_nb_get_bh(void *obj) {
    fake_nb_t *nb = (fake_nb_t *)obj;
    return nb ? &nb->bh : NULL;
}

static int g_dev_sentinel = 1;
static int g_dev_no_fn_sentinel = 2;
static atomic_int g_drv_rc = TEST_VK_SUCCESS;
static atomic_int g_drv_calls = 0;
static atomic_int g_drv_last_stype = 0;
static atomic_uint_fast64_t g_drv_last_mem = 0;
static _Atomic(void *) g_drv_return_ahb = NULL;
static atomic_int g_drv_mode_per_mem = 0;

static VkResult mock_get_mem_ahb(void *dev, const test_vk_mem_get_info_t *info, void **out_ahb) {
    (void)dev;
    atomic_fetch_add_explicit(&g_drv_calls, 1, memory_order_relaxed);
    if (info) {
        atomic_store_explicit(&g_drv_last_stype, info->sType, memory_order_release);
        atomic_store_explicit(&g_drv_last_mem, info->memory, memory_order_release);
    }
    if (atomic_load_explicit(&g_drv_mode_per_mem, memory_order_acquire) && info) {
        *out_ahb = (void *)(uintptr_t)info->memory;
        return TEST_VK_SUCCESS;
    }
    VkResult rc = atomic_load_explicit(&g_drv_rc, memory_order_acquire);
    if (rc == TEST_VK_SUCCESS) {
        *out_ahb = atomic_load_explicit(&g_drv_return_ahb, memory_order_acquire);
    }
    return rc;
}

static void mock_destroy_dev(void *dev, const void *alloc) {
    (void)dev;
    (void)alloc;
}

static VkResult mock_create_dev(void *pd, const test_vk_dci_t *ci, const void *alloc, void **out_dev) {
    (void)ci;
    (void)alloc;
    *out_dev = (pd == (void *)(uintptr_t)0x2222ULL) ? (void *)&g_dev_no_fn_sentinel : (void *)&g_dev_sentinel;
    return TEST_VK_SUCCESS;
}

static pfn_vk_void mock_gdpa(void *dev, const char *name) {
    if (!name) return NULL;
    if (strcmp(name, "vkDestroyDevice") == 0) return (pfn_vk_void)mock_destroy_dev;
    if (strcmp(name, "vkGetMemoryAndroidHardwareBufferANDROID") == 0) {
        if (dev == (void *)&g_dev_no_fn_sentinel) return NULL;
        return (pfn_vk_void)mock_get_mem_ahb;
    }
    return NULL;
}

typedef VkResult (*pfn_get_mem_nb)(void *, const test_vk_mem_get_info_t *, void **);

static void init_fake_nb(fake_nb_t *nb, int base_fd) {
    memset(nb, 0, sizeof(*nb));
    atomic_store(&nb->refs, 1); /* caller's initial ref */
    atomic_store(&nb->min_refs, 1);
    atomic_store(&nb->ref_before_unref_ok, 1);
    nb->bh.fd = base_fd;
    nb->bh.width = 64;
    nb->bh.stride = 256;
    nb->bh.height = 64;
    nb->bh.size = 64 * 256;
    nb->bh.format = DIJUN_OHOS_FMT_RGBA_8888;
    nb->bh.usage = DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_MEM_DMA;
}

typedef struct tsan_ctx {
    void *dev;
    pfn_get_mem_nb fn_get;
    int base_fd;
} tsan_ctx_t;

static void *tsan_worker(void *arg) {
    tsan_ctx_t *tc = (tsan_ctx_t *)arg;
    for (int i = 0; i < 200; ++i) {
        fake_nb_t nb;
        init_fake_nb(&nb, tc->base_fd);
        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(&nb, &nb.bh);
        assert(ahb != NULL);
        /* Reset to simulate VkDeviceMemory dropping its own ref, leaving only the returned ref (refs==1).
         * nb.refs is 2 (caller 1 + ahb 1); drop caller ref? Keep ahb owning 1 ref: nb.refs=1. */
        atomic_store(&nb.refs, 1);
        atomic_store(&nb.min_refs, 1);
        test_vk_mem_get_info_t info = {
            TEST_STYPE_MEM_GET_NB_OHOS, 0, NULL, (uint64_t)(uintptr_t)ahb
        };
        void *out_nb = NULL;
        VkResult rc = tc->fn_get(tc->dev, &info, &out_nb);
        assert(rc == TEST_VK_SUCCESS);
        assert(out_nb == (void *)&nb);
        assert(atomic_load(&nb.refs) == 1);
        assert(atomic_load(&nb.min_refs) >= 1);
        assert(atomic_load(&nb.ref_before_unref_ok) == 1);
    }
    return NULL;
}

int main(void) {
    const int fd0 = count_fds();
    assert(fd0 >= 0);

    int base_fd = memfd_create("vk_mem_nb_test", MFD_CLOEXEC);
    assert(base_fd >= 0);
    assert(ftruncate(base_fd, 64 * 256) == 0);
    const int fd_after_base = count_fds();

    dijun_ohos_surface_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.nb_ref = spy_nb_ref;
    ops.nb_unref = spy_nb_unref;
    ops.nb_get_buffer_handle = spy_nb_get_bh;
    dijun_ohos_wsi_set_ops(&ops);

    void (*ahb_acq)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_acquire");
    void (*ahb_rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_release");
    CHECK(ahb_acq != NULL && ahb_rel != NULL, "lookup AHardwareBuffer_acquire/release");

    dijun_vk_test_bind_mock_backend(
        (VkResult (*)(void *, const void *, const void *, void **))(void *)mock_create_dev,
        mock_gdpa);
    typedef VkResult (*pfn_cd)(void *, const test_vk_dci_t *, const void *, void **);
    typedef pfn_vk_void (*pfn_gdpa)(void *, const char *);
    typedef void (*pfn_dd)(void *, const void *);

    pfn_cd fn_cd = (pfn_cd)(void *)vk_icdGetInstanceProcAddr(NULL, "vkCreateDevice");
    pfn_gdpa fn_gdpa = (pfn_gdpa)(void *)vk_icdGetInstanceProcAddr(NULL, "vkGetDeviceProcAddr");
    CHECK(fn_cd && fn_gdpa, "resolve vkCreateDevice & vkGetDeviceProcAddr");

    test_vk_dci_t dci = { TEST_STYPE_DEVICE_CREATE_INFO, 0, NULL, 0, 0, NULL, 0, NULL, 0, NULL, NULL };
    void *dev = NULL;
    void *dev_nofn = NULL;
    CHECK(fn_cd((void *)(uintptr_t)0x1111ULL, &dci, NULL, &dev) == TEST_VK_SUCCESS && dev != NULL, "create dev");
    CHECK(fn_cd((void *)(uintptr_t)0x2222ULL, &dci, NULL, &dev_nofn) == TEST_VK_SUCCESS && dev_nofn != NULL, "create dev_nofn");

    pfn_get_mem_nb fn_get = (pfn_get_mem_nb)(void *)fn_gdpa(dev, "vkGetMemoryNativeBufferOHOS");
    pfn_get_mem_nb fn_get_gipa = (pfn_get_mem_nb)(void *)vk_icdGetInstanceProcAddr(NULL, "vkGetMemoryNativeBufferOHOS");
    pfn_dd fn_dd = (pfn_dd)(void *)fn_gdpa(dev, "vkDestroyDevice");
    CHECK(fn_get != NULL && fn_get == fn_get_gipa, "GDPA and GIPA return identical wrapped_GetMemoryNativeBufferOHOS");

    /* T1: refs==1 AHB with oh_nb; nb_ref MUST run strictly before ahb_rel/nb_unref, zero fd leak */
    {
        fake_nb_t nb;
        init_fake_nb(&nb, base_fd);
        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(&nb, &nb.bh);
        CHECK(ahb != NULL, "T1 wrap ahb");
        CHECK(count_fds() == fd_after_base + 1, "T1 wrap duped dmabuf fd");
        CHECK(atomic_load(&nb.refs) == 2 && atomic_load(&nb.ref_calls) == 1, "T1 wrap took 1 nb ref");
        /* Simulate ahb being the sole remaining owner of nb (refs=1) */
        CHECK(spy_nb_unref(&nb) == 0 && atomic_load(&nb.refs) == 1, "T1 drop creator ref");
        atomic_store(&nb.min_refs, 1);
        atomic_store(&nb.ref_calls, 0);
        atomic_store(&nb.unref_calls, 0);
        atomic_store(&nb.ref_before_unref_ok, 1);

        atomic_store(&g_drv_rc, TEST_VK_SUCCESS);
        atomic_store(&g_drv_return_ahb, ahb);
        test_vk_mem_get_info_t info = { TEST_STYPE_MEM_GET_NB_OHOS, 0, NULL, 0xCAFEBABEULL };
        void *out_nb = (void *)(uintptr_t)0xDEADBEEFULL;
        VkResult rc = fn_get(dev, &info, &out_nb);
        CHECK(rc == TEST_VK_SUCCESS && out_nb == (void *)&nb, "T1 returns VK_SUCCESS and oh_nb");
        CHECK(info.sType == TEST_STYPE_MEM_GET_NB_OHOS, "T1 caller info.sType untouched");
        CHECK(atomic_load(&g_drv_last_stype) == TEST_STYPE_MEM_GET_AHB_ANDROID, "T1 driver saw ANDROID sType");
        CHECK(atomic_load(&g_drv_last_mem) == 0xCAFEBABEULL, "T1 driver saw memory handle");
        CHECK(atomic_load(&nb.ref_calls) == 1 && atomic_load(&nb.unref_calls) == 1, "T1 1 nb_ref + 1 nb_unref");
        CHECK(atomic_load(&nb.refs) == 1 && atomic_load(&nb.min_refs) == 1 &&
              atomic_load(&nb.ref_before_unref_ok) == 1, "T1 nb_ref strictly before nb_unref (no 0-ref UAF window)");
        CHECK(count_fds() == fd_after_base, "T1 AHB wrapper and dup fd released");
    }

    /* T2: refs==2 AHB (driver retains 1 ref); wrapper stays alive until second release */
    {
        fake_nb_t nb;
        init_fake_nb(&nb, base_fd);
        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(&nb, &nb.bh);
        CHECK(ahb != NULL, "T2 wrap ahb");
        ahb_acq(ahb); /* refs = 2 (driver + returned ref) */
        atomic_store(&nb.ref_calls, 0);
        atomic_store(&nb.unref_calls, 0);

        atomic_store(&g_drv_rc, TEST_VK_SUCCESS);
        atomic_store(&g_drv_return_ahb, ahb);
        test_vk_mem_get_info_t info = { TEST_STYPE_MEM_GET_NB_OHOS, 0, NULL, 0x1234ULL };
        void *out_nb = NULL;
        CHECK(fn_get(dev, &info, &out_nb) == TEST_VK_SUCCESS && out_nb == (void *)&nb, "T2 returns oh_nb");
        CHECK(atomic_load(&nb.ref_calls) == 1 && atomic_load(&nb.unref_calls) == 0, "T2 nb_ref+1, driver ahb still alive");
        CHECK(atomic_load(&nb.refs) == 3, "T2 nb refs=3 (creator + driver ahb + caller)");
        CHECK(count_fds() == fd_after_base + 1, "T2 dup fd still held by driver ahb");

        ahb_rel(ahb); /* driver frees VkDeviceMemory */
        CHECK(atomic_load(&nb.unref_calls) == 1 && atomic_load(&nb.refs) == 2, "T2 driver release drops ahb ref");
        CHECK(count_fds() == fd_after_base, "T2 dup fd closed after driver release");
    }

    /* T3: ahb->oh_nb == NULL (e.g. /dev/dma_heap fallback) -> fail-closed & release ahb */
    {
        dijun_ohos_buffer_handle_t raw_bh;
        memset(&raw_bh, 0, sizeof(raw_bh));
        raw_bh.fd = base_fd;
        raw_bh.width = 64;
        raw_bh.stride = 256;
        raw_bh.height = 64;
        raw_bh.size = 64 * 256;
        raw_bh.format = DIJUN_OHOS_FMT_RGBA_8888;
        raw_bh.usage = DIJUN_HBM_USE_HW_RENDER;
        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(NULL, &raw_bh);
        CHECK(ahb != NULL && count_fds() == fd_after_base + 1, "T3 wrap NULL oh_nb");

        atomic_store(&g_drv_rc, TEST_VK_SUCCESS);
        atomic_store(&g_drv_return_ahb, ahb);
        test_vk_mem_get_info_t info = { TEST_STYPE_MEM_GET_NB_OHOS, 0, NULL, 0x3333ULL };
        void *out_nb = (void *)(uintptr_t)0xDEADBEEFULL;
        CHECK(fn_get(dev, &info, &out_nb) == TEST_VK_ERROR_INVALID_EXT_HANDLE, "T3 NULL oh_nb returns INVALID_EXT_HANDLE");
        CHECK(out_nb == NULL, "T3 NULL oh_nb clears *out_nb");
        CHECK(count_fds() == fd_after_base, "T3 NULL oh_nb releases ahb and dup fd");
    }

    /* T4: rc == VK_SUCCESS && ahb == NULL -> fail-closed and clears *out_nb */
    {
        atomic_store(&g_drv_rc, TEST_VK_SUCCESS);
        atomic_store(&g_drv_return_ahb, NULL);
        test_vk_mem_get_info_t info = { TEST_STYPE_MEM_GET_NB_OHOS, 0, NULL, 0x4444ULL };
        void *out_nb = (void *)(uintptr_t)0xDEADBEEFULL;
        CHECK(fn_get(dev, &info, &out_nb) == TEST_VK_ERROR_INVALID_EXT_HANDLE && out_nb == NULL,
              "T4 VK_SUCCESS + NULL ahb fails closed");
    }

    /* T5: driver error -> propagated without clobbering *out_nb */
    {
        atomic_store(&g_drv_rc, TEST_VK_ERROR_OUT_OF_HOST_MEMORY);
        atomic_store(&g_drv_return_ahb, NULL);
        test_vk_mem_get_info_t info = { TEST_STYPE_MEM_GET_NB_OHOS, 0, NULL, 0x5555ULL };
        void *sentinel = (void *)(uintptr_t)0x11223344ULL;
        void *out_nb = sentinel;
        CHECK(fn_get(dev, &info, &out_nb) == TEST_VK_ERROR_OUT_OF_HOST_MEMORY && out_nb == sentinel,
              "T5 driver error propagated cleanly");
    }

    /* T6: ops->nb_ref returns non-zero -> fail-closed OUT_OF_HOST_MEMORY & releases ahb */
    {
        fake_nb_t nb;
        init_fake_nb(&nb, base_fd);
        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(&nb, &nb.bh);
        CHECK(ahb != NULL && atomic_load(&nb.refs) == 2, "T6 wrap ahb");
        atomic_store(&nb.fail_next_ref, 1);
        atomic_store(&nb.unref_calls, 0);

        atomic_store(&g_drv_rc, TEST_VK_SUCCESS);
        atomic_store(&g_drv_return_ahb, ahb);
        test_vk_mem_get_info_t info = { TEST_STYPE_MEM_GET_NB_OHOS, 0, NULL, 0x6666ULL };
        void *out_nb = (void *)(uintptr_t)0xDEADBEEFULL;
        CHECK(fn_get(dev, &info, &out_nb) == TEST_VK_ERROR_OUT_OF_HOST_MEMORY && out_nb == NULL,
              "T6 nb_ref failure returns OUT_OF_HOST_MEMORY and clears *out_nb");
        CHECK(atomic_load(&nb.unref_calls) == 1 && atomic_load(&nb.refs) == 1, "T6 ahb released once");
        CHECK(count_fds() == fd_after_base, "T6 dup fd closed");
    }

    /* T7: ops->nb_ref == NULL (both nb_unref!=NULL and nb_unref==NULL) -> fail-closed & releases ahb */
    for (int with_unref = 0; with_unref <= 1; ++with_unref) {
        dijun_ohos_wsi_set_ops(&ops);
        fake_nb_t nb;
        init_fake_nb(&nb, base_fd);
        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(&nb, &nb.bh);
        CHECK(ahb != NULL, "T7 wrap ahb");
        atomic_store(&nb.unref_calls, 0);

        dijun_ohos_surface_ops_t partial;
        memset(&partial, 0, sizeof(partial));
        partial.nb_ref = NULL;
        partial.nb_unref = with_unref ? spy_nb_unref : NULL;
        partial.nb_get_buffer_handle = spy_nb_get_bh;
        dijun_ohos_wsi_set_ops(&partial);

        atomic_store(&g_drv_rc, TEST_VK_SUCCESS);
        atomic_store(&g_drv_return_ahb, ahb);
        test_vk_mem_get_info_t info = { TEST_STYPE_MEM_GET_NB_OHOS, 0, NULL, 0x7777ULL };
        void *out_nb = (void *)(uintptr_t)0xDEADBEEFULL;
        CHECK(fn_get(dev, &info, &out_nb) == TEST_VK_ERROR_INITIALIZATION_FAILED && out_nb == NULL,
              "T7 missing nb_ref fails closed");
        CHECK(atomic_load(&nb.unref_calls) == (with_unref ? 1 : 0), "T7 unref matches ops");
        CHECK(count_fds() == fd_after_base, "T7 dup fd closed");
    }
    dijun_ohos_wsi_set_ops(&ops);

    /* T8: invalid arguments / missing driver proc */
    {
        test_vk_mem_get_info_t info = { TEST_STYPE_MEM_GET_NB_OHOS, 0, NULL, 0x8888ULL };
        void *out_nb = NULL;
        CHECK(fn_get(dev, NULL, &out_nb) == TEST_VK_ERROR_INITIALIZATION_FAILED, "T8 NULL info");
        CHECK(fn_get(dev, &info, NULL) == TEST_VK_ERROR_INITIALIZATION_FAILED, "T8 NULL out_nb");
        CHECK(fn_get(NULL, &info, &out_nb) == TEST_VK_ERROR_INITIALIZATION_FAILED, "T8 NULL dev");
        CHECK(fn_get(dev_nofn, &info, &out_nb) == TEST_VK_ERROR_INITIALIZATION_FAILED,
              "T8 dev without GetMemAHBANDROID");
    }

    /* T9: 4-thread TSan concurrency */
    {
        atomic_store(&g_drv_mode_per_mem, 1);
        tsan_ctx_t tc = { dev, fn_get, base_fd };
        pthread_t ths[4];
        for (int i = 0; i < 4; ++i) assert(pthread_create(&ths[i], NULL, tsan_worker, &tc) == 0);
        for (int i = 0; i < 4; ++i) assert(pthread_join(ths[i], NULL) == 0);
        atomic_store(&g_drv_mode_per_mem, 0);
        CHECK(count_fds() == fd_after_base, "T9 zero fd leak after 4T x 200 concurrent calls");
    }

    fn_dd(dev, NULL);
    fn_dd(dev_nofn, NULL);
    {
        test_vk_mem_get_info_t info = { TEST_STYPE_MEM_GET_NB_OHOS, 0, NULL, 0x9999ULL };
        void *out_nb = NULL;
        CHECK(fn_get((void *)(uintptr_t)0x9999ULL, &info, &out_nb) == TEST_VK_ERROR_INITIALIZATION_FAILED,
              "T8b unknown dev rejected when no active VkDevice remains");
    }
    dijun_vk_test_bind_mock_backend(NULL, NULL);
    dijun_ohos_wsi_set_ops(NULL);
    close(base_fd);

    const int fd1 = count_fds();
    CHECK(fd1 == fd0, "overall fd_delta == 0");
    printf("TEST_R8_R9_LANE_C_VK_MEM_NB=PASS (checks=%d 4T=800 fd_delta=%d)\n", g_checks, fd1 - fd0);
    return 0;
}
