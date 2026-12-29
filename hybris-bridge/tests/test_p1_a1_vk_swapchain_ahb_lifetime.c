/* SPDX-License-Identifier: Apache-2.0
 *
 * P1-A1 anti-regression suite (Normal / ASan+UBSan+LSan / TSan):
 *   Weather App 16x16 odd/even flicker root-cause closure:
 *   Mali OS4 libGLES_mali.so (Avalon r49p1) keys dev->crc_cache (Transaction
 *   Elimination 16x16 CRC buffer) on (PLANE_FDS dmabuf_fd, plane_offset).
 *   wrapped_CreateImage MUST retain the wrapped VkNativeBufferOHOS AHB (and
 *   its dup'd dmabuf_fd) until AFTER d.DestroyImage (or d.DestroyDevice)
 *   completes so distinct swapchain VkImages never collide on a recycled fd.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_ohos_wsi_bridge.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef int32_t VkResult;
typedef uint64_t VkImage;
typedef void *(*pfn_vk_void)(void);

#define TEST_VK_SUCCESS                      0
#define TEST_VK_ERROR_OUT_OF_HOST_MEMORY    (-1)
#define TEST_STYPE_DEVICE_CREATE_INFO        3
#define TEST_STYPE_IMAGE_CREATE_INFO        14
#define TEST_STYPE_NATIVE_BUFFER_OHOS       1000453001
#define TEST_STYPE_NATIVE_BUFFER_ANDROID    1000010000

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

typedef struct vk_image_create_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint32_t flags;
    int32_t imageType;
    int32_t format;
    uint32_t extent_w;
    uint32_t extent_h;
    uint32_t extent_d;
    uint32_t mipLevels;
    uint32_t arrayLayers;
    int32_t samples;
    int32_t tiling;
    uint32_t usage;
    int32_t sharingMode;
    uint32_t queueFamilyIndexCount;
    const uint32_t *pQueueFamilyIndices;
    int32_t initialLayout;
    uint32_t pad1;
} test_vk_img_ci_t;

typedef struct {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    const dijun_ohos_buffer_handle_t *handle;
} test_vk_nb_ohos_t;

typedef struct {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    const bionic_native_handle_t *handle;
    int32_t stride;
    int32_t format;
    int32_t usage;
    uint32_t pad1;
    uint64_t consumer;
    uint64_t producer;
    uint64_t usage3;
    const bionic_AHardwareBuffer_t *ahb;
} test_vk_nb_android_t;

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

static int count_open_fds(void) {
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

static int is_fd_open(int fd) {
    return (fd >= 0 && fcntl(fd, F_GETFD) != -1) ? 1 : 0;
}

typedef struct {
    VkImage img;
    void   *dev;
    int     dmabuf_fd;
    int     live;
} mock_img_rec_t;

static pthread_mutex_t g_drv_mu = PTHREAD_MUTEX_INITIALIZER;
static mock_img_rec_t  g_drv_recs[4096];
static size_t          g_drv_rec_cnt = 0U;
static uint64_t        g_next_img_handle = 0x10000ULL;
static atomic_int      g_fail_next_create = 0;
static atomic_int      g_destroy_saw_open_fd = 0;
static atomic_int      g_destroy_saw_closed_fd = 0;
static atomic_int      g_destroy_dev_saw_all_open = 1;
static atomic_int      g_crc_cache_collisions = 0;
static int             g_dev_slots[16];
static atomic_int      g_dev_alloc_idx = 0;

/* P0-1 ABA handle-reuse test hooks */
static uint64_t        g_force_next_img_handle = 0ULL;
static void (*g_aba_post_free_cb)(void *dev, VkImage freed_img, void *ctx) = NULL;
static void           *g_aba_post_free_ctx = NULL;
static int             g_recycle_pool_mode = 0;
static VkImage         g_recycle_stack[32];
static size_t          g_recycle_top = 0U;

static void drv_reset_records(void) {
    pthread_mutex_lock(&g_drv_mu);
    memset(g_drv_recs, 0, sizeof(g_drv_recs));
    g_drv_rec_cnt = 0U;
    g_force_next_img_handle = 0ULL;
    g_aba_post_free_cb = NULL;
    g_aba_post_free_ctx = NULL;
    g_recycle_pool_mode = 0;
    g_recycle_top = 0U;
    pthread_mutex_unlock(&g_drv_mu);
    atomic_store(&g_destroy_saw_open_fd, 0);
    atomic_store(&g_destroy_saw_closed_fd, 0);
    atomic_store(&g_destroy_dev_saw_all_open, 1);
    atomic_store(&g_crc_cache_collisions, 0);
}

static int drv_lookup_fd_for_img(void *dev, VkImage img) {
    int fd = -1;
    pthread_mutex_lock(&g_drv_mu);
    for (size_t i = g_drv_rec_cnt; i > 0; --i) {
        if (g_drv_recs[i - 1].live && g_drv_recs[i - 1].dev == dev &&
            g_drv_recs[i - 1].img == img) {
            fd = g_drv_recs[i - 1].dmabuf_fd;
            break;
        }
    }
    pthread_mutex_unlock(&g_drv_mu);
    return fd;
}

static VkResult mock_create_image(void *dev, const void *ci_raw,
                                  const void *alloc, VkImage *out_img) {
    const test_vk_img_ci_t *ci = (const test_vk_img_ci_t *)ci_raw;
    (void)alloc;
    if (!ci || !out_img) return TEST_VK_ERROR_OUT_OF_HOST_MEMORY;
    const test_vk_nb_android_t *nb = NULL;
    const test_vk_nb_android_t *p = (const test_vk_nb_android_t *)ci->pNext;
    while (p) {
        if (p->sType == TEST_STYPE_NATIVE_BUFFER_ANDROID) {
            nb = p;
            break;
        }
        p = (const test_vk_nb_android_t *)p->pNext;
    }
    if (!nb || !nb->handle || !nb->ahb) return TEST_VK_ERROR_OUT_OF_HOST_MEMORY;
    int dmabuf_fd = nb->handle->data[0];
    if (!is_fd_open(dmabuf_fd)) return TEST_VK_ERROR_OUT_OF_HOST_MEMORY;

    if (atomic_exchange(&g_fail_next_create, 0) != 0) {
        return TEST_VK_ERROR_OUT_OF_HOST_MEMORY;
    }

    pthread_mutex_lock(&g_drv_mu);
    /* Mirror Mali dev->crc_cache check: colliding on (dev, dmabuf_fd) across two live VkImages
     * is the EXACT Weather 16x16 odd/even flicker bug! */
    for (size_t i = 0; i < g_drv_rec_cnt; ++i) {
        if (g_drv_recs[i].live && g_drv_recs[i].dev == dev &&
            g_drv_recs[i].dmabuf_fd == dmabuf_fd) {
            atomic_fetch_add(&g_crc_cache_collisions, 1);
        }
    }
    VkImage h = 0ULL;
    if (g_force_next_img_handle != 0ULL) {
        h = g_force_next_img_handle;
        g_force_next_img_handle = 0ULL;
    } else if (g_recycle_pool_mode && g_recycle_top > 0U) {
        h = g_recycle_stack[--g_recycle_top];
    } else {
        h = ++g_next_img_handle;
    }
    size_t slot = g_drv_rec_cnt;
    for (size_t i = 0; i < g_drv_rec_cnt; ++i) {
        if (!g_drv_recs[i].live) {
            slot = i;
            break;
        }
    }
    if (slot < (sizeof(g_drv_recs) / sizeof(g_drv_recs[0]))) {
        g_drv_recs[slot].dev = dev;
        g_drv_recs[slot].img = h;
        g_drv_recs[slot].dmabuf_fd = dmabuf_fd;
        g_drv_recs[slot].live = 1;
        if (slot == g_drv_rec_cnt) g_drv_rec_cnt++;
    }
    pthread_mutex_unlock(&g_drv_mu);
    *out_img = h;
    return TEST_VK_SUCCESS;
}

static void mock_destroy_image(void *dev, VkImage img, const void *alloc) {
    (void)alloc;
    void (*post_cb)(void *, VkImage, void *) = NULL;
    void *post_ctx = NULL;
    pthread_mutex_lock(&g_drv_mu);
    for (size_t i = 0; i < g_drv_rec_cnt; ++i) {
        if (g_drv_recs[i].live && g_drv_recs[i].dev == dev && g_drv_recs[i].img == img) {
            /* Mali 0xb4e75c evicts (dmabuf_fd, 0) from dev->crc_cache inside DestroyImage:
             * the dup'd dmabuf_fd MUST still be open here! */
            if (is_fd_open(g_drv_recs[i].dmabuf_fd)) {
                atomic_fetch_add(&g_destroy_saw_open_fd, 1);
            } else {
                atomic_fetch_add(&g_destroy_saw_closed_fd, 1);
            }
            g_drv_recs[i].live = 0;
            if (g_recycle_pool_mode &&
                g_recycle_top < (sizeof(g_recycle_stack) / sizeof(g_recycle_stack[0]))) {
                g_recycle_stack[g_recycle_top++] = img;
            }
            if (g_aba_post_free_cb) {
                post_cb = g_aba_post_free_cb;
                post_ctx = g_aba_post_free_ctx;
                g_aba_post_free_cb = NULL;
                g_aba_post_free_ctx = NULL;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_drv_mu);
    if (post_cb) {
        post_cb(dev, img, post_ctx);
    }
}

static void mock_destroy_dev(void *dev, const void *alloc) {
    (void)alloc;
    pthread_mutex_lock(&g_drv_mu);
    for (size_t i = 0; i < g_drv_rec_cnt; ++i) {
        if (g_drv_recs[i].live && g_drv_recs[i].dev == dev) {
            if (!is_fd_open(g_drv_recs[i].dmabuf_fd)) {
                atomic_store(&g_destroy_dev_saw_all_open, 0);
            }
            g_drv_recs[i].live = 0;
        }
    }
    pthread_mutex_unlock(&g_drv_mu);
}

static VkResult mock_create_dev(void *pd, const test_vk_dci_t *ci,
                                const void *alloc, void **out_dev) {
    (void)pd;
    (void)ci;
    (void)alloc;
    int idx = atomic_fetch_add(&g_dev_alloc_idx, 1) % 16;
    *out_dev = (void *)&g_dev_slots[idx];
    return TEST_VK_SUCCESS;
}

static pfn_vk_void mock_gdpa(void *dev, const char *name) {
    (void)dev;
    if (!name) return NULL;
    if (strcmp(name, "vkDestroyDevice") == 0) return (pfn_vk_void)(void *)mock_destroy_dev;
    if (strcmp(name, "vkCreateImage") == 0) return (pfn_vk_void)(void *)mock_create_image;
    if (strcmp(name, "vkDestroyImage") == 0) return (pfn_vk_void)(void *)mock_destroy_image;
    return NULL;
}

typedef VkResult (*pfn_create_dev_t)(void *, const test_vk_dci_t *, const void *, void **);
typedef void (*pfn_destroy_dev_t)(void *, const void *);
typedef pfn_vk_void (*pfn_gdpa_t)(void *, const char *);
typedef VkResult (*pfn_create_img_t)(void *, const test_vk_img_ci_t *, const void *, VkImage *);
typedef void (*pfn_destroy_img_t)(void *, VkImage, const void *);

static void init_bh(dijun_ohos_buffer_handle_t *bh, int fd) {
    memset(bh, 0, sizeof(*bh));
    bh->fd = fd;
    bh->width = 648;
    bh->height = 1440;
    bh->stride = 648 * 4;
    bh->size = 648 * 1440 * 4;
    bh->format = DIJUN_OHOS_FMT_RGBA_8888;
    bh->usage = DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_MEM_DMA;
}

typedef struct {
    void *dev;
    pfn_create_img_t fn_create;
    pfn_destroy_img_t fn_destroy;
    int base_fds[3];
} stress_ctx_t;

static void *tsan_swapchain_worker(void *arg) {
    stress_ctx_t *sc = (stress_ctx_t *)arg;
    dijun_ohos_buffer_handle_t bhs[3];
    for (int i = 0; i < 3; ++i) init_bh(&bhs[i], sc->base_fds[i]);

    for (int iter = 0; iter < 50; ++iter) {
        VkImage imgs[3] = { 0, 0, 0 };
        for (int i = 0; i < 3; ++i) {
            test_vk_nb_ohos_t nb = { TEST_STYPE_NATIVE_BUFFER_OHOS, 0, NULL, &bhs[i] };
            test_vk_img_ci_t ci;
            memset(&ci, 0, sizeof(ci));
            ci.sType = TEST_STYPE_IMAGE_CREATE_INFO;
            ci.pNext = &nb;
            ci.format = 37;
            ci.extent_w = 648;
            ci.extent_h = 1440;
            ci.extent_d = 1;
            VkResult rc = sc->fn_create(sc->dev, &ci, NULL, &imgs[i]);
            assert(rc == TEST_VK_SUCCESS && imgs[i] != 0);
        }
        for (int i = 0; i < 3; ++i) {
            sc->fn_destroy(sc->dev, imgs[i], NULL);
        }
    }
    return NULL;
}

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int             go;
    int             done;
    void           *dev;
    pfn_create_img_t fn_create;
    int             base_fd;
    VkImage         reuse_handle;
    VkImage         h2_out;
    int             fd2_out;
} aba_ctx_t;

static void *aba_recreate_worker(void *arg) {
    aba_ctx_t *a = (aba_ctx_t *)arg;
    pthread_mutex_lock(&a->mu);
    while (!a->go) pthread_cond_wait(&a->cv, &a->mu);
    pthread_mutex_unlock(&a->mu);

    dijun_ohos_buffer_handle_t bh2;
    init_bh(&bh2, a->base_fd);
    test_vk_nb_ohos_t nb2 = { TEST_STYPE_NATIVE_BUFFER_OHOS, 0, NULL, &bh2 };
    test_vk_img_ci_t ci2;
    memset(&ci2, 0, sizeof(ci2));
    ci2.sType = TEST_STYPE_IMAGE_CREATE_INFO;
    ci2.pNext = &nb2;
    ci2.format = 37;
    ci2.extent_w = 648;
    ci2.extent_h = 1440;
    ci2.extent_d = 1;

    pthread_mutex_lock(&g_drv_mu);
    g_force_next_img_handle = a->reuse_handle;
    pthread_mutex_unlock(&g_drv_mu);

    VkImage h2 = 0;
    VkResult rc = a->fn_create(a->dev, &ci2, NULL, &h2);
    assert(rc == TEST_VK_SUCCESS && h2 == a->reuse_handle);
    int fd2 = drv_lookup_fd_for_img(a->dev, h2);

    pthread_mutex_lock(&a->mu);
    a->h2_out = h2;
    a->fd2_out = fd2;
    a->done = 1;
    pthread_cond_signal(&a->cv);
    pthread_mutex_unlock(&a->mu);
    return NULL;
}

static void aba_on_destroy_freed(void *dev, VkImage freed_img, void *ctx) {
    (void)dev;
    aba_ctx_t *a = (aba_ctx_t *)ctx;
    pthread_mutex_lock(&a->mu);
    a->reuse_handle = freed_img;
    a->go = 1;
    pthread_cond_signal(&a->cv);
    while (!a->done) pthread_cond_wait(&a->cv, &a->mu);
    pthread_mutex_unlock(&a->mu);
}

static void *tsan_aba_pool_worker(void *arg) {
    stress_ctx_t *sc = (stress_ctx_t *)arg;
    dijun_ohos_buffer_handle_t bhs[3];
    for (int i = 0; i < 3; ++i) init_bh(&bhs[i], sc->base_fds[i]);

    for (int iter = 0; iter < 150; ++iter) {
        test_vk_nb_ohos_t nb = { TEST_STYPE_NATIVE_BUFFER_OHOS, 0, NULL, &bhs[iter % 3] };
        test_vk_img_ci_t ci;
        memset(&ci, 0, sizeof(ci));
        ci.sType = TEST_STYPE_IMAGE_CREATE_INFO;
        ci.pNext = &nb;
        ci.format = 37;
        ci.extent_w = 648;
        ci.extent_h = 1440;
        ci.extent_d = 1;
        VkImage img = 0;
        VkResult rc = sc->fn_create(sc->dev, &ci, NULL, &img);
        assert(rc == TEST_VK_SUCCESS && img != 0);
        int fd = drv_lookup_fd_for_img(sc->dev, img);
        assert(is_fd_open(fd));
        sc->fn_destroy(sc->dev, img, NULL);
    }
    return NULL;
}

int main(void) {
    dijun_vk_test_bind_mock_backend(
        (VkResult (*)(void *, const void *, const void *, void **))(void *)mock_create_dev,
        mock_gdpa);

    pfn_create_dev_t fn_create_dev =
        (pfn_create_dev_t)(void *)vk_icdGetInstanceProcAddr(NULL, "vkCreateDevice");
    pfn_gdpa_t fn_gdpa =
        (pfn_gdpa_t)(void *)vk_icdGetInstanceProcAddr(NULL, "vkGetDeviceProcAddr");
    CHECK(fn_create_dev != NULL && fn_gdpa != NULL, "lookup vkCreateDevice/vkGetDeviceProcAddr");

    int base_fds[3];
    for (int i = 0; i < 3; ++i) {
        base_fds[i] = memfd_create("weather_swapchain_buf", MFD_CLOEXEC);
        CHECK(base_fds[i] >= 0, "memfd_create swapchain buffer");
        CHECK(ftruncate(base_fds[i], 648 * 1440 * 4) == 0, "ftruncate swapchain buffer");
    }
    const int fd_base = count_open_fds();
    CHECK(fd_base >= 0, "baseline fd count");

    test_vk_dci_t dci;
    memset(&dci, 0, sizeof(dci));
    dci.sType = TEST_STYPE_DEVICE_CREATE_INFO;
    void *dev = NULL;
    CHECK(fn_create_dev((void *)(uintptr_t)0x1111ULL, &dci, NULL, &dev) == TEST_VK_SUCCESS && dev != NULL,
          "vkCreateDevice ok");

    pfn_create_img_t fn_create_img = (pfn_create_img_t)(void *)fn_gdpa(dev, "vkCreateImage");
    pfn_destroy_img_t fn_destroy_img = (pfn_destroy_img_t)(void *)fn_gdpa(dev, "vkDestroyImage");
    pfn_destroy_dev_t fn_destroy_dev = (pfn_destroy_dev_t)(void *)fn_gdpa(dev, "vkDestroyDevice");
    CHECK(fn_create_img && fn_destroy_img && fn_destroy_dev, "resolve device image/device fns");

    /* T1 + T2: 3-image Vulkan swapchain gets 3 strictly distinct live dmabuf_fds,
     * zero crc_cache collisions, DestroyImage sees live fd before release, fd_delta == 0. */
    drv_reset_records();
    dijun_ohos_buffer_handle_t bhs[3];
    VkImage swap_imgs[3] = { 0, 0, 0 };
    int swap_fds[3] = { -1, -1, -1 };
    for (int i = 0; i < 3; ++i) {
        init_bh(&bhs[i], base_fds[i]);
        test_vk_nb_ohos_t nb = { TEST_STYPE_NATIVE_BUFFER_OHOS, 0, NULL, &bhs[i] };
        test_vk_img_ci_t ci;
        memset(&ci, 0, sizeof(ci));
        ci.sType = TEST_STYPE_IMAGE_CREATE_INFO;
        ci.pNext = &nb;
        ci.format = 37;
        ci.extent_w = 648;
        ci.extent_h = 1440;
        ci.extent_d = 1;
        CHECK(fn_create_img(dev, &ci, NULL, &swap_imgs[i]) == TEST_VK_SUCCESS && swap_imgs[i] != 0,
              "T1 create swapchain image");
        swap_fds[i] = drv_lookup_fd_for_img(dev, swap_imgs[i]);
        CHECK(is_fd_open(swap_fds[i]), "T1 retained dmabuf_fd remains open after vkCreateImage");
    }
    CHECK(swap_fds[0] != swap_fds[1] && swap_fds[1] != swap_fds[2] && swap_fds[0] != swap_fds[2],
          "T1 all 3 swapchain VkImages hold strictly distinct dmabuf_fd numbers");
    CHECK(atomic_load(&g_crc_cache_collisions) == 0,
          "T1 zero Mali dev->crc_cache (dmabuf_fd, 0) collisions across 3-buffer swapchain");
    CHECK(count_open_fds() == fd_base + 3, "T1 exactly 3 dup'd dmabuf_fds retained");

    for (int i = 0; i < 3; ++i) {
        fn_destroy_img(dev, swap_imgs[i], NULL);
        CHECK(!is_fd_open(swap_fds[i]), "T2 dup'd dmabuf_fd closed right after vkDestroyImage");
    }
    CHECK(atomic_load(&g_destroy_saw_open_fd) == 3 && atomic_load(&g_destroy_saw_closed_fd) == 0,
          "T2 driver DestroyImage observed open dmabuf_fd for all 3 images before AHB release");
    CHECK(count_open_fds() == fd_base, "T2 post-destroy fd_delta == 0");

    /* T3: Failed vkCreateImage releases AHB & closes dup'd fd immediately */
    atomic_store(&g_fail_next_create, 1);
    {
        test_vk_nb_ohos_t nb = { TEST_STYPE_NATIVE_BUFFER_OHOS, 0, NULL, &bhs[0] };
        test_vk_img_ci_t ci;
        memset(&ci, 0, sizeof(ci));
        ci.sType = TEST_STYPE_IMAGE_CREATE_INFO;
        ci.pNext = &nb;
        VkImage bad_img = 0;
        CHECK(fn_create_img(dev, &ci, NULL, &bad_img) == TEST_VK_ERROR_OUT_OF_HOST_MEMORY,
              "T3 driver failure propagated");
    }
    CHECK(count_open_fds() == fd_base, "T3 failed vkCreateImage has fd_delta == 0");

    /* T4: Table dynamic growth (>64 live images) + full cleanup */
    drv_reset_records();
    VkImage many[96];
    int many_fds[96];
    for (int i = 0; i < 96; ++i) {
        test_vk_nb_ohos_t nb = { TEST_STYPE_NATIVE_BUFFER_OHOS, 0, NULL, &bhs[i % 3] };
        test_vk_img_ci_t ci;
        memset(&ci, 0, sizeof(ci));
        ci.sType = TEST_STYPE_IMAGE_CREATE_INFO;
        ci.pNext = &nb;
        CHECK(fn_create_img(dev, &ci, NULL, &many[i]) == TEST_VK_SUCCESS, "T4 create >64 live images");
        many_fds[i] = drv_lookup_fd_for_img(dev, many[i]);
        CHECK(is_fd_open(many_fds[i]), "T4 live fd open");
    }
    CHECK(atomic_load(&g_crc_cache_collisions) == 0, "T4 zero collisions across 96 simultaneous images");
    CHECK(count_open_fds() == fd_base + 96, "T4 96 dup'd fds retained across dynamic table growth");
    for (int i = 0; i < 96; ++i) {
        fn_destroy_img(dev, many[i], NULL);
    }
    CHECK(count_open_fds() == fd_base, "T4 cleanup fd_delta == 0");

    /* T5: 8-thread TSan concurrent swapchain create/destroy stress */
    drv_reset_records();
    stress_ctx_t sc;
    sc.dev = dev;
    sc.fn_create = fn_create_img;
    sc.fn_destroy = fn_destroy_img;
    for (int i = 0; i < 3; ++i) sc.base_fds[i] = base_fds[i];
    pthread_t th[8];
    for (int t = 0; t < 8; ++t) {
        CHECK(pthread_create(&th[t], NULL, tsan_swapchain_worker, &sc) == 0, "T5 pthread_create");
    }
    for (int t = 0; t < 8; ++t) {
        CHECK(pthread_join(th[t], NULL) == 0, "T5 pthread_join");
    }
    CHECK(atomic_load(&g_crc_cache_collisions) == 0, "T5 zero concurrent crc_cache collisions");
    CHECK(atomic_load(&g_destroy_saw_closed_fd) == 0, "T5 zero premature fd closes under concurrency");
    CHECK(count_open_fds() == fd_base, "T5 concurrent stress fd_delta == 0");

    /* T7a: Deterministic ABA handle-reuse race (T2 calls vkCreateImage and gets exact
     * recycled handle H2 == H1 while T1 is inside d.DestroyImage(H1)). T1 MUST drop
     * only H1's AHB and NEVER close live H2's dmabuf_fd! */
    drv_reset_records();
    {
        test_vk_nb_ohos_t nb1 = { TEST_STYPE_NATIVE_BUFFER_OHOS, 0, NULL, &bhs[0] };
        test_vk_img_ci_t ci1;
        memset(&ci1, 0, sizeof(ci1));
        ci1.sType = TEST_STYPE_IMAGE_CREATE_INFO;
        ci1.pNext = &nb1;
        ci1.format = 37;
        ci1.extent_w = 648;
        ci1.extent_h = 1440;
        ci1.extent_d = 1;
        VkImage h1 = 0;
        CHECK(fn_create_img(dev, &ci1, NULL, &h1) == TEST_VK_SUCCESS && h1 != 0, "T7a create H1");
        int fd1 = drv_lookup_fd_for_img(dev, h1);
        CHECK(is_fd_open(fd1), "T7a H1 dmabuf_fd open");

        aba_ctx_t aba;
        memset(&aba, 0, sizeof(aba));
        pthread_mutex_init(&aba.mu, NULL);
        pthread_cond_init(&aba.cv, NULL);
        aba.dev = dev;
        aba.fn_create = fn_create_img;
        aba.base_fd = base_fds[1];
        aba.fd2_out = -1;

        pthread_t t2;
        CHECK(pthread_create(&t2, NULL, aba_recreate_worker, &aba) == 0, "T7a spawn T2");
        pthread_mutex_lock(&g_drv_mu);
        g_aba_post_free_cb = aba_on_destroy_freed;
        g_aba_post_free_ctx = &aba;
        pthread_mutex_unlock(&g_drv_mu);

        /* T1 destroys H1; inside mock_destroy_image T2 concurrently creates H2 == H1 */
        fn_destroy_img(dev, h1, NULL);
        CHECK(pthread_join(t2, NULL) == 0, "T7a join T2");
        pthread_cond_destroy(&aba.cv);
        pthread_mutex_destroy(&aba.mu);

        CHECK(aba.h2_out == h1, "T7a T2 recycled exact VkImage handle H2 == H1");
        CHECK(aba.fd2_out >= 0 && aba.fd2_out != fd1, "T7a H2 received distinct live dmabuf_fd");
        CHECK(!is_fd_open(fd1), "T7a T1 closed H1's old dmabuf_fd");
        CHECK(is_fd_open(aba.fd2_out), "T7a H2's live dmabuf_fd remains OPEN (zero ABA corruption)");
        CHECK(atomic_load(&g_crc_cache_collisions) == 0, "T7a zero crc_cache collision during ABA");
        CHECK(count_open_fds() == fd_base + 1, "T7a exactly 1 live dmabuf_fd (H2) retained");

        fn_destroy_img(dev, aba.h2_out, NULL);
        CHECK(!is_fd_open(aba.fd2_out), "T7a H2 dmabuf_fd closed cleanly after H2 DestroyImage");
        CHECK(atomic_load(&g_destroy_saw_open_fd) == 2 && atomic_load(&g_destroy_saw_closed_fd) == 0,
              "T7a both H1 and H2 DestroyImage observed open dmabuf_fd before AHB release");
        CHECK(count_open_fds() == fd_base, "T7a post-ABA cleanup fd_delta == 0");
    }

    /* T7b: 8-thread high-contention LIFO recycled handle-pool ABA concurrency stress */
    drv_reset_records();
    pthread_mutex_lock(&g_drv_mu);
    g_recycle_pool_mode = 1;
    for (int i = 0; i < 8; ++i) {
        g_recycle_stack[g_recycle_top++] = (VkImage)(0xABC000ULL + (uint64_t)i + 1ULL);
    }
    pthread_mutex_unlock(&g_drv_mu);
    for (int t = 0; t < 8; ++t) {
        CHECK(pthread_create(&th[t], NULL, tsan_aba_pool_worker, &sc) == 0, "T7b pthread_create");
    }
    for (int t = 0; t < 8; ++t) {
        CHECK(pthread_join(th[t], NULL) == 0, "T7b pthread_join");
    }
    CHECK(atomic_load(&g_crc_cache_collisions) == 0, "T7b zero crc_cache collisions under LIFO handle reuse");
    CHECK(atomic_load(&g_destroy_saw_closed_fd) == 0, "T7b zero premature fd closes under LIFO handle reuse");
    CHECK(count_open_fds() == fd_base, "T7b recycled-pool ABA stress fd_delta == 0");

    /* T6: vkDestroyDevice releases any remaining un-destroyed VkImages after driver teardown */
    drv_reset_records();
    VkImage leaked_imgs[4];
    int leaked_fds[4];
    for (int i = 0; i < 4; ++i) {
        test_vk_nb_ohos_t nb = { TEST_STYPE_NATIVE_BUFFER_OHOS, 0, NULL, &bhs[i % 3] };
        test_vk_img_ci_t ci;
        memset(&ci, 0, sizeof(ci));
        ci.sType = TEST_STYPE_IMAGE_CREATE_INFO;
        ci.pNext = &nb;
        CHECK(fn_create_img(dev, &ci, NULL, &leaked_imgs[i]) == TEST_VK_SUCCESS, "T6 create orphan image");
        leaked_fds[i] = drv_lookup_fd_for_img(dev, leaked_imgs[i]);
    }
    CHECK(count_open_fds() == fd_base + 4, "T6 4 orphan images holding fds before DestroyDevice");
    fn_destroy_dev(dev, NULL);
    CHECK(atomic_load(&g_destroy_dev_saw_all_open) == 1,
          "T6 driver DestroyDevice ran before AHB teardown");
    for (int i = 0; i < 4; ++i) {
        CHECK(!is_fd_open(leaked_fds[i]), "T6 DestroyDevice closed orphan image dmabuf_fd");
    }
    CHECK(count_open_fds() == fd_base, "T6 DestroyDevice cleanup fd_delta == 0");

    for (int i = 0; i < 3; ++i) close(base_fds[i]);
    printf("TEST_P1_A1_VK_SWAPCHAIN_AHB_LIFETIME=PASS checks=%d\n", g_checks);
    return 0;
}
