#define _GNU_SOURCE
/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * R8-r8 Lane C regression suite for mali-hybris-loader:
 *   T1 (G1-A): DMTA v4 'DMTM' trailer recovery in dijun_ohos_sanitize_bh_drm_modifier
 *              and dijun_ohos_wrap_native_buffer when reserveInts=0; Android fmt 1->12;
 *              corrupt CRC, geometry mismatch, unsupported modifier, linear pass-through.
 *   T2 (G1-D): acquire_fence wait + close + DMA_BUF_IOCTL_SYNC in dijun_ohos_lock_handle,
 *              dijun_ohos_unlock_handle, dijun_ohos_free_handle, dijun_test_ahb_lock.
 *   T3 (G1-D): dijun_sem_ledger >4096 zero-eviction growth (6000 exp + 6000 non-exp),
 *              non-exportable & unknown & destroyed & 0 refuse eventfd(1) forge,
 *              tombstone compaction across 20000 churn cycles, wrapped_GetSemaphoreFdKHR
 *              OPAQUE_FD bypass & SYNC_FD driver error propagation, 8-thread TSan stress.
 *   T4: fd_delta == 0.
 */
#include "dijun_gpu_router.h"
#include "dijun_ohos_wsi_bridge.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

extern int dijun_test_ahb_lock(bionic_AHardwareBuffer_t *a, uint64_t u, int32_t f, void **p);
extern int dijun_test_ahb_unlock(bionic_AHardwareBuffer_t *a, int32_t *f);

typedef void *(*test_vk_pfn_t)(void);
extern test_vk_pfn_t vk_icdGetInstanceProcAddr(void *instance, const char *pName);
extern void dijun_vk_test_bind_mock_backend(
    int32_t (*mock_create_dev)(void *, const void *, const void *, void **),
    test_vk_pfn_t (*mock_gdpa)(void *, const char *));

static atomic_int g_sync_start_calls = 0;
static atomic_int g_sync_end_calls = 0;
static atomic_int g_sync_rw_start_calls = 0;
static atomic_int g_sync_rw_end_calls = 0;
static atomic_int g_sync_log_on = 0;
static atomic_int g_sync_log_n = 0;
static atomic_uint_fast64_t g_sync_log[32];
static atomic_int g_checks = 0;

#define CHECK(cond, msg) do { \
    atomic_fetch_add(&g_checks, 1); \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
        return 1; \
    } \
} while (0)

extern int __real_ioctl(int fd, unsigned long req, void *arg);
int __wrap_ioctl(int fd, unsigned long req, void *arg) {
#ifdef DMA_BUF_IOCTL_SYNC
    if (req == DMA_BUF_IOCTL_SYNC && arg != NULL) {
        const struct dma_buf_sync *s = (const struct dma_buf_sync *)arg;
        if (atomic_load_explicit(&g_sync_log_on, memory_order_acquire)) {
            int idx = atomic_fetch_add_explicit(&g_sync_log_n, 1, memory_order_relaxed);
            if (idx >= 0 && idx < 32) {
                atomic_store_explicit(&g_sync_log[idx], (uint64_t)s->flags, memory_order_release);
            }
        }
        if ((s->flags & DMA_BUF_SYNC_END) != 0ULL) {
            atomic_fetch_add(&g_sync_end_calls, 1);
            if ((s->flags & DMA_BUF_SYNC_WRITE) != 0ULL) {
                atomic_fetch_add(&g_sync_rw_end_calls, 1);
            }
        } else {
            atomic_fetch_add(&g_sync_start_calls, 1);
            if ((s->flags & DMA_BUF_SYNC_WRITE) != 0ULL) {
                atomic_fetch_add(&g_sync_rw_start_calls, 1);
            }
        }
        return 0;
    }
#endif
    return __real_ioctl(fd, req, arg);
}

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

static int count_named_vmas(const char *needle) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return -1;
    char line[512];
    int n = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strstr(line, needle) != NULL) n++;
    }
    fclose(fp);
    return n;
}

static void reset_sync_counters(int enable_log) {
    atomic_store_explicit(&g_sync_log_on, 0, memory_order_release);
    atomic_store(&g_sync_start_calls, 0);
    atomic_store(&g_sync_rw_start_calls, 0);
    atomic_store(&g_sync_end_calls, 0);
    atomic_store(&g_sync_rw_end_calls, 0);
    atomic_store_explicit(&g_sync_log_n, 0, memory_order_release);
    if (enable_log) {
        atomic_store_explicit(&g_sync_log_on, 1, memory_order_release);
    }
}

typedef struct tsan_ahb_ctx {
    bionic_AHardwareBuffer_t *ahb;
    int tid;
} tsan_ahb_ctx_t;

static void *tsan_ahb_lock_worker(void *arg) {
    tsan_ahb_ctx_t *c = (tsan_ahb_ctx_t *)arg;
    for (int i = 0; i < 200; ++i) {
        void *p = NULL;
        uint64_t u = ((i + c->tid) & 1) ? BIONIC_AHB_USAGE_CPU_WRITE_OFTEN : BIONIC_AHB_USAGE_CPU_READ_OFTEN;
        assert(dijun_test_ahb_lock(c->ahb, u, -1, &p) == 0 && p != NULL);
        if ((i % 3) == 0) {
            int rel = 0;
            assert(dijun_test_ahb_unlock(c->ahb, &rel) == 0 && rel == -1);
        }
    }
    return NULL;
}

typedef struct tsan_imp_ctx {
    void *imp;
    int tid;
} tsan_imp_ctx_t;

static void *tsan_imp_lock_worker(void *arg) {
    tsan_imp_ctx_t *c = (tsan_imp_ctx_t *)arg;
    for (int i = 0; i < 200; ++i) {
        void *p = NULL;
        uint64_t u = ((i + c->tid) & 1) ? BIONIC_AHB_USAGE_CPU_WRITE_OFTEN : BIONIC_AHB_USAGE_CPU_READ_OFTEN;
        assert(dijun_ohos_lock_handle(c->imp, u, 0, 0, 64, 64, -1, &p) == 0 && p != NULL);
        if ((i % 3) == 0) {
            int rel = 0;
            assert(dijun_ohos_unlock_handle(c->imp, &rel) == 0 && rel == -1);
        }
    }
    return NULL;
}

typedef struct fence_wait_ctx {
    bionic_AHardwareBuffer_t *ahb;
    int fence_fd;
    atomic_int entered;
} fence_wait_ctx_t;

static void *ahb_fence_wait_worker(void *arg) {
    fence_wait_ctx_t *c = (fence_wait_ctx_t *)arg;
    void *p = NULL;
    atomic_store_explicit(&c->entered, 1, memory_order_release);
    assert(dijun_test_ahb_lock(c->ahb, BIONIC_AHB_USAGE_CPU_READ_OFTEN, c->fence_fd, &p) == 0 && p != NULL);
    return NULL;
}

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)ts.tv_nsec / 1000000LL;
}

static uint32_t crc32_ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (unsigned b = 0; b < 8U; ++b) {
            crc = (crc >> 1U) ^ ((crc & 1U) ? 0xEDB88320U : 0U);
        }
    }
    return ~crc;
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static int make_dmta_memfd(uint32_t w, uint32_t h, uint32_t stride, uint32_t fmt,
                           size_t total, int has_trailer, uint64_t mod, int bad_crc) {
    int fd = memfd_create("mali-r8r8", MFD_CLOEXEC);
    assert(fd >= 0);
    assert(ftruncate(fd, (off_t)total) == 0);
    uint8_t page[4096];
    memset(page, 0, sizeof(page));
    put_le32(page + 0, 0x444D5441U);
    put_le32(page + 4, 4U);
    put_le32(page + 24, has_trailer ? 2U : 1U);
    if (has_trailer) {
        uint8_t *tr = page + 4032;
        put_le32(tr + 0, 0x444D544DU);
        put_le32(tr + 4, 1U);
        put_le32(tr + 8, (uint32_t)(mod & 0xFFFFFFFFULL));
        put_le32(tr + 12, (uint32_t)((mod >> 32U) & 0xFFFFFFFFULL));
        put_le32(tr + 16, 4096U);
        put_le32(tr + 20, w);
        put_le32(tr + 24, h);
        put_le32(tr + 28, stride);
        put_le32(tr + 32, fmt);
        put_le32(tr + 36, (uint32_t)total);
        uint32_t crc = crc32_ieee(tr, 60U);
        if (bad_crc) crc ^= 0x80U;
        put_le32(tr + 60, crc);
    }
    assert(pwrite(fd, page, sizeof(page), (off_t)(total - 4096U)) == (ssize_t)sizeof(page));
    return fd;
}

typedef struct signal_arg {
    int efd;
    int delay_ms;
} signal_arg_t;

static void *delayed_signal_fn(void *p) {
    signal_arg_t *a = (signal_arg_t *)p;
    usleep((useconds_t)a->delay_ms * 1000U);
    uint64_t one = 1ULL;
    (void)write(a->efd, &one, sizeof(one));
    close(a->efd);
    return NULL;
}

typedef struct drv_sem_ctx {
    int calls;
    int rc;
    int make_fd;
} drv_sem_ctx_t;

static int drv_sem_cb(uint64_t sem, int *out_fd, void *user) {
    (void)sem;
    drv_sem_ctx_t *c = (drv_sem_ctx_t *)user;
    c->calls++;
    if (c->rc == 0 && c->make_fd) {
        *out_fd = eventfd(1U, EFD_CLOEXEC | EFD_NONBLOCK);
        return (*out_fd >= 0) ? 0 : -errno;
    }
    return c->rc;
}

/* Exact struct tags matching dijun_vk_dual_icd.c for UBSan -fsanitize=function */
typedef struct vk_const_hdr {
    int32_t sType;
    uint32_t pad;
    const void *pNext;
} vk_const_hdr_t;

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
} vk_device_create_info_t;

typedef struct mock_vk_sem_ci {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint32_t flags;
} mock_vk_sem_ci_t;

typedef struct mock_vk_exp_sem_ci {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint32_t handleTypes;
} mock_vk_exp_sem_ci_t;

typedef struct vk_sem_get_fd_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint64_t semaphore;
    int32_t handleType;
} vk_sem_get_fd_info_t;

static atomic_int g_vk_drv_getfd_calls = 0;
static atomic_int g_vk_drv_last_ht = 0;
static atomic_int g_vk_drv_ret = 0;
static atomic_uint_fast64_t g_vk_next_sem = 0x50000ULL;

static int32_t mock_vk_create_sem(void *dev, const void *ci, const void *alloc, uint64_t *sem) {
    (void)dev; (void)ci; (void)alloc;
    *sem = atomic_fetch_add(&g_vk_next_sem, 1ULL);
    return 0;
}

static void mock_vk_destroy_sem(void *dev, uint64_t sem, const void *alloc) {
    (void)dev; (void)sem; (void)alloc;
}

static int32_t mock_vk_get_sem_fd(void *dev, const vk_sem_get_fd_info_t *info, int *pFd) {
    (void)dev;
    atomic_fetch_add(&g_vk_drv_getfd_calls, 1);
    atomic_store(&g_vk_drv_last_ht, info->handleType);
    int32_t r = atomic_load(&g_vk_drv_ret);
    if (r == 0) {
        *pFd = eventfd(1U, EFD_CLOEXEC | EFD_NONBLOCK);
    }
    return r;
}

static void mock_vk_destroy_dev(void *dev, const void *alloc) {
    (void)dev; (void)alloc;
}

static test_vk_pfn_t mock_vk_gdpa(void *dev, const char *name) {
    (void)dev;
    if (strcmp(name, "vkCreateSemaphore") == 0) return (test_vk_pfn_t)(void *)mock_vk_create_sem;
    if (strcmp(name, "vkDestroySemaphore") == 0) return (test_vk_pfn_t)(void *)mock_vk_destroy_sem;
    if (strcmp(name, "vkGetSemaphoreFdKHR") == 0) return (test_vk_pfn_t)(void *)mock_vk_get_sem_fd;
    if (strcmp(name, "vkDestroyDevice") == 0) return (test_vk_pfn_t)(void *)mock_vk_destroy_dev;
    return NULL;
}

static int32_t mock_vk_create_dev(void *pd, const vk_device_create_info_t *ci, const void *alloc, void **out) {
    (void)pd; (void)ci; (void)alloc;
    *out = (void *)(uintptr_t)0xCAFE0001ULL;
    return 0;
}

static void *tsan_sem_worker(void *arg) {
    int tid = *(int *)arg;
    uint64_t base = 0x1000000ULL + (uint64_t)tid * 100000ULL;
    for (uint64_t i = 0; i < 1000ULL; ++i) {
        uint64_t h = base + i;
        int exp = (i & 1ULL) ? 1 : 0;
        dijun_sem_ledger_track_create(h, exp);
        if (exp) {
            dijun_sem_ledger_on_submit(NULL, 0U, &h, 1U);
            assert(dijun_sem_ledger_query(h, NULL) == DIJUN_SEM_SIGNALED);
        } else {
            int fd = -1, synth = 1;
            drv_sem_ctx_t ctx = {0, -EPERM, 0};
            assert(dijun_sem_ledger_export_or_synth_fd(h, drv_sem_cb, &ctx, &fd, &synth) == -EPERM);
            assert(synth == 0 && fd == -1 && ctx.calls == 1);
        }
    }
    for (uint64_t i = 0; i < 1000ULL; ++i) {
        uint64_t h = base + i;
        if (i & 1ULL) {
            assert(dijun_sem_ledger_query(h, NULL) == DIJUN_SEM_SIGNALED);
        }
        dijun_sem_ledger_track_destroy(h);
    }
    return NULL;
}

static dijun_ohos_buffer_handle_t *g_deq_bh = NULL;
static int g_deq_fence = -1;
static atomic_int g_deq_abort_calls = 0;
static atomic_int g_nb_unmap_calls = 0;
static int g_dummy_nwb = 1;
static int g_dummy_nw = 1;

static int32_t mock_nw_req(void *w, void **out_nwb, int *out_fence) {
    (void)w;
    *out_nwb = &g_dummy_nwb;
    *out_fence = g_deq_fence;
    g_deq_fence = -1;
    return 0;
}
static int32_t mock_nw_abort(void *w, void *nwb) {
    (void)w; (void)nwb;
    atomic_fetch_add(&g_deq_abort_calls, 1);
    return 0;
}
static dijun_ohos_buffer_handle_t *mock_nw_get_bh(void *nwb) {
    (void)nwb;
    return g_deq_bh;
}
static int32_t mock_nb_map_fail(void *nb, void **va) {
    (void)nb; (void)va;
    return -1;
}
static int32_t mock_nb_unmap_cnt(void *nb) {
    (void)nb;
    atomic_fetch_add(&g_nb_unmap_calls, 1);
    return 0;
}

int main(void) {
    const int fd_base = count_open_fds();
    const uint64_t kMod71 = 0x0800000000000071ULL;
    const uint64_t kModAfrc = 0x0820000000000001ULL;

    typedef void (*pfn_ahb_rel)(bionic_AHardwareBuffer_t *);
    typedef const bionic_native_handle_t *(*pfn_ahb_get_nh)(const bionic_AHardwareBuffer_t *);
    pfn_ahb_rel ahb_rel = (pfn_ahb_rel)dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_release");
    pfn_ahb_get_nh ahb_get_nh = (pfn_ahb_get_nh)dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_getNativeHandle");
    CHECK(ahb_rel != NULL && ahb_get_nh != NULL, "lookup AHB release/getNativeHandle");

    /* ---- T1: G1-A DMTA trailer recovery ---- */
    {
        const size_t sz = 65536U;
        int fd = make_dmta_memfd(64U, 64U, 256U, 12U, sz, 1, kMod71, 0);
        dijun_ohos_buffer_handle_t bh;
        memset(&bh, 0, sizeof(bh));
        bh.fd = fd;
        bh.width = 64;
        bh.height = 64;
        bh.stride = 256;
        bh.size = (int32_t)sz;
        bh.format = 12;
        bh.usage = DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_COMPOSER | DIJUN_HBM_USE_MEM_DMA;

        int rej = -1;
        CHECK(dijun_ohos_sanitize_bh_drm_modifier(&bh, &rej) == kMod71 && rej == 0,
              "T1: stripped reserveInts=0 recovers AFBC 0x71 from DMTA");

        bh.format = 1; /* Android HAL_PIXEL_FORMAT_RGBA_8888 */
        CHECK(dijun_ohos_sanitize_bh_drm_modifier(&bh, &rej) == kMod71 && rej == 0,
              "T1: Android fmt 1 matches normalized DMTA fmt 12");
        bh.format = 12;

        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(NULL, &bh);
        CHECK(ahb != NULL, "T1: wrap_native_buffer ok");
        dijun_shim_buffer_meta_t meta;
        memset(&meta, 0, sizeof(meta));
        CHECK(dijun_ohos_query_handle_meta(ahb_get_nh(ahb), &meta) == 0, "T1: query_handle_meta ok");
        CHECK(meta.drm_modifier == kMod71 && (meta.usage & DIJUN_NO_AFBC_USAGE_FLAG) == 0ULL,
              "T1: wrapped native_handle preserves AFBC 0x71 and clears NO_AFBC");
        ahb_rel(ahb);

        bh.width = 80;
        CHECK(dijun_ohos_sanitize_bh_drm_modifier(&bh, &rej) == DIJUN_DRM_FORMAT_MOD_LINEAR && rej == 1,
              "T1: width mismatch rejects DMTA trailer");
        close(fd);

        int bad_fd = make_dmta_memfd(64U, 64U, 256U, 12U, sz, 1, kMod71, 1);
        bh.fd = bad_fd; bh.width = 64;
        CHECK(dijun_ohos_sanitize_bh_drm_modifier(&bh, &rej) == DIJUN_DRM_FORMAT_MOD_LINEAR && rej == 1,
              "T1: bad CRC rejects DMTA trailer");
        CHECK(dijun_ohos_wrap_native_buffer(NULL, &bh) == NULL,
              "T1c: wrap_native_buffer returns NULL on corrupt DMTM (no LINEAR fallback)");
        {
            typedef int32_t (*pfn_deq)(bionic_ANativeWindow_t *, bionic_ANativeWindowBuffer_t **, int *);
            pfn_deq fn_deq = (pfn_deq)dijun_ohos_wsi_lookup_symbol("ANativeWindow_dequeueBuffer");
            CHECK(fn_deq != NULL, "T1c: lookup ANativeWindow_dequeueBuffer");
            dijun_ohos_surface_ops_t ops;
            memset(&ops, 0, sizeof(ops));
            ops.nw_request_buffer = mock_nw_req;
            ops.nw_abort_buffer = mock_nw_abort;
            ops.nw_get_buffer_handle = mock_nw_get_bh;
            dijun_ohos_wsi_set_ops(&ops);
            bionic_ANativeWindow_t *anw = dijun_ohos_wrap_window(&g_dummy_nw);
            CHECK(anw != NULL, "T1c: wrap window");
            int df = eventfd(1U, EFD_CLOEXEC | EFD_NONBLOCK);
            g_deq_bh = &bh;
            g_deq_fence = df;
            atomic_store(&g_deq_abort_calls, 0);
            bionic_ANativeWindowBuffer_t *out_b = NULL;
            int out_f = -1;
            CHECK(fn_deq(anw, &out_b, &out_f) == -EINVAL && out_b == NULL && out_f == -1 &&
                  fcntl(df, F_GETFD) == -1 && atomic_load(&g_deq_abort_calls) == 1,
                  "T1c: dequeueBuffer rejects corrupt DMTM, closes fence, aborts buffer");
            dijun_ohos_release_wrapped_window(anw);
            dijun_ohos_wsi_set_ops(NULL);
        }
        close(bad_fd);

        int afrc_fd = make_dmta_memfd(64U, 64U, 256U, 12U, sz, 1, kModAfrc, 0);
        bh.fd = afrc_fd;
        CHECK(dijun_ohos_sanitize_bh_drm_modifier(&bh, &rej) == DIJUN_DRM_FORMAT_MOD_LINEAR && rej == 1,
              "T1: unsupported AFRC modifier rejected with was_rej=1");
        CHECK(dijun_ohos_wrap_native_buffer(NULL, &bh) == NULL,
              "T1c: wrap_native_buffer returns NULL on unsupported DMTM AFRC");
        close(afrc_fd);

        /* T1b: legacy Android formats 4->3, 43->34, 54->35 + T1d: bh.size==0 uses fd_bytes */
        {
            const uint64_t kMod21 = 0x0800000000000021ULL;
            int fd43 = make_dmta_memfd(64U, 64U, 256U, 34U, sz, 1, kMod71, 0);
            dijun_ohos_buffer_handle_t lb;
            memset(&lb, 0, sizeof(lb));
            lb.fd = fd43; lb.width = 64; lb.height = 64; lb.stride = 256; lb.size = 0; lb.format = 43;
            lb.usage = DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_COMPOSER | DIJUN_HBM_USE_MEM_DMA;
            CHECK(dijun_ohos_sanitize_bh_drm_modifier(&lb, &rej) == kMod71 && rej == 0,
                  "T1b: Android fmt 43 matches normalized DMTM fmt 34");
            bionic_AHardwareBuffer_t *ahb43 = dijun_ohos_wrap_native_buffer(NULL, &lb);
            CHECK(ahb43 != NULL, "T1b: wrap fmt 43 ok");
            dijun_shim_buffer_meta_t m43;
            memset(&m43, 0, sizeof(m43));
            CHECK(dijun_ohos_query_handle_meta(ahb_get_nh(ahb43), &m43) == 0 &&
                  m43.drm_modifier == kMod71 && m43.allocation_size == sz,
                  "T1d: bh.size==0 AFBC uses fd_bytes instead of truncated def_sz");
            ahb_rel(ahb43);
            close(fd43);

            int fd4 = make_dmta_memfd(64U, 64U, 128U, 3U, sz, 1, kMod71, 0);
            lb.fd = fd4; lb.stride = 128; lb.size = (int32_t)sz; lb.format = 4;
            CHECK(dijun_ohos_sanitize_bh_drm_modifier(&lb, &rej) == kMod71 && rej == 0,
                  "T1b: Android fmt 4 matches normalized DMTM fmt 3");
            close(fd4);

            int fd54 = make_dmta_memfd(64U, 64U, 128U, 35U, sz, 1, kMod21, 0);
            lb.fd = fd54; lb.stride = 128; lb.size = (int32_t)sz; lb.format = 54;
            CHECK(dijun_ohos_sanitize_bh_drm_modifier(&lb, &rej) == kMod21 && rej == 0,
                  "T1b: Android fmt 54 matches normalized DMTM fmt 35");
            close(fd54);
        }

        int lin_fd = make_dmta_memfd(64U, 64U, 256U, 12U, sz, 0, 0ULL, 0);
        bh.fd = lin_fd;
        CHECK(dijun_ohos_sanitize_bh_drm_modifier(&bh, &rej) == DIJUN_DRM_FORMAT_MOD_LINEAR && rej == 0,
              "T1: linear DMTA without trailer passes cleanly with was_rej=0");
        close(lin_fd);
    }

    /* ---- T2: G1-D acquire_fence wait + DMA_BUF_IOCTL_SYNC ---- */
    {
        const size_t sz = 65536U;
        int fd = make_dmta_memfd(64U, 64U, 256U, 12U, sz, 0, 0ULL, 0);
        dijun_ohos_buffer_handle_t bh;
        memset(&bh, 0, sizeof(bh));
        bh.fd = fd; bh.width = 64; bh.height = 64; bh.stride = 256; bh.size = (int32_t)sz;
        bh.format = 12; bh.usage = DIJUN_HBM_USE_CPU_READ | DIJUN_HBM_USE_CPU_WRITE | DIJUN_HBM_USE_MEM_DMA;

        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(NULL, &bh);
        CHECK(ahb != NULL, "T2: wrap linear ahb");
        const bionic_native_handle_t *nh = ahb_get_nh(ahb);
        void *imp = NULL;
        CHECK(dijun_ohos_import_handle(nh, &imp) == 0 && imp != NULL, "T2: import_handle ok");

        /* dijun_ohos_lock_handle waits for delayed acquire_fence & calls SYNC_START|RW */
        int efd = eventfd(0U, EFD_CLOEXEC | EFD_NONBLOCK);
        int edup = fcntl(efd, F_DUPFD_CLOEXEC, 0);
        signal_arg_t sa = { edup, 35 };
        pthread_t th;
        assert(pthread_create(&th, NULL, delayed_signal_fn, &sa) == 0);
        reset_sync_counters(1);
        void *vaddr = NULL;
        int64_t t0 = now_ms();
        CHECK(dijun_ohos_lock_handle(imp, BIONIC_AHB_USAGE_CPU_WRITE_OFTEN, 0, 0, 64, 64, efd, &vaddr) == 0,
              "T2: lock_handle ok");
        int64_t dt = now_ms() - t0;
        pthread_join(th, NULL);
        CHECK(dt >= 20, "T2: lock_handle waited on acquire_fence");
        CHECK(vaddr != NULL && fcntl(efd, F_GETFD) == -1, "T2: lock_handle mapped & closed fence");
        CHECK(atomic_load(&g_sync_start_calls) == 1 && atomic_load(&g_sync_rw_start_calls) == 1 &&
              atomic_load(&g_sync_end_calls) == 0,
              "T2: lock_handle issued DMA_BUF_SYNC_START|RW");

        /* Re-lock WRITE -> READ emits paired SYNC_END|RW strictly before SYNC_START|READ and keeps mapped_dirty */
        void *vaddr2 = NULL;
        CHECK(dijun_ohos_lock_handle(imp, BIONIC_AHB_USAGE_CPU_READ_OFTEN, 0, 0, 64, 64, -1, &vaddr2) == 0 &&
              vaddr2 == vaddr && atomic_load(&g_sync_start_calls) == 2 &&
              atomic_load(&g_sync_end_calls) == 1 && atomic_load(&g_sync_rw_end_calls) == 1 &&
              atomic_load(&g_sync_log_n) == 3 &&
              atomic_load(&g_sync_log[0]) == (DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW) &&
              atomic_load(&g_sync_log[1]) == (DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW) &&
              atomic_load(&g_sync_log[2]) == (DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ),
              "T2: WRITE->READ re-lock emits SYNC_END|RW before SYNC_START|READ");

        int rel = 99;
        CHECK(dijun_ohos_unlock_handle(imp, &rel) == 0 && rel == -1 &&
              atomic_load(&g_sync_end_calls) == 2 && atomic_load(&g_sync_rw_end_calls) == 2 &&
              atomic_load(&g_sync_log_n) == 4 &&
              atomic_load(&g_sync_log[3]) == (DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW),
              "T2: unlock_handle preserves mapped_dirty and emits second SYNC_END|RW");

        /* WRITE -> WRITE pairing */
        reset_sync_counters(1);
        CHECK(dijun_ohos_lock_handle(imp, BIONIC_AHB_USAGE_CPU_WRITE_OFTEN, 0, 0, 64, 64, -1, &vaddr) == 0 &&
              dijun_ohos_lock_handle(imp, BIONIC_AHB_USAGE_CPU_WRITE_OFTEN, 0, 0, 64, 64, -1, &vaddr2) == 0 &&
              dijun_ohos_unlock_handle(imp, &rel) == 0 &&
              atomic_load(&g_sync_start_calls) == 2 && atomic_load(&g_sync_end_calls) == 2 &&
              atomic_load(&g_sync_rw_start_calls) == 2 && atomic_load(&g_sync_rw_end_calls) == 2 &&
              atomic_load(&g_sync_log[0]) == (DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW) &&
              atomic_load(&g_sync_log[1]) == (DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW) &&
              atomic_load(&g_sync_log[2]) == (DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW) &&
              atomic_load(&g_sync_log[3]) == (DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW),
              "T2: lock_handle WRITE->WRITE pairing");

        /* READ -> READ pairing */
        reset_sync_counters(1);
        CHECK(dijun_ohos_lock_handle(imp, BIONIC_AHB_USAGE_CPU_READ_OFTEN, 0, 0, 64, 64, -1, &vaddr) == 0 &&
              dijun_ohos_lock_handle(imp, BIONIC_AHB_USAGE_CPU_READ_OFTEN, 0, 0, 64, 64, -1, &vaddr2) == 0 &&
              dijun_ohos_unlock_handle(imp, &rel) == 0 &&
              atomic_load(&g_sync_start_calls) == 2 && atomic_load(&g_sync_end_calls) == 2 &&
              atomic_load(&g_sync_rw_start_calls) == 0 && atomic_load(&g_sync_rw_end_calls) == 0 &&
              atomic_load(&g_sync_log[0]) == (DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ) &&
              atomic_load(&g_sync_log[1]) == (DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ) &&
              atomic_load(&g_sync_log[2]) == (DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ) &&
              atomic_load(&g_sync_log[3]) == (DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ),
              "T2: lock_handle READ->READ pairing");

        /* T2b: Read-only lock -> write re-lock upgrades PROT_READ to PROT_WRITE */
        reset_sync_counters(1);
        CHECK(dijun_ohos_lock_handle(imp, BIONIC_AHB_USAGE_CPU_READ_OFTEN, 0, 0, 64, 64, -1, &vaddr) == 0,
              "T2b: read-only lock ok");
        CHECK(dijun_ohos_lock_handle(imp, BIONIC_AHB_USAGE_CPU_WRITE_OFTEN, 0, 0, 64, 64, -1, &vaddr2) == 0 &&
              vaddr2 != NULL, "T2b: read->write re-lock upgrades mapping");
        ((volatile uint8_t *)vaddr2)[0] = 0x5AU;
        CHECK(dijun_ohos_unlock_handle(imp, &rel) == 0 &&
              atomic_load(&g_sync_start_calls) == 2 && atomic_load(&g_sync_end_calls) == 2 &&
              atomic_load(&g_sync_rw_end_calls) == 1 &&
              atomic_load(&g_sync_log[0]) == (DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ) &&
              atomic_load(&g_sync_log[1]) == (DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ) &&
              atomic_load(&g_sync_log[2]) == (DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW) &&
              atomic_load(&g_sync_log[3]) == (DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW),
              "T2b: upgraded write mapping emits paired END|READ, START|RW, END|RW");

        /* T2c: closed fence fd (POLLNVAL) does not hang or double-close */
        {
            int dead_fd = eventfd(0U, EFD_CLOEXEC | EFD_NONBLOCK);
            assert(dead_fd >= 0);
            close(dead_fd);
            CHECK(dijun_ohos_lock_handle(imp, BIONIC_AHB_USAGE_CPU_READ_OFTEN, 0, 0, 64, 64, dead_fd, &vaddr) == 0 &&
                  dijun_ohos_unlock_handle(imp, &rel) == 0,
                  "T2c: POLLNVAL/EBADF fence returns cleanly without closing dead fd");
        }

        /* T2d: multi-threaded TSan stress on imported_nh_t map_lock */
        {
            reset_sync_counters(0);
            const int vma_before = count_named_vmas("mali-r8r8");
            pthread_t workers[4];
            tsan_imp_ctx_t wctx[4];
            for (int i = 0; i < 4; ++i) {
                wctx[i].imp = imp;
                wctx[i].tid = i;
                assert(pthread_create(&workers[i], NULL, tsan_imp_lock_worker, &wctx[i]) == 0);
            }
            for (int i = 0; i < 4; ++i) pthread_join(workers[i], NULL);
            CHECK(dijun_ohos_unlock_handle(imp, &rel) == 0 &&
                  count_named_vmas("mali-r8r8") == vma_before,
                  "T2d: concurrent lock_handle/unlock_handle TSan & zero VMA leak");
        }

        /* Read-only lock then free emits SYNC_END|READ (not RW) */
        reset_sync_counters(0);
        CHECK(dijun_ohos_lock_handle(imp, BIONIC_AHB_USAGE_CPU_READ_OFTEN, 0, 0, 64, 64, -1, &vaddr) == 0,
              "T2: relock read-only before free");
        const int end_before_free = atomic_load(&g_sync_end_calls);
        CHECK(dijun_ohos_free_handle(imp) == 0 &&
              atomic_load(&g_sync_end_calls) == end_before_free + 1 &&
              atomic_load(&g_sync_rw_end_calls) == 0,
              "T2: free_handle issued DMA_BUF_SYNC_END|READ while read-only mapped");

        /* Invalid args immediately close fence without sleeping */
        int bad_efd = eventfd(0U, EFD_CLOEXEC | EFD_NONBLOCK);
        t0 = now_ms();
        CHECK(dijun_ohos_lock_handle(NULL, 0, 0, 0, 0, 0, bad_efd, &vaddr) == -EINVAL &&
              (now_ms() - t0) < 200 && fcntl(bad_efd, F_GETFD) == -1,
              "T2: invalid lock_handle closes fence immediately");

        /* dijun_test_ahb_lock delayed wait + sync */
        int afd = eventfd(0U, EFD_CLOEXEC | EFD_NONBLOCK);
        int adup = fcntl(afd, F_DUPFD_CLOEXEC, 0);
        signal_arg_t sa2 = { adup, 35 };
        assert(pthread_create(&th, NULL, delayed_signal_fn, &sa2) == 0);
        atomic_store(&g_sync_start_calls, 0);
        atomic_store(&g_sync_rw_start_calls, 0);
        t0 = now_ms();
        CHECK(dijun_test_ahb_lock(ahb, BIONIC_AHB_USAGE_CPU_WRITE_OFTEN, afd, &vaddr) == 0,
              "T2: ahb_lock ok");
        dt = now_ms() - t0;
        pthread_join(th, NULL);
        CHECK(dt >= 20 && fcntl(afd, F_GETFD) == -1 && atomic_load(&g_sync_rw_start_calls) == 1,
              "T2: ahb_lock waited, closed fence, synced START|RW");
        CHECK(dijun_test_ahb_unlock(ahb, &rel) == 0, "T2: ahb_unlock ok");

        /* T2: ahb_lock paired sync for WRITE->READ, WRITE->WRITE, READ->READ */
        reset_sync_counters(1);
        CHECK(dijun_test_ahb_lock(ahb, BIONIC_AHB_USAGE_CPU_WRITE_OFTEN, -1, &vaddr) == 0 &&
              dijun_test_ahb_lock(ahb, BIONIC_AHB_USAGE_CPU_READ_OFTEN, -1, &vaddr2) == 0 &&
              vaddr2 == vaddr &&
              dijun_test_ahb_unlock(ahb, &rel) == 0 &&
              atomic_load(&g_sync_end_calls) == 2 && atomic_load(&g_sync_rw_end_calls) == 2 &&
              atomic_load(&g_sync_log[1]) == (DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW) &&
              atomic_load(&g_sync_log[2]) == (DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ) &&
              atomic_load(&g_sync_log[3]) == (DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW),
              "T2: ahb_lock WRITE->READ pairing preserves mapped_dirty");
        reset_sync_counters(1);
        CHECK(dijun_test_ahb_lock(ahb, BIONIC_AHB_USAGE_CPU_WRITE_OFTEN, -1, &vaddr) == 0 &&
              dijun_test_ahb_lock(ahb, BIONIC_AHB_USAGE_CPU_WRITE_OFTEN, -1, &vaddr2) == 0 &&
              dijun_test_ahb_unlock(ahb, &rel) == 0 &&
              atomic_load(&g_sync_end_calls) == 2 && atomic_load(&g_sync_rw_end_calls) == 2,
              "T2: ahb_lock WRITE->WRITE pairing");
        reset_sync_counters(1);
        CHECK(dijun_test_ahb_lock(ahb, BIONIC_AHB_USAGE_CPU_READ_OFTEN, -1, &vaddr) == 0 &&
              dijun_test_ahb_lock(ahb, BIONIC_AHB_USAGE_CPU_READ_OFTEN, -1, &vaddr2) == 0 &&
              dijun_test_ahb_unlock(ahb, &rel) == 0 &&
              atomic_load(&g_sync_end_calls) == 2 && atomic_load(&g_sync_rw_end_calls) == 0,
              "T2: ahb_lock READ->READ pairing");

        /* T2d: multi-threaded TSan stress on ahb map_lock + fence poll outside map_lock */
        {
            reset_sync_counters(0);
            const int vma_before = count_named_vmas("mali-r8r8");
            pthread_t workers[4];
            tsan_ahb_ctx_t wctx[4];
            for (int i = 0; i < 4; ++i) {
                wctx[i].ahb = ahb;
                wctx[i].tid = i;
                assert(pthread_create(&workers[i], NULL, tsan_ahb_lock_worker, &wctx[i]) == 0);
            }
            for (int i = 0; i < 4; ++i) pthread_join(workers[i], NULL);
            CHECK(dijun_test_ahb_unlock(ahb, &rel) == 0 &&
                  count_named_vmas("mali-r8r8") == vma_before,
                  "T2d: concurrent ahb_lock/ahb_unlock TSan & zero VMA leak");

            int wfd = eventfd(0U, EFD_CLOEXEC | EFD_NONBLOCK);
            int wdup = fcntl(wfd, F_DUPFD_CLOEXEC, 0);
            fence_wait_ctx_t fctx;
            fctx.ahb = ahb;
            fctx.fence_fd = wfd;
            atomic_store(&fctx.entered, 0);
            pthread_t wth;
            assert(pthread_create(&wth, NULL, ahb_fence_wait_worker, &fctx) == 0);
            while (!atomic_load_explicit(&fctx.entered, memory_order_acquire)) usleep(1000);
            usleep(15000);
            int64_t bt0 = now_ms();
            void *pb = NULL;
            CHECK(dijun_test_ahb_lock(ahb, BIONIC_AHB_USAGE_CPU_READ_OFTEN, -1, &pb) == 0 && pb != NULL &&
                  dijun_test_ahb_unlock(ahb, &rel) == 0 && (now_ms() - bt0) < 50,
                  "T2d: acquire_fence poll does not hold ahb map_lock");
            uint64_t one = 1ULL;
            assert(write(wdup, &one, sizeof(one)) == (ssize_t)sizeof(one));
            close(wdup);
            pthread_join(wth, NULL);
            CHECK(dijun_test_ahb_unlock(ahb, &rel) == 0 &&
                  count_named_vmas("mali-r8r8") == vma_before,
                  "T2d: fence waiter finishes cleanly with zero VMA leak");
        }

        /* T2b: nb_map failure falls back to mmap; unlock syncs & munmaps without calling nb_unmap */
        {
            dijun_ohos_surface_ops_t fb_ops;
            memset(&fb_ops, 0, sizeof(fb_ops));
            fb_ops.nb_map = mock_nb_map_fail;
            fb_ops.nb_unmap = mock_nb_unmap_cnt;
            dijun_ohos_wsi_set_ops(&fb_ops);
            int dummy_nb = 7;
            bionic_AHardwareBuffer_t *fb_ahb = dijun_ohos_wrap_native_buffer(&dummy_nb, &bh);
            CHECK(fb_ahb != NULL, "T2b: wrap fb_ahb ok");
            atomic_store(&g_nb_unmap_calls, 0);
            atomic_store(&g_sync_end_calls, 0);
            void *p1 = NULL, *p2 = NULL;
            CHECK(dijun_test_ahb_lock(fb_ahb, BIONIC_AHB_USAGE_CPU_READ_OFTEN, -1, &p1) == 0 && p1 != NULL,
                  "T2b: nb_map fail falls back to mmap RO");
            CHECK(dijun_test_ahb_lock(fb_ahb, BIONIC_AHB_USAGE_CPU_WRITE_OFTEN, -1, &p2) == 0 && p2 != NULL,
                  "T2b: fallback mmap upgrades RO->RW");
            ((volatile uint8_t *)p2)[0] = 0xA5U;
            CHECK(dijun_test_ahb_unlock(fb_ahb, &rel) == 0 &&
                  atomic_load(&g_nb_unmap_calls) == 0 && atomic_load(&g_sync_end_calls) >= 2,
                  "T2b: fallback unlock calls SYNC_END+munmap without nb_unmap");
            ahb_rel(fb_ahb);
            dijun_ohos_wsi_set_ops(NULL);
        }
        ahb_rel(ahb);
        close(fd);
    }

    /* ---- T3: G1-D sem_ledger zero-eviction + forge refusal + OPAQUE_FD bypass ---- */
    {
        dijun_sem_ledger_reset_all();
        for (uint64_t i = 1ULL; i <= 6000ULL; ++i) {
            dijun_sem_ledger_track_create(i, 1);
            dijun_sem_ledger_on_submit(NULL, 0U, &i, 1U);
        }
        for (uint64_t i = 100001ULL; i <= 106000ULL; ++i) {
            dijun_sem_ledger_track_create(i, 0);
        }
        int evicted = 0;
        for (uint64_t i = 1ULL; i <= 6000ULL; ++i) {
            int exp = 0;
            if (dijun_sem_ledger_query(i, &exp) != DIJUN_SEM_SIGNALED || exp != 1) {
                evicted++;
            }
        }
        CHECK(evicted == 0, "T3: zero eviction across 12000 live semaphores (6000 exp + 6000 non-exp)");

        /* Non-exportable semaphore refuses eventfd(1) forge */
        int sfd = -1, synth = 1;
        drv_sem_ctx_t ctx = {0, -EPERM, 0};
        CHECK(dijun_sem_ledger_export_or_synth_fd(100001ULL, drv_sem_cb, &ctx, &sfd, &synth) == -EPERM &&
              synth == 0 && sfd == -1 && ctx.calls == 1,
              "T3: non-exportable sem refuses eventfd(1) forge and forwards to driver");

        /* Unknown & zero semaphores refuse eventfd(1) forge */
        sfd = -1; synth = 1;
        CHECK(dijun_sem_ledger_export_or_synth_fd(0xDEADBEEFULL, NULL, NULL, &sfd, &synth) == -ENOENT &&
              synth == 0 && sfd == -1,
              "T3: unknown sem with NULL driver returns -ENOENT (no forge)");
        ctx = (drv_sem_ctx_t){0, -EIO, 0};
        CHECK(dijun_sem_ledger_export_or_synth_fd(0xDEADBEEFULL, drv_sem_cb, &ctx, &sfd, &synth) == -EIO &&
              synth == 0 && sfd == -1 && ctx.calls == 1,
              "T3: unknown sem with driver returns driver rc (no forge)");
        CHECK(dijun_sem_ledger_export_or_synth_fd(0ULL, NULL, NULL, &sfd, &synth) == -ENOENT &&
              synth == 0 && sfd == -1,
              "T3: sem=0 returns -ENOENT (no forge)");

        /* Destroyed exportable sem refuses eventfd(1) forge */
        dijun_sem_ledger_track_create(0x9999ULL, 1);
        dijun_sem_ledger_track_destroy(0x9999ULL);
        CHECK(dijun_sem_ledger_export_or_synth_fd(0x9999ULL, NULL, NULL, &sfd, &synth) == -ENOENT &&
              synth == 0 && sfd == -1,
              "T3: destroyed exportable sem refuses eventfd(1) forge");

        /* Tombstone compaction churn */
        for (uint64_t i = 0ULL; i < 20000ULL; ++i) {
            uint64_t h = 0x800000ULL + i;
            dijun_sem_ledger_track_create(h, 1);
            dijun_sem_ledger_track_destroy(h);
        }
        int exp = 0;
        CHECK(dijun_sem_ledger_query(1ULL, &exp) == DIJUN_SEM_SIGNALED && exp == 1 &&
              dijun_sem_ledger_query(6000ULL, &exp) == DIJUN_SEM_SIGNALED && exp == 1,
              "T3: sentinels intact after 20000 create/destroy churn");
        dijun_sem_ledger_reset_all();

        /* wrapped_GetSemaphoreFdKHR OPAQUE_FD bypass & SYNC_FD error propagation */
        dijun_vk_test_bind_mock_backend(
            (int32_t (*)(void *, const void *, const void *, void **))(void *)mock_vk_create_dev,
            mock_vk_gdpa);
        typedef int32_t (*pfn_cd)(void *, const vk_device_create_info_t *, const void *, void **);
        typedef test_vk_pfn_t (*pfn_gdpa)(void *, const char *);
        typedef int32_t (*pfn_cs)(void *, const vk_const_hdr_t *, const void *, uint64_t *);
        typedef void (*pfn_ds)(void *, uint64_t, const void *);
        typedef int32_t (*pfn_gfd)(void *, const vk_sem_get_fd_info_t *, int *);
        typedef void (*pfn_dd)(void *, const void *);

        pfn_cd fn_cd = (pfn_cd)(void *)vk_icdGetInstanceProcAddr(NULL, "vkCreateDevice");
        pfn_gdpa fn_gdpa = (pfn_gdpa)(void *)vk_icdGetInstanceProcAddr(NULL, "vkGetDeviceProcAddr");
        CHECK(fn_cd && fn_gdpa, "T3: resolve vkCreateDevice/vkGetDeviceProcAddr");
        vk_device_create_info_t dci = { 3, 0, NULL, 0, 0, NULL, 0, NULL, 0, NULL, NULL };
        void *dev = NULL;
        CHECK(fn_cd((void *)(uintptr_t)0x1111ULL, &dci, NULL, &dev) == 0 && dev != NULL, "T3: create mock dev");
        pfn_cs fn_cs = (pfn_cs)(void *)fn_gdpa(dev, "vkCreateSemaphore");
        pfn_ds fn_ds = (pfn_ds)(void *)fn_gdpa(dev, "vkDestroySemaphore");
        pfn_gfd fn_gfd = (pfn_gfd)(void *)fn_gdpa(dev, "vkGetSemaphoreFdKHR");
        pfn_dd fn_dd = (pfn_dd)(void *)fn_gdpa(dev, "vkDestroyDevice");
        CHECK(fn_cs && fn_ds && fn_gfd && fn_dd, "T3: resolve device sem fns");
        CHECK(fn_gdpa(dev, "vkQueueSignalReleaseImageANDROID") != NULL &&
              fn_gdpa(dev, "vkQueueSignalReleaseImageANDROID") == fn_gdpa(dev, "vkQueueSignalReleaseImageOHOS") &&
              vk_icdGetInstanceProcAddr(NULL, "vkQueueSignalReleaseImageANDROID") ==
              vk_icdGetInstanceProcAddr(NULL, "vkQueueSignalReleaseImageOHOS"),
              "T3b: vkQueueSignalReleaseImageANDROID wrapped symmetrically with OHOS");

        mock_vk_exp_sem_ci_t exp_ci = { 1000077000 /* EXPORT_SEMAPHORE_CREATE_INFO */, 0, NULL, 0x10U };
        mock_vk_sem_ci_t sem_ci = { 9 /* SEMAPHORE_CREATE_INFO */, 0, &exp_ci, 0 };
        uint64_t sem = 0ULL;
        CHECK(fn_cs(dev, (const vk_const_hdr_t *)&sem_ci, NULL, &sem) == 0 && sem != 0ULL, "T3: vkCreateSemaphore exportable");

        /* OPAQUE_FD (1) bypasses sem_ledger and hits driver directly */
        atomic_store(&g_vk_drv_getfd_calls, 0);
        atomic_store(&g_vk_drv_ret, 0);
        vk_sem_get_fd_info_t gfi = { 1000079001, 0, NULL, sem, 1 /* OPAQUE_FD */ };
        int out_fd = -1;
        CHECK(fn_gfd(dev, &gfi, &out_fd) == 0 && out_fd >= 0 &&
              atomic_load(&g_vk_drv_getfd_calls) == 1 && atomic_load(&g_vk_drv_last_ht) == 1,
              "T3: OPAQUE_FD bypasses ledger and invokes driver");
        close(out_fd);

        /* SYNC_FD (0x10) on unknown sem forwards to driver & preserves VkResult (-10) */
        atomic_store(&g_vk_drv_getfd_calls, 0);
        atomic_store(&g_vk_drv_ret, -10 /* VK_ERROR_TOO_MANY_OBJECTS */);
        gfi.semaphore = 0x777777ULL;
        gfi.handleType = 0x10;
        out_fd = -1;
        CHECK(fn_gfd(dev, &gfi, &out_fd) == -10 && out_fd == -1 &&
              atomic_load(&g_vk_drv_getfd_calls) == 1,
              "T3: SYNC_FD unknown sem forwards to driver and preserves VkResult");

        fn_ds(dev, sem, NULL);
        fn_dd(dev, NULL);
        dijun_vk_test_bind_mock_backend(NULL, NULL);
        dijun_sem_ledger_reset_all();

        /* 8-thread TSan stress */
        pthread_t ths[8];
        int tids[8];
        for (int i = 0; i < 8; ++i) {
            tids[i] = i;
            assert(pthread_create(&ths[i], NULL, tsan_sem_worker, &tids[i]) == 0);
        }
        for (int i = 0; i < 8; ++i) pthread_join(ths[i], NULL);
        dijun_sem_ledger_reset_all();
    }

    const int fd_after = count_open_fds();
    CHECK(fd_base >= 0 && fd_after == fd_base, "T4: zero FD leak");

    printf("TEST_R8_R8_LANE_C_GPU_SYNC=PASS checks=%d fd_delta=%d\n",
           atomic_load(&g_checks), fd_after - fd_base);
    return 0;
}
