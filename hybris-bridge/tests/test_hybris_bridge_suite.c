/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "dijun_bionic_abi.h"
#include "dijun_bionic_loader.h"
#include "dijun_gpu_router.h"
#include "dijun_host_shim_abi.h"
#include "dijun_mali_trace.h"
#include "dijun_ohos_wsi_bridge.h"
#include "dijun_tcb.h"

#include <assert.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <pthread.h>
#include <signal.h>
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

extern int dijun_test_bionic_sem_init(bionic_sem_t *s, int pshared, unsigned val);
extern int dijun_test_bionic_sem_wait(bionic_sem_t *s);
extern int dijun_test_bionic_sem_trywait(bionic_sem_t *s);
extern int dijun_test_bionic_sem_timedwait(bionic_sem_t *s, const struct timespec *ts);
extern int dijun_test_bionic_sem_post(bionic_sem_t *s);
extern int dijun_test_bionic_sem_getvalue(bionic_sem_t *s, int *v);
extern int dijun_test_bionic_sem_destroy(bionic_sem_t *s);
extern int dijun_test_bionic_sigaction(int sig, const bionic_sigaction_t *act, bionic_sigaction_t *oldact);
extern int dijun_test_bionic_pthread_sigmask(int how, const bionic_sigset_t *s, bionic_sigset_t *o);
extern int dijun_test_bionic_sigaddset(bionic_sigset_t *s, int sig);
extern int dijun_test_bionic_sigismember(const bionic_sigset_t *s, int sig);
extern int dijun_test_bionic_prop_get(const char *k, char *v);
extern int dijun_test_bionic_prop_set(const char *k, const char *v);
extern int dijun_test_bionic_mutex_init(bionic_pthread_mutex_t *m, const bionic_pthread_mutexattr_t *a);
extern int dijun_test_bionic_mutex_lock(bionic_pthread_mutex_t *m);
extern int dijun_test_bionic_mutex_unlock(bionic_pthread_mutex_t *m);
extern int dijun_test_bionic_mutex_destroy(bionic_pthread_mutex_t *m);
extern void *dijun_test_bionic_dlopen(const char *f, int fl);
extern void *dijun_test_bionic_dlsym(void *h, const char *s);
extern int dijun_test_bionic_pthread_once(int32_t *o, void (*fn)(void));
extern void dijun_test_bionic_qsort(void *b, size_t n, size_t sz, int (*cmp)(const void *, const void *));
extern void dijun_test_bionic_prop_read_cb(const char *name,
                                           void (*cb)(void *, const char *, const char *, uint32_t),
                                           void *cookie);
extern size_t dijun_test_bionic_prop_table_audit(size_t *out_dups, size_t *out_truncs,
                                                 size_t *out_max_klen, size_t *out_max_vlen);

extern int32_t dijun_test_anw_query(const bionic_ANativeWindow_t *w, int what, int *val);
extern int32_t dijun_test_anw_queryf(const bionic_ANativeWindow_t *w, int what, float *val);
extern int32_t dijun_test_anw_dequeue(bionic_ANativeWindow_t *w, bionic_ANativeWindowBuffer_t **b, int *fd);
extern int32_t dijun_test_anw_queue(bionic_ANativeWindow_t *w, bionic_ANativeWindowBuffer_t *b, int fd);
extern int32_t dijun_test_anw_cancel(bionic_ANativeWindow_t *w, bionic_ANativeWindowBuffer_t *b, int fd);
extern int32_t dijun_test_anw_getWidth(bionic_ANativeWindow_t *w);
extern int32_t dijun_test_anw_getHeight(bionic_ANativeWindow_t *w);
extern int32_t dijun_test_anw_getFormat(bionic_ANativeWindow_t *w);
extern int32_t dijun_test_anw_getBuffersDataSpace(bionic_ANativeWindow_t *w);
extern int dijun_test_anw_perform(bionic_ANativeWindow_t *w, int op, ...);
extern int dijun_test_ahb_allocate(const bionic_AHardwareBuffer_Desc_t *d, bionic_AHardwareBuffer_t **o);
extern void dijun_test_ahb_describe(const bionic_AHardwareBuffer_t *a, bionic_AHardwareBuffer_Desc_t *d);
extern int dijun_test_ahb_lock(bionic_AHardwareBuffer_t *a, uint64_t u, int32_t f, void **p);
extern int dijun_test_ahb_unlock(bionic_AHardwareBuffer_t *a, int32_t *f);
extern bionic_AHardwareBuffer_t *dijun_test_nwb_getHardwareBuffer(bionic_ANativeWindowBuffer_t *b);

extern int AIMapper_loadIMapper(void **outIMapper);

/* Vulkan ICD test hooks from src/router/dijun_vk_dual_icd.c */
typedef void *(*test_vk_pfn_t)(void);
extern test_vk_pfn_t vk_icdGetInstanceProcAddr(void *instance, const char *pName);
extern test_vk_pfn_t vk_icdGetPhysicalDeviceProcAddr(void *instance, const char *pName);
extern void dijun_vk_test_bind_mock_backend(
    int32_t (*mock_create_dev)(void *, const void *, const void *, void **),
    test_vk_pfn_t (*mock_gdpa)(void *, const char *));
extern void dijun_vk_test_bind_mock_physdev_fns(
    void (*mock_get_pd_props2)(void *, void *),
    void (*mock_get_pd_props2_khr)(void *, void *),
    int32_t (*mock_get_pd_img_fmt_props2)(void *, const void *, void *),
    int32_t (*mock_get_pd_img_fmt_props2_khr)(void *, const void *, void *));
extern const void *dijun_vk_test_translate_pnext_alloc(const void *pnext, void **out_opaque_ctx);
extern void dijun_vk_test_translate_pnext_free(void *opaque_ctx);

static const uint8_t g_tls_seed[32] = {
    0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd,
    0x01, 0x02, 0x03, 0x04, 0x55, 0x66, 0x77, 0x88
};

static void test_tls_provider(uint32_t mod_id, const void **img, size_t *fsz, size_t *msz, size_t *al) {
    (void)mod_id;
    *img = g_tls_seed;
    *fsz = sizeof(g_tls_seed);
    *msz = 128U;
    *al = 32U;
}

static void *tcb_worker(void *arg) {
    int id = (int)(intptr_t)arg;
    uintptr_t orig = dijun_tcb_read_tp();
    for (int iter = 0; iter < 50; ++iter) {
        uintptr_t p1 = 0;
        uintptr_t btp = dijun_tcb_enter_bionic_c(&p1);
        assert(btp != 0);
        assert(p1 == orig);
        assert(dijun_tcb_read_tp() == btp);

        dijun_tlsdesc_arg_t ta = { (uint32_t)(id % 4), 0U, 4U };
        intptr_t rel = dijun_tlsdesc_resolve_c(&ta);
        const uint8_t *ptr = (const uint8_t *)(btp + rel);
        assert(ptr[0] == 0xaa && ptr[3] == 0xdd);

        uintptr_t p2 = 0;
        uintptr_t htp = dijun_tcb_enter_host_c(&p2);
        assert(p2 == btp);
        assert(htp == orig);
        assert(dijun_tcb_read_tp() == orig);

        uintptr_t p3 = 0;
        uintptr_t btp2 = dijun_tcb_enter_bionic_c(&p3);
        assert(btp2 == btp && p3 == orig);
        dijun_tcb_leave_bionic_c(p3);
        assert(dijun_tcb_read_tp() == orig);

        dijun_tcb_leave_host_c(p2);
        assert(dijun_tcb_read_tp() == btp);

        dijun_tcb_leave_bionic_c(p1);
        assert(dijun_tcb_read_tp() == orig);
    }
    dijun_tcb_reset_for_test();
    return NULL;
}

static void dummy_bionic_cb_a(void) {}
static void dummy_bionic_cb_b(void) {}

static void test_tcb_and_trampolines(void) {
    assert(DIJUN_BIONIC_TRAMP_CAP == 4096U);
    size_t before = dijun_tcb_active_count();
    dijun_tcb_register_tls_provider(test_tls_provider);
    pthread_t th[8];
    for (int i = 0; i < 8; ++i) {
        assert(pthread_create(&th[i], NULL, tcb_worker, (void *)(intptr_t)i) == 0);
    }
    for (int i = 0; i < 8; ++i) {
        pthread_join(th[i], NULL);
    }
    size_t after = dijun_tcb_active_count();
    assert(after == before);

    void *wa1 = dijun_tramp_wrap_bionic_fn((void *)dummy_bionic_cb_a);
    void *wa2 = dijun_tramp_wrap_bionic_fn((void *)dummy_bionic_cb_a);
    void *wb1 = dijun_tramp_wrap_bionic_fn((void *)dummy_bionic_cb_b);
    assert(wa1 == wa2);
    assert(dijun_tramp_bionic_used() >= 2);
    (void)wb1;
    printf("[OK] test_tcb_and_trampolines (cap=4096, 8 threads x 50 nested cycles)\n");
}

typedef struct sem_pair_ctx {
    bionic_sem_t sem_empty;
    bionic_sem_t sem_full;
    uint64_t guard_canary;
    int sum;
} sem_pair_ctx_t;

static void *sem_producer(void *arg) {
    sem_pair_ctx_t *c = (sem_pair_ctx_t *)arg;
    for (int i = 1; i <= 100; ++i) {
        assert(dijun_test_bionic_sem_wait(&c->sem_empty) == 0);
        c->sum += i;
        assert(dijun_test_bionic_sem_post(&c->sem_full) == 0);
    }
    return NULL;
}

static void test_sem_16b_and_signals(void) {
    sem_pair_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.guard_canary = 0xCAFEBABEDEADBEEFULL;
    assert(dijun_test_bionic_sem_init(&ctx.sem_empty, 0, 1) == 0);
    assert(dijun_test_bionic_sem_init(&ctx.sem_full, 0, 0) == 0);

    pthread_t prod;
    assert(pthread_create(&prod, NULL, sem_producer, &ctx) == 0);
    int total = 0;
    for (int i = 1; i <= 100; ++i) {
        assert(dijun_test_bionic_sem_wait(&ctx.sem_full) == 0);
        total = ctx.sum;
        assert(dijun_test_bionic_sem_post(&ctx.sem_empty) == 0);
    }
    pthread_join(prod, NULL);
    assert(total == 5050);
    assert(ctx.guard_canary == 0xCAFEBABEDEADBEEFULL);

    int sv = -1;
    assert(dijun_test_bionic_sem_getvalue(&ctx.sem_empty, &sv) == 0 && sv == 1);
    assert(dijun_test_bionic_sem_trywait(&ctx.sem_full) == -1);

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_nsec += 5000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    errno = 0;
    assert(dijun_test_bionic_sem_timedwait(&ctx.sem_full, &ts) == -1);
    assert(errno == ETIMEDOUT);
    dijun_test_bionic_sem_destroy(&ctx.sem_empty);
    dijun_test_bionic_sem_destroy(&ctx.sem_full);

    bionic_sigset_t s = {0};
    assert(dijun_test_bionic_sigaddset(&s, SIGUSR1) == 0);
    assert(dijun_test_bionic_sigismember(&s, SIGUSR1) == 1);
    printf("[OK] test_sem_16b_and_signals (sum=%d canary intact)\n", total);
}

static int g_sigusr1_ok = 0;
static uintptr_t g_expected_bionic_tp = 0;
static void sigusr1_bionic_cb(int sig, void *info, void *u) {
    (void)info; (void)u;
    if (sig == SIGUSR1 && dijun_tcb_read_tp() != 0) {
        g_expected_bionic_tp = dijun_tcb_read_tp();
        __atomic_store_n(&g_sigusr1_ok, 1, __ATOMIC_RELEASE);
    }
}

static int g_once_runs = 0;
static int32_t g_once_ctrl = 0;
static void once_cb(void) { __atomic_fetch_add(&g_once_runs, 1, __ATOMIC_RELAXED); }
static int cmp_i32(const void *a, const void *b) {
    int va = *(const int *)a, vb = *(const int *)b;
    return (va > vb) - (va < vb);
}

static void *mutex_race_worker(void *arg) {
    bionic_pthread_mutex_t *m = (bionic_pthread_mutex_t *)arg;
    assert(dijun_test_bionic_pthread_once(&g_once_ctrl, once_cb) == 0);
    for (int i = 0; i < 200; ++i) {
        assert(dijun_test_bionic_mutex_lock(m) == 0);
        assert(dijun_test_bionic_mutex_unlock(m) == 0);
    }
    return NULL;
}

static int g_prop_cb_seen = 0;
static void my_prop_cb(void *cookie, const char *name, const char *val, uint32_t serial) {
    (void)serial;
    int *flag = (int *)cookie;
    if (strcmp(name, "ro.hardware.vulkan") == 0 && strcmp(val, "mali") == 0) {
        *flag = 1;
    }
}

static void test_sync_sig_props_mapper(void) {
    bionic_pthread_mutex_t static_m;
    memset(&static_m, 0, sizeof(static_m));
    pthread_t th[4];
    for (int i = 0; i < 4; ++i) {
        assert(pthread_create(&th[i], NULL, mutex_race_worker, &static_m) == 0);
    }
    for (int i = 0; i < 4; ++i) pthread_join(th[i], NULL);
    assert(__atomic_load_n(&g_once_runs, __ATOMIC_RELAXED) == 1);
    assert(dijun_test_bionic_mutex_destroy(&static_m) == 0);

    int arr[6] = { 42, -5, 99, 1, 7, 0 };
    dijun_test_bionic_qsort(arr, 6, sizeof(int), cmp_i32);
    assert(arr[0] == -5 && arr[5] == 99);

    bionic_sigaction_t act, oldact;
    memset(&act, 0, sizeof(act));
    act.sa_flags = SA_SIGINFO;
    act.b_sigaction = sigusr1_bionic_cb;
    assert(dijun_test_bionic_sigaction(SIGUSR1, &act, &oldact) == 0);
    uintptr_t pre_tp = dijun_tcb_read_tp();
    kill(getpid(), SIGUSR1);
    assert(__atomic_load_n(&g_sigusr1_ok, __ATOMIC_ACQUIRE) == 1);
    assert(dijun_tcb_read_tp() == pre_tp);
    act.b_handler = SIG_DFL;
    act.sa_flags = 0;
    assert(dijun_test_bionic_sigaction(SIGUSR1, &act, NULL) == 0);
    dijun_tcb_reset_for_test();

    char pv[92] = {};
    assert(dijun_test_bionic_prop_get("ro.hardware.vulkan", pv) == 4 && strcmp(pv, "mali") == 0);
    dijun_test_bionic_prop_read_cb("ro.hardware.vulkan", my_prop_cb, &g_prop_cb_seen);
    assert(g_prop_cb_seen == 1);

    void *mh = dijun_test_bionic_dlopen("mapper.xring.so", 0);
    assert(mh != NULL);
    typedef int (*load_mapper_t)(void **);
    load_mapper_t lm = (load_mapper_t)dijun_test_bionic_dlsym(mh, "AIMapper_loadIMapper");
    assert(lm != NULL);
    void *v5 = NULL;
    assert(lm(&v5) == 0 && v5 != NULL);
    printf("[OK] test_sync_sig_props_mapper (TSan mutex+once+signal+mapper.v5)\n");
}

/* Mock OHOS NativeWindow + NativeBuffer for zero-copy WSI & AIMapper v5 tests */
typedef struct mock_nw {
    int width;
    int height;
    int format;
    int queued;
    int aborted;
    int32_t last_rect_count;
    dijun_ohos_rect_t last_rects[16];
    dijun_ohos_buffer_handle_t bh;
} mock_nw_t;

static mock_nw_t g_mock_nw;
static int32_t mock_nw_ref(void *o) { (void)o; return 0; }
static int32_t mock_nw_unref(void *o) { (void)o; return 0; }
static int32_t mock_nw_handle_opt(void *w, int code, ...) {
    mock_nw_t *m = (mock_nw_t *)w;
    __builtin_va_list ap;
    __builtin_va_start(ap, code);
    if (code == DIJUN_OHOS_GET_BUFFER_GEOMETRY) {
        int32_t *oh = __builtin_va_arg(ap, int32_t *);
        int32_t *ow = __builtin_va_arg(ap, int32_t *);
        *oh = m->height;
        *ow = m->width;
    } else if (code == DIJUN_OHOS_SET_BUFFER_GEOMETRY) {
        m->width = __builtin_va_arg(ap, int32_t);
        m->height = __builtin_va_arg(ap, int32_t);
    } else if (code == DIJUN_OHOS_GET_FORMAT) {
        int32_t *of = __builtin_va_arg(ap, int32_t *);
        *of = m->format;
    }
    __builtin_va_end(ap);
    return 0;
}
static int32_t mock_nw_req(void *w, void **out_nwb, int *out_fence) {
    (void)w;
    *out_nwb = &g_mock_nw.bh;
    *out_fence = -1;
    return 0;
}
static int32_t mock_nw_flush(void *w, void *nwb, int fence, dijun_ohos_region_t reg) {
    (void)nwb;
    if (fence >= 0) close(fence);
    mock_nw_t *m = (mock_nw_t *)w;
    m->last_rect_count = reg.rectNumber;
    if (reg.rects && reg.rectNumber > 0) {
        size_t copy_n = (size_t)reg.rectNumber;
        if (copy_n > 16U) copy_n = 16U;
        memcpy(m->last_rects, reg.rects, copy_n * sizeof(dijun_ohos_rect_t));
    }
    m->queued++;
    return 0;
}
static int32_t mock_nw_abort(void *w, void *nwb) {
    (void)nwb;
    ((mock_nw_t *)w)->aborted++;
    return 0;
}
static dijun_ohos_buffer_handle_t *mock_nw_get_bh(void *nwb) {
    return (dijun_ohos_buffer_handle_t *)nwb;
}

typedef struct aimapper_v5_view {
    uint32_t version;
    uint32_t pad0;
    int (*importBuffer)(const void *, void **);
    int (*freeBuffer)(void *);
    int (*getTransportSize)(void *, uint32_t *, uint32_t *);
    int (*lock)(void *, uint64_t, aimapper_rect_t, int, void **);
    int (*unlock)(void *, int *);
    int (*flushLockedBuffer)(void *);
    int (*rereadLockedBuffer)(void *);
    int32_t (*getMetadata)(void *, aimapper_metadata_type_t, void *, size_t);
    int32_t (*getStandardMetadata)(void *, int64_t, void *, size_t);
} aimapper_v5_view_t;

static void test_wsi_ahb_and_aimapper(void) {
    int mfd = memfd_create("mock_ohos_buf", MFD_CLOEXEC);
    assert(mfd >= 0);
    assert(ftruncate(mfd, 16384) == 0);
    memset(&g_mock_nw, 0, sizeof(g_mock_nw));
    g_mock_nw.width = 0;
    g_mock_nw.height = 0;
    g_mock_nw.format = DIJUN_OHOS_FMT_RGBA_8888;
    g_mock_nw.bh.fd = mfd;
    g_mock_nw.bh.width = 64;
    g_mock_nw.bh.height = 64;
    g_mock_nw.bh.stride = 256;
    g_mock_nw.bh.size = 16384;
    g_mock_nw.bh.format = DIJUN_OHOS_FMT_RGBA_8888;
    g_mock_nw.bh.usage = DIJUN_HBM_USE_HW_RENDER;

    dijun_ohos_surface_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.nw_ref = mock_nw_ref;
    ops.nw_unref = mock_nw_unref;
    ops.nw_handle_opt = mock_nw_handle_opt;
    ops.nw_request_buffer = mock_nw_req;
    ops.nw_flush_buffer = mock_nw_flush;
    ops.nw_abort_buffer = mock_nw_abort;
    ops.nw_get_buffer_handle = mock_nw_get_bh;
    dijun_ohos_wsi_set_ops(&ops);

    bionic_ANativeWindow_t *anw = dijun_ohos_wrap_window(&g_mock_nw);
    assert(anw != NULL);
    assert(g_mock_nw.width == 1 && g_mock_nw.height == 1);
    int qv = 0;
    float qf = 0.0f;
    assert(dijun_test_anw_query(anw, BIONIC_NW_WIDTH, &qv) == 0 && qv == 1);
    assert(dijun_test_anw_queryf(anw, BIONIC_NW_REFRESH_RATE_F, &qf) == 0 && qf == 120.0f);

    bionic_ANativeWindowBuffer_t *nwb1 = NULL, *nwb2 = NULL;
    int f1 = -1, f2 = -1;
    assert(dijun_test_anw_dequeue(anw, &nwb1, &f1) == 0 && nwb1 != NULL);
    assert(dijun_test_nwb_getHardwareBuffer(nwb1) != NULL);
    assert(dijun_test_anw_queue(anw, nwb1, f1) == 0 && g_mock_nw.queued == 1);
    assert(dijun_test_anw_dequeue(anw, &nwb2, &f2) == 0 && nwb2 != NULL);
    assert(dijun_test_anw_cancel(anw, nwb2, f2) == 0 && g_mock_nw.aborted == 1);
    dijun_ohos_release_wrapped_window(anw);
    close(mfd);

    dijun_ohos_wsi_set_ops(NULL);
    bionic_AHardwareBuffer_Desc_t desc = { 30, 16, 1, BIONIC_AHB_FMT_R8G8B8A8_UNORM,
                                           BIONIC_AHB_USAGE_CPU_WRITE_OFTEN | BIONIC_AHB_USAGE_GPU_SAMPLED,
                                           0, 0, 0 };
    bionic_AHardwareBuffer_t *ahb = NULL;
    assert(dijun_test_ahb_allocate(&desc, &ahb) == 0 && ahb != NULL);
    bionic_AHardwareBuffer_Desc_t outd = {};
    dijun_test_ahb_describe(ahb, &outd);
    /* Width=30 aligns up to stride_px=32! */
    assert(outd.width == 30 && outd.height == 16 && outd.stride == 32);

    const dijun_host_shim_callbacks_t *cbs = dijun_host_get_shim_callbacks();
    void *raw_nh = NULL;
    uint32_t stride_px = 0;
    assert(cbs->alloc_native_handle(30, 16, BIONIC_AHB_FMT_R8G8B8A8_UNORM,
                                    BIONIC_AHB_USAGE_CPU_WRITE_OFTEN, 1, &raw_nh, &stride_px) == 0);
    assert(stride_px == 32U);
    void *v5p = NULL;
    assert(AIMapper_loadIMapper(&v5p) == 0);
    aimapper_v5_view_t *v5 = (aimapper_v5_view_t *)v5p;
    assert(v5->version == 5U);
    void *imp = NULL;
    assert(v5->importBuffer(raw_nh, &imp) == 0 && imp != NULL);

    uint64_t w_meta = 0;
    uint32_t s_meta = 0;
    assert(v5->getStandardMetadata(imp, 3, &w_meta, sizeof(w_meta)) == 8 && w_meta == 30ULL);
    /* Bug #3B: STD_META_STRIDE (23 = 0x17) MUST return aligned pixel stride 32, NOT width 30! */
    assert(v5->getStandardMetadata(imp, 23, &s_meta, sizeof(s_meta)) == 4 && s_meta == 32U);
    assert(v5->getStandardMetadata(imp, 24, &s_meta, sizeof(s_meta)) == -7);

    /* Verify Mali 0x1086aec getMetadata (+0x40) 69-byte AOSP Gralloc4 header */
    uint8_t framed[256] = {0};
    aimapper_metadata_type_t mt_usage = { "android.hardware.graphics.common.StandardMetadataType", 9 };
    int32_t flen = v5->getMetadata(imp, mt_usage, framed, sizeof(framed));
    assert(flen == 69 + 8);
    uint64_t hdr_slen = 0;
    memcpy(&hdr_slen, framed, 8);
    assert(hdr_slen == 53ULL);
    assert(memcmp(framed + 8, "android.hardware.graphics.common.StandardMetadataType", 53) == 0);

    assert(v5->freeBuffer(imp) == 0);
    if (raw_nh) {
        const bionic_native_handle_t *nh = (const bionic_native_handle_t *)raw_nh;
        if (nh->numFds > 0 && nh->data[0] >= 0) close(nh->data[0]);
        free(raw_nh);
    }
    void (*rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_release");
    assert(rel != NULL);
    rel(ahb);
    printf("[OK] test_wsi_ahb_and_aimapper (aligned STD_META_STRIDE=32!=30 + 69B Gralloc4 header)\n");
}

/* Fix 5: NV12, NV21, P010, AFBC modifier, and MetaBalls sub-resolution / stride boundary tests */
static void test_aimapper_yuv_afbc_and_metaballs_stride(void) {
    void *v5p = NULL;
    assert(AIMapper_loadIMapper(&v5p) == 0);
    aimapper_v5_view_t *v5 = (aimapper_v5_view_t *)v5p;
    void (*rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_release");
    const bionic_native_handle_t *(*get_nh)(const bionic_AHardwareBuffer_t *) =
        (const bionic_native_handle_t *(*)(const bionic_AHardwareBuffer_t *))
        dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_getNativeHandle");

    /* 1. VC8000D 4K P010 zero-copy BufferHandle (3840x2160, byte stride=7680, 10-bit MSB) */
    int fd_p010 = memfd_create("vc8000d_p010", MFD_CLOEXEC);
    assert(fd_p010 >= 0 && ftruncate(fd_p010, 7680 * 2160 + 7680 * 1080) == 0);
    dijun_ohos_buffer_handle_t bh_p010;
    memset(&bh_p010, 0, sizeof(bh_p010));
    bh_p010.fd = fd_p010;
    bh_p010.width = 3840;
    bh_p010.height = 2160;
    bh_p010.stride = 7680; /* 3840 * 2B */
    bh_p010.size = 7680 * 2160 + 7680 * 1080;
    bh_p010.format = DIJUN_OHOS_FMT_YCBCR_P010;
    bh_p010.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;

    bionic_AHardwareBuffer_t *ahb_p010 = dijun_ohos_wrap_native_buffer(NULL, &bh_p010);
    assert(ahb_p010 != NULL);
    dijun_shim_buffer_meta_t mp = {};
    assert(dijun_ohos_query_handle_meta(get_nh(ahb_p010), &mp) == 0);
    assert(mp.plane_count == 2U);
    assert(mp.stride_px == 3840U && mp.stride_bytes == 7680U);
    assert(mp.plane_offsets[0] == 0ULL && mp.plane_strides[0] == 7680ULL);
    assert(mp.plane_offsets[1] == 7680ULL * 2160ULL && mp.plane_strides[1] == 7680ULL);
    assert(mp.chroma_h_siting == 3U); /* COSITED_HORIZONTAL */

    uint8_t pl_buf[512] = {0};
    int32_t pl_len = v5->getStandardMetadata((void *)get_nh(ahb_p010), 15, pl_buf, sizeof(pl_buf));
    assert(pl_len > 100);
    uint64_t num_planes = 0;
    memcpy(&num_planes, pl_buf, 8);
    assert(num_planes == 2ULL);

    uint8_t cs_buf[128] = {0};
    int32_t cs_len = v5->getStandardMetadata((void *)get_nh(ahb_p010), 14, cs_buf, sizeof(cs_buf));
    assert(cs_len == 61); /* 8 + 45 ("android.hardware.graphics.common.ChromaSiting") + 8 */
    uint8_t lin_comp[128] = {0};
    int32_t lin_comp_len = v5->getStandardMetadata((void *)get_nh(ahb_p010), 12, lin_comp, sizeof(lin_comp));
    assert(lin_comp_len == 60); /* 8 + 44 ("android.hardware.graphics.common.Compression") + 8 */
    assert(memcmp(lin_comp + 8, "android.hardware.graphics.common.Compression", 44) == 0);
    uint64_t lin_comp_val = 99ULL;
    memcpy(&lin_comp_val, lin_comp + 52, 8);
    assert(lin_comp_val == 0ULL);
    rel(ahb_p010);
    close(fd_p010);

    /* 2. NV12 + DPU D1+ compliant ARM AFBC modifier BufferHandle (no SPARSE, no YTR, single-plane) */
    union {
        uint8_t raw[sizeof(dijun_ohos_buffer_handle_t) + 4 * sizeof(int32_t)];
        dijun_ohos_buffer_handle_t bh;
    } u_afbc;
    memset(&u_afbc, 0, sizeof(u_afbc));
    uint64_t afbc_mod = DIJUN_DRM_FORMAT_MOD_ARM_AFBC(DIJUN_AFBC_MOD_BLOCK_16x16 | DIJUN_AFBC_MOD_TILED);
    u_afbc.bh.fd = -1;
    u_afbc.bh.width = 1920;
    u_afbc.bh.height = 1080;
    u_afbc.bh.stride = 1920;
    u_afbc.bh.size = 3133440;
    u_afbc.bh.format = DIJUN_OHOS_FMT_YCBCR_420_SP; /* NV12 */
    u_afbc.bh.usage = DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_HW_COMPOSER;
    u_afbc.bh.reserveInts = 3U;
    u_afbc.bh.reserve[0] = DIJUN_BH_RESERVE_MOD_MAGIC;
    u_afbc.bh.reserve[1] = (int32_t)(afbc_mod & 0xffffffffULL);
    u_afbc.bh.reserve[2] = (int32_t)(afbc_mod >> 32);

    bionic_AHardwareBuffer_t *ahb_afbc = dijun_ohos_wrap_native_buffer(NULL, &u_afbc.bh);
    assert(ahb_afbc != NULL);
    uint64_t got_mod = 0;
    assert(v5->getStandardMetadata((void *)get_nh(ahb_afbc), 8, &got_mod, sizeof(got_mod)) == 8);
    assert(got_mod == afbc_mod);
    uint8_t comp_buf[128] = {0};
    int32_t comp_len = v5->getStandardMetadata((void *)get_nh(ahb_afbc), 12, comp_buf, sizeof(comp_buf));
    assert(comp_len == 40); /* 8 + 24 ("arm.graphics.Compression") + 8 */
    uint64_t comp_slen = 0, comp_val = 99ULL;
    memcpy(&comp_slen, comp_buf, 8);
    memcpy(&comp_val, comp_buf + 32, 8);
    /* OS4 mapper.xring.so arm.graphics.Compression: 0 = AFBC, 1 = AFRC */
    assert(comp_slen == 24ULL && memcmp(comp_buf + 8, "arm.graphics.Compression", 24) == 0 && comp_val == 0ULL);
    uint8_t afbc_pl[512] = {0};
    assert(v5->getStandardMetadata((void *)get_nh(ahb_afbc), 15, afbc_pl, sizeof(afbc_pl)) > 80);
    uint64_t afbc_planes = 0;
    memcpy(&afbc_planes, afbc_pl, 8);
    assert(afbc_planes == 1ULL);
    rel(ahb_afbc);

    /* 2b. 1440x3200 RGBA_8888 OS4 0x071 AFBC PlaneLayout matches OS4 mapper.xring.so:
     *     widthInSamples=1440 (non-TILED 16px-aligned), heightInSamples=3200, strideInBytes=0, totalSizeInBytes=0x11db000 (excl. tail pages) */
    {
        union {
            uint8_t raw[sizeof(dijun_ohos_buffer_handle_t) + 4 * sizeof(int32_t)];
            dijun_ohos_buffer_handle_t bh;
        } u_rgb_afbc;
        memset(&u_rgb_afbc, 0, sizeof(u_rgb_afbc));
        uint64_t mod_071 = 0x0800000000000071ULL;
        u_rgb_afbc.bh.fd = -1;
        u_rgb_afbc.bh.width = 1440;
        u_rgb_afbc.bh.height = 3200;
        u_rgb_afbc.bh.stride = 5760;
        u_rgb_afbc.bh.size = 0x11dd000; /* 0x11db000 + 4K dummy zero + 4K MetadataPage */
        u_rgb_afbc.bh.format = DIJUN_OHOS_FMT_RGBA_8888;
        u_rgb_afbc.bh.usage = DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_HW_COMPOSER;
        u_rgb_afbc.bh.reserveInts = 4U;
        u_rgb_afbc.bh.reserve[0] = DIJUN_BH_RESERVE_MOD_MAGIC;
        u_rgb_afbc.bh.reserve[1] = (int32_t)(mod_071 & 0xffffffffULL);
        u_rgb_afbc.bh.reserve[2] = (int32_t)(mod_071 >> 32);
        u_rgb_afbc.bh.reserve[3] = 0x47000;
        bionic_AHardwareBuffer_t *ahb_r = dijun_ohos_wrap_native_buffer(NULL, &u_rgb_afbc.bh);
        assert(ahb_r != NULL);
        dijun_shim_buffer_meta_t mr = {};
        assert(dijun_ohos_query_handle_meta(get_nh(ahb_r), &mr) == 0);
        assert(mr.drm_modifier == mod_071);
        assert(mr.plane_count == 1U && mr.plane_strides[0] == 0ULL && mr.plane_sizes[0] == 0x11db000ULL);
        uint8_t pl_buf[512] = {0};
        int32_t pl_len = v5->getStandardMetadata((void *)get_nh(ahb_r), 15, pl_buf, sizeof(pl_buf));
        assert(pl_len > 64);
        /* Tail of PlaneLayout (last 8 uint64_t fields): offset, sampleInc, stride, width, height, totalSize, hsub, vsub */
        uint64_t pl_tail[8] = {0};
        memcpy(pl_tail, pl_buf + pl_len - 64, 64);
        assert(pl_tail[0] == 0ULL);          /* offsetInBytes */
        assert(pl_tail[1] == 0ULL);          /* sampleIncrementInBits */
        assert(pl_tail[2] == 0ULL);          /* strideInBytes */
        assert(pl_tail[3] == 1440ULL);       /* widthInSamples (non-TILED 16px-aligned) */
        assert(pl_tail[4] == 3200ULL);       /* heightInSamples (non-TILED 16px-aligned) */
        assert(pl_tail[5] == 0x11db000ULL);  /* totalSizeInBytes (excl. tail pages) */
        assert(pl_tail[6] == 1ULL && pl_tail[7] == 1ULL);
        uint64_t std_w = 0, std_h = 0;
        assert(v5->getStandardMetadata((void *)get_nh(ahb_r), 3, &std_w, 8) == 8 && std_w == 1440ULL);
        assert(v5->getStandardMetadata((void *)get_nh(ahb_r), 4, &std_h, 8) == 8 && std_h == 3200ULL);
        rel(ahb_r);
    }

    /* 3. MetaBalls 60% sub-resolution (864x1920) & pixel-stride-vs-byte-pitch guard */
    dijun_ohos_buffer_handle_t bh_mb;
    memset(&bh_mb, 0, sizeof(bh_mb));
    bh_mb.fd = -1;
    bh_mb.width = 864;
    bh_mb.height = 1920;
    bh_mb.stride = 864; /* Buggy pixel stride instead of 3456 byte stride! */
    bh_mb.size = 0;
    bh_mb.format = DIJUN_OHOS_FMT_RGBA_8888;
    bh_mb.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_TEXTURE;

    bionic_AHardwareBuffer_t *ahb_mb = dijun_ohos_wrap_native_buffer(NULL, &bh_mb);
    assert(ahb_mb != NULL);
    dijun_shim_buffer_meta_t mmb = {};
    assert(dijun_ohos_query_handle_meta(get_nh(ahb_mb), &mmb) == 0);
    assert(mmb.stride_bytes == 3456U && mmb.stride_px == 864U);
    assert(mmb.allocation_size == 3456ULL * 1920ULL);
    rel(ahb_mb);

    printf("[OK] test_aimapper_yuv_afbc_and_metaballs_stride (P010 + NV12 AFBC + MetaBalls 864->3456B guard)\n");
}

/* Warning 1: Read-only PROT_READ + PROT_NONE guard page test for 128B unknown pNext structs */
typedef struct unk_128b_ext {
    int32_t     sType;
    uint32_t    pad;
    const void *pNext;
    uint8_t     payload[112];
} unk_128b_ext_t;
_Static_assert(sizeof(unk_128b_ext_t) == 128U, "Unknown test struct must be 128B");

typedef struct ext_mem_node_test {
    int32_t     sType;
    uint32_t    pad;
    const void *pNext;
    uint32_t    handleTypes;
    uint32_t    pad1;
} ext_mem_node_test_t;

static void test_vulkan_const_readonly_pnext(void) {
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_sz = (ps > 0) ? (size_t)ps : 4096U;
    uint8_t *pages = (uint8_t *)mmap(NULL, page_sz * 2U, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(pages != MAP_FAILED);
    /* Make page 1 an unmapped-equivalent PROT_NONE guard page! */
    assert(mprotect(pages + page_sz, page_sz, PROT_NONE) == 0);

    /* Case A: 128B unknown struct placed right against the PROT_NONE boundary (no OHOS nodes) */
    unk_128b_ext_t *unk_edge = (unk_128b_ext_t *)(pages + page_sz - sizeof(unk_128b_ext_t));
    unk_edge->sType = 0x77770001;
    unk_edge->pad = 0U;
    unk_edge->pNext = NULL;
    for (size_t i = 0; i < sizeof(unk_edge->payload); ++i) {
        unk_edge->payload[i] = (uint8_t)(0xA5U ^ (uint8_t)i);
    }
    assert(mprotect(pages, page_sz, PROT_READ) == 0);

    void *ctx_a = NULL;
    const void *res_a = dijun_vk_test_translate_pnext_alloc(unk_edge, &ctx_a);
    assert(res_a == (const void *)unk_edge);
    dijun_vk_test_translate_pnext_free(ctx_a);

    /* Case B: OHOS node (on PROT_READ page) -> 128B unknown tail node (against PROT_NONE boundary) */
    assert(mprotect(pages, page_sz, PROT_READ | PROT_WRITE) == 0);
    ext_mem_node_test_t *ohos_head = (ext_mem_node_test_t *)(pages + 64U);
    ohos_head->sType = 1000072001; /* VK_STYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO */
    ohos_head->pad = 0U;
    ohos_head->pNext = unk_edge;
    ohos_head->handleTypes = 0x00002000U; /* VK_EXT_MEM_HANDLE_OHOS_NB */
    ohos_head->pad1 = 0U;
    assert(mprotect(pages, page_sz, PROT_READ) == 0);

    void *ctx_b = NULL;
    const ext_mem_node_test_t *res_b =
        (const ext_mem_node_test_t *)dijun_vk_test_translate_pnext_alloc(ohos_head, &ctx_b);
    assert(res_b != NULL && res_b != ohos_head);
    assert(res_b->handleTypes == 0x00000400U); /* VK_EXT_MEM_HANDLE_ANDROID_AHB */
    assert(res_b->pNext == (const void *)unk_edge);
    const unk_128b_ext_t *tail_b = (const unk_128b_ext_t *)res_b->pNext;
    assert(memcmp(tail_b->payload, unk_edge->payload, sizeof(unk_edge->payload)) == 0);
    dijun_vk_test_translate_pnext_free(ctx_b);

    /* Case C: 128B unknown prefix node (right against PROT_NONE boundary on PROT_READ page!)
     *         -> OHOS node (on PROT_READ page) -> second 128B unknown tail node (on PROT_READ page)! */
    assert(mprotect(pages, page_sz, PROT_READ | PROT_WRITE) == 0);
    unk_128b_ext_t *unk_tail2 = (unk_128b_ext_t *)(pages + 256U);
    unk_tail2->sType = 0x77770002;
    unk_tail2->pad = 0U;
    unk_tail2->pNext = NULL;
    for (size_t i = 0; i < sizeof(unk_tail2->payload); ++i) {
        unk_tail2->payload[i] = (uint8_t)(0x5AU ^ (uint8_t)i);
    }
    ohos_head->pNext = unk_tail2;
    unk_edge->pNext = ohos_head;
    /* Freeze the ENTIRE page to strict PROT_READ: any in-place mutation causes instant SIGSEGV! */
    assert(mprotect(pages, page_sz, PROT_READ) == 0);

    void *ctx_c = NULL;
    const unk_128b_ext_t *res_c =
        (const unk_128b_ext_t *)dijun_vk_test_translate_pnext_alloc(unk_edge, &ctx_c);
    assert(res_c != NULL && res_c != unk_edge);
    assert(res_c->sType == 0x77770001);
    /* Verify zero 16B truncation: all 112 payload bytes (bytes 16..127) must match verbatim! */
    assert(memcmp(res_c->payload, unk_edge->payload, sizeof(unk_edge->payload)) == 0);
    /* Verify original PROT_READ node's pNext was untouched */
    assert(unk_edge->pNext == ohos_head);
    const ext_mem_node_test_t *mid_c = (const ext_mem_node_test_t *)res_c->pNext;
    assert(mid_c != NULL && mid_c != ohos_head && mid_c->handleTypes == 0x00000400U);
    assert(mid_c->pNext == (const void *)unk_tail2);
    dijun_vk_test_translate_pnext_free(ctx_c);

    assert(munmap(pages, page_sz * 2U) == 0);
    printf("[OK] test_vulkan_const_readonly_pnext (PROT_READ + PROT_NONE guard page, 128B intact, 0 SIGSEGV)\n");
}

/* Fix 3: Multi-VkDevice + vkGetDeviceQueue/2 + vkQueueSubmit2/KHR + 16-bucket concurrent test */
typedef struct mock_vk_dev_obj {
    int id;
    int submit2_calls;
    int submit2_khr_calls;
    int destroyed;
    uint64_t next_sem;
} mock_vk_dev_obj_t;

typedef struct mock_vk_queue_obj {
    mock_vk_dev_obj_t *owner;
    int qidx;
} mock_vk_queue_obj_t;

static mock_vk_dev_obj_t g_mdev_a, g_mdev_b;
static mock_vk_queue_obj_t g_mq_a, g_mq_b;

static int32_t mock_vk_create_dev(void *pd, const void *ci, const void *alloc, void **out_dev) {
    (void)ci; (void)alloc;
    mock_vk_dev_obj_t * pick = (pd == (void *)0x1) ? &g_mdev_a : &g_mdev_b;
    *out_dev = pick;
    return 0;
}
static void mock_vk_destroy_dev_a(void *dev, const void *alloc) {
    (void)alloc;
    ((mock_vk_dev_obj_t *)dev)->destroyed++;
}
static void mock_vk_destroy_dev_b(void *dev, const void *alloc) {
    (void)alloc;
    ((mock_vk_dev_obj_t *)dev)->destroyed += 10;
}
static void mock_vk_get_q_a(void *dev, uint32_t qfi, uint32_t qi, void **pq) {
    (void)qfi; (void)qi;
    g_mq_a.owner = (mock_vk_dev_obj_t *)dev;
    g_mq_a.qidx = 0;
    *pq = &g_mq_a;
}
static void mock_vk_get_q2_b(void *dev, const void *info, void **pq) {
    (void)info;
    g_mq_b.owner = (mock_vk_dev_obj_t *)dev;
    g_mq_b.qidx = 1;
    *pq = &g_mq_b;
}
static int32_t mock_vk_create_sem(void *dev, const void *ci, const void *al, uint64_t *sem) {
    (void)ci; (void)al;
    mock_vk_dev_obj_t *d = (mock_vk_dev_obj_t *)dev;
    *sem = ++d->next_sem;
    return 0;
}
static void mock_vk_destroy_sem(void *dev, uint64_t sem, const void *al) {
    (void)dev; (void)sem; (void)al;
}
static int32_t mock_vk_qsubmit2_a(void *q, uint32_t cnt, const void *subs, uint64_t fence) {
    (void)cnt; (void)subs; (void)fence;
    mock_vk_queue_obj_t *mq = (mock_vk_queue_obj_t *)q;
    assert(mq == &g_mq_a && mq->owner == &g_mdev_a);
    mq->owner->submit2_calls++;
    return 0;
}
static int32_t mock_vk_qsubmit2_khr_b(void *q, uint32_t cnt, const void *subs, uint64_t fence) {
    (void)cnt; (void)subs; (void)fence;
    mock_vk_queue_obj_t *mq = (mock_vk_queue_obj_t *)q;
    assert(mq == &g_mq_b && mq->owner == &g_mdev_b);
    mq->owner->submit2_khr_calls++;
    return 0;
}

static test_vk_pfn_t mock_vk_gdpa(void *dev, const char *name) {
    int is_a = (dev == &g_mdev_a);
    if (strcmp(name, "vkDestroyDevice") == 0) {
        return (test_vk_pfn_t)(is_a ? mock_vk_destroy_dev_a : mock_vk_destroy_dev_b);
    }
    if (strcmp(name, "vkGetDeviceQueue") == 0 && is_a) return (test_vk_pfn_t)mock_vk_get_q_a;
    if (strcmp(name, "vkGetDeviceQueue2") == 0 && !is_a) return (test_vk_pfn_t)mock_vk_get_q2_b;
    if (strcmp(name, "vkCreateSemaphore") == 0) return (test_vk_pfn_t)mock_vk_create_sem;
    if (strcmp(name, "vkDestroySemaphore") == 0) return (test_vk_pfn_t)mock_vk_destroy_sem;
    if (strcmp(name, "vkQueueSubmit2") == 0 && is_a) return (test_vk_pfn_t)mock_vk_qsubmit2_a;
    if (strcmp(name, "vkQueueSubmit2KHR") == 0 && !is_a) return (test_vk_pfn_t)mock_vk_qsubmit2_khr_b;
    return NULL;
}

typedef struct test_sem_sub_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint64_t semaphore;
    uint64_t value;
    uint64_t stageMask;
    uint32_t deviceIndex;
    uint32_t pad1;
} test_sem_sub_info_t;

typedef struct test_sub_info2 {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint32_t flags;
    uint32_t waitCnt;
    const test_sem_sub_info_t *pWaits;
    uint32_t cmdCnt;
    uint32_t pad1;
    const void *pCmds;
    uint32_t sigCnt;
    uint32_t pad2;
    const test_sem_sub_info_t *pSigs;
} test_sub_info2_t;

static int bucket_drv_fd_cb(uint64_t sem, int *out_fd, void *ctx) {
    (void)sem; (void)ctx;
    *out_fd = eventfd(1U, EFD_CLOEXEC | EFD_NONBLOCK);
    return (*out_fd >= 0) ? 0 : -1;
}

static void *sem_bucket_worker(void *arg) {
    uint64_t tid = (uint64_t)(uintptr_t)arg;
    for (uint64_t i = 1; i <= 200ULL; ++i) {
        uint64_t h = (tid << 24) | (i * 0x9e37ULL);
        dijun_sem_ledger_track_create(h, 1);
        assert(dijun_sem_ledger_query(h, NULL) == DIJUN_SEM_RESET);
        dijun_sem_ledger_on_submit(NULL, 0, &h, 1);
        assert(dijun_sem_ledger_query(h, NULL) == DIJUN_SEM_SIGNALED);
        int fd = -1, synth = -1;
        assert(dijun_sem_ledger_export_or_synth_fd(h, bucket_drv_fd_cb, NULL, &fd, &synth) == 0);
        assert(synth == 0 && fd >= 0);
        close(fd);
        assert(dijun_sem_ledger_query(h, NULL) == DIJUN_SEM_RESET);
        dijun_sem_ledger_track_destroy(h);
    }
    return NULL;
}

static void test_vulkan_multidev_and_submit2_concurrency(void) {
    dijun_sem_ledger_reset_all();
    memset(&g_mdev_a, 0, sizeof(g_mdev_a));
    memset(&g_mdev_b, 0, sizeof(g_mdev_b));
    g_mdev_a.id = 1; g_mdev_a.next_sem = 0x10000ULL;
    g_mdev_b.id = 2; g_mdev_b.next_sem = 0x20000ULL;

    dijun_vk_test_bind_mock_backend(mock_vk_create_dev, mock_vk_gdpa);

    typedef int32_t (*pfn_create_dev)(void *, const void *, const void *, void **);
    typedef test_vk_pfn_t (*pfn_gdpa)(void *, const char *);
    typedef void (*pfn_destroy_dev)(void *, const void *);
    typedef void (*pfn_get_q)(void *, uint32_t, uint32_t, void **);
    typedef void (*pfn_get_q2)(void *, const void *, void **);
    typedef int32_t (*pfn_create_sem)(void *, const void *, const void *, uint64_t *);
    typedef void (*pfn_destroy_sem)(void *, uint64_t, const void *);
    typedef int32_t (*pfn_qsub2)(void *, uint32_t, const test_sub_info2_t *, uint64_t);

    pfn_create_dev fn_cdev = (pfn_create_dev)vk_icdGetInstanceProcAddr(NULL, "vkCreateDevice");
    pfn_gdpa fn_gdpa = (pfn_gdpa)vk_icdGetInstanceProcAddr(NULL, "vkGetDeviceProcAddr");
    assert(fn_cdev != NULL && fn_gdpa != NULL);

    struct {
        int32_t sType; uint32_t pad0; const void *pNext; uint32_t flags;
        uint32_t qcnt; const void *pq; uint32_t lcnt; const char *const *pl;
        uint32_t ecnt; const char *const *pe; const void *pf;
    } dci = { 3, 0, NULL, 0, 0, NULL, 0, NULL, 0, NULL, NULL };

    void *devA = NULL, *devB = NULL;
    assert(fn_cdev((void *)0x1, &dci, NULL, &devA) == 0 && devA == &g_mdev_a);
    assert(fn_cdev((void *)0x2, &dci, NULL, &devB) == 0 && devB == &g_mdev_b);

    pfn_get_q fn_gq_a = (pfn_get_q)fn_gdpa(devA, "vkGetDeviceQueue");
    pfn_get_q2 fn_gq2_b = (pfn_get_q2)fn_gdpa(devB, "vkGetDeviceQueue2");
    assert(fn_gq_a != NULL && fn_gq2_b != NULL);
    void *qA = NULL, *qB = NULL;
    fn_gq_a(devA, 0, 0, &qA);
    fn_gq2_b(devB, NULL, &qB);
    assert(qA == &g_mq_a && qB == &g_mq_b);

    pfn_create_sem fn_csem_a = (pfn_create_sem)fn_gdpa(devA, "vkCreateSemaphore");
    pfn_create_sem fn_csem_b = (pfn_create_sem)fn_gdpa(devB, "vkCreateSemaphore");
    pfn_destroy_sem fn_dsem_a = (pfn_destroy_sem)fn_gdpa(devA, "vkDestroySemaphore");
    pfn_destroy_sem fn_dsem_b = (pfn_destroy_sem)fn_gdpa(devB, "vkDestroySemaphore");
    uint64_t semA = 0, semB = 0;
    assert(fn_csem_a(devA, NULL, NULL, &semA) == 0 && semA == 0x10001ULL);
    assert(fn_csem_b(devB, NULL, NULL, &semB) == 0 && semB == 0x20001ULL);
    assert(dijun_sem_ledger_query(semA, NULL) == DIJUN_SEM_RESET);
    assert(dijun_sem_ledger_query(semB, NULL) == DIJUN_SEM_RESET);

    pfn_qsub2 fn_qs2_a = (pfn_qsub2)fn_gdpa(devA, "vkQueueSubmit2");
    pfn_qsub2 fn_qs2khr_b = (pfn_qsub2)fn_gdpa(devB, "vkQueueSubmit2KHR");
    assert(fn_qs2_a != NULL && fn_qs2khr_b != NULL);

    test_sem_sub_info_t sigA = { 1000314005, 0, NULL, semA, 0, 0, 0, 0 };
    test_sem_sub_info_t sigB = { 1000314005, 0, NULL, semB, 0, 0, 0, 0 };
    test_sub_info2_t subA = { 1000314004, 0, NULL, 0, 0, NULL, 0, 0, NULL, 1, 0, &sigA };
    test_sub_info2_t subB = { 1000314004, 0, NULL, 0, 0, NULL, 0, 0, NULL, 1, 0, &sigB };

    assert(fn_qs2_a(qA, 1, &subA, 0) == 0);
    assert(fn_qs2khr_b(qB, 1, &subB, 0) == 0);
    assert(g_mdev_a.submit2_calls == 1 && g_mdev_a.submit2_khr_calls == 0);
    assert(g_mdev_b.submit2_khr_calls == 1 && g_mdev_b.submit2_calls == 0);
    assert(dijun_sem_ledger_query(semA, NULL) == DIJUN_SEM_SIGNALED);
    assert(dijun_sem_ledger_query(semB, NULL) == DIJUN_SEM_SIGNALED);

    /* Wait on semA via vkQueueSubmit2 resets semA back to DIJUN_SEM_RESET */
    test_sub_info2_t waitSubA = { 1000314004, 0, NULL, 0, 1, &sigA, 0, 0, NULL, 0, 0, NULL };
    assert(fn_qs2_a(qA, 1, &waitSubA, 0) == 0);
    assert(dijun_sem_ledger_query(semA, NULL) == DIJUN_SEM_RESET);

    fn_dsem_a(devA, semA, NULL);
    fn_dsem_b(devB, semB, NULL);

    pfn_destroy_dev fn_ddev = (pfn_destroy_dev)fn_gdpa(devA, "vkDestroyDevice");
    fn_ddev(devA, NULL);
    fn_ddev(devB, NULL);
    assert(g_mdev_a.destroyed == 1 && g_mdev_b.destroyed == 10);
    dijun_vk_test_bind_mock_backend(NULL, NULL);

    /* 16-bucket multithreaded stress */
    pthread_t th[8];
    for (int i = 0; i < 8; ++i) {
        assert(pthread_create(&th[i], NULL, sem_bucket_worker, (void *)(uintptr_t)(i + 1)) == 0);
    }
    for (int i = 0; i < 8; ++i) {
        pthread_join(th[i], NULL);
    }
    printf("[OK] test_vulkan_multidev_and_submit2_concurrency (2 VkDevices + vkQueueSubmit2/KHR + 16-bucket TSan)\n");
}

/* Fix 1 + Fix 2 + Fix 5: Mali 3-tier search chain, GLES 358-slot table, and 2-strike auto-fallback */
static void test_search_chain_gles_and_auto_fallback(void) {
    char tdir_tmpl[] = "/tmp/dijun_p2a_unit_XXXXXX";
    char *tdir = mkdtemp(tdir_tmpl);
    assert(tdir != NULL);

    char staged_so[256], env_so[256], autofb_list[256], sent_dir[256], conf_file[256];
    snprintf(staged_so, sizeof(staged_so), "%s/staged_libGLES_mali.so", tdir);
    snprintf(env_so, sizeof(env_so), "%s/env_libGLES_mali.so", tdir);
    snprintf(autofb_list, sizeof(autofb_list), "%s/gpu_auto_fallback.list", tdir);
    snprintf(sent_dir, sizeof(sent_dir), "%s/sentinels", tdir);
    snprintf(conf_file, sizeof(conf_file), "%s/gpu_engine.conf", tdir);

    /* 1. W49F BUG-GFX-00 Mali .so search chain (/vendor primary by default; hotbind gated by DIJUN_MALI_ALLOW_HOTBIND=1 + X_OK) */
    unsetenv("DIJUN_MALI_SO_PATH");
    unsetenv("DIJUN_MALI_ALLOW_HOTBIND");
    unsetenv("DIJUN_MALI_VENDOR_DIR");
    setenv("DIJUN_MALI_SO_STAGED_PATH", staged_so, 1);
    char out_path[512];
    /* Staged file does not exist yet -> falls through to /vendor/lib64/mali_hybris/os4_lib64/... */
    assert(strcmp(dijun_mali_resolve_so_path(out_path, sizeof(out_path)), DIJUN_MALI_SO_VENDOR_OS4) == 0);

    int sfd = open(staged_so, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(sfd >= 0);
    assert(write(sfd, "ELF", 3) == 3);
    close(sfd);
    /* Staged file 0644 without DIJUN_MALI_ALLOW_HOTBIND -> MUST be ignored (BUG-GFX-00 R_OK trap defense!) */
    assert(strcmp(dijun_mali_resolve_so_path(out_path, sizeof(out_path)), DIJUN_MALI_SO_VENDOR_OS4) == 0);
    /* Even with DIJUN_MALI_ALLOW_HOTBIND=1, 0644 lacks X_OK -> STILL rejected! */
    setenv("DIJUN_MALI_ALLOW_HOTBIND", "1", 1);
    assert(strcmp(dijun_mali_resolve_so_path(out_path, sizeof(out_path)), DIJUN_MALI_SO_VENDOR_OS4) == 0);
    /* Only when DIJUN_MALI_ALLOW_HOTBIND=1 AND chmod 0755 (X_OK) -> hotbind accepted */
    assert(chmod(staged_so, 0755) == 0);
    assert(strcmp(dijun_mali_resolve_so_path(out_path, sizeof(out_path)), staged_so) == 0);
    unsetenv("DIJUN_MALI_ALLOW_HOTBIND");

    /* DIJUN_MALI_SO_PATH set -> highest priority */
    setenv("DIJUN_MALI_SO_PATH", env_so, 1);
    assert(strcmp(dijun_mali_resolve_so_path(out_path, sizeof(out_path)), env_so) == 0);
    unsetenv("DIJUN_MALI_SO_PATH");
    unsetenv("DIJUN_MALI_SO_STAGED_PATH");

    /* 2. GLES 358-symbol dual dispatch table verification */
    assert(DIJUN_GLES_DUAL_SYM_COUNT == 358U);
    int saw_clear = 0, saw_tex3d = 0, saw_getstr = 0;
    for (uint32_t i = 0; i < DIJUN_GLES_DUAL_SYM_COUNT; ++i) {
        const char *nm = dijun_gles_slot_name(i);
        assert(nm != NULL && nm[0] == 'g' && nm[1] == 'l');
        if (strcmp(nm, "glClearColor") == 0) saw_clear = 1;
        if (strcmp(nm, "glTexImage3D") == 0) saw_tex3d = 1;
        if (strcmp(nm, "glGetString") == 0) saw_getstr = 1;
    }
    assert(saw_clear && saw_tex3d && saw_getstr);

    setenv("DIJUN_GPU_ENGINE", "panvk", 1);
    setenv("DIJUN_GLESV2_FALLBACK_PATH", "/nonexistent_panvk_gles.so", 1);
    dijun_gles_reset_for_test();
    void *fn0 = dijun_gles_ensure_slot(0U, 2);
    void *fn357 = dijun_gles_ensure_slot(357U, 3);
    assert(fn0 != NULL && fn357 != NULL);
    dijun_gles_reset_for_test();
    unsetenv("DIJUN_GLESV2_FALLBACK_PATH");
    unsetenv("DIJUN_GPU_ENGINE");

    /* 3. Persistent runtime auto-fallback state machine (2-strike crash sentinel + fatal mark) */
    int cfd = open(conf_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(cfd >= 0);
    const char *cfg_txt = "default=mali\nauto_fallback=1\ntrace=0\n";
    assert(write(cfd, cfg_txt, strlen(cfg_txt)) == (ssize_t)strlen(cfg_txt));
    close(cfd);

    setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", autofb_list, 1);
    setenv("DIJUN_GPU_SENTINEL_DIR", sent_dir, 1);

    dijun_router_decision_t dec;
    /* Crash #1 (unfinished init) */
    dijun_router_eval(conf_file, "crashy.game.app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dijun_router_begin_mali_init(&dec) == 0);

    /* Crash #2 (second consecutive unfinished init) */
    dijun_router_eval(conf_file, "crashy.game.app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dijun_router_begin_mali_init(&dec) == 0);

    /* Launch #3 -> sentinel trips (>= 2 prior crashes), switches to PanVK & persists to list! */
    dijun_router_eval(conf_file, "crashy.game.app", &dec);
    assert(dijun_router_begin_mali_init(&dec) == 1);
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK);
    assert(dijun_router_is_auto_fallback_listed(autofb_list, "crashy.game.app") == 1);

    /* Launch #4 -> dijun_router_eval immediately routes to PanVK from gpu_auto_fallback.list! */
    dijun_router_eval(conf_file, "crashy.game.app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK);
    assert(strcmp(dec.reason, "auto_fallback_list") == 0);

    /* Clean app init -> sentinel cleared, stays on Mali */
    dijun_router_eval(conf_file, "healthy.ui.app", &dec);
    assert(dijun_router_begin_mali_init(&dec) == 0);
    dijun_router_end_mali_init(&dec, 1, NULL);
    dijun_router_eval(conf_file, "healthy.ui.app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dijun_router_is_auto_fallback_listed(autofb_list, "healthy.ui.app") == 0);

    /* Runtime fatal init failure -> persists to gpu_auto_fallback.list */
    dijun_router_mark_fallback(&dec, "fatal_eglInitialize");
    assert(dijun_router_is_auto_fallback_listed(autofb_list, "healthy.ui.app") == 1);

    unsetenv("DIJUN_GPU_AUTO_FALLBACK_LIST");
    unsetenv("DIJUN_GPU_SENTINEL_DIR");

    /* Cleanup temp files */
    char clean_sent[300];
    snprintf(clean_sent, sizeof(clean_sent), "%s/crashy.game.app.pending", sent_dir);
    unlink(clean_sent);
    snprintf(clean_sent, sizeof(clean_sent), "%s/healthy.ui.app.pending", sent_dir);
    unlink(clean_sent);
    rmdir(sent_dir);
    unlink(staged_so);
    unlink(autofb_list);
    unlink(conf_file);
    rmdir(tdir);

    printf("[OK] test_search_chain_gles_and_auto_fallback (3-tier Mali path + 358 GLES + 2-strike sentinel)\n");
}

static int drv_fd_cb(uint64_t sem, int *out_fd, void *ctx) {
    (void)sem;
    int *called = (int *)ctx;
    *called += 1;
    *out_fd = memfd_create("real_sync", MFD_CLOEXEC);
    return (*out_fd >= 0) ? 0 : -1;
}

static void test_router_sem_ledger_and_trace(void) {
    char tmp_conf[] = "/tmp/dijun_gpu_conf_XXXXXX";
    int cfd = mkstemp(tmp_conf);
    assert(cfd >= 0);
    const char *cfg = "default=mali\nauto_fallback=0\ntrace=1\nfallback_proc=test_browser\n";
    assert(write(cfd, cfg, strlen(cfg)) == (ssize_t)strlen(cfg));
    close(cfd);

    dijun_router_decision_t dec;
    unsetenv("DIJUN_GPU_ENGINE");
    dijun_router_eval(tmp_conf, "test_app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    dijun_router_eval(tmp_conf, "test_browser", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK);
    dijun_router_eval(tmp_conf, "test_app", &dec);
    dijun_router_mark_fallback(&dec, "sim_err");
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK && dec.fallback_triggered == 1);
    unlink(tmp_conf);

    dijun_sem_ledger_reset_all();
    uint64_t s1 = 0x1001ULL;
    dijun_sem_ledger_track_create(s1, 1);
    int fd = -1, synth = 0, drv_calls = 0;
    assert(dijun_sem_ledger_export_or_synth_fd(s1, drv_fd_cb, &drv_calls, &fd, &synth) == 0);
    assert(synth == 1 && fd >= 0 && drv_calls == 0);
    close(fd);

    dijun_sem_ledger_on_submit(NULL, 0, &s1, 1);
    fd = -1; synth = 0;
    assert(dijun_sem_ledger_export_or_synth_fd(s1, drv_fd_cb, &drv_calls, &fd, &synth) == 0);
    assert(synth == 0 && fd >= 0 && drv_calls == 1);
    close(fd);
    assert(dijun_sem_ledger_query(s1, NULL) == DIJUN_SEM_RESET);
    dijun_sem_ledger_track_destroy(s1);

    dijun_trace_set_enabled(1);
    dijun_trace_logf("UNIT", 0, "hello_mali_trace");
    dijun_trace_event_t entries[16];
    size_t got = dijun_trace_snapshot(entries, 16);
    assert(got >= 1 && entries[got - 1].seq >= 1);
    printf("[OK] test_router_sem_ledger_and_trace (trace_last_seq=%llu)\n",
           (unsigned long long)entries[got - 1].seq);
}

/* Synthetic 12KB AArch64 ET_DYN builder for cyclic batch live-load + DT_ANDROID_RELR tests */
static void write_synthetic_cyclic_aarch64_dso(const char *out_path,
                                               const char *soname,
                                               const char *export_sym,
                                               uint64_t export_vaddr,
                                               const char *import_sym,
                                               int emit_rela) {
    uint8_t img[0x3000];
    memset(img, 0, sizeof(img));

    Elf64_Ehdr *eh = (Elf64_Ehdr *)img;
    memcpy(eh->e_ident, ELFMAG, SELFMAG);
    eh->e_ident[EI_CLASS] = ELFCLASS64;
    eh->e_ident[EI_DATA] = ELFDATA2LSB;
    eh->e_ident[EI_VERSION] = EV_CURRENT;
    eh->e_type = ET_DYN;
    eh->e_machine = EM_AARCH64;
    eh->e_version = EV_CURRENT;
    eh->e_phoff = 0x40ULL;
    eh->e_ehsize = sizeof(Elf64_Ehdr);
    eh->e_phentsize = sizeof(Elf64_Phdr);
    eh->e_phnum = 5U;

    Elf64_Phdr *ph = (Elf64_Phdr *)(img + 0x40U);
    ph[0].p_type = PT_LOAD; ph[0].p_flags = PF_R;
    ph[0].p_offset = 0x0000ULL; ph[0].p_vaddr = 0x0000ULL;
    ph[0].p_filesz = 0x1000ULL; ph[0].p_memsz = 0x1000ULL; ph[0].p_align = 0x1000ULL;

    ph[1].p_type = PT_LOAD; ph[1].p_flags = PF_R | PF_X;
    ph[1].p_offset = 0x1000ULL; ph[1].p_vaddr = 0x1000ULL;
    ph[1].p_filesz = 0x1000ULL; ph[1].p_memsz = 0x1000ULL; ph[1].p_align = 0x1000ULL;

    ph[2].p_type = PT_LOAD; ph[2].p_flags = PF_R | PF_W;
    ph[2].p_offset = 0x2000ULL; ph[2].p_vaddr = 0x2000ULL;
    ph[2].p_filesz = 0x1000ULL; ph[2].p_memsz = 0x1000ULL; ph[2].p_align = 0x1000ULL;

    ph[3].p_type = PT_DYNAMIC; ph[3].p_flags = PF_R | PF_W;
    ph[3].p_offset = 0x2800ULL; ph[3].p_vaddr = 0x2800ULL;
    ph[3].p_filesz = 0x200ULL; ph[3].p_memsz = 0x200ULL; ph[3].p_align = 8ULL;

    ph[4].p_type = PT_GNU_RELRO; ph[4].p_flags = PF_R;
    ph[4].p_offset = 0x2000ULL; ph[4].p_vaddr = 0x2000ULL;
    ph[4].p_filesz = 0x1000ULL; ph[4].p_memsz = 0x1000ULL; ph[4].p_align = 1ULL;

    /* .dynsym at 0x200 (3 entries = 0x48 bytes), immediately followed by .dynstr at 0x248 */
    Elf64_Sym *syms = (Elf64_Sym *)(img + 0x200U);
    char *strtab = (char *)(img + 0x248U);
    size_t soff = 1U;
    uint32_t off_so = (uint32_t)soff;
    memcpy(strtab + soff, soname, strlen(soname) + 1U);
    soff += strlen(soname) + 1U;
    uint32_t off_exp = (uint32_t)soff;
    memcpy(strtab + soff, export_sym, strlen(export_sym) + 1U);
    soff += strlen(export_sym) + 1U;
    uint32_t off_imp = (uint32_t)soff;
    memcpy(strtab + soff, import_sym, strlen(import_sym) + 1U);
    soff += strlen(import_sym) + 1U;

    syms[1].st_name = off_exp;
    syms[1].st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC);
    syms[1].st_shndx = 1U;
    syms[1].st_value = export_vaddr;
    syms[1].st_size = 8ULL;

    syms[2].st_name = off_imp;
    syms[2].st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC);
    syms[2].st_shndx = SHN_UNDEF;

    /* DT_ANDROID_RELR (0x6fffe000) at 0x400: 1 base entry (0x2100) + 1 bitmap (bits 0 and 2 -> 0x2108, 0x2118) */
    uint64_t *relr = (uint64_t *)(img + 0x400U);
    relr[0] = 0x2100ULL;
    relr[1] = 1ULL | (1ULL << 1) | (1ULL << 3);

    /* DT_RELA at 0x480 -> GOT[0x2000], DT_JMPREL at 0x500 -> PLTGOT[0x2008] */
    Elf64_Rela *rela = (Elf64_Rela *)(img + 0x480U);
    rela[0].r_offset = 0x2000ULL;
    rela[0].r_info = ELF64_R_INFO(2ULL, 1025ULL); /* R_AARCH64_GLOB_DAT */
    rela[0].r_addend = 0;

    Elf64_Rela *jmprel = (Elf64_Rela *)(img + 0x500U);
    jmprel[0].r_offset = 0x2008ULL;
    jmprel[0].r_info = ELF64_R_INFO(2ULL, 1026ULL); /* R_AARCH64_JUMP_SLOT */
    jmprel[0].r_addend = 0;

    /* Code stub at export_vaddr: bti c; ret */
    uint32_t *code = (uint32_t *)(img + export_vaddr);
    code[0] = 0xd503245fU;
    code[1] = 0xd65f03c0U;

    /* Initial pre-relocation relative addends at 0x2100..0x2118 (0x2110 untouched sentinel) */
    uint64_t *rel_targets = (uint64_t *)(img + 0x2100U);
    rel_targets[0] = 0x1110ULL;
    rel_targets[1] = 0x1120ULL;
    rel_targets[2] = 0xdeadbeefcafebabeULL;
    rel_targets[3] = 0x1130ULL;

    Elf64_Dyn *dyn = (Elf64_Dyn *)(img + 0x2800U);
    size_t di = 0;
    dyn[di].d_tag = DT_SONAME; dyn[di++].d_un.d_val = off_so;
    dyn[di].d_tag = DT_SYMTAB; dyn[di++].d_un.d_ptr = 0x200ULL;
    dyn[di].d_tag = DT_STRTAB; dyn[di++].d_un.d_ptr = 0x248ULL;
    dyn[di].d_tag = DT_STRSZ;  dyn[di++].d_un.d_val = soff;
    dyn[di].d_tag = 0x6fffe000; dyn[di++].d_un.d_ptr = 0x400ULL; /* DT_ANDROID_RELR */
    dyn[di].d_tag = 0x6fffe001; dyn[di++].d_un.d_val = 16ULL;    /* DT_ANDROID_RELRSZ */
    dyn[di].d_tag = 0x6fffe003; dyn[di++].d_un.d_val = 8ULL;     /* DT_ANDROID_RELRENT */
    if (emit_rela) {
        dyn[di].d_tag = DT_RELA;   dyn[di++].d_un.d_ptr = 0x480ULL;
        dyn[di].d_tag = DT_RELASZ; dyn[di++].d_un.d_val = sizeof(Elf64_Rela);
    }
    dyn[di].d_tag = DT_JMPREL;   dyn[di++].d_un.d_ptr = 0x500ULL;
    dyn[di].d_tag = DT_PLTRELSZ; dyn[di++].d_un.d_val = sizeof(Elf64_Rela);
    dyn[di].d_tag = DT_NULL;     dyn[di++].d_un.d_val = 0ULL;

    int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    assert(write(fd, img, sizeof(img)) == (ssize_t)sizeof(img));
    close(fd);
}

static void *cyclic_batch_worker(void *arg) {
    (void)arg;
    char tdir_tmpl[] = "/tmp/dijun_batch_cyc_XXXXXX";
    char *tdir = mkdtemp(tdir_tmpl);
    assert(tdir != NULL);

    char path_a[300], path_b[300], path_c[300], path_bad[300];
    snprintf(path_a, sizeof(path_a), "%s/libcycle_a.so", tdir);
    snprintf(path_b, sizeof(path_b), "%s/libcycle_b.so", tdir);
    snprintf(path_c, sizeof(path_c), "%s/libgood_c.so", tdir);
    snprintf(path_bad, sizeof(path_bad), "%s/libbad_d.so", tdir);

    /* A <-> B mutual strong symbol cycle (mirrors libc++.so <-> libdijun_mali_bionic_shim.so) */
    write_synthetic_cyclic_aarch64_dso(path_a, "libcycle_a.so", "sym_from_a", 0x1100ULL, "sym_from_b", 1);
    write_synthetic_cyclic_aarch64_dso(path_b, "libcycle_b.so", "sym_from_b", 0x1200ULL, "sym_from_a", 1);
    write_synthetic_cyclic_aarch64_dso(path_c, "libgood_c.so", "sym_from_c", 0x1300ULL, "sym_from_a", 0);
    write_synthetic_cyclic_aarch64_dso(path_bad, "libbad_d.so", "sym_from_d", 0x1400ULL, "missing_jmp_target_42", 0);

    dijun_bionic_namespace_t *ns = dijun_bionic_ns_create(NULL, NULL, 0);
    assert(ns != NULL);

    /* 1. Single-DSO load of cyclic A must fail cleanly with exact symbol name & rollback */
    char err[256] = {0};
    assert(dijun_bionic_ns_load_live(ns, path_a, err, sizeof(err)) == NULL);
    assert(strstr(err, path_a) != NULL);
    assert(strstr(err, "DT_RELA unresolved strong symbol: sym_from_b") != NULL);
    assert(dijun_bionic_ns_find_by_name(ns, "libcycle_a.so") == NULL);

    /* 2. Two-phase batch live load resolves A <-> B cycle + applies DT_ANDROID_RELR + seals RELRO */
    const char *cyc_paths[2] = { path_a, path_b };
    dijun_bionic_dso_t *loaded[2] = { NULL, NULL };
    err[0] = '\0';
    assert(dijun_bionic_ns_load_live_batch(ns, cyc_paths, 2, loaded, err, sizeof(err)) == 0);
    assert(loaded[0] != NULL && loaded[1] != NULL);

    uintptr_t base_a = dijun_bionic_dso_base(loaded[0]);
    uintptr_t base_b = dijun_bionic_dso_base(loaded[1]);
    assert(base_a != 0 && base_b != 0);

    /* Mutual GOT & PLTGOT slots point to exact sibling runtime addresses */
    assert(*(const uint64_t *)(base_a + 0x2000ULL) == base_b + 0x1200ULL);
    assert(*(const uint64_t *)(base_a + 0x2008ULL) == base_b + 0x1200ULL);
    assert(*(const uint64_t *)(base_b + 0x2000ULL) == base_a + 0x1100ULL);
    assert(*(const uint64_t *)(base_b + 0x2008ULL) == base_a + 0x1100ULL);
    assert(dijun_bionic_ns_dlsym_raw(ns, loaded[0], "sym_from_a") == (void *)(base_a + 0x1100ULL));
    assert(dijun_bionic_ns_dlsym_raw(ns, loaded[1], "sym_from_b") == (void *)(base_b + 0x1200ULL));

    /* DT_ANDROID_RELR (even base + odd bitmap) applied verbatim; unset bit untouched */
    assert(*(const uint64_t *)(base_a + 0x2100ULL) == base_a + 0x1110ULL);
    assert(*(const uint64_t *)(base_a + 0x2108ULL) == base_a + 0x1120ULL);
    assert(*(const uint64_t *)(base_a + 0x2110ULL) == 0xdeadbeefcafebabeULL);
    assert(*(const uint64_t *)(base_a + 0x2118ULL) == base_a + 0x1130ULL);

    /* 3. Partial batch failure reports exact failing DSO path + DT_JMPREL missing symbol & rolls back C */
    const char *bad_batch[2] = { path_c, path_bad };
    err[0] = '\0';
    assert(dijun_bionic_ns_load_live_batch(ns, bad_batch, 2, NULL, err, sizeof(err)) != 0);
    assert(strstr(err, path_bad) != NULL);
    assert(strstr(err, "DT_JMPREL unresolved strong symbol: missing_jmp_target_42") != NULL);
    assert(dijun_bionic_ns_find_by_name(ns, "libgood_c.so") == NULL);
    assert(dijun_bionic_ns_find_by_name(ns, "libcycle_a.so") == loaded[0]);
    assert(dijun_bionic_ns_find_by_name(ns, "libcycle_b.so") == loaded[1]);

    dijun_bionic_ns_destroy(ns);
    dijun_tcb_reset_for_test();

    unlink(path_a);
    unlink(path_b);
    unlink(path_c);
    unlink(path_bad);
    rmdir(tdir);
    return NULL;
}

static void test_loader_batch_cyclic_and_android_relr(void) {
    pthread_t th;
    assert(pthread_create(&th, NULL, cyclic_batch_worker, NULL) == 0);
    assert(pthread_join(th, NULL) == 0);
    printf("[OK] test_loader_batch_cyclic_and_android_relr (A<->B batch live load + DT_ANDROID_RELR + exact missing-sym err)\n");
}

/* Hotfix R2: Explicit addr % 8 == 4 alignment regression tests for mutex / cond / rwlock */
extern void *dijun_bionic_libc_lookup_symbol(const char *name);

typedef struct unaligned_cond_wait_ctx {
    bionic_pthread_mutex_t *bm;
    bionic_pthread_cond_t  *bc;
    int (*fn_mlock)(bionic_pthread_mutex_t *);
    int (*fn_munlock)(bionic_pthread_mutex_t *);
    int (*fn_cwait)(bionic_pthread_cond_t *, bionic_pthread_mutex_t *);
    int ready;
    int go;
} unaligned_cond_wait_ctx_t;

static void *unaligned_cond_waiter(void *arg) {
    unaligned_cond_wait_ctx_t *c = (unaligned_cond_wait_ctx_t *)arg;
    assert(c->fn_mlock(c->bm) == 0);
    c->ready = 1;
    while (!c->go) {
        assert(c->fn_cwait(c->bc, c->bm) == 0);
    }
    assert(c->fn_munlock(c->bm) == 0);
    return NULL;
}

static void *unaligned_lazy_mutex_worker(void *arg) {
    bionic_pthread_mutex_t *bm = (bionic_pthread_mutex_t *)arg;
    for (int i = 0; i < 200; ++i) {
        assert(dijun_test_bionic_mutex_lock(bm) == 0);
        assert(dijun_test_bionic_mutex_unlock(bm) == 0);
    }
    return NULL;
}

typedef struct unaligned_rwlock_ctx {
    bionic_pthread_rwlock_t *br;
    int (*fn_rdlock)(bionic_pthread_rwlock_t *);
    int (*fn_wrlock)(bionic_pthread_rwlock_t *);
    int (*fn_unlock)(bionic_pthread_rwlock_t *);
    int shared_val;
} unaligned_rwlock_ctx_t;

static void *unaligned_rwlock_worker(void *arg) {
    unaligned_rwlock_ctx_t *c = (unaligned_rwlock_ctx_t *)arg;
    for (int i = 0; i < 100; ++i) {
        if ((i & 3) == 0) {
            assert(c->fn_wrlock(c->br) == 0);
            c->shared_val += 1;
            assert(c->fn_unlock(c->br) == 0);
        } else {
            assert(c->fn_rdlock(c->br) == 0);
            int snap = c->shared_val;
            (void)snap;
            assert(c->fn_unlock(c->br) == 0);
        }
    }
    return NULL;
}

static void assert_canary_bytes(const uint8_t *p, size_t len, uint8_t expected) {
    for (size_t i = 0; i < len; ++i) {
        assert(p[i] == expected);
    }
}

static void test_unaligned_4b_pthread_handles(void) {
    typedef int (*pfn_m_trylock)(bionic_pthread_mutex_t *);
    typedef int (*pfn_c_init)(bionic_pthread_cond_t *, const bionic_pthread_condattr_t *);
    typedef int (*pfn_c_wait)(bionic_pthread_cond_t *, bionic_pthread_mutex_t *);
    typedef int (*pfn_c_sig)(bionic_pthread_cond_t *);
    typedef int (*pfn_c_bcast)(bionic_pthread_cond_t *);
    typedef int (*pfn_c_destroy)(bionic_pthread_cond_t *);
    typedef int (*pfn_rw_init)(bionic_pthread_rwlock_t *, const bionic_pthread_rwlockattr_t *);
    typedef int (*pfn_rw_op)(bionic_pthread_rwlock_t *);

    pfn_m_trylock fn_mtrylock = (pfn_m_trylock)dijun_bionic_libc_lookup_symbol("pthread_mutex_trylock");
    pfn_c_init fn_cinit = (pfn_c_init)dijun_bionic_libc_lookup_symbol("pthread_cond_init");
    pfn_c_wait fn_cwait = (pfn_c_wait)dijun_bionic_libc_lookup_symbol("pthread_cond_wait");
    pfn_c_sig fn_csig = (pfn_c_sig)dijun_bionic_libc_lookup_symbol("pthread_cond_signal");
    pfn_c_bcast fn_cbcast = (pfn_c_bcast)dijun_bionic_libc_lookup_symbol("pthread_cond_broadcast");
    pfn_c_destroy fn_cdestroy = (pfn_c_destroy)dijun_bionic_libc_lookup_symbol("pthread_cond_destroy");
    pfn_rw_init fn_rwinit = (pfn_rw_init)dijun_bionic_libc_lookup_symbol("pthread_rwlock_init");
    pfn_rw_op fn_rwrdlock = (pfn_rw_op)dijun_bionic_libc_lookup_symbol("pthread_rwlock_rdlock");
    pfn_rw_op fn_rwwrlock = (pfn_rw_op)dijun_bionic_libc_lookup_symbol("pthread_rwlock_wrlock");
    pfn_rw_op fn_rwtrywrlock = (pfn_rw_op)dijun_bionic_libc_lookup_symbol("pthread_rwlock_trywrlock");
    pfn_rw_op fn_rwunlock = (pfn_rw_op)dijun_bionic_libc_lookup_symbol("pthread_rwlock_unlock");
    pfn_rw_op fn_rwdestroy = (pfn_rw_op)dijun_bionic_libc_lookup_symbol("pthread_rwlock_destroy");
    assert(fn_mtrylock && fn_cinit && fn_cwait && fn_csig && fn_cbcast && fn_cdestroy);
    assert(fn_rwinit && fn_rwrdlock && fn_rwwrlock && fn_rwtrywrlock && fn_rwunlock && fn_rwdestroy);

    alignas(8) uint8_t buf[64];
    alignas(8) uint8_t buf_cond[64];
    alignas(8) uint8_t buf_rw[64];
    assert(((uintptr_t)(buf + 4U) % 8U) == 4U);
    assert(((uintptr_t)(buf_cond + 4U) % 8U) == 4U);
    assert(((uintptr_t)(buf_rw + 4U) % 8U) == 4U);

    /* 1a. Unaligned (+4) mutex: lazy PTHREAD_MUTEX_INITIALIZER = 0 (4-thread TSan race) */
    memset(buf, 0xA5, sizeof(buf));
    bionic_pthread_mutex_t *bm = (bionic_pthread_mutex_t *)(void *)(buf + 4U);
    memset(bm, 0, sizeof(*bm));
    pthread_t mth[4];
    for (int i = 0; i < 4; ++i) {
        assert(pthread_create(&mth[i], NULL, unaligned_lazy_mutex_worker, bm) == 0);
    }
    for (int i = 0; i < 4; ++i) {
        assert(pthread_join(mth[i], NULL) == 0);
    }
    uint32_t head_word = 0;
    memcpy(&head_word, bm->opaque, sizeof(head_word));
    assert(head_word == 0U);
    assert(dijun_test_bionic_mutex_destroy(bm) == 0);
    assert_canary_bytes(buf, 4U, 0xA5U);
    assert_canary_bytes(buf + 4U + sizeof(*bm), sizeof(buf) - 4U - sizeof(*bm), 0xA5U);

    /* 1b. Unaligned (+4) mutex: lazy PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP = 0x4000 */
    memset(buf, 0xA5, sizeof(buf));
    memset(bm, 0, sizeof(*bm));
    uint32_t rec_init = 0x4000U;
    memcpy(bm->opaque, &rec_init, sizeof(rec_init));
    assert(dijun_test_bionic_mutex_lock(bm) == 0);
    assert(dijun_test_bionic_mutex_lock(bm) == 0); /* recursive re-lock on same thread */
    assert(dijun_test_bionic_mutex_unlock(bm) == 0);
    assert(dijun_test_bionic_mutex_unlock(bm) == 0);
    memcpy(&head_word, bm->opaque, sizeof(head_word));
    assert(head_word == 0x4000U); /* [0..7] Bionic static header intact */
    assert(dijun_test_bionic_mutex_destroy(bm) == 0);
    assert_canary_bytes(buf, 4U, 0xA5U);
    assert_canary_bytes(buf + 4U + sizeof(*bm), sizeof(buf) - 4U - sizeof(*bm), 0xA5U);

    /* 1c. Unaligned (+4) mutex: explicit init / lock / trylock / unlock / destroy */
    memset(buf, 0xA5, sizeof(buf));
    assert(dijun_test_bionic_mutex_init(bm, NULL) == 0);
    assert(dijun_test_bionic_mutex_lock(bm) == 0);
    assert(fn_mtrylock(bm) == EBUSY);
    assert(dijun_test_bionic_mutex_unlock(bm) == 0);
    assert_canary_bytes(buf, 4U, 0xA5U);
    assert_canary_bytes(buf + 4U + sizeof(*bm), sizeof(buf) - 4U - sizeof(*bm), 0xA5U);

    /* 2. Unaligned (+4) cond: init / signal / broadcast / real waiter wake / destroy */
    memset(buf_cond, 0x5A, sizeof(buf_cond));
    bionic_pthread_cond_t *bc = (bionic_pthread_cond_t *)(void *)(buf_cond + 4U);
    assert(fn_cinit(bc, NULL) == 0);
    assert(fn_csig(bc) == 0);
    assert(fn_cbcast(bc) == 0);

    unaligned_cond_wait_ctx_t cctx = {
        .bm = bm,
        .bc = bc,
        .fn_mlock = dijun_test_bionic_mutex_lock,
        .fn_munlock = dijun_test_bionic_mutex_unlock,
        .fn_cwait = fn_cwait,
        .ready = 0,
        .go = 0,
    };
    pthread_t wth;
    assert(pthread_create(&wth, NULL, unaligned_cond_waiter, &cctx) == 0);
    for (;;) {
        assert(dijun_test_bionic_mutex_lock(bm) == 0);
        int r = cctx.ready;
        if (r) {
            cctx.go = 1;
            assert(fn_cbcast(bc) == 0);
        }
        assert(dijun_test_bionic_mutex_unlock(bm) == 0);
        if (r) break;
        usleep(500);
    }
    assert(pthread_join(wth, NULL) == 0);
    assert(fn_cdestroy(bc) == 0);
    assert(dijun_test_bionic_mutex_destroy(bm) == 0);
    assert_canary_bytes(buf_cond, 4U, 0x5AU);
    assert_canary_bytes(buf_cond + 4U + sizeof(*bc), sizeof(buf_cond) - 4U - sizeof(*bc), 0x5AU);

    /* 3. Unaligned (+4) rwlock: init / rdlock / wrlock / unlock / multithread / destroy */
    memset(buf_rw, 0x3C, sizeof(buf_rw));
    bionic_pthread_rwlock_t *br = (bionic_pthread_rwlock_t *)(void *)(buf_rw + 4U);
    assert(fn_rwinit(br, NULL) == 0);
    assert(fn_rwrdlock(br) == 0);
    assert(fn_rwrdlock(br) == 0);
    assert(fn_rwunlock(br) == 0);
    assert(fn_rwunlock(br) == 0);
    assert(fn_rwwrlock(br) == 0);
    assert(fn_rwtrywrlock(br) == EBUSY);
    assert(fn_rwunlock(br) == 0);

    unaligned_rwlock_ctx_t rwctx = {
        .br = br,
        .fn_rdlock = fn_rwrdlock,
        .fn_wrlock = fn_rwwrlock,
        .fn_unlock = fn_rwunlock,
        .shared_val = 0,
    };
    pthread_t rwth[4];
    for (int i = 0; i < 4; ++i) {
        assert(pthread_create(&rwth[i], NULL, unaligned_rwlock_worker, &rwctx) == 0);
    }
    for (int i = 0; i < 4; ++i) {
        assert(pthread_join(rwth[i], NULL) == 0);
    }
    assert(rwctx.shared_val == 100);
    assert(fn_rwdestroy(br) == 0);
    assert_canary_bytes(buf_rw, 4U, 0x3CU);
    assert_canary_bytes(buf_rw + 4U + sizeof(*br), sizeof(buf_rw) - 4U - sizeof(*br), 0x3CU);

    printf("[OK] test_unaligned_4b_pthread_handles (addr%%8==4 mutex lazy 0/0x4000+init + cond + rwlock ASan/UBSan/TSan)\n");
}

/* Hotfix R3: sysconf, pathconf/fpathconf, setlocale/newlocale, and __cxa_thread_atexit_impl */
typedef struct cxa_tls_worker_slot {
    int (*fn_cxa_tls)(void (*)(void *), void *, void *);
    int *dtor_total;
    int  slot_id;
    int  destroyed_val;
} cxa_tls_worker_slot_t;

static void cxa_tls_bionic_dtor(void *arg) {
    cxa_tls_worker_slot_t *s = (cxa_tls_worker_slot_t *)arg;
    assert(s != NULL);
    __atomic_store_n(&s->destroyed_val, 0x5000 + s->slot_id, __ATOMIC_RELEASE);
    __atomic_fetch_add(s->dtor_total, 1, __ATOMIC_ACQ_REL);
}

static void *cxa_tls_worker_fn(void *arg) {
    cxa_tls_worker_slot_t *s = (cxa_tls_worker_slot_t *)arg;
    uintptr_t prev_tp = 0;
    uintptr_t btp = dijun_tcb_enter_bionic_c(&prev_tp);
    assert(btp != 0);
    /* Pass synthetic Bionic mapping address as dso_handle; bridge must forward NULL to host */
    void *fake_bionic_dso = (void *)(uintptr_t)(0x7123456000ULL + (uintptr_t)s->slot_id * 0x1000ULL);
    assert(s->fn_cxa_tls(cxa_tls_bionic_dtor, s, fake_bionic_dso) == 0);
    dijun_tcb_leave_bionic_c(prev_tp);
    return NULL;
}

static void test_hotfix_r3_sysconf_pathconf_locale_cxa_tls(void) {
    typedef int *(*pfn_errno_fn)(void);
    typedef long (*pfn_sysconf)(int);
    typedef long (*pfn_pathconf)(const char *, int);
    typedef long (*pfn_fpathconf)(int, int);
    typedef char *(*pfn_setlocale)(int, const char *);
    typedef locale_t (*pfn_newlocale)(int, const char *, locale_t);
    typedef int (*pfn_cxa_tls)(void (*)(void *), void *, void *);

    pfn_errno_fn fn_berrno = (pfn_errno_fn)dijun_bionic_libc_lookup_symbol("__errno");
    pfn_sysconf fn_sysconf = (pfn_sysconf)dijun_bionic_libc_lookup_symbol("sysconf");
    pfn_pathconf fn_pathconf = (pfn_pathconf)dijun_bionic_libc_lookup_symbol("pathconf");
    pfn_fpathconf fn_fpathconf = (pfn_fpathconf)dijun_bionic_libc_lookup_symbol("fpathconf");
    pfn_setlocale fn_setlocale = (pfn_setlocale)dijun_bionic_libc_lookup_symbol("setlocale");
    pfn_newlocale fn_newlocale = (pfn_newlocale)dijun_bionic_libc_lookup_symbol("newlocale");
    pfn_cxa_tls fn_cxa_tls = (pfn_cxa_tls)dijun_bionic_libc_lookup_symbol("__cxa_thread_atexit_impl");
    assert(fn_berrno && fn_sysconf && fn_pathconf && fn_fpathconf && fn_setlocale && fn_newlocale && fn_cxa_tls);

    /* 1. bionic_sysconf: critical Mali page size, CPU count, memory pages, cacheline & EINVAL */
    long host_ps = sysconf(_SC_PAGESIZE);
    assert(host_ps >= 4096L && (host_ps & (host_ps - 1L)) == 0L);
    *fn_berrno() = EAGAIN;
    assert(fn_sysconf(0x27) == host_ps); /* Bionic _SC_PAGESIZE (39) */
    assert(fn_sysconf(0x28) == host_ps); /* Bionic _SC_PAGE_SIZE (40) */
    assert(*fn_berrno() == EAGAIN);      /* POSIX: valid query preserves prior errno */

    assert(fn_sysconf(0x60) == sysconf(_SC_NPROCESSORS_CONF) && fn_sysconf(0x60) >= 1L);
    assert(fn_sysconf(0x61) == sysconf(_SC_NPROCESSORS_ONLN) && fn_sysconf(0x61) >= 1L);
    assert(fn_sysconf(0x62) > 0L);       /* Bionic _SC_PHYS_PAGES */
    assert(fn_sysconf(0x63) > 0L);       /* Bionic _SC_AVPHYS_PAGES */
    assert(fn_sysconf(0x06) == sysconf(_SC_CLK_TCK) && fn_sysconf(0x06) > 0L);
    assert(fn_sysconf(0x0b) == sysconf(_SC_OPEN_MAX) && fn_sysconf(0x0b) > 0L);
    assert(fn_sysconf(0x4c) == sysconf(_SC_THREAD_STACK_MIN) && fn_sysconf(0x4c) > 0L);
    assert(fn_sysconf(0x26) == sysconf(_SC_IOV_MAX) && fn_sysconf(0x26) > 0L);
    assert(fn_sysconf(0x09) == sysconf(_SC_LINE_MAX) && fn_sysconf(0x09) > 0L);
    assert(fn_sysconf(0x05) == sysconf(_SC_CHILD_MAX));
    assert(fn_sysconf(0x48) == sysconf(_SC_GETPW_R_SIZE_MAX) && fn_sysconf(0x48) > 0L);
    assert(fn_sysconf(0x47) == sysconf(_SC_GETGR_R_SIZE_MAX) && fn_sysconf(0x47) > 0L);
    assert(fn_sysconf(0x64) == sysconf(_SC_MONOTONIC_CLOCK) && fn_sysconf(0x64) > 0L);

    *fn_berrno() = EAGAIN;
    long icache_ls = fn_sysconf(0x91);   /* Bionic _SC_LEVEL1_ICACHE_LINESIZE */
    long dcache_ls = fn_sysconf(0x94);   /* Bionic _SC_LEVEL1_DCACHE_LINESIZE */
    assert(icache_ls > 0L && (icache_ls % 32L) == 0L);
    assert(dcache_ls == 64L || dcache_ls > 0L);
    assert(*fn_berrno() == EAGAIN);

    *fn_berrno() = 0;
    assert(fn_sysconf(0x7fff) == -1L && *fn_berrno() == EINVAL);
    *fn_berrno() = 0;
    assert(fn_sysconf(-1) == -1L && *fn_berrno() == EINVAL);
    *fn_berrno() = 0;
    assert(fn_sysconf(0x0056) == -1L && *fn_berrno() == EINVAL);

    /* 2. bionic_pathconf & bionic_fpathconf: 0..19 _PC_* translation + invalid EINVAL */
    char tmp_path[] = "/tmp/dijun_r3_pc_XXXXXX";
    int tfd = mkstemp(tmp_path);
    assert(tfd >= 0);

    assert(fn_pathconf("/tmp", 4) == pathconf("/tmp", _PC_NAME_MAX) && fn_pathconf("/tmp", 4) > 0L);
    assert(fn_pathconf("/tmp", 5) == pathconf("/tmp", _PC_PATH_MAX) && fn_pathconf("/tmp", 5) >= 256L);
    assert(fn_pathconf("/tmp", 6) == pathconf("/tmp", _PC_PIPE_BUF) && fn_pathconf("/tmp", 6) > 0L);
    assert(fn_pathconf(tmp_path, 0) == pathconf(tmp_path, _PC_FILESIZEBITS));
    assert(fn_pathconf(tmp_path, 14) == pathconf(tmp_path, _PC_CHOWN_RESTRICTED));
    assert(fn_pathconf(tmp_path, 15) == pathconf(tmp_path, _PC_NO_TRUNC));

    assert(fn_fpathconf(tfd, 0) == fpathconf(tfd, _PC_FILESIZEBITS));
    assert(fn_fpathconf(tfd, 4) == fpathconf(tfd, _PC_NAME_MAX));
    assert(fn_fpathconf(tfd, 5) == fpathconf(tfd, _PC_PATH_MAX));
    assert(fn_fpathconf(tfd, 6) == fpathconf(tfd, _PC_PIPE_BUF));
    assert(fn_fpathconf(tfd, 19) == fpathconf(tfd, _PC_SYNC_IO));

    *fn_berrno() = 0;
    assert(fn_pathconf(tmp_path, 20) == -1L && *fn_berrno() == EINVAL);
    *fn_berrno() = 0;
    assert(fn_pathconf(tmp_path, -1) == -1L && *fn_berrno() == EINVAL);
    *fn_berrno() = 0;
    assert(fn_fpathconf(tfd, 20) == -1L && *fn_berrno() == EINVAL);
    *fn_berrno() = 0;
    assert(fn_fpathconf(tfd, -5) == -1L && *fn_berrno() == EINVAL);

    close(tfd);
    unlink(tmp_path);

    /* 3. bionic_setlocale (LC_ALL=6, LC_PAPER..LC_IDENTIFICATION=7..12) & bionic_newlocale (0x1fbf) */
    const char *sl_all = fn_setlocale(6, "C");
    assert(sl_all != NULL && (strcmp(sl_all, "C") == 0 || strcmp(sl_all, "POSIX") == 0));
    const char *sl_paper = fn_setlocale(7, "C");
    assert(sl_paper != NULL && (strcmp(sl_paper, "C") == 0 || strcmp(sl_paper, "POSIX") == 0));
    const char *sl_ident = fn_setlocale(12, "C");
    assert(sl_ident != NULL && (strcmp(sl_ident, "C") == 0 || strcmp(sl_ident, "POSIX") == 0));
    assert(fn_setlocale(6, NULL) != NULL);

    *fn_berrno() = 0;
    assert(fn_setlocale(13, "C") == NULL && *fn_berrno() == EINVAL);
    *fn_berrno() = 0;
    assert(fn_setlocale(-1, "C") == NULL && *fn_berrno() == EINVAL);

    locale_t loc_all = fn_newlocale(0x1fbf, "C", (locale_t)0);
    assert(loc_all != (locale_t)0);
    freelocale(loc_all);

    locale_t loc_sub = fn_newlocale((1 << 0) | (1 << 5) | (1 << 7) | (1 << 12), "C", (locale_t)0);
    assert(loc_sub != (locale_t)0);
    freelocale(loc_sub);

    *fn_berrno() = 0;
    assert(fn_newlocale(1 << 6, "C", (locale_t)0) == (locale_t)0 && *fn_berrno() == EINVAL);
    *fn_berrno() = 0;
    assert(fn_newlocale(0x4000, "C", (locale_t)0) == (locale_t)0 && *fn_berrno() == EINVAL);

    /* 4. Real pthread create + exit triggering __cxa_thread_atexit_impl via wrapped Bionic dtor */
    size_t tcb_before = dijun_tcb_active_count();
    size_t tramp_before = dijun_tramp_bionic_used();
    int dtor_total = 0;
    cxa_tls_worker_slot_t slots[4];
    pthread_t th[4];
    for (int i = 0; i < 4; ++i) {
        slots[i].fn_cxa_tls = fn_cxa_tls;
        slots[i].dtor_total = &dtor_total;
        slots[i].slot_id = i + 1;
        slots[i].destroyed_val = 0;
        assert(pthread_create(&th[i], NULL, cxa_tls_worker_fn, &slots[i]) == 0);
    }
    for (int i = 0; i < 4; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
        assert(__atomic_load_n(&slots[i].destroyed_val, __ATOMIC_ACQUIRE) == 0x5000 + i + 1);
    }
    assert(__atomic_load_n(&dtor_total, __ATOMIC_ACQUIRE) == 4);
    assert(dijun_tramp_bionic_used() >= tramp_before + 1U);
    assert(dijun_tcb_active_count() == tcb_before);
    assert(fn_cxa_tls(NULL, NULL, NULL) == 0);

    printf("[OK] test_hotfix_r3_sysconf_pathconf_locale_cxa_tls (0x27/0x28=%ld + _PC_* + LC_ALL/0x1fbf + 4-thread TLS dtor)\n",
           host_ps);
}

/* Hotfix R4: OS4.0.5.0 EGL RGB/YUV + Gralloc + XRing + platform properties & 256-slot dynamic growth */
typedef struct r4_prop_cb_capture {
    char     name[96];
    char     val[96];
    uint32_t serial;
    int      called;
    uintptr_t cb_tp;
} r4_prop_cb_capture_t;

static void r4_prop_verify_cb(void *cookie, const char *name, const char *val, uint32_t serial) {
    r4_prop_cb_capture_t *cap = (r4_prop_cb_capture_t *)cookie;
    assert(cap != NULL && name != NULL && val != NULL);
    assert(strlen(name) > 0U && strlen(name) < 92U);
    assert(strlen(val) < 92U);
    snprintf(cap->name, sizeof(cap->name), "%s", name);
    snprintf(cap->val, sizeof(cap->val), "%s", val);
    cap->serial = serial;
    cap->cb_tp = dijun_tcb_read_tp();
    cap->called += 1;
}

static void *r4_prop_concurrent_worker(void *arg) {
    int tid = (int)(intptr_t)arg;
    char key[92], val[92], out[92];
    snprintf(key, sizeof(key), "vendor.dijun.r4.tsan.%d", tid);
    for (int iter = 0; iter < 50; ++iter) {
        snprintf(val, sizeof(val), "v_%d_%d", tid, iter);
        assert(dijun_test_bionic_prop_set(key, val) == 0);
        assert(dijun_test_bionic_prop_get(key, out) > 0);
        r4_prop_cb_capture_t cap;
        memset(&cap, 0, sizeof(cap));
        dijun_test_bionic_prop_read_cb(key, r4_prop_verify_cb, &cap);
        assert(cap.called == 1 && strcmp(cap.name, key) == 0);
    }
    dijun_tcb_reset_for_test();
    return NULL;
}

static void test_hotfix_r4_os4_egl_gralloc_props(void) {
    typedef const void *(*pfn_prop_find)(const char *);
    typedef void (*pfn_prop_read_cb)(const void *,
                                     void (*)(void *, const char *, const char *, uint32_t),
                                     void *);
    pfn_prop_find fn_pfind = (pfn_prop_find)dijun_bionic_libc_lookup_symbol("__system_property_find");
    pfn_prop_read_cb fn_pread_cb =
        (pfn_prop_read_cb)dijun_bionic_libc_lookup_symbol("__system_property_read_callback");
    assert(fn_pfind != NULL && fn_pread_cb != NULL);

    /* 1. Full default table structural audit: 76 seeded entries, 0 duplicate keys, 0 truncation */
    size_t dups = 99U, truncs = 99U, max_klen = 0U, max_vlen = 0U;
    size_t base_cnt = dijun_test_bionic_prop_table_audit(&dups, &truncs, &max_klen, &max_vlen);
    assert(base_cnt == 76U);
    assert(dups == 0U && truncs == 0U);
    assert(max_klen == 74U && max_klen < 92U);
    assert(max_vlen == 74U && max_vlen < 92U);

    /* 2. Exact OS4.0.5.0 value verification across prop_get, __system_property_find+read_callback, and shim cb */
    static const struct {
        const char *k;
        const char *v;
    } k_expected[] = {
        /* Retained base properties */
        { "ro.board.platform", "xring_o1" },
        { "ro.hardware.egl", "mali" },
        { "ro.build.version.sdk", "35" },
        { "ro.opengles.version", "196610" },
        /* In-place updated + added arm.gralloc.usage.prop */
        { "ro.vendor.arm.gralloc.no_afbc_usage_flags", "0x20000000" },
        { "ro.vendor.arm.gralloc.no_afbc_usage_mask", "0x60000000" },
        { "ro.vendor.arm.gralloc.force_back_buffer_usage_flags", "0x40000000000000" },
        { "ro.vendor.arm.gralloc.force_back_buffer_usage_mask", "0x40000000000000" },
        { "ro.vendor.arm.gralloc.shared_access_usage_flags", "0x10000000" },
        { "ro.vendor.arm.gralloc.shared_access_usage_mask", "0x50000000" },
        { "ro.vendor.arm.gralloc.afrc_rgba_usage_flags", "0x50000000,0x60000000,0x40000000" },
        { "ro.vendor.arm.gralloc.afrc_rgba_usage_mask", "0x70000000" },
        { "ro.vendor.arm.gralloc.afrc_luma_usage_flags", "0x50000000,0x60000000,0x40000000" },
        { "ro.vendor.arm.gralloc.afrc_luma_usage_mask", "0x70000000" },
        { "ro.vendor.arm.gralloc.afrc_chroma_usage_flags", "0x100000000000000,0x80000000000000,0x180000000000000" },
        { "ro.vendor.arm.gralloc.afrc_chroma_usage_mask", "0x180000000000000" },
        /* Critical RGB EGL configs (including Round 4 crash site r8_g8_b8_a0_24bit_fixed.hal_format) */
        { "ro.vendor.arm.egl.configs.r8_g8_b8_a8_32bit_fixed.hal_format", "0x1" },
        { "ro.vendor.arm.egl.configs.r8_g8_b8_a8_32bit_fixed.recordable", "true" },
        { "ro.vendor.arm.egl.configs.r8_g8_b8_a8_32bit_fixed.framebuffer_target", "true" },
        { "ro.vendor.arm.egl.configs.r8_g8_b8_a0_32bit_fixed.hal_format", "0x2" },
        { "ro.vendor.arm.egl.configs.r8_g8_b8_a0_24bit_fixed.hal_format", "0x3" },
        { "ro.vendor.arm.egl.configs.r8_g8_b8_a0_24bit_fixed.recordable", "false" },
        { "ro.vendor.arm.egl.configs.r8_g8_b8_a0_24bit_fixed.framebuffer_target", "false" },
        { "ro.vendor.arm.egl.configs.r5_g6_b5_a0_16bit_fixed.hal_format", "0x4" },
        { "ro.vendor.arm.egl.configs.r5_g6_b5_a0_16bit_fixed.framebuffer_target", "true" },
        { "ro.vendor.arm.egl.configs.r10_g10_b10_a2_32bit_fixed.hal_format", "0x2b" },
        { "ro.vendor.arm.egl.configs.r16_g16_b16_a16_64bit_float.hal_format", "0x16" },
        { "ro.vendor.arm.egl.configs.r16_g16_b16_a16_64bit_float.recordable", "false" },
        { "ro.vendor.arm.egl.configs.r16_g16_b16_a16_64bit_float.framebuffer_target", "false" },
        { "ro.vendor.arm.egl.configs.r8_g8_b8_a0_24bit_yuv_special.hal_format", "0x23" },
        { "ro.vendor.arm.egl.configs.r8_g8_b8_a0_24bit_yuv_special.framebuffer_target", "false" },
        /* YUV EGL configs */
        { "ro.vendor.arm.egl.configs.yuyv.hal_format", "0x102" },
        { "ro.vendor.arm.egl.configs.nv12.hal_format", "0x100" },
        { "ro.vendor.arm.egl.configs.nv21.hal_format", "0x101" },
        { "ro.vendor.arm.egl.configs.nv16.hal_format", "0x10" },
        { "ro.vendor.arm.egl.configs.yuv420.hal_format", "0x108" },
        { "ro.vendor.arm.egl.configs.yvu420.hal_format", "0x10e" },
        { "ro.vendor.arm.egl.configs.y410.hal_format", "0x107" },
        { "ro.vendor.arm.egl.configs.y210.hal_format", "0x106" },
        { "ro.vendor.arm.egl.configs.y0l2.hal_format", "0x103" },
        { "ro.vendor.arm.egl.configs.p210.hal_format", "0x105" },
        { "ro.vendor.arm.egl.configs.p010.hal_format", "0x104" },
        { "ro.vendor.arm.egl.configs.p010.recordable", "true" },
        { "ro.vendor.arm.egl.configs.q410.hal_format", "0x10a" },
        { "ro.vendor.arm.egl.configs.q410.recordable", "true" },
        /* XRing gralloc & platform / fingerprint properties */
        { "vendor.xring.gralloc.afbc_enable", "1" },
        { "vendor.xring.gralloc.afbc_scramble", "1" },
        { "vendor.xring.gralloc.version", "17.10" },
        { "vendor.xring.gralloc.loglevel", "I" },
        { "ro.arch", "arm64" },
        { "ro.bionic.arch", "arm64" },
        { "ro.build.fingerprint", "Xiaomi/dijun/dijun:15/AP3A.240905.015.A2/OS4.0.5.0.XODCN:user/release-keys" },
        { "ro.vendor.build.fingerprint", "Xiaomi/dijun/dijun:15/AP3A.240905.015.A2/OS4.0.5.0.XODCN:user/release-keys" }
    };

    const dijun_host_shim_callbacks_t *shim_cbs = dijun_host_get_shim_callbacks();
    assert(shim_cbs != NULL && shim_cbs->get_system_prop != NULL);
    uintptr_t host_tp = dijun_tcb_read_tp();

    for (size_t i = 0; i < sizeof(k_expected) / sizeof(k_expected[0]); ++i) {
        char val_buf[92] = {0};
        int len = dijun_test_bionic_prop_get(k_expected[i].k, val_buf);
        assert(len == (int)strlen(k_expected[i].v));
        assert(strcmp(val_buf, k_expected[i].v) == 0);

        const void *pi = fn_pfind(k_expected[i].k);
        assert(pi != NULL);
        r4_prop_cb_capture_t cap;
        memset(&cap, 0, sizeof(cap));
        fn_pread_cb(pi, r4_prop_verify_cb, &cap);
        assert(cap.called == 1);
        assert(strcmp(cap.name, k_expected[i].k) == 0);
        assert(strcmp(cap.val, k_expected[i].v) == 0);
        assert(cap.serial >= 1U);
        assert(cap.cb_tp != 0U && dijun_tcb_read_tp() == host_tp);

        char shim_buf[92] = {0};
        assert(shim_cbs->get_system_prop(k_expected[i].k, shim_buf, sizeof(shim_buf)) == len);
        assert(strcmp(shim_buf, k_expected[i].v) == 0);
    }

    /* Missing optional Mali property must cleanly return NULL / 0 without side effects */
    assert(fn_pfind("ro.vendor.arm.egl.configs.nv12.dataspaces_to_exclude") == NULL);

    /* AFBC scramble lockstep via DIJUN_DPU_AFBC_CONF_PATH (scramble=0 <-> scramble=1) */
    {
        char tmp_afbc[] = "/tmp/dijun_gpu_afbc_XXXXXX";
        int tfd = mkstemp(tmp_afbc);
        assert(tfd >= 0);
        assert(write(tfd, "enable=1\nscramble=0\n", 20) == 20);
        close(tfd);
        setenv("DIJUN_DPU_AFBC_CONF_PATH", tmp_afbc, 1);
        char sbuf[92] = {0};
        assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", sbuf) == 1 &&
               strcmp(sbuf, "0") == 0);
        tfd = open(tmp_afbc, O_WRONLY | O_TRUNC);
        assert(tfd >= 0 && write(tfd, "enable=1\nscramble=1\n", 20) == 20);
        close(tfd);
        memset(sbuf, 0, sizeof(sbuf));
        assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", sbuf) == 1 &&
               strcmp(sbuf, "1") == 0);
        unsetenv("DIJUN_DPU_AFBC_CONF_PATH");
        unlink(tmp_afbc);
    }

    /* 3. Dynamic growth above 76 base entries (well past legacy 64 cap, within 256 cap) */
    for (int i = 0; i < 64; ++i) {
        char dk[92], dv[92], got[92];
        snprintf(dk, sizeof(dk), "vendor.dijun.r4.dyn.%d", i);
        snprintf(dv, sizeof(dv), "dyn_val_%d", i);
        assert(dijun_test_bionic_prop_set(dk, dv) == 0);
        assert(dijun_test_bionic_prop_get(dk, got) == (int)strlen(dv));
        assert(strcmp(got, dv) == 0);
    }
    /* In-place update increments serial by +2 without creating duplicate entry */
    assert(dijun_test_bionic_prop_set("vendor.dijun.r4.dyn.7", "updated_val_7") == 0);
    r4_prop_cb_capture_t upd_cap;
    memset(&upd_cap, 0, sizeof(upd_cap));
    dijun_test_bionic_prop_read_cb("vendor.dijun.r4.dyn.7", r4_prop_verify_cb, &upd_cap);
    assert(upd_cap.called == 1 && strcmp(upd_cap.val, "updated_val_7") == 0 && upd_cap.serial == 3U);

    /* DIJUN_PROP_* env injection above index 140 */
    setenv("DIJUN_PROP_VENDOR_DIJUN_R4_ENV_INJECT", "env_ok_256", 1);
    char env_got[92] = {0};
    assert(dijun_test_bionic_prop_get("vendor.dijun.r4.env_inject", env_got) == 10);
    assert(strcmp(env_got, "env_ok_256") == 0);
    unsetenv("DIJUN_PROP_VENDOR_DIJUN_R4_ENV_INJECT");

    /* 4. Multithreaded TSan stress over dynamic prop_set + prop_read_callback */
    dijun_tcb_reset_for_test();
    pthread_t th[4];
    for (int i = 0; i < 4; ++i) {
        assert(pthread_create(&th[i], NULL, r4_prop_concurrent_worker, (void *)(intptr_t)i) == 0);
    }
    for (int i = 0; i < 4; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
    }

    size_t final_cnt = dijun_test_bionic_prop_table_audit(&dups, &truncs, &max_klen, &max_vlen);
    assert(final_cnt == 76U + 64U + 1U + 4U);
    assert(dups == 0U && truncs == 0U && max_klen < 92U && max_vlen < 92U);

    printf("[OK] test_hotfix_r4_os4_egl_gralloc_props (base=%zu->%zu, 0 dups, 0 trunc, OS4 RGB/YUV/Gralloc/FP + TSan)\n",
           base_cnt, final_cnt);
}

extern int dijun_test_wsi_check_abi_offsets(const bionic_ANativeWindow_t *w,
                                            const bionic_ANativeWindowBuffer_t *b);

static uint32_t g_mock_ci_mod_cnt = 0;
static uint64_t g_mock_ci_mods[16];

static int32_t mock_vk_create_image_mod_capture(void *dev, const void *ci,
                                                const void *al, uint64_t *img) {
    (void)dev; (void)al;
    g_mock_ci_mod_cnt = 0;
    memset(g_mock_ci_mods, 0, sizeof(g_mock_ci_mods));
    const struct {
        int32_t sType;
        uint32_t pad0;
        const void *pNext;
    } *hdr = (const void *)ci;
    const struct {
        int32_t sType;
        uint32_t pad0;
        const void *pNext;
        uint32_t cnt;
        uint32_t pad1;
        const uint64_t *mods;
    } *cur = hdr ? (const void *)hdr->pNext : NULL;
    while (cur) {
        if (cur->sType == 1000158003) {
            g_mock_ci_mod_cnt = cur->cnt < 16U ? cur->cnt : 16U;
            for (uint32_t i = 0; i < g_mock_ci_mod_cnt; ++i) {
                g_mock_ci_mods[i] = cur->mods[i];
            }
            break;
        }
        cur = (const void *)cur->pNext;
    }
    if (img) *img = 0x9988ULL;
    return 0;
}

static test_vk_pfn_t mock_vk_gdpa_p2c(void *dev, const char *name) {
    if (strcmp(name, "vkCreateImage") == 0) {
        return (test_vk_pfn_t)mock_vk_create_image_mod_capture;
    }
    return mock_vk_gdpa(dev, name);
}

static void test_p2c_dpu_d1p_afbc_whitelist_and_no_afbc_usage(void) {
    void (*rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_release");
    const bionic_native_handle_t *(*get_nh)(const bionic_AHardwareBuffer_t *) =
        (const bionic_native_handle_t *(*)(const bionic_AHardwareBuffer_t *))
        dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_getNativeHandle");

    /* 1. Exhaustive combinatoric count over ARM AFBC flags:
     *    RGB (RGBA8888 / BGRA8888 / RGBA1010102 / RGB565) -> 64 valid AFBC modifiers (incl. OS4 SPARSE+SC)
     *    YUV (NV12 / P010) -> exact 8 valid AFBC modifiers (no YTR/SPARSE/SC) */
    const uint64_t sbs[4] = { 0ULL, DIJUN_AFBC_MOD_BLOCK_16x16, DIJUN_AFBC_MOD_BLOCK_32x8, DIJUN_AFBC_MOD_BLOCK_64x4 };
    int rgb_valid = 0, nv12_valid = 0, p010_valid = 0, nv21_valid = 0;
    for (size_t s = 0; s < 4U; ++s) {
        for (uint64_t fl = 0; fl < 64ULL; ++fl) {
            uint64_t fbits = 0ULL;
            if (fl & 1ULL) fbits |= DIJUN_AFBC_MOD_YTR;
            if (fl & 2ULL) fbits |= DIJUN_AFBC_MOD_SPLIT;
            if (fl & 4ULL) fbits |= DIJUN_AFBC_MOD_SPARSE;
            if (fl & 8ULL) fbits |= DIJUN_AFBC_MOD_TILED;
            if (fl & 16ULL) fbits |= DIJUN_AFBC_MOD_CBR;
            if (fl & 32ULL) fbits |= DIJUN_AFBC_MOD_SC;
            uint64_t mod = DIJUN_DRM_FORMAT_MOD_ARM_AFBC(sbs[s] | fbits);
            if (dijun_dpu_d1p_is_mod_supported(DIJUN_OHOS_FMT_RGBA_8888, mod)) rgb_valid++;
            if (dijun_dpu_d1p_is_mod_supported(DIJUN_OHOS_FMT_YCBCR_420_SP, mod)) nv12_valid++;
            if (dijun_dpu_d1p_is_mod_supported(DIJUN_OHOS_FMT_YCBCR_P010, mod)) p010_valid++;
            if (dijun_dpu_d1p_is_mod_supported(DIJUN_OHOS_FMT_YCRCB_420_SP, mod)) nv21_valid++;
        }
    }
    assert(rgb_valid == 32);
    assert(nv12_valid == 8);
    assert(p010_valid == 8);
    assert(nv21_valid == 0);
    assert(dijun_dpu_d1p_is_mod_supported(DIJUN_OHOS_FMT_RGBA_8888, 0x0800000000000071ULL) == 1);
    assert(dijun_dpu_d1p_is_mod_supported(DIJUN_OHOS_FMT_BGRA_8888, 0x0800000000000061ULL) == 1);
    assert(dijun_dpu_d1p_is_mod_supported(DIJUN_OHOS_FMT_RGBA_8888, 0x0800000000000351ULL) == 0);
    assert(dijun_dpu_d1p_is_mod_supported(DIJUN_OHOS_FMT_BGRA_8888, 0x0800000000000341ULL) == 0);
    assert(dijun_dpu_d1p_is_mod_supported(DIJUN_OHOS_FMT_RGBA_8888, DIJUN_DRM_FORMAT_MOD_LINEAR) == 1);
    assert(dijun_dpu_d1p_is_mod_supported(DIJUN_OHOS_FMT_RGBA_8888, DIJUN_DRM_FORMAT_MOD_ARM_AFRC(1ULL)) == 0);
    assert(dijun_dpu_d1p_is_mod_supported(DIJUN_OHOS_FMT_RGBA_8888, 0x0802000000000001ULL) == 0);

    /* 2. Verify CBR (0x80), 64x4, AFRC, and YUV YTR/SPARSE/SC are stripped -> LINEAR + trace logged + 0x20000000 set */
    const struct {
        int32_t fmt;
        uint64_t bad_mod;
    } bad_cases[] = {
        { DIJUN_OHOS_FMT_RGBA_8888,    DIJUN_DRM_FORMAT_MOD_ARM_AFBC(DIJUN_AFBC_MOD_BLOCK_16x16 | DIJUN_AFBC_MOD_CBR) },
        { DIJUN_OHOS_FMT_RGBA_8888,    DIJUN_DRM_FORMAT_MOD_ARM_AFBC(DIJUN_AFBC_MOD_BLOCK_64x4 | DIJUN_AFBC_MOD_TILED) },
        { DIJUN_OHOS_FMT_RGBA_8888,    DIJUN_DRM_FORMAT_MOD_ARM_AFRC(1ULL) },
        { DIJUN_OHOS_FMT_YCBCR_420_SP, DIJUN_DRM_FORMAT_MOD_ARM_AFBC(DIJUN_AFBC_MOD_BLOCK_16x16 | DIJUN_AFBC_MOD_YTR) },
        { DIJUN_OHOS_FMT_YCBCR_P010,   DIJUN_DRM_FORMAT_MOD_ARM_AFBC(DIJUN_AFBC_MOD_BLOCK_32x8 | DIJUN_AFBC_MOD_YTR | DIJUN_AFBC_MOD_TILED) },
        { DIJUN_OHOS_FMT_YCBCR_420_SP, DIJUN_DRM_FORMAT_MOD_ARM_AFBC(DIJUN_AFBC_MOD_BLOCK_16x16 | DIJUN_AFBC_MOD_TILED | DIJUN_AFBC_MOD_SPARSE) },
        { DIJUN_OHOS_FMT_YCBCR_P010,   DIJUN_DRM_FORMAT_MOD_ARM_AFBC(DIJUN_AFBC_MOD_BLOCK_16x16 | DIJUN_AFBC_MOD_TILED | DIJUN_AFBC_MOD_SC) },
    };

    dijun_trace_set_enabled(1);
    dijun_trace_clear();
    for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); ++i) {
        union {
            uint8_t raw[sizeof(dijun_ohos_buffer_handle_t) + 4 * sizeof(int32_t)];
            dijun_ohos_buffer_handle_t bh;
        } u;
        memset(&u, 0, sizeof(u));
        u.bh.fd = -1;
        u.bh.width = 128;
        u.bh.height = 128;
        u.bh.stride = (bad_cases[i].fmt == DIJUN_OHOS_FMT_YCBCR_P010) ? 256 :
                      ((bad_cases[i].fmt == DIJUN_OHOS_FMT_YCBCR_420_SP) ? 128 : 512);
        u.bh.size = 65536;
        u.bh.format = bad_cases[i].fmt;
        u.bh.usage = DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_HW_COMPOSER;
        u.bh.reserveInts = 3U;
        u.bh.reserve[0] = (i & 1U) ? DIJUN_BH_RESERVE_MOD_MAGIC_ALT : DIJUN_BH_RESERVE_MOD_MAGIC;
        u.bh.reserve[1] = (int32_t)(bad_cases[i].bad_mod & 0xffffffffULL);
        u.bh.reserve[2] = (int32_t)(bad_cases[i].bad_mod >> 32);

        int was_rej = 0;
        assert(dijun_ohos_sanitize_bh_drm_modifier(&u.bh, &was_rej) == DIJUN_DRM_FORMAT_MOD_LINEAR);
        assert(was_rej == 1);

        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(NULL, &u.bh);
        assert(ahb != NULL);
        dijun_shim_buffer_meta_t m = {};
        assert(dijun_ohos_query_handle_meta(get_nh(ahb), &m) == 0);
        assert(m.drm_modifier == DIJUN_DRM_FORMAT_MOD_LINEAR);
        assert(m.compression_value == 0ULL);
        assert((m.usage & DIJUN_NO_AFBC_USAGE_FLAG) == DIJUN_NO_AFBC_USAGE_FLAG);
        rel(ahb);
    }

    dijun_trace_event_t evs[32];
    size_t ev_cnt = dijun_trace_snapshot(evs, 32U);
    size_t rej_traces = 0U;
    for (size_t i = 0; i < ev_cnt; ++i) {
        if (strcmp(evs[i].cat, "WSI_MOD_REJECT") == 0) rej_traces++;
    }
    assert(rej_traces >= 5U);
    dijun_trace_set_enabled(0);

    /* 3. Valid AFBC P010 ('DJMD' magic) clears 0x20000000 and enforces single-plane layout */
    union {
        uint8_t raw[sizeof(dijun_ohos_buffer_handle_t) + 4 * sizeof(int32_t)];
        dijun_ohos_buffer_handle_t bh;
    } up;
    memset(&up, 0, sizeof(up));
    uint64_t p010_afbc = DIJUN_DRM_FORMAT_MOD_ARM_AFBC(
        DIJUN_AFBC_MOD_BLOCK_32x8 | DIJUN_AFBC_MOD_SPLIT | DIJUN_AFBC_MOD_TILED);
    up.bh.fd = -1;
    up.bh.width = 1920;
    up.bh.height = 1080;
    up.bh.stride = 3840;
    up.bh.size = 6291456;
    up.bh.format = DIJUN_OHOS_FMT_YCBCR_P010;
    up.bh.usage = DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_HW_COMPOSER;
    up.bh.reserveInts = 3U;
    up.bh.reserve[0] = DIJUN_BH_RESERVE_MOD_MAGIC_ALT;
    up.bh.reserve[1] = (int32_t)(p010_afbc & 0xffffffffULL);
    up.bh.reserve[2] = (int32_t)(p010_afbc >> 32);

    bionic_AHardwareBuffer_t *ahb_pa = dijun_ohos_wrap_native_buffer(NULL, &up.bh);
    assert(ahb_pa != NULL);
    dijun_shim_buffer_meta_t mpa = {};
    assert(dijun_ohos_query_handle_meta(get_nh(ahb_pa), &mpa) == 0);
    assert(mpa.drm_modifier == p010_afbc);
    assert(mpa.compression_value == 0ULL); /* arm.graphics.Compression: 0 = AFBC */
    assert((mpa.usage & DIJUN_NO_AFBC_USAGE_MASK) == 0ULL);
    assert(mpa.plane_count == 1U && mpa.plane_sizes[0] == 6291456ULL);
    rel(ahb_pa);

    printf("[OK] test_p2c_dpu_d1p_afbc_whitelist_and_no_afbc_usage (RGB=16, YUV=8, SPARSE/64x4/AFRC/YTR->LINEAR+0x20000000)\n");
}

static void test_p2c_wsi_abi_offsets_and_vk_bridge(void) {
    /* 1. Verify exact AOSP LP64 ANativeWindow & ANativeWindowBuffer offsets + 16-slot reuse */
    int mfd = memfd_create("p2c_slot_test", MFD_CLOEXEC);
    assert(mfd >= 0 && ftruncate(mfd, 16384) == 0);
    memset(&g_mock_nw, 0, sizeof(g_mock_nw));
    g_mock_nw.width = 64;
    g_mock_nw.height = 64;
    g_mock_nw.format = DIJUN_OHOS_FMT_RGBA_8888;
    g_mock_nw.bh.fd = mfd;
    g_mock_nw.bh.width = 64;
    g_mock_nw.bh.height = 64;
    g_mock_nw.bh.stride = 256;
    g_mock_nw.bh.size = 16384;
    g_mock_nw.bh.format = DIJUN_OHOS_FMT_RGBA_8888;
    g_mock_nw.bh.usage = DIJUN_HBM_USE_HW_RENDER;

    dijun_ohos_surface_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.nw_ref = mock_nw_ref;
    ops.nw_unref = mock_nw_unref;
    ops.nw_handle_opt = mock_nw_handle_opt;
    ops.nw_request_buffer = mock_nw_req;
    ops.nw_flush_buffer = mock_nw_flush;
    ops.nw_abort_buffer = mock_nw_abort;
    ops.nw_get_buffer_handle = mock_nw_get_bh;
    dijun_ohos_wsi_set_ops(&ops);

    bionic_ANativeWindow_t *anw = dijun_ohos_wrap_window(&g_mock_nw);
    assert(anw != NULL);
    bionic_ANativeWindowBuffer_t *b1 = NULL, *b2 = NULL;
    int f1 = -1, f2 = -1;
    assert(dijun_test_anw_dequeue(anw, &b1, &f1) == 0 && b1 != NULL);
    assert(dijun_test_wsi_check_abi_offsets(anw, b1) == 0);

    int min_si = -1, max_si = -1;
    float ydpi = 0.0f;
    assert(dijun_test_anw_query(anw, BIONIC_NW_MIN_SWAP_INTERVAL, &min_si) == 0 && min_si == 0);
    assert(dijun_test_anw_query(anw, BIONIC_NW_MAX_SWAP_INTERVAL, &max_si) == 0 && max_si == 1);
    assert(dijun_test_anw_queryf(anw, BIONIC_NW_YDPI_F, &ydpi) == 0 && ydpi == 120.0f);

    assert(dijun_test_anw_queue(anw, b1, f1) == 0);
    assert(dijun_test_anw_dequeue(anw, &b2, &f2) == 0 && b2 == b1);
    assert(dijun_test_anw_queue(anw, b2, f2) == 0);
    dijun_ohos_release_wrapped_window(anw);
    dijun_ohos_wsi_set_ops(NULL);
    close(mfd);

    /* 2. Verify vkGetInstanceProcAddr self-wrap & VkNativeBufferOHOS (24B -> 48B) + VkImage modifier strip */
    dijun_vk_test_bind_mock_backend(mock_vk_create_dev, mock_vk_gdpa_p2c);
    test_vk_pfn_t self_gipa = vk_icdGetInstanceProcAddr(NULL, "vkGetInstanceProcAddr");
    assert(self_gipa == (test_vk_pfn_t)vk_icdGetInstanceProcAddr);

    /* Place 24B VkNativeBufferOHOS flush against PROT_NONE page to prove zero over-read */
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_sz = (ps > 0) ? (size_t)ps : 4096U;
    uint8_t *pages = (uint8_t *)mmap(NULL, page_sz * 2U, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(pages != MAP_FAILED);
    assert(mprotect(pages + page_sz, page_sz, PROT_NONE) == 0);

    dijun_ohos_buffer_handle_t bh_vk;
    memset(&bh_vk, 0, sizeof(bh_vk));
    bh_vk.fd = -1;
    bh_vk.width = 128;
    bh_vk.height = 64;
    bh_vk.stride = 512;
    bh_vk.size = 32768;
    bh_vk.format = DIJUN_OHOS_FMT_RGBA_8888;
    bh_vk.usage = DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_TEXTURE;

    struct {
        int32_t sType;
        uint32_t pad0;
        const void *pNext;
        void *handle;
    } *nb_oh = (void *)(pages + page_sz - 24U);
    nb_oh->sType = 1000453001; /* VK_STYPE_NATIVE_BUFFER_OHOS */
    nb_oh->pad0 = 0U;
    nb_oh->pNext = NULL;
    nb_oh->handle = &bh_vk;
    assert(mprotect(pages, page_sz, PROT_READ) == 0);

    void *pctx = NULL;
    const struct {
        int32_t sType;
        uint32_t pad0;
        const void *pNext;
        const void *handle;
        int32_t stride;
        int32_t format;
        int32_t usage;
        uint32_t pad1;
        uint64_t consumer;
        uint64_t producer;
        uint64_t usage3;
        const void *ahb;
    } *nb_and = (const void *)dijun_vk_test_translate_pnext_alloc(nb_oh, &pctx);
    _Static_assert(sizeof(*nb_and) == 72U, "test nb_and view must be 72B");
    assert(nb_and != NULL && nb_and->sType == 1000010000);
    assert(nb_and->stride == 128 && nb_and->format == BIONIC_AHB_FMT_R8G8B8A8_UNORM);
    assert((nb_and->consumer & DIJUN_NO_AFBC_USAGE_FLAG) == DIJUN_NO_AFBC_USAGE_FLAG);
    assert(nb_and->usage3 == nb_and->consumer);
    assert(nb_and->ahb != NULL);
    dijun_vk_test_translate_pnext_free(pctx);
    assert(munmap(pages, page_sz * 2U) == 0);

    /* Verify wrapped_CreateImage strips SPARSE & AFRC modifiers on DRM modifier tiling */
    typedef int32_t (*pfn_cdev)(void *, const void *, const void *, void **);
    typedef test_vk_pfn_t (*pfn_gdpa)(void *, const char *);
    typedef int32_t (*pfn_cimg)(void *, const void *, const void *, uint64_t *);
    typedef void (*pfn_ddev)(void *, const void *);
    pfn_cdev fn_cdev = (pfn_cdev)vk_icdGetInstanceProcAddr(NULL, "vkCreateDevice");
    pfn_gdpa fn_gdpa = (pfn_gdpa)vk_icdGetInstanceProcAddr(NULL, "vkGetDeviceProcAddr");
    struct {
        int32_t sType; uint32_t pad0; const void *pNext; uint32_t flags;
        uint32_t qcnt; const void *pq; uint32_t lcnt; const char *const *pl;
        uint32_t ecnt; const char *const *pe; const void *pf;
    } dci = { 3, 0, NULL, 0, 0, NULL, 0, NULL, 0, NULL, NULL };
    void *dev = NULL;
    assert(fn_cdev((void *)0x1, &dci, NULL, &dev) == 0 && dev != NULL);
    pfn_cimg fn_cimg = (pfn_cimg)fn_gdpa(dev, "vkCreateImage");
    assert(fn_cimg != NULL);

    const uint64_t in_mods[4] = {
        DIJUN_DRM_FORMAT_MOD_ARM_AFBC(DIJUN_AFBC_MOD_BLOCK_16x16 | DIJUN_AFBC_MOD_CBR),                                /* reject */
        DIJUN_DRM_FORMAT_MOD_ARM_AFRC(1ULL),                                                                           /* reject */
        DIJUN_DRM_FORMAT_MOD_ARM_AFBC(DIJUN_AFBC_MOD_BLOCK_16x16 | DIJUN_AFBC_MOD_YTR | DIJUN_AFBC_MOD_SPLIT | DIJUN_AFBC_MOD_SPARSE), /* keep OS4 0x071 */
        DIJUN_DRM_FORMAT_MOD_LINEAR                                                                                    /* keep */
    };
    struct {
        int32_t sType;
        uint32_t pad0;
        const void *pNext;
        uint32_t cnt;
        uint32_t pad1;
        const uint64_t *mods;
    } ml_node = { 1000158003, 0, NULL, 4U, 0, in_mods };
    struct {
        int32_t sType; uint32_t pad0; const void *pNext; uint32_t flags;
        int32_t imageType; int32_t format; uint32_t w, h, d, mips, layers;
        int32_t samples; int32_t tiling; uint32_t usage; int32_t sharing;
        uint32_t qfcnt; const uint32_t *pqf; int32_t layout; uint32_t pad1;
    } ici = { 14, 0, &ml_node, 0, 1, 37, 64, 64, 1, 1, 1, 1, 1000158000, 0x10U, 0, 0, NULL, 0, 0 };
    uint64_t out_img = 0;
    assert(fn_cimg(dev, &ici, NULL, &out_img) == 0 && out_img == 0x9988ULL);
    assert(g_mock_ci_mod_cnt == 2U);
    assert(g_mock_ci_mods[0] == in_mods[2] && g_mock_ci_mods[1] == DIJUN_DRM_FORMAT_MOD_LINEAR);

    pfn_ddev fn_ddev = (pfn_ddev)fn_gdpa(dev, "vkDestroyDevice");
    fn_ddev(dev, NULL);
    dijun_vk_test_bind_mock_backend(NULL, NULL);

    printf("[OK] test_p2c_wsi_abi_offsets_and_vk_bridge (ANWB +0x38/+0x68, ANW +0x90, 16-slot reuse, VkNB 24B->48B, VkImage mod strip)\n");
}

extern void dijun_test_wsi_seed_libsurface_default_ops(const dijun_ohos_surface_ops_t *ops);
extern int dijun_test_wsi_is_from_libsurface(void);
extern int dijun_test_bionic_shim_p2c_hotfix(void);

static int g_spy_nb_get_bh_calls = 0;
static int g_spy_nw_get_bh_calls = 0;
static int g_spy_nb_ref_calls = 0;
static int g_spy_nb_unref_calls = 0;
static dijun_ohos_buffer_handle_t g_spy_real_sb_bh;
alignas(8) static const uintptr_t g_mock_cpp_surfacebuffer_vtbl[4] = {
    0x1111ULL, 0x2222ULL, 0x3333ULL, 0x4444ULL
};

typedef struct mock_cpp_surface_buffer {
    const uintptr_t *vptr;
    uint32_t tag;
    uint32_t pad_0c;
    uint32_t magic_wbuf;
    uint32_t pad_14;
    uint64_t sfbuf_ptr;
    uint64_t pad_tail;
} mock_cpp_surface_buffer_t;
_Static_assert(sizeof(mock_cpp_surface_buffer_t) == 40U, "mock_cpp_surface_buffer_t must be >=40B");
_Static_assert(offsetof(mock_cpp_surface_buffer_t, magic_wbuf) == 0x10U, "magic_wbuf @ +0x10");
_Static_assert(offsetof(mock_cpp_surface_buffer_t, sfbuf_ptr) == 0x18U, "sfbuf_ptr @ +0x18");

static dijun_ohos_buffer_handle_t *spy_libsurface_nw_get_bh(void *nwb) {
    g_spy_nw_get_bh_calls++;
    /* Mirrors libsurface.z.so OH_NativeWindow_GetBufferHandleFromNative ('WBUF' @ +0x10, sfbuf @ +0x18) */
    const mock_cpp_surface_buffer_t *sb = (const mock_cpp_surface_buffer_t *)nwb;
    if (sb && sb->magic_wbuf == 0x57425546U && sb->sfbuf_ptr >= 0x10000ULL) {
        return (dijun_ohos_buffer_handle_t *)(uintptr_t)sb->sfbuf_ptr;
    }
    return NULL;
}

static dijun_ohos_buffer_handle_t *spy_libsurface_nb_get_bh(void *nb) {
    g_spy_nb_get_bh_calls++;
    /* Mirrors libsurface.z.so OH_NativeBuffer_GetBufferHandle: crashes if called on raw BufferHandle*! */
    const mock_cpp_surface_buffer_t *sb = (const mock_cpp_surface_buffer_t *)nb;
    assert(sb != NULL && sb->vptr == g_mock_cpp_surfacebuffer_vtbl && sb->tag == 0x53425546U);
    return &g_spy_real_sb_bh;
}

static int32_t spy_libsurface_nb_ref(void *nb) {
    const mock_cpp_surface_buffer_t *sb = (const mock_cpp_surface_buffer_t *)nb;
    assert(sb != NULL && sb->vptr == g_mock_cpp_surfacebuffer_vtbl);
    g_spy_nb_ref_calls++;
    return 0;
}

static int32_t spy_libsurface_nb_unref(void *nb) {
    const mock_cpp_surface_buffer_t *sb = (const mock_cpp_surface_buffer_t *)nb;
    assert(sb != NULL && sb->vptr == g_mock_cpp_surfacebuffer_vtbl);
    g_spy_nb_unref_calls++;
    return 0;
}

static void test_p2c_hotfix_wsi_vtbl_shim_sret_and_trace(void) {
    /* (a) Bug #1: raw BufferHandle* ({fd=10, width=64} -> 0x000000400000000a, plus 8B-aligned
     *     {fd=8, width=64} -> 0x0000004000000008) MUST NEVER invoke libsurface OH_NativeBuffer_GetBufferHandle */
    dijun_ohos_surface_ops_t sys_ops;
    memset(&sys_ops, 0, sizeof(sys_ops));
    sys_ops.nw_get_buffer_handle = spy_libsurface_nw_get_bh;
    sys_ops.nb_get_buffer_handle = spy_libsurface_nb_get_bh;
    sys_ops.nb_ref = spy_libsurface_nb_ref;
    sys_ops.nb_unref = spy_libsurface_nb_unref;

    g_spy_nb_get_bh_calls = 0;
    g_spy_nw_get_bh_calls = 0;
    g_spy_nb_ref_calls = 0;
    g_spy_nb_unref_calls = 0;
    dijun_test_wsi_seed_libsurface_default_ops(&sys_ops);
    assert(dijun_test_wsi_is_from_libsurface() == 1);

    /* Case a1: Exact crash reproducer {fd=10, width=64} -> first 8B = 0x000000400000000a */
    int mfd = memfd_create("p2c_raw_bh", MFD_CLOEXEC);
    assert(mfd >= 0 && ftruncate(mfd, 16384) == 0);
    /* Ensure we also test literal fd=10 bit-pattern via non-dup or real dup2/raw fd */
    dijun_ohos_buffer_handle_t raw_bh10;
    memset(&raw_bh10, 0, sizeof(raw_bh10));
    raw_bh10.fd = 10;
    raw_bh10.width = 64;
    raw_bh10.stride = 256;
    raw_bh10.height = 64;
    raw_bh10.size = 16384;
    raw_bh10.format = DIJUN_OHOS_FMT_RGBA_8888;
    raw_bh10.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_TEXTURE;
    uint64_t head10 = 0;
    memcpy(&head10, &raw_bh10, sizeof(head10));
    assert(head10 == 0x000000400000000aULL);

    assert(dijun_ohos_is_native_window_buffer_magic(&raw_bh10) == 0);
    bionic_ANativeWindowBuffer_t *nwb10 = dijun_ohos_wrap_buffer_to_nwb(&raw_bh10);
    assert(nwb10 != NULL);
    /* Both nw_get_buffer_handle and nb_get_buffer_handle MUST be skipped on raw BufferHandle*! */
    assert(g_spy_nw_get_bh_calls == 0);
    assert(g_spy_nb_get_bh_calls == 0);
    assert(g_spy_nb_ref_calls == 0);
    dijun_ohos_release_nwb(nwb10);

    bionic_AHardwareBuffer_t *ahb10 = NULL;
    bionic_native_handle_t *nh10 = dijun_ohos_native_handle_from_oh(&raw_bh10, &ahb10);
    assert(nh10 != NULL && ahb10 != NULL);
    assert(g_spy_nw_get_bh_calls == 0);
    assert(g_spy_nb_get_bh_calls == 0);
    void (*ahb_rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_release");
    assert(ahb_rel != NULL);
    ahb_rel(ahb10);

    /* Case a2: 8-byte aligned bogus vtbl {fd=8, width=64} -> 0x0000004000000008 exercises dladdr==0 guard */
    dijun_ohos_buffer_handle_t raw_bh8 = raw_bh10;
    raw_bh8.fd = 8;
    uint64_t head8 = 0;
    memcpy(&head8, &raw_bh8, sizeof(head8));
    assert((head8 & 7ULL) == 0ULL && head8 >= 0x10000000ULL);
    bionic_ANativeWindowBuffer_t *nwb8 = dijun_ohos_wrap_buffer_to_nwb(&raw_bh8);
    assert(nwb8 != NULL);
    assert(g_spy_nb_get_bh_calls == 0);
    dijun_ohos_release_nwb(nwb8);

    /* Case a3: Real C++ SurfaceBuffer* with valid in-image vptr DOES invoke nb_get_buffer_handle */
    memset(&g_spy_real_sb_bh, 0, sizeof(g_spy_real_sb_bh));
    g_spy_real_sb_bh.fd = mfd;
    g_spy_real_sb_bh.width = 64;
    g_spy_real_sb_bh.stride = 256;
    g_spy_real_sb_bh.height = 64;
    g_spy_real_sb_bh.size = 16384;
    g_spy_real_sb_bh.format = DIJUN_OHOS_FMT_RGBA_8888;
    g_spy_real_sb_bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;
    mock_cpp_surface_buffer_t fake_sb = { g_mock_cpp_surfacebuffer_vtbl, 0x53425546U, 0U, 0U, 0U, 0ULL, 0ULL };
    assert((uintptr_t)fake_sb.vptr >= 0x10000ULL && ((uintptr_t)fake_sb.vptr & 7U) == 0U);
    assert(dijun_ohos_is_native_window_buffer_magic(&fake_sb) == 0);
    bionic_ANativeWindowBuffer_t *nwb_sb = dijun_ohos_wrap_buffer_to_nwb(&fake_sb);
    assert(nwb_sb != NULL);
    assert(g_spy_nw_get_bh_calls == 0);
    assert(g_spy_nb_get_bh_calls == 1 && g_spy_nb_ref_calls == 1);
    dijun_ohos_release_nwb(nwb_sb);
    assert(g_spy_nb_unref_calls == 1);

    /* Case a3b: Valid 'WBUF' NativeWindowBuffer* (+0x10=0x57425546, +0x18=sfbuf) invokes nw_get_buffer_handle */
    mock_cpp_surface_buffer_t fake_wbuf = {
        g_mock_cpp_surfacebuffer_vtbl, 0U, 0U, 0x57425546U, 0U, (uint64_t)(uintptr_t)&g_spy_real_sb_bh, 0ULL
    };
    assert(dijun_ohos_is_native_window_buffer_magic(&fake_wbuf) == 1);
    bionic_ANativeWindowBuffer_t *nwb_wbuf = dijun_ohos_wrap_buffer_to_nwb(&fake_wbuf);
    assert(nwb_wbuf != NULL);
    assert(g_spy_nw_get_bh_calls == 1 && g_spy_nb_get_bh_calls == 1);
    dijun_ohos_release_nwb(nwb_wbuf);
    close(mfd);

    /* Case a4: dijun_ohos_wsi_set_ops(non-null) clears libsurface flag; set_ops(NULL) restores default ops! */
    dijun_ohos_surface_ops_t custom_ops;
    memset(&custom_ops, 0, sizeof(custom_ops));
    dijun_ohos_wsi_set_ops(&custom_ops);
    assert(dijun_test_wsi_is_from_libsurface() == 0);
    assert(dijun_ohos_wsi_get_ops()->nb_get_buffer_handle == NULL);

    dijun_ohos_wsi_set_ops(NULL);
    assert(dijun_test_wsi_is_from_libsurface() == 1);
    assert(dijun_ohos_wsi_get_ops()->nb_get_buffer_handle == spy_libsurface_nb_get_bh);
    dijun_test_wsi_seed_libsurface_default_ops(NULL);

    /* Verify AIMapper v5 listSupportedMetadataTypes 64-byte (0x40) stride (Mali 0x1086860) */
    typedef struct v5_full_view {
        uint32_t version;
        uint32_t pad0;
        void *slots_08_58[11];
        int (*listSupportedMetadataTypes)(const uint8_t **outList, size_t *outCount);
    } v5_full_view_t;
    void *v5p = NULL;
    assert(AIMapper_loadIMapper(&v5p) == 0 && v5p != NULL);
    const uint8_t *desc_bytes = NULL;
    size_t desc_cnt = 0;
    assert(((v5_full_view_t *)v5p)->listSupportedMetadataTypes(&desc_bytes, &desc_cnt) == 0);
    assert(desc_bytes != NULL && desc_cnt == 22U);
    for (size_t i = 0; i < desc_cnt; ++i) {
        const uint8_t *elem = desc_bytes + i * 0x40U;
        const char *mname = NULL;
        const char *mdesc = NULL;
        memcpy(&mname, elem + 0x00U, sizeof(mname));
        memcpy(&mdesc, elem + 0x10U, sizeof(mdesc));
        if (i < 19U) {
            assert(mname != NULL && strcmp(mname, "android.hardware.graphics.common.StandardMetadataType") == 0);
        } else {
            assert(mname != NULL &&
                   (strcmp(mname, "arm.graphics.ArmMetadataType") == 0 ||
                    strcmp(mname, "xring.graphics.XringMetadataType") == 0));
        }
        assert(mdesc != NULL && mdesc[0] != '\0');
        assert(elem[0x18] == 1U);
    }

    /* (b) Bug #2A & #2B & #4: ScopedAStatus !is_trivially_destructible + DijunHidlMapper::get */
    int shim_rc = dijun_test_bionic_shim_p2c_hotfix();
    assert(shim_rc == 0);

    /* (c) Companion Trace fix: DIJUN_MALI_TRACE=1 is NOT overwritten by gpu_engine.conf trace=0 */
    char tmp_conf[] = "/tmp/dijun_p2c_trace_XXXXXX";
    int cfd = mkstemp(tmp_conf);
    assert(cfd >= 0);
    const char *cfg_trace0 = "default=mali\nauto_fallback=1\ntrace=0\n";
    assert(write(cfd, cfg_trace0, strlen(cfg_trace0)) == (ssize_t)strlen(cfg_trace0));
    close(cfd);

    dijun_router_decision_t dec;
    unsetenv("DIJUN_GPU_ENGINE");
    setenv("DIJUN_MALI_TRACE", "1", 1);
    dijun_trace_set_enabled(1);
    dijun_router_eval(tmp_conf, "dijun_mali_p2c_probe", &dec);
    assert(dijun_trace_is_enabled() == 1);

    /* Conversely when DIJUN_MALI_TRACE is unset, trace=0 disables trace */
    unsetenv("DIJUN_MALI_TRACE");
    dijun_router_eval(tmp_conf, "dijun_mali_p2c_probe", &dec);
    assert(dijun_trace_is_enabled() == 0);
    unlink(tmp_conf);

    printf("[OK] test_p2c_hotfix_wsi_vtbl_shim_sret_and_trace (raw_bh nb_calls=0 + set_ops(NULL) + 64B desc(22) + ScopedAStatus sret + HIDL ArmMetadataType + DIJUN_MALI_TRACE=1)\n");
}

static void test_p2c_hotfix_r2_aimapper_v5_errors_and_stride(void) {
    /* Bug #3A & #3B regression test: verify AOSP/OS4 AIMapper_Error [0,1,2,3,5,7] and STRIDE=23 (0x17) */
    typedef struct v5_r2_view {
        uint32_t version;                                                               /* +0x00 */
        uint32_t pad0;                                                                  /* +0x04 */
        int (*importBuffer)(const void *, void **);                                     /* +0x08 */
        int (*freeBuffer)(void *);                                                      /* +0x10 */
        int (*getTransportSize)(void *, uint32_t *, uint32_t *);                        /* +0x18 */
        int (*lock)(void *, uint64_t, aimapper_rect_t, int, void **);                   /* +0x20 */
        int (*unlock)(void *, int *);                                                   /* +0x28 */
        int (*flushLockedBuffer)(void *);                                               /* +0x30 */
        int (*rereadLockedBuffer)(void *);                                              /* +0x38 */
        int32_t (*getMetadata)(void *, aimapper_metadata_type_t, void *, size_t);       /* +0x40 */
        int32_t (*getStandardMetadata)(void *, int64_t, void *, size_t);                /* +0x48 */
        int (*setMetadata)(void *, aimapper_metadata_type_t, const void *, size_t);     /* +0x50 */
        int (*setStandardMetadata)(void *, int64_t, const void *, size_t);              /* +0x58 */
        int (*listSupportedMetadataTypes)(const uint8_t **outList, size_t *outCount);   /* +0x60 */
        void *dumpBuffer;                                                               /* +0x68 */
        void *dumpAllBuffers;                                                           /* +0x70 */
        int (*getReservedRegion)(void *buf, void **outRegion, uint64_t *outSize);       /* +0x78 */
    } v5_r2_view_t;
    _Static_assert(sizeof(v5_r2_view_t) == 0x80 && offsetof(v5_r2_view_t, getReservedRegion) == 0x78,
                   "v5_r2_view_t layout must match 128B AIMapper v5");

    void *v5p = NULL;
    assert(AIMapper_loadIMapper(&v5p) == 0 && v5p != NULL);
    v5_r2_view_t *v5 = (v5_r2_view_t *)v5p;
    assert(v5->version == 5U);

    /* Allocate a 30x16 RGBA8888 buffer (aligned pixel stride = 32 != width 30) */
    const dijun_host_shim_callbacks_t *cbs = dijun_host_get_shim_callbacks();
    void *raw_nh = NULL;
    uint32_t stride_px = 0U;
    assert(cbs->alloc_native_handle(30, 16, BIONIC_AHB_FMT_R8G8B8A8_UNORM,
                                    BIONIC_AHB_USAGE_CPU_WRITE_OFTEN, 1, &raw_nh, &stride_px) == 0);
    assert(raw_nh != NULL && stride_px == 32U);

    void *imp = NULL;
    assert(v5->importBuffer(raw_nh, &imp) == 0 && imp != NULL);

    /* 1. AIMAPPER_ERROR_NO_RESOURCES == 5 (triggered by importBuffer failure on invalid handle counts) */
    bionic_native_handle_t bad_nh;
    memset(&bad_nh, 0, sizeof(bad_nh));
    bad_nh.version = sizeof(bionic_native_handle_t);
    bad_nh.numFds = 64;
    bad_nh.numInts = 0;
    void *bad_imp = NULL;
    assert(v5->importBuffer(&bad_nh, &bad_imp) == 5);
    assert(bad_imp == NULL);

    /* 2. AIMAPPER_ERROR_BAD_VALUE == 3 & AIMAPPER_ERROR_BAD_BUFFER == 2 / -2 */
    assert(v5->importBuffer(NULL, &bad_imp) == 3);
    assert(v5->freeBuffer(NULL) == 2);
    assert(v5->getTransportSize(NULL, NULL, NULL) == 2);
    uint8_t buf[256] = {0};
    aimapper_metadata_type_t mt_width = { "android.hardware.graphics.common.StandardMetadataType", 3 };
    assert(v5->getMetadata(NULL, mt_width, buf, sizeof(buf)) == -2);
    assert(v5->getStandardMetadata(NULL, 3, buf, sizeof(buf)) == -2);

    /* 3. AIMAPPER_ERROR_UNSUPPORTED == 7 (getReservedRegion -> 7; private/unsupported getMetadata -> -7) */
    void *rgn = (void *)0x1;
    uint64_t rsz = 99ULL;
    assert(v5->getReservedRegion(imp, &rgn, &rsz) == 7);
    assert(rgn == NULL && rsz == 0ULL);

    aimapper_metadata_type_t mt_arm_unk = { "arm.graphics.ArmMetadataType", 99 };
    aimapper_metadata_type_t mt_xring_crop = { "xring.graphics.XringMetadataType", 3 };
    aimapper_metadata_type_t mt_smpte2094 = { "android.hardware.graphics.common.StandardMetadataType", 21 };
    aimapper_metadata_type_t mt_old24 = { "android.hardware.graphics.common.StandardMetadataType", 24 };
    assert(v5->getMetadata(imp, mt_arm_unk, buf, sizeof(buf)) == -7);
    assert(v5->getMetadata(imp, mt_xring_crop, buf, sizeof(buf)) == -7);
    assert(v5->getMetadata(imp, mt_smpte2094, buf, sizeof(buf)) == -7);
    assert(v5->getMetadata(imp, mt_old24, buf, sizeof(buf)) == -7);
    assert(v5->getStandardMetadata(imp, 21, buf, sizeof(buf)) == -7);
    assert(v5->getStandardMetadata(imp, 24, buf, sizeof(buf)) == -7);

    /* 4. Bug #3B: v5_getMetadata(StandardMetadataType, 23 = 0x17) -> 69B header (0x17) + u32 stride (32) */
    memset(buf, 0, sizeof(buf));
    aimapper_metadata_type_t mt_stride23 = { "android.hardware.graphics.common.StandardMetadataType", 23 };
    int32_t slen = v5->getMetadata(imp, mt_stride23, buf, sizeof(buf));
    assert(slen == 69 + 4);
    uint64_t hdr_slen = 0ULL;
    uint64_t hdr_id = 0ULL;
    uint32_t got_stride = 0U;
    memcpy(&hdr_slen, buf + 0U, 8U);
    memcpy(&hdr_id, buf + 61U, 8U);
    memcpy(&got_stride, buf + 69U, 4U);
    assert(hdr_slen == 53ULL);
    assert(memcmp(buf + 8U, "android.hardware.graphics.common.StandardMetadataType", 53U) == 0);
    assert(hdr_id == 23ULL);
    assert(got_stride == 32U);

    /* 5. listSupportedMetadataTypes entry #18 ("stride") exposes metadataType.value == 23 (0x17) */
    const uint8_t *desc_bytes = NULL;
    size_t desc_cnt = 0U;
    assert(v5->listSupportedMetadataTypes(&desc_bytes, &desc_cnt) == 0);
    assert(desc_bytes != NULL && desc_cnt == 22U);
    int found_stride23 = 0;
    for (size_t i = 0; i < desc_cnt; ++i) {
        const uint8_t *elem = desc_bytes + i * 0x40U;
        int64_t mval = 0;
        const char *mdesc = NULL;
        memcpy(&mval, elem + 0x08U, sizeof(mval));
        memcpy(&mdesc, elem + 0x10U, sizeof(mdesc));
        assert(mval != 24);
        if (mdesc && strcmp(mdesc, "stride") == 0) {
            assert(mval == 23);
            found_stride23 = 1;
        }
    }
    assert(found_stride23 == 1);

    assert(v5->freeBuffer(imp) == 0);
    const bionic_native_handle_t *nh = (const bionic_native_handle_t *)raw_nh;
    if (nh->numFds > 0 && nh->data[0] >= 0) close(nh->data[0]);
    free(raw_nh);

    printf("[OK] test_p2c_hotfix_r2_aimapper_v5_errors_and_stride (NO_RESOURCES=5, UNSUPPORTED=7/-7, BAD_BUFFER=2/-2, STRIDE=23/0x17 69B+u32)\n");
}

extern int dijun_test_bionic_shim_hidl_get(void *buf, const char *name, int64_t val,
                                           int32_t *out_err, uint8_t *out_bytes,
                                           size_t cap, size_t *out_len);

/* Mirrors libGLES_mali.so decode_arm_plane_fds (0xb3df0c..0xb3e004) / decode_xring_fds (0x1085c40) */
static void assert_decode_arm_plane_fds_invariant(const uint8_t *raw, size_t len,
                                                  int64_t exp_cnt, int64_t exp_fd) {
    assert(raw != NULL);
    assert(len >= 8U);
    int64_t cnt = -1;
    memcpy(&cnt, raw, 8U);
    assert(cnt >= 0 && cnt == exp_cnt);
    assert(cnt != 53); /* Must NOT contain 69-byte StandardMetadataType framing header */
    size_t rem = len - 8U;
    size_t exp_bytes = (size_t)cnt * 8U;
    assert(rem >= exp_bytes && rem == exp_bytes);
    for (int64_t i = 0; i < cnt; ++i) {
        int64_t fd_i = -1;
        memcpy(&fd_i, raw + 8U + (size_t)i * 8U, 8U);
        assert(fd_i >= 0 && fd_i == exp_fd);
    }
}

typedef struct v5_r3_view {
    uint32_t version;
    uint32_t pad0;
    int (*importBuffer)(const void *, void **);
    int (*freeBuffer)(void *);
    int (*getTransportSize)(void *, uint32_t *, uint32_t *);
    int (*lock)(void *, uint64_t, aimapper_rect_t, int, void **);
    int (*unlock)(void *, int *);
    int (*flushLockedBuffer)(void *);
    int (*rereadLockedBuffer)(void *);
    int32_t (*getMetadata)(void *, aimapper_metadata_type_t, void *, size_t);
    int32_t (*getStandardMetadata)(void *, int64_t, void *, size_t);
    int (*setMetadata)(void *, aimapper_metadata_type_t, const void *, size_t);
    int (*setStandardMetadata)(void *, int64_t, const void *, size_t);
    int (*listSupportedMetadataTypes)(const uint8_t **outList, size_t *outCount);
} v5_r3_view_t;

static void check_r3_plane_fds_and_datatype(v5_r3_view_t *v5, void *handle,
                                            int64_t exp_cnt, int64_t exp_fd) {
    const int32_t exp_len = (int32_t)(8 + 8 * exp_cnt);
    static const char *const k_fd_names[2] = {
        "arm.graphics.ArmMetadataType",
        "xring.graphics.XringMetadataType",
    };
    for (size_t n = 0; n < 2U; ++n) {
        aimapper_metadata_type_t mt = { k_fd_names[n], 1 };
        /* Pass 1a: size query (outData=NULL, outDataSize=0) */
        assert(v5->getMetadata(handle, mt, NULL, 0U) == exp_len);
        /* Pass 1b: undersized buffer must return exact required size without writing */
        uint8_t guard[8];
        memset(guard, 0xCC, sizeof(guard));
        assert(v5->getMetadata(handle, mt, guard, sizeof(guard)) == exp_len);
        assert_canary_bytes(guard, sizeof(guard), 0xCCU);
        /* Pass 2: sufficient buffer returns exact raw payload */
        uint8_t out[64];
        memset(out, 0xAA, sizeof(out));
        int32_t got = v5->getMetadata(handle, mt, out, sizeof(out));
        assert(got == exp_len);
        assert_decode_arm_plane_fds_invariant(out, (size_t)got, exp_cnt, exp_fd);

        /* HIDL 4.0 byte-for-byte parity */
        int32_t herr = -1;
        uint8_t hbuf[64] = {0};
        size_t hlen = 0U;
        assert(dijun_test_bionic_shim_hidl_get(handle, mt.name, mt.value, &herr,
                                               hbuf, sizeof(hbuf), &hlen) == 0);
        assert(herr == 0 && hlen == (size_t)exp_len);
        assert(memcmp(hbuf, out, hlen) == 0);
        assert_decode_arm_plane_fds_invariant(hbuf, hlen, exp_cnt, exp_fd);
    }

    /* ArmMetadataType::FORMAT_DATATYPE (value=2) -> headerless 8B u64(0) */
    aimapper_metadata_type_t mt_dt = { "arm.graphics.ArmMetadataType", 2 };
    assert(v5->getMetadata(handle, mt_dt, NULL, 0U) == 8);
    uint8_t guard4[4];
    memset(guard4, 0xDD, sizeof(guard4));
    assert(v5->getMetadata(handle, mt_dt, guard4, sizeof(guard4)) == 8);
    assert_canary_bytes(guard4, sizeof(guard4), 0xDDU);
    uint8_t dt_out[16];
    memset(dt_out, 0xBB, sizeof(dt_out));
    assert(v5->getMetadata(handle, mt_dt, dt_out, sizeof(dt_out)) == 8);
    uint64_t dt_val = 99ULL;
    memcpy(&dt_val, dt_out, 8U);
    assert(dt_val == 0ULL);

    int32_t herr = -1;
    uint8_t hbuf[16] = {0};
    size_t hlen = 0U;
    assert(dijun_test_bionic_shim_hidl_get(handle, mt_dt.name, mt_dt.value, &herr,
                                           hbuf, sizeof(hbuf), &hlen) == 0);
    assert(herr == 0 && hlen == 8U && memcmp(hbuf, dt_out, 8U) == 0);
}

static void test_p2c_hotfix_r3_arm_plane_fds_and_datatype(void) {
    /* Bug #4 regression test: headerless ARM/XRING PLANE_FDS (16/24/32B) & FORMAT_DATATYPE (8B) */
    void *v5p = NULL;
    assert(AIMapper_loadIMapper(&v5p) == 0 && v5p != NULL);
    v5_r3_view_t *v5 = (v5_r3_view_t *)v5p;

    void (*ahb_rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_release");
    const bionic_native_handle_t *(*ahb_nh)(const bionic_AHardwareBuffer_t *) =
        (const bionic_native_handle_t *(*)(const bionic_AHardwareBuffer_t *))
        dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_getNativeHandle");
    assert(ahb_rel != NULL && ahb_nh != NULL);

    /* 1. RGBA_8888 (1 plane -> 16 B) via alloc_native_handle + v5->importBuffer */
    const dijun_host_shim_callbacks_t *cbs = dijun_host_get_shim_callbacks();
    void *raw_nh = NULL;
    uint32_t stride_px = 0U;
    assert(cbs->alloc_native_handle(64, 64, BIONIC_AHB_FMT_R8G8B8A8_UNORM,
                                    BIONIC_AHB_USAGE_GPU_SAMPLED, 1U, &raw_nh, &stride_px) == 0);
    void *imp = NULL;
    assert(v5->importBuffer(raw_nh, &imp) == 0 && imp != NULL);
    dijun_shim_buffer_meta_t rgba_m = {};
    assert(dijun_ohos_query_handle_meta((const bionic_native_handle_t *)imp, &rgba_m) == 0);
    assert(rgba_m.plane_count == 1U && rgba_m.dmabuf_fd >= 0);
    check_r3_plane_fds_and_datatype(v5, imp, 1, rgba_m.dmabuf_fd);

    /* 2. NV12 linear (2 planes -> 24 B) */
    int fd_nv12 = memfd_create("r3_nv12", MFD_CLOEXEC);
    assert(fd_nv12 >= 0 && ftruncate(fd_nv12, 65536) == 0);
    dijun_ohos_buffer_handle_t bh_nv12;
    memset(&bh_nv12, 0, sizeof(bh_nv12));
    bh_nv12.fd = fd_nv12;
    bh_nv12.width = 128; bh_nv12.height = 128; bh_nv12.stride = 128; bh_nv12.size = 24576;
    bh_nv12.format = DIJUN_OHOS_FMT_YCBCR_420_SP;
    bh_nv12.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;
    bionic_AHardwareBuffer_t *ahb_nv12 = dijun_ohos_wrap_native_buffer(NULL, &bh_nv12);
    assert(ahb_nv12 != NULL);
    const bionic_native_handle_t *nh_nv12 = ahb_nh(ahb_nv12);
    dijun_shim_buffer_meta_t nv12_m = {};
    assert(dijun_ohos_query_handle_meta(nh_nv12, &nv12_m) == 0 && nv12_m.plane_count == 2U);
    check_r3_plane_fds_and_datatype(v5, (void *)nh_nv12, 2, nv12_m.dmabuf_fd);
    ahb_rel(ahb_nv12);
    close(fd_nv12);

    /* 3. P010 linear (2 planes -> 24 B) */
    int fd_p010 = memfd_create("r3_p010", MFD_CLOEXEC);
    assert(fd_p010 >= 0 && ftruncate(fd_p010, 65536) == 0);
    dijun_ohos_buffer_handle_t bh_p010;
    memset(&bh_p010, 0, sizeof(bh_p010));
    bh_p010.fd = fd_p010;
    bh_p010.width = 128; bh_p010.height = 128; bh_p010.stride = 256; bh_p010.size = 49152;
    bh_p010.format = DIJUN_OHOS_FMT_YCBCR_P010;
    bh_p010.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;
    bionic_AHardwareBuffer_t *ahb_p010 = dijun_ohos_wrap_native_buffer(NULL, &bh_p010);
    assert(ahb_p010 != NULL);
    const bionic_native_handle_t *nh_p010 = ahb_nh(ahb_p010);
    dijun_shim_buffer_meta_t p010_m = {};
    assert(dijun_ohos_query_handle_meta(nh_p010, &p010_m) == 0 && p010_m.plane_count == 2U);
    check_r3_plane_fds_and_datatype(v5, (void *)nh_p010, 2, p010_m.dmabuf_fd);
    ahb_rel(ahb_p010);
    close(fd_p010);

    /* 4. I420 linear (3 planes -> 32 B) */
    int fd_i420 = memfd_create("r3_i420", MFD_CLOEXEC);
    assert(fd_i420 >= 0 && ftruncate(fd_i420, 65536) == 0);
    dijun_ohos_buffer_handle_t bh_i420;
    memset(&bh_i420, 0, sizeof(bh_i420));
    bh_i420.fd = fd_i420;
    bh_i420.width = 128; bh_i420.height = 128; bh_i420.stride = 128; bh_i420.size = 24576;
    bh_i420.format = DIJUN_OHOS_FMT_YCBCR_420_P;
    bh_i420.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;
    bionic_AHardwareBuffer_t *ahb_i420 = dijun_ohos_wrap_native_buffer(NULL, &bh_i420);
    assert(ahb_i420 != NULL);
    const bionic_native_handle_t *nh_i420 = ahb_nh(ahb_i420);
    dijun_shim_buffer_meta_t i420_m = {};
    assert(dijun_ohos_query_handle_meta(nh_i420, &i420_m) == 0 && i420_m.plane_count == 3U);
    check_r3_plane_fds_and_datatype(v5, (void *)nh_i420, 3, i420_m.dmabuf_fd);
    ahb_rel(ahb_i420);
    close(fd_i420);

    /* 5. AFBC NV12 single-plane merged layout (1 plane -> 16 B) */
    int fd_afbc = memfd_create("r3_afbc_nv12", MFD_CLOEXEC);
    assert(fd_afbc >= 0 && ftruncate(fd_afbc, 65536) == 0);
    union {
        uint8_t raw[sizeof(dijun_ohos_buffer_handle_t) + 4 * sizeof(int32_t)];
        dijun_ohos_buffer_handle_t bh;
    } u_afbc;
    memset(&u_afbc, 0, sizeof(u_afbc));
    uint64_t afbc_mod = DIJUN_DRM_FORMAT_MOD_ARM_AFBC(DIJUN_AFBC_MOD_BLOCK_16x16 | DIJUN_AFBC_MOD_TILED);
    u_afbc.bh.fd = fd_afbc;
    u_afbc.bh.width = 128; u_afbc.bh.height = 128; u_afbc.bh.stride = 128; u_afbc.bh.size = 32768;
    u_afbc.bh.format = DIJUN_OHOS_FMT_YCBCR_420_SP;
    u_afbc.bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_HW_COMPOSER;
    u_afbc.bh.reserveInts = 3U;
    u_afbc.bh.reserve[0] = DIJUN_BH_RESERVE_MOD_MAGIC;
    u_afbc.bh.reserve[1] = (int32_t)(afbc_mod & 0xffffffffULL);
    u_afbc.bh.reserve[2] = (int32_t)(afbc_mod >> 32);
    bionic_AHardwareBuffer_t *ahb_afbc = dijun_ohos_wrap_native_buffer(NULL, &u_afbc.bh);
    assert(ahb_afbc != NULL);
    const bionic_native_handle_t *nh_afbc = ahb_nh(ahb_afbc);
    dijun_shim_buffer_meta_t afbc_m = {};
    assert(dijun_ohos_query_handle_meta(nh_afbc, &afbc_m) == 0 && afbc_m.plane_count == 1U);
    check_r3_plane_fds_and_datatype(v5, (void *)nh_afbc, 1, afbc_m.dmabuf_fd);
    ahb_rel(ahb_afbc);
    close(fd_afbc);

    /* 6. Unsupported non-standard metadata (VPU_CROP=3, unknown values, empty/NULL name) -> -7 / Error::UNSUPPORTED */
    uint8_t scratch[64] = {0};
    int32_t herr = 0;
    size_t hlen = 99U;
    aimapper_metadata_type_t unsup_list[] = {
        { "xring.graphics.XringMetadataType", 3 },
        { "xring.graphics.XringMetadataType", 2 },
        { "arm.graphics.ArmMetadataType", 3 },
        { "", 1 },
        { NULL, 1 },
    };
    for (size_t i = 0; i < sizeof(unsup_list) / sizeof(unsup_list[0]); ++i) {
        assert(v5->getMetadata(imp, unsup_list[i], scratch, sizeof(scratch)) == -7);
        assert(dijun_test_bionic_shim_hidl_get(imp, unsup_list[i].name, unsup_list[i].value,
                                               &herr, scratch, sizeof(scratch), &hlen) == 0);
        assert(herr == 7 && hlen == 0U);
    }

    /* 7. Invalid handle (NULL / bad magic) -> -2 (-AIMAPPER_ERROR_BAD_BUFFER) / HIDL Error::BAD_BUFFER (1) */
    bionic_native_handle_t bad_nh;
    memset(&bad_nh, 0, sizeof(bad_nh));
    bad_nh.version = sizeof(bionic_native_handle_t);
    aimapper_metadata_type_t priv_list[3] = {
        { "arm.graphics.ArmMetadataType", 1 },
        { "xring.graphics.XringMetadataType", 1 },
        { "arm.graphics.ArmMetadataType", 2 },
    };
    for (size_t i = 0; i < 3U; ++i) {
        assert(v5->getMetadata(NULL, priv_list[i], scratch, sizeof(scratch)) == -2);
        assert(v5->getMetadata(&bad_nh, priv_list[i], scratch, sizeof(scratch)) == -2);
        assert(dijun_test_bionic_shim_hidl_get(NULL, priv_list[i].name, priv_list[i].value,
                                               &herr, scratch, sizeof(scratch), &hlen) == 0);
        assert(herr == 1 && hlen == 0U);
        assert(dijun_test_bionic_shim_hidl_get(&bad_nh, priv_list[i].name, priv_list[i].value,
                                               &herr, scratch, sizeof(scratch), &hlen) == 0);
        assert(herr == 1 && hlen == 0U);
    }

    /* 8. Valid handle with dmabuf_fd = -1 -> PLANE_FDS returns BAD_BUFFER (-2 / 1), FORMAT_DATATYPE returns 8B */
    dijun_ohos_buffer_handle_t bh_nofd;
    memset(&bh_nofd, 0, sizeof(bh_nofd));
    bh_nofd.fd = -1;
    bh_nofd.width = 64; bh_nofd.height = 64; bh_nofd.stride = 256; bh_nofd.size = 16384;
    bh_nofd.format = DIJUN_OHOS_FMT_RGBA_8888;
    bh_nofd.usage = DIJUN_HBM_USE_HW_TEXTURE;
    bionic_AHardwareBuffer_t *ahb_nofd = dijun_ohos_wrap_native_buffer(NULL, &bh_nofd);
    assert(ahb_nofd != NULL);
    const bionic_native_handle_t *nh_nofd = ahb_nh(ahb_nofd);
    for (size_t i = 0; i < 2U; ++i) {
        assert(v5->getMetadata((void *)nh_nofd, priv_list[i], scratch, sizeof(scratch)) == -2);
        assert(dijun_test_bionic_shim_hidl_get((void *)nh_nofd, priv_list[i].name, priv_list[i].value,
                                               &herr, scratch, sizeof(scratch), &hlen) == 0);
        assert(herr == 1 && hlen == 0U);
    }
    assert(v5->getMetadata((void *)nh_nofd, priv_list[2], scratch, sizeof(scratch)) == 8);
    uint64_t nofd_dt = 99ULL;
    memcpy(&nofd_dt, scratch, 8U);
    assert(nofd_dt == 0ULL);
    ahb_rel(ahb_nofd);

    /* 9. listSupportedMetadataTypes registers all 3 read-only private metadata descriptors */
    const uint8_t *desc_bytes = NULL;
    size_t desc_cnt = 0U;
    assert(v5->listSupportedMetadataTypes(&desc_bytes, &desc_cnt) == 0);
    assert(desc_bytes != NULL && desc_cnt == 22U);
    int saw_arm_fds = 0, saw_arm_dt = 0, saw_xr_fds = 0;
    for (size_t i = 0; i < desc_cnt; ++i) {
        const uint8_t *elem = desc_bytes + i * 0x40U;
        const char *mname = NULL;
        int64_t mval = 0;
        memcpy(&mname, elem + 0x00U, sizeof(mname));
        memcpy(&mval, elem + 0x08U, sizeof(mval));
        uint8_t is_get = elem[0x18];
        uint8_t is_set = elem[0x19];
        if (mname && strcmp(mname, "arm.graphics.ArmMetadataType") == 0 && mval == 1) {
            assert(is_get == 1U && is_set == 0U);
            saw_arm_fds = 1;
        } else if (mname && strcmp(mname, "arm.graphics.ArmMetadataType") == 0 && mval == 2) {
            assert(is_get == 1U && is_set == 0U);
            saw_arm_dt = 1;
        } else if (mname && strcmp(mname, "xring.graphics.XringMetadataType") == 0 && mval == 1) {
            assert(is_get == 1U && is_set == 0U);
            saw_xr_fds = 1;
        }
    }
    assert(saw_arm_fds == 1 && saw_arm_dt == 1 && saw_xr_fds == 1);

    assert(v5->freeBuffer(imp) == 0);
    const bionic_native_handle_t *nh_raw = (const bionic_native_handle_t *)raw_nh;
    if (nh_raw->numFds > 0 && nh_raw->data[0] >= 0) close(nh_raw->data[0]);
    free(raw_nh);

    printf("[OK] test_p2c_hotfix_r3_arm_plane_fds_and_datatype (RGBA 16B, NV12/P010 24B, I420 32B, AFBC 16B, DATATYPE 8B, VPU_CROP -7, BAD_BUFFER -2, HIDL parity)\n");
}

static void test_p3a_grayscale_router_and_autofb(void) {
    char tdir_tmpl[] = "/tmp/dijun_p3a_unit_XXXXXX";
    char *tdir = mkdtemp(tdir_tmpl);
    assert(tdir != NULL);

    char conf_file[256], autofb_list[256], sent_dir[256];
    snprintf(conf_file, sizeof(conf_file), "%s/gpu_engine_p3_grayscale.conf", tdir);
    snprintf(autofb_list, sizeof(autofb_list), "%s/gpu_auto_fallback.list", tdir);
    snprintf(sent_dir, sizeof(sent_dir), "%s/sentinels", tdir);

    unsetenv("DIJUN_GPU_ENGINE");
    unsetenv("DIJUN_MALI_TRACE");
    setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", autofb_list, 1);
    setenv("DIJUN_GPU_SENTINEL_DIR", sent_dir, 1);

    /* Case A: Stage P3 exact grayscale config (default=panvk + auto_fallback=1 + fallback_proc + primary_proc) */
    const char *gray_cfg =
        "default=panvk\n"
        "auto_fallback=1\n"
        "trace=0\n"
        "fallback_proc=com.ohos.sceneboard\n"
        "fallback_proc=render_service\n"
        "primary_proc=dijun_mali_dual_probe\n"
        "primary_proc=dijun_mali_p2c_probe\n"
        "primary_proc=dijun_mali_p3_dlopen_probe\n";
    int cfd = open(conf_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(cfd >= 0);
    assert(write(cfd, gray_cfg, strlen(gray_cfg)) == (ssize_t)strlen(gray_cfg));
    close(cfd);

    dijun_router_decision_t dec;
    /* Whitelisted primary_proc MUST select Mali-Hybris AND preserve auto_fallback_allowed == 1 (Fix P3-A) */
    dijun_router_eval(conf_file, "dijun_mali_p3_dlopen_probe", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dec.auto_fallback_allowed == 1);
    assert(dec.fallback_triggered == 0);
    assert(strcmp(dec.reason, "conf_primary_proc=dijun_mali_p3_dlopen_probe") == 0);

    dijun_router_eval(conf_file, "dijun_mali_dual_probe", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 1);

    dijun_router_eval(conf_file, "dijun_mali_p2c_probe", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 1);

    /* Non-whitelisted process -> PanVK fallback, auto_fallback_allowed == 0 */
    dijun_router_eval(conf_file, "dijun_p3_non_whitelist_app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK);
    assert(dec.auto_fallback_allowed == 0);
    assert(strcmp(dec.reason, "conf_default=panvk") == 0);

    /* Protected fallback_proc -> PanVK fallback, auto_fallback_allowed == 0 */
    dijun_router_eval(conf_file, "com.ohos.sceneboard", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK && dec.auto_fallback_allowed == 0);
    assert(strcmp(dec.reason, "conf_fallback_proc=com.ohos.sceneboard") == 0);

    dijun_router_eval(conf_file, "render_service", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK && dec.auto_fallback_allowed == 0);
    assert(strcmp(dec.reason, "conf_fallback_proc=render_service") == 0);

    /* Case B: Auto-fallback list recording, deduplication, and next-launch downgrade under grayscale config */
    dijun_router_eval(conf_file, "dijun_mali_p3_dlopen_probe", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 1);
    assert(dijun_router_is_auto_fallback_listed(autofb_list, "dijun_mali_p3_dlopen_probe") == 0);
    assert(dijun_router_begin_mali_init(&dec) == 0);
    dijun_router_end_mali_init(&dec, 0, "p3_mali_runtime_fault");
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK && dec.fallback_triggered == 1);
    assert(dijun_router_is_auto_fallback_listed(autofb_list, "dijun_mali_p3_dlopen_probe") == 1);

    /* Deduplication: recording same proc twice stays single-line */
    assert(dijun_router_record_auto_fallback(autofb_list, "dijun_mali_p3_dlopen_probe", "dup_fault") == 0);
    FILE *lfp = fopen(autofb_list, "r");
    assert(lfp != NULL);
    int line_cnt = 0;
    char lbuf[256];
    while (fgets(lbuf, sizeof(lbuf), lfp)) {
        if (strstr(lbuf, "dijun_mali_p3_dlopen_probe")) line_cnt++;
    }
    fclose(lfp);
    assert(line_cnt == 1);

    /* Next launch of tripped proc immediately downgrades to PanVK via auto_fallback_list */
    dijun_router_eval(conf_file, "dijun_mali_p3_dlopen_probe", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK);
    assert(dec.fallback_triggered == 1);
    assert(strcmp(dec.reason, "auto_fallback_list") == 0);

    /* Unaffected sibling whitelisted proc still stays on Mali-Hybris */
    dijun_router_eval(conf_file, "dijun_mali_p2c_probe", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 1);

    /* Case C: Order-independence, auto_fallback=0, default=auto, and fallback_proc precedence */
    const char *cfg_c1 = "auto_fallback=1\ndefault=panvk\nprimary_proc=probe_ord\n";
    cfd = open(conf_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(cfd >= 0 && write(cfd, cfg_c1, strlen(cfg_c1)) == (ssize_t)strlen(cfg_c1));
    close(cfd);
    dijun_router_eval(conf_file, "probe_ord", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 1);
    dijun_router_eval(conf_file, "unlisted_ord", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK && dec.auto_fallback_allowed == 0);

    const char *cfg_c2 = "default=panvk\nauto_fallback=0\nprimary_proc=probe_nofb\n";
    cfd = open(conf_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(cfd >= 0 && write(cfd, cfg_c2, strlen(cfg_c2)) == (ssize_t)strlen(cfg_c2));
    close(cfd);
    dijun_router_eval(conf_file, "probe_nofb", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);
    dijun_router_mark_fallback(&dec, "must_not_persist");
    assert(dijun_router_is_auto_fallback_listed(autofb_list, "probe_nofb") == 0);

    const char *cfg_c3 = "default=panvk\nprimary_proc=probe_late0\nauto_fallback=0\n";
    cfd = open(conf_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(cfd >= 0 && write(cfd, cfg_c3, strlen(cfg_c3)) == (ssize_t)strlen(cfg_c3));
    close(cfd);
    dijun_router_eval(conf_file, "probe_late0", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);

    const char *cfg_c4 = "default=auto\n";
    cfd = open(conf_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(cfd >= 0 && write(cfd, cfg_c4, strlen(cfg_c4)) == (ssize_t)strlen(cfg_c4));
    close(cfd);
    dijun_router_eval(conf_file, "auto_app", &dec);
    assert(dec.configured_mode == DIJUN_ENGINE_AUTO);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 1);

    const char *cfg_c5 = "auto_fallback=0\ndefault=auto\n";
    cfd = open(conf_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(cfd >= 0 && write(cfd, cfg_c5, strlen(cfg_c5)) == (ssize_t)strlen(cfg_c5));
    close(cfd);
    dijun_router_eval(conf_file, "auto_app", &dec);
    assert(dec.configured_mode == DIJUN_ENGINE_AUTO);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);

    /* fallback_proc safety deny-list beats primary_proc=* regardless of order */
    const char *cfg_c6 = "default=mali\nauto_fallback=1\nfallback_proc=render_service\nprimary_proc=*\n";
    cfd = open(conf_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(cfd >= 0 && write(cfd, cfg_c6, strlen(cfg_c6)) == (ssize_t)strlen(cfg_c6));
    close(cfd);
    dijun_router_eval(conf_file, "render_service", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK && dec.auto_fallback_allowed == 0);
    dijun_router_eval(conf_file, "normal_app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 1);

    const char *cfg_c7 = "default=panvk\nprimary_proc=dijun_mali_p3_dlopen_probe\nfallback_proc=dijun_mali_p3_dlopen_probe\nauto_fallback=1\n";
    cfd = open(conf_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(cfd >= 0 && write(cfd, cfg_c7, strlen(cfg_c7)) == (ssize_t)strlen(cfg_c7));
    close(cfd);
    dijun_router_eval(conf_file, "dijun_mali_p3_dlopen_probe", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK && dec.auto_fallback_allowed == 0);

    unsetenv("DIJUN_GPU_AUTO_FALLBACK_LIST");
    unsetenv("DIJUN_GPU_SENTINEL_DIR");

    char pend[320];
    snprintf(pend, sizeof(pend), "%s/dijun_mali_p3_dlopen_probe.pending", sent_dir);
    unlink(pend);
    rmdir(sent_dir);
    unlink(autofb_list);
    unlink(conf_file);
    rmdir(tdir);

    printf("[OK] test_p3a_grayscale_router_and_autofb (P3-A primary_proc keeps auto_fallback=1, non-whitelist PanVK, fallback_proc precedence, default=auto, persistent list hit)\n");
}

static void test_w47_rgb_afbc_plane_sizes_and_sample_inc(void) {
    void *v5p = NULL;
    assert(AIMapper_loadIMapper(&v5p) == 0 && v5p != NULL);
    v5_r3_view_t *v5 = (v5_r3_view_t *)v5p;

    void (*ahb_rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_release");
    const bionic_native_handle_t *(*ahb_nh)(const bionic_AHardwareBuffer_t *) =
        (const bionic_native_handle_t *(*)(const bionic_AHardwareBuffer_t *))
        dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_getNativeHandle");
    assert(ahb_rel != NULL && ahb_nh != NULL);

    /* 1. RGBA_8888 + 16x16 TILED YTR AFBC: matches OS4 mapper.xring.so
     *    widthInSamples=1920, heightInSamples=1152, strideInBytes=0, totalSizeInBytes=8986624 (excl. tail) */
    int fd_afbc = memfd_create("w47_rgb_afbc", MFD_CLOEXEC);
    assert(fd_afbc >= 0 && ftruncate(fd_afbc, 65536) == 0);
    union {
        uint8_t raw[sizeof(dijun_ohos_buffer_handle_t) + 4 * sizeof(int32_t)];
        dijun_ohos_buffer_handle_t bh;
    } u_afbc;
    memset(&u_afbc, 0, sizeof(u_afbc));
    uint64_t afbc_rgb_mod = DIJUN_DRM_FORMAT_MOD_ARM_AFBC(
        DIJUN_AFBC_MOD_BLOCK_16x16 | DIJUN_AFBC_MOD_YTR | DIJUN_AFBC_MOD_TILED);
    u_afbc.bh.fd = fd_afbc;
    u_afbc.bh.width = 1920;
    u_afbc.bh.height = 1080;
    u_afbc.bh.stride = 1920;
    u_afbc.bh.size = 9011200;
    u_afbc.bh.format = DIJUN_OHOS_FMT_RGBA_8888;
    u_afbc.bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_HW_COMPOSER;
    u_afbc.bh.reserveInts = 3U;
    u_afbc.bh.reserve[0] = DIJUN_BH_RESERVE_MOD_MAGIC;
    u_afbc.bh.reserve[1] = (int32_t)(afbc_rgb_mod & 0xffffffffULL);
    u_afbc.bh.reserve[2] = (int32_t)(afbc_rgb_mod >> 32);

    bionic_AHardwareBuffer_t *ahb_afbc = dijun_ohos_wrap_native_buffer(NULL, &u_afbc.bh);
    assert(ahb_afbc != NULL);
    const bionic_native_handle_t *nh_afbc = ahb_nh(ahb_afbc);
    dijun_shim_buffer_meta_t m_afbc = {};
    assert(dijun_ohos_query_handle_meta(nh_afbc, &m_afbc) == 0);
    assert(m_afbc.drm_modifier == afbc_rgb_mod);
    assert(m_afbc.plane_count == 1U);
    assert(m_afbc.allocation_size == 9011200ULL);
    assert(m_afbc.plane_strides[0] == 0ULL);
    assert(m_afbc.plane_sizes[0] == 8986624ULL);

    uint8_t pl_v5[512] = {0};
    int32_t pl_v5_len = v5->getStandardMetadata((void *)nh_afbc, 15, pl_v5, sizeof(pl_v5));
    assert(pl_v5_len > 80 && pl_v5_len <= (int32_t)sizeof(pl_v5));
    uint64_t v5_sample_inc = 99ULL, v5_stride = 99ULL, v5_w = 0ULL, v5_h = 0ULL, v5_plane_sz = 0ULL;
    memcpy(&v5_sample_inc, pl_v5 + (size_t)pl_v5_len - 56U, 8U);
    memcpy(&v5_stride, pl_v5 + (size_t)pl_v5_len - 48U, 8U);
    memcpy(&v5_w, pl_v5 + (size_t)pl_v5_len - 40U, 8U);
    memcpy(&v5_h, pl_v5 + (size_t)pl_v5_len - 32U, 8U);
    memcpy(&v5_plane_sz, pl_v5 + (size_t)pl_v5_len - 24U, 8U);
    assert(v5_sample_inc == 0ULL && v5_stride == 0ULL);
    assert(v5_w == 1920ULL && v5_h == 1152ULL);
    assert(v5_plane_sz == 8986624ULL);

    int32_t herr = -1;
    uint8_t pl_hidl[600] = {0};
    size_t pl_hidl_len = 0U;
    assert(dijun_test_bionic_shim_hidl_get((void *)nh_afbc,
                                           "android.hardware.graphics.common.StandardMetadataType", 15,
                                           &herr, pl_hidl, sizeof(pl_hidl), &pl_hidl_len) == 0);
    assert(herr == 0 && pl_hidl_len == 69U + (size_t)pl_v5_len);
    assert(memcmp(pl_v5, pl_hidl + 69U, (size_t)pl_v5_len) == 0);
    uint64_t hidl_sample_inc = 99ULL, hidl_plane_sz = 0ULL;
    memcpy(&hidl_sample_inc, pl_hidl + pl_hidl_len - 56U, 8U);
    memcpy(&hidl_plane_sz, pl_hidl + pl_hidl_len - 24U, 8U);
    assert(hidl_sample_inc == 0ULL && hidl_plane_sz == 8986624ULL);
    uint8_t afbc_comp_v5[128] = {0};
    int32_t afbc_comp_len = v5->getStandardMetadata((void *)nh_afbc, 12, afbc_comp_v5, sizeof(afbc_comp_v5));
    assert(afbc_comp_len == 40); /* 8 + 24 ("arm.graphics.Compression") + 8 */
    uint64_t afbc_comp_slen = 0ULL, afbc_comp_val = 99ULL;
    memcpy(&afbc_comp_slen, afbc_comp_v5, 8U);
    memcpy(&afbc_comp_val, afbc_comp_v5 + 32U, 8U);
    /* OS4 mapper.xring.so arm.graphics.Compression: 0 = AFBC, 1 = AFRC */
    assert(afbc_comp_slen == 24ULL &&
           memcmp(afbc_comp_v5 + 8U, "arm.graphics.Compression", 24U) == 0 &&
           afbc_comp_val == 0ULL);
    int32_t afbc_comp_herr = -1;
    uint8_t afbc_comp_hidl[160] = {0};
    size_t afbc_comp_hidl_len = 0U;
    assert(dijun_test_bionic_shim_hidl_get((void *)nh_afbc,
                                           "android.hardware.graphics.common.StandardMetadataType", 12,
                                           &afbc_comp_herr, afbc_comp_hidl, sizeof(afbc_comp_hidl),
                                           &afbc_comp_hidl_len) == 0);
    assert(afbc_comp_herr == 0 && afbc_comp_hidl_len == 69U + 40U &&
           memcmp(afbc_comp_v5, afbc_comp_hidl + 69U, 40U) == 0);
    ahb_rel(ahb_afbc);
    close(fd_afbc);

    /* 2. RGBA_8888 LINEAR: sampleIncrementInBits == 32, plane_sizes[0] == 1920*4*1080 */
    int fd_lin = memfd_create("w47_rgb_lin", MFD_CLOEXEC);
    assert(fd_lin >= 0 && ftruncate(fd_lin, 8294400) == 0);
    union {
        uint8_t raw[sizeof(dijun_ohos_buffer_handle_t) + 4 * sizeof(int32_t)];
        dijun_ohos_buffer_handle_t bh;
    } u_lin;
    memset(&u_lin, 0, sizeof(u_lin));
    u_lin.bh.fd = fd_lin;
    u_lin.bh.width = 1920;
    u_lin.bh.height = 1080;
    u_lin.bh.stride = 1920;
    u_lin.bh.size = 8294400;
    u_lin.bh.format = DIJUN_OHOS_FMT_RGBA_8888;
    u_lin.bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;
    bionic_AHardwareBuffer_t *ahb_lin = dijun_ohos_wrap_native_buffer(NULL, &u_lin.bh);
    assert(ahb_lin != NULL);
    const bionic_native_handle_t *nh_lin = ahb_nh(ahb_lin);
    memset(pl_v5, 0, sizeof(pl_v5));
    pl_v5_len = v5->getStandardMetadata((void *)nh_lin, 15, pl_v5, sizeof(pl_v5));
    assert(pl_v5_len > 80 && pl_v5_len <= (int32_t)sizeof(pl_v5));
    memcpy(&v5_sample_inc, pl_v5 + (size_t)pl_v5_len - 56U, 8U);
    memcpy(&v5_plane_sz, pl_v5 + (size_t)pl_v5_len - 24U, 8U);
    assert(v5_sample_inc == 32ULL && v5_plane_sz == 8294400ULL);
    memset(pl_hidl, 0, sizeof(pl_hidl));
    assert(dijun_test_bionic_shim_hidl_get((void *)nh_lin,
                                           "android.hardware.graphics.common.StandardMetadataType", 15,
                                           &herr, pl_hidl, sizeof(pl_hidl), &pl_hidl_len) == 0);
    assert(herr == 0 && pl_hidl_len == 69U + (size_t)pl_v5_len &&
           memcmp(pl_v5, pl_hidl + 69U, (size_t)pl_v5_len) == 0);
    memcpy(&hidl_sample_inc, pl_hidl + pl_hidl_len - 56U, 8U);
    assert(hidl_sample_inc == 32ULL);
    uint8_t lin_comp_v5[128] = {0};
    int32_t lin_comp_len = v5->getStandardMetadata((void *)nh_lin, 12, lin_comp_v5, sizeof(lin_comp_v5));
    assert(lin_comp_len == 60); /* 8 + 44 ("android.hardware.graphics.common.Compression") + 8 */
    uint64_t lin_comp_slen = 0ULL, lin_comp_val = 99ULL;
    memcpy(&lin_comp_slen, lin_comp_v5, 8U);
    memcpy(&lin_comp_val, lin_comp_v5 + 52U, 8U);
    assert(lin_comp_slen == 44ULL &&
           memcmp(lin_comp_v5 + 8U, "android.hardware.graphics.common.Compression", 44U) == 0 &&
           lin_comp_val == 0ULL);
    int32_t lin_comp_herr = -1;
    uint8_t lin_comp_hidl[160] = {0};
    size_t lin_comp_hidl_len = 0U;
    assert(dijun_test_bionic_shim_hidl_get((void *)nh_lin,
                                           "android.hardware.graphics.common.StandardMetadataType", 12,
                                           &lin_comp_herr, lin_comp_hidl, sizeof(lin_comp_hidl),
                                           &lin_comp_hidl_len) == 0);
    assert(lin_comp_herr == 0 && lin_comp_hidl_len == 69U + 60U &&
           memcmp(lin_comp_v5, lin_comp_hidl + 69U, 60U) == 0);
    ahb_rel(ahb_lin);
    close(fd_lin);

    printf("[OK] test_w47_rgb_afbc_plane_sizes_and_sample_inc (RGB AFBC sampleInc=0 size=alloc_size; LINEAR sampleInc=32)\n");
}

/* baseline-HF1: Regression tests for vkCreateSamplerYcbcrConversion(KHR) pNext translation (PROT_READ safe),
 * 72B VkNativeBufferFormatPropertiesOHOS full writeback, and PhysicalDeviceProperties2 / ImageFormatProperties2 */
typedef struct ycbcr_ext_fmt_test {
    int32_t     sType;
    uint32_t    pad0;
    const void *pNext;
    uint64_t    externalFormat;
} ycbcr_ext_fmt_test_t;

typedef struct ycbcr_ci_test {
    int32_t     sType;
    uint32_t    pad0;
    const void *pNext;
    int32_t     format;
    int32_t     ycbcrModel;
    int32_t     ycbcrRange;
    uint32_t    components[4];
    int32_t     xChromaOffset;
    int32_t     yChromaOffset;
    int32_t     chromaFilter;
    uint32_t    forceExplicitReconstruction;
    uint32_t    pad1;
} ycbcr_ci_test_t;
_Static_assert(sizeof(ycbcr_ci_test_t) == 64U, "ycbcr_ci_test_t must be 64B");

typedef struct nb_props_test {
    int32_t  sType;
    uint32_t pad0;
    void    *pNext;
    uint64_t allocationSize;
    uint32_t memoryTypeBits;
    uint32_t pad1;
} nb_props_test_t;

typedef struct nb_fmt_props_test {
    int32_t  sType;
    uint32_t pad0;
    void    *pNext;
    int32_t  format;
    uint32_t pad1;
    uint64_t externalFormat;
    uint32_t formatFeatures;
    uint32_t components[4];
    int32_t  suggestedYcbcrModel;
    int32_t  suggestedYcbcrRange;
    int32_t  suggestedXChromaOffset;
    int32_t  suggestedYChromaOffset;
    uint32_t pad2;
} nb_fmt_props_test_t;
_Static_assert(sizeof(nb_fmt_props_test_t) == 72U, "nb_fmt_props_test_t must be 72B");

typedef struct pd_pres_props_test {
    int32_t  sType;
    uint32_t pad0;
    void    *pNext;
    uint32_t sharedImage;
    uint32_t pad1;
} pd_pres_props_test_t;

typedef struct pd_props2_test {
    int32_t  sType;
    uint32_t pad0;
    void    *pNext;
    uint8_t  payload[64];
} pd_props2_test_t;

typedef struct pd_img_fmt_info2_test {
    int32_t     sType;
    uint32_t    pad0;
    const void *pNext;
    int32_t     format;
    int32_t     type;
    int32_t     tiling;
    uint32_t    usage;
    uint32_t    flags;
    uint32_t    pad1;
} pd_img_fmt_info2_test_t;

typedef struct ext_img_fmt_info_test {
    int32_t     sType;
    uint32_t    pad0;
    const void *pNext;
    uint32_t    handleType;
    uint32_t    pad1;
} ext_img_fmt_info_test_t;

typedef struct nb_usage_ohos_test {
    int32_t  sType;
    uint32_t pad0;
    void    *pNext;
    uint64_t usage;
} nb_usage_ohos_test_t;

typedef struct ext_img_fmt_props_test {
    int32_t  sType;
    uint32_t pad0;
    void    *pNext;
    uint32_t features;
    uint32_t exportTypes;
    uint32_t compatTypes;
    uint32_t pad1;
} ext_img_fmt_props_test_t;

static int g_ycbcr_mock_calls = 0;
static int g_ycbcr_mock_khr_calls = 0;
static uint64_t g_ycbcr_last_ext_fmt = 0ULL;

static int32_t mock_vk_create_dev_hf1(void *pd, const void *ci, const void *al, void **out_dev) {
    (void)pd; (void)ci; (void)al;
    *out_dev = (void *)(uintptr_t)0xCAFE0001ULL;
    return 0;
}

static int32_t mock_create_ycbcr_common(const ycbcr_ci_test_t *ci, uint64_t *out, int is_khr) {
    assert(ci != NULL && ci->sType == 1000156000 && ci->format == 0);
    const ycbcr_ext_fmt_test_t *ef = (const ycbcr_ext_fmt_test_t *)ci->pNext;
    assert(ef != NULL);
    /* Must see VK_STYPE_EXTERNAL_FORMAT_ANDROID (1000129005), NOT OHOS (1000452005)! */
    assert(ef->sType == 1000129005);
    assert(ef->externalFormat == 0x24ULL);
    g_ycbcr_last_ext_fmt = ef->externalFormat;
    if (is_khr) g_ycbcr_mock_khr_calls++;
    else g_ycbcr_mock_calls++;
    *out = is_khr ? 0xBEEF0002ULL : 0xBEEF0001ULL;
    return 0;
}

static int32_t mock_create_ycbcr(void *dev, const void *ci, const void *al, uint64_t *out) {
    (void)dev; (void)al;
    return mock_create_ycbcr_common((const ycbcr_ci_test_t *)ci, out, 0);
}

static int32_t mock_create_ycbcr_khr(void *dev, const void *ci, const void *al, uint64_t *out) {
    (void)dev; (void)al;
    return mock_create_ycbcr_common((const ycbcr_ci_test_t *)ci, out, 1);
}

static int32_t mock_get_ahb_props(void *dev, const void *ahb, void *props_ptr) {
    (void)dev;
    assert(ahb != NULL);
    nb_props_test_t *p = (nb_props_test_t *)props_ptr;
    assert(p->sType == 1000129001); /* VK_STYPE_AHB_PROPERTIES_ANDROID */
    nb_fmt_props_test_t *fp = (nb_fmt_props_test_t *)p->pNext;
    assert(fp != NULL && fp->sType == 1000129002); /* VK_STYPE_AHB_FORMAT_PROPS_ANDROID */
    p->allocationSize = 12447744ULL;
    p->memoryTypeBits = 0x7U;
    fp->format = 0;
    fp->externalFormat = 0x24ULL;
    fp->formatFeatures = 0x10401U;
    fp->suggestedYcbcrModel = 2;
    fp->suggestedYcbcrRange = 1;
    fp->suggestedXChromaOffset = 1;
    fp->suggestedYChromaOffset = 1; /* offset 64..67 -> previously truncated by 64B cap! */
    return 0;
}

static void mock_get_pd_props2(void *pd, void *props_ptr) {
    (void)pd;
    pd_props2_test_t *p = (pd_props2_test_t *)props_ptr;
    pd_pres_props_test_t *pp = (pd_pres_props_test_t *)p->pNext;
    assert(pp != NULL && pp->sType == 1000010002); /* VK_STYPE_PHYS_DEV_PRESENTATION_PROPS_ANDROID */
    pp->sharedImage = 1U;
}

static int32_t mock_get_pd_img_fmt_props2(void *pd, const void *info_ptr, void *props_ptr) {
    (void)pd;
    const pd_img_fmt_info2_test_t *inf = (const pd_img_fmt_info2_test_t *)info_ptr;
    const ext_img_fmt_info_test_t *ex_in = (const ext_img_fmt_info_test_t *)inf->pNext;
    assert(ex_in != NULL && ex_in->sType == 1000071003);
    assert(ex_in->handleType == 0x00000400U); /* VK_EXT_MEM_HANDLE_ANDROID_AHB */

    pd_props2_test_t *outp = (pd_props2_test_t *)props_ptr;
    nb_usage_ohos_test_t *usg = (nb_usage_ohos_test_t *)outp->pNext;
    assert(usg != NULL && usg->sType == 1000129000); /* VK_STYPE_AHB_USAGE_ANDROID */
    usg->usage = BIONIC_AHB_USAGE_GPU_SAMPLED | BIONIC_AHB_USAGE_COMPOSER_OVERLAY;

    ext_img_fmt_props_test_t *ex_out = (ext_img_fmt_props_test_t *)usg->pNext;
    assert(ex_out != NULL && ex_out->sType == 1000071004);
    ex_out->features = 0x3U;
    ex_out->exportTypes = 0x00000400U;
    ex_out->compatTypes = 0x00000400U;
    return 0;
}

static test_vk_pfn_t mock_gdpa_hf1(void *dev, const char *name) {
    (void)dev;
    if (strcmp(name, "vkCreateSamplerYcbcrConversion") == 0) return (test_vk_pfn_t)mock_create_ycbcr;
    if (strcmp(name, "vkCreateSamplerYcbcrConversionKHR") == 0) return (test_vk_pfn_t)mock_create_ycbcr_khr;
    if (strcmp(name, "vkGetAndroidHardwareBufferPropertiesANDROID") == 0) return (test_vk_pfn_t)mock_get_ahb_props;
    return NULL;
}

static void test_w47_vk_ycbcr_external_format_and_props72(void) {
    g_ycbcr_mock_calls = 0;
    g_ycbcr_mock_khr_calls = 0;
    g_ycbcr_last_ext_fmt = 0ULL;

    dijun_vk_test_bind_mock_backend(mock_vk_create_dev_hf1, mock_gdpa_hf1);
    dijun_vk_test_bind_mock_physdev_fns(mock_get_pd_props2, mock_get_pd_props2,
                                        mock_get_pd_img_fmt_props2, mock_get_pd_img_fmt_props2);

    typedef int32_t (*pfn_create_dev_t)(void *, const void *, const void *, void **);
    typedef test_vk_pfn_t (*pfn_gdpa_t)(void *, const char *);
    typedef int32_t (*pfn_create_ycbcr_t)(void *, const void *, const void *, uint64_t *);
    typedef int32_t (*pfn_get_nb_props_t)(void *, const void *, void *);
    typedef void (*pfn_get_pd_props2_t)(void *, void *);
    typedef int32_t (*pfn_get_pd_img_fmt2_t)(void *, const void *, void *);

    pfn_create_dev_t fn_cdev = (pfn_create_dev_t)vk_icdGetInstanceProcAddr(NULL, "vkCreateDevice");
    pfn_gdpa_t fn_gdpa = (pfn_gdpa_t)vk_icdGetInstanceProcAddr(NULL, "vkGetDeviceProcAddr");
    assert(fn_cdev != NULL && fn_gdpa != NULL);

    struct {
        int32_t sType; uint32_t pad0; const void *pNext; uint32_t flags;
        uint32_t qcnt; const void *pq; uint32_t lcnt; const char *const *pl;
        uint32_t ecnt; const char *const *pe; const void *pf;
    } dci = { 3, 0, NULL, 0, 0, NULL, 0, NULL, 0, NULL, NULL };
    void *dev = NULL;
    assert(fn_cdev((void *)0x1, &dci, NULL, &dev) == 0 && dev != NULL);

    /* 1. Put VkExternalFormatOHOS on a strict PROT_READ page; verify BOTH GDPA and GIPA routes
     *    intercept vkCreateSamplerYcbcrConversion(KHR) and NEVER write back into PROT_READ! */
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_sz = (ps > 0) ? (size_t)ps : 4096U;
    uint8_t *ro_page = (uint8_t *)mmap(NULL, page_sz, PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(ro_page != MAP_FAILED);
    ycbcr_ext_fmt_test_t *ro_ef = (ycbcr_ext_fmt_test_t *)ro_page;
    ro_ef->sType = 1000452005; /* VK_STYPE_EXTERNAL_FORMAT_OHOS */
    ro_ef->pad0 = 0U;
    ro_ef->pNext = NULL;
    ro_ef->externalFormat = 0x24ULL;
    assert(mprotect(ro_page, page_sz, PROT_READ) == 0);

    ycbcr_ci_test_t yci;
    memset(&yci, 0, sizeof(yci));
    yci.sType = 1000156000;
    yci.pNext = ro_ef;
    yci.format = 0;

    pfn_create_ycbcr_t fn_yc_gdpa = (pfn_create_ycbcr_t)fn_gdpa(dev, "vkCreateSamplerYcbcrConversion");
    pfn_create_ycbcr_t fn_yc_gipa = (pfn_create_ycbcr_t)vk_icdGetInstanceProcAddr(NULL, "vkCreateSamplerYcbcrConversion");
    pfn_create_ycbcr_t fn_yc_khr_gdpa = (pfn_create_ycbcr_t)fn_gdpa(dev, "vkCreateSamplerYcbcrConversionKHR");
    pfn_create_ycbcr_t fn_yc_khr_gipa = (pfn_create_ycbcr_t)vk_icdGetInstanceProcAddr(NULL, "vkCreateSamplerYcbcrConversionKHR");
    assert(fn_yc_gdpa != NULL && fn_yc_gipa != NULL && fn_yc_gdpa == fn_yc_gipa);
    assert(fn_yc_khr_gdpa != NULL && fn_yc_khr_gipa != NULL && fn_yc_khr_gdpa == fn_yc_khr_gipa);

    uint64_t conv1 = 0ULL, conv2 = 0ULL;
    assert(fn_yc_gdpa(dev, &yci, NULL, &conv1) == 0 && conv1 == 0xBEEF0001ULL);
    assert(fn_yc_khr_gipa(dev, &yci, NULL, &conv2) == 0 && conv2 == 0xBEEF0002ULL);
    assert(g_ycbcr_mock_calls == 1 && g_ycbcr_mock_khr_calls == 1 && g_ycbcr_last_ext_fmt == 0x24ULL);
    assert(ro_ef->sType == 1000452005);
    assert(munmap(ro_page, page_sz) == 0);

    /* 2. Verify full 72B VkNativeBufferFormatPropertiesOHOS writeback including suggestedYChromaOffset @ +64 */
    pfn_get_nb_props_t fn_nbp = (pfn_get_nb_props_t)fn_gdpa(dev, "vkGetNativeBufferPropertiesOHOS");
    pfn_get_nb_props_t fn_nbp_gipa = (pfn_get_nb_props_t)vk_icdGetInstanceProcAddr(NULL, "vkGetNativeBufferPropertiesOHOS");
    assert(fn_nbp != NULL && fn_nbp == fn_nbp_gipa);

    int fd_nv12 = memfd_create("hf1_nv12", MFD_CLOEXEC);
    assert(fd_nv12 >= 0 && ftruncate(fd_nv12, 3110400) == 0);
    dijun_ohos_buffer_handle_t bh;
    memset(&bh, 0, sizeof(bh));
    bh.fd = fd_nv12;
    bh.width = 1920;
    bh.height = 1080;
    bh.stride = 1920;
    bh.size = 3110400;
    bh.format = DIJUN_OHOS_FMT_YCBCR_420_SP;
    bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;

    nb_fmt_props_test_t fmt_out;
    memset(&fmt_out, 0, sizeof(fmt_out));
    fmt_out.sType = 1000452002; /* VK_STYPE_NATIVE_BUFFER_FORMAT_PROPS_OHOS */
    nb_props_test_t props_out;
    memset(&props_out, 0, sizeof(props_out));
    props_out.sType = 1000452001; /* VK_STYPE_NATIVE_BUFFER_PROPERTIES_OHOS */
    props_out.pNext = &fmt_out;

    assert(fn_nbp(dev, &bh, &props_out) == 0);
    assert(props_out.allocationSize == 12447744ULL);
    assert(fmt_out.sType == 1000452002);
    assert(fmt_out.externalFormat == 0x24ULL);
    assert(fmt_out.suggestedYcbcrModel == 2 && fmt_out.suggestedYcbcrRange == 1);
    assert(fmt_out.suggestedXChromaOffset == 1 && fmt_out.suggestedYChromaOffset == 1);
    close(fd_nv12);

    /* 3. Verify GetPhysicalDeviceProperties2 & GetPhysicalDeviceImageFormatProperties2(KHR) */
    pfn_get_pd_props2_t fn_pd2 = (pfn_get_pd_props2_t)vk_icdGetInstanceProcAddr(NULL, "vkGetPhysicalDeviceProperties2");
    pfn_get_pd_props2_t fn_pd2_gppa = (pfn_get_pd_props2_t)vk_icdGetPhysicalDeviceProcAddr(NULL, "vkGetPhysicalDeviceProperties2KHR");
    pfn_get_pd_img_fmt2_t fn_img2 = (pfn_get_pd_img_fmt2_t)vk_icdGetInstanceProcAddr(NULL, "vkGetPhysicalDeviceImageFormatProperties2");
    pfn_get_pd_img_fmt2_t fn_img2_gppa = (pfn_get_pd_img_fmt2_t)vk_icdGetPhysicalDeviceProcAddr(NULL, "vkGetPhysicalDeviceImageFormatProperties2KHR");
    assert(fn_pd2 != NULL && fn_pd2_gppa != NULL && fn_img2 != NULL && fn_img2_gppa != NULL);

    pd_pres_props_test_t pres_out;
    memset(&pres_out, 0, sizeof(pres_out));
    pres_out.sType = 1000453003; /* VK_STYPE_PHYS_DEV_PRESENTATION_PROPS_OHOS */
    pres_out.sharedImage = 1U;
    pd_props2_test_t pdp2;
    memset(&pdp2, 0, sizeof(pdp2));
    pdp2.sType = 1000059001;
    pdp2.pNext = &pres_out;
    fn_pd2((void *)0x1, &pdp2);
    assert(pdp2.pNext == &pres_out && pres_out.sType == 1000453003 && pres_out.sharedImage == 0U);

    ext_img_fmt_info_test_t ex_info = { 1000071003, 0U, NULL, 0x00002000U, 0U };
    pd_img_fmt_info2_test_t img_in;
    memset(&img_in, 0, sizeof(img_in));
    img_in.sType = 1000071001;
    img_in.pNext = &ex_info;
    img_in.format = 0;

    ext_img_fmt_props_test_t ex_props;
    memset(&ex_props, 0, sizeof(ex_props));
    ex_props.sType = 1000071004;
    nb_usage_ohos_test_t nb_usage;
    memset(&nb_usage, 0, sizeof(nb_usage));
    nb_usage.sType = 1000452000; /* VK_STYPE_NATIVE_BUFFER_USAGE_OHOS */
    nb_usage.pNext = &ex_props;
    pd_props2_test_t img_out;
    memset(&img_out, 0, sizeof(img_out));
    img_out.sType = 1000071002;
    img_out.pNext = &nb_usage;

    assert(fn_img2_gppa((void *)0x1, &img_in, &img_out) == 0);
    assert(img_out.pNext == &nb_usage && nb_usage.sType == 1000452000);
    assert((nb_usage.usage & (DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_HW_COMPOSER)) ==
           (DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_HW_COMPOSER));
    assert(ex_props.sType == 1000071004);
    assert(ex_props.exportTypes == 0x00002000U && ex_props.compatTypes == 0x00002000U);

    dijun_vk_test_bind_mock_backend(NULL, NULL);
    printf("[OK] test_w47_vk_ycbcr_external_format_and_props72 (Ycbcr PROT_READ + 72B FormatProps + PD2)\n");
}

static int g_hf2_drv_ci_calls = 0;
static int g_hf2_drv_am_calls = 0;
static int g_hf2_drv_imp_sem_calls = 0;
static int g_hf2_drv_imp_sem_last_fd = 999;
static int g_hf2_drv_destroy_cnt = 0;
static int g_hf2_next_deq_fence = -1;
static void *g_hf2_deq_wbuf_ptr = NULL;
static uintptr_t g_hf2_devs[70];
static uintptr_t g_hf2_destroyed[70];
static size_t g_hf2_dev_idx = 0U;

static int32_t mock_hf2_cdev(void *pd, const void *ci, const void *al, void **out_dev) {
    (void)pd; (void)ci; (void)al;
    assert(g_hf2_dev_idx < 70U);
    void *d = (void *)(uintptr_t)(0x47000ULL + (g_hf2_dev_idx * 16U));
    g_hf2_devs[g_hf2_dev_idx++] = (uintptr_t)d;
    *out_dev = d;
    return 0;
}
static void mock_hf2_ddev(void *dev, const void *al) {
    (void)al;
    g_hf2_destroyed[g_hf2_drv_destroy_cnt++] = (uintptr_t)dev;
}
static void mock_hf2_get_q(void *dev, uint32_t qfi, uint32_t qi, void **pq) {
    (void)qfi; (void)qi;
    *pq = (void *)((uintptr_t)dev + 8ULL);
}
static int32_t mock_hf2_csem(void *dev, const void *ci, const void *al, uint64_t *sem) {
    (void)dev; (void)ci; (void)al;
    *sem = 0x8881ULL;
    return 0;
}
static void mock_hf2_dsem(void *dev, uint64_t sem, const void *al) { (void)dev; (void)sem; (void)al; }
static int32_t mock_hf2_cimg(void *dev, const void *ci, const void *al, uint64_t *img) {
    (void)dev; (void)ci; (void)al; (void)img;
    g_hf2_drv_ci_calls++;
    return 0;
}
static int32_t mock_hf2_amem(void *dev, const void *ai, const void *al, uint64_t *mem) {
    (void)dev; (void)ai; (void)al; (void)mem;
    g_hf2_drv_am_calls++;
    return 0;
}
static int32_t mock_hf2_imp_sem(void *dev, const void *info) {
    (void)dev;
    const struct {
        int32_t sType; uint32_t pad0; const void *pNext;
        uint64_t semaphore; uint32_t flags; int32_t handleType;
        int fd; uint32_t pad1;
    } *ii = (const void *)info;
    g_hf2_drv_imp_sem_calls++;
    g_hf2_drv_imp_sem_last_fd = ii ? ii->fd : -99;
    return 0;
}
static test_vk_pfn_t mock_hf2_gdpa(void *dev, const char *name) {
    (void)dev;
    if (strcmp(name, "vkDestroyDevice") == 0) return (test_vk_pfn_t)mock_hf2_ddev;
    if (strcmp(name, "vkGetDeviceQueue") == 0) return (test_vk_pfn_t)mock_hf2_get_q;
    if (strcmp(name, "vkCreateSemaphore") == 0) return (test_vk_pfn_t)mock_hf2_csem;
    if (strcmp(name, "vkDestroySemaphore") == 0) return (test_vk_pfn_t)mock_hf2_dsem;
    if (strcmp(name, "vkCreateImage") == 0) return (test_vk_pfn_t)mock_hf2_cimg;
    if (strcmp(name, "vkAllocateMemory") == 0) return (test_vk_pfn_t)mock_hf2_amem;
    if (strcmp(name, "vkImportSemaphoreFdKHR") == 0) return (test_vk_pfn_t)mock_hf2_imp_sem;
    return NULL;
}
static int32_t hf2_nw_req(void *w, void **out_nwb, int *out_fence) {
    (void)w;
    *out_nwb = g_hf2_deq_wbuf_ptr;
    *out_fence = g_hf2_next_deq_fence;
    g_hf2_next_deq_fence = -1;
    return 0;
}

static void test_w47_hf2_vk_abi72_wbuf_and_sem_import(void) {
    g_hf2_drv_ci_calls = 0;
    g_hf2_drv_am_calls = 0;
    g_hf2_drv_imp_sem_calls = 0;
    g_hf2_drv_imp_sem_last_fd = 999;
    g_hf2_drv_destroy_cnt = 0;
    g_hf2_dev_idx = 0U;
    dijun_sem_ledger_reset_all();
    dijun_vk_test_bind_mock_backend(mock_hf2_cdev, mock_hf2_gdpa);

    typedef int32_t (*pfn_cdev_t)(void *, const void *, const void *, void **);
    typedef test_vk_pfn_t (*pfn_gdpa_t)(void *, const char *);
    typedef void (*pfn_ddev_t)(void *, const void *);
    typedef void (*pfn_gq_t)(void *, uint32_t, uint32_t, void **);
    typedef int32_t (*pfn_cimg_t)(void *, const void *, const void *, uint64_t *);
    typedef int32_t (*pfn_amem_t)(void *, const void *, const void *, uint64_t *);
    typedef int32_t (*pfn_csem_t)(void *, const void *, const void *, uint64_t *);
    typedef void (*pfn_dsem_t)(void *, uint64_t, const void *);
    typedef int32_t (*pfn_isem_t)(void *, const void *);

    pfn_cdev_t fn_cdev = (pfn_cdev_t)vk_icdGetInstanceProcAddr(NULL, "vkCreateDevice");
    pfn_gdpa_t fn_gdpa = (pfn_gdpa_t)vk_icdGetInstanceProcAddr(NULL, "vkGetDeviceProcAddr");
    assert(fn_cdev != NULL && fn_gdpa != NULL);
    struct {
        int32_t sType; uint32_t pad0; const void *pNext; uint32_t flags;
        uint32_t qcnt; const void *pq; uint32_t lcnt; const char *const *pl;
        uint32_t ecnt; const char *const *pe; const void *pf;
    } dci = { 3, 0, NULL, 0, 0, NULL, 0, NULL, 0, NULL, NULL };

    /* 1. Multi-device expansion: 70 concurrent VkDevices (>64) without evicting slot 0 */
    void *devs[70];
    for (size_t i = 0; i < 70U; ++i) {
        devs[i] = NULL;
        assert(fn_cdev((void *)0x1, &dci, NULL, &devs[i]) == 0 && devs[i] != NULL);
    }
    void *dev0 = devs[0], *dev69 = devs[69];
    pfn_gq_t fn_gq0 = (pfn_gq_t)fn_gdpa(dev0, "vkGetDeviceQueue");
    pfn_gq_t fn_gq69 = (pfn_gq_t)fn_gdpa(dev69, "vkGetDeviceQueue");
    void *q0 = NULL, *q69 = NULL;
    fn_gq0(dev0, 0, 0, &q0);
    fn_gq69(dev69, 0, 0, &q69);
    assert(q0 == (void *)((uintptr_t)dev0 + 8ULL));
    assert(q69 == (void *)((uintptr_t)dev69 + 8ULL));

    /* 2. Fail-closed VkNativeBufferOHOS (handle=NULL) & VkImportNativeBufferInfoOHOS (buffer=NULL) */
    struct {
        int32_t sType; uint32_t pad0; const void *pNext; void *handle;
    } bad_nb = { 1000453001, 0U, NULL, NULL };
    struct {
        int32_t sType; uint32_t pad0; const void *pNext; uint32_t flags;
        int32_t imageType; int32_t format; uint32_t w, h, d, mips, layers;
        int32_t samples; int32_t tiling; uint32_t usage; int32_t sharing;
        uint32_t qfcnt; const uint32_t *pqf; int32_t layout; uint32_t pad1;
    } bad_ici = { 14, 0, &bad_nb, 0, 1, 37, 64, 64, 1, 1, 1, 1, 0, 0x10U, 0, 0, NULL, 0, 0 };
    pfn_cimg_t fn_cimg = (pfn_cimg_t)fn_gdpa(dev69, "vkCreateImage");
    uint64_t out_img = 0xdeadULL;
    assert(fn_cimg(dev69, &bad_ici, NULL, &out_img) == -3);
    assert(g_hf2_drv_ci_calls == 0);

    struct {
        int32_t sType; uint32_t pad0; const void *pNext; void *buffer;
    } bad_im = { 1000452003, 0U, NULL, NULL };
    struct {
        int32_t sType; uint32_t pad0; const void *pNext; uint64_t allocSize; uint32_t memIdx; uint32_t pad1;
    } bad_mai = { 5, 0U, &bad_im, 4096ULL, 0U, 0U };
    pfn_amem_t fn_amem = (pfn_amem_t)fn_gdpa(dev69, "vkAllocateMemory");
    uint64_t out_mem = 0ULL;
    assert(fn_amem(dev69, &bad_mai, NULL, &out_mem) == -3);
    assert(g_hf2_drv_am_calls == 0);

    /* 3. vkImportSemaphoreFdKHR ENOTTY sanitization + semaphore ledger signal */
    pfn_csem_t fn_csem = (pfn_csem_t)fn_gdpa(dev69, "vkCreateSemaphore");
    pfn_dsem_t fn_dsem = (pfn_dsem_t)fn_gdpa(dev69, "vkDestroySemaphore");
    pfn_isem_t fn_isem = (pfn_isem_t)vk_icdGetInstanceProcAddr(NULL, "vkImportSemaphoreFdKHR");
    assert(fn_isem != NULL && fn_gdpa(dev69, "vkImportSemaphoreFdKHR") == (test_vk_pfn_t)fn_isem);
    uint64_t sem = 0ULL;
    struct { int32_t sType; uint32_t pad0; const void *pNext; uint32_t flags; uint32_t pad1; } sci = { 9, 0, NULL, 0, 0 };
    assert(fn_csem(dev69, &sci, NULL, &sem) == 0 && sem != 0ULL);
    assert(dijun_sem_ledger_query(sem, NULL) == DIJUN_SEM_RESET);

    int bogus_efd = eventfd(0U, EFD_CLOEXEC);
    assert(bogus_efd >= 0);
    struct {
        int32_t sType; uint32_t pad0; const void *pNext;
        uint64_t semaphore; uint32_t flags; int32_t handleType;
        int fd; uint32_t pad1;
    } isem_info = { 1000079000, 0U, NULL, sem, 0U, 0x10, bogus_efd, 0U };
    assert(fn_isem(dev69, &isem_info) == 0);
    assert(g_hf2_drv_imp_sem_calls == 1 && g_hf2_drv_imp_sem_last_fd == -1);
    assert(fcntl(bogus_efd, F_GETFD) == -1 && errno == EBADF);
    assert(dijun_sem_ledger_query(sem, NULL) == DIJUN_SEM_SIGNALED);
    fn_dsem(dev69, sem, NULL);

    pfn_ddev_t fn_ddev = (pfn_ddev_t)fn_gdpa(dev0, "vkDestroyDevice");
    for (size_t i = 0; i < 70U; ++i) fn_ddev(devs[i], NULL);
    assert(g_hf2_drv_destroy_cnt == 70);
    assert(g_hf2_destroyed[0] == (uintptr_t)dev0 && g_hf2_destroyed[69] == (uintptr_t)dev69);
    dijun_vk_test_bind_mock_backend(NULL, NULL);

    /* 4. dijun_anw_dequeueBuffer ENOTTY fence sanitization & strict slot mismatch replacement */
    int mfd = memfd_create("hf2_deq_slot", MFD_CLOEXEC);
    assert(mfd >= 0 && ftruncate(mfd, 32768) == 0);
    memset(&g_mock_nw, 0, sizeof(g_mock_nw));
    g_mock_nw.width = 64;
    g_mock_nw.height = 64;
    g_mock_nw.format = DIJUN_OHOS_FMT_RGBA_8888;
    g_mock_nw.bh.fd = mfd;
    g_mock_nw.bh.width = 64;
    g_mock_nw.bh.height = 64;
    g_mock_nw.bh.stride = 256;
    g_mock_nw.bh.size = 16384;
    g_mock_nw.bh.format = DIJUN_OHOS_FMT_RGBA_8888;
    g_mock_nw.bh.usage = DIJUN_HBM_USE_HW_RENDER;

    mock_cpp_surface_buffer_t hf2_wbuf = {
        g_mock_cpp_surfacebuffer_vtbl, 0U, 0U, 0x57425546U, 0U, (uint64_t)(uintptr_t)&g_mock_nw.bh, 0ULL
    };
    g_hf2_deq_wbuf_ptr = &hf2_wbuf;
    int bad_deq_efd = eventfd(0U, EFD_CLOEXEC);
    assert(bad_deq_efd >= 0);
    g_hf2_next_deq_fence = bad_deq_efd;

    dijun_ohos_surface_ops_t deq_ops;
    memset(&deq_ops, 0, sizeof(deq_ops));
    deq_ops.nw_ref = mock_nw_ref;
    deq_ops.nw_unref = mock_nw_unref;
    deq_ops.nw_handle_opt = mock_nw_handle_opt;
    deq_ops.nw_request_buffer = hf2_nw_req;
    deq_ops.nw_flush_buffer = mock_nw_flush;
    deq_ops.nw_abort_buffer = mock_nw_abort;
    deq_ops.nw_get_buffer_handle = spy_libsurface_nw_get_bh;
    dijun_test_wsi_seed_libsurface_default_ops(&deq_ops);

    bionic_ANativeWindow_t *anw = dijun_ohos_wrap_window(&g_mock_nw);
    assert(anw != NULL);
    bionic_ANativeWindowBuffer_t *b1 = NULL, *b_hit = NULL, *b2 = NULL;
    int f1 = 999, f_hit = 999, f2 = 999;
    assert(dijun_test_anw_dequeue(anw, &b1, &f1) == 0 && b1 != NULL && f1 == -1);
    uintptr_t b1_addr = (uintptr_t)b1;
    uintptr_t b1_ahb = (uintptr_t)dijun_test_nwb_getHardwareBuffer(b1);
    assert(b1_ahb != 0ULL);
    assert(dijun_test_anw_queue(anw, b1, f1) == 0);

    /* Cache-hit dequeue does not dup dmabuf_fd, so closing bad_deq_efd2 leaves fd strictly EBADF */
    int bad_deq_efd2 = eventfd(0U, EFD_CLOEXEC);
    assert(bad_deq_efd2 >= 0);
    g_hf2_next_deq_fence = bad_deq_efd2;
    assert(dijun_test_anw_dequeue(anw, &b_hit, &f_hit) == 0 && b_hit == b1 && f_hit == -1);
    assert(fcntl(bad_deq_efd2, F_GETFD) == -1 && errno == EBADF);
    assert(dijun_test_anw_queue(anw, b_hit, f_hit) == 0);

    g_mock_nw.bh.stride = 512;
    g_mock_nw.bh.size = 32768;
    g_hf2_next_deq_fence = -1;
    assert(dijun_test_anw_dequeue(anw, &b2, &f2) == 0 && b2 != NULL && f2 == -1);
    bionic_AHardwareBuffer_t *ahb2 = dijun_test_nwb_getHardwareBuffer(b2);
    assert(ahb2 != NULL && (uintptr_t)b2 != b1_addr && (uintptr_t)ahb2 != b1_ahb);
    bionic_AHardwareBuffer_Desc_t desc2;
    memset(&desc2, 0, sizeof(desc2));
    dijun_test_ahb_describe(ahb2, &desc2);
    assert(desc2.stride == 128U);
    assert(dijun_test_anw_queue(anw, b2, f2) == 0);

    dijun_ohos_release_wrapped_window(anw);
    dijun_test_wsi_seed_libsurface_default_ops(NULL);
    close(mfd);

    printf("[OK] test_w47_hf2_vk_abi72_wbuf_and_sem_import (70 devs, fail-closed, WBUF, SYNC_FD ENOTTY, slot replace)\n");
}

static void test_w47_ohos_bh56_wire_abi_and_anw_perform(void) {
    /* 1. Verify exact 56-byte wire offsets matching real OHOS BufferHandle */
    assert(sizeof(dijun_ohos_buffer_handle_t) == 56U);
    int fd_afbc = memfd_create("bh56_wire", MFD_CLOEXEC);
    assert(fd_afbc >= 0 && ftruncate(fd_afbc, 8192) == 0);

    uint8_t wire[72];
    memset(wire, 0, sizeof(wire));
    int32_t w_fd = fd_afbc, w_w = 1440, w_s = 6144, w_h = 3200, w_sz = 19972096, w_fmt = DIJUN_OHOS_FMT_RGBA_8888;
    uint64_t w_usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_COMPOSER;
    uint32_t w_rfds = 0U, w_rints = 4U;
    uint64_t exp_mod = DIJUN_DRM_FORMAT_MOD_ARM_AFBC(
        DIJUN_AFBC_MOD_BLOCK_16x16 | DIJUN_AFBC_MOD_YTR | DIJUN_AFBC_MOD_TILED);
    uint32_t r0 = DIJUN_BH_RESERVE_MOD_MAGIC_ALT;
    uint32_t r1 = (uint32_t)(exp_mod & 0xffffffffULL);
    uint32_t r2 = (uint32_t)(exp_mod >> 32);
    uint32_t r3 = 307200U;
    memcpy(wire + 0x00U, &w_fd, 4U);
    memcpy(wire + 0x04U, &w_w, 4U);
    memcpy(wire + 0x08U, &w_s, 4U);
    memcpy(wire + 0x0cU, &w_h, 4U);
    memcpy(wire + 0x10U, &w_sz, 4U);
    memcpy(wire + 0x14U, &w_fmt, 4U);
    memcpy(wire + 0x18U, &w_usage, 8U);
    memcpy(wire + 0x30U, &w_rfds, 4U);
    memcpy(wire + 0x34U, &w_rints, 4U);
    memcpy(wire + 0x38U, &r0, 4U);
    memcpy(wire + 0x3cU, &r1, 4U);
    memcpy(wire + 0x40U, &r2, 4U);
    memcpy(wire + 0x44U, &r3, 4U);

    const dijun_ohos_buffer_handle_t *wire_bh = (const dijun_ohos_buffer_handle_t *)(const void *)wire;
    int rej = 1;
    assert(dijun_ohos_sanitize_bh_drm_modifier(wire_bh, &rej) == exp_mod && rej == 0);
    bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(NULL, wire_bh);
    assert(ahb != NULL);
    const bionic_native_handle_t *(*get_nh)(const bionic_AHardwareBuffer_t *) =
        (const bionic_native_handle_t *(*)(const bionic_AHardwareBuffer_t *))
        dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_getNativeHandle");
    void (*rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_release");
    assert(get_nh && rel);
    dijun_shim_buffer_meta_t meta = {};
    assert(dijun_ohos_query_handle_meta(get_nh(ahb), &meta) == 0);
    assert(meta.drm_modifier == exp_mod);
    assert(meta.compression_value == 0ULL); /* arm.graphics.Compression: 0 = AFBC */
    assert((meta.usage & DIJUN_NO_AFBC_USAGE_MASK) == 0ULL);
    rel(ahb);
    close(fd_afbc);

    /* 2. Verify reserveFds > 0 indexing + out-of-bounds reserveFds fail-closed LINEAR */
    uint8_t wire_fds[80];
    memset(wire_fds, 0, sizeof(wire_fds));
    memcpy(wire_fds, wire, 0x30U);
    uint32_t fds2 = 2U, ints3 = 3U;
    int32_t dummy_fd0 = 91, dummy_fd1 = 92;
    memcpy(wire_fds + 0x30U, &fds2, 4U);
    memcpy(wire_fds + 0x34U, &ints3, 4U);
    memcpy(wire_fds + 0x38U, &dummy_fd0, 4U);
    memcpy(wire_fds + 0x3cU, &dummy_fd1, 4U);
    memcpy(wire_fds + 0x40U, &r0, 4U);
    memcpy(wire_fds + 0x44U, &r1, 4U);
    memcpy(wire_fds + 0x48U, &r2, 4U);
    const dijun_ohos_buffer_handle_t *bh_fds2 = (const dijun_ohos_buffer_handle_t *)(const void *)wire_fds;
    assert(dijun_ohos_sanitize_bh_drm_modifier(bh_fds2, &rej) == exp_mod && rej == 0);

    uint32_t bad_fds = 99U;
    memcpy(wire_fds + 0x30U, &bad_fds, 4U);
    assert(dijun_ohos_sanitize_bh_drm_modifier(bh_fds2, &rej) == DIJUN_DRM_FORMAT_MOD_LINEAR);

    /* 3. Verify dijun_anw_perform: consumer usage64, dataspace, surface damage, 1B bool canaries, cycle */
    int mfd = memfd_create("anw_perf", MFD_CLOEXEC);
    assert(mfd >= 0 && ftruncate(mfd, 16384) == 0);
    memset(&g_mock_nw, 0, sizeof(g_mock_nw));
    g_mock_nw.width = 64;
    g_mock_nw.height = 64;
    g_mock_nw.format = DIJUN_OHOS_FMT_RGBA_8888;
    g_mock_nw.bh.fd = mfd;
    g_mock_nw.bh.width = 64;
    g_mock_nw.bh.height = 64;
    g_mock_nw.bh.stride = 256;
    g_mock_nw.bh.size = 16384;
    g_mock_nw.bh.format = DIJUN_OHOS_FMT_RGBA_8888;
    g_mock_nw.bh.usage = DIJUN_HBM_USE_HW_RENDER;

    dijun_ohos_surface_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.nw_ref = mock_nw_ref;
    ops.nw_unref = mock_nw_unref;
    ops.nw_handle_opt = mock_nw_handle_opt;
    ops.nw_request_buffer = mock_nw_req;
    ops.nw_flush_buffer = mock_nw_flush;
    ops.nw_abort_buffer = mock_nw_abort;
    ops.nw_get_buffer_handle = mock_nw_get_bh;
    dijun_ohos_wsi_set_ops(&ops);

    bionic_ANativeWindow_t *anw = dijun_ohos_wrap_window(&g_mock_nw);
    assert(anw != NULL);

    uint64_t cu64 = 0xdeadbeefcafebabeULL;
    assert(dijun_test_anw_perform(anw, 31, &cu64) == 0);
    assert(cu64 == (BIONIC_AHB_USAGE_GPU_FRAMEBUFFER | BIONIC_AHB_USAGE_GPU_SAMPLED));
    uint64_t new_u64 = BIONIC_AHB_USAGE_GPU_FRAMEBUFFER | BIONIC_AHB_USAGE_GPU_SAMPLED | BIONIC_AHB_USAGE_COMPOSER_OVERLAY;
    assert(dijun_test_anw_perform(anw, 30, new_u64) == 0);
    cu64 = 0ULL;
    assert(dijun_test_anw_perform(anw, 31, &cu64) == 0 && cu64 == new_u64);

    assert(dijun_test_anw_getBuffersDataSpace(anw) == 0x08810000);
    assert(dijun_test_anw_perform(anw, 19, 0x08820000) == 0);
    assert(dijun_test_anw_getBuffersDataSpace(anw) == 0x08820000);

    int orig_fmt = dijun_test_anw_getFormat(anw);
    assert(dijun_test_anw_perform(anw, 4, 3) == 0);
    assert(dijun_test_anw_getFormat(anw) == orig_fmt);
    assert(dijun_test_anw_perform(anw, 22, 0) == 0);

    struct { uint8_t pre, flag, post; } wc = { 0xA5U, 0x00U, 0x5AU }, hdr = { 0xA5U, 0x00U, 0x5AU };
    assert(dijun_test_anw_perform(anw, 28, &wc.flag) == 0);
    assert(wc.pre == 0xA5U && wc.flag == 1U && wc.post == 0x5AU);
    assert(dijun_test_anw_perform(anw, 29, &hdr.flag) == 0);
    assert(hdr.pre == 0xA5U && hdr.flag == 1U && hdr.post == 0x5AU);

    int64_t cycle_ns = 0;
    assert(dijun_test_anw_perform(anw, 23, &cycle_ns) == 0 && cycle_ns == 8333333LL);

    int32_t and_rects[8] = { 10, 20, 50, 60, 0, 0, 16, 16 };
    assert(dijun_test_anw_perform(anw, 20, and_rects, (size_t)2U) == 0);
    bionic_ANativeWindowBuffer_t *nwb1 = NULL, *nwb2 = NULL;
    int f1 = -1, f2 = -1;
    assert(dijun_test_anw_dequeue(anw, &nwb1, &f1) == 0);
    assert(dijun_test_anw_queue(anw, nwb1, f1) == 0);
    assert(g_mock_nw.last_rect_count == 2);
    assert(g_mock_nw.last_rects[0].x == 10 && g_mock_nw.last_rects[0].y == 20 &&
           g_mock_nw.last_rects[0].w == 40U && g_mock_nw.last_rects[0].h == 40U);
    assert(g_mock_nw.last_rects[1].x == 0 && g_mock_nw.last_rects[1].y == 0 &&
           g_mock_nw.last_rects[1].w == 16U && g_mock_nw.last_rects[1].h == 16U);

    assert(dijun_test_anw_dequeue(anw, &nwb2, &f2) == 0);
    assert(dijun_test_anw_queue(anw, nwb2, f2) == 0);
    assert(g_mock_nw.last_rect_count == 0);

    dijun_ohos_release_wrapped_window(anw);
    dijun_ohos_wsi_set_ops(NULL);
    close(mfd);
    printf("[OK] test_w47_ohos_bh56_wire_abi_and_anw_perform (56B wire, reserveFds=2, perform opcodes)\n");
}

static void test_w47_img0156_afbc_compression_enum_and_planes(void) {
    /* Regression test for OS4 mapper.xring.so arm.graphics.Compression enum:
     *   0 = AFBC, 1 = AFRC (NEVER report 1 for AFBC buffers!).
     * Verifies AIMapper v5 (getStandardMetadata + getMetadata) and HIDL IMapper 4.0
     * byte-for-byte parity across 0x0800000000000111, 0x0800000000000101, LINEAR,
     * and rejected scanout modifiers (SPARSE 0x40, 64x4, AFRC, YUV+YTR). */
    void *v5p = NULL;
    assert(AIMapper_loadIMapper(&v5p) == 0 && v5p != NULL);
    v5_r3_view_t *v5 = (v5_r3_view_t *)v5p;
    void (*ahb_rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_release");
    const bionic_native_handle_t *(*ahb_nh)(const bionic_AHardwareBuffer_t *) =
        (const bionic_native_handle_t *(*)(const bionic_AHardwareBuffer_t *))
        dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_getNativeHandle");
    assert(ahb_rel != NULL && ahb_nh != NULL);

    const uint64_t mod_031 = 0x0800000000000031ULL; /* OS4 DPU AFBC 16x16 | YTR | SPLIT */
    const uint64_t mod_021 = 0x0800000000000021ULL; /* OS4 DPU AFBC 16x16 | SPLIT (no YTR) */
    const uint64_t mod_071 = 0x0800000000000071ULL; /* OS4 Mali AFBC 16x16 | YTR | SPLIT | SPARSE */
    const uint64_t mod_061 = 0x0800000000000061ULL; /* OS4 Mali AFBC 16x16 | SPLIT | SPARSE */
    const uint64_t mod_111 = 0x0800000000000111ULL; /* AFBC 16x16 | YTR | TILED */
    const uint64_t mod_101 = 0x0800000000000101ULL; /* AFBC 16x16 | TILED (no YTR) */
    const struct {
        int32_t  fmt;
        uint64_t mod;
        int32_t  w;
        int32_t  h;
        int32_t  stride;
        int32_t  size;
        uint64_t exp_comps;
        uint64_t exp_w;
        uint64_t exp_h;
        uint64_t exp_plane_sz;
    } afbc_cases[] = {
        { DIJUN_OHOS_FMT_RGBA_8888,    mod_071, 1440, 3200, 5760, 18731008, 4ULL, 1440ULL, 3200ULL, 18722816ULL },
        { DIJUN_OHOS_FMT_RGBA_1010102, mod_071, 1440, 3200, 5760, 18731008, 4ULL, 1440ULL, 3200ULL, 18722816ULL },
        { DIJUN_OHOS_FMT_RGBX_8888,    mod_061, 1440, 3200, 5760, 18731008, 3ULL, 1440ULL, 3200ULL, 18722816ULL },
        { DIJUN_OHOS_FMT_BGRX_8888,    mod_061, 1440, 3200, 5760, 18731008, 3ULL, 1440ULL, 3200ULL, 18722816ULL },
        { DIJUN_OHOS_FMT_BGRA_8888,    mod_061, 1440, 3200, 5760, 18731008, 4ULL, 1440ULL, 3200ULL, 18722816ULL },
        { DIJUN_OHOS_FMT_RGBA_8888,    mod_031, 1440, 3200, 5760, 18731008, 4ULL, 1440ULL, 3200ULL, 18722816ULL },
        { DIJUN_OHOS_FMT_BGRA_8888,    mod_021, 1440, 3200, 5760, 18731008, 4ULL, 1440ULL, 3200ULL, 18722816ULL },
        { DIJUN_OHOS_FMT_YCBCR_420_SP, mod_021, 1920, 1080, 1920,  3268608, 3ULL, 1920ULL, 1088ULL,  3264512ULL },
        { DIJUN_OHOS_FMT_YCBCR_P010,   mod_021, 1920, 1080, 3840,  6402048, 3ULL, 1920ULL, 1088ULL,  6397952ULL },
        { DIJUN_OHOS_FMT_RGBA_8888,    mod_111, 1440, 3200, 6144, 19976192, 4ULL, 1536ULL, 3200ULL, 19968000ULL },
        { DIJUN_OHOS_FMT_BGRA_8888,    mod_101, 1440, 3200, 6144, 19976192, 4ULL, 1536ULL, 3200ULL, 19968000ULL },
        { DIJUN_OHOS_FMT_YCBCR_420_SP, mod_101, 1920, 1080, 1920,  3461120, 3ULL, 1920ULL, 1152ULL,  3457024ULL },
        { DIJUN_OHOS_FMT_YCBCR_P010,   mod_101, 1920, 1080, 3840,  6914048, 3ULL, 1920ULL, 1152ULL,  6774784ULL },
    };

    for (size_t i = 0; i < sizeof(afbc_cases) / sizeof(afbc_cases[0]); ++i) {
        int mfd = memfd_create("img0156_afbc", MFD_CLOEXEC);
        assert(mfd >= 0 && ftruncate(mfd, 4096) == 0);
        union {
            uint8_t raw[sizeof(dijun_ohos_buffer_handle_t) + 4 * sizeof(int32_t)];
            dijun_ohos_buffer_handle_t bh;
        } u;
        memset(&u, 0, sizeof(u));
        u.bh.fd = mfd;
        u.bh.width = afbc_cases[i].w;
        u.bh.height = afbc_cases[i].h;
        u.bh.stride = afbc_cases[i].stride;
        u.bh.size = afbc_cases[i].size;
        u.bh.format = afbc_cases[i].fmt;
        u.bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_COMPOSER;
        u.bh.reserveInts = 4U;
        u.bh.reserve[0] = DIJUN_BH_RESERVE_MOD_MAGIC_ALT;
        u.bh.reserve[1] = (int32_t)(afbc_cases[i].mod & 0xffffffffULL);
        u.bh.reserve[2] = (int32_t)(afbc_cases[i].mod >> 32);
        u.bh.reserve[3] = 307200;

        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(NULL, &u.bh);
        assert(ahb != NULL);
        const bionic_native_handle_t *nh = ahb_nh(ahb);
        dijun_shim_buffer_meta_t meta = {};
        assert(dijun_ohos_query_handle_meta(nh, &meta) == 0);
        assert(meta.drm_modifier == afbc_cases[i].mod);
        assert(meta.compression_value == 0ULL);
        assert((meta.usage & DIJUN_NO_AFBC_USAGE_MASK) == 0ULL);
        assert((meta.usage & DIJUN_AFRC_USAGE_CLEAR_MASK) == 0ULL);
        assert(meta.plane_count == 1U);
        assert(meta.plane_strides[0] == 0ULL);
        assert(meta.plane_sizes[0] == afbc_cases[i].exp_plane_sz);

        /* AIMapper v5 getStandardMetadata(STD_META_COMPRESSION=12): arm.graphics.Compression == 0 */
        uint8_t c_v5[128] = {0};
        int32_t c_v5_len = v5->getStandardMetadata((void *)nh, 12, c_v5, sizeof(c_v5));
        assert(c_v5_len == 40);
        uint64_t slen = 0ULL, cval = 0xdeadbeefULL;
        memcpy(&slen, c_v5, 8U);
        memcpy(&cval, c_v5 + 32U, 8U);
        assert(slen == 24ULL);
        assert(memcmp(c_v5 + 8U, "arm.graphics.Compression", 24U) == 0);
        assert(cval == 0ULL && cval != 1ULL);

        /* AIMapper v5 getMetadata(StandardMetadataType, 12): 69B header + 40B payload */
        uint8_t c_v5_meta[160] = {0};
        aimapper_metadata_type_t mt_comp = {
            "android.hardware.graphics.common.StandardMetadataType", 12
        };
        assert(v5->getMetadata((void *)nh, mt_comp, c_v5_meta, sizeof(c_v5_meta)) == 69 + 40);
        assert(memcmp(c_v5, c_v5_meta + 69U, 40U) == 0);

        /* HIDL IMapper 4.0 get(StandardMetadataType, 12): exact parity with AIMapper v5 */
        int32_t herr = -1;
        uint8_t c_hidl[160] = {0};
        size_t c_hidl_len = 0U;
        assert(dijun_test_bionic_shim_hidl_get((void *)nh,
                                               "android.hardware.graphics.common.StandardMetadataType", 12,
                                               &herr, c_hidl, sizeof(c_hidl), &c_hidl_len) == 0);
        assert(herr == 0 && c_hidl_len == 69U + 40U);
        assert(memcmp(c_v5_meta, c_hidl, 69U + 40U) == 0);

        /* Plane layouts (STD_META_PLANE_LAYOUTS=15): AIMapper v5 vs HIDL 4.0 exact parity */
        uint8_t pl_v5[512] = {0};
        int32_t pl_v5_len = v5->getStandardMetadata((void *)nh, 15, pl_v5, sizeof(pl_v5));
        assert(pl_v5_len > 80 && pl_v5_len <= (int32_t)sizeof(pl_v5));
        uint64_t nplanes = 0ULL, ncomps = 0ULL, sinc = 99ULL, pstr = 99ULL, pw = 0ULL, ph = 0ULL, psz = 0ULL;
        memcpy(&nplanes, pl_v5, 8U);
        memcpy(&ncomps, pl_v5 + 8U, 8U);
        memcpy(&sinc, pl_v5 + (size_t)pl_v5_len - 56U, 8U);
        memcpy(&pstr, pl_v5 + (size_t)pl_v5_len - 48U, 8U);
        memcpy(&pw, pl_v5 + (size_t)pl_v5_len - 40U, 8U);
        memcpy(&ph, pl_v5 + (size_t)pl_v5_len - 32U, 8U);
        memcpy(&psz, pl_v5 + (size_t)pl_v5_len - 24U, 8U);
        assert(nplanes == 1ULL && ncomps == afbc_cases[i].exp_comps);
        assert(sinc == 0ULL && pstr == 0ULL && pw == afbc_cases[i].exp_w &&
               ph == afbc_cases[i].exp_h && psz == afbc_cases[i].exp_plane_sz);

        uint8_t pl_hidl[600] = {0};
        size_t pl_hidl_len = 0U;
        herr = -1;
        assert(dijun_test_bionic_shim_hidl_get((void *)nh,
                                               "android.hardware.graphics.common.StandardMetadataType", 15,
                                               &herr, pl_hidl, sizeof(pl_hidl), &pl_hidl_len) == 0);
        assert(herr == 0 && pl_hidl_len == 69U + (size_t)pl_v5_len);
        assert(memcmp(pl_v5, pl_hidl + 69U, (size_t)pl_v5_len) == 0);

        ahb_rel(ahb);
        close(mfd);
    }

    /* LINEAR and rejected scanout modifiers (CBR 0x80, 64x4, AFRC, YUV+YTR/SPARSE/SC) MUST report
     * android.hardware.graphics.common.Compression == 0 (never arm.graphics.Compression) */
    const struct {
        int32_t  fmt;
        uint64_t mod;
    } linear_or_reject_cases[] = {
        { DIJUN_OHOS_FMT_RGBA_8888,    DIJUN_DRM_FORMAT_MOD_LINEAR },
        { DIJUN_OHOS_FMT_YCBCR_420_SP, DIJUN_DRM_FORMAT_MOD_LINEAR },
        { DIJUN_OHOS_FMT_RGBA_8888,    DIJUN_DRM_FORMAT_MOD_ARM_AFBC(DIJUN_AFBC_MOD_BLOCK_16x16 | DIJUN_AFBC_MOD_YTR | DIJUN_AFBC_MOD_TILED | DIJUN_AFBC_MOD_CBR) },
        { DIJUN_OHOS_FMT_RGBA_8888,    DIJUN_DRM_FORMAT_MOD_ARM_AFBC(DIJUN_AFBC_MOD_BLOCK_64x4 | DIJUN_AFBC_MOD_TILED) },
        { DIJUN_OHOS_FMT_RGBA_8888,    DIJUN_DRM_FORMAT_MOD_ARM_AFRC(1ULL) },
        { DIJUN_OHOS_FMT_YCBCR_420_SP, mod_111 },
        { DIJUN_OHOS_FMT_YCBCR_P010,   mod_111 },
        { DIJUN_OHOS_FMT_YCBCR_420_SP, mod_061 },
        { DIJUN_OHOS_FMT_YCBCR_P010,   mod_061 },
        { DIJUN_OHOS_FMT_RGBA_8888,    0x0800000000000351ULL },
    };

    for (size_t i = 0; i < sizeof(linear_or_reject_cases) / sizeof(linear_or_reject_cases[0]); ++i) {
        int mfd = memfd_create("img0156_lin", MFD_CLOEXEC);
        assert(mfd >= 0 && ftruncate(mfd, 262144) == 0);
        union {
            uint8_t raw[sizeof(dijun_ohos_buffer_handle_t) + 4 * sizeof(int32_t)];
            dijun_ohos_buffer_handle_t bh;
        } u;
        memset(&u, 0, sizeof(u));
        u.bh.fd = mfd;
        u.bh.width = 256;
        u.bh.height = 256;
        u.bh.stride = (linear_or_reject_cases[i].fmt == DIJUN_OHOS_FMT_RGBA_8888) ? 1024 :
                      ((linear_or_reject_cases[i].fmt == DIJUN_OHOS_FMT_YCBCR_P010) ? 512 : 256);
        u.bh.size = 262144;
        u.bh.format = linear_or_reject_cases[i].fmt;
        u.bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_COMPOSER;
        if (linear_or_reject_cases[i].mod != DIJUN_DRM_FORMAT_MOD_LINEAR) {
            u.bh.reserveInts = 3U;
            u.bh.reserve[0] = DIJUN_BH_RESERVE_MOD_MAGIC_ALT;
            u.bh.reserve[1] = (int32_t)(linear_or_reject_cases[i].mod & 0xffffffffULL);
            u.bh.reserve[2] = (int32_t)(linear_or_reject_cases[i].mod >> 32);
        }

        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(NULL, &u.bh);
        assert(ahb != NULL);
        const bionic_native_handle_t *nh = ahb_nh(ahb);
        dijun_shim_buffer_meta_t meta = {};
        assert(dijun_ohos_query_handle_meta(nh, &meta) == 0);
        assert(meta.drm_modifier == DIJUN_DRM_FORMAT_MOD_LINEAR);
        assert(meta.compression_value == 0ULL);
        assert((meta.usage & DIJUN_NO_AFBC_USAGE_MASK) == DIJUN_NO_AFBC_USAGE_FLAG);
        assert((meta.usage & (DIJUN_AFRC_USAGE_CLEAR_MASK & ~DIJUN_NO_AFBC_USAGE_FLAG)) == 0ULL);

        uint8_t c_v5[128] = {0};
        assert(v5->getStandardMetadata((void *)nh, 12, c_v5, sizeof(c_v5)) == 60);
        uint64_t slen = 0ULL, cval = 0xdeadbeefULL;
        memcpy(&slen, c_v5, 8U);
        memcpy(&cval, c_v5 + 52U, 8U);
        assert(slen == 44ULL);
        assert(memcmp(c_v5 + 8U, "android.hardware.graphics.common.Compression", 44U) == 0);
        assert(cval == 0ULL);

        int32_t herr = -1;
        uint8_t c_hidl[160] = {0};
        size_t c_hidl_len = 0U;
        assert(dijun_test_bionic_shim_hidl_get((void *)nh,
                                               "android.hardware.graphics.common.StandardMetadataType", 12,
                                               &herr, c_hidl, sizeof(c_hidl), &c_hidl_len) == 0);
        assert(herr == 0 && c_hidl_len == 69U + 60U);
        assert(memcmp(c_v5, c_hidl + 69U, 60U) == 0);

        ahb_rel(ahb);
        close(mfd);
    }

    printf("[OK] test_w47_img0156_afbc_compression_enum_and_planes (arm.graphics.Compression=0 AFBC on 0x111/0x101, HIDL/v5 plane parity, LINEAR/SPARSE/64x4/AFRC->NONE)\n");
}

/* =========================================================================
 * Regression Suite: W48-P1 / W48-P3 / W48-P4 / W48-P6a
 * ========================================================================= */
#include <dirent.h>
#include <fcntl.h>
#include <linux/sync_file.h>
#include <stdarg.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <sys/wait.h>

extern void dijun_egl_test_bind_panvk_mock(
    int enable_mock_panvk,
    int32_t (*nw_opt_hook)(void *window, int code, ...),
    void *(*create_win_fn)(void *, void *, void *, const int32_t *),
    void *(*create_plat_win_fn)(void *, void *, void *, const intptr_t *),
    void *(*(*gpa_fn)(const char *))(void));
extern void *eglCreateWindowSurface(void *dpy, void *cfg, void *win, const int32_t *al);
extern void *eglCreatePlatformWindowSurface(void *dpy, void *cfg, void *nwin, const intptr_t *al);
extern void *(*eglGetProcAddress(const char *procname))(void);
extern void dijun_vk_test_set_sync_ioctl_hook(
    int (*hook)(int fd, struct sync_file_info *out_sfi, int *out_errno));
extern void dijun_vk_test_bind_panvk_fallback(
    test_vk_pfn_t (*fb_gipa)(void *, const char *),
    int32_t (*nw_opt_hook)(void *window, int code, ...));
extern int dijun_test_bionic_pthread_create(pthread_t *t, const bionic_pthread_attr_t *ba,
                                            void *(*fn)(void *), void *arg);
extern __attribute__((noreturn)) void dijun_test_bionic_pthread_exit(void *retval);

static int count_open_fds_w48(void) {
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

static uint64_t g_w48_panvk_nw_usage = 0ULL;
static int g_w48_panvk_set_usage_calls = 0;
static int g_w48_panvk_saw_cpu_read_on_create = 0;

static int32_t mock_w48_panvk_nw_opt(void *window, int code, ...) {
    assert(window != NULL);
    va_list ap;
    va_start(ap, code);
    if (code == DIJUN_OHOS_GET_USAGE) {
        uint64_t *out_u = va_arg(ap, uint64_t *);
        if (out_u) *out_u = g_w48_panvk_nw_usage;
        va_end(ap);
        return 0;
    }
    if (code == DIJUN_OHOS_SET_USAGE) {
        uint64_t new_u = va_arg(ap, uint64_t);
        g_w48_panvk_nw_usage = new_u;
        g_w48_panvk_set_usage_calls++;
        va_end(ap);
        return 0;
    }
    va_end(ap);
    return -1;
}

static void *mock_w48_panvk_egl_create_win(void *dpy, void *cfg, void *win, const int32_t *al) {
    (void)dpy; (void)cfg; (void)win; (void)al;
    if ((g_w48_panvk_nw_usage & DIJUN_HBM_USE_CPU_READ) != 0ULL) {
        g_w48_panvk_saw_cpu_read_on_create++;
    }
    return (void *)(uintptr_t)0xCAFE0001ULL;
}

static void *mock_w48_panvk_egl_create_plat_win(void *dpy, void *cfg, void *nwin, const intptr_t *al) {
    (void)dpy; (void)cfg; (void)nwin; (void)al;
    if ((g_w48_panvk_nw_usage & DIJUN_HBM_USE_CPU_READ) != 0ULL) {
        g_w48_panvk_saw_cpu_read_on_create++;
    }
    return (void *)(uintptr_t)0xCAFE0002ULL;
}

static void *mock_w48_dummy_ext(void) { return NULL; }
static void *(*mock_w48_panvk_egl_gpa(const char *name))(void) {
    (void)name;
    return mock_w48_dummy_ext;
}

static int32_t mock_w48_panvk_vk_create_surf(void *inst, const void *ci, const void *alloc, uint64_t *out) {
    (void)inst; (void)ci; (void)alloc;
    if ((g_w48_panvk_nw_usage & DIJUN_HBM_USE_CPU_READ) != 0ULL) {
        g_w48_panvk_saw_cpu_read_on_create++;
    }
    if (out) *out = 0x55AA01ULL;
    return 0;
}

static int32_t mock_w48_panvk_vk_swap_usage(void *dev, int32_t fmt, uint32_t u, uint64_t *out_oh_u) {
    (void)dev; (void)fmt; (void)u;
    if (out_oh_u) *out_oh_u = DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_COMPOSER;
    return 0;
}

static test_vk_pfn_t mock_w48_panvk_vk_gdpa(void *dev, const char *name) {
    (void)dev;
    if (name && strcmp(name, "vkGetSwapchainGrallocUsageOHOS") == 0) {
        return (test_vk_pfn_t)mock_w48_panvk_vk_swap_usage;
    }
    return NULL;
}

static test_vk_pfn_t mock_w48_panvk_vk_gipa(void *inst, const char *name) {
    (void)inst;
    if (!name) return NULL;
    if (strcmp(name, "vkCreateSurfaceOHOS") == 0) return (test_vk_pfn_t)mock_w48_panvk_vk_create_surf;
    if (strcmp(name, "vkGetDeviceProcAddr") == 0) return (test_vk_pfn_t)mock_w48_panvk_vk_gdpa;
    if (strcmp(name, "vkGetSwapchainGrallocUsageOHOS") == 0) return (test_vk_pfn_t)mock_w48_panvk_vk_swap_usage;
    return NULL;
}

/* W48-P3 mock window state */
static int32_t g_w48_nw_transform = 0;
static int g_w48_nw_set_transform_calls = 0;
static int g_w48_nw_fail_get_transform = 0;

static int32_t mock_w48_transform_nw_opt(void *window, int code, ...) {
    (void)window;
    va_list ap;
    va_start(ap, code);
    if (code == DIJUN_OHOS_GET_BUFFER_GEOMETRY) {
        int32_t *ph = va_arg(ap, int32_t *);
        int32_t *pw = va_arg(ap, int32_t *);
        if (ph) *ph = 1080;
        if (pw) *pw = 1920;
        va_end(ap);
        return 0;
    }
    if (code == DIJUN_OHOS_GET_FORMAT) {
        int32_t *pf = va_arg(ap, int32_t *);
        if (pf) *pf = DIJUN_OHOS_FMT_RGBA_8888;
        va_end(ap);
        return 0;
    }
    if (code == DIJUN_OHOS_SET_TRANSFORM) {
        g_w48_nw_transform = va_arg(ap, int32_t);
        g_w48_nw_set_transform_calls++;
        va_end(ap);
        return 0;
    }
    if (code == DIJUN_OHOS_GET_TRANSFORM) {
        int32_t *pt = va_arg(ap, int32_t *);
        va_end(ap);
        if (g_w48_nw_fail_get_transform) return -1;
        if (pt) *pt = g_w48_nw_transform;
        return 0;
    }
    va_end(ap);
    return 0;
}

/* W48-P4 mock Vulkan sync driver */
static int g_w48_drv_last_sem_fd = -999;
static int g_w48_drv_last_fence_fd = -999;
static int g_w48_drv_last_acq_fd = -999;
static int g_w48_sim_sync_mode = 0; /* 0=active, 1=signaled, -1=errored */

static int mock_w48_sync_ioctl_sim(int fd, struct sync_file_info *out_sfi, int *out_errno) {
    if (fd < 0) {
        *out_errno = EBADF;
        return -1;
    }
    memset(out_sfi, 0, sizeof(*out_sfi));
    out_sfi->status = g_w48_sim_sync_mode;
    out_sfi->num_fences = 1U;
    *out_errno = 0;
    return 0;
}

static int32_t mock_w48_vk_import_sem_fd(void *dev, const void *pInfo) {
    (void)dev;
    const struct {
        int32_t sType; uint32_t pad0; const void *pNext;
        uint64_t sem; uint32_t flags; int32_t handleType; int fd; uint32_t pad1;
    } *in = pInfo;
    g_w48_drv_last_sem_fd = in->fd;
    if (in->fd >= 0) close(in->fd); /* Real Mali closes imported valid sync_file fd */
    return 0;
}

static int32_t mock_w48_vk_import_fence_fd(void *dev, const void *pInfo) {
    (void)dev;
    const struct {
        int32_t sType; uint32_t pad0; const void *pNext;
        uint64_t fence; uint32_t flags; int32_t handleType; int fd; uint32_t pad1;
    } *in = pInfo;
    g_w48_drv_last_fence_fd = in->fd;
    if (in->fd >= 0) close(in->fd);
    return 0;
}

static int32_t mock_w48_vk_acquire_img_android(void *dev, uint64_t img, int fd, uint64_t sem, uint64_t fence) {
    (void)dev; (void)img; (void)sem; (void)fence;
    g_w48_drv_last_acq_fd = fd;
    if (fd >= 0) close(fd); /* Real Mali vkAcquireImageANDROID closes valid sync_file fd */
    return 0;
}

static test_vk_pfn_t mock_w48_vk_gdpa(void *dev, const char *name) {
    (void)dev;
    if (!name) return NULL;
    if (strcmp(name, "vkImportSemaphoreFdKHR") == 0) return (test_vk_pfn_t)mock_w48_vk_import_sem_fd;
    if (strcmp(name, "vkImportFenceFdKHR") == 0) return (test_vk_pfn_t)mock_w48_vk_import_fence_fd;
    if (strcmp(name, "vkAcquireImageANDROID") == 0) return (test_vk_pfn_t)mock_w48_vk_acquire_img_android;
    return mock_vk_gdpa_p2c(dev, name);
}

/* W48-P6a worker thread exiting via bionic_pthread_exit with active TCB nesting + TLS dtor */
static int g_w48_p6a_dtor_runs = 0;
static void mock_w48_bionic_tls_dtor(void *obj) {
    int *slot = (int *)obj;
    if (slot) __atomic_fetch_add(&g_w48_p6a_dtor_runs, *slot, __ATOMIC_RELAXED);
}

static void *w48_p6a_event_hand_worker(void *arg) {
    uintptr_t tag = (uintptr_t)arg;
    /* Verify we started inside Bionic TCB */
    dijun_bionic_tcb_t *tcb = dijun_tcb_lookup_current();
    assert(tcb != NULL && tcb->magic == DIJUN_TCB_MAGIC);
    assert(dijun_tcb_read_tp() == tcb->bionic_tp);

    /* Simulate nested host<->bionic call depth */
    uintptr_t hp = 0, bp = 0;
    (void)dijun_tcb_enter_host_c(&hp);
    (void)dijun_tcb_enter_bionic_c(&bp);
    assert(tcb->depth >= 1U);

    static int s_one = 1;
    int (*cxa_ta)(void (*)(void *), void *, void *) =
        (int (*)(void (*)(void *), void *, void *))dijun_bionic_libc_lookup_symbol("__cxa_thread_atexit_impl");
    if (cxa_ta) {
        (void)cxa_ta(mock_w48_bionic_tls_dtor, &s_one, (void *)0xdeadbeefULL);
    }

    /* Exit directly through bionic_pthread_exit without unwinding C frames manually */
    dijun_test_bionic_pthread_exit((void *)(tag ^ 0x5A5AULL));
}

static void test_w48_p1_p3_p4_p6a_regressions(void) {
    const int fd_start = count_open_fds_w48();

    /* ---------------------------------------------------------------------
     * 1. W48-P1a: /vendor/lib64 Mali-G925 resolution in isolated_gpu (no /data/vendor)
     *             + hotbind priority + musl vs Bionic ELF guard
     * --------------------------------------------------------------------- */
    char tmp_tpl[] = "/tmp/dijun_w48_p1_XXXXXX";
    char *vroot = mkdtemp(tmp_tpl);
    assert(vroot != NULL);
    char sub_hyb[512], sub_os4[512], sub_egl[512], hot_dir[512];
    snprintf(sub_hyb, sizeof(sub_hyb), "%s/mali_hybris", vroot);
    snprintf(sub_os4, sizeof(sub_os4), "%s/mali_hybris/os4_lib64", vroot);
    snprintf(sub_egl, sizeof(sub_egl), "%s/egl", vroot);
    snprintf(hot_dir, sizeof(hot_dir), "%s/hotbind_data_vendor", vroot);
    assert(mkdir(sub_hyb, 0755) == 0 && mkdir(sub_os4, 0755) == 0 &&
           mkdir(sub_egl, 0755) == 0 && mkdir(hot_dir, 0755) == 0);

    /* Create fake musl /vendor/lib64/libc++.so (MUST be rejected!) and Bionic /vendor/lib64/libz.so */
    char p_musl_cpp[512], p_bionic_z[512], p_os4_cpp[512], p_v_shim[512], p_v_mali[512], p_hot_mali[512];
    snprintf(p_musl_cpp, sizeof(p_musl_cpp), "%s/libc++.so", vroot);
    snprintf(p_bionic_z, sizeof(p_bionic_z), "%s/libz.so", vroot);
    snprintf(p_os4_cpp, sizeof(p_os4_cpp), "%s/libc++.so", sub_os4);
    snprintf(p_v_shim, sizeof(p_v_shim), "%s/libdijun_mali_bionic_shim.so", vroot);
    snprintf(p_v_mali, sizeof(p_v_mali), "%s/libGLES_mali.so", sub_egl);
    snprintf(p_hot_mali, sizeof(p_hot_mali), "%s/libGLES_mali.so", hot_dir);

    uint8_t elf_musl[128] = { 0x7f, 'E', 'L', 'F', 2, 1, 1, 0 };
    memcpy(elf_musl + 64, "ld-musl-aarch64.so.1\0", 21);
    uint8_t elf_bionic[128] = { 0x7f, 'E', 'L', 'F', 2, 1, 1, 0 };
    memcpy(elf_bionic + 64, "Android\0libc.so\0", 16);

    int tfd = open(p_musl_cpp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(tfd >= 0 && write(tfd, elf_musl, sizeof(elf_musl)) == (ssize_t)sizeof(elf_musl));
    close(tfd);
    tfd = open(p_bionic_z, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(tfd >= 0 && write(tfd, elf_bionic, sizeof(elf_bionic)) == (ssize_t)sizeof(elf_bionic));
    close(tfd);
    const char *touch_files[4] = { p_os4_cpp, p_v_shim, p_v_mali, p_hot_mali };
    for (size_t i = 0; i < 4U; ++i) {
        tfd = open(touch_files[i], O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        assert(tfd >= 0 && write(tfd, elf_bionic, sizeof(elf_bionic)) == (ssize_t)sizeof(elf_bionic));
        close(tfd);
    }

    unsetenv("DIJUN_MALI_SO_PATH");
    setenv("DIJUN_MALI_SO_STAGED_PATH", "/nonexistent/isolated_gpu/libGLES_mali.so", 1);
    setenv("DIJUN_MALI_HYBRIS_DIR", "/nonexistent/isolated_gpu/lib64", 1);
    setenv("DIJUN_MALI_OS4_DIR", "/nonexistent/isolated_gpu/os4_lib64", 1);
    setenv("DIJUN_MALI_VENDOR_DIR", vroot, 1);

    char rz[512] = {0}, rcpp[512] = {0}, rshim[512] = {0}, rmali[512] = {0};
    dijun_mali_resolve_dep_paths(rz, sizeof(rz), rcpp, sizeof(rcpp), rshim, sizeof(rshim), rmali, sizeof(rmali));
    assert(strcmp(rz, p_bionic_z) == 0);       /* Bionic ELF in /vendor/lib64 accepted */
    assert(strcmp(rcpp, p_os4_cpp) == 0);      /* Subdir /vendor/lib64/mali_hybris/os4_lib64 picked */
    assert(strcmp(rshim, p_v_shim) == 0);      /* /vendor/lib64/libdijun_mali_bionic_shim.so picked */
    assert(strcmp(rmali, p_v_mali) == 0);      /* /vendor/lib64/egl/libGLES_mali.so picked */

    /* Remove sub_os4/libc++.so and verify musl /vendor/lib64/libc++.so is STILL rejected! */
    assert(unlink(p_os4_cpp) == 0);
    dijun_mali_resolve_dep_paths(rz, sizeof(rz), rcpp, sizeof(rcpp), rshim, sizeof(rshim), rmali, sizeof(rmali));
    assert(strcmp(rcpp, p_musl_cpp) != 0);

    /* W49F BUG-GFX-00: Without DIJUN_MALI_ALLOW_HOTBIND=1, /vendor/lib64 MUST stay primary even when p_hot_mali is 0755! */
    assert(chmod(p_hot_mali, 0755) == 0);
    setenv("DIJUN_MALI_SO_STAGED_PATH", p_hot_mali, 1);
    unsetenv("DIJUN_MALI_ALLOW_HOTBIND");
    assert(strcmp(dijun_mali_resolve_so_path(rmali, sizeof(rmali)), p_v_mali) == 0);
    /* Only when DIJUN_MALI_ALLOW_HOTBIND=1 AND X_OK == 0 does hotbind override /vendor/lib64 */
    setenv("DIJUN_MALI_ALLOW_HOTBIND", "1", 1);
    assert(strcmp(dijun_mali_resolve_so_path(rmali, sizeof(rmali)), p_hot_mali) == 0);
    unsetenv("DIJUN_MALI_ALLOW_HOTBIND");

    unsetenv("DIJUN_MALI_SO_STAGED_PATH");
    unsetenv("DIJUN_MALI_HYBRIS_DIR");
    unsetenv("DIJUN_MALI_OS4_DIR");
    unsetenv("DIJUN_MALI_VENDOR_DIR");
    unlink(p_musl_cpp);
    unlink(p_bionic_z);
    unlink(p_v_shim);
    unlink(p_v_mali);
    unlink(p_hot_mali);
    rmdir(sub_os4);
    rmdir(sub_hyb);
    rmdir(sub_egl);
    rmdir(hot_dir);
    rmdir(vroot);

    /* ---------------------------------------------------------------------
     * 2. W48-P1b: PanVK fallback defense gate injects BUFFER_USAGE_CPU_READ
     *             in both EGL (direct + eglGetProcAddress) and Vulkan
     * --------------------------------------------------------------------- */
    int dummy_ohnw = 0x12345678;
    g_w48_panvk_nw_usage = DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_COMPOSER;
    g_w48_panvk_set_usage_calls = 0;
    g_w48_panvk_saw_cpu_read_on_create = 0;
    dijun_egl_test_bind_panvk_mock(1, mock_w48_panvk_nw_opt,
                                   mock_w48_panvk_egl_create_win,
                                   mock_w48_panvk_egl_create_plat_win,
                                   mock_w48_panvk_egl_gpa);
    assert(eglCreateWindowSurface((void *)1, (void *)2, &dummy_ohnw, NULL) == (void *)(uintptr_t)0xCAFE0001ULL);
    assert(g_w48_panvk_set_usage_calls == 1 && g_w48_panvk_saw_cpu_read_on_create == 1);
    assert((g_w48_panvk_nw_usage & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);

    /* Via dynamic eglGetProcAddress in !g_use_mali mode (ArkWeb :gpu Resize path) */
    g_w48_panvk_nw_usage = DIJUN_HBM_USE_HW_RENDER;
    typedef void *(*pfn_egl_plat_ws_ext)(void *, void *, void *, const int32_t *);
    pfn_egl_plat_ws_ext dyn_pws = (pfn_egl_plat_ws_ext)(void *)eglGetProcAddress("eglCreatePlatformWindowSurfaceEXT");
    assert(dyn_pws != NULL && (void *)dyn_pws != (void *)eglCreatePlatformWindowSurface);
    assert((void *)eglGetProcAddress("eglCreatePlatformWindowSurface") == (void *)eglCreatePlatformWindowSurface);
    assert(dyn_pws((void *)1, (void *)2, &dummy_ohnw, NULL) == (void *)(uintptr_t)0xCAFE0002ULL);
    assert(g_w48_panvk_set_usage_calls == 2 && g_w48_panvk_saw_cpu_read_on_create == 2);
    assert((g_w48_panvk_nw_usage & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);
    dijun_egl_test_bind_panvk_mock(0, NULL, NULL, NULL, NULL);

    /* Vulkan !g_vk_use_mali PanVK fallback surface & swapchain usage gate */
    g_w48_panvk_nw_usage = DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_COMPOSER;
    dijun_vk_test_bind_panvk_fallback(mock_w48_panvk_vk_gipa, mock_w48_panvk_nw_opt);
    typedef int32_t (*pfn_vk_cs_ohos)(void *, const void *, const void *, uint64_t *);
    pfn_vk_cs_ohos fn_cs = (pfn_vk_cs_ohos)vk_icdGetInstanceProcAddr((void *)1, "vkCreateSurfaceOHOS");
    assert(fn_cs != NULL);
    struct {
        int32_t sType; uint32_t pad0; const void *pNext; uint32_t flags; uint32_t pad1; void *window;
    } sci = { 1000685000, 0, NULL, 0, 0, &dummy_ohnw };
    uint64_t vk_surf = 0;
    assert(fn_cs((void *)1, &sci, NULL, &vk_surf) == 0 && vk_surf == 0x55AA01ULL);
    assert(g_w48_panvk_saw_cpu_read_on_create == 3);
    assert((g_w48_panvk_nw_usage & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);

    typedef test_vk_pfn_t (*pfn_vk_gdpa_t)(void *, const char *);
    typedef int32_t (*pfn_vk_su_ohos)(void *, int32_t, uint32_t, uint64_t *);
    pfn_vk_gdpa_t fb_gdpa = (pfn_vk_gdpa_t)vk_icdGetInstanceProcAddr((void *)1, "vkGetDeviceProcAddr");
    assert(fb_gdpa != NULL);
    pfn_vk_su_ohos fb_su = (pfn_vk_su_ohos)fb_gdpa((void *)2, "vkGetSwapchainGrallocUsageOHOS");
    assert(fb_su != NULL);
    uint64_t fb_oh_u = 0ULL;
    assert(fb_su((void *)2, 37, 0x10U, &fb_oh_u) == 0);
    assert((fb_oh_u & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);
    dijun_vk_test_bind_panvk_fallback(NULL, NULL);

    /* ---------------------------------------------------------------------
     * 3. W48-P3: Zero SET_TRANSFORM=0 clobber + full D4 bidirectional mapping
     *            + live BIONIC_NW_TRANSFORM_HINT readback & safe fallback
     * --------------------------------------------------------------------- */
    dijun_ohos_surface_ops_t t_ops;
    memset(&t_ops, 0, sizeof(t_ops));
    t_ops.nw_handle_opt = mock_w48_transform_nw_opt;
    dijun_ohos_wsi_set_ops(&t_ops);

    g_w48_nw_transform = DIJUN_OHOS_ROTATE_270; /* 90 deg CW landscape video before resolution switch */
    g_w48_nw_set_transform_calls = 0;
    g_w48_nw_fail_get_transform = 0;
    int fake_ohnw_t = 0x77;
    bionic_ANativeWindow_t *anw_t = dijun_ohos_wrap_window(&fake_ohnw_t);
    assert(anw_t != NULL);
    /* Wrapping MUST NEVER overwrite existing window transform with 0! */
    assert(g_w48_nw_set_transform_calls == 0);
    assert(g_w48_nw_transform == DIJUN_OHOS_ROTATE_270);

    int hint_val = -1;
    assert(dijun_test_anw_query(anw_t, BIONIC_NW_TRANSFORM_HINT, &hint_val) == 0);
    assert(hint_val == DIJUN_AND_TRANSFORM_ROT_90); /* OHOS 3 (270 CCW) -> Android 4 (90 CW) */

    /* Exhaustive check of all 8 Android transform bitmasks (0..7) <-> OHOS */
    const int32_t exp_oh_for_and[8] = {
        DIJUN_OHOS_ROTATE_NONE,     /* 0 -> 0 */
        DIJUN_OHOS_FLIP_H,          /* 1 (FLIP_H) -> 4 */
        DIJUN_OHOS_FLIP_V,          /* 2 (FLIP_V) -> 5 */
        DIJUN_OHOS_ROTATE_180,      /* 3 (ROT_180) -> 2 */
        DIJUN_OHOS_ROTATE_270,      /* 4 (90 CW) -> 3 (270 CCW) */
        DIJUN_OHOS_FLIP_H_ROT270,   /* 5 (FLIP_H | 90 CW) -> 10 */
        DIJUN_OHOS_FLIP_V_ROT270,   /* 6 (FLIP_V | 90 CW) -> 11 */
        DIJUN_OHOS_ROTATE_90        /* 7 (270 CW) -> 1 (90 CCW) */
    };
    int32_t (*set_bt)(bionic_ANativeWindow_t *, int32_t) =
        (int32_t (*)(bionic_ANativeWindow_t *, int32_t))
        dijun_ohos_wsi_lookup_symbol("ANativeWindow_setBuffersTransform");
    assert(set_bt != NULL);
    for (int32_t and_t = 0; and_t < 8; ++and_t) {
        assert(dijun_transform_android_to_ohos(and_t) == exp_oh_for_and[and_t]);
        assert(dijun_transform_ohos_to_android(exp_oh_for_and[and_t]) == and_t);
        assert(set_bt(anw_t, and_t) == 0);
        assert(g_w48_nw_transform == exp_oh_for_and[and_t]);
        int q_t = -1;
        assert(dijun_test_anw_query(anw_t, BIONIC_NW_TRANSFORM_HINT, &q_t) == 0 && q_t == and_t);
    }
    /* Verify remaining OHOS composite enums (6, 7, 8, 9) and out-of-range fallback */
    assert(dijun_transform_ohos_to_android(DIJUN_OHOS_FLIP_H_ROT90) == 6);
    assert(dijun_transform_ohos_to_android(DIJUN_OHOS_FLIP_V_ROT90) == 5);
    assert(dijun_transform_ohos_to_android(DIJUN_OHOS_FLIP_H_ROT180) == 2);
    assert(dijun_transform_ohos_to_android(DIJUN_OHOS_FLIP_V_ROT180) == 1);
    assert(dijun_transform_ohos_to_android(99) == 0);
    g_w48_nw_fail_get_transform = 1;
    assert(dijun_test_anw_query(anw_t, BIONIC_NW_TRANSFORM_HINT, &hint_val) == 0 && hint_val == 0);
    g_w48_nw_fail_get_transform = 0;
    dijun_ohos_release_wrapped_window(anw_t);
    dijun_ohos_wsi_set_ops(NULL);

    /* ---------------------------------------------------------------------
     * 4. W48-P4a: SYNC_IOC_FILE_INFO validation on vkImportSemaphoreFdKHR,
     *             vkImportFenceFdKHR, vkAcquireImageOHOS & SetNativeFenceFd
     *             with strict fd_delta == 0
     * --------------------------------------------------------------------- */
    const int fd_before_vk = count_open_fds_w48();
    dijun_vk_test_bind_mock_backend(mock_vk_create_dev, mock_w48_vk_gdpa);
    typedef int32_t (*pfn_cdev_w48)(void *, const void *, const void *, void **);
    typedef test_vk_pfn_t (*pfn_gdpa_w48)(void *, const char *);
    typedef void (*pfn_ddev_w48)(void *, const void *);
    typedef int32_t (*pfn_imp_fd_w48)(void *, const void *);
    typedef int32_t (*pfn_acq_w48)(void *, uint64_t, int, uint64_t, uint64_t);
    typedef int32_t (*pfn_set_nf_w48)(void *, int, uint64_t, uint64_t);

    pfn_cdev_w48 fn_cdev = (pfn_cdev_w48)vk_icdGetInstanceProcAddr(NULL, "vkCreateDevice");
    pfn_gdpa_w48 fn_gdpa = (pfn_gdpa_w48)vk_icdGetInstanceProcAddr(NULL, "vkGetDeviceProcAddr");
    struct {
        int32_t sType; uint32_t pad0; const void *pNext; uint32_t flags;
        uint32_t qcnt; const void *pq; uint32_t lcnt; const char *const *pl;
        uint32_t ecnt; const char *const *pe; const void *pf;
    } dci = { 3, 0, NULL, 0, 0, NULL, 0, NULL, 0, NULL, NULL };
    void *dev = NULL;
    assert(fn_cdev((void *)0x1, &dci, NULL, &dev) == 0 && dev != NULL);

    pfn_imp_fd_w48 fn_imp_sem = (pfn_imp_fd_w48)fn_gdpa(dev, "vkImportSemaphoreFdKHR");
    pfn_imp_fd_w48 fn_imp_fence = (pfn_imp_fd_w48)fn_gdpa(dev, "vkImportFenceFdKHR");
    pfn_acq_w48 fn_acq_ohos = (pfn_acq_w48)fn_gdpa(dev, "vkAcquireImageOHOS");
    pfn_set_nf_w48 fn_set_nf = (pfn_set_nf_w48)fn_gdpa(dev, "vkSetNativeFenceFdOpenHarmony");
    assert(fn_imp_sem && fn_imp_fence && fn_acq_ohos && fn_set_nf);

    /* (i) Real non-sync_file fds (eventfd & pipe) + EBADF via real kernel ioctl (ENOTTY / EBADF) */
    int efd1 = eventfd(1U, EFD_CLOEXEC | EFD_NONBLOCK);
    int efd2 = eventfd(1U, EFD_CLOEXEC | EFD_NONBLOCK);
    int pfd[2] = { -1, -1 };
    assert(efd1 >= 0 && efd2 >= 0 && pipe2(pfd, O_CLOEXEC) == 0);

    struct {
        int32_t sType; uint32_t pad0; const void *pNext;
        uint64_t handle; uint32_t flags; int32_t handleType; int fd; uint32_t pad1;
    } imp_req = { 1000079000, 0, NULL, 0x7001ULL, 1U, 0x10, efd1, 0 };

    g_w48_drv_last_sem_fd = -999;
    assert(fn_imp_sem(dev, &imp_req) == 0 && g_w48_drv_last_sem_fd == -1);

    imp_req.sType = 1000115000;
    imp_req.handle = 0x8001ULL;
    imp_req.fd = pfd[0];
    g_w48_drv_last_fence_fd = -999;
    assert(fn_imp_fence(dev, &imp_req) == 0 && g_w48_drv_last_fence_fd == -1);
    close(pfd[1]);

    g_w48_drv_last_acq_fd = -999;
    assert(fn_acq_ohos(dev, 0x9001ULL, efd2, 0x7002ULL, 0x8002ULL) == 0 && g_w48_drv_last_acq_fd == -1);

    /* EBADF fd (already closed/invalid) via 4-arg vkSetNativeFenceFdOpenHarmony -> routes to KHR import with -1 */
    g_w48_drv_last_sem_fd = -999;
    g_w48_drv_last_fence_fd = -999;
    g_w48_drv_last_acq_fd = -999;
    assert(fn_set_nf(dev, 987654, 0x7003ULL, 0ULL) == 0 &&
           g_w48_drv_last_sem_fd == -1 &&
           g_w48_drv_last_fence_fd == -999 &&
           g_w48_drv_last_acq_fd == -999);

    /* (ii) Simulated kernel sync_file states: active (0), signaled (1), errored (-ETIMEDOUT) */
    dijun_vk_test_set_sync_ioctl_hook(mock_w48_sync_ioctl_sim);
    int sfd_active = eventfd(0U, EFD_CLOEXEC);
    int sfd_sig = eventfd(0U, EFD_CLOEXEC);
    int sfd_err = eventfd(0U, EFD_CLOEXEC);
    int sfd_nf_sem = eventfd(0U, EFD_CLOEXEC);
    int sfd_nf_fence = eventfd(0U, EFD_CLOEXEC);
    int sfd_nf_both = eventfd(0U, EFD_CLOEXEC);
    int sfd_nf_none = eventfd(0U, EFD_CLOEXEC);
    assert(sfd_active >= 0 && sfd_sig >= 0 && sfd_err >= 0 &&
           sfd_nf_sem >= 0 && sfd_nf_fence >= 0 && sfd_nf_both >= 0 && sfd_nf_none >= 0);

    g_w48_sim_sync_mode = 0; /* active unsignaled sync_file -> passed through to Mali! */
    g_w48_drv_last_acq_fd = -999;
    assert(fn_acq_ohos(dev, 0x9002ULL, sfd_active, 0x7004ULL, 0ULL) == 0 && g_w48_drv_last_acq_fd == sfd_active);

    /* Swapchain-less 4-arg vkSetNativeFenceFdOpenHarmony: sem-only, fence-only, sem+fence dup, and zero-target */
    g_w48_drv_last_sem_fd = -999;
    g_w48_drv_last_fence_fd = -999;
    assert(fn_set_nf(dev, sfd_nf_sem, 0x7010ULL, 0ULL) == 0 &&
           g_w48_drv_last_sem_fd == sfd_nf_sem && g_w48_drv_last_fence_fd == -999);
    g_w48_drv_last_sem_fd = -999;
    g_w48_drv_last_fence_fd = -999;
    assert(fn_set_nf(dev, sfd_nf_fence, 0ULL, 0x8010ULL) == 0 &&
           g_w48_drv_last_fence_fd == sfd_nf_fence && g_w48_drv_last_sem_fd == -999);
    g_w48_drv_last_sem_fd = -999;
    g_w48_drv_last_fence_fd = -999;
    assert(fn_set_nf(dev, sfd_nf_both, 0x7011ULL, 0x8011ULL) == 0 &&
           g_w48_drv_last_sem_fd == sfd_nf_both &&
           g_w48_drv_last_fence_fd >= 0 &&
           g_w48_drv_last_fence_fd != g_w48_drv_last_sem_fd);
    assert(fn_set_nf(dev, sfd_nf_none, 0ULL, 0ULL) == 0);

    g_w48_sim_sync_mode = 1; /* already signaled sync_file -> closed upfront, -1 passed to Mali! */
    g_w48_drv_last_acq_fd = -999;
    assert(fn_acq_ohos(dev, 0x9003ULL, sfd_sig, 0x7005ULL, 0ULL) == 0 && g_w48_drv_last_acq_fd == -1);

    g_w48_sim_sync_mode = -ETIMEDOUT; /* errored sync_file -> closed upfront, -1 passed to Mali! */
    imp_req.fd = sfd_err;
    g_w48_drv_last_sem_fd = -999;
    assert(fn_imp_sem(dev, &imp_req) == 0 && g_w48_drv_last_sem_fd == -1);
    dijun_vk_test_set_sync_ioctl_hook(NULL);

    ((pfn_ddev_w48)fn_gdpa(dev, "vkDestroyDevice"))(dev, NULL);
    dijun_vk_test_bind_mock_backend(NULL, NULL);
    assert(count_open_fds_w48() == fd_before_vk);

    /* ---------------------------------------------------------------------
     * 5. W48-P4b: YUV NV12 / P010 slice_height UV offset & tail-page bounds
     * --------------------------------------------------------------------- */
    void *v5p = NULL;
    assert(AIMapper_loadIMapper(&v5p) == 0 && v5p != NULL);
    v5_r3_view_t *v5 = (v5_r3_view_t *)v5p;
    void (*ahb_rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_release");
    const bionic_native_handle_t *(*ahb_nh)(const bionic_AHardwareBuffer_t *) =
        (const bionic_native_handle_t *(*)(const bionic_AHardwareBuffer_t *))
        dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_getNativeHandle");

    /* (a) Explicit slice_height=1088 on 1920x1080 NV12 & P010 with sufficient backing */
    int fd_nv12_sh = memfd_create("w48_nv12_sh1088", MFD_CLOEXEC);
    assert(fd_nv12_sh >= 0 && ftruncate(fd_nv12_sh, 3137536) == 0); /* 3133440 aligned + 4K DMTA */
    union {
        uint8_t raw[sizeof(dijun_ohos_buffer_handle_t) + 5 * sizeof(int32_t)];
        dijun_ohos_buffer_handle_t bh;
    } ubh;
    memset(&ubh, 0, sizeof(ubh));
    ubh.bh.fd = fd_nv12_sh;
    ubh.bh.width = 1920;
    ubh.bh.height = 1080;
    ubh.bh.stride = 1920;
    ubh.bh.size = 3137536;
    ubh.bh.format = DIJUN_OHOS_FMT_YCBCR_420_SP;
    ubh.bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;
    ubh.bh.reserveInts = 5U;
    ubh.bh.reserve[0] = DIJUN_BH_RESERVE_MOD_MAGIC_ALT;
    ubh.bh.reserve[4] = 1088;

    bionic_AHardwareBuffer_t *ahb_sh = dijun_ohos_wrap_native_buffer(NULL, &ubh.bh);
    assert(ahb_sh != NULL);
    dijun_shim_buffer_meta_t m_sh = {};
    assert(dijun_ohos_query_handle_meta(ahb_nh(ahb_sh), &m_sh) == 0);
    assert(m_sh.slice_height == 1088U);
    assert(m_sh.plane_offsets[0] == 0ULL && m_sh.plane_sizes[0] == 1920ULL * 1080ULL);
    assert(m_sh.plane_offsets[1] == 1920ULL * 1088ULL);
    assert(m_sh.plane_sizes[1] == 1920ULL * 540ULL);
    assert(m_sh.plane_offsets[1] + m_sh.plane_sizes[1] <= m_sh.allocation_size - 4096ULL);

    uint8_t pl_sh[512] = {0};
    assert(v5->getStandardMetadata((void *)ahb_nh(ahb_sh), 15, pl_sh, sizeof(pl_sh)) > 120);
    ahb_rel(ahb_sh);
    close(fd_nv12_sh);

    /* (b) Tight 1920x1080 NV12 + 4K DMTA (3,117,056 B): bogus slice_height=1088 MUST clamp to 1080! */
    int fd_tight = memfd_create("w48_nv12_tight", MFD_CLOEXEC);
    assert(fd_tight >= 0 && ftruncate(fd_tight, 3117056) == 0);
    ubh.bh.fd = fd_tight;
    ubh.bh.size = 3117056;
    ubh.bh.reserve[4] = 1088; /* Would put UV end at 3,125,760 > 3,112,960 (into DMTA / past EOF!) */
    bionic_AHardwareBuffer_t *ahb_clamp = dijun_ohos_wrap_native_buffer(NULL, &ubh.bh);
    assert(ahb_clamp != NULL);
    memset(&m_sh, 0, sizeof(m_sh));
    assert(dijun_ohos_query_handle_meta(ahb_nh(ahb_clamp), &m_sh) == 0);
    assert(m_sh.slice_height == 1080U);
    assert(m_sh.plane_offsets[1] == 1920ULL * 1080ULL);
    ahb_rel(ahb_clamp);
    close(fd_tight);

    /* (c) Undersized/truncated Douyin 720x1280 NV12 (stride=768, need 1,474,560 B, fd=1,470,464 B) -> fail-closed! */
    int fd_trunc = memfd_create("w48_nv12_trunc", MFD_CLOEXEC);
    assert(fd_trunc >= 0 && ftruncate(fd_trunc, 1470464) == 0);
    memset(&ubh, 0, sizeof(ubh));
    ubh.bh.fd = fd_trunc;
    ubh.bh.width = 720;
    ubh.bh.height = 1280;
    ubh.bh.stride = 768;
    ubh.bh.size = 1474560;
    ubh.bh.format = DIJUN_OHOS_FMT_YCBCR_420_SP;
    ubh.bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;
    assert(dijun_ohos_wrap_native_buffer(NULL, &ubh.bh) == NULL);
    close(fd_trunc);

    /* ---------------------------------------------------------------------
     * 6. W48-P6a: bionic_pthread_exit musl_tp restoration + process exit guard
     * --------------------------------------------------------------------- */
    assert(dijun_bionic_libc_lookup_symbol("pthread_exit") != NULL);
    assert(dijun_bionic_libc_lookup_symbol("exit") != NULL);
    assert(dijun_bionic_libc_lookup_symbol("_exit") != NULL);

    __atomic_store_n(&g_w48_p6a_dtor_runs, 0, __ATOMIC_SEQ_CST);
    for (int round = 0; round < 4; ++round) {
        pthread_t ths[8];
        for (size_t i = 0; i < 8U; ++i) {
            assert(dijun_test_bionic_pthread_create(&ths[i], NULL, w48_p6a_event_hand_worker,
                                                    (void *)(uintptr_t)(i + 1U)) == 0);
        }
        for (size_t i = 0; i < 8U; ++i) {
            void *rv = NULL;
            assert(pthread_join(ths[i], &rv) == 0);
            assert((uintptr_t)rv == ((i + 1U) ^ 0x5A5AULL));
        }
    }
    assert(__atomic_load_n(&g_w48_p6a_dtor_runs, __ATOMIC_SEQ_CST) == 32);

    /* Forked child simulating concurrent process exit while detached mali-event-hand threads exit */
    pid_t cpid = fork();
    assert(cpid >= 0);
    if (cpid == 0) {
        bionic_pthread_attr_t det_attr;
        memset(&det_attr, 0, sizeof(det_attr));
        det_attr.flags = 1U; /* PTHREAD_CREATE_DETACHED */
        det_attr.stack_size = 262144U;
        pthread_t dth[4];
        for (int i = 0; i < 4; ++i) {
            (void)dijun_test_bionic_pthread_create(&dth[i], &det_attr, w48_p6a_event_hand_worker,
                                                   (void *)(uintptr_t)(100 + i));
        }
        dijun_tcb_notify_process_exiting();
        usleep(5000);
        _exit(0);
    }
    int cst = 0;
    assert(waitpid(cpid, &cst, 0) == cpid && WIFEXITED(cst) && WEXITSTATUS(cst) == 0);
    assert(count_open_fds_w48() == fd_start);

    printf("[OK] test_w48_p1_p3_p4_p6a_regressions (W48-P1 vendor+CPU_READ, W48-P3 D4 transform, W48-P4 sync_fd+YUV bounds, W48-P6a pthread_exit, fd_delta=0)\n");
}

extern int32_t dijun_vk_test_fmt_to_ohos_hint(int32_t vk_fmt);

static void test_w49b_t1_formats_wsi_aimapper_vk(void) {
    int fd_start = count_open_fds_w48();
    void *v5p = NULL;
    assert(AIMapper_loadIMapper(&v5p) == 0 && v5p != NULL);
    aimapper_v5_view_t *v5 = (aimapper_v5_view_t *)v5p;
    void (*ahb_rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_release");
    const bionic_native_handle_t *(*ahb_nh)(const bionic_AHardwareBuffer_t *) =
        (const bionic_native_handle_t *(*)(const bionic_AHardwareBuffer_t *))
        dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_getNativeHandle");
    assert(ahb_rel != NULL && ahb_nh != NULL);

    /* 1. BUF-BUG-01: RGB_888(13) <-> HAL_PIXEL_FORMAT_RGB_888(3) <-> DRM_FORMAT_BGR888
     *    192B (64px * 3B) LCM(64, 3) stride alignment + AIMapper_v5 PLANE_LAYOUTS 3 Bpp */
    assert(dijun_fmt_ohos_to_android(DIJUN_OHOS_FMT_RGB_888) == BIONIC_AHB_FMT_R8G8B8_UNORM);
    assert(dijun_fmt_android_to_ohos(BIONIC_AHB_FMT_R8G8B8_UNORM) == DIJUN_OHOS_FMT_RGB_888);

    int fd_rgb888 = memfd_create("w49b_rgb888", MFD_CLOEXEC);
    assert(fd_rgb888 >= 0 && ftruncate(fd_rgb888, 192 * 64 + 4096) == 0);
    dijun_ohos_buffer_handle_t bh_rgb;
    memset(&bh_rgb, 0, sizeof(bh_rgb));
    bh_rgb.fd = fd_rgb888;
    bh_rgb.width = 50;
    bh_rgb.height = 64;
    bh_rgb.stride = 192; /* LCM(64, 3) = 192 bytes -> 64 pixels */
    bh_rgb.size = 192 * 64 + 4096;
    bh_rgb.format = DIJUN_OHOS_FMT_RGB_888;
    bh_rgb.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;
    bionic_AHardwareBuffer_t *ahb_rgb = dijun_ohos_wrap_native_buffer(NULL, &bh_rgb);
    assert(ahb_rgb != NULL);
    bionic_AHardwareBuffer_Desc_t drgb = {0};
    dijun_test_ahb_describe(ahb_rgb, &drgb);
    assert(drgb.format == BIONIC_AHB_FMT_R8G8B8_UNORM && drgb.stride == 64U);
    dijun_shim_buffer_meta_t mrgb = {0};
    assert(dijun_ohos_query_handle_meta(ahb_nh(ahb_rgb), &mrgb) == 0);
    assert(mrgb.android_format == BIONIC_AHB_FMT_R8G8B8_UNORM);
    assert(mrgb.drm_fourcc == 0x34324742U); /* DRM_FORMAT_BGR888 ('BG24') */
    assert(mrgb.stride_bytes == 192U && mrgb.stride_px == 64U && mrgb.plane_count == 1U);
    uint8_t pl_rgb[512] = {0};
    int32_t pl_rgb_len = v5->getStandardMetadata((void *)ahb_nh(ahb_rgb), 15, pl_rgb, sizeof(pl_rgb));
    assert(pl_rgb_len > 64);
    uint64_t pl_tail[8] = {0};
    memcpy(pl_tail, pl_rgb + pl_rgb_len - 64, 64);
    assert(pl_tail[1] == 24ULL && pl_tail[2] == 192ULL); /* 24-bit sample increment, 192B stride */
    ahb_rel(ahb_rgb);
    close(fd_rgb888);

    /* 2. BUF-BUG-03: YV12(29) <-> HAL_PIXEL_FORMAT_YV12(0x32315659) <-> DRM_FORMAT_YVU420
     *    3-plane Y-Cr-Cb order: AIMapper_v5 plane[1]=Cb @ y_sz+v_sz, plane[2]=Cr @ y_sz */
    assert(dijun_fmt_ohos_to_android(DIJUN_OHOS_FMT_YCRCB_420_P) == BIONIC_AHB_FMT_YV12);
    assert(dijun_fmt_android_to_ohos(BIONIC_AHB_FMT_YV12) == DIJUN_OHOS_FMT_YCRCB_420_P);

    int fd_yv12 = memfd_create("w49b_yv12", MFD_CLOEXEC);
    /* width=300 -> 256B-aligned Y stride=512, UV stride=align(256, 128)=256; height=128 -> Y=65536, Cr=16384, Cb=16384 */
    assert(fd_yv12 >= 0 && ftruncate(fd_yv12, 65536 + 32768 + 4096) == 0);
    dijun_ohos_buffer_handle_t bh_yv12;
    memset(&bh_yv12, 0, sizeof(bh_yv12));
    bh_yv12.fd = fd_yv12;
    bh_yv12.width = 300;
    bh_yv12.height = 128;
    bh_yv12.stride = 512;
    bh_yv12.size = 65536 + 32768 + 4096;
    bh_yv12.format = DIJUN_OHOS_FMT_YCRCB_420_P;
    bh_yv12.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;
    bionic_AHardwareBuffer_t *ahb_yv12 = dijun_ohos_wrap_native_buffer(NULL, &bh_yv12);
    assert(ahb_yv12 != NULL);
    dijun_shim_buffer_meta_t myv = {0};
    assert(dijun_ohos_query_handle_meta(ahb_nh(ahb_yv12), &myv) == 0);
    assert(myv.android_format == (uint32_t)BIONIC_AHB_FMT_YV12);
    assert(myv.drm_fourcc == 0x32315659U); /* DRM_FORMAT_YVU420 ('YV12') */
    assert(myv.plane_count == 3U);
    assert(myv.plane_offsets[0] == 0ULL && myv.plane_strides[0] == 512ULL);
    assert(myv.plane_offsets[1] == 65536ULL && myv.plane_strides[1] == 256ULL);            /* Cr (V) */
    assert(myv.plane_offsets[2] == 65536ULL + 16384ULL && myv.plane_strides[2] == 256ULL); /* Cb (U) */
    uint8_t pl_yv[768] = {0};
    int32_t pl_yv_len = v5->getStandardMetadata((void *)ahb_nh(ahb_yv12), 15, pl_yv, sizeof(pl_yv));
    assert(pl_yv_len > 180);
    uint64_t yv_planes = 0;
    memcpy(&yv_planes, pl_yv, 8);
    assert(yv_planes == 3ULL);
    ahb_rel(ahb_yv12);
    close(fd_yv12);

    /* 3. BUF-BUG-04 & 05: BLOB(38) <-> HAL 33 (1D height=1) & ALPHA_8(10) <-> R8_UNORM(0x38, 64B) */
    assert(dijun_fmt_ohos_to_android(DIJUN_OHOS_FMT_BLOB) == BIONIC_AHB_FMT_BLOB);
    assert(dijun_fmt_android_to_ohos(BIONIC_AHB_FMT_BLOB) == DIJUN_OHOS_FMT_BLOB);
    assert(dijun_fmt_ohos_to_android(DIJUN_OHOS_FMT_ALPHA_8) == BIONIC_AHB_FMT_R8_UNORM);
    assert(dijun_fmt_android_to_ohos(BIONIC_AHB_FMT_R8_UNORM) == DIJUN_OHOS_FMT_ALPHA_8);

    int fd_blob = memfd_create("w49b_blob", MFD_CLOEXEC);
    assert(fd_blob >= 0 && ftruncate(fd_blob, 8192 + 4096) == 0);
    dijun_ohos_buffer_handle_t bh_blob;
    memset(&bh_blob, 0, sizeof(bh_blob));
    bh_blob.fd = fd_blob;
    bh_blob.width = 5000;
    bh_blob.height = 1;
    bh_blob.stride = 5056;
    bh_blob.size = 5056 + 4096;
    bh_blob.format = DIJUN_OHOS_FMT_BLOB;
    bh_blob.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_CPU_READ | DIJUN_HBM_USE_CPU_WRITE;
    bionic_AHardwareBuffer_t *ahb_blob = dijun_ohos_wrap_native_buffer(NULL, &bh_blob);
    assert(ahb_blob != NULL);
    dijun_shim_buffer_meta_t mblob = {0};
    assert(dijun_ohos_query_handle_meta(ahb_nh(ahb_blob), &mblob) == 0);
    assert(mblob.android_format == BIONIC_AHB_FMT_BLOB && mblob.height == 1U && mblob.plane_count == 1U);
    ahb_rel(ahb_blob);
    close(fd_blob);

    /* 4. BUF-BUG-06: dijun_ahb_allocate 64-bit usage preservation & LCM(64, bpp) fallback stride */
    const uint64_t high_usage = BIONIC_AHB_USAGE_GPU_SAMPLED | BIONIC_AHB_USAGE_CPU_WRITE_OFTEN | (1ULL << 33);
    bionic_AHardwareBuffer_Desc_t d_rgb_alloc = {
        50, 16, 1, BIONIC_AHB_FMT_R8G8B8_UNORM, high_usage, 0, 0, 0
    };
    bionic_AHardwareBuffer_t *ahb_rgb_alloc = NULL;
    assert(dijun_test_ahb_allocate(&d_rgb_alloc, &ahb_rgb_alloc) == 0 && ahb_rgb_alloc != NULL);
    bionic_AHardwareBuffer_Desc_t out_rgb_alloc = {0};
    dijun_test_ahb_describe(ahb_rgb_alloc, &out_rgb_alloc);
    /* 50px * 3B -> LCM(64, 3)=192B -> stride_px = 64! And full >32-bit (bit 33) usage preserved! */
    assert(out_rgb_alloc.stride == 64U && (out_rgb_alloc.usage & high_usage) == high_usage);
    ahb_rel(ahb_rgb_alloc);

    bionic_AHardwareBuffer_Desc_t d_r8_alloc = {
        70, 16, 1, BIONIC_AHB_FMT_R8_UNORM, BIONIC_AHB_USAGE_GPU_SAMPLED, 0, 0, 0
    };
    bionic_AHardwareBuffer_t *ahb_r8_alloc = NULL;
    assert(dijun_test_ahb_allocate(&d_r8_alloc, &ahb_r8_alloc) == 0 && ahb_r8_alloc != NULL);
    bionic_AHardwareBuffer_Desc_t out_r8_alloc = {0};
    dijun_test_ahb_describe(ahb_r8_alloc, &out_r8_alloc);
    /* 70px * 1B -> 64B align -> 128px! */
    assert(out_r8_alloc.stride == 128U);
    ahb_rel(ahb_r8_alloc);

    /* 5. BUF-BUG-08: Vulkan ICD format hint mapping for R8(9/15), RGB888(23/29/30/36), I420(1000156000) */
    assert(dijun_vk_test_fmt_to_ohos_hint(9) == DIJUN_OHOS_FMT_ALPHA_8);
    assert(dijun_vk_test_fmt_to_ohos_hint(15) == DIJUN_OHOS_FMT_ALPHA_8);
    assert(dijun_vk_test_fmt_to_ohos_hint(23) == DIJUN_OHOS_FMT_RGB_888);
    assert(dijun_vk_test_fmt_to_ohos_hint(30) == DIJUN_OHOS_FMT_RGB_888);
    assert(dijun_vk_test_fmt_to_ohos_hint(1000156000) == DIJUN_OHOS_FMT_YCBCR_420_P);

    assert(count_open_fds_w48() == fd_start);
    printf("[OK] test_w49b_t1_formats_wsi_aimapper_vk (BUF-BUG-01..06,08 RGB_888 192B + YV12 3-plane + BLOB + ALPHA_8 + 64b AHB + VK hints, fd_delta=0)\n");
}

static void test_w49f_bug_gfx_00_vendor_primary_and_mmap_fallback(void) {
    const int fd_start = count_open_fds_w48();
    char tmp_tpl[] = "/tmp/dijun_w49f_gfx00_XXXXXX";
    char *root = mkdtemp(tmp_tpl);
    assert(root != NULL);

    char dirty_hyb[512], dirty_os4[512], clean_vroot[512], clean_hyb[512], clean_os4[512];
    snprintf(dirty_hyb, sizeof(dirty_hyb), "%s/dirty_data_lib64", root);
    snprintf(dirty_os4, sizeof(dirty_os4), "%s/dirty_data_os4", root);
    snprintf(clean_vroot, sizeof(clean_vroot), "%s/vendor_lib64", root);
    snprintf(clean_hyb, sizeof(clean_hyb), "%s/vendor_lib64/mali_hybris", root);
    snprintf(clean_os4, sizeof(clean_os4), "%s/vendor_lib64/mali_hybris/os4_lib64", root);
    assert(mkdir(dirty_hyb, 0755) == 0 && mkdir(dirty_os4, 0755) == 0);
    assert(mkdir(clean_vroot, 0755) == 0 && mkdir(clean_hyb, 0755) == 0 && mkdir(clean_os4, 0755) == 0);

    char d_z[512], d_cpp[512], d_shim[512], d_mali[512];
    char v_z[512], v_cpp[512], v_shim[512], v_mali[512];
    snprintf(d_z, sizeof(d_z), "%s/libz.so", dirty_os4);
    snprintf(d_cpp, sizeof(d_cpp), "%s/libc++.so", dirty_os4);
    snprintf(d_shim, sizeof(d_shim), "%s/libdijun_mali_bionic_shim.so", dirty_hyb);
    snprintf(d_mali, sizeof(d_mali), "%s/libGLES_mali.so", dirty_os4);

    snprintf(v_z, sizeof(v_z), "%s/libz.so", clean_os4);
    snprintf(v_cpp, sizeof(v_cpp), "%s/libc++.so", clean_os4);
    snprintf(v_shim, sizeof(v_shim), "%s/libdijun_mali_bionic_shim.so", clean_hyb);
    snprintf(v_mali, sizeof(v_mali), "%s/libGLES_mali.so", clean_os4);

    /* Build valid synthetic AArch64 ET_DYN libraries in both dirty_data and clean_vendor */
    write_synthetic_cyclic_aarch64_dso(d_z, "libz.so", "dirty_z_sym", 0x1100ULL, "dirty_cpp_sym", 0);
    write_synthetic_cyclic_aarch64_dso(d_cpp, "libc++.so", "dirty_cpp_sym", 0x1100ULL, "dirty_z_sym", 0);
    write_synthetic_cyclic_aarch64_dso(d_shim, "libdijun_mali_bionic_shim.so", "dirty_shim_sym", 0x1100ULL, "dirty_z_sym", 0);
    write_synthetic_cyclic_aarch64_dso(d_mali, "libGLES_mali.so", "dirty_mali_marker", 0x1100ULL, "dirty_shim_sym", 0);

    write_synthetic_cyclic_aarch64_dso(v_z, "libz.so", "vendor_z_sym", 0x1100ULL, "vendor_cpp_sym", 0);
    write_synthetic_cyclic_aarch64_dso(v_cpp, "libc++.so", "vendor_cpp_sym", 0x1100ULL, "vendor_z_sym", 0);
    write_synthetic_cyclic_aarch64_dso(v_shim, "libdijun_mali_bionic_shim.so", "vendor_shim_sym", 0x1100ULL, "vendor_z_sym", 0);
    write_synthetic_cyclic_aarch64_dso(v_mali, "libGLES_mali.so", "vendor_mali_marker", 0x1100ULL, "vendor_shim_sym", 0);

    /* Make dirty_data files 0755 (X_OK passes DAC!) AND block PROT_EXEC mmap via SELinux simulator! */
    assert(chmod(d_z, 0755) == 0 && chmod(d_cpp, 0755) == 0 &&
           chmod(d_shim, 0755) == 0 && chmod(d_mali, 0755) == 0);
    dijun_bionic_set_noexec_prefix_for_test(dirty_hyb);

    unsetenv("DIJUN_MALI_SO_PATH");
    setenv("DIJUN_MALI_SO_STAGED_PATH", d_mali, 1);
    setenv("DIJUN_MALI_HYBRIS_DIR", dirty_hyb, 1);
    setenv("DIJUN_MALI_OS4_DIR", dirty_os4, 1);
    setenv("DIJUN_MALI_VENDOR_DIR", clean_vroot, 1);

    /* Case 1: Default (DIJUN_MALI_ALLOW_HOTBIND unset) -> /vendor/lib64/mali_hybris/os4_lib64/ absolute primary! */
    unsetenv("DIJUN_MALI_ALLOW_HOTBIND");
    char err[256] = {0};
    dijun_mali_runtime_t *rt = dijun_mali_runtime_acquire(err, sizeof(err));
    assert(rt != NULL && rt->ns != NULL && rt->mali_dso != NULL);
    assert(dijun_bionic_ns_dlsym_raw(rt->ns, rt->mali_dso, "vendor_mali_marker") != NULL);
    assert(dijun_bionic_ns_dlsym_raw(rt->ns, rt->mali_dso, "dirty_mali_marker") == NULL);
    dijun_mali_runtime_release();

    /* Case 2: Explicit DIJUN_MALI_ALLOW_HOTBIND=1 + X_OK==0 passes, BUT mmap(PROT_READ|PROT_EXEC)
     * fails EACCES under Enforcing=1 -> 100% automatic retry loads /vendor/lib64/mali_hybris/os4_lib64/! */
    dijun_bionic_set_noexec_prefix_for_test(root); /* wait: apply only to dirty prefix! */
    char dirty_prefix[512];
    snprintf(dirty_prefix, sizeof(dirty_prefix), "%s/dirty_data_", root);
    dijun_bionic_set_noexec_prefix_for_test(dirty_prefix);
    setenv("DIJUN_MALI_ALLOW_HOTBIND", "1", 1);

    char probe_mali[512] = {0};
    assert(strcmp(dijun_mali_resolve_so_path(probe_mali, sizeof(probe_mali)), d_mali) == 0);

    rt = dijun_mali_runtime_acquire(err, sizeof(err));
    assert(rt != NULL && rt->ns != NULL && rt->mali_dso != NULL);
    assert(dijun_bionic_ns_dlsym_raw(rt->ns, rt->mali_dso, "vendor_mali_marker") != NULL);
    assert(dijun_bionic_ns_dlsym_raw(rt->ns, rt->mali_dso, "dirty_mali_marker") == NULL);
    dijun_mali_runtime_release();

    dijun_bionic_set_noexec_prefix_for_test(NULL);
    unsetenv("DIJUN_MALI_ALLOW_HOTBIND");
    unsetenv("DIJUN_MALI_SO_STAGED_PATH");
    unsetenv("DIJUN_MALI_HYBRIS_DIR");
    unsetenv("DIJUN_MALI_OS4_DIR");
    unsetenv("DIJUN_MALI_VENDOR_DIR");

    unlink(d_z); unlink(d_cpp); unlink(d_shim); unlink(d_mali);
    unlink(v_z); unlink(v_cpp); unlink(v_shim); unlink(v_mali);
    rmdir(dirty_hyb); rmdir(dirty_os4);
    rmdir(clean_os4); rmdir(clean_hyb); rmdir(clean_vroot);
    rmdir(root);

    assert(count_open_fds_w48() == fd_start);
    printf("[OK] test_w49f_bug_gfx_00_vendor_primary_and_mmap_fallback (/vendor primary + X_OK gate + PROT_EXEC EACCES 100%% vendor retry, fd_delta=0)\n");
}

static int32_t g_w49g_last_vk_fmt = -1;
static uint32_t g_w49g_last_img_usage = 0U;
static uint32_t g_w49g_last_sc_usage = 999U;
static int g_w49g_usage2_calls = 0;

/* Exact 6-argument Android ABI mirror of OS4 libGLES_mali.so::vkGetSwapchainGrallocUsage2ANDROID (@ 0xf4a4c4):
 * unconditionally dereferences BOTH x4 (grallocConsumerUsage) and x5 (grallocProducerUsage) @ +36! */
static int32_t mock_w49g_mali_get_swapchain_usage2_android(
    void *dev, int32_t format, uint32_t imageUsage, uint32_t swapchainImageUsage,
    uint64_t *grallocConsumerUsage, uint64_t *grallocProducerUsage) {
    assert(dev != NULL);
    assert(grallocConsumerUsage != NULL);
    assert(grallocProducerUsage != NULL);
    g_w49g_last_vk_fmt = format;
    g_w49g_last_img_usage = imageUsage;
    g_w49g_last_sc_usage = swapchainImageUsage;
    g_w49g_usage2_calls++;
    /* Unconditional writes mirroring `str xzr, [x4]; ... str x8, [x5]` in libGLES_mali.so */
    *grallocConsumerUsage = BIONIC_AHB_USAGE_GPU_SAMPLED | BIONIC_AHB_USAGE_COMPOSER_OVERLAY;
    *grallocProducerUsage = BIONIC_AHB_USAGE_GPU_FRAMEBUFFER;
    return 0; /* VK_SUCCESS */
}

static test_vk_pfn_t mock_w49g_vk_gdpa(void *dev, const char *name) {
    if (!name) return NULL;
    if (strcmp(name, "vkGetSwapchainGrallocUsage2ANDROID") == 0) {
        return (test_vk_pfn_t)mock_w49g_mali_get_swapchain_usage2_android;
    }
    return mock_w48_vk_gdpa(dev, name);
}

static void test_w49g_t2_vk_swapchain_usage2_6arg_abi(void) {
    const int fd_start = count_open_fds_w48();
    dijun_vk_test_bind_mock_backend(mock_vk_create_dev, mock_w49g_vk_gdpa);

    typedef int32_t (*pfn_cdev_t)(void *, const void *, const void *, void **);
    typedef test_vk_pfn_t (*pfn_gdpa_t)(void *, const char *);
    typedef void (*pfn_ddev_t)(void *, const void *);
    typedef int32_t (*pfn_su_ohos_t)(void *, int32_t, uint32_t, uint64_t *);
    typedef int32_t (*pfn_su2_and_t)(void *, int32_t, uint32_t, uint32_t, uint64_t *, uint64_t *);
    typedef int32_t (*pfn_su1_and_t)(void *, int32_t, uint32_t, int *);

    pfn_cdev_t fn_cdev = (pfn_cdev_t)vk_icdGetInstanceProcAddr(NULL, "vkCreateDevice");
    pfn_gdpa_t fn_gdpa = (pfn_gdpa_t)vk_icdGetInstanceProcAddr(NULL, "vkGetDeviceProcAddr");
    assert(fn_cdev != NULL && fn_gdpa != NULL);

    struct {
        int32_t sType; uint32_t pad0; const void *pNext; uint32_t flags;
        uint32_t qcnt; const void *pq; uint32_t lcnt; const char *const *pl;
        uint32_t ecnt; const char *const *pe; const void *pf;
    } dci = { 3, 0, NULL, 0, 0, NULL, 0, NULL, 0, NULL, NULL };
    void *dev = NULL;
    assert(fn_cdev((void *)0x1, &dci, NULL, &dev) == 0 && dev != NULL);

    /* 1. Exact totemweather crash reproducer: VK_FORMAT_A2B10G10R10_UNORM_PACK32 (0x40 = 64),
     *    imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT (0x10) via OHOS & OpenHarmony aliases */
    pfn_su_ohos_t fn_su_ohos = (pfn_su_ohos_t)fn_gdpa(dev, "vkGetSwapchainGrallocUsageOHOS");
    pfn_su_ohos_t fn_su_openhm = (pfn_su_ohos_t)fn_gdpa(dev, "vkGetSwapchainGrallocUsageOpenHarmony");
    pfn_su2_and_t fn_su2_and = (pfn_su2_and_t)fn_gdpa(dev, "vkGetSwapchainGrallocUsage2ANDROID");
    pfn_su1_and_t fn_su1_and = (pfn_su1_and_t)fn_gdpa(dev, "vkGetSwapchainGrallocUsageANDROID");
    assert(fn_su_ohos != NULL && fn_su_openhm == fn_su_ohos);
    assert(fn_su2_and != NULL && fn_su1_and != NULL);
    assert(vk_icdGetInstanceProcAddr(NULL, "vkGetSwapchainGrallocUsageOpenHarmony") == (test_vk_pfn_t)fn_su_ohos);
    assert(vk_icdGetInstanceProcAddr(NULL, "vkGetSwapchainGrallocUsage2ANDROID") == (test_vk_pfn_t)fn_su2_and);

    g_w49g_usage2_calls = 0;
    uint64_t oh_usage = 0ULL;
    assert(fn_su_ohos(dev, 64, 0x10U, &oh_usage) == 0);
    assert(g_w49g_usage2_calls == 1 && g_w49g_last_vk_fmt == 64 &&
           g_w49g_last_img_usage == 0x10U && g_w49g_last_sc_usage == 0U);
    /* Must combine consumer (GPU_SAMPLED -> HW_TEXTURE) | producer (GPU_FRAMEBUFFER -> HW_RENDER)! */
    assert((oh_usage & DIJUN_HBM_USE_HW_TEXTURE) != 0ULL);
    assert((oh_usage & DIJUN_HBM_USE_HW_RENDER) != 0ULL);

    uint64_t oh_usage2 = 0ULL;
    assert(fn_su_openhm(dev, 44 /* B8G8R8A8_UNORM */, 0x11U, &oh_usage2) == 0);
    assert(oh_usage2 == oh_usage && g_w49g_usage2_calls == 2);

    /* 2. Direct 6-arg vkGetSwapchainGrallocUsage2ANDROID wrapper with non-null AND null output pointers */
    uint64_t out_c = 0ULL, out_p = 0ULL;
    assert(fn_su2_and(dev, 64, 0x10U, 1U, &out_c, &out_p) == 0);
    assert(out_c != 0ULL && out_p == BIONIC_AHB_USAGE_GPU_FRAMEBUFFER && g_w49g_last_sc_usage == 1U);
    assert(fn_su2_and(dev, 64, 0x10U, 0U, &out_c, NULL) == 0);
    assert(fn_su2_and(dev, 64, 0x10U, 0U, NULL, &out_p) == 0);
    assert(fn_su2_and(dev, 64, 0x10U, 0U, NULL, NULL) == 0);

    /* 3. Legacy 4-arg vkGetSwapchainGrallocUsageANDROID synthesized safely from 6-arg backend */
    int u32_out = 0;
    assert(fn_su1_and(dev, 64, 0x10U, &u32_out) == 0 && u32_out != 0);
    assert(fn_su1_and(dev, 64, 0x10U, NULL) == 0);
    assert(fn_su_ohos(dev, 64, 0x10U, NULL) != 0); /* Null ohos_usage rejected cleanly */

    ((pfn_ddev_t)fn_gdpa(dev, "vkDestroyDevice"))(dev, NULL);
    dijun_vk_test_bind_mock_backend(NULL, NULL);
    assert(count_open_fds_w48() == fd_start);
    printf("[OK] test_w49g_t2_vk_swapchain_usage2_6arg_abi (totemweather 6-arg x4+x5 ABI + OpenHarmony alias + NULL guards, fd_delta=0)\n");
}

static void write_test_dmta_v4_tail_page(int fd, size_t total_size, uint32_t seq,
                                         int with_slice_h, uint32_t slice_h) {
    assert(fd >= 0 && total_size >= 8192U && (total_size & 4095U) == 0U);
    void *mp = mmap(NULL, 4096U, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
                    (off_t)(total_size - 4096U));
    assert(mp != MAP_FAILED);
    memset(mp, 0, 4096U);
    uint32_t *u32 = (uint32_t *)mp;
    uint8_t *arena = (uint8_t *)mp + (32U + 32U * 12U);
    u32[0] = 0x444D5441U; /* 'DMTA' */
    u32[1] = 4U;          /* version 4 */
    u32[2] = 0U;          /* writeLock */
    u32[3] = seq;         /* seqlock (even = consistent, odd = write in progress) */
    if (with_slice_h) {
        u32[4] = 1U;      /* count */
        u32[5] = 4U;      /* arenaUsed */
        uint32_t *ent = u32 + 8U;
        ent[0] = 0x444A5348U;          /* DMTA_KEY_DIJUN_SLICE_H */
        ent[1] = (4U << 16U) | 0U;     /* length=4, offset=0 */
        ent[2] = 1U;                   /* flags=ACTIVE */
        arena[0] = (uint8_t)(slice_h & 0xFFU);
        arena[1] = (uint8_t)((slice_h >> 8U) & 0xFFU);
        arena[2] = (uint8_t)((slice_h >> 16U) & 0xFFU);
        arena[3] = (uint8_t)((slice_h >> 24U) & 0xFFU);
    } else {
        u32[4] = 0U;
        u32[5] = 0U;
    }
    assert(munmap(mp, 4096U) == 0);
}

static void test_mod03_r3p5_dmta_tail_ipc_stripped_slice_h(void) {
    const int fd_start = count_open_fds_w48();
    void (*ahb_rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_release");
    const bionic_native_handle_t *(*ahb_nh)(const bionic_AHardwareBuffer_t *) =
        (const bionic_native_handle_t *(*)(const bionic_AHardwareBuffer_t *))
        dijun_ohos_wsi_lookup_symbol("AHardwareBuffer_getNativeHandle");
    assert(ahb_rel != NULL && ahb_nh != NULL);

    /* Case 1: IPC-stripped reserveInts=0 + USE_VIDEO_DECODER ALIGN64 backing + 4KB 'DMTA' v4 tail
     * on 1280x720, 1280x544, 1920x808 NV12 and 1280x720 P010 MUST stay compact (720/544/808),
     * NEVER misfiring into cands[1]=ALIGN64 (768/576/832)! */
    const struct {
        const char *name;
        int32_t fmt;
        int32_t width;
        int32_t height;
        int32_t stride;
        uint32_t aligned64_h;
    } rp4_cases[] = {
        { "rp4a_1280x720_nv12", DIJUN_OHOS_FMT_YCBCR_420_SP, 1280, 720, 1280, 768U },
        { "rp4b_1280x544_nv12", DIJUN_OHOS_FMT_YCBCR_420_SP, 1280, 544, 1280, 576U },
        { "rp4c_1920x808_nv12", DIJUN_OHOS_FMT_YCBCR_420_SP, 1920, 808, 1920, 832U },
        { "rp4d_1280x720_p010", DIJUN_OHOS_FMT_YCBCR_P010,   1280, 720, 2560, 768U },
    };
    for (size_t i = 0; i < sizeof(rp4_cases) / sizeof(rp4_cases[0]); ++i) {
        size_t backing = (size_t)rp4_cases[i].stride * (size_t)rp4_cases[i].aligned64_h * 3U / 2U;
        size_t total_sz = ((backing + 4095U) & ~4095U) + 4096U;
        int fd = memfd_create(rp4_cases[i].name, MFD_CLOEXEC);
        assert(fd >= 0 && ftruncate(fd, (off_t)total_sz) == 0);
        write_test_dmta_v4_tail_page(fd, total_sz, 0U, 0, 0U);

        dijun_ohos_buffer_handle_t bh;
        memset(&bh, 0, sizeof(bh));
        bh.fd = fd;
        bh.width = rp4_cases[i].width;
        bh.height = rp4_cases[i].height;
        bh.stride = rp4_cases[i].stride;
        bh.size = (int32_t)total_sz;
        bh.format = rp4_cases[i].fmt;
        bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_VIDEO_DECODER;
        bh.reserveFds = 0U;
        bh.reserveInts = 0U; /* Stripped by OHOS Surface/BufferQueue Binder IPC */

        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(NULL, &bh);
        assert(ahb != NULL);
        dijun_shim_buffer_meta_t meta;
        memset(&meta, 0, sizeof(meta));
        assert(dijun_ohos_query_handle_meta(ahb_nh(ahb), &meta) == 0);
        assert(meta.slice_height == (uint32_t)rp4_cases[i].height);
        assert(meta.slice_height != rp4_cases[i].aligned64_h);
        assert(meta.plane_offsets[0] == 0ULL);
        assert(meta.plane_offsets[1] == (uint64_t)rp4_cases[i].stride * (uint64_t)rp4_cases[i].height);
        ahb_rel(ahb);
        close(fd);
    }

    /* Case 2a: DMTA_KEY_DIJUN_SLICE_H=1088 on 1920x1080 NV12 with sufficient backing (3,137,536 B)
     * takes effect even with reserveInts=0, staying strictly before 4KB DMTA tail page */
    {
        const size_t total_sz = 3137536U; /* align4k(1920*1088*3/2) + 4096 */
        int fd = memfd_create("r3p5_dmta_sh1088_ok", MFD_CLOEXEC);
        assert(fd >= 0 && ftruncate(fd, (off_t)total_sz) == 0);
        write_test_dmta_v4_tail_page(fd, total_sz, 2U, 1, 1088U);

        dijun_ohos_buffer_handle_t bh;
        memset(&bh, 0, sizeof(bh));
        bh.fd = fd;
        bh.width = 1920;
        bh.height = 1080;
        bh.stride = 1920;
        bh.size = (int32_t)total_sz;
        bh.format = DIJUN_OHOS_FMT_YCBCR_420_SP;
        bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_VIDEO_DECODER;

        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(NULL, &bh);
        assert(ahb != NULL);
        dijun_shim_buffer_meta_t meta;
        memset(&meta, 0, sizeof(meta));
        assert(dijun_ohos_query_handle_meta(ahb_nh(ahb), &meta) == 0);
        assert(meta.slice_height == 1088U);
        assert(meta.plane_offsets[1] == 1920ULL * 1088ULL);
        assert(meta.plane_offsets[1] + meta.plane_sizes[1] <= meta.allocation_size - 4096ULL);
        ahb_rel(ahb);
        close(fd);
    }

    /* Case 2b: Tight 1920x1080 NV12 + 4KB DMTA (3,117,056 B): DMTA_KEY_DIJUN_SLICE_H=1088
     * MUST safely clamp to 1080 so UV plane never crosses into the 4KB DMTA page */
    {
        const size_t total_sz = 3117056U; /* align4k(1920*1080*3/2) + 4096 */
        int fd = memfd_create("r3p5_dmta_sh1088_clamp", MFD_CLOEXEC);
        assert(fd >= 0 && ftruncate(fd, (off_t)total_sz) == 0);
        write_test_dmta_v4_tail_page(fd, total_sz, 2U, 1, 1088U);

        dijun_ohos_buffer_handle_t bh;
        memset(&bh, 0, sizeof(bh));
        bh.fd = fd;
        bh.width = 1920;
        bh.height = 1080;
        bh.stride = 1920;
        bh.size = (int32_t)total_sz;
        bh.format = DIJUN_OHOS_FMT_YCBCR_420_SP;
        bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;

        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(NULL, &bh);
        assert(ahb != NULL);
        dijun_shim_buffer_meta_t meta;
        memset(&meta, 0, sizeof(meta));
        assert(dijun_ohos_query_handle_meta(ahb_nh(ahb), &meta) == 0);
        assert(meta.slice_height == 1080U);
        assert(meta.plane_offsets[1] == 1920ULL * 1080ULL);
        ahb_rel(ahb);
        close(fd);
    }

    /* Case 2c: Seqlock odd-seq guard (concurrent writer) still identifies 'DMTA' v4 origin and
     * falls back to compact height=1080 without reading torn DJSH or falling into heuristic */
    {
        const size_t total_sz = 3137536U;
        int fd = memfd_create("r3p5_dmta_odd_seq", MFD_CLOEXEC);
        assert(fd >= 0 && ftruncate(fd, (off_t)total_sz) == 0);
        write_test_dmta_v4_tail_page(fd, total_sz, 3U, 1, 1088U);

        dijun_ohos_buffer_handle_t bh;
        memset(&bh, 0, sizeof(bh));
        bh.fd = fd;
        bh.width = 1920;
        bh.height = 1080;
        bh.stride = 1920;
        bh.size = (int32_t)total_sz;
        bh.format = DIJUN_OHOS_FMT_YCBCR_420_SP;
        bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;

        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(NULL, &bh);
        assert(ahb != NULL);
        dijun_shim_buffer_meta_t meta;
        memset(&meta, 0, sizeof(meta));
        assert(dijun_ohos_query_handle_meta(ahb_nh(ahb), &meta) == 0);
        assert(meta.slice_height == 1080U);
        assert(meta.plane_offsets[1] == 1920ULL * 1080ULL);
        ahb_rel(ahb);
        close(fd);
    }

    /* Case 2d: Priority 1 (reserve[base+4]) takes precedence over Priority 2 (DMTA DJSH) */
    {
        const size_t total_sz = 3276800U;
        int fd = memfd_create("r3p5_prio1_over_prio2", MFD_CLOEXEC);
        assert(fd >= 0 && ftruncate(fd, (off_t)total_sz) == 0);
        write_test_dmta_v4_tail_page(fd, total_sz, 2U, 1, 1096U);

        union {
            uint8_t raw[sizeof(dijun_ohos_buffer_handle_t) + 5 * sizeof(int32_t)];
            dijun_ohos_buffer_handle_t bh;
        } ubh;
        memset(&ubh, 0, sizeof(ubh));
        ubh.bh.fd = fd;
        ubh.bh.width = 1920;
        ubh.bh.height = 1080;
        ubh.bh.stride = 1920;
        ubh.bh.size = (int32_t)total_sz;
        ubh.bh.format = DIJUN_OHOS_FMT_YCBCR_420_SP;
        ubh.bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;
        ubh.bh.reserveInts = 5U;
        ubh.bh.reserve[0] = DIJUN_BH_RESERVE_MOD_MAGIC_ALT;
        ubh.bh.reserve[4] = 1088;

        bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(NULL, &ubh.bh);
        assert(ahb != NULL);
        dijun_shim_buffer_meta_t meta;
        memset(&meta, 0, sizeof(meta));
        assert(dijun_ohos_query_handle_meta(ahb_nh(ahb), &meta) == 0);
        assert(meta.slice_height == 1088U);
        ahb_rel(ahb);
        close(fd);
    }

    /* Case 3: External buffer with NO 'DJMD' tag and NO 'DMTA' tail page preserves legacy
     * ALIGN16/ALIGN64 coded-height heuristic with zero regressions */
    {
        /* 3a: 1280x720 external 64-row coded buffer without DMTA tail -> 768 */
        const size_t ext_720_sz = (1280U * 768U * 3U / 2U) + 4096U;
        int fd720 = memfd_create("r3p5_ext_720_no_dmta", MFD_CLOEXEC);
        assert(fd720 >= 0 && ftruncate(fd720, (off_t)ext_720_sz) == 0);

        dijun_ohos_buffer_handle_t bh;
        memset(&bh, 0, sizeof(bh));
        bh.fd = fd720;
        bh.width = 1280;
        bh.height = 720;
        bh.stride = 1280;
        bh.size = (int32_t)ext_720_sz;
        bh.format = DIJUN_OHOS_FMT_YCBCR_420_SP;
        bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;

        bionic_AHardwareBuffer_t *ahb720 = dijun_ohos_wrap_native_buffer(NULL, &bh);
        assert(ahb720 != NULL);
        dijun_shim_buffer_meta_t meta;
        memset(&meta, 0, sizeof(meta));
        assert(dijun_ohos_query_handle_meta(ahb_nh(ahb720), &meta) == 0);
        assert(meta.slice_height == 768U);
        assert(meta.plane_offsets[1] == 1280ULL * 768ULL);
        ahb_rel(ahb720);
        close(fd720);

        /* 3b: 1920x1080 external 16-row coded buffer without DMTA tail -> 1088 */
        const size_t ext_1080_sz = 3137536U;
        int fd1080 = memfd_create("r3p5_ext_1080_no_dmta", MFD_CLOEXEC);
        assert(fd1080 >= 0 && ftruncate(fd1080, (off_t)ext_1080_sz) == 0);

        memset(&bh, 0, sizeof(bh));
        bh.fd = fd1080;
        bh.width = 1920;
        bh.height = 1080;
        bh.stride = 1920;
        bh.size = (int32_t)ext_1080_sz;
        bh.format = DIJUN_OHOS_FMT_YCBCR_420_SP;
        bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE;

        bionic_AHardwareBuffer_t *ahb1080 = dijun_ohos_wrap_native_buffer(NULL, &bh);
        assert(ahb1080 != NULL);
        memset(&meta, 0, sizeof(meta));
        assert(dijun_ohos_query_handle_meta(ahb_nh(ahb1080), &meta) == 0);
        assert(meta.slice_height == 1088U);
        assert(meta.plane_offsets[1] == 1920ULL * 1088ULL);
        ahb_rel(ahb1080);
        close(fd1080);
    }

    assert(count_open_fds_w48() == fd_start);
    printf("[OK] test_mod03_r3p5_dmta_tail_ipc_stripped_slice_h (720/544/808p IPC-stripped compact + DMTA DJSH 1088/clamp/seqlock + external fallback, fd_delta=0)\n");
}

static void *mod04_afbc_prop_reader_thread(void *arg) {
    const char *expect = (const char *)arg;
    for (int i = 0; i < 64; ++i) {
        char buf[92];
        memset(buf, 0, sizeof(buf));
        int len = dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", buf);
        assert(len == 1 && strcmp(buf, expect) == 0);
    }
    return NULL;
}

static void test_mod04_afbc_scramble_vendor_default_fallback(void) {
    const int fd_start = count_open_fds_w48();
    const char *tdir = getenv("TMPDIR");
    if (!tdir || !tdir[0]) tdir = "/tmp";

    char def_path[256];
    char pri_path[256];
    char miss_path[256];
    snprintf(def_path, sizeof(def_path), "%s/dijun_afbc_def_XXXXXX", tdir);
    snprintf(pri_path, sizeof(pri_path), "%s/dijun_afbc_pri_XXXXXX", tdir);
    snprintf(miss_path, sizeof(miss_path), "%s/dijun_afbc_missing_%d.conf", tdir, (int)getpid());
    unlink(miss_path);

    int dfd = mkstemp(def_path);
    int pfd = mkstemp(pri_path);
    assert(dfd >= 0 && pfd >= 0);

    const char *def_off = "enable=1\nscramble=0\nvpu_afbc=0\n";
    assert(write(dfd, def_off, strlen(def_off)) == (ssize_t)strlen(def_off));
    close(dfd);

    const char *pri_on = "enable=1\nscramble=1\n";
    assert(write(pfd, pri_on, strlen(pri_on)) == (ssize_t)strlen(pri_on));
    close(pfd);

    char sbuf[92];
    unsetenv("DIJUN_PROP_VENDOR_XRING_GRALLOC_AFBC_SCRAMBLE");
    unsetenv("DIJUN_DPU_AFBC_CONF_PATH");
    setenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH", def_path, 1);

    /* 1. /data unreachable + env primary unset -> falls back to .default scramble=0 */
    memset(sbuf, 0, sizeof(sbuf));
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", sbuf) == 1 &&
           strcmp(sbuf, "0") == 0);

    /* 2. .default updated to scramble=1 -> returns "1" */
    dfd = open(def_path, O_WRONLY | O_TRUNC);
    assert(dfd >= 0);
    const char *def_on = "# comment header\nenable=1\nscramble=1\nvpu_afbc=1\n";
    assert(write(dfd, def_on, strlen(def_on)) == (ssize_t)strlen(def_on));
    close(dfd);
    memset(sbuf, 0, sizeof(sbuf));
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", sbuf) == 1 &&
           strcmp(sbuf, "1") == 0);

    /* 3. >280B comment header before scramble=0 in .default (regression vs old 255B read cap) */
    dfd = open(def_path, O_WRONLY | O_TRUNC);
    assert(dfd >= 0);
    char long_hdr[360];
    memset(long_hdr, '#', 300);
    long_hdr[300] = '\n';
    const char *tail = "enable=1\nscramble=1\nscramble=0\n";
    memcpy(long_hdr + 301, tail, strlen(tail));
    size_t long_len = 301U + strlen(tail);
    assert(write(dfd, long_hdr, long_len) == (ssize_t)long_len);
    close(dfd);
    setenv("DIJUN_DPU_AFBC_CONF_PATH", miss_path, 1);
    memset(sbuf, 0, sizeof(sbuf));
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", sbuf) == 1 &&
           strcmp(sbuf, "0") == 0);

    /* 4. Primary readable overrides .default (primary scramble=1 wins over .default scramble=0) */
    setenv("DIJUN_DPU_AFBC_CONF_PATH", pri_path, 1);
    memset(sbuf, 0, sizeof(sbuf));
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", sbuf) == 1 &&
           strcmp(sbuf, "1") == 0);

    /* 5. Primary readable WITHOUT scramble= stops fallback and defaults to "1" (parity with buffer_vdi) */
    pfd = open(pri_path, O_WRONLY | O_TRUNC);
    assert(pfd >= 0);
    const char *pri_noscr = "enable=1\nvpu_afbc=0\n";
    assert(write(pfd, pri_noscr, strlen(pri_noscr)) == (ssize_t)strlen(pri_noscr));
    close(pfd);
    memset(sbuf, 0, sizeof(sbuf));
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", sbuf) == 1 &&
           strcmp(sbuf, "1") == 0);

    /* 6. All 4 paths missing -> hardcoded default "1" */
    setenv("DIJUN_DPU_AFBC_CONF_PATH", miss_path, 1);
    setenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH", miss_path, 1);
    memset(sbuf, 0, sizeof(sbuf));
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", sbuf) == 1 &&
           strcmp(sbuf, "1") == 0);

    /* 7. >700B comment header + CRLF + leading whitespace + commented scramble=1 -> "0" (1024B parity with buffer_vdi) */
    dfd = open(def_path, O_WRONLY | O_TRUNC);
    assert(dfd >= 0);
    char big_hdr[800];
    memset(big_hdr, '#', 700);
    const char *big_tail = "\r\n  # scramble=1\r\n\tenable=1\r\n  scramble=1\r\n\tscramble=0\r\n";
    memcpy(big_hdr + 700, big_tail, strlen(big_tail));
    size_t big_len = 700U + strlen(big_tail);
    assert(write(dfd, big_hdr, big_len) == (ssize_t)big_len);
    close(dfd);
    setenv("DIJUN_DPU_AFBC_CONF_PATH", "", 1); /* empty string ignored */
    setenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH", def_path, 1);
    memset(sbuf, 0, sizeof(sbuf));
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", sbuf) == 1 &&
           strcmp(sbuf, "0") == 0);

    /* 8. 4-thread concurrent TSan read of .default fallback scramble=0 */
    pthread_t th[4];
    for (int i = 0; i < 4; ++i) {
        assert(pthread_create(&th[i], NULL, mod04_afbc_prop_reader_thread, (void *)"0") == 0);
    }
    for (int i = 0; i < 4; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
    }

    /* 9. Empty 0-byte primary file stops fallback and returns "1" (parity with buffer_vdi); directory EISDIR returns "1" */
    pfd = open(pri_path, O_WRONLY | O_TRUNC);
    assert(pfd >= 0);
    close(pfd);
    setenv("DIJUN_DPU_AFBC_CONF_PATH", pri_path, 1);
    memset(sbuf, 0, sizeof(sbuf));
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", sbuf) == 1 &&
           strcmp(sbuf, "1") == 0);

    setenv("DIJUN_DPU_AFBC_CONF_PATH", tdir, 1);
    memset(sbuf, 0, sizeof(sbuf));
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", sbuf) == 1 &&
           strcmp(sbuf, "1") == 0);

    /* 10. Empty DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH safely falls back to default constant path */
    setenv("DIJUN_DPU_AFBC_CONF_PATH", miss_path, 1);
    setenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH", "", 1);
    memset(sbuf, 0, sizeof(sbuf));
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", sbuf) == 1 &&
           strcmp(sbuf, "1") == 0);

    unsetenv("DIJUN_DPU_AFBC_CONF_PATH");
    unsetenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH");
    unlink(def_path);
    unlink(pri_path);
    assert(count_open_fds_w48() == fd_start);
    printf("[OK] test_mod04_afbc_scramble_vendor_default_fallback (C7 .default 0/1 + >700B CRLF + 4T TSan + empty/EISDIR + primary precedence + default=1, fd_delta=0)\n");
}

static test_vk_pfn_t mock_u2_openharmony_only_gdpa(void *dev, const char *name) {
    (void)dev;
    if (name && strcmp(name, "vkGetSwapchainGrallocUsageOpenHarmony") == 0) {
        return (test_vk_pfn_t)mock_w48_panvk_vk_swap_usage;
    }
    return NULL;
}

static test_vk_pfn_t mock_u2_openharmony_only_gipa(void *inst, const char *name) {
    (void)inst;
    if (!name) return NULL;
    if (strcmp(name, "vkCreateSurfaceOpenHarmony") == 0) return (test_vk_pfn_t)mock_w48_panvk_vk_create_surf;
    if (strcmp(name, "vkGetDeviceProcAddr") == 0) return (test_vk_pfn_t)mock_u2_openharmony_only_gdpa;
    if (strcmp(name, "vkGetSwapchainGrallocUsageOpenHarmony") == 0) return (test_vk_pfn_t)mock_w48_panvk_vk_swap_usage;
    return NULL;
}

static void *u2_afbc_vk_usage_reader_thread(void *arg) {
    typedef int32_t (*pfn_vk_su_ohos_t)(void *, int32_t, uint32_t, uint64_t *);
    pfn_vk_su_ohos_t fn = (pfn_vk_su_ohos_t)arg;
    for (int i = 0; i < 64; ++i) {
        uint64_t u = 0ULL;
        assert(fn((void *)2, 37, 0x10U, &u) == 0);
        assert(u == (DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_COMPOSER));
        assert((u & DIJUN_HBM_USE_CPU_READ) == 0ULL);
    }
    return NULL;
}

static void test_u2_panvk_allow_afbc_and_vk_fallback_path(void) {
    const int fd_start = count_open_fds_w48();
    int dummy_ohnw = 0x2468ACE0;
    const uint64_t base_usage = DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_COMPOSER;

    typedef void *(*pfn_egl_plat_ws_ext)(void *, void *, void *, const int32_t *);
    typedef int32_t (*pfn_vk_cs_ohos)(void *, const void *, const void *, uint64_t *);
    typedef test_vk_pfn_t (*pfn_vk_gdpa_t)(void *, const char *);
    typedef int32_t (*pfn_vk_su_ohos)(void *, int32_t, uint32_t, uint64_t *);

    dijun_egl_test_bind_panvk_mock(1, mock_w48_panvk_nw_opt,
                                   mock_w48_panvk_egl_create_win,
                                   mock_w48_panvk_egl_create_plat_win,
                                   mock_w48_panvk_egl_gpa);
    dijun_vk_test_bind_panvk_fallback(mock_w48_panvk_vk_gipa, mock_w48_panvk_nw_opt);

    pfn_egl_plat_ws_ext dyn_pws = (pfn_egl_plat_ws_ext)(void *)eglGetProcAddress("eglCreatePlatformWindowSurfaceEXT");
    pfn_vk_cs_ohos fn_cs = (pfn_vk_cs_ohos)vk_icdGetInstanceProcAddr((void *)1, "vkCreateSurfaceOHOS");
    pfn_vk_cs_ohos fn_cs_open = (pfn_vk_cs_ohos)vk_icdGetInstanceProcAddr((void *)1, "vkCreateSurfaceOpenHarmony");
    pfn_vk_gdpa_t fb_gdpa = (pfn_vk_gdpa_t)vk_icdGetInstanceProcAddr((void *)1, "vkGetDeviceProcAddr");
    pfn_vk_su_ohos fb_gipa_su = (pfn_vk_su_ohos)vk_icdGetInstanceProcAddr((void *)1, "vkGetSwapchainGrallocUsageOHOS");
    assert(dyn_pws != NULL && (void *)dyn_pws != (void *)eglCreatePlatformWindowSurface &&
           (void *)eglGetProcAddress("eglCreatePlatformWindowSurface") == (void *)eglCreatePlatformWindowSurface &&
           fn_cs != NULL && fn_cs_open == fn_cs && fb_gdpa != NULL && fb_gipa_su != NULL);
    pfn_vk_su_ohos fb_su_ohos = (pfn_vk_su_ohos)fb_gdpa((void *)2, "vkGetSwapchainGrallocUsageOHOS");
    pfn_vk_su_ohos fb_su_open = (pfn_vk_su_ohos)fb_gdpa((void *)2, "vkGetSwapchainGrallocUsageOpenHarmony");
    assert(fb_su_ohos != NULL && fb_su_open != NULL && fb_gipa_su == fb_su_ohos);

    struct {
        int32_t sType; uint32_t pad0; const void *pNext; uint32_t flags; uint32_t pad1; void *window;
    } sci = { 1000685000, 0, NULL, 0, 0, &dummy_ohnw };

    /* 1. Default (unset) & every non-"1" value MUST keep W48-P1 LINEAR gate 100% active */
    const char *closed_vals[] = { NULL, "", "0", "false", "true", "2", "10", " 1", "1 " };
    for (size_t i = 0; i < sizeof(closed_vals) / sizeof(closed_vals[0]); ++i) {
        if (closed_vals[i] == NULL) {
            unsetenv(DIJUN_PANVK_ALLOW_AFBC_ENV);
        } else {
            setenv(DIJUN_PANVK_ALLOW_AFBC_ENV, closed_vals[i], 1);
        }
        assert(dijun_panvk_allow_afbc_enabled() == 0);

        g_w48_panvk_nw_usage = base_usage;
        g_w48_panvk_set_usage_calls = 0;
        g_w48_panvk_saw_cpu_read_on_create = 0;
        assert(eglCreateWindowSurface((void *)1, (void *)2, &dummy_ohnw, NULL) == (void *)(uintptr_t)0xCAFE0001ULL);
        assert(g_w48_panvk_set_usage_calls == 1 && g_w48_panvk_saw_cpu_read_on_create == 1);
        assert((g_w48_panvk_nw_usage & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);

        g_w48_panvk_nw_usage = DIJUN_HBM_USE_HW_RENDER;
        assert(dyn_pws((void *)1, (void *)2, &dummy_ohnw, NULL) == (void *)(uintptr_t)0xCAFE0002ULL);
        assert(g_w48_panvk_set_usage_calls == 2 && g_w48_panvk_saw_cpu_read_on_create == 2);
        assert((g_w48_panvk_nw_usage & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);

        g_w48_panvk_nw_usage = base_usage;
        uint64_t vk_surf = 0;
        assert(fn_cs((void *)1, &sci, NULL, &vk_surf) == 0 && vk_surf == 0x55AA01ULL);
        assert(g_w48_panvk_set_usage_calls == 3 && g_w48_panvk_saw_cpu_read_on_create == 3);
        assert((g_w48_panvk_nw_usage & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);

        uint64_t u1 = 0ULL, u2 = 0ULL;
        assert(fb_su_ohos((void *)2, 37, 0x10U, &u1) == 0 && (u1 & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);
        assert(fb_su_open((void *)2, 37, 0x10U, &u2) == 0 && (u2 & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);
    }

    /* 2. Explicit DIJUN_PANVK_ALLOW_AFBC=1 MUST skip injecting DIJUN_HBM_USE_CPU_READ in EGL & VK */
    setenv(DIJUN_PANVK_ALLOW_AFBC_ENV, "1", 1);
    assert(dijun_panvk_allow_afbc_enabled() == 1);

    g_w48_panvk_nw_usage = base_usage;
    g_w48_panvk_set_usage_calls = 0;
    g_w48_panvk_saw_cpu_read_on_create = 0;
    assert(eglCreateWindowSurface((void *)1, (void *)2, &dummy_ohnw, NULL) == (void *)(uintptr_t)0xCAFE0001ULL);
    assert(g_w48_panvk_set_usage_calls == 0 && g_w48_panvk_saw_cpu_read_on_create == 0);
    assert(g_w48_panvk_nw_usage == base_usage && (g_w48_panvk_nw_usage & DIJUN_HBM_USE_CPU_READ) == 0ULL);

    assert(dyn_pws((void *)1, (void *)2, &dummy_ohnw, NULL) == (void *)(uintptr_t)0xCAFE0002ULL);
    assert(g_w48_panvk_set_usage_calls == 0 && g_w48_panvk_saw_cpu_read_on_create == 0);
    assert(g_w48_panvk_nw_usage == base_usage);

    uint64_t vk_surf_afbc = 0;
    assert(fn_cs((void *)1, &sci, NULL, &vk_surf_afbc) == 0 && vk_surf_afbc == 0x55AA01ULL);
    assert(g_w48_panvk_set_usage_calls == 0 && g_w48_panvk_saw_cpu_read_on_create == 0);
    assert(g_w48_panvk_nw_usage == base_usage);

    uint64_t u_afbc1 = 0ULL, u_afbc2 = 0ULL;
    assert(fb_su_ohos((void *)2, 37, 0x10U, &u_afbc1) == 0 && u_afbc1 == base_usage);
    assert(fb_su_open((void *)2, 37, 0x10U, &u_afbc2) == 0 && u_afbc2 == base_usage);

    /* 3. 4-thread TSan concurrent read verification under DIJUN_PANVK_ALLOW_AFBC=1 */
    pthread_t th[4];
    for (int i = 0; i < 4; ++i) {
        assert(pthread_create(&th[i], NULL, u2_afbc_vk_usage_reader_thread, (void *)fb_su_ohos) == 0);
    }
    for (int i = 0; i < 4; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
    }

    /* 4. Unsetting env immediately restores LINEAR protection */
    unsetenv(DIJUN_PANVK_ALLOW_AFBC_ENV);
    assert(dijun_panvk_allow_afbc_enabled() == 0);
    uint64_t u_restored = 0ULL;
    assert(fb_su_ohos((void *)2, 37, 0x10U, &u_restored) == 0);
    assert((u_restored & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);

    /* 5. Symmetric fallback: OpenHarmony-only backend resolved via *OHOS queries (GIPA + GDPA) */
    dijun_vk_test_bind_panvk_fallback(mock_u2_openharmony_only_gipa, mock_w48_panvk_nw_opt);
    pfn_vk_cs_ohos oh_cs = (pfn_vk_cs_ohos)vk_icdGetInstanceProcAddr((void *)1, "vkCreateSurfaceOHOS");
    pfn_vk_gdpa_t oh_gdpa = (pfn_vk_gdpa_t)vk_icdGetInstanceProcAddr((void *)1, "vkGetDeviceProcAddr");
    pfn_vk_su_ohos oh_su_gipa = (pfn_vk_su_ohos)vk_icdGetInstanceProcAddr((void *)1, "vkGetSwapchainGrallocUsageOHOS");
    assert(oh_cs != NULL && oh_gdpa != NULL && oh_su_gipa != NULL);
    pfn_vk_su_ohos oh_su_gdpa = (pfn_vk_su_ohos)oh_gdpa((void *)2, "vkGetSwapchainGrallocUsageOHOS");
    assert(oh_su_gdpa == oh_su_gipa);

    g_w48_panvk_nw_usage = base_usage;
    g_w48_panvk_set_usage_calls = 0;
    uint64_t oh_surf = 0, oh_u = 0ULL;
    assert(oh_cs((void *)1, &sci, NULL, &oh_surf) == 0 && oh_surf == 0x55AA01ULL);
    assert((g_w48_panvk_nw_usage & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);
    assert(oh_su_gdpa((void *)2, 37, 0x10U, &oh_u) == 0 && (oh_u & DIJUN_HBM_USE_CPU_READ) == DIJUN_HBM_USE_CPU_READ);

    setenv(DIJUN_PANVK_ALLOW_AFBC_ENV, "1", 1);
    g_w48_panvk_nw_usage = base_usage;
    g_w48_panvk_set_usage_calls = 0;
    oh_u = 0ULL;
    assert(oh_cs((void *)1, &sci, NULL, &oh_surf) == 0 && g_w48_panvk_set_usage_calls == 0);
    assert(oh_su_gdpa((void *)2, 37, 0x10U, &oh_u) == 0 && oh_u == base_usage);
    unsetenv(DIJUN_PANVK_ALLOW_AFBC_ENV);

    dijun_egl_test_bind_panvk_mock(0, NULL, NULL, NULL, NULL);
    dijun_vk_test_bind_panvk_fallback(NULL, NULL);
    assert(count_open_fds_w48() == fd_start);
    printf("[OK] test_u2_panvk_allow_afbc_and_vk_fallback_path (default+8 non-1 LINEAR, ALLOW_AFBC=1 EGL+VK bypass, OpenHarmony symmetric fallback, 4T TSan, restore, fd_delta=0)\n");
}

int main(void) {
    test_tcb_and_trampolines();
    test_sem_16b_and_signals();
    test_sync_sig_props_mapper();
    test_wsi_ahb_and_aimapper();
    test_aimapper_yuv_afbc_and_metaballs_stride();
    test_vulkan_const_readonly_pnext();
    test_vulkan_multidev_and_submit2_concurrency();
    test_search_chain_gles_and_auto_fallback();
    test_router_sem_ledger_and_trace();
    test_loader_batch_cyclic_and_android_relr();
    test_unaligned_4b_pthread_handles();
    test_hotfix_r3_sysconf_pathconf_locale_cxa_tls();
    test_hotfix_r4_os4_egl_gralloc_props();
    test_p2c_dpu_d1p_afbc_whitelist_and_no_afbc_usage();
    test_p2c_wsi_abi_offsets_and_vk_bridge();
    test_p2c_hotfix_wsi_vtbl_shim_sret_and_trace();
    test_p2c_hotfix_r2_aimapper_v5_errors_and_stride();
    test_p2c_hotfix_r3_arm_plane_fds_and_datatype();
    test_p3a_grayscale_router_and_autofb();
    test_w47_rgb_afbc_plane_sizes_and_sample_inc();
    test_w47_vk_ycbcr_external_format_and_props72();
    test_w47_hf2_vk_abi72_wbuf_and_sem_import();
    test_w47_ohos_bh56_wire_abi_and_anw_perform();
    test_w47_img0156_afbc_compression_enum_and_planes();
    test_w48_p1_p3_p4_p6a_regressions();
    test_w49b_t1_formats_wsi_aimapper_vk();
    test_w49f_bug_gfx_00_vendor_primary_and_mmap_fallback();
    test_w49g_t2_vk_swapchain_usage2_6arg_abi();
    test_mod03_r3p5_dmta_tail_ipc_stripped_slice_h();
    test_mod04_afbc_scramble_vendor_default_fallback();
    test_u2_panvk_allow_afbc_and_vk_fallback_path();
    printf("TEST_HYBRIS_BRIDGE_SUITE=PASS\n");
    return 0;
}
