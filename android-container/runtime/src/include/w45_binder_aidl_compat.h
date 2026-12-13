/* SPDX-License-Identifier: Apache-2.0
 * w45_binder_aidl_compat.h - Unified libbinder_ndk + Host Unit-Test In-Memory
 * AParcel/AIBinder Layer for Container AIDL HAL Daemons (Composer3 V3,
 * Audio Core/Effect V2, HB-1 Software KeyMint V3 / SecureClock V1 / SharedSecret V1,
 * and Software Gatekeeper V1).
 */
#ifndef DIJUN_W45_BINDER_AIDL_COMPAT_H
#define DIJUN_W45_BINDER_AIDL_COMPAT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef __ANDROID__

#include <android/binder_ibinder.h>
#include <android/binder_parcel.h>
#include <android/binder_status.h>
#include <dlfcn.h>

#ifndef STATUS_OK
#define STATUS_OK ((binder_status_t)0)
#endif
#ifndef STATUS_BAD_VALUE
#define STATUS_BAD_VALUE ((binder_status_t)(-22))
#endif
#ifndef STATUS_UNKNOWN_TRANSACTION
#define STATUS_UNKNOWN_TRANSACTION ((binder_status_t)(-74))
#endif
#ifndef FIRST_CALL_TRANSACTION
#define FIRST_CALL_TRANSACTION ((transaction_code_t)0x00000001u)
#endif
#ifndef FLAG_ONEWAY
#define FLAG_ONEWAY ((binder_flags_t)0x01u)
#endif

typedef binder_status_t (*w45_pfn_add_service_t)(AIBinder *binder, const char *instance);
typedef void (*w45_pfn_mark_vintf_t)(AIBinder *binder);
typedef bool (*w45_pfn_set_max_threads_t)(uint32_t num);
typedef void (*w45_pfn_start_pool_t)(void);
typedef void (*w45_pfn_join_pool_t)(void);

static inline void *w45_binder_dlsym(const char *sym) {
    static void *s_handle = NULL;
    if (!s_handle) {
        s_handle = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    }
    if (s_handle) {
        void *p = dlsym(s_handle, sym);
        if (p) return p;
    }
    return dlsym(RTLD_DEFAULT, sym);
}

static inline void w45_binder_mark_vintf(AIBinder *binder) {
    if (!binder) return;
    w45_pfn_mark_vintf_t fn = (w45_pfn_mark_vintf_t)w45_binder_dlsym("AIBinder_markVintfStability");
    if (fn) fn(binder);
}

static inline binder_status_t w45_service_manager_add(AIBinder *binder, const char *instance) {
    if (!binder || !instance) return STATUS_BAD_VALUE;
    w45_binder_mark_vintf(binder);
    w45_pfn_add_service_t fn = (w45_pfn_add_service_t)w45_binder_dlsym("AServiceManager_addService");
    if (!fn) return -38;
    return fn(binder, instance);
}

static inline void w45_binder_start_pool(uint32_t max_threads) {
    w45_pfn_set_max_threads_t set_fn =
        (w45_pfn_set_max_threads_t)w45_binder_dlsym("ABinderProcess_setThreadPoolMaxThreadCount");
    w45_pfn_start_pool_t start_fn =
        (w45_pfn_start_pool_t)w45_binder_dlsym("ABinderProcess_startThreadPool");
    if (set_fn) (void)set_fn(max_threads);
    if (start_fn) start_fn();
}

static inline void w45_binder_join_pool(void) {
    w45_pfn_join_pool_t join_fn =
        (w45_pfn_join_pool_t)w45_binder_dlsym("ABinderProcess_joinThreadPool");
    if (join_fn) join_fn();
}

typedef struct {
    uint8_t *data;
    size_t len;
} w46_byte_vec_t;

static inline bool w46_byte_array_alloc_cb(void *stringData, int32_t length, int8_t **outBuffer) {
    w46_byte_vec_t *v = (w46_byte_vec_t *)stringData;
    if (!v || !outBuffer) return false;
    v->data = NULL;
    v->len = 0;
    if (length < 0) {
        *outBuffer = NULL;
        return true;
    }
    if (length > (16 * 1024 * 1024)) return false;
    uint8_t *buf = (uint8_t *)calloc(1, (length > 0) ? (size_t)length : 1u);
    if (!buf) return false;
    v->data = buf;
    v->len = (size_t)length;
    *outBuffer = (int8_t *)buf;
    return true;
}

static inline binder_status_t w46_parcel_write_bytes(AParcel *out, const uint8_t *data, size_t len) {
    if (!out || len > 0x7fffffffu) return STATUS_BAD_VALUE;
    if (!data && len > 0) return STATUS_BAD_VALUE;
    static const int8_t kEmpty = 0;
    return AParcel_writeByteArray(out, data ? (const int8_t *)data : &kEmpty, (int32_t)len);
}

static inline binder_status_t w46_parcel_read_bytes(const AParcel *in, uint8_t **out_data,
                                                    size_t *out_len, bool *out_present) {
    if (out_data) *out_data = NULL;
    if (out_len) *out_len = 0;
    if (out_present) *out_present = false;
    if (!in) return STATUS_BAD_VALUE;
    w46_byte_vec_t v = { NULL, 0 };
    binder_status_t rc = AParcel_readByteArray(in, &v, w46_byte_array_alloc_cb);
    if (rc != STATUS_OK) {
        free(v.data);
        return rc;
    }
    if (v.data != NULL) {
        if (out_present) *out_present = true;
        if (out_data) *out_data = v.data;
        else free(v.data);
        if (out_len) *out_len = v.len;
    }
    return STATUS_OK;
}

#else /* !__ANDROID__: Pure C11 Host In-Memory AParcel & AIBinder Test Harness */

#include <stdatomic.h>

typedef int32_t binder_status_t;
typedef int32_t binder_exception_t;
typedef uint32_t binder_flags_t;
typedef uint32_t transaction_code_t;

#define STATUS_OK                    ((binder_status_t)0)
#define STATUS_BAD_VALUE             ((binder_status_t)(-22))
#define STATUS_UNKNOWN_TRANSACTION   ((binder_status_t)(-74))
#define EX_NONE                      ((binder_exception_t)0)
#define EX_ILLEGAL_ARGUMENT          ((binder_exception_t)(-3))
#define EX_UNSUPPORTED_OPERATION     ((binder_exception_t)(-7))
#define EX_SERVICE_SPECIFIC          ((binder_exception_t)(-8))
#define FIRST_CALL_TRANSACTION       ((transaction_code_t)0x00000001u)
#define FLAG_ONEWAY                  ((binder_flags_t)0x01u)

typedef struct AIBinder AIBinder;
typedef struct AIBinder_Class AIBinder_Class;
typedef struct AParcel AParcel;

typedef void *(*AIBinder_Class_onCreate)(void *args);
typedef void (*AIBinder_Class_onDestroy)(void *userData);
typedef binder_status_t (*AIBinder_Class_onTransact)(AIBinder *binder, transaction_code_t code,
                                                     const AParcel *in, AParcel *out);

struct AIBinder_Class {
    char descriptor[128];
    AIBinder_Class_onCreate on_create;
    AIBinder_Class_onDestroy on_destroy;
    AIBinder_Class_onTransact on_transact;
};

struct AIBinder {
    const AIBinder_Class *clazz;
    void *user_data;
    _Atomic int32_t ref_count;
};

typedef struct AStatus {
    int32_t exception_code;
    int32_t service_specific_error;
} AStatus;

#define W45_MOCK_MAX_PARCEL_FDS      32u
#define W45_MOCK_MAX_PARCEL_BINDERS  32u

struct AParcel {
    uint8_t *buf;
    size_t cap;
    size_t size;
    size_t pos;
    int fds[W45_MOCK_MAX_PARCEL_FDS];
    uint32_t fd_offsets[W45_MOCK_MAX_PARCEL_FDS];
    size_t fd_count;
    AIBinder *binders[W45_MOCK_MAX_PARCEL_BINDERS];
    uint32_t binder_offsets[W45_MOCK_MAX_PARCEL_BINDERS];
    size_t binder_count;
};

static inline AStatus *AStatus_newOk(void) {
    return (AStatus *)calloc(1, sizeof(AStatus));
}

static inline AStatus *AStatus_fromServiceSpecificError(int32_t err) {
    AStatus *s = (AStatus *)calloc(1, sizeof(*s));
    if (s) {
        s->exception_code = EX_SERVICE_SPECIFIC;
        s->service_specific_error = err;
    }
    return s;
}

static inline AStatus *AStatus_fromExceptionCode(binder_exception_t ex) {
    AStatus *s = (AStatus *)calloc(1, sizeof(*s));
    if (s) s->exception_code = ex;
    return s;
}

static inline bool AStatus_isOk(const AStatus *s) {
    return s && s->exception_code == EX_NONE;
}

static inline void AStatus_delete(AStatus *s) {
    free(s);
}

static inline AIBinder_Class *AIBinder_Class_define(
    const char *interfaceDescriptor, AIBinder_Class_onCreate onCreate,
    AIBinder_Class_onDestroy onDestroy, AIBinder_Class_onTransact onTransact) {
    static AIBinder_Class s_classes[32];
    static _Atomic size_t s_cls_cnt = 0;
    size_t idx = atomic_fetch_add(&s_cls_cnt, 1u);
    if (idx >= 32u) return NULL;
    AIBinder_Class *c = &s_classes[idx];
    memset(c, 0, sizeof(*c));
    if (interfaceDescriptor) {
        strncpy(c->descriptor, interfaceDescriptor, sizeof(c->descriptor) - 1u);
    }
    c->on_create = onCreate;
    c->on_destroy = onDestroy;
    c->on_transact = onTransact;
    return c;
}

static inline AIBinder *AIBinder_new(const AIBinder_Class *clazz, void *args) {
    if (!clazz) return NULL;
    AIBinder *b = (AIBinder *)calloc(1, sizeof(*b));
    if (!b) return NULL;
    b->clazz = clazz;
    b->user_data = clazz->on_create ? clazz->on_create(args) : args;
    atomic_init(&b->ref_count, 1);
    return b;
}

static inline void AIBinder_incStrong(AIBinder *binder) {
    if (binder) atomic_fetch_add(&binder->ref_count, 1);
}

static inline void AIBinder_decStrong(AIBinder *binder) {
    if (!binder) return;
    if (atomic_fetch_sub(&binder->ref_count, 1) == 1) {
        if (binder->clazz && binder->clazz->on_destroy) {
            binder->clazz->on_destroy(binder->user_data);
        }
        free(binder);
    }
}

static inline void *AIBinder_getUserData(AIBinder *binder) {
    return binder ? binder->user_data : NULL;
}

static inline AParcel *AParcel_create(void) {
    AParcel *p = (AParcel *)calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->cap = 4096u;
    p->buf = (uint8_t *)calloc(1, p->cap);
    if (!p->buf) {
        free(p);
        return NULL;
    }
    for (size_t i = 0; i < W45_MOCK_MAX_PARCEL_FDS; ++i) p->fds[i] = -1;
    return p;
}

static inline void AParcel_delete(AParcel *p) {
    if (!p) return;
    for (size_t i = 0; i < p->fd_count; ++i) {
        if (p->fds[i] >= 0) close(p->fds[i]);
    }
    for (size_t i = 0; i < p->binder_count; ++i) {
        if (p->binders[i]) AIBinder_decStrong(p->binders[i]);
    }
    free(p->buf);
    free(p);
}

static inline binder_status_t w45_parcel_ensure(AParcel *p, size_t end_pos) {
    if (!p) return STATUS_BAD_VALUE;
    if (end_pos <= p->cap) return STATUS_OK;
    size_t ncap = p->cap ? p->cap : 4096u;
    while (ncap < end_pos) ncap *= 2u;
    uint8_t *nb = (uint8_t *)realloc(p->buf, ncap);
    if (!nb) return -12;
    memset(nb + p->cap, 0, ncap - p->cap);
    p->buf = nb;
    p->cap = ncap;
    return STATUS_OK;
}

static inline int32_t AParcel_getDataPosition(const AParcel *p) {
    return p ? (int32_t)p->pos : 0;
}

static inline int32_t AParcel_getDataSize(const AParcel *p) {
    return p ? (int32_t)p->size : 0;
}

static inline binder_status_t AParcel_setDataPosition(const AParcel *cp, int32_t pos) {
    AParcel *p = (AParcel *)(uintptr_t)cp;
    if (!p || pos < 0) return STATUS_BAD_VALUE;
    if ((size_t)pos > p->cap) {
        binder_status_t rc = w45_parcel_ensure(p, (size_t)pos);
        if (rc != STATUS_OK) return rc;
    }
    p->pos = (size_t)pos;
    if (p->pos > p->size) p->size = p->pos;
    return STATUS_OK;
}

static inline binder_status_t w45_parcel_write_aligned(AParcel *p, const void *src, size_t len) {
    if (!p) return STATUS_BAD_VALUE;
    size_t aligned = (len + 3u) & ~3u;
    binder_status_t rc = w45_parcel_ensure(p, p->pos + aligned);
    if (rc != STATUS_OK) return rc;
    memset(p->buf + p->pos, 0, aligned);
    if (len > 0 && src) memcpy(p->buf + p->pos, src, len);
    p->pos += aligned;
    if (p->pos > p->size) p->size = p->pos;
    return STATUS_OK;
}

static inline binder_status_t w45_parcel_read_aligned(const AParcel *cp, void *dst, size_t len) {
    AParcel *p = (AParcel *)(uintptr_t)cp;
    if (!p || !dst) return STATUS_BAD_VALUE;
    size_t aligned = (len + 3u) & ~3u;
    if (p->pos + aligned > p->size) return STATUS_BAD_VALUE;
    memcpy(dst, p->buf + p->pos, len);
    p->pos += aligned;
    return STATUS_OK;
}

static inline binder_status_t AParcel_writeInt32(AParcel *p, int32_t v) {
    return w45_parcel_write_aligned(p, &v, sizeof(v));
}
static inline binder_status_t AParcel_readInt32(const AParcel *p, int32_t *v) {
    return w45_parcel_read_aligned(p, v, sizeof(*v));
}
static inline binder_status_t AParcel_writeUint32(AParcel *p, uint32_t v) {
    return w45_parcel_write_aligned(p, &v, sizeof(v));
}
static inline binder_status_t AParcel_readUint32(const AParcel *p, uint32_t *v) {
    return w45_parcel_read_aligned(p, v, sizeof(*v));
}
static inline binder_status_t AParcel_writeInt64(AParcel *p, int64_t v) {
    return w45_parcel_write_aligned(p, &v, sizeof(v));
}
static inline binder_status_t AParcel_readInt64(const AParcel *p, int64_t *v) {
    return w45_parcel_read_aligned(p, v, sizeof(*v));
}
static inline binder_status_t AParcel_writeFloat(AParcel *p, float v) {
    return w45_parcel_write_aligned(p, &v, sizeof(v));
}
static inline binder_status_t AParcel_readFloat(const AParcel *p, float *v) {
    return w45_parcel_read_aligned(p, v, sizeof(*v));
}
static inline binder_status_t AParcel_writeBool(AParcel *p, bool v) {
    int32_t iv = v ? 1 : 0;
    return AParcel_writeInt32(p, iv);
}
static inline binder_status_t AParcel_readBool(const AParcel *p, bool *v) {
    int32_t iv = 0;
    binder_status_t rc = AParcel_readInt32(p, &iv);
    if (rc == STATUS_OK && v) *v = (iv != 0);
    return rc;
}
static inline binder_status_t AParcel_writeByte(AParcel *p, int8_t v) {
    int32_t iv = (int32_t)v;
    return AParcel_writeInt32(p, iv);
}
static inline binder_status_t AParcel_readByte(const AParcel *p, int8_t *v) {
    int32_t iv = 0;
    binder_status_t rc = AParcel_readInt32(p, &iv);
    if (rc == STATUS_OK && v) *v = (int8_t)iv;
    return rc;
}

static inline binder_status_t w46_parcel_write_bytes(AParcel *p, const uint8_t *data, size_t len) {
    if (!p || len > (16u * 1024u * 1024u)) return STATUS_BAD_VALUE;
    if (!data && len > 0) return STATUS_BAD_VALUE;
    binder_status_t rc = AParcel_writeInt32(p, (int32_t)len);
    if (rc != STATUS_OK || len == 0) return rc;
    return w45_parcel_write_aligned(p, data, len);
}

static inline binder_status_t w46_parcel_read_bytes(const AParcel *cp, uint8_t **out_data,
                                                    size_t *out_len, bool *out_present) {
    if (out_data) *out_data = NULL;
    if (out_len) *out_len = 0;
    if (out_present) *out_present = false;
    if (!cp) return STATUS_BAD_VALUE;
    int32_t len = -1;
    binder_status_t rc = AParcel_readInt32(cp, &len);
    if (rc != STATUS_OK) return rc;
    if (len < 0) return STATUS_OK;
    if (len > (16 * 1024 * 1024)) return STATUS_BAD_VALUE;
    AParcel *p = (AParcel *)(uintptr_t)cp;
    size_t aligned = ((size_t)len + 3u) & ~3u;
    if (p->pos + aligned > p->size) return STATUS_BAD_VALUE;
    uint8_t *buf = (uint8_t *)calloc(1, (len > 0) ? (size_t)len : 1u);
    if (!buf) return -12;
    if (len > 0) memcpy(buf, p->buf + p->pos, (size_t)len);
    p->pos += aligned;
    if (out_present) *out_present = true;
    if (out_data) *out_data = buf;
    else free(buf);
    if (out_len) *out_len = (size_t)len;
    return STATUS_OK;
}

static inline binder_status_t AParcel_writeString(AParcel *p, const char *s, int32_t length) {
    if (!s || length < 0) return AParcel_writeInt32(p, -1);
    binder_status_t rc = AParcel_writeInt32(p, length);
    if (rc != STATUS_OK) return rc;
    size_t raw_bytes = (size_t)length + 1u;
    size_t aligned = (raw_bytes + 3u) & ~3u;
    rc = w45_parcel_ensure(p, p->pos + aligned);
    if (rc != STATUS_OK) return rc;
    memset(p->buf + p->pos, 0, aligned);
    if (length > 0) memcpy(p->buf + p->pos, s, (size_t)length);
    p->pos += aligned;
    if (p->pos > p->size) p->size = p->pos;
    return STATUS_OK;
}

static inline binder_status_t AParcel_writeStatusHeader(AParcel *p, const AStatus *s) {
    if (!p || !s) return STATUS_BAD_VALUE;
    binder_status_t rc = AParcel_writeInt32(p, s->exception_code);
    if (rc != STATUS_OK) return rc;
    if (s->exception_code == EX_SERVICE_SPECIFIC) {
        rc = AParcel_writeString(p, "", 0);
        if (rc != STATUS_OK) return rc;
        rc = AParcel_writeInt32(p, 0);
        if (rc != STATUS_OK) return rc;
        rc = AParcel_writeInt32(p, s->service_specific_error);
    }
    return rc;
}

static inline binder_status_t AParcel_readStatusHeader(const AParcel *p, AStatus **out_s) {
    if (!p || !out_s) return STATUS_BAD_VALUE;
    int32_t ex = 0;
    binder_status_t rc = AParcel_readInt32(p, &ex);
    if (rc != STATUS_OK) return rc;
    AStatus *s = (AStatus *)calloc(1, sizeof(*s));
    if (!s) return -12;
    s->exception_code = ex;
    if (ex == EX_SERVICE_SPECIFIC) {
        int32_t slen = 0, stk = 0, sse = 0;
        (void)AParcel_readInt32(p, &slen);
        if (slen >= 0) {
            size_t adv = ((size_t)slen + 1u + 3u) & ~3u;
            (void)AParcel_setDataPosition(p, AParcel_getDataPosition(p) + (int32_t)adv);
        }
        (void)AParcel_readInt32(p, &stk);
        (void)AParcel_readInt32(p, &sse);
        s->service_specific_error = sse;
    }
    *out_s = s;
    return STATUS_OK;
}

static inline binder_status_t AParcel_writeParcelFileDescriptor(AParcel *p, int fd) {
    if (!p) return STATUS_BAD_VALUE;
    if (fd < 0) return AParcel_writeInt32(p, -1);
    if (p->fd_count >= W45_MOCK_MAX_PARCEL_FDS) return -12;
    int dfd = dup(fd);
    if (dfd < 0) return STATUS_BAD_VALUE;
    uint32_t off = (uint32_t)p->pos;
    binder_status_t rc = AParcel_writeInt32(p, (int32_t)p->fd_count);
    if (rc != STATUS_OK) {
        close(dfd);
        return rc;
    }
    p->fd_offsets[p->fd_count] = off;
    p->fds[p->fd_count] = dfd;
    p->fd_count++;
    return STATUS_OK;
}

static inline binder_status_t AParcel_readParcelFileDescriptor(const AParcel *p, int *out_fd) {
    if (!p || !out_fd) return STATUS_BAD_VALUE;
    *out_fd = -1;
    uint32_t off = (uint32_t)p->pos;
    int32_t idx = -1;
    binder_status_t rc = AParcel_readInt32(p, &idx);
    if (rc != STATUS_OK) return rc;
    if (idx < 0) return STATUS_OK;
    if ((size_t)idx >= p->fd_count || p->fd_offsets[idx] != off || p->fds[idx] < 0) {
        return STATUS_BAD_VALUE;
    }
    int dfd = dup(p->fds[idx]);
    if (dfd < 0) return STATUS_BAD_VALUE;
    *out_fd = dfd;
    return STATUS_OK;
}

static inline binder_status_t AParcel_writeStrongBinder(AParcel *p, AIBinder *binder) {
    if (!p) return STATUS_BAD_VALUE;
    if (!binder) return AParcel_writeInt32(p, -1);
    if (p->binder_count >= W45_MOCK_MAX_PARCEL_BINDERS) return -12;
    uint32_t off = (uint32_t)p->pos;
    binder_status_t rc = AParcel_writeInt32(p, (int32_t)p->binder_count);
    if (rc != STATUS_OK) return rc;
    AIBinder_incStrong(binder);
    p->binder_offsets[p->binder_count] = off;
    p->binders[p->binder_count] = binder;
    p->binder_count++;
    return STATUS_OK;
}

static inline binder_status_t AParcel_readStrongBinder(const AParcel *p, AIBinder **out_b) {
    if (!p || !out_b) return STATUS_BAD_VALUE;
    *out_b = NULL;
    uint32_t off = (uint32_t)p->pos;
    int32_t idx = -1;
    binder_status_t rc = AParcel_readInt32(p, &idx);
    if (rc != STATUS_OK) return rc;
    if (idx < 0) return STATUS_OK;
    if ((size_t)idx >= p->binder_count || p->binder_offsets[idx] != off || !p->binders[idx]) {
        return STATUS_BAD_VALUE;
    }
    AIBinder_incStrong(p->binders[idx]);
    *out_b = p->binders[idx];
    return STATUS_OK;
}

static inline binder_status_t AIBinder_prepareTransaction(AIBinder *binder, AParcel **in) {
    if (!binder || !in) return STATUS_BAD_VALUE;
    *in = AParcel_create();
    return *in ? STATUS_OK : -12;
}

static inline binder_status_t AIBinder_transact(AIBinder *binder, transaction_code_t code,
                                                AParcel **in, AParcel **out, binder_flags_t flags) {
    if (!binder || !binder->clazz || !binder->clazz->on_transact || !in || !*in) {
        return STATUS_BAD_VALUE;
    }
    AParcel *req = *in;
    *in = NULL;
    req->pos = 0;

    AParcel *rep = AParcel_create();
    if (!rep) {
        AParcel_delete(req);
        return -12;
    }
    binder_status_t st = binder->clazz->on_transact(binder, code, req, rep);
    AParcel_delete(req);
    rep->pos = 0;

    if ((flags & FLAG_ONEWAY) != 0 || !out) {
        AParcel_delete(rep);
        if (out) *out = NULL;
    } else {
        *out = rep;
    }
    return st;
}

static inline void w45_binder_mark_vintf(AIBinder *binder) { (void)binder; }
static inline binder_status_t w45_service_manager_add(AIBinder *binder, const char *instance) {
    return (binder && instance && instance[0]) ? STATUS_OK : STATUS_BAD_VALUE;
}
static inline void w45_binder_start_pool(uint32_t max_threads) { (void)max_threads; }
static inline void w45_binder_join_pool(void) {}

#endif /* __ANDROID__ */

/* Common Parcelable Begin/End Sizing Helpers */
static inline int32_t w45_parcelable_begin(AParcel *out) {
    int32_t start = AParcel_getDataPosition(out);
    (void)AParcel_writeInt32(out, 0);
    return start;
}

static inline void w45_parcelable_end(AParcel *out, int32_t start) {
    int32_t end = AParcel_getDataPosition(out);
    (void)AParcel_setDataPosition(out, start);
    (void)AParcel_writeInt32(out, end - start);
    (void)AParcel_setDataPosition(out, end);
}

static inline binder_status_t w45_write_ok_header(AParcel *out) {
    AStatus *ok = AStatus_newOk();
    if (!ok) return -12;
    binder_status_t rc = AParcel_writeStatusHeader(out, ok);
    AStatus_delete(ok);
    return rc;
}

static inline binder_status_t w45_write_service_err(AParcel *out, int32_t err_code) {
    AStatus *st = AStatus_fromServiceSpecificError(err_code);
    if (!st) return -12;
    binder_status_t rc = AParcel_writeStatusHeader(out, st);
    AStatus_delete(st);
    return rc;
}

#endif /* DIJUN_W45_BINDER_AIDL_COMPAT_H */
