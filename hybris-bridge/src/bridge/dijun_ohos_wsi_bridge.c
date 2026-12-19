/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "dijun_ohos_wsi_bridge.h"
#include "dijun_mali_trace.h"
#include "dijun_tcb.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <linux/sync_file.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

_Static_assert(sizeof(struct sync_file_info) == 56U, "struct sync_file_info must be 56B");

extern int dijun_bionic_prop_get_compat(const char *name, char *out_val, size_t cap);
static void dijun_ahb_release(bionic_AHardwareBuffer_t *ahb);

/* Forward declare internal wrappers matching exact AOSP LP64 ANativeWindow & ANativeWindowBuffer */
#define DIJUN_ANW_MAX_SLOTS 16U

struct bionic_ANativeWindow {
    bionic_android_native_base_t common;    /* +0x00..+0x37 (56B) */
    uint32_t    flags;                      /* +0x38 */
    int32_t     minSwapInterval;            /* +0x3c */
    int32_t     maxSwapInterval;            /* +0x40 */
    float       xdpi;                       /* +0x44 */
    float       ydpi;                       /* +0x48 */
    int32_t     pad0;                       /* +0x4c */
    intptr_t    oem[4];                     /* +0x50..+0x6f */
    int       (*setSwapInterval)(struct bionic_ANativeWindow *window, int interval); /* +0x70 */
    int       (*dequeueBuffer_DEPRECATED)(struct bionic_ANativeWindow *window, struct bionic_ANativeWindowBuffer **buffer); /* +0x78 */
    int       (*lockBuffer_DEPRECATED)(struct bionic_ANativeWindow *window, struct bionic_ANativeWindowBuffer *buffer); /* +0x80 */
    int       (*queueBuffer_DEPRECATED)(struct bionic_ANativeWindow *window, struct bionic_ANativeWindowBuffer *buffer); /* +0x88 */
    int       (*query)(const struct bionic_ANativeWindow *window, int what, int *value); /* +0x90 */
    int       (*perform)(struct bionic_ANativeWindow *window, int operation, ...); /* +0x98 */
    int       (*cancelBuffer_DEPRECATED)(struct bionic_ANativeWindow *window, struct bionic_ANativeWindowBuffer *buffer); /* +0xa0 */
    int       (*dequeueBuffer)(struct bionic_ANativeWindow *window, struct bionic_ANativeWindowBuffer **buffer, int *fenceFd); /* +0xa8 */
    int       (*queueBuffer)(struct bionic_ANativeWindow *window, struct bionic_ANativeWindowBuffer *buffer, int fenceFd); /* +0xb0 */
    int       (*cancelBuffer)(struct bionic_ANativeWindow *window, struct bionic_ANativeWindowBuffer *buffer, int fenceFd); /* +0xb8 */
    /* Bridge-private state after AOSP ANativeWindow (+0xc0) */
    int         refs;
    int32_t     cached_width;
    int32_t     cached_height;
    int32_t     cached_format;
    uint64_t    cached_usage;
    int32_t     swap_interval;
    int32_t     transform;
    int32_t     shared_mode;
    uint32_t    slot_cursor;
    void       *oh_nw;
    pthread_mutex_t slot_lock;
    void       *slot_oh_nwb[DIJUN_ANW_MAX_SLOTS];
    struct bionic_ANativeWindowBuffer *slot_nwb[DIJUN_ANW_MAX_SLOTS];
    int32_t     dataspace;
    int32_t     damage_rect_count;
    dijun_ohos_rect_t damage_rects[DIJUN_ANW_MAX_SLOTS];
};

_Static_assert(offsetof(struct bionic_ANativeWindow, flags) == 0x38, "ANW flags @ +0x38");
_Static_assert(offsetof(struct bionic_ANativeWindow, setSwapInterval) == 0x70, "ANW setSwapInterval @ +0x70");
_Static_assert(offsetof(struct bionic_ANativeWindow, query) == 0x90, "ANW query @ +0x90");
_Static_assert(offsetof(struct bionic_ANativeWindow, perform) == 0x98, "ANW perform @ +0x98");
_Static_assert(offsetof(struct bionic_ANativeWindow, dequeueBuffer) == 0xa8, "ANW dequeueBuffer @ +0xa8");
_Static_assert(offsetof(struct bionic_ANativeWindow, queueBuffer) == 0xb0, "ANW queueBuffer @ +0xb0");
_Static_assert(offsetof(struct bionic_ANativeWindow, cancelBuffer) == 0xb8, "ANW cancelBuffer @ +0xb8");

struct bionic_ANativeWindowBuffer {
    bionic_android_native_base_t common;    /* +0x00..+0x37 (56B) */
    int32_t      width;                     /* +0x38 */
    int32_t      height;                    /* +0x3c */
    int32_t      stride;                    /* +0x40 */
    int32_t      format;                    /* +0x44 */
    int32_t      usage_deprecated;          /* +0x48 */
    int32_t      pad0;                      /* +0x4c */
    uintptr_t    layerCount;                /* +0x50 */
    void        *reserved[1];               /* +0x58 */
    const bionic_native_handle_t *handle;   /* +0x60 */
    uint64_t     usage;                     /* +0x68 */
    void        *reserved_proc[8];          /* +0x70..+0xaf */
    /* Bridge-private state after AOSP ANativeWindowBuffer (+0xb0) */
    int          refs;
    int32_t      dmabuf_fd;
    uint32_t     alloc_size;
    int32_t      ohos_format;
    void        *oh_nwb;
    struct bionic_AHardwareBuffer *ahb;
    uint64_t     ohos_usage;
    uint64_t     buffer_id;
};

_Static_assert(offsetof(struct bionic_ANativeWindowBuffer, width) == 0x38, "ANWB width @ +0x38");
_Static_assert(offsetof(struct bionic_ANativeWindowBuffer, height) == 0x3c, "ANWB height @ +0x3c");
_Static_assert(offsetof(struct bionic_ANativeWindowBuffer, stride) == 0x40, "ANWB stride @ +0x40");
_Static_assert(offsetof(struct bionic_ANativeWindowBuffer, format) == 0x44, "ANWB format @ +0x44");
_Static_assert(offsetof(struct bionic_ANativeWindowBuffer, layerCount) == 0x50, "ANWB layerCount @ +0x50");
_Static_assert(offsetof(struct bionic_ANativeWindowBuffer, handle) == 0x60, "ANWB handle @ +0x60");
_Static_assert(offsetof(struct bionic_ANativeWindowBuffer, usage) == 0x68, "ANWB usage @ +0x68");

struct bionic_AHardwareBuffer {
    int  refs;
    uint32_t     width;
    uint32_t     height;
    uint32_t     layers;
    uint32_t     stride;
    uint32_t     stride_bytes;
    uint32_t     android_format;
    int32_t      ohos_format;
    uint64_t     android_usage;
    uint64_t     ohos_usage;
    uint64_t     drm_modifier;
    uint64_t     buffer_id;
    int32_t      dmabuf_fd;
    int          owns_fd;
    uint32_t     alloc_size;
    uint32_t     slice_height;
    void        *oh_nb;
    void        *mapped_ptr;
    size_t       mapped_size;
    int          mapped_writable;
    int          mapped_dirty;
    int          mapped_via_nb;
    pthread_mutex_t map_lock;
    bionic_native_handle_t *nh;
    /* Keep backing storage sized >= 1 fd + metadata ints */
    uint8_t      nh_storage[sizeof(bionic_native_handle_t) + 20 * sizeof(int)];
};

#define DIJUN_NH_MAGIC_TAG 0x444e4832 /* 'DNH2' */

typedef struct dij_nh_ints {
    int32_t magic_tag;
    int32_t width;
    int32_t height;
    int32_t stride_px;
    int32_t stride_bytes;
    int32_t ohos_format;
    int32_t android_format;
    int32_t alloc_size;
    int32_t usage_lo;
    int32_t usage_hi;
    int32_t id_lo;
    int32_t id_hi;
    int32_t mod_lo;
    int32_t mod_hi;
    int32_t layer_count;
    int32_t slice_height;
} dij_nh_ints_t;
_Static_assert(sizeof(dij_nh_ints_t) / sizeof(int32_t) == 16U, "dij_nh_ints_t must fit nh_storage");

static pthread_once_t g_wsi_once = PTHREAD_ONCE_INIT;
static dijun_ohos_surface_ops_t g_default_ops;
static dijun_ohos_surface_ops_t g_ops;
static int g_default_ops_from_libsurface = 0;
static int g_ops_from_libsurface = 0;
static uint64_t g_next_buf_id = 100ULL;
static void *g_libsurface_hdl = NULL;

static void wsi_inc_ref(bionic_android_native_base_t *base) {
    if (!base) return;
    if (base->magic == BIONIC_NATIVE_BUFFER_MAGIC) {
        struct bionic_ANativeWindowBuffer *nwb = (struct bionic_ANativeWindowBuffer *)base;
        __atomic_fetch_add(&nwb->refs, 1, __ATOMIC_RELAXED);
    } else if (base->magic == BIONIC_NATIVE_WINDOW_MAGIC) {
        struct bionic_ANativeWindow *anw = (struct bionic_ANativeWindow *)base;
        __atomic_fetch_add(&anw->refs, 1, __ATOMIC_RELAXED);
    }
}

static void wsi_dec_ref(bionic_android_native_base_t *base) {
    if (!base) return;
    if (base->magic == BIONIC_NATIVE_BUFFER_MAGIC) {
        struct bionic_ANativeWindowBuffer *nwb = (struct bionic_ANativeWindowBuffer *)base;
        if (__atomic_fetch_sub(&nwb->refs, 1, __ATOMIC_ACQ_REL) == 1) {
            if (nwb->ahb) {
                dijun_ahb_release(nwb->ahb);
                nwb->ahb = NULL;
            }
            if (nwb->oh_nwb && g_ops.nw_unref) {
                g_ops.nw_unref(nwb->oh_nwb);
                nwb->oh_nwb = NULL;
            }
            free(nwb);
        }
    } else if (base->magic == BIONIC_NATIVE_WINDOW_MAGIC) {
        dijun_ohos_release_wrapped_window((bionic_ANativeWindow_t *)base);
    }
}

static void init_surface_ops_once(void) {
    memset(&g_ops, 0, sizeof(g_ops));
    const char *cand[] = {
        "libsurface.z.so",
        "libnative_window.so",
        NULL
    };
    for (size_t i = 0; cand[i]; ++i) {
        void *h = dlopen(cand[i], RTLD_LAZY | RTLD_LOCAL);
        if (!h) continue;
        g_ops.nw_ref = (int32_t (*)(void *))dlsym(h, "OH_NativeWindow_NativeObjectReference");
        g_ops.nw_unref = (int32_t (*)(void *))dlsym(h, "OH_NativeWindow_NativeObjectUnreference");
        g_ops.nw_handle_opt = (int32_t (*)(void *, int, ...))dlsym(h, "OH_NativeWindow_NativeWindowHandleOpt");
        g_ops.nw_request_buffer = (int32_t (*)(void *, void **, int *))dlsym(h, "OH_NativeWindow_NativeWindowRequestBuffer");
        g_ops.nw_flush_buffer = (int32_t (*)(void *, void *, int, dijun_ohos_region_t))dlsym(h, "OH_NativeWindow_NativeWindowFlushBuffer");
        g_ops.nw_abort_buffer = (int32_t (*)(void *, void *))dlsym(h, "OH_NativeWindow_NativeWindowAbortBuffer");
        g_ops.nw_get_buffer_handle = (dijun_ohos_buffer_handle_t *(*)(void *))dlsym(h, "OH_NativeWindow_GetBufferHandleFromNative");
        g_ops.nb_alloc = (void *(*)(const dijun_ohos_native_buffer_config_t *))dlsym(h, "OH_NativeBuffer_Alloc");
        g_ops.nb_ref = (int32_t (*)(void *))dlsym(h, "OH_NativeBuffer_Reference");
        g_ops.nb_unref = (int32_t (*)(void *))dlsym(h, "OH_NativeBuffer_Unreference");
        g_ops.nb_get_config = (void (*)(void *, dijun_ohos_native_buffer_config_t *))dlsym(h, "OH_NativeBuffer_GetConfig");
        g_ops.nb_map = (int32_t (*)(void *, void **))dlsym(h, "OH_NativeBuffer_Map");
        g_ops.nb_unmap = (int32_t (*)(void *))dlsym(h, "OH_NativeBuffer_Unmap");
        g_ops.nb_get_buffer_handle = (dijun_ohos_buffer_handle_t *(*)(void *))dlsym(h, "OH_NativeBuffer_GetBufferHandle");
        g_ops.nwb_from_nb = (void *(*)(void *))dlsym(h, "OH_NativeWindow_CreateNativeWindowBufferFromNativeBuffer");
        g_ops.nwb_destroy = (void (*)(void *))dlsym(h, "OH_NativeWindow_DestroyNativeWindowBuffer");
        if (g_ops.nw_request_buffer && g_ops.nw_flush_buffer) {
            g_libsurface_hdl = h;
            break;
        }
    }
    /* Try libnative_buffer.so separately for OH_NativeBuffer_* if missing */
    if (!g_ops.nb_alloc) {
        void *hb = dlopen("libnative_buffer.so", RTLD_LAZY | RTLD_LOCAL);
        if (hb) {
            if (!g_ops.nb_alloc) g_ops.nb_alloc = (void *(*)(const dijun_ohos_native_buffer_config_t *))dlsym(hb, "OH_NativeBuffer_Alloc");
            if (!g_ops.nb_ref) g_ops.nb_ref = (int32_t (*)(void *))dlsym(hb, "OH_NativeBuffer_Reference");
            if (!g_ops.nb_unref) g_ops.nb_unref = (int32_t (*)(void *))dlsym(hb, "OH_NativeBuffer_Unreference");
            if (!g_ops.nb_get_config) g_ops.nb_get_config = (void (*)(void *, dijun_ohos_native_buffer_config_t *))dlsym(hb, "OH_NativeBuffer_GetConfig");
            if (!g_ops.nb_map) g_ops.nb_map = (int32_t (*)(void *, void **))dlsym(hb, "OH_NativeBuffer_Map");
            if (!g_ops.nb_unmap) g_ops.nb_unmap = (int32_t (*)(void *))dlsym(hb, "OH_NativeBuffer_Unmap");
            if (!g_ops.nb_get_buffer_handle) g_ops.nb_get_buffer_handle = (dijun_ohos_buffer_handle_t *(*)(void *))dlsym(hb, "OH_NativeBuffer_GetBufferHandle");
        }
    }
    g_default_ops = g_ops;
    g_default_ops_from_libsurface = 1;
    g_ops_from_libsurface = 1;
}

static int can_call_nb_get_buffer_handle(const void *oh_buf) {
    if (!oh_buf || !g_ops.nb_get_buffer_handle) {
        return 0;
    }
    if (!g_ops_from_libsurface) {
        return 1;
    }
    if (((uintptr_t)oh_buf & (sizeof(uintptr_t) - 1U)) != 0U) {
        return 0;
    }
    uintptr_t vtbl = *(const uintptr_t *)oh_buf;
    Dl_info dli;
    memset(&dli, 0, sizeof(dli));
    if ((vtbl & 7U) == 0U && vtbl >= 0x10000000ULL &&
        dladdr((const void *)vtbl, &dli) != 0 && dli.dli_fname != NULL) {
        return 1;
    }
    return 0;
}

#define DIJUN_OHOS_NATIVE_OBJ_MAGIC_WBUF 0x57425546U

int dijun_ohos_is_native_window_buffer_magic(const void *ptr) {
    if (!ptr || (((uintptr_t)ptr & 7U) != 0U) || (uintptr_t)ptr < 0x10000ULL) {
        return 0;
    }
    uint32_t magic = 0U;
    uintptr_t sfbuf = 0ULL;
    memcpy(&magic, (const uint8_t *)ptr + 0x10U, sizeof(magic));
    memcpy(&sfbuf, (const uint8_t *)ptr + 0x18U, sizeof(sfbuf));
    return (magic == DIJUN_OHOS_NATIVE_OBJ_MAGIC_WBUF && sfbuf >= 0x10000ULL) ? 1 : 0;
}

static int can_call_nw_get_buffer_handle(const void *oh_buf) {
    if (!oh_buf || !g_ops.nw_get_buffer_handle) {
        return 0;
    }
    if (!g_ops_from_libsurface) {
        return 1;
    }
    return dijun_ohos_is_native_window_buffer_magic(oh_buf);
}

static const dijun_ohos_buffer_handle_t *resolve_ohos_buffer_handle(void *oh_buf_or_bh, void **out_oh_nb) {
    if (out_oh_nb) *out_oh_nb = NULL;
    if (!oh_buf_or_bh) return NULL;
    const dijun_ohos_buffer_handle_t *bh = NULL;
    if (can_call_nw_get_buffer_handle(oh_buf_or_bh)) {
        bh = g_ops.nw_get_buffer_handle(oh_buf_or_bh);
    }
    if (!bh && can_call_nb_get_buffer_handle(oh_buf_or_bh)) {
        bh = g_ops.nb_get_buffer_handle(oh_buf_or_bh);
        if (bh && out_oh_nb) *out_oh_nb = oh_buf_or_bh;
    }
    if (!bh) {
        const dijun_ohos_buffer_handle_t *probe = (const dijun_ohos_buffer_handle_t *)oh_buf_or_bh;
        if (probe->width > 0 && probe->width <= 16384 &&
            probe->height > 0 && probe->height <= 16384 && probe->fd >= -1) {
            bh = probe;
        }
    }
    return bh;
}

void dijun_ohos_wsi_init_default(void) {
    pthread_once(&g_wsi_once, init_surface_ops_once);
}

void dijun_ohos_wsi_set_ops(const dijun_ohos_surface_ops_t *ops) {
    dijun_ohos_wsi_init_default();
    if (ops) {
        g_ops = *ops;
        g_ops_from_libsurface = 0;
    } else {
        g_ops = g_default_ops;
        g_ops_from_libsurface = g_default_ops_from_libsurface;
    }
}

const dijun_ohos_surface_ops_t *dijun_ohos_wsi_get_ops(void) {
    dijun_ohos_wsi_init_default();
    return &g_ops;
}

/* Format / Usage converters (preserving native RGBA8888 rules + W49B full format set) */
static int32_t normalize_legacy_ohos_fmt(int32_t ohos_fmt) {
    if (ohos_fmt == 1) return DIJUN_OHOS_FMT_RGBA_8888;
    if (ohos_fmt == 2) return DIJUN_OHOS_FMT_RGBX_8888;
    if (ohos_fmt == 4) return DIJUN_OHOS_FMT_RGB_565;
    if (ohos_fmt == 43) return DIJUN_OHOS_FMT_RGBA_1010102;
    if (ohos_fmt == 54) return DIJUN_OHOS_FMT_YCBCR_P010;
    if (ohos_fmt == 0x32315659) return DIJUN_OHOS_FMT_YCRCB_420_P;
    return ohos_fmt;
}

int32_t dijun_fmt_ohos_to_android(int32_t ohos_fmt) {
    switch (normalize_legacy_ohos_fmt(ohos_fmt)) {
    case DIJUN_OHOS_FMT_RGB_565:      return BIONIC_AHB_FMT_R5G6B5_UNORM;
    case DIJUN_OHOS_FMT_ALPHA_8:      return BIONIC_AHB_FMT_R8_UNORM;
    case DIJUN_OHOS_FMT_RGBX_8888:    return BIONIC_AHB_FMT_R8G8B8X8_UNORM;
    case DIJUN_OHOS_FMT_RGBA_8888:    return BIONIC_AHB_FMT_R8G8B8A8_UNORM;
    case DIJUN_OHOS_FMT_RGB_888:      return BIONIC_AHB_FMT_R8G8B8_UNORM;
    case DIJUN_OHOS_FMT_BGRA_8888:
    case DIJUN_OHOS_FMT_BGRX_8888:    return BIONIC_AHB_FMT_B8G8R8A8_UNORM;
    case DIJUN_OHOS_FMT_RGBA_1010102: return BIONIC_AHB_FMT_R10G10B10A2;
    case DIJUN_OHOS_FMT_RGBA16_FLOAT: return BIONIC_AHB_FMT_R16G16B16A16_F;
    case DIJUN_OHOS_FMT_BLOB:         return BIONIC_AHB_FMT_BLOB;
    case DIJUN_OHOS_FMT_YCRCB_420_SP: return BIONIC_AHB_FMT_YCrCb_420_SP;
    case DIJUN_OHOS_FMT_YCRCB_420_P:  return BIONIC_AHB_FMT_YV12;
    case DIJUN_OHOS_FMT_YCBCR_420_SP:
    case DIJUN_OHOS_FMT_YCBCR_420_P:  return BIONIC_AHB_FMT_Y8Cb8Cr8_420;
    case DIJUN_OHOS_FMT_YCBCR_P010:
    case DIJUN_OHOS_FMT_YCRCB_P010:   return BIONIC_AHB_FMT_YCbCr_P010;
    default:                          return BIONIC_AHB_FMT_R8G8B8A8_UNORM;
    }
}

int32_t dijun_fmt_android_to_ohos(int32_t android_fmt) {
    switch (android_fmt) {
    case BIONIC_AHB_FMT_R8G8B8A8_UNORM: return DIJUN_OHOS_FMT_RGBA_8888;
    case BIONIC_AHB_FMT_R8G8B8X8_UNORM: return DIJUN_OHOS_FMT_RGBX_8888;
    case BIONIC_AHB_FMT_R8G8B8_UNORM:   return DIJUN_OHOS_FMT_RGB_888;
    case BIONIC_AHB_FMT_B8G8R8A8_UNORM: return DIJUN_OHOS_FMT_BGRA_8888;
    case BIONIC_AHB_FMT_R5G6B5_UNORM:   return DIJUN_OHOS_FMT_RGB_565;
    case BIONIC_AHB_FMT_R8_UNORM:       return DIJUN_OHOS_FMT_ALPHA_8;
    case BIONIC_AHB_FMT_R10G10B10A2:    return DIJUN_OHOS_FMT_RGBA_1010102;
    case BIONIC_AHB_FMT_R16G16B16A16_F: return DIJUN_OHOS_FMT_RGBA16_FLOAT;
    case BIONIC_AHB_FMT_BLOB:           return DIJUN_OHOS_FMT_BLOB;
    case BIONIC_AHB_FMT_Y8Cb8Cr8_420:   return DIJUN_OHOS_FMT_YCBCR_420_SP;
    case BIONIC_AHB_FMT_YCrCb_420_SP:   return DIJUN_OHOS_FMT_YCRCB_420_SP;
    case BIONIC_AHB_FMT_YV12:           return DIJUN_OHOS_FMT_YCRCB_420_P;
    case BIONIC_AHB_FMT_YCbCr_P010:     return DIJUN_OHOS_FMT_YCBCR_P010;
    default:                            return DIJUN_OHOS_FMT_RGBA_8888;
    }
}

uint32_t dijun_fmt_ohos_to_drm_fourcc(int32_t ohos_fmt) {
    /* Little-endian fourcc bytes packed identically to drm_fourcc.h */
    switch (normalize_legacy_ohos_fmt(ohos_fmt)) {
    case DIJUN_OHOS_FMT_RGB_565:      return 0x36314752U; /* RG16 */
    case DIJUN_OHOS_FMT_BGR_565:      return 0x36314742U; /* BG16 */
    case DIJUN_OHOS_FMT_ALPHA_8:      return 0x20203852U; /* R8   */
    case DIJUN_OHOS_FMT_RGBX_8888:    return 0x34324258U; /* XB24 */
    case DIJUN_OHOS_FMT_RGBA_8888:    return 0x34324241U; /* AB24 */
    case DIJUN_OHOS_FMT_RGB_888:      return 0x34324742U; /* BG24 (DRM_FORMAT_BGR888 = R,G,B bytes) */
    case DIJUN_OHOS_FMT_BGRX_8888:    return 0x34325258U; /* XR24 */
    case DIJUN_OHOS_FMT_BGRA_8888:    return 0x34325241U; /* AR24 */
    case DIJUN_OHOS_FMT_RGBA_1010102: return 0x30334241U; /* AB30 */
    case DIJUN_OHOS_FMT_RGBA16_FLOAT: return 0x48344241U; /* AB4H */
    case DIJUN_OHOS_FMT_BLOB:         return 0x20203852U; /* R8   (1D byte buffer) */
    case DIJUN_OHOS_FMT_YCBCR_420_SP: return 0x3231564eU; /* NV12 */
    case DIJUN_OHOS_FMT_YCRCB_420_SP: return 0x3132564eU; /* NV21 */
    case DIJUN_OHOS_FMT_YCBCR_420_P:  return 0x32315559U; /* YU12 */
    case DIJUN_OHOS_FMT_YCRCB_420_P:  return 0x32315659U; /* YV12 */
    case DIJUN_OHOS_FMT_YCBCR_P010:
    case DIJUN_OHOS_FMT_YCRCB_P010:   return 0x30313050U; /* P010 */
    default:                          return 0x34324241U;
    }
}

uint64_t dijun_usage_ohos_to_android(uint64_t u) {
    uint64_t out = 0;
    if (u & DIJUN_HBM_USE_CPU_READ_OFTEN) out |= BIONIC_AHB_USAGE_CPU_READ_OFTEN;
    else if (u & DIJUN_HBM_USE_CPU_READ)  out |= BIONIC_AHB_USAGE_CPU_READ_RARELY;
    if (u & DIJUN_HBM_USE_CPU_WRITE)      out |= BIONIC_AHB_USAGE_CPU_WRITE_OFTEN;
    if (u & DIJUN_HBM_USE_HW_RENDER)      out |= BIONIC_AHB_USAGE_GPU_FRAMEBUFFER;
    if (u & (DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_VIDEO_DECODER))
        out |= BIONIC_AHB_USAGE_GPU_SAMPLED;
    if (u & DIJUN_HBM_USE_HW_COMPOSER)    out |= BIONIC_AHB_USAGE_COMPOSER_OVERLAY;
    if (u & DIJUN_HBM_USE_VIDEO_ENCODER)  out |= BIONIC_AHB_USAGE_VIDEO_ENCODE;
    if (out == 0) out = BIONIC_AHB_USAGE_GPU_SAMPLED | BIONIC_AHB_USAGE_GPU_FRAMEBUFFER;
    return out;
}

uint64_t dijun_usage_android_to_ohos(uint64_t u) {
    uint64_t out = DIJUN_HBM_USE_MEM_DMA;
    if (u & BIONIC_AHB_USAGE_CPU_READ_MASK) {
        out |= DIJUN_HBM_USE_CPU_READ;
        if ((u & BIONIC_AHB_USAGE_CPU_READ_MASK) == BIONIC_AHB_USAGE_CPU_READ_OFTEN) {
            out |= DIJUN_HBM_USE_CPU_READ_OFTEN;
        }
    }
    if (u & BIONIC_AHB_USAGE_CPU_WRITE_MASK) out |= DIJUN_HBM_USE_CPU_WRITE;
    if (u & BIONIC_AHB_USAGE_GPU_FRAMEBUFFER) out |= DIJUN_HBM_USE_HW_RENDER;
    if (u & BIONIC_AHB_USAGE_GPU_SAMPLED) out |= DIJUN_HBM_USE_HW_TEXTURE;
    if (u & BIONIC_AHB_USAGE_COMPOSER_OVERLAY) out |= DIJUN_HBM_USE_HW_COMPOSER;
    if (u & BIONIC_AHB_USAGE_VIDEO_ENCODE) out |= DIJUN_HBM_USE_VIDEO_ENCODER;
    return out;
}

static uint32_t bytes_per_pixel_ohos(int32_t ohos_fmt) {
    switch (normalize_legacy_ohos_fmt(ohos_fmt)) {
    case DIJUN_OHOS_FMT_ALPHA_8:      return 1U;
    case DIJUN_OHOS_FMT_RGB_565:
    case DIJUN_OHOS_FMT_BGR_565:      return 2U;
    case DIJUN_OHOS_FMT_RGB_888:      return 3U;
    case DIJUN_OHOS_FMT_RGBA16_FLOAT: return 8U;
    case DIJUN_OHOS_FMT_BLOB:         return 1U;
    case DIJUN_OHOS_FMT_YCBCR_P010:
    case DIJUN_OHOS_FMT_YCRCB_P010:   return 2U;
    case DIJUN_OHOS_FMT_YCBCR_420_SP:
    case DIJUN_OHOS_FMT_YCRCB_420_SP:
    case DIJUN_OHOS_FMT_YCBCR_420_P:
    case DIJUN_OHOS_FMT_YCRCB_420_P:  return 1U;
    default:                          return 4U;
    }
}

int dijun_dpu_d1p_is_mod_supported(int32_t ohos_fmt, uint64_t mod) {
    if (mod == DIJUN_DRM_FORMAT_MOD_LINEAR) {
        return 1;
    }
    /* Must be ARM AFBC vendor=0x08, type=0x00 -> bits [63:52] == 0x080 (rejects AFRC 0x082...) */
    if ((mod >> 52) != 0x080ULL) {
        return 0;
    }
    uint64_t payload = mod & 0x000fffffffffffffULL;
    uint64_t sb = payload & 0xFULL;
    if (sb != DIJUN_AFBC_MOD_BLOCK_16x16 && sb != DIJUN_AFBC_MOD_BLOCK_32x8) {
        /* Rejects 0 and 64x4 (3) */
        return 0;
    }
    uint64_t flags = payload & ~0xFULL;
    switch (normalize_legacy_ohos_fmt(ohos_fmt)) {
    case DIJUN_OHOS_FMT_RGB_565:
    case DIJUN_OHOS_FMT_BGR_565:
    case DIJUN_OHOS_FMT_RGBX_8888:
    case DIJUN_OHOS_FMT_RGBA_8888:
    case DIJUN_OHOS_FMT_RGB_888:
    case DIJUN_OHOS_FMT_BGRX_8888:
    case DIJUN_OHOS_FMT_BGRA_8888:
    case DIJUN_OHOS_FMT_RGBA_1010102:
    case DIJUN_OHOS_FMT_RGBA16_FLOAT: {
        /* OS4 mapper.xring.so IP cap table disables AFBC_TILED/SC and emits 0x71/0x61
         * (16x16 | SPLIT | SPARSE [+ YTR]); DPU strips SPARSE at ADDFB2 (0x31/0x21).
         * Strictly reject SC (0x200), CBR (0x80), DB (0x400), BCH (0x800), USM (0x1000). */
        const uint64_t rgb_allowed =
            DIJUN_AFBC_MOD_YTR | DIJUN_AFBC_MOD_SPLIT | DIJUN_AFBC_MOD_TILED |
            DIJUN_AFBC_MOD_SPARSE;
        return ((flags & ~rgb_allowed) == 0ULL) ? 1 : 0;
    }
    case DIJUN_OHOS_FMT_YCBCR_420_SP:
    case DIJUN_OHOS_FMT_YCBCR_P010: {
        /* YUV (NV12 / P010) DPU D1+ intersection: 8 AFBC modifiers (YTR/SPARSE/SC forbidden) */
        const uint64_t yuv_allowed = DIJUN_AFBC_MOD_SPLIT | DIJUN_AFBC_MOD_TILED;
        return ((flags & ~yuv_allowed) == 0ULL) ? 1 : 0;
    }
    default:
        /* NV21 / I420 / YV12 / YCrCb_P010 / BLOB do not support DPU D1+ AFBC */
        return 0;
    }
}

#define DIJUN_DMTA_V4_MAGIC           0x444D5441U /* 'DMTA' */
#define DIJUN_DMTA_V4_VERSION         4U
#define DIJUN_DMTA_V4_FLAG_HAS_MOD_TRAILER (1U << 1)
#define DIJUN_DMTA_V4_MAX_KEYS        32U
#define DIJUN_DMTA_V4_ENTRY_ACTIVE    1U
#define DIJUN_DMTA_V4_ARENA_OFFSET    (32U + DIJUN_DMTA_V4_MAX_KEYS * 12U) /* 416 B */
#define DIJUN_DMTA_V4_ARENA_SIZE      (4096U - DIJUN_DMTA_V4_ARENA_OFFSET) /* 3680 B */
#define DIJUN_DMTA_KEY_DIJUN_SLICE_H  0x444A5348U /* 'DJSH' */
#define DIJUN_DMTA_MOD_TRAILER_MAGIC  0x444D544DU /* 'DMTM' */
#define DIJUN_DMTA_MOD_TRAILER_VER    1U
#define DIJUN_DMTA_MOD_TRAILER_SIZE   64U
#define DIJUN_DMTA_MOD_TRAILER_OFFSET (4096U - DIJUN_DMTA_MOD_TRAILER_SIZE)

static int bh_has_djmd_tag(const dijun_ohos_buffer_handle_t *bh) {
    if (!bh || bh->reserveFds > 16U || bh->reserveInts < 3U || bh->reserveInts > 64U) {
        return 0;
    }
    uint32_t magic = (uint32_t)bh->reserve[bh->reserveFds];
    return (magic == DIJUN_BH_RESERVE_MOD_MAGIC || magic == DIJUN_BH_RESERVE_MOD_MAGIC_ALT) ? 1 : 0;
}

static uint64_t query_fd_byte_size(int fd) {
    if (fd < 0) return 0ULL;
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_size > 0) {
        return (uint64_t)st.st_size;
    }
    return 0ULL;
}

static uint32_t dmta_read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

static uint32_t dmta_crc32_ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (unsigned b = 0; b < 8U; ++b) {
            uint32_t mask = (crc & 1U) ? 0xEDB88320U : 0U;
            crc = (crc >> 1U) ^ mask;
        }
    }
    return ~crc;
}

static int probe_dmta_v4_modifier_trailer(const dijun_ohos_buffer_handle_t *bh,
                                          uint64_t *out_mod,
                                          int *out_corrupt) {
    if (out_mod) *out_mod = DIJUN_DRM_FORMAT_MOD_LINEAR;
    if (out_corrupt) *out_corrupt = 0;
    if (!bh || bh->fd < 0 || bh->width <= 0 || bh->height <= 0 || bh->stride <= 0 || bh->size < 0) {
        return 0;
    }
    uint64_t fd_bytes = query_fd_byte_size(bh->fd);
    uint64_t raw_cap = (bh->size > 0) ? (uint64_t)(uint32_t)bh->size : fd_bytes;
    if (raw_cap < 8192ULL || (raw_cap & 4095ULL) != 0ULL || fd_bytes < raw_cap) {
        return 0;
    }
    uint64_t tail_off = raw_cap - 4096ULL;
    if (tail_off > (uint64_t)INT64_MAX) {
        return 0;
    }
    void *mp = mmap(NULL, 4096U, PROT_READ, MAP_SHARED, bh->fd, (off_t)tail_off);
    if (mp == MAP_FAILED) {
        return 0;
    }
    const uint32_t *u32 = (const uint32_t *)mp;
    uint32_t magic = __atomic_load_n(&u32[0], __ATOMIC_ACQUIRE);
    uint32_t ver = __atomic_load_n(&u32[1], __ATOMIC_ACQUIRE);
    uint32_t res0 = __atomic_load_n(&u32[6], __ATOMIC_ACQUIRE);
    if (magic != DIJUN_DMTA_V4_MAGIC || ver != DIJUN_DMTA_V4_VERSION ||
        (res0 & DIJUN_DMTA_V4_FLAG_HAS_MOD_TRAILER) == 0U) {
        (void)munmap(mp, 4096U);
        return 0;
    }
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    uint8_t raw[DIJUN_DMTA_MOD_TRAILER_SIZE];
    const uint8_t *src = (const uint8_t *)mp + DIJUN_DMTA_MOD_TRAILER_OFFSET;
    for (size_t i = 0; i < sizeof(raw); ++i) {
        raw[i] = __atomic_load_n(&src[i], __ATOMIC_RELAXED);
    }
    (void)munmap(mp, 4096U);

    uint32_t t_magic = dmta_read_le32(raw + 0U);
    uint32_t t_ver = dmta_read_le32(raw + 4U);
    uint32_t t_crc = dmta_read_le32(raw + 60U);
    uint32_t t_w = dmta_read_le32(raw + 20U);
    uint32_t t_h = dmta_read_le32(raw + 24U);
    uint32_t t_s = dmta_read_le32(raw + 28U);
    int32_t t_fmt = (int32_t)dmta_read_le32(raw + 32U);
    uint32_t t_sz = dmta_read_le32(raw + 36U);
    uint64_t cand = ((uint64_t)dmta_read_le32(raw + 12U) << 32) | (uint64_t)dmta_read_le32(raw + 8U);
    if (t_magic != DIJUN_DMTA_MOD_TRAILER_MAGIC || t_ver != DIJUN_DMTA_MOD_TRAILER_VER ||
        dmta_crc32_ieee(raw, sizeof(raw) - 4U) != t_crc ||
        t_w != (uint32_t)bh->width || t_h != (uint32_t)bh->height || t_s != (uint32_t)bh->stride ||
        normalize_legacy_ohos_fmt(t_fmt) != normalize_legacy_ohos_fmt(bh->format) ||
        (uint64_t)t_sz != raw_cap || cand == DIJUN_DRM_FORMAT_MOD_LINEAR) {
        if (out_corrupt) *out_corrupt = 1;
        return 0;
    }
    if (out_mod) *out_mod = cand;
    return 1;
}

static uint64_t sanitize_bh_drm_modifier_ex(const dijun_ohos_buffer_handle_t *bh,
                                            int *out_was_rejected,
                                            int *out_dmta_fail) {
    if (out_was_rejected) *out_was_rejected = 0;
    if (out_dmta_fail) *out_dmta_fail = 0;
    if (!bh || bh->reserveFds > 16U || bh->reserveInts > 64U) {
        return DIJUN_DRM_FORMAT_MOD_LINEAR;
    }

    const int32_t *rints = &bh->reserve[bh->reserveFds];
    int has_cand = 0;
    int from_dmta = 0;
    uint64_t cand = DIJUN_DRM_FORMAT_MOD_LINEAR;
    if (bh->reserveInts >= 3U &&
        ((uint32_t)rints[0] == DIJUN_BH_RESERVE_MOD_MAGIC ||
         (uint32_t)rints[0] == DIJUN_BH_RESERVE_MOD_MAGIC_ALT)) {
        uint64_t lo = (uint32_t)rints[1];
        uint64_t hi = (uint32_t)rints[2];
        cand = (hi << 32) | lo;
        has_cand = 1;
    } else if (bh->reserveInts >= 2U) {
        uint64_t lo = (uint32_t)rints[0];
        uint64_t hi = (uint32_t)rints[1];
        uint64_t probe = (hi << 32) | lo;
        if ((probe >> 56) == 0x08ULL || (probe >> 48) == 0x0802ULL) {
            cand = probe;
            has_cand = 1;
        }
    }
    if (!has_cand && !bh_has_djmd_tag(bh) && bh->fd >= 0) {
        uint64_t dmta_mod = DIJUN_DRM_FORMAT_MOD_LINEAR;
        int dmta_corrupt = 0;
        if (probe_dmta_v4_modifier_trailer(bh, &dmta_mod, &dmta_corrupt)) {
            cand = dmta_mod;
            has_cand = 1;
            from_dmta = 1;
        } else if (dmta_corrupt) {
            if (out_was_rejected) *out_was_rejected = 1;
            if (out_dmta_fail) *out_dmta_fail = 1;
            dijun_trace_logf("WSI_DMTA_MOD_REJECT", bh->format,
                             "corrupt DMTA modifier trailer fd=%d %dx%d stride=%d fmt=%d",
                             bh->fd, bh->width, bh->height, bh->stride, bh->format);
            return DIJUN_DRM_FORMAT_MOD_LINEAR;
        }
    }
    if (!has_cand || cand == DIJUN_DRM_FORMAT_MOD_LINEAR) {
        return DIJUN_DRM_FORMAT_MOD_LINEAR;
    }
    if (dijun_dpu_d1p_is_mod_supported(bh->format, cand)) {
        return cand;
    }
    if (out_was_rejected) *out_was_rejected = 1;
    if (from_dmta && out_dmta_fail) *out_dmta_fail = 1;
    dijun_trace_logf("WSI_MOD_REJECT", bh->format,
                     "rejected non-DPU-D1+ modifier=0x%llx fmt=%d -> fallback LINEAR",
                     (unsigned long long)cand, bh->format);
    return DIJUN_DRM_FORMAT_MOD_LINEAR;
}

uint64_t dijun_ohos_sanitize_bh_drm_modifier(const dijun_ohos_buffer_handle_t *bh,
                                             int *out_was_rejected) {
    return sanitize_bh_drm_modifier_ex(bh, out_was_rejected, NULL);
}

static int is_yuv420_ohos_fmt(int32_t ohos_fmt) {
    return (ohos_fmt == DIJUN_OHOS_FMT_YCBCR_420_SP ||
            ohos_fmt == DIJUN_OHOS_FMT_YCRCB_420_SP ||
            ohos_fmt == DIJUN_OHOS_FMT_YCBCR_420_P  ||
            ohos_fmt == DIJUN_OHOS_FMT_YCRCB_420_P  ||
            ohos_fmt == DIJUN_OHOS_FMT_YCBCR_P010   ||
            ohos_fmt == DIJUN_OHOS_FMT_YCRCB_P010);
}

static uint64_t compute_yuv_total_for_slice_h(int32_t ohos_fmt, uint32_t stride_bytes,
                                              uint32_t height, uint32_t slice_h) {
    uint32_t eff_sh = (slice_h >= height) ? slice_h : height;
    uint64_t luma = (uint64_t)stride_bytes * (uint64_t)eff_sh;
    uint64_t chroma_h = ((uint64_t)height + 1ULL) / 2ULL;
    if (ohos_fmt == DIJUN_OHOS_FMT_YCBCR_420_SP ||
        ohos_fmt == DIJUN_OHOS_FMT_YCRCB_420_SP ||
        ohos_fmt == DIJUN_OHOS_FMT_YCBCR_P010 ||
        ohos_fmt == DIJUN_OHOS_FMT_YCRCB_P010) {
        return luma + (uint64_t)stride_bytes * chroma_h;
    }
    if (ohos_fmt == DIJUN_OHOS_FMT_YCBCR_420_P ||
        ohos_fmt == DIJUN_OHOS_FMT_YCRCB_420_P) {
        uint64_t uv_stride = (uint64_t)(stride_bytes / 2U);
        uint64_t cs_coded = uv_stride * (((uint64_t)eff_sh + 1ULL) / 2ULL);
        uint64_t cs_active = uv_stride * chroma_h;
        return luma + cs_coded + cs_active;
    }
    return (uint64_t)stride_bytes * (uint64_t)height;
}

static uint64_t compute_default_ohos_size(int32_t ohos_fmt, uint32_t stride_bytes, uint32_t height) {
    int32_t norm_fmt = normalize_legacy_ohos_fmt(ohos_fmt);
    if (norm_fmt == DIJUN_OHOS_FMT_BLOB) {
        return (uint64_t)stride_bytes;
    }
    return compute_yuv_total_for_slice_h(norm_fmt, stride_bytes, height, height);
}

static uint32_t extract_explicit_bh_slice_height(const dijun_ohos_buffer_handle_t *bh, uint32_t height) {
    if (!bh || bh->reserveFds > 16U || bh->reserveInts < 5U || bh->reserveInts > 64U) {
        return 0U;
    }
    uint32_t base = bh->reserveFds;
    int32_t magic = bh->reserve[base];
    if (magic != (int32_t)DIJUN_BH_RESERVE_MOD_MAGIC &&
        magic != (int32_t)DIJUN_BH_RESERVE_MOD_MAGIC_ALT) {
        return 0U;
    }
    int32_t raw_sh = bh->reserve[base + 4U];
    if (raw_sh >= (int32_t)height && (uint32_t)raw_sh <= height + 128U) {
        return (uint32_t)raw_sh;
    }
    return 0U;
}

/* Zero-side-effect, SIGBUS-safe reader for dijun_buffer_vdi's trailing 4KB 'DMTA' v4 page.
 * Returns 1 if the trailing page carries valid ('DMTA', v4) magic/version (proving buffer
 * originated from dijun_buffer_vdi even when OHOS Surface/BufferQueue IPC strips reserveInts),
 * and optionally extracts DMTA_KEY_DIJUN_SLICE_H (0x444A5348) via seqlock-verified read. */
static int probe_dmta_v4_tail_page(int fd,
                                   uint64_t fd_bytes,
                                   uint64_t raw_cap,
                                   uint32_t height,
                                   uint32_t *out_dmta_sh) {
    if (out_dmta_sh) {
        *out_dmta_sh = 0U;
    }
    if (fd < 0 || raw_cap < 8192ULL || (raw_cap & 4095ULL) != 0ULL || fd_bytes < raw_cap) {
        return 0;
    }
    uint64_t tail_off = raw_cap - 4096ULL;
    if (tail_off > (uint64_t)INT64_MAX) {
        return 0;
    }
    void *mp = mmap(NULL, 4096U, PROT_READ, MAP_SHARED, fd, (off_t)tail_off);
    if (mp == MAP_FAILED) {
        return 0;
    }
    const uint32_t *u32 = (const uint32_t *)mp;
    const uint8_t *bytes = (const uint8_t *)mp;
    uint32_t magic = __atomic_load_n(&u32[0], __ATOMIC_ACQUIRE);
    uint32_t ver = __atomic_load_n(&u32[1], __ATOMIC_ACQUIRE);
    if (magic != DIJUN_DMTA_V4_MAGIC || ver != DIJUN_DMTA_V4_VERSION) {
        (void)munmap(mp, 4096U);
        return 0;
    }

    uint32_t res0 = __atomic_load_n(&u32[6], __ATOMIC_ACQUIRE);
    uint32_t eff_arena = (res0 & DIJUN_DMTA_V4_FLAG_HAS_MOD_TRAILER)
        ? (DIJUN_DMTA_V4_ARENA_SIZE - DIJUN_DMTA_MOD_TRAILER_SIZE)
        : DIJUN_DMTA_V4_ARENA_SIZE;
    uint32_t parsed_sh = 0U;
    for (int attempt = 0; attempt < 4; ++attempt) {
        uint32_t seq1 = __atomic_load_n(&u32[3], __ATOMIC_ACQUIRE);
        if ((seq1 & 1U) != 0U) {
            continue;
        }
        uint32_t count = __atomic_load_n(&u32[4], __ATOMIC_ACQUIRE);
        uint32_t cand_sh = 0U;
        if (count <= DIJUN_DMTA_V4_MAX_KEYS) {
            for (uint32_t k = 0U; k < count; ++k) {
                const uint32_t *ent = u32 + 8U + k * 3U;
                uint32_t e_key = __atomic_load_n(&ent[0], __ATOMIC_RELAXED);
                uint32_t e_ol = __atomic_load_n(&ent[1], __ATOMIC_RELAXED);
                uint32_t e_flg = __atomic_load_n(&ent[2], __ATOMIC_RELAXED);
                uint32_t e_off = e_ol & 0xFFFFU;
                uint32_t e_len = (e_ol >> 16U) & 0xFFFFU;
                if (e_flg != DIJUN_DMTA_V4_ENTRY_ACTIVE || e_len < 4U) {
                    continue;
                }
                if (e_off + e_len > eff_arena) {
                    continue;
                }
                if (e_key == DIJUN_DMTA_KEY_DIJUN_SLICE_H) {
                    const uint8_t *vp = bytes + DIJUN_DMTA_V4_ARENA_OFFSET + e_off;
                    uint32_t sh = ((uint32_t)vp[0]) |
                                  ((uint32_t)vp[1] << 8U) |
                                  ((uint32_t)vp[2] << 16U) |
                                  ((uint32_t)vp[3] << 24U);
                    if (sh >= height && sh <= height + 128U) {
                        cand_sh = sh;
                    }
                }
            }
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t seq2 = __atomic_load_n(&u32[3], __ATOMIC_ACQUIRE);
        if (seq2 == seq1) {
            parsed_sh = cand_sh;
            break;
        }
    }

    (void)munmap(mp, 4096U);
    if (out_dmta_sh && parsed_sh > 0U) {
        *out_dmta_sh = parsed_sh;
    }
    return 1;
}

/* W48-P4 + W49B + #03-R3.5 DMTA v4: Resolve exact YUV slice_height UV offset and enforce
 * tail-page ('DMTA') & physical DMA-BUF EOF boundaries so Mali GPU never samples across
 * unmapped pages.
 * Note: dijun_buffer_vdi buffers (identified via 'DJMD' reserve tag OR trailing 4KB 'DMTA' v4
 * page when OHOS Surface/BufferQueue Binder IPC strips reserveInts) ALWAYS keep compact UV
 * offset (stride * height) even when USE_VIDEO_DECODER reserves align(height, 64) backing
 * capacity ahead of the DMTA page, unless reserve[base+4] or DMTA_KEY_DIJUN_SLICE_H explicitly
 * carries a coded slice_height > height that fits inside usable_pixel_cap. */
static int resolve_yuv_slice_and_alloc_bounds(const dijun_ohos_buffer_handle_t *bh,
                                              uint32_t stride_bytes,
                                              uint32_t height,
                                              uint64_t drm_mod,
                                              uint32_t *out_slice_h,
                                              uint32_t *out_alloc_sz) {
    int32_t norm_fmt = normalize_legacy_ohos_fmt(bh->format);
    uint64_t def_sz = compute_default_ohos_size(norm_fmt, stride_bytes, height);
    uint64_t fd_bytes = query_fd_byte_size(bh->fd);
    uint64_t bh_bytes = (bh->size > 0) ? (uint64_t)(uint32_t)bh->size : 0ULL;

    /* Fail-closed if a real backing fd is smaller than required pixel payload */
    if (fd_bytes > 0ULL && drm_mod == DIJUN_DRM_FORMAT_MOD_LINEAR && fd_bytes < def_sz) {
        dijun_trace_logf("WSI_OOB_REJECT", bh->format,
                         "rejecting undersized dmabuf fd=%d fd_bytes=%llu < def_sz=%llu (stride=%u h=%u)",
                         bh->fd, (unsigned long long)fd_bytes, (unsigned long long)def_sz,
                         stride_bytes, height);
        return -EINVAL;
    }

    uint64_t raw_cap = bh_bytes;
    if (fd_bytes > 0ULL && drm_mod == DIJUN_DRM_FORMAT_MOD_LINEAR &&
        (raw_cap == 0ULL || raw_cap > fd_bytes)) {
        raw_cap = fd_bytes;
    }
    if (raw_cap < def_sz && drm_mod == DIJUN_DRM_FORMAT_MOD_LINEAR) {
        raw_cap = (fd_bytes >= def_sz) ? fd_bytes : def_sz;
    }
    if (raw_cap == 0ULL) {
        raw_cap = (fd_bytes > 0ULL) ? fd_bytes : def_sz;
    }

    uint32_t slice_h = (norm_fmt == DIJUN_OHOS_FMT_BLOB) ? 1U : height;
    if (drm_mod == DIJUN_DRM_FORMAT_MOD_LINEAR && is_yuv420_ohos_fmt(norm_fmt)) {
        /* Exclude 4KB 'DMTA' tail metadata page from usable pixel ceiling when present */
        uint64_t tight_page_aligned = (def_sz + 4095ULL) & ~4095ULL;
        uint64_t usable_pixel_cap = raw_cap;
        if (raw_cap >= tight_page_aligned + 4096ULL) {
            if ((raw_cap & 4095ULL) == 0ULL && bh_bytes == tight_page_aligned + 4096ULL) {
                usable_pixel_cap = tight_page_aligned;
            } else if (fd_bytes >= raw_cap && (raw_cap & 4095ULL) == 0ULL && raw_cap > def_sz + 4096ULL) {
                usable_pixel_cap = raw_cap - 4096ULL;
            }
        }

        uint32_t dmta_sh = 0U;
        int has_dmta = probe_dmta_v4_tail_page(bh->fd, fd_bytes, raw_cap, height, &dmta_sh);
        if (has_dmta && raw_cap >= 8192ULL && usable_pixel_cap > raw_cap - 4096ULL) {
            usable_pixel_cap = raw_cap - 4096ULL;
        }

        uint32_t exp_sh = extract_explicit_bh_slice_height(bh, height);
        if (exp_sh > height) {
            /* Priority 1: Explicit BufferHandle::reserve[base+4] */
            uint64_t req = compute_yuv_total_for_slice_h(norm_fmt, stride_bytes, height, exp_sh);
            if (req <= usable_pixel_cap || (exp_sh > height && req <= raw_cap && fd_bytes == 0ULL)) {
                slice_h = exp_sh;
            } else {
                dijun_trace_logf("WSI_SLICE_CLAMP", (int32_t)exp_sh,
                                 "clamped explicit slice_height=%u -> %u to stay inside usable_cap=%llu",
                                 exp_sh, height, (unsigned long long)usable_pixel_cap);
            }
        } else if (dmta_sh > height) {
            /* Priority 2: Explicit DMTA_KEY_DIJUN_SLICE_H (0x444A5348) in 4KB 'DMTA' v4 tail page */
            uint64_t req = compute_yuv_total_for_slice_h(norm_fmt, stride_bytes, height, dmta_sh);
            if (req <= usable_pixel_cap) {
                slice_h = dmta_sh;
            } else {
                dijun_trace_logf("WSI_SLICE_CLAMP", (int32_t)dmta_sh,
                                 "clamped dmta slice_height=%u -> %u to stay inside usable_cap=%llu",
                                 dmta_sh, height, (unsigned long long)usable_pixel_cap);
            }
        } else if (bh_has_djmd_tag(bh) || has_dmta) {
            /* Priority 3: Confirmed dijun_buffer_vdi buffer ('DJMD' or 'DMTA' v4 tail page)
             * MUST keep compact slice_h = height even after Binder IPC strips reserveInts. */
            slice_h = height;
        } else {
            /* Priority 4: Detect unflagged external VPU coded-height buffers (16-row AVC or
             * 64-row HEVC/VP9/AV1) strictly when NOT allocated by dijun_buffer_vdi ('DJMD'/'DMTA')
             * and bh->size matches coded layout. */
            uint32_t cands[2] = { (height + 15U) & ~15U, (height + 63U) & ~63U };
            for (size_t i = 0; i < 2U; ++i) {
                uint32_t csh = cands[i];
                if (csh <= height) continue;
                uint64_t req_active_uv = compute_yuv_total_for_slice_h(norm_fmt, stride_bytes, height, csh);
                uint64_t req_full_coded = (uint64_t)stride_bytes * (uint64_t)csh +
                    (uint64_t)stride_bytes * (((uint64_t)csh + 1ULL) / 2ULL);
                if (bh_bytes > tight_page_aligned + 4096ULL &&
                    (bh_bytes == req_active_uv || bh_bytes == req_full_coded ||
                     usable_pixel_cap == ((req_active_uv + 4095ULL) & ~4095ULL) ||
                     usable_pixel_cap == ((req_full_coded + 4095ULL) & ~4095ULL)) &&
                    req_active_uv <= usable_pixel_cap) {
                    slice_h = csh;
                    break;
                }
            }
        }
    }

    if (raw_cap > (uint64_t)UINT32_MAX) {
        raw_cap = (uint64_t)UINT32_MAX;
    }
    *out_slice_h = slice_h;
    *out_alloc_sz = (uint32_t)raw_cap;
    return 0;
}

static void populate_nh(struct bionic_AHardwareBuffer *ahb, int dup_fd) {
    bionic_native_handle_t *nh = (bionic_native_handle_t *)ahb->nh_storage;
    nh->version = (int)sizeof(bionic_native_handle_t);
    nh->numFds = dup_fd >= 0 ? 1 : 0;
    nh->numInts = (int)(sizeof(dij_nh_ints_t) / sizeof(int32_t));
    int idx = 0;
    if (dup_fd >= 0) {
        nh->data[idx++] = dup_fd;
    }
    dij_nh_ints_t ints;
    memset(&ints, 0, sizeof(ints));
    ints.magic_tag = DIJUN_NH_MAGIC_TAG;
    ints.width = (int32_t)ahb->width;
    ints.height = (int32_t)ahb->height;
    ints.stride_px = (int32_t)ahb->stride;
    ints.stride_bytes = (int32_t)ahb->stride_bytes;
    ints.ohos_format = ahb->ohos_format;
    ints.android_format = (int32_t)ahb->android_format;
    ints.alloc_size = (int32_t)ahb->alloc_size;
    ints.usage_lo = (int32_t)(ahb->android_usage & 0xffffffffULL);
    ints.usage_hi = (int32_t)(ahb->android_usage >> 32);
    ints.id_lo = (int32_t)(ahb->buffer_id & 0xffffffffULL);
    ints.id_hi = (int32_t)(ahb->buffer_id >> 32);
    ints.mod_lo = (int32_t)(ahb->drm_modifier & 0xffffffffULL);
    ints.mod_hi = (int32_t)(ahb->drm_modifier >> 32);
    ints.layer_count = (int32_t)(ahb->layers ? ahb->layers : 1U);
    ints.slice_height = (int32_t)(ahb->slice_height ? ahb->slice_height : ahb->height);
    memcpy(&nh->data[idx], &ints, sizeof(ints));
    ahb->nh = nh;
}

bionic_AHardwareBuffer_t *dijun_ohos_wrap_native_buffer(void *oh_nb,
                                                        const dijun_ohos_buffer_handle_t *opt_bh) {
    dijun_ohos_wsi_init_default();
    const dijun_ohos_buffer_handle_t *bh = opt_bh;
    if (!bh && oh_nb) {
        void *resolved_sb = NULL;
        bh = resolve_ohos_buffer_handle(oh_nb, &resolved_sb);
        oh_nb = resolved_sb;
    }
    if (!bh || bh->width <= 0 || bh->height <= 0) {
        return NULL;
    }
    int dmta_fail = 0;
    uint64_t drm_mod = sanitize_bh_drm_modifier_ex(bh, NULL, &dmta_fail);
    if (dmta_fail) {
        return NULL;
    }
    struct bionic_AHardwareBuffer *ahb =
        (struct bionic_AHardwareBuffer *)calloc(1, sizeof(struct bionic_AHardwareBuffer));
    if (!ahb) return NULL;
    if (pthread_mutex_init(&ahb->map_lock, NULL) != 0) {
        free(ahb);
        return NULL;
    }

    __atomic_store_n(&ahb->refs, 1, __ATOMIC_RELAXED);
    ahb->width = (uint32_t)bh->width;
    ahb->height = (uint32_t)bh->height;
    ahb->layers = 1U;
    ahb->drm_modifier = drm_mod;
    uint32_t bpp = bytes_per_pixel_ohos(bh->format);
    if (bpp == 0U) bpp = 1U;

    uint32_t stride_bytes = 0U;
    if (bh->stride <= 0) {
        stride_bytes = ahb->width * bpp;
    } else {
        uint32_t raw_s = (uint32_t)bh->stride;
        /* Guard against pixel-vs-byte stride confusion on linear multi-byte formats */
        if (ahb->drm_modifier == DIJUN_DRM_FORMAT_MOD_LINEAR &&
            bpp > 1U && raw_s < ahb->width * bpp) {
            if (raw_s >= ahb->width) {
                stride_bytes = raw_s * bpp;
                dijun_trace_logf("WSI_STRIDE_FIX", (int32_t)raw_s,
                                 "promoted pixel stride=%u to byte pitch=%u (fmt=%d)",
                                 raw_s, stride_bytes, bh->format);
            } else {
                stride_bytes = ahb->width * bpp;
            }
        } else {
            stride_bytes = raw_s;
        }
    }
    ahb->stride_bytes = stride_bytes;
    ahb->stride = stride_bytes / bpp;
    if (ahb->stride == 0U) ahb->stride = ahb->width;
    ahb->ohos_format = normalize_legacy_ohos_fmt(bh->format);
    ahb->android_format = (uint32_t)dijun_fmt_ohos_to_android(ahb->ohos_format);
    ahb->ohos_usage = bh->usage;
    ahb->android_usage = dijun_usage_ohos_to_android(bh->usage);
    if (ahb->drm_modifier == DIJUN_DRM_FORMAT_MOD_LINEAR) {
        ahb->android_usage = (ahb->android_usage & ~DIJUN_AFRC_USAGE_CLEAR_MASK) | DIJUN_NO_AFBC_USAGE_FLAG;
    } else {
        ahb->android_usage &= ~(DIJUN_NO_AFBC_USAGE_MASK | DIJUN_AFRC_USAGE_CLEAR_MASK);
    }
    ahb->buffer_id = __atomic_fetch_add(&g_next_buf_id, 1ULL, __ATOMIC_RELAXED);
    uint32_t resolved_sh = ahb->height;
    uint32_t resolved_alloc = 0U;
    if (resolve_yuv_slice_and_alloc_bounds(bh, stride_bytes, ahb->height, ahb->drm_modifier,
                                           &resolved_sh, &resolved_alloc) != 0) {
        pthread_mutex_destroy(&ahb->map_lock);
        free(ahb);
        return NULL;
    }
    ahb->slice_height = resolved_sh;
    ahb->alloc_size = resolved_alloc;
    ahb->oh_nb = oh_nb;
    if (oh_nb && g_ops.nb_ref) {
        g_ops.nb_ref(oh_nb);
    }
    ahb->dmabuf_fd = (bh->fd >= 0) ? fcntl(bh->fd, F_DUPFD_CLOEXEC, 0) : -1;
    ahb->owns_fd = (ahb->dmabuf_fd >= 0) ? 1 : 0;
    populate_nh(ahb, ahb->dmabuf_fd);
    return ahb;
}

void *dijun_ohos_unwrap_native_buffer(bionic_AHardwareBuffer_t *ahb) {
    return ahb ? ahb->oh_nb : NULL;
}

bionic_ANativeWindowBuffer_t *dijun_ohos_wrap_buffer_to_nwb(void *oh_buf) {
    dijun_ohos_wsi_init_default();
    if (!oh_buf) return NULL;
    void *oh_nb = NULL;
    const dijun_ohos_buffer_handle_t *bh = resolve_ohos_buffer_handle(oh_buf, &oh_nb);
    if (!bh) return NULL;

    bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(oh_nb, bh);
    if (!ahb) return NULL;
    struct bionic_ANativeWindowBuffer *nwb =
        (struct bionic_ANativeWindowBuffer *)calloc(1, sizeof(struct bionic_ANativeWindowBuffer));
    if (!nwb) {
        dijun_ahb_release(ahb);
        return NULL;
    }
    nwb->common.magic = BIONIC_NATIVE_BUFFER_MAGIC;
    nwb->common.version = (int)sizeof(struct bionic_ANativeWindowBuffer);
    nwb->common.incRef = (void (*)(bionic_android_native_base_t *))dijun_tramp_wrap_host_fn((void *)wsi_inc_ref);
    nwb->common.decRef = (void (*)(bionic_android_native_base_t *))dijun_tramp_wrap_host_fn((void *)wsi_dec_ref);
    __atomic_store_n(&nwb->refs, 1, __ATOMIC_RELAXED);
    nwb->width = (int32_t)ahb->width;
    nwb->height = (int32_t)ahb->height;
    nwb->stride = (int32_t)ahb->stride;
    nwb->format = (int32_t)ahb->android_format;
    nwb->usage_deprecated = (int32_t)(ahb->android_usage & 0xffffffffULL);
    nwb->layerCount = 1U;
    nwb->usage = ahb->android_usage;
    nwb->handle = ahb->nh;
    nwb->ahb = ahb;
    nwb->dmabuf_fd = ahb->dmabuf_fd;
    nwb->alloc_size = ahb->alloc_size;
    nwb->ohos_format = ahb->ohos_format;
    nwb->ohos_usage = ahb->ohos_usage;
    nwb->buffer_id = ahb->buffer_id;
    return nwb;
}

void dijun_ohos_release_nwb(bionic_ANativeWindowBuffer_t *nwb) {
    if (nwb) wsi_dec_ref(&nwb->common);
}

bionic_native_handle_t *dijun_ohos_native_handle_from_oh(void *oh_buf_or_bh, bionic_AHardwareBuffer_t **out_ahb) {
    if (out_ahb) *out_ahb = NULL;
    dijun_ohos_wsi_init_default();
    if (!oh_buf_or_bh) return NULL;
    void *oh_nb = NULL;
    const dijun_ohos_buffer_handle_t *bh = resolve_ohos_buffer_handle(oh_buf_or_bh, &oh_nb);
    if (!bh) return NULL;
    bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(oh_nb, bh);
    if (!ahb) return NULL;
    if (out_ahb) *out_ahb = ahb;
    return ahb->nh;
}

static void dijun_ahb_acquire(bionic_AHardwareBuffer_t *ahb) {
    if (!ahb) return;
    __atomic_fetch_add(&ahb->refs, 1, __ATOMIC_RELAXED);
}

static int dijun_ahb_unlock(bionic_AHardwareBuffer_t *ahb, int32_t *fence);

static void dijun_ahb_release(bionic_AHardwareBuffer_t *ahb) {
    if (!ahb) return;
    if (__atomic_fetch_sub(&ahb->refs, 1, __ATOMIC_ACQ_REL) == 1) {
        (void)dijun_ahb_unlock(ahb, NULL);
        if (ahb->owns_fd && ahb->dmabuf_fd >= 0) {
            close(ahb->dmabuf_fd);
            ahb->dmabuf_fd = -1;
        }
        if (ahb->oh_nb && g_ops.nb_unref) {
            g_ops.nb_unref(ahb->oh_nb);
            ahb->oh_nb = NULL;
        }
        pthread_mutex_destroy(&ahb->map_lock);
        free(ahb);
    }
}

static int dijun_ahb_allocate(const bionic_AHardwareBuffer_Desc_t *desc,
                              bionic_AHardwareBuffer_t **out_ahb) {
    if (!desc || !out_ahb || desc->width == 0 || desc->height == 0) {
        return -EINVAL;
    }
    *out_ahb = NULL;
    dijun_ohos_wsi_init_default();

    int32_t oh_fmt = dijun_fmt_android_to_ohos((int32_t)desc->format);
    uint64_t oh_usage = dijun_usage_android_to_ohos(desc->usage);
    if (g_ops.nb_alloc && g_ops.nb_get_buffer_handle) {
        dijun_ohos_native_buffer_config_t cfg;
        cfg.width = (int32_t)desc->width;
        cfg.height = (int32_t)desc->height;
        cfg.format = oh_fmt;
        cfg.usage = (int32_t)(oh_usage & 0xffffffffULL);
        cfg.stride = 0;
        void *nb = g_ops.nb_alloc(&cfg);
        if (nb) {
            const dijun_ohos_buffer_handle_t *bh = g_ops.nb_get_buffer_handle(nb);
            bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(nb, bh);
            if (g_ops.nb_unref) g_ops.nb_unref(nb);
            if (ahb) {
                ahb->layers = desc->layers ? desc->layers : 1U;
                *out_ahb = ahb;
                dijun_trace_logf("AHB_ALLOC", 0, "oh_nb %ux%u fmt=%d fd=%d",
                                 desc->width, desc->height, oh_fmt, ahb->dmabuf_fd);
                return 0;
            }
        }
    }

    /* Offline / /dev/dma_heap fallback aligned to OS4 mapper.xring.so LCM(64,bpp) / 128B / 256B */
    uint32_t bpp = bytes_per_pixel_ohos(oh_fmt);
    if (bpp == 0U) bpp = 1U;
    uint32_t stride_bytes = 0U;
    uint32_t stride_px = desc->width;
    if (oh_fmt == DIJUN_OHOS_FMT_BLOB) {
        stride_bytes = desc->width;
        stride_px = desc->width;
    } else if (oh_fmt == DIJUN_OHOS_FMT_YCBCR_420_P || oh_fmt == DIJUN_OHOS_FMT_YCRCB_420_P) {
        stride_bytes = (desc->width + 255U) & ~255U;
        stride_px = stride_bytes;
    } else if (is_yuv420_ohos_fmt(oh_fmt)) {
        uint64_t raw_b = (uint64_t)desc->width * (uint64_t)bpp;
        stride_bytes = (uint32_t)((raw_b + 127ULL) & ~127ULL);
        stride_px = stride_bytes / bpp;
    } else if (bpp == 3U) {
        /* LCM(64B, 3Bpp) = 192B (64px) for RGB_888 */
        uint64_t raw_b = (uint64_t)desc->width * 3ULL;
        uint64_t rem = raw_b % 192ULL;
        stride_bytes = (uint32_t)(rem == 0ULL ? raw_b : (raw_b + (192ULL - rem)));
        stride_px = stride_bytes / 3U;
    } else {
        uint64_t raw_b = (uint64_t)desc->width * (uint64_t)bpp;
        stride_bytes = (uint32_t)((raw_b + 63ULL) & ~63ULL);
        stride_px = stride_bytes / bpp;
    }
    size_t sz = (size_t)compute_default_ohos_size(oh_fmt, stride_bytes, desc->height);
    sz = (sz + 4095U) & ~(size_t)4095U;
    if (sz < 4096U) sz = 4096U;

    int fd = -1;
    int hfd = open("/dev/dma_heap/system", O_RDONLY | O_CLOEXEC);
    if (hfd >= 0) {
        struct dma_heap_allocation_data req;
        memset(&req, 0, sizeof(req));
        req.len = sz;
        req.fd_flags = O_RDWR | O_CLOEXEC;
        if (ioctl(hfd, DMA_HEAP_IOCTL_ALLOC, &req) == 0) {
            fd = (int)req.fd;
        }
        close(hfd);
    }
    if (fd < 0) {
        /* Safe memfd fallback so non-privileged unit probes also succeed */
        fd = memfd_create("dijun_ahb_fallback", MFD_CLOEXEC);
        if (fd < 0 || ftruncate(fd, (off_t)sz) != 0) {
            if (fd >= 0) close(fd);
            return -ENOMEM;
        }
    }
    struct bionic_AHardwareBuffer *ahb =
        (struct bionic_AHardwareBuffer *)calloc(1, sizeof(struct bionic_AHardwareBuffer));
    if (!ahb) {
        close(fd);
        return -ENOMEM;
    }
    if (pthread_mutex_init(&ahb->map_lock, NULL) != 0) {
        free(ahb);
        close(fd);
        return -ENOMEM;
    }
    __atomic_store_n(&ahb->refs, 1, __ATOMIC_RELAXED);
    ahb->width = desc->width;
    ahb->height = desc->height;
    ahb->layers = desc->layers ? desc->layers : 1U;
    ahb->stride = stride_px;
    ahb->stride_bytes = stride_bytes;
    ahb->drm_modifier = DIJUN_DRM_FORMAT_MOD_LINEAR;
    ahb->ohos_format = oh_fmt;
    ahb->android_format = desc->format;
    ahb->ohos_usage = oh_usage;
    ahb->android_usage = (desc->usage & ~DIJUN_AFRC_USAGE_CLEAR_MASK) | DIJUN_NO_AFBC_USAGE_FLAG;
    ahb->buffer_id = __atomic_fetch_add(&g_next_buf_id, 1ULL, __ATOMIC_RELAXED);
    ahb->alloc_size = (uint32_t)sz;
    ahb->dmabuf_fd = fd;
    ahb->owns_fd = 1;
    populate_nh(ahb, fd);
    *out_ahb = ahb;
    return 0;
}

static void dijun_ahb_describe(const bionic_AHardwareBuffer_t *ahb,
                               bionic_AHardwareBuffer_Desc_t *out_desc) {
    if (!ahb || !out_desc) return;
    memset(out_desc, 0, sizeof(*out_desc));
    out_desc->width = ahb->width;
    out_desc->height = ahb->height;
    out_desc->layers = ahb->layers ? ahb->layers : 1U;
    out_desc->format = ahb->android_format;
    out_desc->usage = ahb->android_usage;
    out_desc->stride = ahb->stride;
}

static int dijun_ahb_get_id(const bionic_AHardwareBuffer_t *ahb, uint64_t *out_id) {
    if (!ahb || !out_id) return -EINVAL;
    *out_id = ahb->buffer_id;
    return 0;
}

static const bionic_native_handle_t *dijun_ahb_get_native_handle(const bionic_AHardwareBuffer_t *ahb) {
    return ahb ? ahb->nh : NULL;
}

static int wsi_wait_and_close_acquire_fence(int32_t fence, int timeout_ms, const char *caller) {
    if (fence < 0) return 0;
    int ret = 0;
    int rem_ms = (timeout_ms > 0) ? timeout_ms : 0;
    struct timespec ts_end;
    int have_deadline = (clock_gettime(CLOCK_MONOTONIC, &ts_end) == 0);
    if (have_deadline) {
        ts_end.tv_sec += rem_ms / 1000;
        ts_end.tv_nsec += (long)(rem_ms % 1000) * 1000000L;
        if (ts_end.tv_nsec >= 1000000000L) {
            ts_end.tv_sec += 1;
            ts_end.tv_nsec -= 1000000000L;
        }
    }
    for (;;) {
        struct pollfd pfd;
        pfd.fd = fence;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, rem_ms);
        if (rc > 0) {
            if ((pfd.revents & POLLIN) != 0) {
                ret = 0;
            } else {
                int err = (pfd.revents & POLLNVAL) ? EBADF : EIO;
                dijun_trace_logf("WSI_FENCE_ERR", err, "%s acquire_fence=%d revents=0x%x",
                                 caller, fence, (unsigned)pfd.revents);
                ret = -err;
            }
            break;
        }
        if (rc == 0) {
            dijun_trace_logf("WSI_FENCE_TIMEOUT", ETIMEDOUT, "%s acquire_fence=%d timeout=%dms",
                             caller, fence, timeout_ms);
            ret = -ETIMEDOUT;
            break;
        }
        if (errno == EINTR) {
            if (have_deadline) {
                struct timespec ts_now;
                if (clock_gettime(CLOCK_MONOTONIC, &ts_now) != 0) {
                    ret = -ETIMEDOUT;
                    break;
                }
                int64_t diff_ms = ((int64_t)ts_end.tv_sec - (int64_t)ts_now.tv_sec) * 1000LL +
                                  ((int64_t)ts_end.tv_nsec - (int64_t)ts_now.tv_nsec) / 1000000LL;
                if (diff_ms <= 0) {
                    dijun_trace_logf("WSI_FENCE_TIMEOUT", ETIMEDOUT, "%s acquire_fence=%d timeout=%dms",
                                     caller, fence, timeout_ms);
                    ret = -ETIMEDOUT;
                    break;
                }
                rem_ms = (int)diff_ms;
            }
            continue;
        }
        int err = errno;
        dijun_trace_logf("WSI_FENCE_ERR", err, "%s acquire_fence=%d poll_errno=%d",
                         caller, fence, err);
        ret = -err;
        break;
    }
    if (ret != -EBADF) close(fence);
    return ret;
}

static void wsi_dmabuf_sync(int fd, uint64_t flags) {
#ifdef DMA_BUF_IOCTL_SYNC
    if (fd < 0) return;
    struct dma_buf_sync sync_arg = { .flags = flags };
    for (int i = 0; i < 4; ++i) {
        if (ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync_arg) == 0 || errno != EINTR) {
            break;
        }
    }
#else
    (void)fd;
    (void)flags;
#endif
}

static int dijun_ahb_lock(bionic_AHardwareBuffer_t *ahb, uint64_t usage, int32_t fence,
                          const void *rect, void **out_vaddr) {
    (void)rect;
    if (!ahb || !out_vaddr) {
        if (fence >= 0) close(fence);
        return -EINVAL;
    }
    int frc = wsi_wait_and_close_acquire_fence(fence, 3000, "dijun_ahb_lock");
    if (frc == -ETIMEDOUT) {
        return -ETIMEDOUT;
    }
    int want_write = (usage & BIONIC_AHB_USAGE_CPU_WRITE_MASK) ? 1 : 0;
#ifdef DMA_BUF_IOCTL_SYNC
    uint64_t sync_dir = want_write ? DMA_BUF_SYNC_RW : DMA_BUF_SYNC_READ;
#else
    uint64_t sync_dir = 0ULL;
#endif
    pthread_mutex_lock(&ahb->map_lock);
    if (ahb->mapped_ptr) {
        if (!ahb->mapped_via_nb) {
            int upgraded = 0;
            if (want_write && !ahb->mapped_writable) {
                if (ahb->dmabuf_fd < 0 || ahb->mapped_size == 0) {
                    pthread_mutex_unlock(&ahb->map_lock);
                    return -EINVAL;
                }
                void *nm = mmap(NULL, ahb->mapped_size, PROT_READ | PROT_WRITE, MAP_SHARED, ahb->dmabuf_fd, 0);
                if (nm == MAP_FAILED) {
                    int err = errno;
                    pthread_mutex_unlock(&ahb->map_lock);
                    return -err;
                }
#ifdef DMA_BUF_IOCTL_SYNC
                wsi_dmabuf_sync(ahb->dmabuf_fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
#endif
                munmap(ahb->mapped_ptr, ahb->mapped_size);
                ahb->mapped_ptr = nm;
                ahb->mapped_writable = 1;
                upgraded = 1;
            }
#ifdef DMA_BUF_IOCTL_SYNC
            if (!upgraded && ahb->dmabuf_fd >= 0) {
                wsi_dmabuf_sync(ahb->dmabuf_fd,
                                DMA_BUF_SYNC_END | (ahb->mapped_dirty ? DMA_BUF_SYNC_RW : DMA_BUF_SYNC_READ));
            }
#else
            (void)upgraded;
#endif
            if (want_write) ahb->mapped_dirty = 1;
            if (ahb->dmabuf_fd >= 0) {
#ifdef DMA_BUF_IOCTL_SYNC
                wsi_dmabuf_sync(ahb->dmabuf_fd, DMA_BUF_SYNC_START | sync_dir);
#endif
            }
        }
        *out_vaddr = ahb->mapped_ptr;
        pthread_mutex_unlock(&ahb->map_lock);
        return 0;
    }
    if (ahb->oh_nb && g_ops.nb_map) {
        void *p = NULL;
        if (g_ops.nb_map(ahb->oh_nb, &p) == 0 && p) {
            ahb->mapped_ptr = p;
            ahb->mapped_size = ahb->alloc_size;
            ahb->mapped_via_nb = 1;
            ahb->mapped_writable = want_write;
            ahb->mapped_dirty = want_write;
            *out_vaddr = p;
            pthread_mutex_unlock(&ahb->map_lock);
            return 0;
        }
    }
    if (ahb->dmabuf_fd < 0 || ahb->alloc_size == 0) {
        pthread_mutex_unlock(&ahb->map_lock);
        return -EINVAL;
    }
    int prot = PROT_READ | (want_write ? PROT_WRITE : 0);
    void *m = mmap(NULL, ahb->alloc_size, prot, MAP_SHARED, ahb->dmabuf_fd, 0);
    if (m == MAP_FAILED) {
        int err = errno;
        pthread_mutex_unlock(&ahb->map_lock);
        return -err;
    }
#ifdef DMA_BUF_IOCTL_SYNC
    wsi_dmabuf_sync(ahb->dmabuf_fd, DMA_BUF_SYNC_START | sync_dir);
#else
    (void)sync_dir;
#endif
    ahb->mapped_ptr = m;
    ahb->mapped_size = ahb->alloc_size;
    ahb->mapped_via_nb = 0;
    ahb->mapped_writable = want_write;
    ahb->mapped_dirty = want_write;
    *out_vaddr = m;
    pthread_mutex_unlock(&ahb->map_lock);
    return 0;
}

static int dijun_ahb_unlock(bionic_AHardwareBuffer_t *ahb, int32_t *fence) {
    if (fence) *fence = -1;
    if (!ahb) return -EINVAL;
    pthread_mutex_lock(&ahb->map_lock);
    if (ahb->mapped_ptr && ahb->mapped_ptr != MAP_FAILED) {
        if (ahb->mapped_via_nb && ahb->oh_nb && g_ops.nb_unmap) {
            g_ops.nb_unmap(ahb->oh_nb);
        } else {
#ifdef DMA_BUF_IOCTL_SYNC
            wsi_dmabuf_sync(ahb->dmabuf_fd,
                            DMA_BUF_SYNC_END | (ahb->mapped_dirty ? DMA_BUF_SYNC_RW : DMA_BUF_SYNC_READ));
#endif
            munmap(ahb->mapped_ptr, ahb->mapped_size);
        }
        ahb->mapped_ptr = NULL;
        ahb->mapped_size = 0;
        ahb->mapped_via_nb = 0;
        ahb->mapped_writable = 0;
        ahb->mapped_dirty = 0;
    }
    pthread_mutex_unlock(&ahb->map_lock);
    return 0;
}

/* =========================================================================
 * ANativeWindow zero-copy bridge (all 18 Mali symbols)
 * ========================================================================= */

static int32_t dijun_anw_setSwapInterval(bionic_ANativeWindow_t *w, int32_t interval);
static int32_t dijun_anw_query(const bionic_ANativeWindow_t *w, int what, int *value);
static int32_t dijun_anw_dequeueBuffer(bionic_ANativeWindow_t *w,
                                       bionic_ANativeWindowBuffer_t **out_buf,
                                       int *out_fence_fd);
static int32_t dijun_anw_queueBuffer(bionic_ANativeWindow_t *w,
                                     bionic_ANativeWindowBuffer_t *buf,
                                     int fence_fd);
static int32_t dijun_anw_cancelBuffer(bionic_ANativeWindow_t *w,
                                      bionic_ANativeWindowBuffer_t *buf,
                                      int fence_fd);
static int32_t dijun_anw_setBuffersDimensions(bionic_ANativeWindow_t *w, int32_t width, int32_t height);
static int32_t dijun_anw_setBuffersFormat(bionic_ANativeWindow_t *w, int32_t format);
static int32_t dijun_anw_setBuffersTransform(bionic_ANativeWindow_t *w, int32_t transform);
static int32_t dijun_anw_setUsage(bionic_ANativeWindow_t *w, uint64_t usage);
static int32_t dijun_anw_setSharedBufferMode(bionic_ANativeWindow_t *w, int shared);

static int dijun_anw_vperform(struct bionic_ANativeWindow *w, int operation, va_list ap) {
    if (!w) return -EINVAL;
    switch (operation) {
    case 0: { /* NATIVE_WINDOW_SET_USAGE */
        int u = va_arg(ap, int);
        return dijun_anw_setUsage(w, (uint64_t)(uint32_t)u);
    }
    case 4: { /* NATIVE_WINDOW_SET_BUFFER_COUNT */
        (void)va_arg(ap, int);
        return 0;
    }
    case 5: { /* NATIVE_WINDOW_SET_BUFFERS_GEOMETRY (deprecated) */
        int width = va_arg(ap, int);
        int height = va_arg(ap, int);
        int fmt = va_arg(ap, int);
        int rc = 0;
        if (width > 0 && height > 0) {
            rc = dijun_anw_setBuffersDimensions(w, width, height);
            if (rc != 0) return rc;
        }
        if (fmt != 0) {
            rc = dijun_anw_setBuffersFormat(w, fmt);
        }
        return rc;
    }
    case 6: { /* NATIVE_WINDOW_SET_BUFFERS_TRANSFORM */
        int tf = va_arg(ap, int);
        return dijun_anw_setBuffersTransform(w, tf);
    }
    case 8: { /* NATIVE_WINDOW_SET_BUFFERS_DIMENSIONS */
        int width = va_arg(ap, int);
        int height = va_arg(ap, int);
        return dijun_anw_setBuffersDimensions(w, width, height);
    }
    case 9: { /* NATIVE_WINDOW_SET_BUFFERS_FORMAT */
        int fmt = va_arg(ap, int);
        return dijun_anw_setBuffersFormat(w, fmt);
    }
    case 19: { /* NATIVE_WINDOW_SET_BUFFERS_DATASPACE */
        int ds = va_arg(ap, int);
        __atomic_store_n(&w->dataspace, ds, __ATOMIC_RELAXED);
        return 0;
    }
    case 20: { /* NATIVE_WINDOW_SET_SURFACE_DAMAGE */
        const int32_t *rects = va_arg(ap, const int32_t *);
        size_t n = va_arg(ap, size_t);
        dijun_ohos_rect_t converted[DIJUN_ANW_MAX_SLOTS];
        int32_t cnt = 0;
        if (rects && n > 0U && n <= DIJUN_ANW_MAX_SLOTS) {
            int ok = 1;
            for (size_t i = 0; i < n; ++i) {
                const int32_t *r = rects + (i * 4U);
                int64_t rw = (int64_t)r[2] - (int64_t)r[0];
                int64_t rh = (int64_t)r[3] - (int64_t)r[1];
                if (rw <= 0 || rh <= 0 || rw > 0x7fffffffLL || rh > 0x7fffffffLL) {
                    ok = 0;
                    break;
                }
                converted[i].x = r[0];
                converted[i].y = r[1];
                converted[i].w = (uint32_t)rw;
                converted[i].h = (uint32_t)rh;
            }
            if (ok) {
                cnt = (int32_t)n;
            }
        }
        pthread_mutex_lock(&w->slot_lock);
        w->damage_rect_count = cnt;
        if (cnt > 0) {
            memcpy(w->damage_rects, converted, (size_t)cnt * sizeof(dijun_ohos_rect_t));
        }
        pthread_mutex_unlock(&w->slot_lock);
        return 0;
    }
    case 21: { /* NATIVE_WINDOW_SET_SHARED_BUFFER_MODE */
        int sh = va_arg(ap, int);
        return dijun_anw_setSharedBufferMode(w, sh);
    }
    case 22: { /* NATIVE_WINDOW_SET_AUTO_REFRESH */
        (void)va_arg(ap, int);
        return 0;
    }
    case 23: { /* NATIVE_WINDOW_GET_REFRESH_CYCLE_DURATION */
        int64_t *out = va_arg(ap, int64_t *);
        if (out) *out = 8333333LL;
        return 0;
    }
    case 28: { /* NATIVE_WINDOW_GET_WIDE_COLOR_SUPPORT */
        uint8_t *out = va_arg(ap, uint8_t *);
        if (out) *out = 1U;
        return 0;
    }
    case 29: { /* NATIVE_WINDOW_GET_HDR_SUPPORT */
        uint8_t *out = va_arg(ap, uint8_t *);
        if (out) *out = 1U;
        return 0;
    }
    case 30: { /* NATIVE_WINDOW_SET_USAGE64 */
        uint64_t u = va_arg(ap, uint64_t);
        return dijun_anw_setUsage(w, u);
    }
    case 31: { /* NATIVE_WINDOW_GET_CONSUMER_USAGE64 */
        uint64_t *out = va_arg(ap, uint64_t *);
        uint64_t u = __atomic_load_n(&w->cached_usage, __ATOMIC_RELAXED);
        if (out) {
            *out = u ? u : (BIONIC_AHB_USAGE_GPU_FRAMEBUFFER |
                            BIONIC_AHB_USAGE_GPU_SAMPLED |
                            BIONIC_AHB_USAGE_COMPOSER_OVERLAY);
        }
        return 0;
    }
    default:
        return 0;
    }
}

static int dijun_anw_perform(struct bionic_ANativeWindow *w, int operation, ...) {
    va_list ap;
    va_start(ap, operation);
    int rc = dijun_anw_vperform(w, operation, ap);
    va_end(ap);
    return rc;
}

bionic_ANativeWindow_t *dijun_ohos_wrap_window(void *ohnw) {
    dijun_ohos_wsi_init_default();
    if (!ohnw) return NULL;
    struct bionic_ANativeWindow *anw =
        (struct bionic_ANativeWindow *)calloc(1, sizeof(struct bionic_ANativeWindow));
    if (!anw) return NULL;

    anw->common.magic = BIONIC_NATIVE_WINDOW_MAGIC;
    anw->common.version = (int)sizeof(struct bionic_ANativeWindow);
    anw->common.incRef = (void (*)(bionic_android_native_base_t *))dijun_tramp_wrap_host_fn((void *)wsi_inc_ref);
    anw->common.decRef = (void (*)(bionic_android_native_base_t *))dijun_tramp_wrap_host_fn((void *)wsi_dec_ref);
    anw->minSwapInterval = 0;
    anw->maxSwapInterval = 1;
    anw->xdpi = 120.0f;
    anw->ydpi = 120.0f;
    anw->setSwapInterval = (int (*)(struct bionic_ANativeWindow *, int))dijun_tramp_wrap_host_fn((void *)dijun_anw_setSwapInterval);
    anw->query = (int (*)(const struct bionic_ANativeWindow *, int, int *))dijun_tramp_wrap_host_fn((void *)dijun_anw_query);
    anw->perform = (int (*)(struct bionic_ANativeWindow *, int, ...))dijun_tramp_wrap_host_fn((void *)dijun_anw_perform);
    anw->dequeueBuffer = (int (*)(struct bionic_ANativeWindow *, struct bionic_ANativeWindowBuffer **, int *))dijun_tramp_wrap_host_fn((void *)dijun_anw_dequeueBuffer);
    anw->queueBuffer = (int (*)(struct bionic_ANativeWindow *, struct bionic_ANativeWindowBuffer *, int))dijun_tramp_wrap_host_fn((void *)dijun_anw_queueBuffer);
    anw->cancelBuffer = (int (*)(struct bionic_ANativeWindow *, struct bionic_ANativeWindowBuffer *, int))dijun_tramp_wrap_host_fn((void *)dijun_anw_cancelBuffer);
    pthread_mutex_init(&anw->slot_lock, NULL);

    __atomic_store_n(&anw->refs, 1, __ATOMIC_RELAXED);
    anw->oh_nw = ohnw;
    anw->swap_interval = 1;
    anw->cached_format = BIONIC_AHB_FMT_R8G8B8A8_UNORM;
    anw->cached_usage = BIONIC_AHB_USAGE_GPU_FRAMEBUFFER | BIONIC_AHB_USAGE_GPU_SAMPLED;
    anw->dataspace = 0x08810000;

    if (g_ops.nw_ref) {
        g_ops.nw_ref(ohnw);
    }
    /* Apply safe 0x0 -> 1x1 buffer geometry clamp */
    if (g_ops.nw_handle_opt) {
        int32_t fmt = 0, w = 0, h = 0;
        if (g_ops.nw_handle_opt(ohnw, DIJUN_OHOS_GET_FORMAT, &fmt) == 0 && fmt >= 0) {
            anw->cached_format = dijun_fmt_ohos_to_android(fmt);
        }
        int r = g_ops.nw_handle_opt(ohnw, DIJUN_OHOS_GET_BUFFER_GEOMETRY, &h, &w);
        if (r != 0 || w <= 0 || h <= 0) {
            w = 1;
            h = 1;
            g_ops.nw_handle_opt(ohnw, DIJUN_OHOS_SET_BUFFER_GEOMETRY, w, h);
            dijun_trace_logf("WSI_CLAMP", 0, "clamped 0x0 OHNativeWindow to 1x1");
        }
        anw->cached_width = w;
        anw->cached_height = h;
        /* W48-P3: Never clobber existing OHNativeWindow transform with SET_TRANSFORM=0 on wrap;
         * read current transform passively so video rotation survives resolution switches. */
        int32_t init_oh_t = 0;
        if (g_ops.nw_handle_opt(ohnw, DIJUN_OHOS_GET_TRANSFORM, &init_oh_t) == 0) {
            anw->transform = dijun_transform_ohos_to_android(init_oh_t);
        }
    } else {
        anw->cached_width = 1;
        anw->cached_height = 1;
    }
    return anw;
}

void *dijun_ohos_unwrap_window(bionic_ANativeWindow_t *anw) {
    return anw ? anw->oh_nw : NULL;
}

void dijun_ohos_release_wrapped_window(bionic_ANativeWindow_t *anw) {
    if (!anw) return;
    if (__atomic_fetch_sub(&anw->refs, 1, __ATOMIC_ACQ_REL) == 1) {
        pthread_mutex_lock(&anw->slot_lock);
        for (size_t i = 0; i < DIJUN_ANW_MAX_SLOTS; ++i) {
            struct bionic_ANativeWindowBuffer *s_nwb = anw->slot_nwb[i];
            anw->slot_nwb[i] = NULL;
            anw->slot_oh_nwb[i] = NULL;
            if (s_nwb) {
                wsi_dec_ref(&s_nwb->common);
            }
        }
        pthread_mutex_unlock(&anw->slot_lock);
        pthread_mutex_destroy(&anw->slot_lock);
        if (anw->oh_nw && g_ops.nw_unref) {
            g_ops.nw_unref(anw->oh_nw);
            anw->oh_nw = NULL;
        }
        free(anw);
    }
}

static void dijun_anw_acquire(bionic_ANativeWindow_t *w) {
    if (w) __atomic_fetch_add(&w->refs, 1, __ATOMIC_RELAXED);
}

static void dijun_anw_release(bionic_ANativeWindow_t *w) {
    dijun_ohos_release_wrapped_window(w);
}

static void sync_window_dims(bionic_ANativeWindow_t *w) {
    if (!w || !w->oh_nw || !g_ops.nw_handle_opt) return;
    int32_t nw_w = 0, nw_h = 0;
    if (g_ops.nw_handle_opt(w->oh_nw, DIJUN_OHOS_GET_BUFFER_GEOMETRY, &nw_h, &nw_w) == 0 &&
        nw_w > 0 && nw_h > 0) {
        __atomic_store_n(&w->cached_width, nw_w, __ATOMIC_RELAXED);
        __atomic_store_n(&w->cached_height, nw_h, __ATOMIC_RELAXED);
    }
}

static int32_t dijun_anw_getWidth(bionic_ANativeWindow_t *w) {
    if (!w) return -EINVAL;
    sync_window_dims(w);
    return __atomic_load_n(&w->cached_width, __ATOMIC_RELAXED);
}

static int32_t dijun_anw_getHeight(bionic_ANativeWindow_t *w) {
    if (!w) return -EINVAL;
    sync_window_dims(w);
    return __atomic_load_n(&w->cached_height, __ATOMIC_RELAXED);
}

static int32_t dijun_anw_getFormat(bionic_ANativeWindow_t *w) {
    if (!w) return -EINVAL;
    if (w->oh_nw && g_ops.nw_handle_opt) {
        int32_t fmt = -1;
        if (g_ops.nw_handle_opt(w->oh_nw, DIJUN_OHOS_GET_FORMAT, &fmt) == 0 && fmt >= 0) {
            __atomic_store_n(&w->cached_format, dijun_fmt_ohos_to_android(fmt), __ATOMIC_RELAXED);
        }
    }
    return __atomic_load_n(&w->cached_format, __ATOMIC_RELAXED);
}

static int32_t dijun_anw_setBuffersDimensions(bionic_ANativeWindow_t *w, int32_t width, int32_t height) {
    if (!w) return -EINVAL;
    if (width <= 0) width = 1;
    if (height <= 0) height = 1;
    __atomic_store_n(&w->cached_width, width, __ATOMIC_RELAXED);
    __atomic_store_n(&w->cached_height, height, __ATOMIC_RELAXED);
    if (w->oh_nw && g_ops.nw_handle_opt) {
        return g_ops.nw_handle_opt(w->oh_nw, DIJUN_OHOS_SET_BUFFER_GEOMETRY, width, height);
    }
    return 0;
}

static int32_t dijun_anw_setBuffersFormat(bionic_ANativeWindow_t *w, int32_t format) {
    if (!w) return -EINVAL;
    if (format > 0) __atomic_store_n(&w->cached_format, format, __ATOMIC_RELAXED);
    if (w->oh_nw && g_ops.nw_handle_opt && format > 0) {
        int32_t oh_fmt = dijun_fmt_android_to_ohos(format);
        return g_ops.nw_handle_opt(w->oh_nw, DIJUN_OHOS_SET_FORMAT, oh_fmt);
    }
    return 0;
}

/* W48-P3: Complete dihedral D4 bidirectional mapping between Android HAL_TRANSFORM_*
 * (CW rotation applied AFTER flip: 0=NONE, 1=FLIP_H, 2=FLIP_V, 3=ROT_180, 4=ROT_90_CW,
 *  5=FLIP_H|ROT_90_CW, 6=FLIP_V|ROT_90_CW, 7=ROT_270_CW) and OpenHarmony
 * OH_NativeBuffer_TransformType (CCW rotation: 0=NONE, 1=ROT90_CCW, 2=ROT180,
 *  3=ROT270_CCW, 4=FLIP_H, 5=FLIP_V, 6..11=FLIP_{H,V}_ROT{90,180,270}_CCW). */
int32_t dijun_transform_android_to_ohos(int32_t android_transform) {
    switch (android_transform & 0x7) {
    case 0: return DIJUN_OHOS_ROTATE_NONE;     /* 0 deg */
    case 1: return DIJUN_OHOS_FLIP_H;          /* FLIP_H */
    case 2: return DIJUN_OHOS_FLIP_V;          /* FLIP_V */
    case 3: return DIJUN_OHOS_ROTATE_180;      /* FLIP_H | FLIP_V == 180 deg */
    case 4: return DIJUN_OHOS_ROTATE_270;      /* 90 deg CW == 270 deg CCW */
    case 5: return DIJUN_OHOS_FLIP_H_ROT270;   /* Flip H + 90 deg CW == Flip H + 270 deg CCW */
    case 6: return DIJUN_OHOS_FLIP_V_ROT270;   /* Flip V + 90 deg CW == Flip V + 270 deg CCW */
    case 7: return DIJUN_OHOS_ROTATE_90;       /* 270 deg CW == 90 deg CCW */
    default: return DIJUN_OHOS_ROTATE_NONE;
    }
}

int32_t dijun_transform_ohos_to_android(int32_t ohos_transform) {
    switch (ohos_transform) {
    case DIJUN_OHOS_ROTATE_NONE:   return 0;
    case DIJUN_OHOS_ROTATE_90:     return DIJUN_AND_TRANSFORM_ROT_270; /* 90 CCW == 270 CW (7) */
    case DIJUN_OHOS_ROTATE_180:    return DIJUN_AND_TRANSFORM_ROT_180; /* 180 (3) */
    case DIJUN_OHOS_ROTATE_270:    return DIJUN_AND_TRANSFORM_ROT_90;  /* 270 CCW == 90 CW (4) */
    case DIJUN_OHOS_FLIP_H:        return DIJUN_AND_TRANSFORM_FLIP_H;  /* 1 */
    case DIJUN_OHOS_FLIP_V:        return DIJUN_AND_TRANSFORM_FLIP_V;  /* 2 */
    case DIJUN_OHOS_FLIP_H_ROT90:  return DIJUN_AND_TRANSFORM_FLIP_V | DIJUN_AND_TRANSFORM_ROT_90; /* 6 */
    case DIJUN_OHOS_FLIP_V_ROT90:  return DIJUN_AND_TRANSFORM_FLIP_H | DIJUN_AND_TRANSFORM_ROT_90; /* 5 */
    case DIJUN_OHOS_FLIP_H_ROT180: return DIJUN_AND_TRANSFORM_FLIP_V;  /* 2 */
    case DIJUN_OHOS_FLIP_V_ROT180: return DIJUN_AND_TRANSFORM_FLIP_H;  /* 1 */
    case DIJUN_OHOS_FLIP_H_ROT270: return DIJUN_AND_TRANSFORM_FLIP_H | DIJUN_AND_TRANSFORM_ROT_90; /* 5 */
    case DIJUN_OHOS_FLIP_V_ROT270: return DIJUN_AND_TRANSFORM_FLIP_V | DIJUN_AND_TRANSFORM_ROT_90; /* 6 */
    default:                       return 0;
    }
}

static int32_t dijun_anw_setBuffersTransform(bionic_ANativeWindow_t *w, int32_t transform) {
    if (!w) return -EINVAL;
    w->transform = transform & 0x7;
    if (w->oh_nw && g_ops.nw_handle_opt) {
        int32_t oh_t = dijun_transform_android_to_ohos(transform);
        return g_ops.nw_handle_opt(w->oh_nw, DIJUN_OHOS_SET_TRANSFORM, oh_t);
    }
    return 0;
}

static int32_t dijun_anw_setUsage(bionic_ANativeWindow_t *w, uint64_t usage) {
    if (!w) return -EINVAL;
    __atomic_store_n(&w->cached_usage, usage, __ATOMIC_RELAXED);
    if (w->oh_nw && g_ops.nw_handle_opt) {
        uint64_t oh_u = dijun_usage_android_to_ohos(usage);
        return g_ops.nw_handle_opt(w->oh_nw, DIJUN_OHOS_SET_USAGE, oh_u);
    }
    return 0;
}

static int32_t dijun_anw_setSwapInterval(bionic_ANativeWindow_t *w, int32_t interval) {
    if (!w) return -EINVAL;
    w->swap_interval = interval;
    if (w->oh_nw && g_ops.nw_handle_opt) {
        return g_ops.nw_handle_opt(w->oh_nw, DIJUN_OHOS_SET_SWAP_INTERVAL, interval);
    }
    return 0;
}

static int32_t dijun_anw_setSharedBufferMode(bionic_ANativeWindow_t *w, int shared) {
    if (!w) return -EINVAL;
    w->shared_mode = shared ? 1 : 0;
    return 0;
}

static int32_t dijun_anw_getBuffersDataSpace(bionic_ANativeWindow_t *w) {
    return w ? __atomic_load_n(&w->dataspace, __ATOMIC_RELAXED) : 0x08810000; /* HAL_DATASPACE_V0_SRGB */
}

static int32_t dijun_anw_query(const bionic_ANativeWindow_t *w, int what, int *value) {
    if (!w || !value) return -EINVAL;
    bionic_ANativeWindow_t *mw = (bionic_ANativeWindow_t *)w;
    sync_window_dims(mw);
    switch (what) {
    case BIONIC_NW_WIDTH:
    case BIONIC_NW_DEFAULT_WIDTH:             *value = mw->cached_width; break;
    case BIONIC_NW_HEIGHT:
    case BIONIC_NW_DEFAULT_HEIGHT:            *value = mw->cached_height; break;
    case BIONIC_NW_FORMAT:                    *value = mw->cached_format; break;
    case BIONIC_NW_MIN_UNDEQUEUED_BUFFERS:    *value = 1; break;
    case BIONIC_NW_QUEUES_TO_WINDOW_COMPOSER: *value = 1; break;
    case BIONIC_NW_CONCRETE_TYPE:             *value = 1; break;
    case BIONIC_NW_TRANSFORM_HINT: {
        int32_t oh_t = 0;
        if (mw->oh_nw && g_ops.nw_handle_opt &&
            g_ops.nw_handle_opt(mw->oh_nw, DIJUN_OHOS_GET_TRANSFORM, &oh_t) == 0) {
            *value = dijun_transform_ohos_to_android(oh_t);
        } else {
            *value = 0;
        }
        break;
    }
    case BIONIC_NW_CONSUMER_RUNNING_BEHIND:   *value = 0; break;
    case BIONIC_NW_DEFAULT_DATASPACE:         *value = 0x08810000; break;
    case BIONIC_NW_MAX_BUFFER_COUNT:          *value = 4; break;
    case BIONIC_NW_MIN_SWAP_INTERVAL:         *value = 0; break;
    case BIONIC_NW_MAX_SWAP_INTERVAL:         *value = 1; break;
    default:                                  *value = 0; break;
    }
    return 0;
}

static int32_t dijun_anw_queryf(const bionic_ANativeWindow_t *w, int what, float *value) {
    (void)w;
    if (!value) return -EINVAL;
    if (what == BIONIC_NW_XDPI_F || what == BIONIC_NW_YDPI_F) {
        *value = 120.0f;
    } else {
        *value = 0.0f;
    }
    return 0;
}

static int32_t dijun_anw_dequeueBuffer(bionic_ANativeWindow_t *w,
                                       bionic_ANativeWindowBuffer_t **out_buf,
                                       int *out_fence_fd) {
    if (!w || !out_buf || !out_fence_fd || !w->oh_nw || !g_ops.nw_request_buffer) {
        return -EINVAL;
    }
    *out_buf = NULL;
    *out_fence_fd = -1;

    sync_window_dims(w);
    void *oh_nwb = NULL;
    int fence = -1;
    int32_t rc = g_ops.nw_request_buffer(w->oh_nw, &oh_nwb, &fence);
    if (rc != 0 || !oh_nwb) {
        dijun_trace_logf("WSI_DEQ", rc, "RequestBuffer failed");
        return -EAGAIN;
    }
    const dijun_ohos_buffer_handle_t *bh =
        can_call_nw_get_buffer_handle(oh_nwb) ? g_ops.nw_get_buffer_handle(oh_nwb) : NULL;
    if (!bh || bh->fd < 0) {
        if (fence >= 0) close(fence);
        if (g_ops.nw_abort_buffer) g_ops.nw_abort_buffer(w->oh_nw, oh_nwb);
        return -EINVAL;
    }
    if (fence >= 0 && g_ops_from_libsurface) {
        struct sync_file_info sfi;
        memset(&sfi, 0, sizeof(sfi));
        if (ioctl(fence, SYNC_IOC_FILE_INFO, &sfi) != 0 && errno == ENOTTY) {
            dijun_trace_logf("WSI_DEQ_BADFENCE", fence,
                             "closing non-sync_file fence fd=%d (ENOTTY)", fence);
            close(fence);
            fence = -1;
        }
    }

    int dmta_fail = 0;
    uint64_t bh_mod = sanitize_bh_drm_modifier_ex(bh, NULL, &dmta_fail);
    if (dmta_fail) {
        if (fence >= 0) close(fence);
        if (g_ops.nw_abort_buffer) g_ops.nw_abort_buffer(w->oh_nw, oh_nwb);
        return -EINVAL;
    }
    int32_t norm_bh_fmt = normalize_legacy_ohos_fmt(bh->format);
    pthread_mutex_lock(&w->slot_lock);
    for (size_t i = 0; i < DIJUN_ANW_MAX_SLOTS; ++i) {
        struct bionic_ANativeWindowBuffer *cached = w->slot_nwb[i];
        if (cached && w->slot_oh_nwb[i] == oh_nwb &&
            cached->width == bh->width && cached->height == bh->height &&
            cached->ohos_format == norm_bh_fmt && cached->ahb != NULL &&
            cached->ahb->drm_modifier == bh_mod &&
            (bh->size <= 0 || cached->alloc_size >= (uint32_t)bh->size) &&
            (bh->stride <= 0 || (uint32_t)bh->stride == cached->ahb->stride_bytes ||
             (uint32_t)bh->stride == cached->ahb->stride)) {
            pthread_mutex_unlock(&w->slot_lock);
            *out_buf = cached;
            *out_fence_fd = fence;
            return 0;
        }
    }
    pthread_mutex_unlock(&w->slot_lock);

    bionic_AHardwareBuffer_t *ahb = dijun_ohos_wrap_native_buffer(NULL, bh);
    if (!ahb) {
        if (fence >= 0) close(fence);
        if (g_ops.nw_abort_buffer) g_ops.nw_abort_buffer(w->oh_nw, oh_nwb);
        return -ENOMEM;
    }

    struct bionic_ANativeWindowBuffer *nwb =
        (struct bionic_ANativeWindowBuffer *)calloc(1, sizeof(struct bionic_ANativeWindowBuffer));
    if (!nwb) {
        dijun_ahb_release(ahb);
        if (fence >= 0) close(fence);
        if (g_ops.nw_abort_buffer) g_ops.nw_abort_buffer(w->oh_nw, oh_nwb);
        return -ENOMEM;
    }

    if (g_ops.nw_ref) g_ops.nw_ref(oh_nwb);
    nwb->common.magic = BIONIC_NATIVE_BUFFER_MAGIC;
    nwb->common.version = (int)sizeof(struct bionic_ANativeWindowBuffer);
    nwb->common.incRef = (void (*)(bionic_android_native_base_t *))dijun_tramp_wrap_host_fn((void *)wsi_inc_ref);
    nwb->common.decRef = (void (*)(bionic_android_native_base_t *))dijun_tramp_wrap_host_fn((void *)wsi_dec_ref);
    __atomic_store_n(&nwb->refs, 1, __ATOMIC_RELAXED);
    nwb->width = (int32_t)ahb->width;
    nwb->height = (int32_t)ahb->height;
    nwb->stride = (int32_t)ahb->stride;
    nwb->format = (int32_t)ahb->android_format;
    nwb->usage_deprecated = (int32_t)(ahb->android_usage & 0xffffffffULL);
    nwb->layerCount = 1U;
    nwb->usage = ahb->android_usage;
    nwb->handle = ahb->nh;
    nwb->oh_nwb = oh_nwb;
    nwb->ahb = ahb;
    nwb->dmabuf_fd = ahb->dmabuf_fd;
    nwb->alloc_size = ahb->alloc_size;
    nwb->ohos_format = ahb->ohos_format;
    nwb->ohos_usage = ahb->ohos_usage;
    nwb->buffer_id = ahb->buffer_id;

    struct bionic_ANativeWindowBuffer *old = NULL;
    pthread_mutex_lock(&w->slot_lock);
    int placed = 0;
    for (size_t i = 0; i < DIJUN_ANW_MAX_SLOTS; ++i) {
        if (w->slot_oh_nwb[i] == oh_nwb) {
            old = w->slot_nwb[i];
            w->slot_oh_nwb[i] = oh_nwb;
            w->slot_nwb[i] = nwb;
            placed = 1;
            break;
        }
    }
    if (!placed) {
        for (size_t i = 0; i < DIJUN_ANW_MAX_SLOTS; ++i) {
            if (!w->slot_nwb[i]) {
                w->slot_oh_nwb[i] = oh_nwb;
                w->slot_nwb[i] = nwb;
                placed = 1;
                break;
            }
        }
    }
    if (!placed) {
        uint32_t victim = w->slot_cursor % DIJUN_ANW_MAX_SLOTS;
        w->slot_cursor++;
        old = w->slot_nwb[victim];
        w->slot_oh_nwb[victim] = oh_nwb;
        w->slot_nwb[victim] = nwb;
    }
    pthread_mutex_unlock(&w->slot_lock);
    if (old) {
        wsi_dec_ref(&old->common);
    }

    *out_buf = nwb;
    *out_fence_fd = fence; /* ownership transfers cleanly to caller */
    return 0;
}

static int32_t dijun_anw_queueBuffer(bionic_ANativeWindow_t *w,
                                     bionic_ANativeWindowBuffer_t *buf,
                                     int fence_fd) {
    if (!w || !buf || !w->oh_nw || !g_ops.nw_flush_buffer) {
        if (fence_fd >= 0) close(fence_fd);
        return -EINVAL;
    }
    dijun_ohos_rect_t local_rects[DIJUN_ANW_MAX_SLOTS];
    int32_t local_cnt = 0;
    pthread_mutex_lock(&w->slot_lock);
    if (w->damage_rect_count > 0 && w->damage_rect_count <= (int32_t)DIJUN_ANW_MAX_SLOTS) {
        local_cnt = w->damage_rect_count;
        memcpy(local_rects, w->damage_rects, (size_t)local_cnt * sizeof(dijun_ohos_rect_t));
        w->damage_rect_count = 0;
    }
    pthread_mutex_unlock(&w->slot_lock);

    dijun_ohos_region_t reg = {
        local_cnt > 0 ? local_rects : NULL,
        local_cnt
    };
    int32_t rc = g_ops.nw_flush_buffer(w->oh_nw, buf->oh_nwb, fence_fd, reg);
    /* OH_NativeWindow_NativeWindowFlushBuffer takes ownership of fence_fd;
     * slot ownership stays in w->slot_nwb[] matching AOSP Surface::mSlots[]. */
    if (rc != 0) {
        dijun_trace_logf("WSI_QUE", rc, "FlushBuffer error");
        return -EINVAL;
    }
    return 0;
}

static int32_t dijun_anw_cancelBuffer(bionic_ANativeWindow_t *w,
                                      bionic_ANativeWindowBuffer_t *buf,
                                      int fence_fd) {
    if (fence_fd >= 0) {
        close(fence_fd);
    }
    if (!w || !buf) return -EINVAL;
    if (w->oh_nw && buf->oh_nwb && g_ops.nw_abort_buffer) {
        g_ops.nw_abort_buffer(w->oh_nw, buf->oh_nwb);
    }
    return 0;
}

static bionic_AHardwareBuffer_t *dijun_nwb_getHardwareBuffer(bionic_ANativeWindowBuffer_t *buf) {
    return buf ? buf->ahb : NULL;
}

/* =========================================================================
 * Native handle zero-copy metadata query + import/lock/unlock for Gralloc
 * ========================================================================= */

static uint64_t compute_afbc_aligned_bytes(int32_t ohos_fmt, uint64_t w, uint64_t h, uint64_t mod) {
    if (mod == DIJUN_DRM_FORMAT_MOD_LINEAR || w == 0ULL || h == 0ULL) {
        return 0ULL;
    }
    uint64_t sb = mod & 0xFULL;
    int tiled = ((mod & DIJUN_AFBC_MOD_TILED) != 0ULL);
    uint64_t sb_w = (sb == DIJUN_AFBC_MOD_BLOCK_32x8) ? 32ULL : 16ULL;
    uint64_t sb_h = (sb == DIJUN_AFBC_MOD_BLOCK_32x8) ? 8ULL : 16ULL;
    uint64_t align_w = tiled ? (sb_w * 8ULL) : sb_w;
    uint64_t align_h = tiled ? (sb_h * 8ULL) : sb_h;
    uint64_t alloc_w = ((w + align_w - 1ULL) / align_w) * align_w;
    uint64_t alloc_h = ((h + align_h - 1ULL) / align_h) * align_h;
    uint64_t n_sb = (alloc_w / sb_w) * (alloc_h / sb_h);
    uint64_t payload_per_sb = 0ULL;
    switch (normalize_legacy_ohos_fmt(ohos_fmt)) {
    case DIJUN_OHOS_FMT_RGB_565:
    case DIJUN_OHOS_FMT_BGR_565:
        payload_per_sb = 512ULL;
        break;
    case DIJUN_OHOS_FMT_RGB_888:
        payload_per_sb = 768ULL;
        break;
    case DIJUN_OHOS_FMT_RGBX_8888:
    case DIJUN_OHOS_FMT_RGBA_8888:
    case DIJUN_OHOS_FMT_BGRX_8888:
    case DIJUN_OHOS_FMT_BGRA_8888:
    case DIJUN_OHOS_FMT_RGBA_1010102:
        payload_per_sb = 1024ULL;
        break;
    case DIJUN_OHOS_FMT_RGBA16_FLOAT:
        payload_per_sb = 2048ULL;
        break;
    case DIJUN_OHOS_FMT_YCBCR_420_SP:
        payload_per_sb = 384ULL;
        break;
    case DIJUN_OHOS_FMT_YCBCR_P010:
        payload_per_sb = 768ULL;
        break;
    default:
        return 0ULL;
    }
    uint64_t hdr_bytes = ((n_sb * 16ULL + 4095ULL) / 4096ULL) * 4096ULL;
    uint64_t total_bytes = hdr_bytes + n_sb * payload_per_sb;
    return ((total_bytes + 4095ULL) / 4096ULL) * 4096ULL;
}

int dijun_ohos_query_handle_meta(const bionic_native_handle_t *nh, dijun_shim_buffer_meta_t *out) {
    if (!nh || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->dmabuf_fd = (nh->numFds > 0) ? nh->data[0] : -1;
    out->layer_count = 1U;
    out->dataspace = 0x08810000U;

    if (nh->numInts >= (int)(sizeof(dij_nh_ints_t) / sizeof(int32_t))) {
        const dij_nh_ints_t *ints = (const dij_nh_ints_t *)(const void *)&nh->data[nh->numFds];
        if (ints->magic_tag == DIJUN_NH_MAGIC_TAG) {
            uint32_t bpp = bytes_per_pixel_ohos(ints->ohos_format);
            if (bpp == 0U) bpp = 1U;
            uint32_t stride_px = ints->stride_px > 0 ? (uint32_t)ints->stride_px : (uint32_t)ints->width;
            uint32_t stride_bytes = ints->stride_bytes > 0
                ? (uint32_t)ints->stride_bytes
                : stride_px * bpp;
            out->buffer_id = ((uint64_t)(uint32_t)ints->id_hi << 32) | (uint32_t)ints->id_lo;
            out->width = (uint64_t)(uint32_t)ints->width;
            out->height = (uint64_t)(uint32_t)ints->height;
            out->stride_bytes = stride_bytes;
            out->stride_px = stride_px;
            out->ohos_format = (uint32_t)ints->ohos_format;
            out->android_format = (uint32_t)ints->android_format;
            out->drm_fourcc = dijun_fmt_ohos_to_drm_fourcc(ints->ohos_format);
            uint64_t raw_mod = ((uint64_t)(uint32_t)ints->mod_hi << 32) | (uint32_t)ints->mod_lo;
            if (raw_mod != DIJUN_DRM_FORMAT_MOD_LINEAR &&
                !dijun_dpu_d1p_is_mod_supported(ints->ohos_format, raw_mod)) {
                dijun_trace_logf("WSI_MOD_REJECT", ints->ohos_format,
                                 "query_meta rejected non-DPU-D1+ modifier=0x%llx fmt=%d -> LINEAR",
                                 (unsigned long long)raw_mod, ints->ohos_format);
                raw_mod = DIJUN_DRM_FORMAT_MOD_LINEAR;
            }
            uint64_t raw_usage = ((uint64_t)(uint32_t)ints->usage_hi << 32) | (uint32_t)ints->usage_lo;
            out->drm_modifier = raw_mod;
            if (raw_mod == DIJUN_DRM_FORMAT_MOD_LINEAR) {
                out->compression_value = 0ULL; /* android.hardware.graphics.common.Compression: 0 = NONE */
                out->usage = (raw_usage & ~DIJUN_AFRC_USAGE_CLEAR_MASK) | DIJUN_NO_AFBC_USAGE_FLAG;
            } else {
                /* OS4 mapper.xring.so arm.graphics.Compression: 0 = AFBC, 1 = AFRC.
                 * raw_mod passed dijun_dpu_d1p_is_mod_supported() -> ARM AFBC only. */
                out->compression_value = 0ULL;
                out->usage = raw_usage & ~(DIJUN_NO_AFBC_USAGE_MASK | DIJUN_AFRC_USAGE_CLEAR_MASK);
            }
            out->interlaced_value = 0ULL;
            out->allocation_size = (uint64_t)(uint32_t)ints->alloc_size;
            out->layer_count = ints->layer_count > 0 ? (uint64_t)ints->layer_count : 1ULL;
            out->crop_left = 0;
            out->crop_top = 0;
            out->crop_right = ints->width;
            out->crop_bottom = ints->height;

            int is_p010 = (ints->ohos_format == DIJUN_OHOS_FMT_YCBCR_P010 ||
                           ints->ohos_format == DIJUN_OHOS_FMT_YCRCB_P010);
            int yuv = (ints->ohos_format == DIJUN_OHOS_FMT_YCBCR_420_SP ||
                       ints->ohos_format == DIJUN_OHOS_FMT_YCRCB_420_SP ||
                       ints->ohos_format == DIJUN_OHOS_FMT_YCBCR_420_P ||
                       ints->ohos_format == DIJUN_OHOS_FMT_YCRCB_420_P ||
                       is_p010);
            int planar = (ints->ohos_format == DIJUN_OHOS_FMT_YCBCR_420_P ||
                          ints->ohos_format == DIJUN_OHOS_FMT_YCRCB_420_P);
            uint32_t slice_h = (uint32_t)out->height;
            if (nh->numInts >= 16 && ints->slice_height >= (int32_t)out->height &&
                (uint32_t)ints->slice_height <= (uint32_t)out->height + 128U) {
                slice_h = (uint32_t)ints->slice_height;
            }
            uint64_t fd_bytes = query_fd_byte_size(out->dmabuf_fd);
            if (fd_bytes > 0ULL && out->drm_modifier == DIJUN_DRM_FORMAT_MOD_LINEAR &&
                out->allocation_size > fd_bytes) {
                out->allocation_size = fd_bytes;
            }
            uint64_t p0_active_sz = (uint64_t)stride_bytes * out->height;
            uint64_t chroma_h = (out->height + 1ULL) / 2ULL;
            if (yuv && out->drm_modifier == DIJUN_DRM_FORMAT_MOD_LINEAR) {
                uint64_t req_sh = compute_yuv_total_for_slice_h(
                    ints->ohos_format, stride_bytes, (uint32_t)out->height, slice_h);
                if (out->allocation_size > 0ULL && req_sh > out->allocation_size && slice_h > (uint32_t)out->height) {
                    slice_h = (uint32_t)out->height;
                }
                uint64_t req_tight = compute_yuv_total_for_slice_h(
                    ints->ohos_format, stride_bytes, (uint32_t)out->height, slice_h);
                if (fd_bytes > 0ULL && req_tight > fd_bytes) {
                    return -EINVAL;
                }
                if (out->allocation_size < req_tight) {
                    out->allocation_size = req_tight;
                }
            }
            out->slice_height = slice_h;
            uint64_t p1_base_off = (uint64_t)stride_bytes * (uint64_t)slice_h;
            out->plane_offsets[0] = 0;
            out->plane_strides[0] = stride_bytes;
            out->plane_sizes[0] = p0_active_sz;
            if (!yuv) {
                out->plane_count = 1;
                if (out->drm_modifier != DIJUN_DRM_FORMAT_MOD_LINEAR) {
                    /* Match OS4 mapper.xring.so: compressed AFBC PlaneLayout uses stride=0 and
                     * exact aligned AFBC payload+header size (excluding tail dummy/metadata pages). */
                    uint64_t afbc_sz = compute_afbc_aligned_bytes(
                        ints->ohos_format, out->width, out->height, out->drm_modifier);
                    out->plane_strides[0] = 0ULL;
                    out->plane_sizes[0] = (afbc_sz > 0ULL && afbc_sz <= out->allocation_size)
                        ? afbc_sz
                        : out->allocation_size;
                }
                out->chroma_h_siting = 0U; /* ChromaSiting::NONE */
                out->chroma_v_siting = 0U;
            } else if (out->drm_modifier != DIJUN_DRM_FORMAT_MOD_LINEAR) {
                /* DPU D1+ AFBC YUV (NV12 / P010): single-plane merged semantics */
                uint64_t afbc_sz = compute_afbc_aligned_bytes(
                    ints->ohos_format, out->width, out->height, out->drm_modifier);
                out->plane_count = 1;
                out->plane_strides[0] = 0ULL;
                out->plane_sizes[0] = (afbc_sz > 0ULL && afbc_sz <= out->allocation_size)
                    ? afbc_sz
                    : out->allocation_size;
                out->chroma_h_siting = is_p010 ? 3U : 2U;
                out->chroma_v_siting = 2U;
            } else if (!planar) {
                out->plane_count = 2;
                out->plane_offsets[1] = p1_base_off;
                out->plane_strides[1] = stride_bytes;
                out->plane_sizes[1] = (uint64_t)stride_bytes * chroma_h;
                /* AIDL ChromaSiting: 2 = SITED_INTERSTITIAL (NV12/NV21), 3 = COSITED_HORIZONTAL (P010/HDR) */
                out->chroma_h_siting = is_p010 ? 3U : 2U;
                out->chroma_v_siting = 2U;
            } else {
                uint64_t uv_stride = stride_bytes / 2ULL;
                uint64_t cs_coded = uv_stride * (((uint64_t)slice_h + 1ULL) / 2ULL);
                uint64_t cs_active = uv_stride * chroma_h;
                out->plane_count = 3;
                out->plane_offsets[1] = p1_base_off;
                out->plane_strides[1] = uv_stride;
                out->plane_sizes[1] = cs_active;
                out->plane_offsets[2] = p1_base_off + cs_coded;
                out->plane_strides[2] = uv_stride;
                out->plane_sizes[2] = cs_active;
                out->chroma_h_siting = 2U;
                out->chroma_v_siting = 2U;
            }
            return 0;
        }
    }
    return -EINVAL;
}

typedef struct imported_nh {
    bionic_native_handle_t nh_hdr;
    int                    data[32];
    dijun_shim_buffer_meta_t meta;
    void                  *mapped;
    int                    mapped_writable;
    int                    mapped_dirty;
    pthread_mutex_t        map_lock;
} imported_nh_t;

int dijun_ohos_import_handle(const bionic_native_handle_t *raw_nh, void **out_imported) {
    if (!raw_nh || !out_imported) return -EINVAL;
    int total = raw_nh->numFds + raw_nh->numInts;
    if (total < 0 || total > 32) return -EINVAL;
    imported_nh_t *imp = (imported_nh_t *)calloc(1, sizeof(*imp));
    if (!imp) return -ENOMEM;
    if (pthread_mutex_init(&imp->map_lock, NULL) != 0) {
        free(imp);
        return -ENOMEM;
    }
    imp->nh_hdr = *raw_nh;
    for (int i = 0; i < total; ++i) {
        if (i < raw_nh->numFds && raw_nh->data[i] >= 0) {
            imp->data[i] = fcntl(raw_nh->data[i], F_DUPFD_CLOEXEC, 0);
        } else {
            imp->data[i] = raw_nh->data[i];
        }
    }
    dijun_ohos_query_handle_meta(&imp->nh_hdr, &imp->meta);
    *out_imported = imp;
    return 0;
}

int dijun_ohos_free_handle(void *imported) {
    imported_nh_t *imp = (imported_nh_t *)imported;
    if (!imp) return -EINVAL;
    (void)dijun_ohos_unlock_handle(imp, NULL);
    for (int i = 0; i < imp->nh_hdr.numFds && i < 32; ++i) {
        if (imp->data[i] >= 0) {
            close(imp->data[i]);
            imp->data[i] = -1;
        }
    }
    pthread_mutex_destroy(&imp->map_lock);
    free(imp);
    return 0;
}

int dijun_ohos_lock_handle(void *imported, uint64_t cpu_usage,
                           int32_t left, int32_t top, int32_t right, int32_t bottom,
                           int32_t acquire_fence, void **out_vaddr) {
    (void)left; (void)top; (void)right; (void)bottom;
    imported_nh_t *imp = (imported_nh_t *)imported;
    if (!imp || !out_vaddr) {
        if (acquire_fence >= 0) close(acquire_fence);
        return -EINVAL;
    }
    int frc = wsi_wait_and_close_acquire_fence(acquire_fence, 3000, "dijun_ohos_lock_handle");
    if (frc == -ETIMEDOUT) {
        return -ETIMEDOUT;
    }
    int fd = (imp->nh_hdr.numFds > 0) ? imp->data[0] : -1;
    int want_write = (cpu_usage & BIONIC_AHB_USAGE_CPU_WRITE_MASK) ? 1 : 0;
#ifdef DMA_BUF_IOCTL_SYNC
    uint64_t sync_dir = want_write ? DMA_BUF_SYNC_RW : DMA_BUF_SYNC_READ;
#endif
    pthread_mutex_lock(&imp->map_lock);
    if (imp->mapped) {
        int upgraded = 0;
        if (want_write && !imp->mapped_writable) {
            size_t sz = (size_t)imp->meta.allocation_size;
            if (fd < 0 || sz == 0) {
                pthread_mutex_unlock(&imp->map_lock);
                return -EINVAL;
            }
            void *np = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            if (np == MAP_FAILED) {
                int err = errno;
                pthread_mutex_unlock(&imp->map_lock);
                return -err;
            }
#ifdef DMA_BUF_IOCTL_SYNC
            wsi_dmabuf_sync(fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
#endif
            munmap(imp->mapped, sz);
            imp->mapped = np;
            imp->mapped_writable = 1;
            upgraded = 1;
        }
#ifdef DMA_BUF_IOCTL_SYNC
        if (!upgraded && fd >= 0) {
            wsi_dmabuf_sync(fd, DMA_BUF_SYNC_END | (imp->mapped_dirty ? DMA_BUF_SYNC_RW : DMA_BUF_SYNC_READ));
        }
#else
        (void)upgraded;
#endif
        if (want_write) imp->mapped_dirty = 1;
#ifdef DMA_BUF_IOCTL_SYNC
        wsi_dmabuf_sync(fd, DMA_BUF_SYNC_START | sync_dir);
#endif
        *out_vaddr = imp->mapped;
        pthread_mutex_unlock(&imp->map_lock);
        return 0;
    }
    size_t sz = (size_t)imp->meta.allocation_size;
    if (fd < 0 || sz == 0) {
        pthread_mutex_unlock(&imp->map_lock);
        return -EINVAL;
    }
    int prot = PROT_READ | (want_write ? PROT_WRITE : 0);
    void *p = mmap(NULL, sz, prot, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) {
        int err = errno;
        pthread_mutex_unlock(&imp->map_lock);
        return -err;
    }
#ifdef DMA_BUF_IOCTL_SYNC
    wsi_dmabuf_sync(fd, DMA_BUF_SYNC_START | sync_dir);
#endif
    imp->mapped = p;
    imp->mapped_writable = want_write;
    imp->mapped_dirty = want_write;
    *out_vaddr = p;
    pthread_mutex_unlock(&imp->map_lock);
    return 0;
}

int dijun_ohos_unlock_handle(void *imported, int32_t *out_release_fence) {
    if (out_release_fence) *out_release_fence = -1;
    imported_nh_t *imp = (imported_nh_t *)imported;
    if (!imp) return -EINVAL;
    pthread_mutex_lock(&imp->map_lock);
    if (imp->mapped && imp->mapped != MAP_FAILED && imp->meta.allocation_size > 0) {
#ifdef DMA_BUF_IOCTL_SYNC
        int fd = (imp->nh_hdr.numFds > 0) ? imp->data[0] : -1;
        wsi_dmabuf_sync(fd, DMA_BUF_SYNC_END | (imp->mapped_dirty ? DMA_BUF_SYNC_RW : DMA_BUF_SYNC_READ));
#endif
        munmap(imp->mapped, (size_t)imp->meta.allocation_size);
        imp->mapped = NULL;
        imp->mapped_writable = 0;
        imp->mapped_dirty = 0;
    }
    pthread_mutex_unlock(&imp->map_lock);
    return 0;
}

int dijun_ohos_alloc_handle(uint32_t width, uint32_t height, uint32_t android_format,
                            uint64_t usage, uint32_t layer_count,
                            void **out_handle, uint32_t *out_stride_px) {
    if (!out_handle) return -EINVAL;
    bionic_AHardwareBuffer_Desc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.width = width;
    desc.height = height;
    desc.layers = layer_count ? layer_count : 1U;
    desc.format = android_format;
    desc.usage = usage;
    bionic_AHardwareBuffer_t *ahb = NULL;
    int rc = dijun_ahb_allocate(&desc, &ahb);
    if (rc != 0 || !ahb) return rc;
    if (out_stride_px) *out_stride_px = ahb->stride;
    /* Clone native_handle_t into caller-owned buffer then release transient AHB */
    const bionic_native_handle_t *nh = dijun_ahb_get_native_handle(ahb);
    size_t nsz = sizeof(*nh) + (size_t)(nh->numFds + nh->numInts) * sizeof(int);
    bionic_native_handle_t *copy = (bionic_native_handle_t *)malloc(nsz);
    if (!copy) {
        dijun_ahb_release(ahb);
        return -ENOMEM;
    }
    memcpy(copy, nh, nsz);
    for (int i = 0; i < nh->numFds; ++i) {
        copy->data[i] = (nh->data[i] >= 0) ? fcntl(nh->data[i], F_DUPFD_CLOEXEC, 0) : -1;
    }
    dijun_ahb_release(ahb);
    *out_handle = copy;
    return 0;
}

static int cb_query_meta(const void *nh, dijun_shim_buffer_meta_t *out) {
    return dijun_ohos_query_handle_meta((const bionic_native_handle_t *)nh, out);
}
static int cb_import_nh(const void *raw, void **out_imp) {
    return dijun_ohos_import_handle((const bionic_native_handle_t *)raw, out_imp);
}
static void cb_trace(const char *cat, int32_t code, const char *msg) {
    dijun_trace_logf(cat ? cat : "SHIM", code, "%s", msg ? msg : "");
}

static dijun_host_shim_callbacks_t g_host_cbs = {
    .struct_size = (uint32_t)sizeof(dijun_host_shim_callbacks_t),
    .abi_version = 1U,
    .query_buffer_meta = cb_query_meta,
    .import_native_handle = cb_import_nh,
    .free_native_handle = dijun_ohos_free_handle,
    .lock_native_handle = dijun_ohos_lock_handle,
    .unlock_native_handle = dijun_ohos_unlock_handle,
    .alloc_native_handle = dijun_ohos_alloc_handle,
    .get_system_prop = dijun_bionic_prop_get_compat,
    .trace_msg = cb_trace,
};

const dijun_host_shim_callbacks_t *dijun_host_get_shim_callbacks(void) {
    return &g_host_cbs;
}

typedef struct wsi_sym {
    const char *name;
    void       *addr;
} wsi_sym_t;

static const wsi_sym_t g_wsi_table[] = {
    { "ANativeWindow_acquire",              (void *)dijun_anw_acquire },
    { "ANativeWindow_release",              (void *)dijun_anw_release },
    { "ANativeWindow_getWidth",             (void *)dijun_anw_getWidth },
    { "ANativeWindow_getHeight",            (void *)dijun_anw_getHeight },
    { "ANativeWindow_getFormat",            (void *)dijun_anw_getFormat },
    { "ANativeWindow_setBuffersDimensions", (void *)dijun_anw_setBuffersDimensions },
    { "ANativeWindow_setBuffersFormat",     (void *)dijun_anw_setBuffersFormat },
    { "ANativeWindow_setBuffersTransform",  (void *)dijun_anw_setBuffersTransform },
    { "ANativeWindow_setSharedBufferMode",  (void *)dijun_anw_setSharedBufferMode },
    { "ANativeWindow_setSwapInterval",      (void *)dijun_anw_setSwapInterval },
    { "ANativeWindow_setUsage",             (void *)dijun_anw_setUsage },
    { "ANativeWindow_query",                (void *)dijun_anw_query },
    { "ANativeWindow_queryf",               (void *)dijun_anw_queryf },
    { "ANativeWindow_getBuffersDataSpace",  (void *)dijun_anw_getBuffersDataSpace },
    { "ANativeWindow_dequeueBuffer",        (void *)dijun_anw_dequeueBuffer },
    { "ANativeWindow_queueBuffer",          (void *)dijun_anw_queueBuffer },
    { "ANativeWindow_cancelBuffer",         (void *)dijun_anw_cancelBuffer },
    { "ANativeWindowBuffer_getHardwareBuffer", (void *)dijun_nwb_getHardwareBuffer },
    { "AHardwareBuffer_acquire",            (void *)dijun_ahb_acquire },
    { "AHardwareBuffer_release",            (void *)dijun_ahb_release },
    { "AHardwareBuffer_allocate",           (void *)dijun_ahb_allocate },
    { "AHardwareBuffer_describe",           (void *)dijun_ahb_describe },
    { "AHardwareBuffer_getId",              (void *)dijun_ahb_get_id },
    { "AHardwareBuffer_getNativeHandle",    (void *)dijun_ahb_get_native_handle },
    { "AHardwareBuffer_lock",               (void *)dijun_ahb_lock },
    { "AHardwareBuffer_unlock",             (void *)dijun_ahb_unlock },
};

void *dijun_ohos_wsi_lookup_symbol(const char *name) {
    if (!name) return NULL;
    size_t n = sizeof(g_wsi_table) / sizeof(g_wsi_table[0]);
    for (size_t i = 0; i < n; ++i) {
        if (strcmp(g_wsi_table[i].name, name) == 0) {
            return g_wsi_table[i].addr;
        }
    }
    return NULL;
}

/* Public test shims so host unit suite can invoke directly */
int32_t dijun_test_anw_query(const bionic_ANativeWindow_t *w, int what, int *val) { return dijun_anw_query(w, what, val); }
int32_t dijun_test_anw_queryf(const bionic_ANativeWindow_t *w, int what, float *val) { return dijun_anw_queryf(w, what, val); }
int32_t dijun_test_anw_dequeue(bionic_ANativeWindow_t *w, bionic_ANativeWindowBuffer_t **b, int *fd) { return dijun_anw_dequeueBuffer(w, b, fd); }
int32_t dijun_test_anw_queue(bionic_ANativeWindow_t *w, bionic_ANativeWindowBuffer_t *b, int fd) { return dijun_anw_queueBuffer(w, b, fd); }
int32_t dijun_test_anw_cancel(bionic_ANativeWindow_t *w, bionic_ANativeWindowBuffer_t *b, int fd) { return dijun_anw_cancelBuffer(w, b, fd); }
int32_t dijun_test_anw_getWidth(bionic_ANativeWindow_t *w) { return dijun_anw_getWidth(w); }
int32_t dijun_test_anw_getHeight(bionic_ANativeWindow_t *w) { return dijun_anw_getHeight(w); }
int32_t dijun_test_anw_getFormat(bionic_ANativeWindow_t *w) { return dijun_anw_getFormat(w); }
int32_t dijun_test_anw_getBuffersDataSpace(bionic_ANativeWindow_t *w) { return dijun_anw_getBuffersDataSpace(w); }
int dijun_test_anw_perform(bionic_ANativeWindow_t *w, int op, ...) {
    va_list ap;
    va_start(ap, op);
    int rc = dijun_anw_vperform(w, op, ap);
    va_end(ap);
    return rc;
}
int dijun_test_ahb_allocate(const bionic_AHardwareBuffer_Desc_t *d, bionic_AHardwareBuffer_t **o) { return dijun_ahb_allocate(d, o); }
void dijun_test_ahb_describe(const bionic_AHardwareBuffer_t *a, bionic_AHardwareBuffer_Desc_t *d) { dijun_ahb_describe(a, d); }
int dijun_test_ahb_lock(bionic_AHardwareBuffer_t *a, uint64_t u, int32_t f, void **p) { return dijun_ahb_lock(a, u, f, NULL, p); }
int dijun_test_ahb_unlock(bionic_AHardwareBuffer_t *a, int32_t *f) { return dijun_ahb_unlock(a, f); }
bionic_AHardwareBuffer_t *dijun_test_nwb_getHardwareBuffer(bionic_ANativeWindowBuffer_t *b) { return dijun_nwb_getHardwareBuffer(b); }
int dijun_test_wsi_check_abi_offsets(const bionic_ANativeWindow_t *w, const bionic_ANativeWindowBuffer_t *b) {
    if (offsetof(struct bionic_ANativeWindowBuffer, width) != 0x38 ||
        offsetof(struct bionic_ANativeWindowBuffer, height) != 0x3c ||
        offsetof(struct bionic_ANativeWindowBuffer, stride) != 0x40 ||
        offsetof(struct bionic_ANativeWindowBuffer, format) != 0x44 ||
        offsetof(struct bionic_ANativeWindowBuffer, handle) != 0x60 ||
        offsetof(struct bionic_ANativeWindowBuffer, usage) != 0x68 ||
        offsetof(struct bionic_ANativeWindow, query) != 0x90 ||
        offsetof(struct bionic_ANativeWindow, dequeueBuffer) != 0xa8 ||
        offsetof(struct bionic_ANativeWindow, queueBuffer) != 0xb0 ||
        offsetof(struct bionic_ANativeWindow, cancelBuffer) != 0xb8) {
        return -1;
    }
    if (w && (!w->query || !w->dequeueBuffer || !w->queueBuffer || !w->cancelBuffer)) {
        return -2;
    }
    if (b && (b->common.magic != BIONIC_NATIVE_BUFFER_MAGIC || b->layerCount < 1U)) {
        return -3;
    }
    return 0;
}

#ifndef __OHOS__
void dijun_test_wsi_seed_libsurface_default_ops(const dijun_ohos_surface_ops_t *ops) {
    dijun_ohos_wsi_init_default();
    if (ops) {
        g_default_ops = *ops;
        g_default_ops_from_libsurface = 1;
        g_ops = *ops;
        g_ops_from_libsurface = 1;
    } else {
        memset(&g_default_ops, 0, sizeof(g_default_ops));
        g_default_ops_from_libsurface = 1;
        memset(&g_ops, 0, sizeof(g_ops));
        g_ops_from_libsurface = 1;
    }
}

int dijun_test_wsi_is_from_libsurface(void) {
    dijun_ohos_wsi_init_default();
    return g_ops_from_libsurface;
}
#endif
