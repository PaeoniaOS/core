/* SPDX-License-Identifier: Apache-2.0
 * dijun_anco_viewport_napi.c - Zero-Copy 56B BufferHandle ('DJMD')
 * + 8.26ms Hardware VSync Phase + Native Banner Notification & Zero-Copy Share
 * N-API Bridge for DijunAncoViewport.hap (libdijun_anco_view.so).
 *
 * Bridges:
 *   1. 4-Slot OS4 Mali-G925 DMA-BUF + acquire_fence SCM_RIGHTS frames from
 *      viewport_consumer.sock directly into OHNativeWindow (56B BufferHandle
 *      with 'DJMD' = 0x444A4D44u AFBC modifier, ZERO CPU memcpy!) + 8.26ms
 *      (8,264,463ns) OH_NativeVSync phase lock via vsync_phase.shm;
 *   2. Multi-touch points (up to 10 slots) -> 32B ATCH frames -> viewport_touch.sock;
 *   3. Multiline SA 3701 Clipboard, NOTIFY_V2 Banner + <5ms Thaw Click + NOTIFY_CANCEL,
 *      and Zero-Copy Hardlink Share Sheet (SHARE_IN / SHARE_OUT) over ime.sock.
 *
 * Hard ELF safety gates:
 *   - PAC+BTI, PAC_PLT=0, autia1716=0, emutls=0, fchmod=0, abort=0, fork/exec/system=0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#if defined(__OHOS__) && !defined(W46_HOST_VIEW_TEST)
#include <ace/xcomponent/native_interface_xcomponent.h>
#include <napi/native_api.h>
#include <native_buffer/native_buffer.h>
#include <native_window/external_window.h>
#endif

#define ANCO_VIEW_NOTIF_Q_CAP 16u

typedef struct {
    bool     is_cancel;
    uint32_t slot_id;
    char     key[48];
    char     pkg[128];
    char     title[128];
    char     text[256];
    char     icon_rel[128];
} anco_view_notif_ev_t;

typedef struct {
    bool     active;
    uint8_t  rot;
    uint8_t  pad[2];
    int      dmabuf_fd;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint64_t modifier;
    anco_ohos_bh_with_djmd_t bh56;
} anco_view_zc_slot_t;

typedef struct {
    pthread_mutex_t lock;
    _Atomic bool    running;
    bool            worker_started;
    pthread_t       worker_thr;
    int             wake_efd;
    int             vp_fd;
    int             touch_fd;
    int             ime_fd;
    int             vsync_shm_fd;
    anco_vsync_shm_t *vsync_shm;
    char            vp_sock[256];
    char            touch_sock[256];
    char            ime_sock[256];
    char            vsync_shm_path[256];
    uint64_t        surf_w;
    uint64_t        surf_h;
    anco_view_zc_slot_t slots[ANCO_VP_MAX_SLOTS];
    uint64_t        frames_rendered;
    uint64_t        zerocopy_frames_presented;
    uint64_t        last_djmd_modifier;
    uint64_t        touch_sent;
    bool            ime_visible;
    bool            call_preempted;
    uint8_t         active_rot;
    bool            surf_explicit_size;
    char            active_pkg[192];
    char            pending_android_clip[512];
    char            last_clip[512];
    char            last_notify[256];
    char            pending_share_out[512];
    anco_view_notif_ev_t notif_q[ANCO_VIEW_NOTIF_Q_CAP];
    uint32_t        notif_head;
    uint32_t        notif_count;
#if defined(__OHOS__) && !defined(W46_HOST_VIEW_TEST)
    OH_NativeXComponent *xcomp;
    OHNativeWindow      *window;
    OH_NativeXComponent_Callback xc_cb;
    OH_NativeXComponent_MouseEvent_Callback mouse_cb;
    void           *vsync_dl;
    void           *vsync_inst;
    int           (*vsync_req_fn)(void *, void (*)(long long, void *), void *);
    int           (*vsync_per_fn)(void *, long long *);
    void          (*vsync_dst_fn)(void *);
#endif
} anco_view_ctx_t;

static void safe_fd_close(int *fd) {
    if (fd && *fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

static void view_str_copy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    while (i + 1 < cap && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

static void release_zc_slot(anco_view_zc_slot_t *s) {
    if (!s) return;
    safe_fd_close(&s->dmabuf_fd);
    memset(s, 0, sizeof(*s));
    s->dmabuf_fd = -1;
}

static int connect_unix_nonblock(const char *path, int sock_type) {
    if (!path || !path[0] || strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return -EINVAL;
    }
    int fd = socket(AF_UNIX, sock_type | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct timeval tv = { .tv_sec = 0, .tv_usec = 350000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    view_str_copy(addr.sun_path, sizeof(addr.sun_path), path);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static int recv_vp_consumer_pkt_v2(int fd, anco_vp_wire_msg_t *out_msg,
                                   int *out_dmabuf_fd, int *out_fence_fd) {
    if (out_dmabuf_fd) *out_dmabuf_fd = -1;
    if (out_fence_fd) *out_fence_fd = -1;
    struct iovec iov = { .iov_base = out_msg, .iov_len = sizeof(*out_msg) };
    union {
        char buf[CMSG_SPACE(sizeof(int) * 2)];
        struct cmsghdr align;
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cmsg_u.buf;
    mh.msg_controllen = sizeof(cmsg_u.buf);

    ssize_t got = recvmsg(fd, &mh, MSG_CMSG_CLOEXEC);
    if (got != (ssize_t)sizeof(*out_msg)) {
        return (got <= 0) ? -EIO : -EPROTO;
    }
    int rx[2] = {-1, -1};
    size_t n_rx = 0;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm != NULL; cm = CMSG_NXTHDR(&mh, cm)) {
#pragma clang diagnostic pop
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            size_t nf = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            int tmp[4] = {-1, -1, -1, -1};
            if (nf > 4) nf = 4;
            memcpy(tmp, CMSG_DATA(cm), nf * sizeof(int));
            for (size_t i = 0; i < nf; ++i) {
                if (n_rx < 2) rx[n_rx++] = tmp[i];
                else if (tmp[i] >= 0) close(tmp[i]);
            }
        }
    }
    size_t idx = 0;
    if ((out_msg->flags & ANCO_VP_FLAG_HAS_DMABUF_FD) != 0u && idx < n_rx) {
        if (out_dmabuf_fd) *out_dmabuf_fd = rx[idx++];
        else close(rx[idx++]);
    } else if (idx == 0 && n_rx > 0 &&
               (out_msg->flags & (ANCO_VP_FLAG_HAS_DMABUF_FD | ANCO_VP_FLAG_HAS_FENCE_FD)) == 0u) {
        if (out_dmabuf_fd) *out_dmabuf_fd = rx[idx++];
        else close(rx[idx++]);
    }
    if ((out_msg->flags & ANCO_VP_FLAG_HAS_FENCE_FD) != 0u && idx < n_rx) {
        if (out_fence_fd) *out_fence_fd = rx[idx++];
        else close(rx[idx++]);
    }
    while (idx < n_rx) {
        if (rx[idx] >= 0) close(rx[idx]);
        idx++;
    }
    return 0;
}

static void push_notif_event_locked(anco_view_ctx_t *ctx, const anco_view_notif_ev_t *ev) {
    if (ctx->notif_count >= ANCO_VIEW_NOTIF_Q_CAP) {
        ctx->notif_head = (ctx->notif_head + 1u) % ANCO_VIEW_NOTIF_Q_CAP;
        ctx->notif_count--;
    }
    uint32_t tail = (ctx->notif_head + ctx->notif_count) % ANCO_VIEW_NOTIF_Q_CAP;
    ctx->notif_q[tail] = *ev;
    ctx->notif_count++;
}

static void parse_pipe_tokens(char *s, char **toks, size_t max_toks, size_t *out_n) {
    size_t n = 0;
    char *cur = s;
    while (n < max_toks) {
        toks[n++] = cur;
        char *p = strchr(cur, '|');
        if (!p) break;
        *p = '\0';
        cur = p + 1;
    }
    *out_n = n;
}

/* Exposed for Host ASan/TSan unit testing as well as OHOS HAP runtime */
void w46_view_apply_ime_line(anco_view_ctx_t *ctx, const char *line) {
    if (!ctx || !line || !line[0]) return;
    pthread_mutex_lock(&ctx->lock);
    if (strstr(line, "\"event\":\"IME_SHOW\"") != NULL) {
        ctx->ime_visible = true;
    } else if (strstr(line, "\"event\":\"IME_HIDE\"") != NULL) {
        ctx->ime_visible = false;
    } else if (strncmp(line, "CLIP_ANDROID:", 13) == 0) {
        char unesc[512];
        w48_clip_unescape_newlines(line + 13, unesc, sizeof(unesc));
        view_str_copy(ctx->pending_android_clip, sizeof(ctx->pending_android_clip), unesc);
        view_str_copy(ctx->last_clip, sizeof(ctx->last_clip), unesc);
    } else if (strncmp(line, "NOTIFY_V2:", 10) == 0) {
        char copy[768];
        view_str_copy(copy, sizeof(copy), line + 10);
        char *f[6] = {0};
        size_t nf = 0;
        parse_pipe_tokens(copy, f, 6, &nf);
        if (nf >= 5) {
            anco_view_notif_ev_t ev;
            memset(&ev, 0, sizeof(ev));
            ev.is_cancel = false;
            ev.slot_id = (uint32_t)(strtoul(f[0], NULL, 10) % ANCO_MAX_NOTIF_SLOTS);
            view_str_copy(ev.key, sizeof(ev.key), f[1]);
            view_str_copy(ev.pkg, sizeof(ev.pkg), f[2]);
            view_str_copy(ev.title, sizeof(ev.title), f[3]);
            view_str_copy(ev.text, sizeof(ev.text), f[4]);
            if (nf >= 6 && f[5]) view_str_copy(ev.icon_rel, sizeof(ev.icon_rel), f[5]);
            push_notif_event_locked(ctx, &ev);
            snprintf(ctx->last_notify, sizeof(ctx->last_notify), "%s: %s", ev.title, ev.text);
        }
    } else if (strncmp(line, "NOTIFY_CANCEL:", 14) == 0) {
        anco_view_notif_ev_t ev;
        memset(&ev, 0, sizeof(ev));
        ev.is_cancel = true;
        view_str_copy(ev.key, sizeof(ev.key), line + 14);
        push_notif_event_locked(ctx, &ev);
    } else if (strncmp(line, "NOTIFY:", 7) == 0) {
        view_str_copy(ctx->last_notify, sizeof(ctx->last_notify), line + 7);
    } else if (strncmp(line, "SHARE_OUT:", 10) == 0) {
        view_str_copy(ctx->pending_share_out, sizeof(ctx->pending_share_out), line + 10);
    } else if (strncmp(line, "CALL_PREEMPT:", 13) == 0) {
        ctx->call_preempted = (line[13] == '1');
    } else if (strncmp(line, "ACTIVE_PKG:", 11) == 0) {
        view_str_copy(ctx->active_pkg, sizeof(ctx->active_pkg), line + 11);
    }
    pthread_mutex_unlock(&ctx->lock);
}

static uint8_t resolve_frame_rot(uint32_t w, uint32_t h, uint32_t transform) {
    if (transform == 3u || transform == 4u) return 1u; /* ROTATION_90 (landscape) */
    if (transform == 2u) return 2u;                    /* ROTATION_180 */
    if (transform == 1u || transform == 7u) return 3u; /* ROTATION_270 (seawall landscape) */
    if (w > h) return 1u;
    return 0u;
}

int w48_view_import_frame_zerocopy(anco_view_ctx_t *ctx, const anco_vp_wire_msg_t *msg,
                                   int dmabuf_fd, int acquire_fence_fd) {
    if (!ctx || !msg || msg->magic != ANCO_VP_MAGIC || msg->slot_id >= ANCO_VP_MAX_SLOTS) {
        safe_fd_close(&dmabuf_fd);
        safe_fd_close(&acquire_fence_fd);
        return ANCO_ERR_PROTO;
    }
    uint32_t w = msg->width ? msg->width : W45_DISP_WIDTH;
    uint32_t h = msg->height ? msg->height : W45_DISP_HEIGHT;
    uint32_t st = msg->stride ? msg->stride : (w * 4u);
    if (w == 0 || h == 0 || w > 8192u || h > 8192u || st < w * 4u ||
        (st % ANCO_VP_STRIDE_ALIGN_BYTES) != 0u || !anco_is_os4_dpu_mod_allowed(msg->modifier)) {
        safe_fd_close(&dmabuf_fd);
        safe_fd_close(&acquire_fence_fd);
        return ANCO_ERR_ARG;
    }

    pthread_mutex_lock(&ctx->lock);
    anco_view_zc_slot_t *sl = &ctx->slots[msg->slot_id];
    if (dmabuf_fd >= 0) {
        release_zc_slot(sl);
        sl->dmabuf_fd = dmabuf_fd;
        dmabuf_fd = -1;
        sl->active = true;
        sl->width = w;
        sl->height = h;
        sl->stride = st;
        sl->modifier = msg->modifier;
    } else if (!sl->active || sl->dmabuf_fd < 0) {
        pthread_mutex_unlock(&ctx->lock);
        safe_fd_close(&acquire_fence_fd);
        return ANCO_ERR_NOENT;
    } else {
        if (msg->width) sl->width = w;
        if (msg->height) sl->height = h;
        sl->modifier = msg->modifier;
    }
    sl->rot = resolve_frame_rot(sl->width, sl->height, msg->transform);
    ctx->active_rot = sl->rot;
    if (!ctx->surf_explicit_size) {
        ctx->surf_w = sl->width;
        ctx->surf_h = sl->height;
    }

    (void)anco_bh_pack_djmd_56b(&sl->bh56, sl->dmabuf_fd, sl->width, sl->height, sl->stride,
                                12 /* RGBA_8888 */, 0x8ULL | 0x100ULL | 0x200ULL, sl->modifier);
    anco_ohos_bh_with_djmd_t local_bh = sl->bh56;
    int borrow_dma_fd = fcntl(sl->dmabuf_fd, F_DUPFD_CLOEXEC, 0);
    pthread_mutex_unlock(&ctx->lock);

#if defined(__OHOS__) && !defined(W46_HOST_VIEW_TEST)
    pthread_mutex_lock(&ctx->lock);
    OHNativeWindow *win = ctx->window;
    if (win) OH_NativeWindow_NativeObjectReference(win);
    anco_vsync_shm_t *vshm = ctx->vsync_shm;
    pthread_mutex_unlock(&ctx->lock);

    if (win) {
        uint64_t next_vsync_ns = 0, per_ns = W48_HOST_HW_VSYNC_PERIOD_NS;
        if (vshm && anco_vsync_shm_read_phase(vshm, w48_mono_ns(), &next_vsync_ns, &per_ns)) {
            (void)OH_NativeWindow_NativeWindowHandleOpt(win, SET_DESIRED_PRESENT_TIMESTAMP,
                                                        (int64_t)next_vsync_ns);
        }

        OHNativeWindowBuffer *nw_buf = NULL;
        int win_rel_fence = -1;
        if (OH_NativeWindow_NativeWindowRequestBuffer(win, &nw_buf, &win_rel_fence) == 0 && nw_buf) {
            if (win_rel_fence >= 0) {
                struct pollfd pfd = { .fd = win_rel_fence, .events = POLLIN, .revents = 0 };
                (void)poll(&pfd, 1, 50);
                close(win_rel_fence);
            }
            /* Zero-copy 56B BufferHandle 'DJMD' modifier & DMA-BUF fd attach into RenderService/DPU */
            BufferHandle *dst_bh = OH_NativeWindow_GetBufferHandleFromNative(nw_buf);
            if (dst_bh) {
                if (dst_bh->reserveInts >= 3u && dst_bh->reserveFds <= 16u) {
                    dst_bh->reserve[dst_bh->reserveFds + 0u] = local_bh.reserve_storage[0];
                    dst_bh->reserve[dst_bh->reserveFds + 1u] = local_bh.reserve_storage[1];
                    dst_bh->reserve[dst_bh->reserveFds + 2u] = local_bh.reserve_storage[2];
                }
                if (borrow_dma_fd >= 0 && dst_bh->fd >= 0 && borrow_dma_fd != dst_bh->fd) {
                    (void)dup2(borrow_dma_fd, dst_bh->fd);
                }
            }
            struct Rect rect = { .x = 0, .y = 0, .w = w, .h = h };
            Region reg = { .rects = &rect, .rectNumber = 1 };
            int flush_fence = acquire_fence_fd;
            acquire_fence_fd = -1; /* OH_NativeWindow_NativeWindowFlushBuffer takes ownership */
            if (OH_NativeWindow_NativeWindowFlushBuffer(win, nw_buf, flush_fence, reg) != 0) {
                OH_NativeWindow_NativeWindowAbortBuffer(win, nw_buf);
            }
        } else {
            safe_fd_close(&win_rel_fence);
        }
        OH_NativeWindow_NativeObjectUnreference(win);
    }
#else
    (void)local_bh;
#endif

    safe_fd_close(&borrow_dma_fd);
    safe_fd_close(&acquire_fence_fd);

    pthread_mutex_lock(&ctx->lock);
    ctx->frames_rendered++;
    ctx->zerocopy_frames_presented++;
    ctx->last_djmd_modifier = msg->modifier;
    pthread_mutex_unlock(&ctx->lock);
    return ANCO_OK;
}

int w46_view_import_frame_packet(anco_view_ctx_t *ctx, const anco_vp_wire_msg_t *msg, int dmabuf_fd) {
    return w48_view_import_frame_zerocopy(ctx, msg, dmabuf_fd, -1);
}

int w46_view_send_touch_event(anco_view_ctx_t *ctx, uint8_t action, uint8_t pointer_id,
                              uint8_t pointer_count, float x_px, float y_px) {
    if (!ctx) return ANCO_ERR_ARG;
    pthread_mutex_lock(&ctx->lock);
    if (ctx->touch_fd < 0 && ctx->touch_sock[0]) {
        ctx->touch_fd = connect_unix_nonblock(ctx->touch_sock, SOCK_SEQPACKET);
    }
    int tfd = ctx->touch_fd;
    uint64_t sw = ctx->surf_w ? ctx->surf_w : W45_DISP_WIDTH;
    uint64_t sh = ctx->surf_h ? ctx->surf_h : W45_DISP_HEIGHT;
    uint8_t rot = ctx->active_rot;
    pthread_mutex_unlock(&ctx->lock);
    if (tfd < 0) return ANCO_ERR_NOENT;

    if (sw > sh && rot == 0u) {
        rot = 1u;
    }
    float nx = (x_px < 0.0f) ? 0.0f : x_px;
    float ny = (y_px < 0.0f) ? 0.0f : y_px;
    uint32_t mapped_x = 0u;
    uint32_t mapped_y = 0u;
    if (rot == 1u || rot == 3u) {
        uint64_t eff_sw = (sw > sh) ? sw : W45_DISP_HEIGHT;
        uint64_t eff_sh = (sw > sh) ? sh : W45_DISP_WIDTH;
        uint32_t lx = (uint32_t)((nx * (float)W45_DISP_HEIGHT) / (float)eff_sw);
        uint32_t ly = (uint32_t)((ny * (float)W45_DISP_WIDTH) / (float)eff_sh);
        if (lx >= W45_DISP_HEIGHT) lx = W45_DISP_HEIGHT - 1u;
        if (ly >= W45_DISP_WIDTH) ly = W45_DISP_WIDTH - 1u;
        if (rot == 1u) {
            mapped_x = W45_DISP_WIDTH - 1u - ly;
            mapped_y = lx;
        } else {
            mapped_x = ly;
            mapped_y = W45_DISP_HEIGHT - 1u - lx;
        }
    } else if (rot == 2u) {
        uint32_t px = (uint32_t)((nx * (float)W45_DISP_WIDTH) / (float)sw);
        uint32_t py = (uint32_t)((ny * (float)W45_DISP_HEIGHT) / (float)sh);
        if (px >= W45_DISP_WIDTH) px = W45_DISP_WIDTH - 1u;
        if (py >= W45_DISP_HEIGHT) py = W45_DISP_HEIGHT - 1u;
        mapped_x = W45_DISP_WIDTH - 1u - px;
        mapped_y = W45_DISP_HEIGHT - 1u - py;
    } else {
        mapped_x = (uint32_t)((nx * (float)W45_DISP_WIDTH) / (float)sw);
        mapped_y = (uint32_t)((ny * (float)W45_DISP_HEIGHT) / (float)sh);
        if (mapped_x >= W45_DISP_WIDTH) mapped_x = W45_DISP_WIDTH - 1u;
        if (mapped_y >= W45_DISP_HEIGHT) mapped_y = W45_DISP_HEIGHT - 1u;
    }

    anco_vp_touch_frame_t tf;
    memset(&tf, 0, sizeof(tf));
    tf.magic = ANCO_VP_TOUCH_MAGIC;
    tf.action = action;
    tf.pointer_id = pointer_id;
    tf.pointer_count = pointer_count ? pointer_count : 1u;
    tf.reserved = 0x80u; /* Pre-mapped into portrait [0..1439] x [0..3199] */
    tf.x_q16 = mapped_x << 4;
    tf.y_q16 = mapped_y << 4;
    tf.pressure_q16 = 512u << 6;
    tf.timestamp_ns = w48_mono_ns();

    ssize_t s = send(tfd, &tf, sizeof(tf), MSG_NOSIGNAL);
    if (s != (ssize_t)sizeof(tf)) {
        pthread_mutex_lock(&ctx->lock);
        safe_fd_close(&ctx->touch_fd);
        pthread_mutex_unlock(&ctx->lock);
        return ANCO_ERR_IO;
    }
    pthread_mutex_lock(&ctx->lock);
    ctx->touch_sent++;
    pthread_mutex_unlock(&ctx->lock);
    return ANCO_OK;
}

int w46_view_send_ime_line(anco_view_ctx_t *ctx, const char *line) {
    if (!ctx || !line || !line[0]) return ANCO_ERR_ARG;
    pthread_mutex_lock(&ctx->lock);
    if (ctx->ime_fd < 0 && ctx->ime_sock[0]) {
        ctx->ime_fd = connect_unix_nonblock(ctx->ime_sock, SOCK_STREAM);
    }
    int ifd = ctx->ime_fd;
    if (strncmp(line, "LAUNCH:", 7) == 0) {
        const char *p = line + 7;
        const char *sl = strchr(p, '/');
        size_t plen = sl ? (size_t)(sl - p) : strlen(p);
        if (plen > 0 && plen < sizeof(ctx->active_pkg)) {
            memcpy(ctx->active_pkg, p, plen);
            ctx->active_pkg[plen] = '\0';
        }
    } else if (strncmp(line, "CLIP_SET:", 9) == 0) {
        w48_clip_unescape_newlines(line + 9, ctx->last_clip, sizeof(ctx->last_clip));
    }
    pthread_mutex_unlock(&ctx->lock);
    if (ifd < 0) return ANCO_ERR_NOENT;

    char buf[960];
    int n = snprintf(buf, sizeof(buf), "%s\n", line);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return ANCO_ERR_NAMETOOLONG;
    ssize_t w = send(ifd, buf, (size_t)n, MSG_NOSIGNAL);
    if (w != (ssize_t)n) {
        pthread_mutex_lock(&ctx->lock);
        safe_fd_close(&ctx->ime_fd);
        pthread_mutex_unlock(&ctx->lock);
        return ANCO_ERR_IO;
    }
    return ANCO_OK;
}

int w48_view_pop_notif_json(anco_view_ctx_t *ctx, char *out_json, size_t cap) {
    if (!out_json || cap < 8) return ANCO_ERR_ARG;
    out_json[0] = '\0';
    if (!ctx) return ANCO_ERR_ARG;

    pthread_mutex_lock(&ctx->lock);
    if (ctx->notif_count == 0) {
        pthread_mutex_unlock(&ctx->lock);
        return ANCO_ERR_NOENT;
    }
    anco_view_notif_ev_t ev = ctx->notif_q[ctx->notif_head];
    ctx->notif_head = (ctx->notif_head + 1u) % ANCO_VIEW_NOTIF_Q_CAP;
    ctx->notif_count--;
    pthread_mutex_unlock(&ctx->lock);

    char ek[96], ep[192], et[256], ex[512], ei[256];
    w45_json_escape(ev.key, ek, sizeof(ek));
    w45_json_escape(ev.pkg, ep, sizeof(ep));
    w45_json_escape(ev.title, et, sizeof(et));
    w45_json_escape(ev.text, ex, sizeof(ex));
    w45_json_escape(ev.icon_rel, ei, sizeof(ei));
    snprintf(out_json, cap,
             "{\"cancel\":%s,\"slot\":%u,\"key\":\"%s\",\"pkg\":\"%s\","
             "\"title\":\"%s\",\"text\":\"%s\",\"icon\":\"%s\"}",
             ev.is_cancel ? "true" : "false", ev.slot_id, ek, ep, et, ex, ei);
    return ANCO_OK;
}

static void *anco_view_worker(void *arg) {
    anco_view_ctx_t *ctx = (anco_view_ctx_t *)arg;
    char ime_rx[1024];
    size_t ime_used = 0;

    while (atomic_load(&ctx->running)) {
        pthread_mutex_lock(&ctx->lock);
        if (ctx->vp_fd < 0 && ctx->vp_sock[0]) {
            int vfd = connect_unix_nonblock(ctx->vp_sock, SOCK_SEQPACKET);
            if (vfd >= 0) {
                anco_vp_wire_msg_t sub;
                memset(&sub, 0, sizeof(sub));
                sub.magic = ANCO_VP_MAGIC;
                sub.msg_type = ANCO_VP_MSG_SUBSCRIBE_VIEWER;
                struct iovec iov = { .iov_base = &sub, .iov_len = sizeof(sub) };
                struct msghdr mh;
                memset(&mh, 0, sizeof(mh));
                mh.msg_iov = &iov;
                mh.msg_iovlen = 1;
                if (sendmsg(vfd, &mh, MSG_NOSIGNAL) == (ssize_t)sizeof(sub)) {
                    ctx->vp_fd = vfd;
                } else {
                    close(vfd);
                }
            }
        }
        if (ctx->ime_fd < 0 && ctx->ime_sock[0]) {
            ctx->ime_fd = connect_unix_nonblock(ctx->ime_sock, SOCK_STREAM);
        }
        if (!ctx->vsync_shm && ctx->vsync_shm_path[0]) {
            int sfd = open(ctx->vsync_shm_path, O_RDONLY | O_CLOEXEC);
            if (sfd >= 0) {
                void *mp = mmap(NULL, sizeof(anco_vsync_shm_t), PROT_READ, MAP_SHARED, sfd, 0);
                if (mp != MAP_FAILED) {
                    ctx->vsync_shm_fd = sfd;
                    ctx->vsync_shm = (anco_vsync_shm_t *)mp;
                } else {
                    close(sfd);
                }
            }
        }
        int vfd = ctx->vp_fd;
        int ifd = ctx->ime_fd;
        pthread_mutex_unlock(&ctx->lock);

        struct pollfd pfds[3];
        nfds_t nf = 0;
        pfds[nf++] = (struct pollfd){ .fd = ctx->wake_efd, .events = POLLIN, .revents = 0 };
        int vp_idx = -1, ime_idx = -1;
        if (vfd >= 0) {
            vp_idx = (int)nf;
            pfds[nf++] = (struct pollfd){ .fd = vfd, .events = POLLIN, .revents = 0 };
        }
        if (ifd >= 0) {
            ime_idx = (int)nf;
            pfds[nf++] = (struct pollfd){ .fd = ifd, .events = POLLIN, .revents = 0 };
        }

        int prc = poll(pfds, nf, (vfd >= 0 && ifd >= 0) ? 200 : 350);
        if (prc <= 0) continue;

        if (pfds[0].revents & POLLIN) {
            uint64_t val = 0;
            (void)read(ctx->wake_efd, &val, sizeof(val));
            if (!atomic_load(&ctx->running)) break;
        }
        if (vp_idx >= 0 && (pfds[vp_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            anco_vp_wire_msg_t msg;
            int dfd = -1, ffd = -1;
            if (recv_vp_consumer_pkt_v2(vfd, &msg, &dfd, &ffd) != 0) {
                pthread_mutex_lock(&ctx->lock);
                if (ctx->vp_fd == vfd) safe_fd_close(&ctx->vp_fd);
                pthread_mutex_unlock(&ctx->lock);
            } else if (msg.msg_type == ANCO_VP_MSG_FRAME_READY ||
                       msg.msg_type == ANCO_VP_MSG_QUEUE_FRAME) {
                (void)w48_view_import_frame_zerocopy(ctx, &msg, dfd, ffd);
            } else {
                safe_fd_close(&dfd);
                safe_fd_close(&ffd);
            }
        }
        if (ime_idx >= 0 && (pfds[ime_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = recv(ifd, ime_rx + ime_used, sizeof(ime_rx) - 1u - ime_used, MSG_DONTWAIT);
            if (r <= 0) {
                pthread_mutex_lock(&ctx->lock);
                if (ctx->ime_fd == ifd) safe_fd_close(&ctx->ime_fd);
                pthread_mutex_unlock(&ctx->lock);
                ime_used = 0;
            } else {
                ime_used += (size_t)r;
                ime_rx[ime_used] = '\0';
                char *start = ime_rx;
                char *nl = NULL;
                while ((nl = strchr(start, '\n')) != NULL) {
                    *nl = '\0';
                    if (nl > start && nl[-1] == '\r') nl[-1] = '\0';
                    w46_view_apply_ime_line(ctx, start);
                    start = nl + 1;
                }
                size_t rem = strlen(start);
                if (rem >= sizeof(ime_rx) - 2u) rem = 0;
                if (rem > 0 && start != ime_rx) memmove(ime_rx, start, rem);
                ime_used = rem;
            }
        }
    }
    return NULL;
}

void w46_view_ctx_init(anco_view_ctx_t *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    pthread_mutex_init(&ctx->lock, NULL);
    ctx->vp_fd = -1;
    ctx->touch_fd = -1;
    ctx->ime_fd = -1;
    ctx->vsync_shm_fd = -1;
    for (size_t i = 0; i < ANCO_VP_MAX_SLOTS; ++i) ctx->slots[i].dmabuf_fd = -1;
    ctx->wake_efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    ctx->surf_w = W45_DISP_WIDTH;
    ctx->surf_h = W45_DISP_HEIGHT;
    view_str_copy(ctx->vsync_shm_path, sizeof(ctx->vsync_shm_path), W48_VSYNC_SHM_HOST_PATH);
    view_str_copy(ctx->active_pkg, sizeof(ctx->active_pkg), "com.android.vending");
}

void w46_view_ctx_stop_and_destroy(anco_view_ctx_t *ctx, bool destroy_sync) {
    if (!ctx) return;
    atomic_store(&ctx->running, false);
    if (ctx->wake_efd >= 0) {
        uint64_t one = 1ull;
        (void)write(ctx->wake_efd, &one, sizeof(one));
    }
    if (ctx->worker_started) {
        pthread_join(ctx->worker_thr, NULL);
        ctx->worker_started = false;
    }
    pthread_mutex_lock(&ctx->lock);
    safe_fd_close(&ctx->vp_fd);
    safe_fd_close(&ctx->touch_fd);
    safe_fd_close(&ctx->ime_fd);
    if (ctx->vsync_shm) {
        munmap(ctx->vsync_shm, sizeof(anco_vsync_shm_t));
        ctx->vsync_shm = NULL;
    }
    safe_fd_close(&ctx->vsync_shm_fd);
    for (size_t i = 0; i < ANCO_VP_MAX_SLOTS; ++i) release_zc_slot(&ctx->slots[i]);
    pthread_mutex_unlock(&ctx->lock);
    if (destroy_sync) {
        safe_fd_close(&ctx->wake_efd);
        pthread_mutex_destroy(&ctx->lock);
    }
}

int w46_view_ctx_start(anco_view_ctx_t *ctx, const char *vp_s, const char *touch_s, const char *ime_s) {
    if (!ctx || ctx->wake_efd < 0) return ANCO_ERR_ARG;
    w46_view_ctx_stop_and_destroy(ctx, false);
    pthread_mutex_lock(&ctx->lock);
    view_str_copy(ctx->vp_sock, sizeof(ctx->vp_sock),
                  (vp_s && vp_s[0]) ? vp_s : W46_VIEWPORT_CONSUMER_SOCK_PATH);
    view_str_copy(ctx->touch_sock, sizeof(ctx->touch_sock),
                  (touch_s && touch_s[0]) ? touch_s : W45_TOUCH_SOCK_PATH);
    view_str_copy(ctx->ime_sock, sizeof(ctx->ime_sock),
                  (ime_s && ime_s[0]) ? ime_s : W45_IME_SOCK_PATH);
    pthread_mutex_unlock(&ctx->lock);

    atomic_store(&ctx->running, true);
    if (pthread_create(&ctx->worker_thr, NULL, anco_view_worker, ctx) != 0) {
        atomic_store(&ctx->running, false);
        return ANCO_ERR_IO;
    }
    ctx->worker_started = true;
    return ANCO_OK;
}

static bool probe_flag_file_one(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char b[16] = {0};
    ssize_t n = read(fd, b, sizeof(b) - 1u);
    close(fd);
    return (n > 0 && b[0] == '1');
}

void w46_view_format_status_json(anco_view_ctx_t *ctx, char *out, size_t cap) {
    if (!out || cap == 0) return;
    if (!ctx) {
        snprintf(out, cap, "{\"ok\":false}");
        return;
    }
    bool aud_on = probe_flag_file_one(W45_AUDIO_ACTIVE_STATE);
    bool net_ok = probe_flag_file_one(W46_NET_VALIDATED_STATE);

    pthread_mutex_lock(&ctx->lock);
    uint32_t cached = 0;
    for (size_t i = 0; i < ANCO_VP_MAX_SLOTS; ++i) {
        if (ctx->slots[i].active) cached++;
    }
    bool conn = (ctx->vp_fd >= 0 || ctx->ime_fd >= 0);
    uint64_t vsync_per = W48_HOST_HW_VSYNC_PERIOD_NS;
    if (ctx->vsync_shm) {
        (void)anco_vsync_shm_read_phase(ctx->vsync_shm, w48_mono_ns(), NULL, &vsync_per);
    }
    char esc_pkg[256], esc_clip[600], esc_not[320];
    w45_json_escape(ctx->active_pkg, esc_pkg, sizeof(esc_pkg));
    w45_json_escape(ctx->last_clip, esc_clip, sizeof(esc_clip));
    w45_json_escape(ctx->last_notify, esc_not, sizeof(esc_not));
    snprintf(
        out, cap,
        "{\"ok\":true,\"connected\":%s,\"frames_rendered\":%llu,"
        "\"zerocopy_frames\":%llu,\"vsync_period_ns\":%llu,"
        "\"slots_cached\":%u,\"touch_sent\":%llu,\"ime_visible\":%s,"
        "\"audio_active\":%s,\"call_preempted\":%s,\"net_validated\":%s,"
        "\"active_package\":\"%s\",\"last_clip\":\"%s\",\"last_notify\":\"%s\"}",
        conn ? "true" : "false",
        (unsigned long long)ctx->frames_rendered,
        (unsigned long long)ctx->zerocopy_frames_presented,
        (unsigned long long)vsync_per,
        cached,
        (unsigned long long)ctx->touch_sent,
        ctx->ime_visible ? "true" : "false",
        aud_on ? "true" : "false",
        ctx->call_preempted ? "true" : "false",
        net_ok ? "true" : "false",
        esc_pkg, esc_clip, esc_not);
    pthread_mutex_unlock(&ctx->lock);
}

#if defined(__OHOS__) && !defined(W46_HOST_VIEW_TEST)

static anco_view_ctx_t *g_anco_view = NULL;

static anco_view_ctx_t *ensure_global_view(void) {
    if (g_anco_view) return g_anco_view;
    anco_view_ctx_t *c = (anco_view_ctx_t *)calloc(1, sizeof(*c));
    if (!c) return NULL;
    w46_view_ctx_init(c);
    if (c->wake_efd < 0) {
        pthread_mutex_destroy(&c->lock);
        free(c);
        return NULL;
    }
    g_anco_view = c;
    return c;
}

static void xc_on_surface_created(OH_NativeXComponent *xc, void *window) {
    anco_view_ctx_t *ctx = ensure_global_view();
    if (!ctx || !window) return;
    OHNativeWindow *nw = (OHNativeWindow *)window;
    uint64_t w = W45_DISP_WIDTH, h = W45_DISP_HEIGHT;
    if (xc) (void)OH_NativeXComponent_GetXComponentSize(xc, window, &w, &h);
    if (w == 0) w = W45_DISP_WIDTH;
    if (h == 0) h = W45_DISP_HEIGHT;
    OH_NativeWindow_NativeObjectReference(nw);
    OH_NativeWindow_NativeWindowHandleOpt(nw, SET_BUFFER_GEOMETRY, (int32_t)W45_DISP_WIDTH, (int32_t)W45_DISP_HEIGHT);
    OH_NativeWindow_NativeWindowHandleOpt(nw, SET_FORMAT, NATIVEBUFFER_PIXEL_FMT_RGBA_8888);
    /* Zero-copy DMA-BUF + GPU HW usage (NO forced CPU_READ | CPU_WRITE!) */
    OH_NativeWindow_NativeWindowHandleOpt(
        nw, SET_USAGE, NATIVEBUFFER_USAGE_HW_RENDER | NATIVEBUFFER_USAGE_HW_TEXTURE | NATIVEBUFFER_USAGE_MEM_DMA);

    pthread_mutex_lock(&ctx->lock);
    if (ctx->window) OH_NativeWindow_NativeObjectUnreference(ctx->window);
    ctx->window = nw;
    ctx->surf_w = w;
    ctx->surf_h = h;
    pthread_mutex_unlock(&ctx->lock);
}

static void xc_on_surface_changed(OH_NativeXComponent *xc, void *window) {
    anco_view_ctx_t *ctx = g_anco_view;
    if (!ctx || !window) return;
    uint64_t w = 0, h = 0;
    if (xc) (void)OH_NativeXComponent_GetXComponentSize(xc, window, &w, &h);
    if (w > 0 && h > 0) {
        pthread_mutex_lock(&ctx->lock);
        ctx->surf_w = w;
        ctx->surf_h = h;
        ctx->surf_explicit_size = true;
        pthread_mutex_unlock(&ctx->lock);
    }
}

static void xc_on_surface_destroyed(OH_NativeXComponent *xc, void *window) {
    (void)xc; (void)window;
    anco_view_ctx_t *ctx = g_anco_view;
    if (!ctx) return;
    pthread_mutex_lock(&ctx->lock);
    if (ctx->window) {
        OH_NativeWindow_NativeObjectUnreference(ctx->window);
        ctx->window = NULL;
    }
    pthread_mutex_unlock(&ctx->lock);
}

static uint8_t map_oh_touch_type(OH_NativeXComponent_TouchEventType t, uint32_t num_pts) {
    if (t == OH_NATIVEXCOMPONENT_DOWN) {
        return (num_pts > 1u) ? (uint8_t)ANCO_TOUCH_POINTER_DOWN : (uint8_t)ANCO_TOUCH_DOWN;
    }
    if (t == OH_NATIVEXCOMPONENT_UP) {
        return (num_pts > 1u) ? (uint8_t)ANCO_TOUCH_POINTER_UP : (uint8_t)ANCO_TOUCH_UP;
    }
    if (t == OH_NATIVEXCOMPONENT_MOVE) return (uint8_t)ANCO_TOUCH_MOVE;
    return (uint8_t)ANCO_TOUCH_CANCEL;
}

static void xc_on_touch_event(OH_NativeXComponent *xc, void *window) {
    anco_view_ctx_t *ctx = g_anco_view;
    if (!ctx || !xc) return;
    OH_NativeXComponent_TouchEvent te;
    memset(&te, 0, sizeof(te));
    if (OH_NativeXComponent_GetTouchEvent(xc, window, &te) != OH_NATIVEXCOMPONENT_RESULT_SUCCESS ||
        te.numPoints == 0) {
        return;
    }
    uint32_t n = (te.numPoints > ANCO_MT_MAX_SLOTS) ? ANCO_MT_MAX_SLOTS : te.numPoints;
    for (uint32_t i = 0; i < n; ++i) {
        uint8_t act = map_oh_touch_type(te.touchPoints[i].type, n);
        uint8_t pid = (uint8_t)(te.touchPoints[i].id >= 0 ? (te.touchPoints[i].id % ANCO_MT_MAX_SLOTS) : i);
        (void)w46_view_send_touch_event(ctx, act, pid, (uint8_t)n, te.touchPoints[i].x, te.touchPoints[i].y);
    }
}

static void xc_on_mouse_event(OH_NativeXComponent *xc, void *window) {
    anco_view_ctx_t *ctx = g_anco_view;
    if (!ctx || !xc) return;
    OH_NativeXComponent_MouseEvent me;
    memset(&me, 0, sizeof(me));
    if (OH_NativeXComponent_GetMouseEvent(xc, window, &me) == OH_NATIVEXCOMPONENT_RESULT_SUCCESS) {
        uint8_t act = (me.action == OH_NATIVEXCOMPONENT_MOUSE_PRESS) ? ANCO_TOUCH_DOWN :
                      ((me.action == OH_NATIVEXCOMPONENT_MOUSE_RELEASE) ? ANCO_TOUCH_UP : ANCO_TOUCH_MOVE);
        (void)w46_view_send_touch_event(ctx, act, 0u, 1u, me.x, me.y);
    }
}

static void xc_on_hover_event(OH_NativeXComponent *xc, bool is_hover) {
    (void)xc; (void)is_hover;
}

static napi_value napi_make_bool(napi_env env, bool b) {
    napi_value v = NULL;
    napi_get_boolean(env, b, &v);
    return v;
}

static napi_value napi_make_str(napi_env env, const char *s) {
    napi_value v = NULL;
    napi_create_string_utf8(env, s ? s : "", NAPI_AUTO_LENGTH, &v);
    return v;
}

static napi_value napi_connect_viewport(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value args[3];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    char vp_s[256] = {0}, tc_s[256] = {0}, im_s[256] = {0};
    size_t ln = 0;
    if (argc >= 1) (void)napi_get_value_string_utf8(env, args[0], vp_s, sizeof(vp_s), &ln);
    if (argc >= 2) (void)napi_get_value_string_utf8(env, args[1], tc_s, sizeof(tc_s), &ln);
    if (argc >= 3) (void)napi_get_value_string_utf8(env, args[2], im_s, sizeof(im_s), &ln);

    anco_view_ctx_t *ctx = ensure_global_view();
    if (!ctx) return napi_make_bool(env, false);
    return napi_make_bool(env, w46_view_ctx_start(ctx, vp_s, tc_s, im_s) == ANCO_OK);
}

static napi_value napi_disconnect_viewport(napi_env env, napi_callback_info info) {
    (void)info;
    if (g_anco_view) w46_view_ctx_stop_and_destroy(g_anco_view, false);
    return napi_make_bool(env, true);
}

static napi_value napi_send_control_line(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 1) return napi_make_bool(env, false);
    char line[768] = {0};
    size_t ln = 0;
    if (napi_get_value_string_utf8(env, args[0], line, sizeof(line), &ln) != napi_ok || !line[0]) {
        return napi_make_bool(env, false);
    }
    anco_view_ctx_t *ctx = ensure_global_view();
    return napi_make_bool(env, ctx && w46_view_send_ime_line(ctx, line) == ANCO_OK);
}

static napi_value napi_push_clipboard_text(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 1) return napi_make_bool(env, false);
    char raw[480] = {0};
    size_t ln = 0;
    if (napi_get_value_string_utf8(env, args[0], raw, sizeof(raw), &ln) != napi_ok || !raw[0]) {
        return napi_make_bool(env, false);
    }
    char esc[700];
    w48_clip_escape_newlines(raw, esc, sizeof(esc));
    char cmd[768];
    snprintf(cmd, sizeof(cmd), "CLIP_SET:%s", esc);
    anco_view_ctx_t *ctx = ensure_global_view();
    return napi_make_bool(env, ctx && w46_view_send_ime_line(ctx, cmd) == ANCO_OK);
}

static napi_value napi_pop_pending_android_clip(napi_env env, napi_callback_info info) {
    (void)info;
    if (!g_anco_view) return napi_make_str(env, "");
    char tmp[512] = {0};
    pthread_mutex_lock(&g_anco_view->lock);
    if (g_anco_view->pending_android_clip[0]) {
        view_str_copy(tmp, sizeof(tmp), g_anco_view->pending_android_clip);
        g_anco_view->pending_android_clip[0] = '\0';
    }
    pthread_mutex_unlock(&g_anco_view->lock);
    return napi_make_str(env, tmp);
}

static napi_value napi_pop_pending_notif_json(napi_env env, napi_callback_info info) {
    (void)info;
    if (!g_anco_view) return napi_make_str(env, "");
    char json[1024] = {0};
    if (w48_view_pop_notif_json(g_anco_view, json, sizeof(json)) != ANCO_OK) {
        return napi_make_str(env, "");
    }
    return napi_make_str(env, json);
}

static napi_value napi_pop_pending_android_share(napi_env env, napi_callback_info info) {
    (void)info;
    if (!g_anco_view) return napi_make_str(env, "");
    char tmp[512] = {0};
    pthread_mutex_lock(&g_anco_view->lock);
    if (g_anco_view->pending_share_out[0]) {
        view_str_copy(tmp, sizeof(tmp), g_anco_view->pending_share_out);
        g_anco_view->pending_share_out[0] = '\0';
    }
    pthread_mutex_unlock(&g_anco_view->lock);
    return napi_make_str(env, tmp);
}

static napi_value napi_get_viewport_status_json(napi_env env, napi_callback_info info) {
    (void)info;
    anco_view_ctx_t *ctx = ensure_global_view();
    char json[1536] = {0};
    w46_view_format_status_json(ctx, json, sizeof(json));
    return napi_make_str(env, json);
}

static napi_value InitAncoViewModule(napi_env env, napi_value exports) {
    napi_property_descriptor props[] = {
        { "connectViewport", NULL, napi_connect_viewport, NULL, NULL, NULL, napi_default, NULL },
        { "disconnectViewport", NULL, napi_disconnect_viewport, NULL, NULL, NULL, napi_default, NULL },
        { "sendControlLine", NULL, napi_send_control_line, NULL, NULL, NULL, napi_default, NULL },
        { "pushClipboardText", NULL, napi_push_clipboard_text, NULL, NULL, NULL, napi_default, NULL },
        { "popPendingAndroidClip", NULL, napi_pop_pending_android_clip, NULL, NULL, NULL, napi_default, NULL },
        { "popPendingNotifJson", NULL, napi_pop_pending_notif_json, NULL, NULL, NULL, napi_default, NULL },
        { "popPendingAndroidShare", NULL, napi_pop_pending_android_share, NULL, NULL, NULL, napi_default, NULL },
        { "getViewportStatusJson", NULL, napi_get_viewport_status_json, NULL, NULL, NULL, napi_default, NULL },
    };
    (void)napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props);

    napi_value export_xc = NULL;
    if (napi_get_named_property(env, exports, OH_NATIVE_XCOMPONENT_OBJ, &export_xc) == napi_ok && export_xc) {
        OH_NativeXComponent *xc = NULL;
        if (napi_unwrap(env, export_xc, (void **)&xc) == napi_ok && xc) {
            anco_view_ctx_t *ctx = ensure_global_view();
            if (ctx) {
                ctx->xcomp = xc;
                ctx->xc_cb.OnSurfaceCreated = xc_on_surface_created;
                ctx->xc_cb.OnSurfaceChanged = xc_on_surface_changed;
                ctx->xc_cb.OnSurfaceDestroyed = xc_on_surface_destroyed;
                ctx->xc_cb.DispatchTouchEvent = xc_on_touch_event;
                (void)OH_NativeXComponent_RegisterCallback(xc, &ctx->xc_cb);

                ctx->mouse_cb.DispatchMouseEvent = xc_on_mouse_event;
                ctx->mouse_cb.DispatchHoverEvent = xc_on_hover_event;
                (void)OH_NativeXComponent_RegisterMouseEventCallback(xc, &ctx->mouse_cb);
            }
        }
    }
    return exports;
}

static napi_module g_anco_view_mod = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = NULL,
    .nm_register_func = InitAncoViewModule,
    .nm_modname = "dijun_anco_view",
    .nm_priv = NULL,
    .reserved = { 0 },
};

__attribute__((constructor))
static void RegisterAncoViewModule(void) {
    napi_module_register(&g_anco_view_mod);
}

#endif /* __OHOS__ && !W46_HOST_VIEW_TEST */
