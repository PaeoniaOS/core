/* SPDX-License-Identifier: Apache-2.0
 * hwcomposer_dijun_anco.c - Container Android 17 (OS4.0.5.0)
 * True AIDL Hardware Composer V3 Service (/vendor/bin/hw/hwcomposer.dijun_anco):
 *   - Phase-locked to host OHOS RenderService/DPU real 8.26ms (8,264,463ns)
 *     hardware VSync via /data/virt_service/vsync_phase.shm (zero beat-frequency judder!);
 *   - Forwards 4-slot OS4 Mali-G925 DMA-BUF + acquire_fence + 'DJMD' AFBC modifier
 *     zero-copy over SCM_RIGHTS to /data/virt_service/viewport.sock.
 *
 * Strictly zero fchmod/abort/__assert_fail/system/popen/emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"
#include "w45_binder_aidl_compat.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/dma-heap.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define HWC3_IFACE_VERSION               3
#define HWC3_IFACE_HASH                  "d24fcd9648b8b2e7287f9238eee9180244612c10"
#define HWC3_COMPOSER_DESC               "android.hardware.graphics.composer3.IComposer"
#define HWC3_CLIENT_DESC                 "android.hardware.graphics.composer3.IComposerClient"
#define HWC3_CALLBACK_DESC               "android.hardware.graphics.composer3.IComposerCallback"
#define HWC3_SERVICE_INSTANCE            "android.hardware.graphics.composer3.IComposer/default"

#define HWC3_TX_GET_HASH                 0xfffffeu
#define HWC3_TX_GET_VERSION              0xffffffu

#define HWC3_CB_ON_HOTPLUG               0x1u
#define HWC3_CB_ON_REFRESH               0x2u
#define HWC3_CB_ON_VSYNC                 0x4u

#define HWC3_RES_TAG_PRESENT_FENCE       3
#define HWC3_RES_TAG_RELEASE_FENCES      4
#define HWC3_RES_TAG_POV_RESULT          5

static volatile sig_atomic_t g_hwc_stop = 0;

__attribute__((unused))
static void on_hwc_sig(int sig) {
    (void)sig;
    g_hwc_stop = 1;
}

typedef struct {
    int sock_fd;
    int slot_fds[ANCO_VP_MAX_SLOTS];
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint64_t vsync_period_ns;
    uint64_t frames_presented;
} anco_hwc_ctx_t;

typedef struct {
    pthread_mutex_t lock;
    char sock_path[W45_PATH_MAX];
    char vsync_shm_path[W45_PATH_MAX];
    int vsync_shm_fd;
    const anco_vsync_shm_t *vsync_shm;
    anco_hwc_ctx_t vp_ctx;
    AIBinder *callback_binder;
    _Atomic bool vsync_enabled;
    _Atomic bool hotplug_sent;
    _Atomic uint64_t aidl_exec_calls;
    _Atomic uint64_t aidl_frames_forwarded;
    _Atomic uint64_t vsync_phase_locked_ticks;
    int64_t next_layer_id;
    int64_t next_vdisp_id;
    int32_t active_color_mode;
    int32_t active_power_mode;
    pthread_t vsync_thr;
    bool vsync_thr_started;
    _Atomic bool destroy_flag;
} hwc3_service_state_t;

static AIBinder_Class *g_composer_cls = NULL;
static AIBinder_Class *g_client_cls = NULL;

static int alloc_dmabuf_or_memfd(size_t byte_len) {
    int hfd = open("/dev/dma_heap/system", O_RDONLY | O_CLOEXEC);
    if (hfd >= 0) {
        struct dma_heap_allocation_data alloc;
        memset(&alloc, 0, sizeof(alloc));
        alloc.len = byte_len;
        alloc.fd_flags = O_RDWR | O_CLOEXEC;
        if (ioctl(hfd, DMA_HEAP_IOCTL_ALLOC, &alloc) == 0 && (int)alloc.fd >= 0) {
            close(hfd);
            return (int)alloc.fd;
        }
        close(hfd);
    }
    int mfd = memfd_create("anco_hwc_fb", MFD_CLOEXEC);
    if (mfd >= 0 && ftruncate(mfd, (off_t)byte_len) != 0) {
        close(mfd);
        return -1;
    }
    return mfd;
}

__attribute__((visibility("default")))
int dijun_anco_hwc_connect(anco_hwc_ctx_t *ctx, const char *sock_path) {
    if (!ctx) return ANCO_ERR_ARG;
    memset(ctx, 0, sizeof(*ctx));
    ctx->sock_fd = -1;
    for (size_t i = 0; i < ANCO_VP_MAX_SLOTS; ++i) ctx->slot_fds[i] = -1;
    ctx->width = W45_DISP_WIDTH;
    ctx->height = W45_DISP_HEIGHT;
    ctx->stride = W45_DISP_STRIDE_BYTES;
    ctx->vsync_period_ns = W48_HOST_HW_VSYNC_PERIOD_NS;

    const char *sp = (sock_path && sock_path[0]) ? sock_path : W45_CONT_VIEWPORT_SOCK_PATH;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sp, sizeof(addr.sun_path) - 1u);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    ctx->sock_fd = fd;

    anco_vp_wire_msg_t hello, rep;
    memset(&hello, 0, sizeof(hello));
    hello.magic = ANCO_VP_MAGIC;
    hello.msg_type = ANCO_VP_MSG_HELLO;
    hello.width = ctx->width;
    hello.height = ctx->height;
    hello.stride = ctx->stride;
    if (anco_vp_send_packet(ctx->sock_fd, &hello, -1, -1) != ANCO_OK ||
        anco_vp_recv_packet(ctx->sock_fd, &rep, NULL, NULL) != ANCO_OK) {
        close(ctx->sock_fd);
        ctx->sock_fd = -1;
        return ANCO_ERR_IO;
    }
    return ANCO_OK;
}

__attribute__((visibility("default")))
void dijun_anco_hwc_disconnect(anco_hwc_ctx_t *ctx) {
    if (!ctx) return;
    for (size_t i = 0; i < ANCO_VP_MAX_SLOTS; ++i) {
        if (ctx->slot_fds[i] >= 0) {
            close(ctx->slot_fds[i]);
            ctx->slot_fds[i] = -1;
        }
    }
    if (ctx->sock_fd >= 0) {
        close(ctx->sock_fd);
        ctx->sock_fd = -1;
    }
}

__attribute__((visibility("default")))
int dijun_anco_hwc_present_slot_mod(anco_hwc_ctx_t *ctx, uint16_t slot_id,
                                    int dmabuf_fd, int acquire_fence_fd,
                                    uint64_t modifier, bool zerocopy_fence,
                                    int *out_release_fence_fd) {
    if (out_release_fence_fd) *out_release_fence_fd = -1;
    if (!ctx || ctx->sock_fd < 0 || slot_id >= ANCO_VP_MAX_SLOTS) return ANCO_ERR_ARG;

    uint64_t clean_mod = anco_is_os4_dpu_mod_allowed(modifier) ? modifier : ANCO_DRM_MOD_LINEAR;
    uint64_t now_ns = w48_mono_ns();

    if (dmabuf_fd >= 0) {
        if (ctx->slot_fds[slot_id] >= 0) {
            close(ctx->slot_fds[slot_id]);
            ctx->slot_fds[slot_id] = -1;
        }
        anco_vp_wire_msg_t alloc_msg, rep;
        memset(&alloc_msg, 0, sizeof(alloc_msg));
        alloc_msg.magic = ANCO_VP_MAGIC;
        alloc_msg.msg_type = ANCO_VP_MSG_ALLOC_SLOT;
        alloc_msg.slot_id = slot_id;
        alloc_msg.width = ctx->width;
        alloc_msg.height = ctx->height;
        alloc_msg.stride = ctx->stride;
        alloc_msg.drm_format = ANCO_DRM_FORMAT_ABGR8888;
        alloc_msg.modifier = clean_mod;
        if (anco_vp_send_packet(ctx->sock_fd, &alloc_msg, dmabuf_fd, -1) != ANCO_OK) {
            return ANCO_ERR_IO;
        }
        int r0 = -1, r1 = -1;
        if (anco_vp_recv_packet(ctx->sock_fd, &rep, &r0, &r1) != ANCO_OK) return ANCO_ERR_IO;
        if (r0 >= 0) close(r0);
        if (r1 >= 0) close(r1);
        ctx->slot_fds[slot_id] = dup(dmabuf_fd);
    } else if (ctx->slot_fds[slot_id] < 0) {
        return ANCO_ERR_NOENT;
    }

    anco_vp_wire_msg_t qmsg, qrep;
    memset(&qmsg, 0, sizeof(qmsg));
    qmsg.magic = ANCO_VP_MAGIC;
    qmsg.msg_type = ANCO_VP_MSG_QUEUE_FRAME;
    qmsg.slot_id = slot_id;
    qmsg.width = ctx->width;
    qmsg.height = ctx->height;
    qmsg.stride = ctx->stride;
    qmsg.drm_format = ANCO_DRM_FORMAT_ABGR8888;
    qmsg.modifier = clean_mod;
    qmsg.frame_seq = ++ctx->frames_presented;
    qmsg.timestamp_ns = now_ns;
    if (zerocopy_fence) {
        qmsg.flags |= ANCO_VP_FLAG_DJMD_ZEROCOPY;
    }

    if (anco_vp_send_packet(ctx->sock_fd, &qmsg, -1, acquire_fence_fd) != ANCO_OK) {
        return ANCO_ERR_IO;
    }
    int rf0 = -1, rf1 = -1;
    if (anco_vp_recv_packet(ctx->sock_fd, &qrep, &rf0, &rf1) != ANCO_OK) {
        return ANCO_ERR_IO;
    }
    if (rf0 >= 0) close(rf0);
    if (rf1 >= 0) {
        if (out_release_fence_fd) *out_release_fence_fd = rf1;
        else close(rf1);
    }
    return ANCO_OK;
}

__attribute__((visibility("default")))
int dijun_anco_hwc_present_slot(anco_hwc_ctx_t *ctx, uint16_t slot_id,
                                int dmabuf_fd, int acquire_fence_fd,
                                int *out_release_fence_fd) {
    return dijun_anco_hwc_present_slot_mod(ctx, slot_id, dmabuf_fd, acquire_fence_fd,
                                           ANCO_DRM_MOD_LINEAR, false, out_release_fence_fd);
}

/* ---------------- IComposerCallback Outbound Helpers & 8.26ms VSync Lock ---------------- */

static void hwc3_fire_hotplug(AIBinder *cb, int64_t display, bool connected) {
    if (!cb) return;
    AParcel *in = NULL;
    AParcel *out = NULL;
    if (AIBinder_prepareTransaction(cb, &in) != STATUS_OK || !in) return;
    (void)AParcel_writeInt64(in, display);
    (void)AParcel_writeBool(in, connected);
    if (AIBinder_transact(cb, HWC3_CB_ON_HOTPLUG, &in, &out, 0) == STATUS_OK && out) {
        AParcel_delete(out);
    } else if (out) {
        AParcel_delete(out);
    }
}

static void hwc3_fire_vsync(AIBinder *cb, int64_t display, int64_t timestamp_ns, int32_t period_ns) {
    if (!cb) return;
    AParcel *in = NULL;
    if (AIBinder_prepareTransaction(cb, &in) != STATUS_OK || !in) return;
    (void)AParcel_writeInt64(in, display);
    (void)AParcel_writeInt64(in, timestamp_ns);
    (void)AParcel_writeInt32(in, period_ns);
    (void)AIBinder_transact(cb, HWC3_CB_ON_VSYNC, &in, NULL, FLAG_ONEWAY);
}

static void hwc3_try_map_vsync_shm_locked(hwc3_service_state_t *st) {
    if (st->vsync_shm || !st->vsync_shm_path[0]) return;
    int fd = open(st->vsync_shm_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    void *mp = mmap(NULL, sizeof(anco_vsync_shm_t), PROT_READ, MAP_SHARED, fd, 0);
    if (mp != MAP_FAILED) {
        st->vsync_shm_fd = fd;
        st->vsync_shm = (const anco_vsync_shm_t *)mp;
    } else {
        close(fd);
    }
}

__attribute__((unused))
static void *hwc3_vsync_thread(void *arg) {
    hwc3_service_state_t *st = (hwc3_service_state_t *)arg;
    uint64_t fallback_next_ns = w48_mono_ns();

    while (!atomic_load(&st->destroy_flag) && !g_hwc_stop) {
        uint64_t now_ns = w48_mono_ns();
        uint64_t target_ns = 0;
        uint64_t period_ns = W48_HOST_HW_VSYNC_PERIOD_NS;

        pthread_mutex_lock(&st->lock);
        hwc3_try_map_vsync_shm_locked(st);
        const anco_vsync_shm_t *vshm = st->vsync_shm;
        pthread_mutex_unlock(&st->lock);

        if (vshm && anco_vsync_shm_read_phase(vshm, now_ns, &target_ns, &period_ns)) {
            atomic_fetch_add(&st->vsync_phase_locked_ticks, 1u);
            fallback_next_ns = target_ns;
        } else {
            if (fallback_next_ns <= now_ns) {
                uint64_t steps = ((now_ns - fallback_next_ns) / period_ns) + 1ull;
                fallback_next_ns += steps * period_ns;
            }
            target_ns = fallback_next_ns;
        }

        struct timespec absts;
        absts.tv_sec = (time_t)(target_ns / 1000000000ull);
        absts.tv_nsec = (long)(target_ns % 1000000000ull);
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &absts, NULL);
        if (atomic_load(&st->destroy_flag) || g_hwc_stop) break;
        if (!atomic_load(&st->vsync_enabled)) continue;

        AIBinder *cb = NULL;
        pthread_mutex_lock(&st->lock);
        if (st->callback_binder) {
            cb = st->callback_binder;
            AIBinder_incStrong(cb);
        }
        pthread_mutex_unlock(&st->lock);

        if (cb) {
            hwc3_fire_vsync(cb, 0, (int64_t)target_ns, (int32_t)period_ns);
            AIBinder_decStrong(cb);
        }
    }
    return NULL;
}

/* ---------------- AIDL Buffer / DisplayCommand Parcel Reader ---------------- */

static void close_if_valid(int *fd) {
    if (fd && *fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

static void read_opt_composer_buffer(const AParcel *in, int32_t *out_slot,
                                     int *out_dmabuf_fd, int *out_fence_fd,
                                     uint64_t *out_modifier) {
    if (out_modifier) *out_modifier = ANCO_DRM_MOD_LINEAR;
    int32_t has_buf = 0;
    if (AParcel_readInt32(in, &has_buf) != STATUS_OK || has_buf == 0) return;

    int32_t b_start = AParcel_getDataPosition(in);
    int32_t b_size = 0;
    if (AParcel_readInt32(in, &b_size) != STATUS_OK || b_size < 4) return;
    int32_t b_end = b_start + b_size;

    int32_t slot = 0;
    if (AParcel_getDataPosition(in) < b_end) {
        (void)AParcel_readInt32(in, &slot);
        if (out_slot) *out_slot = slot;
    }

    if (AParcel_getDataPosition(in) < b_end) {
        int32_t has_nh = 0;
        if (AParcel_readInt32(in, &has_nh) == STATUS_OK && has_nh != 0) {
            int32_t nh_start = AParcel_getDataPosition(in);
            int32_t nh_size = 0;
            if (AParcel_readInt32(in, &nh_size) == STATUS_OK && nh_size >= 4) {
                int32_t nh_end = nh_start + nh_size;
                int32_t fd_cnt = 0;
                if (AParcel_getDataPosition(in) < nh_end &&
                    AParcel_readInt32(in, &fd_cnt) == STATUS_OK && fd_cnt >= 0 && fd_cnt <= 64) {
                    for (int32_t i = 0; i < fd_cnt; ++i) {
                        int pfd = -1;
                        if (AParcel_readParcelFileDescriptor(in, &pfd) == STATUS_OK && pfd >= 0) {
                            if (out_dmabuf_fd && *out_dmabuf_fd < 0) {
                                *out_dmabuf_fd = pfd;
                            } else {
                                close(pfd);
                            }
                        }
                    }
                    /* Inspect NativeHandle ints[] for 'DJMD' (0x444A4D44) or ARM AFBC modifier */
                    int32_t int_cnt = 0;
                    if (AParcel_getDataPosition(in) < nh_end &&
                        AParcel_readInt32(in, &int_cnt) == STATUS_OK && int_cnt > 0 && int_cnt <= 128) {
                        int32_t nh_ints[128];
                        int32_t got_i = 0;
                        for (int32_t i = 0; i < int_cnt && AParcel_getDataPosition(in) < nh_end; ++i) {
                            if (AParcel_readInt32(in, &nh_ints[i]) == STATUS_OK) got_i++;
                        }
                        for (int32_t i = 0; i + 2 < got_i; ++i) {
                            if ((uint32_t)nh_ints[i] == ANCO_BH_RESERVE_MOD_MAGIC_DJMD) {
                                uint64_t mod = ((uint64_t)(uint32_t)nh_ints[i + 2] << 32) |
                                               (uint64_t)(uint32_t)nh_ints[i + 1];
                                if (anco_is_os4_dpu_mod_allowed(mod) && out_modifier) {
                                    *out_modifier = mod;
                                }
                                break;
                            }
                        }
                    }
                }
                (void)AParcel_setDataPosition(in, nh_end);
            }
        }
    }

    if (AParcel_getDataPosition(in) < b_end) {
        int ffd = -1;
        if (AParcel_readParcelFileDescriptor(in, &ffd) == STATUS_OK && ffd >= 0) {
            if (out_fence_fd && *out_fence_fd < 0) {
                *out_fence_fd = ffd;
            } else {
                close(ffd);
            }
        }
    }

    (void)AParcel_setDataPosition(in, b_end);
}

static void skip_opt_parcelable(const AParcel *in) {
    int32_t non_null = 0;
    if (AParcel_readInt32(in, &non_null) != STATUS_OK || non_null == 0) return;
    int32_t p_start = AParcel_getDataPosition(in);
    int32_t p_size = 0;
    if (AParcel_readInt32(in, &p_size) == STATUS_OK && p_size >= 4) {
        (void)AParcel_setDataPosition(in, p_start + p_size);
    }
}

typedef struct {
    int64_t display;
    bool emit_pov;
    bool emit_pf;
    int rel_fence_fd;
} hwc3_cmd_reply_t;

static binder_status_t hwc3_handle_execute_commands(hwc3_service_state_t *st,
                                                    const AParcel *in, AParcel *out) {
    atomic_fetch_add(&st->aidl_exec_calls, 1u);
    int32_t cmd_cnt = 0;
    if (AParcel_readInt32(in, &cmd_cnt) != STATUS_OK) return STATUS_BAD_VALUE;
    if (cmd_cnt <= 0 || cmd_cnt > 32) {
        binder_status_t rc = w45_write_ok_header(out);
        if (rc != STATUS_OK) return rc;
        return AParcel_writeInt32(out, 0);
    }

    hwc3_cmd_reply_t replies[32];
    memset(replies, 0, sizeof(replies));
    for (int i = 0; i < 32; ++i) replies[i].rel_fence_fd = -1;
    int32_t out_elem_cnt = 0;

    for (int32_t c = 0; c < cmd_cnt; ++c) {
        int32_t c_start = AParcel_getDataPosition(in);
        int32_t c_size = 0;
        if (AParcel_readInt32(in, &c_size) != STATUS_OK || c_size < 4) break;
        int32_t c_end = c_start + c_size;

        int64_t disp = 0;
        (void)AParcel_readInt64(in, &disp);

        int32_t chosen_slot = 0;
        int dmabuf_fd = -1;
        int acq_fence_fd = -1;
        uint64_t chosen_mod = ANCO_DRM_MOD_LINEAR;
        bool have_candidate = false;

        int32_t layer_cnt = 0;
        if (AParcel_getDataPosition(in) < c_end &&
            AParcel_readInt32(in, &layer_cnt) == STATUS_OK && layer_cnt > 0 && layer_cnt <= 128) {
            for (int32_t l = 0; l < layer_cnt; ++l) {
                int32_t l_start = AParcel_getDataPosition(in);
                int32_t l_size = 0;
                if (AParcel_readInt32(in, &l_size) != STATUS_OK || l_size < 4) break;
                int32_t l_end = l_start + l_size;
                int64_t layer_id = 0;
                (void)AParcel_readInt64(in, &layer_id);
                skip_opt_parcelable(in);
                int32_t l_slot = 0;
                int l_dma = -1, l_fence = -1;
                uint64_t l_mod = ANCO_DRM_MOD_LINEAR;
                read_opt_composer_buffer(in, &l_slot, &l_dma, &l_fence, &l_mod);
                if (l_dma >= 0 && !have_candidate) {
                    chosen_slot = l_slot;
                    dmabuf_fd = l_dma;
                    acq_fence_fd = l_fence;
                    chosen_mod = l_mod;
                    have_candidate = true;
                } else {
                    close_if_valid(&l_dma);
                    close_if_valid(&l_fence);
                }
                (void)AParcel_setDataPosition(in, l_end);
            }
        }

        if (AParcel_getDataPosition(in) < c_end) {
            int32_t ctm_len = 0;
            if (AParcel_readInt32(in, &ctm_len) == STATUS_OK && ctm_len > 0 && ctm_len <= 64) {
                for (int32_t k = 0; k < ctm_len; ++k) {
                    float dummy = 0.0f;
                    (void)AParcel_readFloat(in, &dummy);
                }
            }
        }

        if (AParcel_getDataPosition(in) < c_end) {
            skip_opt_parcelable(in);
        }

        if (AParcel_getDataPosition(in) < c_end) {
            int32_t has_ct = 0;
            if (AParcel_readInt32(in, &has_ct) == STATUS_OK && has_ct != 0) {
                int32_t ct_start = AParcel_getDataPosition(in);
                int32_t ct_size = 0;
                if (AParcel_readInt32(in, &ct_size) == STATUS_OK && ct_size >= 4) {
                    int32_t ct_end = ct_start + ct_size;
                    int32_t ct_slot = 0;
                    (void)AParcel_readInt32(in, &ct_slot);
                    int32_t b_slot = ct_slot;
                    int ct_dma = -1, ct_fence = -1;
                    uint64_t ct_mod = ANCO_DRM_MOD_LINEAR;
                    read_opt_composer_buffer(in, &b_slot, &ct_dma, &ct_fence, &ct_mod);
                    if (ct_dma >= 0 || !have_candidate) {
                        close_if_valid(&dmabuf_fd);
                        close_if_valid(&acq_fence_fd);
                        chosen_slot = ct_slot;
                        dmabuf_fd = ct_dma;
                        acq_fence_fd = ct_fence;
                        chosen_mod = ct_mod;
                        have_candidate = true;
                    } else {
                        close_if_valid(&ct_dma);
                        close_if_valid(&ct_fence);
                    }
                    (void)AParcel_setDataPosition(in, ct_end);
                }
            }
        }

        if (AParcel_getDataPosition(in) < c_end) {
            int32_t vd_slot = 0;
            int vd_dma = -1, vd_fence = -1;
            uint64_t vd_mod = ANCO_DRM_MOD_LINEAR;
            read_opt_composer_buffer(in, &vd_slot, &vd_dma, &vd_fence, &vd_mod);
            if (vd_dma >= 0 && !have_candidate) {
                chosen_slot = vd_slot;
                dmabuf_fd = vd_dma;
                acq_fence_fd = vd_fence;
                chosen_mod = vd_mod;
                have_candidate = true;
            } else {
                close_if_valid(&vd_dma);
                close_if_valid(&vd_fence);
            }
        }

        if (AParcel_getDataPosition(in) < c_end) {
            skip_opt_parcelable(in);
        }

        bool val_disp = false, acc_disp = false, pres_disp = false, pov_disp = false;
        if (AParcel_getDataPosition(in) < c_end) (void)AParcel_readBool(in, &val_disp);
        if (AParcel_getDataPosition(in) < c_end) (void)AParcel_readBool(in, &acc_disp);
        if (AParcel_getDataPosition(in) < c_end) (void)AParcel_readBool(in, &pres_disp);
        if (AParcel_getDataPosition(in) < c_end) (void)AParcel_readBool(in, &pov_disp);
        (void)val_disp;
        (void)acc_disp;
        (void)AParcel_setDataPosition(in, c_end);

        int rel_fence = -1;
        if ((pres_disp || pov_disp) && have_candidate) {
            uint16_t norm_slot = (uint16_t)(((uint32_t)chosen_slot) % ANCO_VP_MAX_SLOTS);
            pthread_mutex_lock(&st->lock);
            if (st->vp_ctx.sock_fd < 0 && st->sock_path[0]) {
                (void)dijun_anco_hwc_connect(&st->vp_ctx, st->sock_path);
            }
            if (st->vp_ctx.sock_fd >= 0) {
                if (dijun_anco_hwc_present_slot_mod(&st->vp_ctx, norm_slot, dmabuf_fd, acq_fence_fd,
                                                    chosen_mod, true, &rel_fence) == ANCO_OK) {
                    atomic_fetch_add(&st->aidl_frames_forwarded, 1u);
                } else {
                    dijun_anco_hwc_disconnect(&st->vp_ctx);
                }
            }
            pthread_mutex_unlock(&st->lock);
        }

        close_if_valid(&dmabuf_fd);
        close_if_valid(&acq_fence_fd);

        replies[c].display = disp;
        replies[c].emit_pov = pov_disp;
        replies[c].emit_pf = (pres_disp || pov_disp);
        replies[c].rel_fence_fd = rel_fence;
        if (replies[c].emit_pov) out_elem_cnt++;
        if (replies[c].emit_pf) out_elem_cnt++;
    }

    binder_status_t rc = w45_write_ok_header(out);
    if (rc != STATUS_OK) {
        for (int32_t i = 0; i < cmd_cnt; ++i) close_if_valid(&replies[i].rel_fence_fd);
        return rc;
    }
    (void)AParcel_writeInt32(out, out_elem_cnt);

    for (int32_t i = 0; i < cmd_cnt; ++i) {
        if (replies[i].emit_pov) {
            (void)AParcel_writeInt32(out, HWC3_RES_TAG_POV_RESULT);
            (void)AParcel_writeInt32(out, 1);
            int32_t ps = w45_parcelable_begin(out);
            (void)AParcel_writeInt64(out, replies[i].display);
            (void)AParcel_writeByte(out, 1);
            w45_parcelable_end(out, ps);
        }
        if (replies[i].emit_pf) {
            (void)AParcel_writeInt32(out, HWC3_RES_TAG_PRESENT_FENCE);
            (void)AParcel_writeInt32(out, 1);
            int32_t ps = w45_parcelable_begin(out);
            (void)AParcel_writeInt64(out, replies[i].display);
            (void)AParcel_writeParcelFileDescriptor(out, replies[i].rel_fence_fd);
            w45_parcelable_end(out, ps);
        }
        close_if_valid(&replies[i].rel_fence_fd);
    }

    return STATUS_OK;
}

static void *client_on_create(void *args) { return args; }
static void client_on_destroy(void *user_data) { (void)user_data; }

static binder_status_t client_on_transact(AIBinder *binder, transaction_code_t code,
                                          const AParcel *in, AParcel *out) {
    hwc3_service_state_t *st = (hwc3_service_state_t *)AIBinder_getUserData(binder);
    if (!st) return STATUS_BAD_VALUE;

    switch (code) {
        case HWC3_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, HWC3_IFACE_VERSION);

        case HWC3_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, HWC3_IFACE_HASH, (int32_t)strlen(HWC3_IFACE_HASH));

        case 0x01u: {
            int64_t disp = 0;
            int32_t slots = 0;
            (void)AParcel_readInt64(in, &disp);
            (void)AParcel_readInt32(in, &slots);
            pthread_mutex_lock(&st->lock);
            int64_t lid = ++st->next_layer_id;
            pthread_mutex_unlock(&st->lock);
            (void)w45_write_ok_header(out);
            return AParcel_writeInt64(out, lid);
        }

        case 0x02u: {
            int32_t w = 0, h = 0, fmt = 1, slots = 0;
            (void)AParcel_readInt32(in, &w);
            (void)AParcel_readInt32(in, &h);
            (void)AParcel_readInt32(in, &fmt);
            (void)AParcel_readInt32(in, &slots);
            pthread_mutex_lock(&st->lock);
            int64_t vdid = ++st->next_vdisp_id;
            pthread_mutex_unlock(&st->lock);
            (void)w45_write_ok_header(out);
            int32_t ps = w45_parcelable_begin(out);
            (void)AParcel_writeInt64(out, vdid);
            (void)AParcel_writeInt32(out, (fmt != 0) ? fmt : 1);
            w45_parcelable_end(out, ps);
            return STATUS_OK;
        }

        case 0x03u:
        case 0x04u:
            return w45_write_ok_header(out);

        case 0x05u:
            return hwc3_handle_execute_commands(st, in, out);

        case 0x06u:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);

        case 0x07u:
            (void)w45_write_ok_header(out);
            (void)AParcel_writeInt32(out, 3);
            (void)AParcel_writeInt32(out, 0);
            (void)AParcel_writeInt32(out, 7);
            return AParcel_writeInt32(out, 9);

        case 0x08u: {
            (void)w45_write_ok_header(out);
            (void)AParcel_writeInt32(out, 16);
            for (int i = 0; i < 16; ++i) {
                (void)AParcel_writeFloat(out, (i % 5 == 0) ? 1.0f : 0.0f);
            }
            return STATUS_OK;
        }

        case 0x09u: {
            int64_t disp = 0;
            int32_t cfg = 0, attr = 0;
            (void)AParcel_readInt64(in, &disp);
            (void)AParcel_readInt32(in, &cfg);
            (void)AParcel_readInt32(in, &attr);
            int32_t val = 0;
            switch (attr) {
                case 1: val = (int32_t)W45_DISP_WIDTH; break;
                case 2: val = (int32_t)W45_DISP_HEIGHT; break;
                case 3: val = (int32_t)W48_HOST_HW_VSYNC_PERIOD_NS; break;
                case 4: val = (int32_t)W45_DISP_DPI_X1000; break;
                case 5: val = (int32_t)W45_DISP_DPI_X1000; break;
                case 6: val = 0; break;
                default: return w45_write_service_err(out, 2);
            }
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, val);
        }

        case 0x0au:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);

        case 0x0bu:
            (void)w45_write_ok_header(out);
            (void)AParcel_writeInt32(out, 1);
            return AParcel_writeInt32(out, 0);

        case 0x0cu:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);

        case 0x0du: {
            (void)w45_write_ok_header(out);
            int32_t ps = w45_parcelable_begin(out);
            (void)AParcel_writeByte(out, 0);
            (void)AParcel_writeInt32(out, 0);
            w45_parcelable_end(out, ps);
            return STATUS_OK;
        }

        case 0x0eu: {
            const char *nm = "DijunAncoSeamless8260us";
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, nm, (int32_t)strlen(nm));
        }

        case 0x0fu: /* getDisplayVsyncPeriod -> real 8,264,463 ns (8.26ms) */
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, (int32_t)W48_HOST_HW_VSYNC_PERIOD_NS);

        case 0x10u:
        case 0x11u:
        case 0x15u:
        case 0x16u:
        case 0x17u:
            return w45_write_service_err(out, 8);

        case 0x12u:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);

        case 0x13u: {
            (void)w45_write_ok_header(out);
            int32_t ps = w45_parcelable_begin(out);
            (void)AParcel_writeInt32(out, 0);
            (void)AParcel_writeFloat(out, 1000.0f);
            (void)AParcel_writeFloat(out, 500.0f);
            (void)AParcel_writeFloat(out, 0.05f);
            w45_parcelable_end(out, ps);
            return STATUS_OK;
        }

        case 0x14u:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 4);

        case 0x18u:
            (void)w45_write_ok_header(out);
            (void)AParcel_writeInt32(out, 1);
            return AParcel_writeInt32(out, 0);

        case 0x19u:
        case 0x1au:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);

        case 0x1bu: {
            AIBinder *cb = NULL;
            if (AParcel_readStrongBinder(in, &cb) != STATUS_OK) return STATUS_BAD_VALUE;
            pthread_mutex_lock(&st->lock);
            if (st->callback_binder) AIBinder_decStrong(st->callback_binder);
            st->callback_binder = cb;
            if (cb) AIBinder_incStrong(cb);
            pthread_mutex_unlock(&st->lock);

            if (cb) {
                hwc3_fire_hotplug(cb, 0, true);
                atomic_store(&st->hotplug_sent, true);
                AIBinder_decStrong(cb);
            }
            return w45_write_ok_header(out);
        }

        case 0x1cu:
            return w45_write_ok_header(out);

        case 0x1du: {
            int64_t now_ns = (int64_t)w48_mono_ns();
            (void)w45_write_ok_header(out);
            int32_t ps = w45_parcelable_begin(out);
            (void)AParcel_writeInt64(out, now_ns + (int64_t)W48_HOST_HW_VSYNC_PERIOD_NS);
            (void)AParcel_writeBool(out, false);
            (void)AParcel_writeInt64(out, now_ns);
            w45_parcelable_end(out, ps);
            return STATUS_OK;
        }

        case 0x1eu:
        case 0x1fu:
        case 0x21u:
        case 0x22u:
        case 0x23u:
        case 0x24u:
        case 0x25u:
        case 0x26u:
        case 0x29u:
        case 0x2fu:
            return w45_write_ok_header(out);

        case 0x20u:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);

        case 0x27u: {
            int64_t disp = 0;
            (void)AParcel_readInt64(in, &disp);
            int32_t sl = 0;
            int fd0 = -1, fd1 = -1, rf = -1;
            uint64_t dummy_mod = 0;
            read_opt_composer_buffer(in, &sl, &fd0, &fd1, &dummy_mod);
            (void)AParcel_readParcelFileDescriptor(in, &rf);
            close_if_valid(&fd0);
            close_if_valid(&fd1);
            close_if_valid(&rf);
            return w45_write_service_err(out, 8);
        }

        case 0x28u: {
            int64_t disp = 0;
            bool en = false;
            (void)AParcel_readInt64(in, &disp);
            (void)AParcel_readBool(in, &en);
            atomic_store(&st->vsync_enabled, en);
            return w45_write_ok_header(out);
        }

        case 0x2eu: {
            (void)w45_write_ok_header(out);
            (void)AParcel_writeInt32(out, 1);
            int32_t cs = w45_parcelable_begin(out);
            (void)AParcel_writeInt32(out, 0);
            (void)AParcel_writeInt32(out, (int32_t)W45_DISP_WIDTH);
            (void)AParcel_writeInt32(out, (int32_t)W45_DISP_HEIGHT);
            (void)AParcel_writeInt32(out, 1);
            int32_t ds = w45_parcelable_begin(out);
            (void)AParcel_writeFloat(out, 522.0f);
            (void)AParcel_writeFloat(out, 522.0f);
            w45_parcelable_end(out, ds);
            (void)AParcel_writeInt32(out, 0);
            (void)AParcel_writeInt32(out, (int32_t)W48_HOST_HW_VSYNC_PERIOD_NS);
            (void)AParcel_writeInt32(out, 0);
            w45_parcelable_end(out, cs);
            return STATUS_OK;
        }

        default:
            return w45_write_service_err(out, 8);
    }
}

static void *composer_on_create(void *args) { return args; }
static void composer_on_destroy(void *user_data) { (void)user_data; }

static binder_status_t composer_on_transact(AIBinder *binder, transaction_code_t code,
                                            const AParcel *in, AParcel *out) {
    (void)in;
    hwc3_service_state_t *st = (hwc3_service_state_t *)AIBinder_getUserData(binder);
    if (!st) return STATUS_BAD_VALUE;

    switch (code) {
        case HWC3_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, HWC3_IFACE_VERSION);

        case HWC3_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, HWC3_IFACE_HASH, (int32_t)strlen(HWC3_IFACE_HASH));

        case 0x01u: {
            AIBinder *client = AIBinder_new(g_client_cls, st);
            if (!client) return -12;
            w45_binder_mark_vintf(client);
            (void)w45_write_ok_header(out);
            binder_status_t rc = AParcel_writeStrongBinder(out, client);
            AIBinder_decStrong(client);
            return rc;
        }

        case 0x02u:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);

        default:
            return STATUS_UNKNOWN_TRANSACTION;
    }
}

static void hwc3_ensure_classes_defined(void) {
    if (!g_client_cls) {
        g_client_cls = AIBinder_Class_define(
            HWC3_CLIENT_DESC, client_on_create, client_on_destroy, client_on_transact);
    }
    if (!g_composer_cls) {
        g_composer_cls = AIBinder_Class_define(
            HWC3_COMPOSER_DESC, composer_on_create, composer_on_destroy, composer_on_transact);
    }
}

static void hwc3_state_init(hwc3_service_state_t *st, const char *sock_path) {
    memset(st, 0, sizeof(*st));
    pthread_mutex_init(&st->lock, NULL);
    st->vsync_shm_fd = -1;
    st->vp_ctx.sock_fd = -1;
    for (size_t i = 0; i < ANCO_VP_MAX_SLOTS; ++i) st->vp_ctx.slot_fds[i] = -1;
    st->vp_ctx.width = W45_DISP_WIDTH;
    st->vp_ctx.height = W45_DISP_HEIGHT;
    st->vp_ctx.stride = W45_DISP_STRIDE_BYTES;
    st->vp_ctx.vsync_period_ns = W48_HOST_HW_VSYNC_PERIOD_NS;
    st->next_layer_id = 1;
    st->next_vdisp_id = 100;
    st->active_power_mode = 2;
    w45_str_copy(st->sock_path, sizeof(st->sock_path),
                 (sock_path && sock_path[0]) ? sock_path : W45_CONT_VIEWPORT_SOCK_PATH);
    const char *vsp = getenv("ANCO_VSYNC_SHM_PATH");
    w45_str_copy(st->vsync_shm_path, sizeof(st->vsync_shm_path),
                 (vsp && vsp[0]) ? vsp : W48_VSYNC_SHM_CONT_PATH);
}

static void hwc3_state_destroy(hwc3_service_state_t *st) {
    atomic_store(&st->destroy_flag, true);
    if (st->vsync_thr_started) {
        pthread_join(st->vsync_thr, NULL);
        st->vsync_thr_started = false;
    }
    pthread_mutex_lock(&st->lock);
    if (st->callback_binder) {
        AIBinder_decStrong(st->callback_binder);
        st->callback_binder = NULL;
    }
    if (st->vsync_shm) {
        munmap((void *)(uintptr_t)st->vsync_shm, sizeof(anco_vsync_shm_t));
        st->vsync_shm = NULL;
    }
    if (st->vsync_shm_fd >= 0) {
        close(st->vsync_shm_fd);
        st->vsync_shm_fd = -1;
    }
    dijun_anco_hwc_disconnect(&st->vp_ctx);
    pthread_mutex_unlock(&st->lock);
    pthread_mutex_destroy(&st->lock);
}

/* ---------------- Self-Test (AIDL Composer3 V3 + 'DJMD' + 8.26ms VSync Lock) ---------------- */

typedef struct {
    int sv_host;
    anco_viewport_engine_t vp;
    _Atomic bool stop;
} hwc_mock_host_t;

static void *mock_vp_host_thr(void *arg) {
    hwc_mock_host_t *mh = (hwc_mock_host_t *)arg;
    while (!atomic_load(&mh->stop)) {
        struct pollfd pfd = { .fd = mh->sv_host, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 20) <= 0 || !(pfd.revents & POLLIN)) continue;
        anco_vp_wire_msg_t rx, rep;
        int fd0 = -1, fd1 = -1, rel_fd = -1;
        if (anco_vp_recv_packet(mh->sv_host, &rx, &fd0, &fd1) != ANCO_OK) break;
        if (anco_vp_handle_message(&mh->vp, &rx, fd0, fd1, 0, &rep, &rel_fd) == ANCO_OK) {
            (void)anco_vp_send_packet(mh->sv_host, &rep, -1, rel_fd);
            if (rel_fd >= 0) close(rel_fd);
        }
    }
    return NULL;
}

#ifndef __ANDROID__
typedef struct {
    _Atomic uint32_t hotplug_cnt;
    _Atomic uint32_t vsync_cnt;
    _Atomic int32_t  last_vsync_period;
    int64_t last_disp;
    bool last_conn;
} mock_sf_cb_t;

static binder_status_t mock_sf_cb_transact(AIBinder *b, transaction_code_t code,
                                           const AParcel *in, AParcel *out) {
    mock_sf_cb_t *cb = (mock_sf_cb_t *)AIBinder_getUserData(b);
    if (code == HWC3_CB_ON_HOTPLUG && cb) {
        (void)AParcel_readInt64(in, &cb->last_disp);
        (void)AParcel_readBool(in, &cb->last_conn);
        atomic_fetch_add(&cb->hotplug_cnt, 1u);
    } else if (code == HWC3_CB_ON_VSYNC && cb) {
        int64_t d = 0, ts = 0;
        int32_t per = 0;
        (void)AParcel_readInt64(in, &d);
        (void)AParcel_readInt64(in, &ts);
        (void)AParcel_readInt32(in, &per);
        atomic_store(&cb->last_vsync_period, per);
        atomic_fetch_add(&cb->vsync_cnt, 1u);
    }
    return w45_write_ok_header(out);
}
#endif

__attribute__((visibility("default")))
int dijun_anco_hwc3_aidl_self_test(void) {
    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return 1;

    hwc_mock_host_t mh;
    memset(&mh, 0, sizeof(mh));
    mh.sv_host = sv[1];
    anco_vp_engine_init(&mh.vp);
    pthread_t hthr;
    if (pthread_create(&hthr, NULL, mock_vp_host_thr, &mh) != 0) {
        close(sv[0]); close(sv[1]);
        anco_vp_engine_destroy(&mh.vp);
        return 1;
    }

    hwc3_ensure_classes_defined();
    hwc3_service_state_t st;
    hwc3_state_init(&st, "");
    st.vp_ctx.sock_fd = sv[0];

    /* Verify in-memory 8.26ms VSync phase SHM lock */
    anco_vsync_shm_t local_vshm;
    anco_vsync_shm_init(&local_vshm, W48_HOST_HW_VSYNC_PERIOD_NS);
    anco_vsync_shm_publish(&local_vshm, w48_mono_ns(), W48_HOST_HW_VSYNC_PERIOD_NS);
    st.vsync_shm = &local_vshm;

    bool ok = false;
    int fb = alloc_dmabuf_or_memfd(65536u);
    int acq_fence = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    const uint64_t afbc_mod = ANCO_DRM_MOD_AFBC_BASE | ANCO_AFBC_BLOCK_16x16 |
                              ANCO_AFBC_YTR | ANCO_AFBC_SPLIT | ANCO_AFBC_SPARSE;

    AIBinder *comp = AIBinder_new(g_composer_cls, &st);
    AIBinder *client = NULL;

#ifndef __ANDROID__
    AParcel *in = NULL, *out = NULL;
    if (comp && AIBinder_prepareTransaction(comp, &in) == STATUS_OK &&
        AIBinder_transact(comp, 0x01u, &in, &out, 0) == STATUS_OK && out) {
        AStatus *s = NULL;
        if (AParcel_readStatusHeader(out, &s) == STATUS_OK && AStatus_isOk(s)) {
            (void)AParcel_readStrongBinder(out, &client);
        }
        AStatus_delete(s);
        AParcel_delete(out);
    }

    mock_sf_cb_t mcb = { .hotplug_cnt = 0, .vsync_cnt = 0, .last_vsync_period = 0, .last_disp = -1, .last_conn = false };
    AIBinder_Class *cb_cls = AIBinder_Class_define(
        HWC3_CALLBACK_DESC, composer_on_create, composer_on_destroy, mock_sf_cb_transact);
    AIBinder *cb_binder = AIBinder_new(cb_cls, &mcb);
    if (client && cb_binder && AIBinder_prepareTransaction(client, &in) == STATUS_OK) {
        (void)AParcel_writeStrongBinder(in, cb_binder);
        if (AIBinder_transact(client, 0x1bu, &in, &out, 0) == STATUS_OK && out) {
            AParcel_delete(out);
        }
    }
    AIBinder_decStrong(cb_binder);

    atomic_store(&st.vsync_enabled, true);
    if (pthread_create(&st.vsync_thr, NULL, hwc3_vsync_thread, &st) == 0) {
        st.vsync_thr_started = true;
    }
    usleep(22000); /* Wait ~2.5 VSync periods (8.26ms each) */

    if (client && fb >= 0 && acq_fence >= 0 && AIBinder_prepareTransaction(client, &in) == STATUS_OK) {
        (void)AParcel_writeInt32(in, 1);
        int32_t cs = w45_parcelable_begin(in);
        (void)AParcel_writeInt64(in, 0);
        (void)AParcel_writeInt32(in, 0);
        (void)AParcel_writeInt32(in, -1);
        (void)AParcel_writeInt32(in, 0);
        (void)AParcel_writeInt32(in, 1);
        int32_t cts = w45_parcelable_begin(in);
        (void)AParcel_writeInt32(in, 0);
        (void)AParcel_writeInt32(in, 1);
        int32_t bs = w45_parcelable_begin(in);
        (void)AParcel_writeInt32(in, 0);
        (void)AParcel_writeInt32(in, 1);
        int32_t nhs = w45_parcelable_begin(in);
        (void)AParcel_writeInt32(in, 1);
        (void)AParcel_writeParcelFileDescriptor(in, fb);
        (void)AParcel_writeInt32(in, 3); /* 3 ints carrying 'DJMD' AFBC modifier */
        (void)AParcel_writeInt32(in, (int32_t)ANCO_BH_RESERVE_MOD_MAGIC_DJMD);
        (void)AParcel_writeInt32(in, (int32_t)(afbc_mod & 0xffffffffULL));
        (void)AParcel_writeInt32(in, (int32_t)((afbc_mod >> 32) & 0xffffffffULL));
        w45_parcelable_end(in, nhs);
        (void)AParcel_writeParcelFileDescriptor(in, acq_fence);
        w45_parcelable_end(in, bs);
        (void)AParcel_writeInt32(in, 0);
        (void)AParcel_writeInt32(in, 0);
        (void)AParcel_writeFloat(in, 1.0f);
        w45_parcelable_end(in, cts);
        (void)AParcel_writeInt32(in, 0);
        (void)AParcel_writeInt32(in, 0);
        (void)AParcel_writeBool(in, false);
        (void)AParcel_writeBool(in, true);
        (void)AParcel_writeBool(in, false);
        (void)AParcel_writeBool(in, true);
        w45_parcelable_end(in, cs);

        if (AIBinder_transact(client, 0x05u, &in, &out, 0) == STATUS_OK && out) {
            AStatus *s = NULL;
            int32_t res_len = 0;
            if (AParcel_readStatusHeader(out, &s) == STATUS_OK && AStatus_isOk(s) &&
                AParcel_readInt32(out, &res_len) == STATUS_OK && res_len == 2) {
                ok = (atomic_load(&mcb.hotplug_cnt) == 1u && mcb.last_conn &&
                      atomic_load(&mcb.vsync_cnt) >= 1u &&
                      atomic_load(&mcb.last_vsync_period) == (int32_t)W48_HOST_HW_VSYNC_PERIOD_NS &&
                      atomic_load(&st.vsync_phase_locked_ticks) >= 1u &&
                      atomic_load(&st.aidl_frames_forwarded) == 1u);
            }
            AStatus_delete(s);
            AParcel_delete(out);
        }
    }
#else
    AParcel *p_in = AParcel_create();
    AParcel *p_out = AParcel_create();
    if (p_in && p_out && fb >= 0 && acq_fence >= 0) {
        int rel_fd = -1;
        if (dijun_anco_hwc_present_slot_mod(&st.vp_ctx, 0, fb, acq_fence, afbc_mod, true, &rel_fd) == ANCO_OK) {
            if (rel_fd >= 0) close(rel_fd);
            ok = (composer_on_transact(comp, HWC3_TX_GET_VERSION, p_in, p_out) == STATUS_OK);
        }
    }
    if (p_in) AParcel_delete(p_in);
    if (p_out) AParcel_delete(p_out);
#endif

    if (client) AIBinder_decStrong(client);
    if (comp) AIBinder_decStrong(comp);
    close_if_valid(&acq_fence);
    close_if_valid(&fb);

    atomic_store(&st.destroy_flag, true);
    if (st.vsync_thr_started) {
        pthread_join(st.vsync_thr, NULL);
        st.vsync_thr_started = false;
    }
    st.vsync_shm = NULL;

    atomic_store(&mh.stop, true);
    hwc3_state_destroy(&st);
    pthread_join(hthr, NULL);
    close(sv[1]);
    bool vp_ok = (mh.vp.frames_imported == 1ull && mh.vp.fence_forwarded_zerocopy == 1ull &&
                  mh.vp.slots[0].modifier == afbc_mod);
    anco_vp_engine_destroy(&mh.vp);

    return (ok && vp_ok) ? 0 : 1;
}

#ifndef W45_EMBED_HWC_IN_SUITE
int main(int argc, char **argv) {
    const char *sock_path = getenv("ANCO_VIEWPORT_SOCK");
    if (!sock_path || !sock_path[0]) sock_path = W45_CONT_VIEWPORT_SOCK_PATH;
    bool self_test = false;
    bool print_info = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) self_test = true;
        else if (strcmp(argv[i], "--info") == 0) print_info = true;
        else if (strcmp(argv[i], "--daemon") == 0) {}
        else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) sock_path = argv[++i];
    }

    if (self_test) {
        int rc = dijun_anco_hwc3_aidl_self_test();
        printf("{\"ok\":%s,\"hwc\":\"hwcomposer.dijun_anco\",\"aidl\":\"%s\","
               "\"version\":%d,\"vsync_period_ns\":%llu,\"stride\":%u,\"sock\":\"%s\"}\n",
               (rc == 0) ? "true" : "false", HWC3_SERVICE_INSTANCE,
               HWC3_IFACE_VERSION, (unsigned long long)W48_HOST_HW_VSYNC_PERIOD_NS,
               W45_DISP_STRIDE_BYTES, sock_path);
        return rc;
    }

    if (print_info) {
        printf("{\"ok\":true,\"service\":\"%s\",\"version\":%d,\"hash\":\"%s\","
               "\"width\":%u,\"height\":%u,\"vsync_period_ns\":%llu,\"stride\":%u,\"sock\":\"%s\"}\n",
               HWC3_SERVICE_INSTANCE, HWC3_IFACE_VERSION, HWC3_IFACE_HASH,
               W45_DISP_WIDTH, W45_DISP_HEIGHT, (unsigned long long)W48_HOST_HW_VSYNC_PERIOD_NS,
               W45_DISP_STRIDE_BYTES, sock_path);
        return 0;
    }

    signal(SIGINT, on_hwc_sig);
    signal(SIGTERM, on_hwc_sig);
    signal(SIGPIPE, SIG_IGN);

    hwc3_ensure_classes_defined();
    hwc3_service_state_t st;
    hwc3_state_init(&st, sock_path);
    (void)dijun_anco_hwc_connect(&st.vp_ctx, sock_path);

    if (pthread_create(&st.vsync_thr, NULL, hwc3_vsync_thread, &st) == 0) {
        st.vsync_thr_started = true;
    }

    w45_binder_start_pool(4u);
    AIBinder *service_binder = AIBinder_new(g_composer_cls, &st);
    if (!service_binder) {
        hwc3_state_destroy(&st);
        return 2;
    }

    binder_status_t add_rc = -1;
    for (int attempt = 0; attempt < 80 && !g_hwc_stop; ++attempt) {
        add_rc = w45_service_manager_add(service_binder, HWC3_SERVICE_INSTANCE);
        if (add_rc == STATUS_OK) break;
        usleep(100000);
    }

    if (add_rc == STATUS_OK) {
        w45_binder_join_pool();
    }

    while (!g_hwc_stop && add_rc == STATUS_OK) {
        pause();
    }

    AIBinder_decStrong(service_binder);
    hwc3_state_destroy(&st);
    return (add_rc == STATUS_OK) ? 0 : 3;
}
#endif
