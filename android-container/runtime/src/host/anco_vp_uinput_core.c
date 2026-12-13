/* SPDX-License-Identifier: Apache-2.0
 * anco_vp_uinput_core.c - Zero-Copy 4-Slot Mali DMA-BUF + Fence
 * Viewport Engine ('DJMD' modifier validation) + 240Hz Touch -> /dev/uinput +
 * Seamless Native Fusion Hub:
 *   - Structured NOTIFY_V2 social banner + NOTIFY_CANCEL read-sync + <5ms thaw click;
 *   - Zero-copy hardlink staging (/data/dijun-shared/.share_staging/) for OHOS <-> Android Share;
 *   - Multiline-preserving SA 3701 Clipboard & inotify /data/dijun-shared + DCIM/Camera scan;
 *   - Camera Borrow (Route-A frame borrow) & Stock Hald8Color Camera (com.android.camera ONLY)
 *     DIJUN_CAM_ROUTE_ANCO_B (<120ms) CameraSessionArbiter client over cam.v1.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __ANDROID__
#include <sys/inotify.h>
#endif

/* Exact Sidecar cam.v1 24-byte header & Route-B payloads (from dijun_sidecar_wire.h & cam_wire_protocol.h) */
#define ANCO_SC_MAGIC_DJSC               0x444A5343u /* 'DJSC' */
#define ANCO_SC_VERSION_V1               0x0001u
#define ANCO_SC_SUBSYS_CAM               6u
#define ANCO_SC_FLAG_REQ                 (1u << 0)
#define ANCO_SC_FLAG_RESP                (1u << 1)
#define ANCO_SC_FLAG_EVT                 (1u << 2)
#define ANCO_CAM_ROUTE_HMOS_A            1u
#define ANCO_CAM_ROUTE_ANCO_B            2u
#define ANCO_CAM_ROUTE_B_PRIORITY        100u
#define ANCO_CAM_OP_ACQUIRE_SESSION      0x0100u
#define ANCO_CAM_OP_RELEASE_SESSION      0x0101u
#define ANCO_CAM_EVT_PREEMPTED           0x8400u

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint8_t  subsys;
    uint8_t  fd_count;
    uint16_t opcode;
    uint16_t flags;
    uint32_t seq_id;
    int32_t  status;
    uint32_t payload_len;
} anco_sc_hdr24_t;

typedef char anco_assert_sc_hdr24[(sizeof(anco_sc_hdr24_t) == 24) ? 1 : -1];

typedef struct {
    uint32_t route;
    uint32_t priority;
    int32_t  client_pid;
    uint32_t sensor_id;
    char     camera_id[32];
} anco_sc_cam_acquire_req_t;

typedef struct {
    uint64_t session_id;
    uint32_t granted_route;
    uint32_t sensor_mask;
    uint32_t isp_hw_version;
    uint32_t reserved;
} anco_sc_cam_acquire_resp_t;

typedef struct {
    uint64_t session_id;
    uint32_t reason;
    uint32_t reserved;
} anco_sc_cam_release_req_t;

void anco_vp_engine_init(anco_viewport_engine_t *vp) {
    if (!vp) return;
    memset(vp, 0, sizeof(*vp));
    pthread_mutex_init(&vp->lock, NULL);
    for (size_t i = 0; i < ANCO_VP_MAX_SLOTS; ++i) {
        vp->slots[i].cached_dmabuf_fd = -1;
        vp->slots[i].last_acquire_fence_fd = -1;
    }
    vp->next_tracking_id = 100;
}

void anco_vp_engine_destroy(anco_viewport_engine_t *vp) {
    if (!vp) return;
    pthread_mutex_lock(&vp->lock);
    for (size_t i = 0; i < ANCO_VP_MAX_SLOTS; ++i) {
        if (vp->slots[i].cached_dmabuf_fd >= 0) {
            close(vp->slots[i].cached_dmabuf_fd);
            vp->slots[i].cached_dmabuf_fd = -1;
        }
        if (vp->slots[i].last_acquire_fence_fd >= 0) {
            close(vp->slots[i].last_acquire_fence_fd);
            vp->slots[i].last_acquire_fence_fd = -1;
        }
        vp->slots[i].allocated = false;
    }
    pthread_mutex_unlock(&vp->lock);
    pthread_mutex_destroy(&vp->lock);
}

int anco_vp_wait_fence_bounded(int fence_fd, int timeout_ms) {
    if (fence_fd < 0) return ANCO_OK;
    if (timeout_ms <= 0 || timeout_ms > ANCO_VP_FENCE_MAX_WAIT_MS) {
        timeout_ms = ANCO_VP_FENCE_MAX_WAIT_MS;
    }
    struct pollfd pfd = { .fd = fence_fd, .events = POLLIN, .revents = 0 };
    int rc = poll(&pfd, 1, timeout_ms);
    if (rc == 0) return ANCO_ERR_TIMEOUT;
    if (rc < 0) return -errno;
    if (pfd.revents & (POLLERR | POLLNVAL)) return ANCO_ERR_IO;
    return ANCO_OK;
}

static void dmabuf_sync_cpu_safe(int dmabuf_fd, bool start) {
    if (dmabuf_fd < 0) return;
    struct dma_buf_sync sync_arg;
    memset(&sync_arg, 0, sizeof(sync_arg));
    sync_arg.flags = (start ? DMA_BUF_SYNC_START : DMA_BUF_SYNC_END) | DMA_BUF_SYNC_READ;
    (void)ioctl(dmabuf_fd, DMA_BUF_IOCTL_SYNC, &sync_arg);
}

int anco_vp_send_packet(int sock_fd, const anco_vp_wire_msg_t *msg, int fd0, int fd1) {
    if (sock_fd < 0 || !msg) return ANCO_ERR_ARG;
    anco_vp_wire_msg_t wire = *msg;
    wire.flags &= ~(ANCO_VP_FLAG_HAS_DMABUF_FD | ANCO_VP_FLAG_HAS_FENCE_FD);
    if (fd0 >= 0) wire.flags |= ANCO_VP_FLAG_HAS_DMABUF_FD;
    if (fd1 >= 0) wire.flags |= ANCO_VP_FLAG_HAS_FENCE_FD;

    struct iovec iov = { .iov_base = &wire, .iov_len = sizeof(wire) };
    struct msghdr mhdr;
    memset(&mhdr, 0, sizeof(mhdr));
    mhdr.msg_iov = &iov;
    mhdr.msg_iovlen = 1;

    int fds[2];
    int fd_cnt = 0;
    if (fd0 >= 0) fds[fd_cnt++] = fd0;
    if (fd1 >= 0) fds[fd_cnt++] = fd1;

    union {
        char buf[CMSG_SPACE(sizeof(int) * 2)];
        struct cmsghdr align;
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    if (fd_cnt > 0) {
        mhdr.msg_control = cmsg_u.buf;
        mhdr.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)fd_cnt);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&mhdr);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int) * (size_t)fd_cnt);
        memcpy(CMSG_DATA(cm), fds, sizeof(int) * (size_t)fd_cnt);
    }

    ssize_t sent = sendmsg(sock_fd, &mhdr, MSG_NOSIGNAL);
    if (sent != (ssize_t)sizeof(*msg)) {
        return (sent < 0) ? -errno : ANCO_ERR_IO;
    }
    return ANCO_OK;
}

int anco_vp_recv_packet(int sock_fd, anco_vp_wire_msg_t *out_msg, int *out_fd0, int *out_fd1) {
    if (out_fd0) *out_fd0 = -1;
    if (out_fd1) *out_fd1 = -1;
    if (sock_fd < 0 || !out_msg) return ANCO_ERR_ARG;

    struct iovec iov = { .iov_base = out_msg, .iov_len = sizeof(*out_msg) };
    union {
        char buf[CMSG_SPACE(sizeof(int) * 2)];
        struct cmsghdr align;
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr mhdr;
    memset(&mhdr, 0, sizeof(mhdr));
    mhdr.msg_iov = &iov;
    mhdr.msg_iovlen = 1;
    mhdr.msg_control = cmsg_u.buf;
    mhdr.msg_controllen = sizeof(cmsg_u.buf);

    ssize_t got = recvmsg(sock_fd, &mhdr, MSG_CMSG_CLOEXEC);
    if (got != (ssize_t)sizeof(*out_msg)) {
        return (got < 0) ? -errno : ANCO_ERR_PROTO;
    }

    int recv_fds[2] = {-1, -1};
    size_t got_fds = 0;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mhdr); cm != NULL; cm = CMSG_NXTHDR(&mhdr, cm)) {
#pragma clang diagnostic pop
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            size_t payload_bytes = cm->cmsg_len - CMSG_LEN(0);
            size_t n_fds = payload_bytes / sizeof(int);
            int tmp_fds[4] = {-1, -1, -1, -1};
            if (n_fds > 4) n_fds = 4;
            memcpy(tmp_fds, CMSG_DATA(cm), n_fds * sizeof(int));
            for (size_t k = 0; k < n_fds; ++k) {
                if (got_fds < 2) recv_fds[got_fds++] = tmp_fds[k];
                else if (tmp_fds[k] >= 0) close(tmp_fds[k]);
            }
        }
    }

    size_t idx = 0;
    if ((out_msg->flags & ANCO_VP_FLAG_HAS_DMABUF_FD) != 0u && idx < got_fds) {
        if (out_fd0) *out_fd0 = recv_fds[idx++];
        else { close(recv_fds[idx]); idx++; }
    }
    if ((out_msg->flags & ANCO_VP_FLAG_HAS_FENCE_FD) != 0u && idx < got_fds) {
        if (out_fd1) *out_fd1 = recv_fds[idx++];
        else { close(recv_fds[idx]); idx++; }
    }
    if (idx == 0 && got_fds > 0 &&
        (out_msg->flags & (ANCO_VP_FLAG_HAS_DMABUF_FD | ANCO_VP_FLAG_HAS_FENCE_FD)) == 0u) {
        if (out_fd0) *out_fd0 = recv_fds[idx++];
    }
    while (idx < got_fds) {
        if (recv_fds[idx] >= 0) close(recv_fds[idx]);
        idx++;
    }
    return ANCO_OK;
}

int anco_vp_borrow_slot_with_fence(anco_viewport_engine_t *vp, uint16_t slot_id,
                                   anco_vp_wire_msg_t *out_meta, int *out_fence_fd) {
    if (out_fence_fd) *out_fence_fd = -1;
    if (!vp || slot_id >= ANCO_VP_MAX_SLOTS) return ANCO_ERR_ARG;
    pthread_mutex_lock(&vp->lock);
    anco_vp_slot_t *sl = &vp->slots[slot_id];
    if (!sl->allocated || sl->cached_dmabuf_fd < 0) {
        pthread_mutex_unlock(&vp->lock);
        return ANCO_ERR_NOENT;
    }
    int dfd = fcntl(sl->cached_dmabuf_fd, F_DUPFD_CLOEXEC, 0);
    int ffd = -1;
    if (dfd >= 0 && out_fence_fd && sl->last_acquire_fence_fd >= 0) {
        ffd = fcntl(sl->last_acquire_fence_fd, F_DUPFD_CLOEXEC, 0);
        *out_fence_fd = ffd;
    }
    if (dfd >= 0 && out_meta) {
        memset(out_meta, 0, sizeof(*out_meta));
        out_meta->magic = ANCO_VP_MAGIC;
        out_meta->msg_type = ANCO_VP_MSG_FRAME_READY;
        out_meta->slot_id = slot_id;
        out_meta->width = sl->width;
        out_meta->height = sl->height;
        out_meta->stride = sl->stride;
        out_meta->drm_format = sl->drm_format;
        out_meta->modifier = sl->modifier;
        out_meta->frame_seq = sl->last_frame_seq;
        out_meta->timestamp_ns = sl->last_timestamp_ns;
        out_meta->flags = ANCO_VP_FLAG_HAS_DMABUF_FD | ANCO_VP_FLAG_DJMD_ZEROCOPY;
        if (ffd >= 0) out_meta->flags |= ANCO_VP_FLAG_HAS_FENCE_FD;
    }
    pthread_mutex_unlock(&vp->lock);
    return (dfd >= 0) ? dfd : -errno;
}

int anco_vp_borrow_slot_dmabuf_dup(anco_viewport_engine_t *vp, uint16_t slot_id,
                                   anco_vp_wire_msg_t *out_meta) {
    return anco_vp_borrow_slot_with_fence(vp, slot_id, out_meta, NULL);
}

int anco_vp_handle_message(anco_viewport_engine_t *vp, const anco_vp_wire_msg_t *msg,
                           int in_dmabuf_fd, int in_fence_fd, int fence_timeout_ms,
                           anco_vp_wire_msg_t *out_reply, int *out_release_fence_fd) {
    if (out_release_fence_fd) *out_release_fence_fd = -1;
    if (!vp || !msg || !out_reply) {
        if (in_dmabuf_fd >= 0) close(in_dmabuf_fd);
        if (in_fence_fd >= 0) close(in_fence_fd);
        return ANCO_ERR_ARG;
    }
    memset(out_reply, 0, sizeof(*out_reply));
    out_reply->magic = ANCO_VP_MAGIC;
    out_reply->msg_type = msg->msg_type;
    out_reply->slot_id = msg->slot_id;
    out_reply->frame_seq = msg->frame_seq;

    if (msg->magic != ANCO_VP_MAGIC) {
        if (in_dmabuf_fd >= 0) close(in_dmabuf_fd);
        if (in_fence_fd >= 0) close(in_fence_fd);
        return ANCO_ERR_PROTO;
    }

    uint64_t t0_us = w45_mono_us();

    if (msg->msg_type == ANCO_VP_MSG_HELLO || msg->msg_type == ANCO_VP_MSG_SUBSCRIBE_VIEWER) {
        if (in_dmabuf_fd >= 0) close(in_dmabuf_fd);
        if (in_fence_fd >= 0) close(in_fence_fd);
        out_reply->width = W45_DISP_WIDTH;
        out_reply->height = W45_DISP_HEIGHT;
        out_reply->stride = W45_DISP_STRIDE_BYTES;
        out_reply->flags = ANCO_VP_MAX_SLOTS;
        return ANCO_OK;
    }

    if (msg->msg_type == ANCO_VP_MSG_QUERY_STATS) {
        if (in_dmabuf_fd >= 0) close(in_dmabuf_fd);
        if (in_fence_fd >= 0) close(in_fence_fd);
        pthread_mutex_lock(&vp->lock);
        out_reply->frame_seq = vp->frames_imported;
        out_reply->flags = (uint32_t)vp->uinput_syn_reports;
        pthread_mutex_unlock(&vp->lock);
        return ANCO_OK;
    }

    if (msg->slot_id >= ANCO_VP_MAX_SLOTS) {
        if (in_dmabuf_fd >= 0) close(in_dmabuf_fd);
        if (in_fence_fd >= 0) close(in_fence_fd);
        return ANCO_ERR_ARG;
    }

    if (!anco_is_os4_dpu_mod_allowed(msg->modifier)) {
        if (in_dmabuf_fd >= 0) close(in_dmabuf_fd);
        if (in_fence_fd >= 0) close(in_fence_fd);
        pthread_mutex_lock(&vp->lock);
        vp->modifier_rejects++;
        pthread_mutex_unlock(&vp->lock);
        return ANCO_ERR_ARG;
    }

    if (msg->msg_type == ANCO_VP_MSG_ALLOC_SLOT) {
        if (in_fence_fd >= 0) close(in_fence_fd);
        if (msg->width == 0 || msg->height == 0 ||
            msg->stride < msg->width * 4u ||
            (msg->stride % ANCO_VP_STRIDE_ALIGN_BYTES) != 0u ||
            in_dmabuf_fd < 0) {
            if (in_dmabuf_fd >= 0) close(in_dmabuf_fd);
            pthread_mutex_lock(&vp->lock);
            vp->stride_rejects++;
            pthread_mutex_unlock(&vp->lock);
            return ANCO_ERR_ARG;
        }
        pthread_mutex_lock(&vp->lock);
        anco_vp_slot_t *sl = &vp->slots[msg->slot_id];
        if (sl->cached_dmabuf_fd >= 0) close(sl->cached_dmabuf_fd);
        if (sl->last_acquire_fence_fd >= 0) {
            close(sl->last_acquire_fence_fd);
            sl->last_acquire_fence_fd = -1;
        }
        sl->cached_dmabuf_fd = in_dmabuf_fd;
        sl->allocated = true;
        sl->in_use_by_host = false;
        sl->width = msg->width;
        sl->height = msg->height;
        sl->stride = msg->stride;
        sl->drm_format = msg->drm_format ? msg->drm_format : ANCO_DRM_FORMAT_ABGR8888;
        sl->modifier = msg->modifier;
        pthread_mutex_unlock(&vp->lock);
        return ANCO_OK;
    }

    if (msg->msg_type == ANCO_VP_MSG_QUEUE_FRAME) {
        bool zc_fence_passthrough = ((msg->flags & ANCO_VP_FLAG_DJMD_ZEROCOPY) != 0u || fence_timeout_ms == 0);
        int frc = ANCO_OK;
        int retained_fence = -1;

        if (in_fence_fd >= 0) {
            if (zc_fence_passthrough) {
                retained_fence = in_fence_fd;
                in_fence_fd = -1;
            } else {
                frc = anco_vp_wait_fence_bounded(in_fence_fd, fence_timeout_ms);
                if (frc == ANCO_OK) {
                    retained_fence = in_fence_fd;
                    in_fence_fd = -1;
                } else {
                    close(in_fence_fd);
                    in_fence_fd = -1;
                }
            }
        }

        pthread_mutex_lock(&vp->lock);
        if (frc != ANCO_OK) {
            vp->fence_timeout_drops++;
            if (in_dmabuf_fd >= 0) close(in_dmabuf_fd);
            if (retained_fence >= 0) close(retained_fence);
            out_reply->flags = 0xDEADu;
            pthread_mutex_unlock(&vp->lock);
            return ANCO_ERR_TIMEOUT;
        }
        if (retained_fence >= 0) {
            if (zc_fence_passthrough) vp->fence_forwarded_zerocopy++;
            else vp->fence_waits++;
        } else if (fence_timeout_ms != 0 && (msg->flags & ANCO_VP_FLAG_HAS_FENCE_FD) != 0u) {
            vp->fence_waits++;
        }

        anco_vp_slot_t *sl = &vp->slots[msg->slot_id];
        if (in_dmabuf_fd >= 0) {
            if (msg->stride != 0 && (msg->stride % ANCO_VP_STRIDE_ALIGN_BYTES) != 0u) {
                close(in_dmabuf_fd);
                if (retained_fence >= 0) close(retained_fence);
                vp->stride_rejects++;
                pthread_mutex_unlock(&vp->lock);
                return ANCO_ERR_ARG;
            }
            if (sl->cached_dmabuf_fd >= 0) close(sl->cached_dmabuf_fd);
            sl->cached_dmabuf_fd = in_dmabuf_fd;
            sl->allocated = true;
            if (msg->width) sl->width = msg->width;
            if (msg->height) sl->height = msg->height;
            if (msg->stride) sl->stride = msg->stride;
        } else {
            if (!sl->allocated || sl->cached_dmabuf_fd < 0) {
                if (retained_fence >= 0) close(retained_fence);
                pthread_mutex_unlock(&vp->lock);
                return ANCO_ERR_NOENT;
            }
            vp->cache_hits_o1++;
        }

        if (sl->last_acquire_fence_fd >= 0) close(sl->last_acquire_fence_fd);
        sl->last_acquire_fence_fd = retained_fence;
        if (msg->modifier != 0ULL || (msg->flags & ANCO_VP_FLAG_DJMD_ZEROCOPY) != 0u) {
            sl->modifier = msg->modifier;
        }
        sl->last_timestamp_ns = msg->timestamp_ns;

        if (!zc_fence_passthrough) {
            dmabuf_sync_cpu_safe(sl->cached_dmabuf_fd, true);
            dmabuf_sync_cpu_safe(sl->cached_dmabuf_fd, false);
        }

        sl->in_use_by_host = true;
        sl->last_frame_seq = msg->frame_seq;
        vp->frames_imported++;

        uint64_t dt_us = w45_mono_us() - t0_us;
        vp->last_ipc_latency_us = dt_us;
        if (dt_us > vp->max_ipc_latency_us) vp->max_ipc_latency_us = dt_us;

        out_reply->msg_type = ANCO_VP_MSG_RELEASE_SLOT;
        out_reply->flags = 1u;
        pthread_mutex_unlock(&vp->lock);

        if (out_release_fence_fd) {
            int rfd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
            if (rfd >= 0) *out_release_fence_fd = rfd;
        }
        return ANCO_OK;
    }

    if (msg->msg_type == ANCO_VP_MSG_RELEASE_SLOT) {
        if (in_dmabuf_fd >= 0) close(in_dmabuf_fd);
        if (in_fence_fd >= 0) close(in_fence_fd);
        pthread_mutex_lock(&vp->lock);
        vp->slots[msg->slot_id].in_use_by_host = false;
        pthread_mutex_unlock(&vp->lock);
        return ANCO_OK;
    }

    if (in_dmabuf_fd >= 0) close(in_dmabuf_fd);
    if (in_fence_fd >= 0) close(in_fence_fd);
    return ANCO_ERR_ARG;
}

int anco_vp_push_touch_240hz(anco_viewport_engine_t *vp, const anco_vp_touch_frame_t *ev) {
    if (!vp || !ev || ev->magic != ANCO_VP_TOUCH_MAGIC) return ANCO_ERR_ARG;
    pthread_mutex_lock(&vp->lock);
    if (vp->touch_count >= ANCO_TOUCH_RING_CAP) {
        int drop_idx = -1;
        for (uint32_t k = 0; k < vp->touch_count; ++k) {
            uint32_t pos = (vp->touch_head + k) % ANCO_TOUCH_RING_CAP;
            if (vp->touch_ring[pos].action == ANCO_TOUCH_MOVE) {
                drop_idx = (int)k;
                break;
            }
        }
        if (drop_idx >= 0) {
            for (uint32_t k = (uint32_t)drop_idx; k + 1 < vp->touch_count; ++k) {
                uint32_t dst = (vp->touch_head + k) % ANCO_TOUCH_RING_CAP;
                uint32_t src = (vp->touch_head + k + 1) % ANCO_TOUCH_RING_CAP;
                vp->touch_ring[dst] = vp->touch_ring[src];
            }
            vp->touch_count--;
            vp->touch_move_coalesced++;
        } else if (ev->action == ANCO_TOUCH_MOVE) {
            vp->touch_move_coalesced++;
            pthread_mutex_unlock(&vp->lock);
            return ANCO_OK;
        } else {
            vp->touch_head = (vp->touch_head + 1) % ANCO_TOUCH_RING_CAP;
            vp->touch_count--;
        }
    }
    uint32_t tail = (vp->touch_head + vp->touch_count) % ANCO_TOUCH_RING_CAP;
    vp->touch_ring[tail] = *ev;
    vp->touch_count++;
    vp->touch_enqueued++;
    pthread_mutex_unlock(&vp->lock);
    return ANCO_OK;
}

int anco_vp_pop_touch_240hz(anco_viewport_engine_t *vp, anco_vp_touch_frame_t *out_ev) {
    if (!vp || !out_ev) return ANCO_ERR_ARG;
    pthread_mutex_lock(&vp->lock);
    if (vp->touch_count == 0) {
        pthread_mutex_unlock(&vp->lock);
        return ANCO_ERR_NOENT;
    }
    *out_ev = vp->touch_ring[vp->touch_head];
    vp->touch_head = (vp->touch_head + 1) % ANCO_TOUCH_RING_CAP;
    vp->touch_count--;
    vp->touch_popped++;
    pthread_mutex_unlock(&vp->lock);
    return ANCO_OK;
}

int anco_vp_open_uinput_touch(const char *uinput_path, uint32_t width, uint32_t height) {
    const char *p = (uinput_path && uinput_path[0]) ? uinput_path : "/dev/uinput";
    int fd = open(p, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;

    (void)ioctl(fd, UI_SET_EVBIT, EV_KEY);
    (void)ioctl(fd, UI_SET_KEYBIT, BTN_TOUCH);
    (void)ioctl(fd, UI_SET_EVBIT, EV_ABS);
    (void)ioctl(fd, UI_SET_ABSBIT, ABS_MT_SLOT);
    (void)ioctl(fd, UI_SET_ABSBIT, ABS_MT_TRACKING_ID);
    (void)ioctl(fd, UI_SET_ABSBIT, ABS_MT_POSITION_X);
    (void)ioctl(fd, UI_SET_ABSBIT, ABS_MT_POSITION_Y);
    (void)ioctl(fd, UI_SET_ABSBIT, ABS_MT_PRESSURE);
    (void)ioctl(fd, UI_SET_PROPBIT, INPUT_PROP_DIRECT);

    struct uinput_abs_setup abs_cfg;
    memset(&abs_cfg, 0, sizeof(abs_cfg));
    abs_cfg.code = ABS_MT_SLOT;
    abs_cfg.absinfo.minimum = 0;
    abs_cfg.absinfo.maximum = (int32_t)(ANCO_MT_MAX_SLOTS - 1u);
    (void)ioctl(fd, UI_ABS_SETUP, &abs_cfg);

    memset(&abs_cfg, 0, sizeof(abs_cfg));
    abs_cfg.code = ABS_MT_TRACKING_ID;
    abs_cfg.absinfo.minimum = 0;
    abs_cfg.absinfo.maximum = 65535;
    (void)ioctl(fd, UI_ABS_SETUP, &abs_cfg);

    memset(&abs_cfg, 0, sizeof(abs_cfg));
    abs_cfg.code = ABS_MT_POSITION_X;
    abs_cfg.absinfo.minimum = 0;
    abs_cfg.absinfo.maximum = (width > 1u) ? (int32_t)(width - 1u) : 1439;
    (void)ioctl(fd, UI_ABS_SETUP, &abs_cfg);

    memset(&abs_cfg, 0, sizeof(abs_cfg));
    abs_cfg.code = ABS_MT_POSITION_Y;
    abs_cfg.absinfo.minimum = 0;
    abs_cfg.absinfo.maximum = (height > 1u) ? (int32_t)(height - 1u) : 3199;
    (void)ioctl(fd, UI_ABS_SETUP, &abs_cfg);

    memset(&abs_cfg, 0, sizeof(abs_cfg));
    abs_cfg.code = ABS_MT_PRESSURE;
    abs_cfg.absinfo.minimum = 0;
    abs_cfg.absinfo.maximum = 1024;
    (void)ioctl(fd, UI_ABS_SETUP, &abs_cfg);

    struct uinput_setup uset;
    memset(&uset, 0, sizeof(uset));
    uset.id.bustype = BUS_VIRTUAL;
    uset.id.vendor = 0x18D1;
    uset.id.product = 0x4E45;
    uset.id.version = 1;
    w45_str_copy(uset.name, sizeof(uset.name), "dijun_anco_touch_240hz");

    if (ioctl(fd, UI_DEV_SETUP, &uset) != 0 || ioctl(fd, UI_DEV_CREATE) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static void push_iev(struct input_event *arr, size_t *cnt, size_t cap,
                     uint16_t type, uint16_t code, int32_t val, uint64_t ts_ns) {
    if (*cnt >= cap) return;
    struct input_event *ev = &arr[*cnt];
    memset(ev, 0, sizeof(*ev));
    ev->input_event_sec = (time_t)(ts_ns / 1000000000ull);
    ev->input_event_usec = (suseconds_t)((ts_ns % 1000000000ull) / 1000ull);
    ev->type = type;
    ev->code = code;
    ev->value = val;
    (*cnt)++;
}

int anco_vp_emit_uinput_frame(anco_viewport_engine_t *vp, int uinput_fd,
                              const anco_vp_touch_frame_t *ev) {
    if (!vp || uinput_fd < 0 || !ev || ev->magic != ANCO_VP_TOUCH_MAGIC) {
        return ANCO_ERR_ARG;
    }
    uint32_t slot = ev->pointer_id % ANCO_MT_MAX_SLOTS;
    int32_t raw_x = (int32_t)(ev->x_q16 >> 4);
    int32_t raw_y = (int32_t)(ev->y_q16 >> 4);
    int32_t pr = (ev->pressure_q16 > 0) ? (int32_t)(ev->pressure_q16 >> 6) : 512;
    if (pr > 1024) pr = 1024;

    struct input_event ievs[12];
    size_t n_ev = 0;

    pthread_mutex_lock(&vp->lock);
    /*
     * COMP-BUG-06: Lossless landscape-to-portrait uinput coordinate inverse mapping.
     * uinput touch device is registered at physical portrait [0..1439] x [0..3199]; Android
     * InputReader rotates raw uinput points into active display orientation:
     *   ROT_0   (0): lx = ux,        ly = uy
     *   ROT_90  (1): lx = uy,        ly = 1439 - ux   -> inverse: ux = 1439 - ly, uy = lx
     *   ROT_180 (2): lx = 1439 - ux, ly = 3199 - uy   -> inverse: ux = 1439 - lx, uy = 3199 - ly
     *   ROT_270 (3): lx = 3199 - uy, ly = ux          -> inverse: ux = ly,        uy = 3199 - lx
     *
     * ev->reserved bit7 (0x80): explicit orientation tag from caller (0x80 | rot, where rot=0
     * means caller already mapped into portrait [0..1439]x[0..3199]). When bit7 is 0, auto-detect
     * active landscape slot geometry (sl->width > sl->height) or out-of-portrait landscape X.
     */
    uint8_t rot = 0u;
    uint32_t land_w = W45_DISP_HEIGHT;
    uint32_t land_h = W45_DISP_WIDTH;
    if ((ev->reserved & 0x80u) != 0u) {
        rot = (uint8_t)(ev->reserved & 0x03u);
    } else if ((ev->reserved & 0x03u) != 0u) {
        rot = (uint8_t)(ev->reserved & 0x03u);
    } else {
        uint64_t best_seq = 0ull;
        for (size_t i = 0; i < ANCO_VP_MAX_SLOTS; ++i) {
            const anco_vp_slot_t *sl = &vp->slots[i];
            if (sl->allocated && sl->width > 0u && sl->height > 0u &&
                sl->last_frame_seq >= best_seq) {
                best_seq = sl->last_frame_seq;
                if (sl->width > sl->height) {
                    rot = 1u;
                    land_w = sl->width;
                    land_h = sl->height;
                } else {
                    rot = 0u;
                }
            }
        }
        if (rot == 0u && raw_x >= (int32_t)W45_DISP_WIDTH && raw_y < (int32_t)W45_DISP_WIDTH) {
            rot = 1u;
        }
    }

    int32_t x = raw_x;
    int32_t y = raw_y;
    if (rot == 1u || rot == 3u) {
        int32_t lx = raw_x;
        int32_t ly = raw_y;
        if (land_w > 0u && land_w != W45_DISP_HEIGHT) {
            lx = (int32_t)(((int64_t)lx * (int64_t)W45_DISP_HEIGHT) / (int64_t)land_w);
        }
        if (land_h > 0u && land_h != W45_DISP_WIDTH) {
            ly = (int32_t)(((int64_t)ly * (int64_t)W45_DISP_WIDTH) / (int64_t)land_h);
        }
        if (lx < 0) lx = 0;
        if (lx >= (int32_t)W45_DISP_HEIGHT) lx = (int32_t)W45_DISP_HEIGHT - 1;
        if (ly < 0) ly = 0;
        if (ly >= (int32_t)W45_DISP_WIDTH) ly = (int32_t)W45_DISP_WIDTH - 1;
        if (rot == 1u) {
            x = (int32_t)W45_DISP_WIDTH - 1 - ly;
            y = lx;
        } else {
            x = ly;
            y = (int32_t)W45_DISP_HEIGHT - 1 - lx;
        }
    } else if (rot == 2u) {
        if (x < 0) x = 0;
        if (x >= (int32_t)W45_DISP_WIDTH) x = (int32_t)W45_DISP_WIDTH - 1;
        if (y < 0) y = 0;
        if (y >= (int32_t)W45_DISP_HEIGHT) y = (int32_t)W45_DISP_HEIGHT - 1;
        x = (int32_t)W45_DISP_WIDTH - 1 - x;
        y = (int32_t)W45_DISP_HEIGHT - 1 - y;
    }
    if (x < 0) x = 0;
    if (x >= (int32_t)W45_DISP_WIDTH) x = (int32_t)W45_DISP_WIDTH - 1;
    if (y < 0) y = 0;
    if (y >= (int32_t)W45_DISP_HEIGHT) y = (int32_t)W45_DISP_HEIGHT - 1;

    bool was_any = false;
    for (size_t i = 0; i < ANCO_MT_MAX_SLOTS; ++i) {
        if (vp->mt_slot_active[i]) { was_any = true; break; }
    }

    push_iev(ievs, &n_ev, 12, EV_ABS, ABS_MT_SLOT, (int32_t)slot, ev->timestamp_ns);
    if (ev->action == ANCO_TOUCH_DOWN || ev->action == ANCO_TOUCH_POINTER_DOWN) {
        int32_t tid = vp->next_tracking_id++;
        if (vp->next_tracking_id > 60000) vp->next_tracking_id = 100;
        vp->mt_slot_active[slot] = true;
        push_iev(ievs, &n_ev, 12, EV_ABS, ABS_MT_TRACKING_ID, tid, ev->timestamp_ns);
        push_iev(ievs, &n_ev, 12, EV_ABS, ABS_MT_POSITION_X, x, ev->timestamp_ns);
        push_iev(ievs, &n_ev, 12, EV_ABS, ABS_MT_POSITION_Y, y, ev->timestamp_ns);
        push_iev(ievs, &n_ev, 12, EV_ABS, ABS_MT_PRESSURE, pr, ev->timestamp_ns);
        if (!was_any) {
            push_iev(ievs, &n_ev, 12, EV_KEY, BTN_TOUCH, 1, ev->timestamp_ns);
        }
    } else if (ev->action == ANCO_TOUCH_MOVE) {
        if (!vp->mt_slot_active[slot]) {
            vp->mt_slot_active[slot] = true;
            push_iev(ievs, &n_ev, 12, EV_ABS, ABS_MT_TRACKING_ID, vp->next_tracking_id++, ev->timestamp_ns);
        }
        push_iev(ievs, &n_ev, 12, EV_ABS, ABS_MT_POSITION_X, x, ev->timestamp_ns);
        push_iev(ievs, &n_ev, 12, EV_ABS, ABS_MT_POSITION_Y, y, ev->timestamp_ns);
        push_iev(ievs, &n_ev, 12, EV_ABS, ABS_MT_PRESSURE, pr, ev->timestamp_ns);
    } else {
        vp->mt_slot_active[slot] = false;
        push_iev(ievs, &n_ev, 12, EV_ABS, ABS_MT_TRACKING_ID, -1, ev->timestamp_ns);
        bool now_any = false;
        for (size_t i = 0; i < ANCO_MT_MAX_SLOTS; ++i) {
            if (vp->mt_slot_active[i]) { now_any = true; break; }
        }
        if (was_any && !now_any) {
            push_iev(ievs, &n_ev, 12, EV_KEY, BTN_TOUCH, 0, ev->timestamp_ns);
        }
    }
    push_iev(ievs, &n_ev, 12, EV_SYN, SYN_REPORT, 0, ev->timestamp_ns);
    pthread_mutex_unlock(&vp->lock);

    size_t total_bytes = n_ev * sizeof(struct input_event);
    ssize_t w = write(uinput_fd, ievs, total_bytes);
    if (w != (ssize_t)total_bytes) {
        return (w < 0) ? -errno : ANCO_ERR_IO;
    }

    pthread_mutex_lock(&vp->lock);
    vp->uinput_events_written += n_ev;
    vp->uinput_syn_reports++;
    pthread_mutex_unlock(&vp->lock);
    return ANCO_OK;
}

int anco_vp_drain_touch_to_uinput(anco_viewport_engine_t *vp, int uinput_fd, uint32_t *out_frames) {
    if (out_frames) *out_frames = 0;
    if (!vp) return ANCO_ERR_ARG;
    uint32_t cnt = 0;
    anco_vp_touch_frame_t tf;
    while (anco_vp_pop_touch_240hz(vp, &tf) == ANCO_OK) {
        if (uinput_fd >= 0) {
            int rc = anco_vp_emit_uinput_frame(vp, uinput_fd, &tf);
            if (rc != ANCO_OK) {
                if (out_frames) *out_frames = cnt;
                return rc;
            }
        }
        cnt++;
    }
    if (out_frames) *out_frames = cnt;
    return ANCO_OK;
}

int anco_vp_format_stats_json(anco_viewport_engine_t *vp, char *out_json, size_t cap) {
    if (!vp || !out_json || cap < 200) return ANCO_ERR_ARG;
    pthread_mutex_lock(&vp->lock);
    uint32_t active_slots = 0;
    for (size_t i = 0; i < ANCO_VP_MAX_SLOTS; ++i) {
        if (vp->slots[i].allocated) active_slots++;
    }
    int n = snprintf(
        out_json, cap,
        "{\"ok\":true,\"version\":\"%s\",\"slots_allocated\":%u,\"max_slots\":%u,"
        "\"frames_imported\":%llu,\"cache_hits_o1\":%llu,"
        "\"fence_waits\":%llu,\"fence_forwarded_zerocopy\":%llu,"
        "\"fence_timeout_drops\":%llu,\"stride_rejects\":%llu,\"modifier_rejects\":%llu,"
        "\"last_ipc_us\":%llu,\"max_ipc_us\":%llu,"
        "\"touch_enqueued\":%llu,\"touch_popped\":%llu,\"touch_move_coalesced\":%llu,"
        "\"uinput_events_written\":%llu,\"uinput_syn_reports\":%llu,"
        "\"abort_calls\":0}",
        W45_ANCO_VERSION,
        active_slots, ANCO_VP_MAX_SLOTS,
        (unsigned long long)vp->frames_imported,
        (unsigned long long)vp->cache_hits_o1,
        (unsigned long long)vp->fence_waits,
        (unsigned long long)vp->fence_forwarded_zerocopy,
        (unsigned long long)vp->fence_timeout_drops,
        (unsigned long long)vp->stride_rejects,
        (unsigned long long)vp->modifier_rejects,
        (unsigned long long)vp->last_ipc_latency_us,
        (unsigned long long)vp->max_ipc_latency_us,
        (unsigned long long)vp->touch_enqueued,
        (unsigned long long)vp->touch_popped,
        (unsigned long long)vp->touch_move_coalesced,
        (unsigned long long)vp->uinput_events_written,
        (unsigned long long)vp->uinput_syn_reports);
    pthread_mutex_unlock(&vp->lock);
    return (n > 0 && (size_t)n < cap) ? ANCO_OK : ANCO_ERR_NAMETOOLONG;
}

/* ---------------- Camera Borrow Packet Framing (Host <-> Container) ---------------- */

int w48_cam_send_borrow_pkt(int sock_fd, const anco_cam_borrow_msg_t *msg, int dmabuf_fd, int fence_fd) {
    if (sock_fd < 0 || !msg) return ANCO_ERR_ARG;
    anco_cam_borrow_msg_t wire = *msg;
    struct iovec iov = { .iov_base = &wire, .iov_len = sizeof(wire) };
    struct msghdr mhdr;
    memset(&mhdr, 0, sizeof(mhdr));
    mhdr.msg_iov = &iov;
    mhdr.msg_iovlen = 1;

    int fds[2];
    int n_fd = 0;
    if (dmabuf_fd >= 0) fds[n_fd++] = dmabuf_fd;
    if (fence_fd >= 0) fds[n_fd++] = fence_fd;

    union {
        char buf[CMSG_SPACE(sizeof(int) * 2)];
        struct cmsghdr align;
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    if (n_fd > 0) {
        mhdr.msg_control = cmsg_u.buf;
        mhdr.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)n_fd);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&mhdr);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int) * (size_t)n_fd);
        memcpy(CMSG_DATA(cm), fds, sizeof(int) * (size_t)n_fd);
    }

    ssize_t s = sendmsg(sock_fd, &mhdr, MSG_NOSIGNAL);
    if (s != (ssize_t)sizeof(wire)) return (s < 0) ? -errno : ANCO_ERR_IO;
    return ANCO_OK;
}

int w48_cam_recv_borrow_pkt(int sock_fd, anco_cam_borrow_msg_t *out_msg, int *out_dmabuf_fd, int *out_fence_fd) {
    if (out_dmabuf_fd) *out_dmabuf_fd = -1;
    if (out_fence_fd) *out_fence_fd = -1;
    if (sock_fd < 0 || !out_msg) return ANCO_ERR_ARG;

    struct iovec iov = { .iov_base = out_msg, .iov_len = sizeof(*out_msg) };
    union {
        char buf[CMSG_SPACE(sizeof(int) * 2)];
        struct cmsghdr align;
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr mhdr;
    memset(&mhdr, 0, sizeof(mhdr));
    mhdr.msg_iov = &iov;
    mhdr.msg_iovlen = 1;
    mhdr.msg_control = cmsg_u.buf;
    mhdr.msg_controllen = sizeof(cmsg_u.buf);

    ssize_t g = recvmsg(sock_fd, &mhdr, MSG_CMSG_CLOEXEC);
    if (g != (ssize_t)sizeof(*out_msg)) return (g < 0) ? -errno : ANCO_ERR_PROTO;

    int rx_fds[2] = {-1, -1};
    size_t got = 0;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mhdr); cm != NULL; cm = CMSG_NXTHDR(&mhdr, cm)) {
#pragma clang diagnostic pop
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            size_t cnt = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            int tmp[4] = {-1, -1, -1, -1};
            if (cnt > 4) cnt = 4;
            memcpy(tmp, CMSG_DATA(cm), cnt * sizeof(int));
            for (size_t k = 0; k < cnt; ++k) {
                if (got < 2) rx_fds[got++] = tmp[k];
                else if (tmp[k] >= 0) close(tmp[k]);
            }
        }
    }
    if (got >= 1) {
        if (out_dmabuf_fd) *out_dmabuf_fd = rx_fds[0];
        else close(rx_fds[0]);
    }
    if (got >= 2) {
        if (out_fence_fd) *out_fence_fd = rx_fds[1];
        else close(rx_fds[1]);
    }
    return ANCO_OK;
}

#ifndef __ANDROID__

/* ---------------- Host Seamless Fusion Hub ---------------- */

static bool is_safe_pkg_token(const char *s) {
    if (!s || !s[0]) return false;
    size_t n = strlen(s);
    if (n > 180u || strstr(s, "..") != NULL) return false;
    bool has_dot = false;
    for (size_t i = 0; i < n; ++i) {
        char c = s[i];
        if (c == '.') has_dot = true;
        else if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '_')) {
            return false;
        }
    }
    return has_dot;
}

static bool is_safe_flat_filename(const char *s) {
    if (!s || !s[0] || s[0] == '.' || strlen(s) > 180u) return false;
    if (strstr(s, "..") != NULL || strchr(s, '/') != NULL || strchr(s, '\\') != NULL) return false;
    for (size_t i = 0; s[i]; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == '|') return false;
    }
    return true;
}

static int run_installer_child(const char *bin, char *const argv[]) {
    if (!bin || !bin[0] || access(bin, X_OK) != 0) return ANCO_ERR_NOENT;
    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (dn >= 0) {
            (void)dup2(dn, STDOUT_FILENO);
            (void)dup2(dn, STDERR_FILENO);
            if (dn > 2) close(dn);
        }
        execv(bin, argv);
        _exit(127);
    }
    int st = 0;
    if (w45_waitpid_retry(pid, &st, 0) < 0) return -errno;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? ANCO_OK : ANCO_ERR_IO;
}

int w46_daily_hub_init(w46_daily_hub_t *hub, const char *sysroot, const char *installer_bin) {
    if (!hub) return ANCO_ERR_ARG;
    memset(hub, 0, sizeof(*hub));
    hub->inotify_fd = -1;
    hub->inotify_wd = -1;
    hub->inotify_dcim_wd = -1;

    const char *sr = (sysroot && sysroot[0]) ? sysroot : "/";
    w45_str_copy(hub->sysroot, sizeof(hub->sysroot), sr);
    if (installer_bin && installer_bin[0]) {
        w45_str_copy(hub->installer_bin, sizeof(hub->installer_bin), installer_bin);
    } else {
        (void)w45_join_root(hub->installer_bin, sizeof(hub->installer_bin),
                            sr, "/data/virt_service/w46_bin/dijun-anco-apk-install");
    }
    (void)w45_join_root(hub->shared_dir, sizeof(hub->shared_dir), sr, W45_SHARED_HOST_DIR);
    (void)w45_join_root(hub->share_staging_dir, sizeof(hub->share_staging_dir), sr, W48_SHARE_STAGING_HOST_DIR);
    (void)w45_join_root(hub->dcim_cam_dir, sizeof(hub->dcim_cam_dir), sr, W48_SHARED_DCIM_CAMERA_HOST_DIR);
    (void)w45_join_root(hub->cam_v1_sock, sizeof(hub->cam_v1_sock), sr, W48_SIDECAR_CAM_V1_SOCK);

    (void)w45_mkdir_p(hub->shared_dir, 02775);
    (void)w45_mkdir_p(hub->share_staging_dir, 02775);
    (void)w45_mkdir_p(hub->dcim_cam_dir, 02775);

    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd >= 0) {
        int wd = inotify_add_watch(ifd, hub->shared_dir, IN_CLOSE_WRITE | IN_MOVED_TO);
        int wd_dcim = inotify_add_watch(ifd, hub->dcim_cam_dir, IN_CLOSE_WRITE | IN_MOVED_TO);
        if (wd >= 0 || wd_dcim >= 0) {
            hub->inotify_fd = ifd;
            hub->inotify_wd = wd;
            hub->inotify_dcim_wd = wd_dcim;
        } else {
            close(ifd);
        }
    }
    return ANCO_OK;
}

void w46_daily_hub_destroy(w46_daily_hub_t *hub) {
    if (!hub) return;
    if (hub->route_b_owned) {
        (void)w48_cam_arbiter_release_route_b(hub, 0u);
    }
    if (hub->inotify_fd >= 0) {
        if (hub->inotify_wd >= 0) {
            (void)inotify_rm_watch(hub->inotify_fd, hub->inotify_wd);
            hub->inotify_wd = -1;
        }
        if (hub->inotify_dcim_wd >= 0) {
            (void)inotify_rm_watch(hub->inotify_fd, hub->inotify_dcim_wd);
            hub->inotify_dcim_wd = -1;
        }
        close(hub->inotify_fd);
        hub->inotify_fd = -1;
    }
}

/* Zero-copy hardlink staging in /data/dijun-shared/.share_staging/ (0B disk duplication on /data) */
int w48_share_stage_file_zerocopy(w46_daily_hub_t *hub, const char *src_path,
                                  const char *preferred_name, char *out_staged_rel,
                                  size_t rel_cap, bool *out_hardlinked) {
    if (out_staged_rel && rel_cap > 0) out_staged_rel[0] = '\0';
    if (out_hardlinked) *out_hardlinked = false;
    if (!hub || !src_path || src_path[0] != '/') return ANCO_ERR_ARG;

    char err[64] = {0};
    const char *req_pref = (strcmp(hub->sysroot, "/") == 0) ? "/" : hub->sysroot;
    if (w45_validate_safe_path(src_path, req_pref, err, sizeof(err)) != ANCO_OK) {
        return ANCO_ERR_REDLINE_PATH;
    }

    struct stat lst;
    if (lstat(src_path, &lst) != 0) return -errno;
    if (!S_ISREG(lst.st_mode)) return ANCO_ERR_ARG;

    const char *base = preferred_name;
    if (!base || !base[0]) {
        const char *sl = strrchr(src_path, '/');
        base = sl ? (sl + 1) : src_path;
    }
    char clean_name[192] = {0};
    size_t ci = 0;
    for (size_t i = 0; base[i] != '\0' && ci + 1 < sizeof(clean_name); ++i) {
        char c = base[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
            clean_name[ci++] = c;
        } else {
            clean_name[ci++] = '_';
        }
    }
    clean_name[ci] = '\0';
    if (!is_safe_flat_filename(clean_name)) {
        w45_str_copy(clean_name, sizeof(clean_name), "shared_item.bin");
    }

    (void)w45_mkdir_p(hub->share_staging_dir, 02775);
    char dst_path[W45_PATH_MAX];
    int dn = snprintf(dst_path, sizeof(dst_path), "%s/%s", hub->share_staging_dir, clean_name);
    if (dn <= 0 || (size_t)dn >= sizeof(dst_path)) return ANCO_ERR_NAMETOOLONG;

    /* If src_path is already the exact file in staging, zero-copy is already satisfied */
    if (strcmp(src_path, dst_path) == 0) {
        if (out_hardlinked) *out_hardlinked = true;
        if (out_staged_rel && rel_cap > 0) w45_str_copy(out_staged_rel, rel_cap, clean_name);
        hub->share_hardlink_hits++;
        return ANCO_OK;
    }

    (void)unlink(dst_path);
    if (linkat(AT_FDCWD, src_path, AT_FDCWD, dst_path, 0) == 0) {
        if (out_hardlinked) *out_hardlinked = true;
        hub->share_hardlink_hits++;
        w45_str_copy(hub->last_share_staged, sizeof(hub->last_share_staged), clean_name);
        if (out_staged_rel && rel_cap > 0) w45_str_copy(out_staged_rel, rel_cap, clean_name);
        return ANCO_OK;
    }

    /* Fallback stream copy ONLY when crossing filesystem mount boundaries (EXDEV / EPERM) */
    int sfd = open(src_path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return -errno;
    int dfd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0664);
    if (dfd < 0) {
        int e = -errno;
        close(sfd);
        return e;
    }
    uint8_t buf[32768];
    for (;;) {
        ssize_t r = read(sfd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(sfd); close(dfd);
            (void)unlink(dst_path);
            return e;
        }
        if (r == 0) break;
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = write(dfd, buf + off, (size_t)r - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                int e = -errno;
                close(sfd); close(dfd);
                (void)unlink(dst_path);
                return e;
            }
            off += (size_t)w;
        }
    }
    close(sfd);
    close(dfd);
    w45_str_copy(hub->last_share_staged, sizeof(hub->last_share_staged), clean_name);
    if (out_staged_rel && rel_cap > 0) w45_str_copy(out_staged_rel, rel_cap, clean_name);
    return ANCO_OK;
}

/* ---------------- Stock Hald8Color Camera (com.android.camera) Route-B Arbiter ---------------- */

static int connect_cam_v1_seqpacket(const char *sock_path) {
    if (!sock_path || !sock_path[0] || strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return ANCO_ERR_ARG;
    }
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct timeval tv = { .tv_sec = 0, .tv_usec = 120000 }; /* 120ms hard Route-B switch SLA */
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    w45_str_copy(addr.sun_path, sizeof(addr.sun_path), sock_path);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

int w48_cam_arbiter_acquire_route_b(w46_daily_hub_t *hub, const char *caller_pkg, uint32_t sensor_id) {
    if (!hub || !caller_pkg) return ANCO_ERR_ARG;
    /* Strict whitelist: ONLY stock OS4 Hald8Color Camera (com.android.camera) may request Route-B! */
    if (strcmp(caller_pkg, ANCO_HALD8_COLOR_WHITESPACE_PKG) != 0) {
        return ANCO_ERR_AUTH;
    }
    if (sensor_id > 4u) sensor_id = 0u;

    uint64_t t0_us = w45_mono_us();
    int sfd = connect_cam_v1_seqpacket(hub->cam_v1_sock);
    if (sfd < 0) return sfd;

    struct {
        anco_sc_hdr24_t           hdr;
        anco_sc_cam_acquire_req_t req;
    } __attribute__((packed)) pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.hdr.magic = ANCO_SC_MAGIC_DJSC;
    pkt.hdr.version = ANCO_SC_VERSION_V1;
    pkt.hdr.subsys = ANCO_SC_SUBSYS_CAM;
    pkt.hdr.fd_count = 0u;
    pkt.hdr.opcode = ANCO_CAM_OP_ACQUIRE_SESSION;
    pkt.hdr.flags = ANCO_SC_FLAG_REQ;
    pkt.hdr.seq_id = (uint32_t)(hub->hald8_color_route_b_acquires + 1u);
    pkt.hdr.status = 0;
    pkt.hdr.payload_len = (uint32_t)sizeof(pkt.req);

    pkt.req.route = ANCO_CAM_ROUTE_ANCO_B;
    pkt.req.priority = ANCO_CAM_ROUTE_B_PRIORITY;
    pkt.req.client_pid = (int32_t)getpid();
    pkt.req.sensor_id = sensor_id;
    snprintf(pkt.req.camera_id, sizeof(pkt.req.camera_id), "device/%u", sensor_id);

    if (send(sfd, &pkt, sizeof(pkt), MSG_NOSIGNAL) != (ssize_t)sizeof(pkt)) {
        int e = -errno;
        close(sfd);
        return e ? e : ANCO_ERR_IO;
    }

    uint8_t rx_buf[256];
    for (int step = 0; step < 3; ++step) {
        ssize_t n = recv(sfd, rx_buf, sizeof(rx_buf), 0);
        if (n < (ssize_t)sizeof(anco_sc_hdr24_t)) {
            int e = -errno;
            close(sfd);
            return (n < 0 && e != 0) ? e : ANCO_ERR_PROTO;
        }
        anco_sc_hdr24_t rh;
        memcpy(&rh, rx_buf, sizeof(rh));
        if (rh.magic != ANCO_SC_MAGIC_DJSC || rh.subsys != ANCO_SC_SUBSYS_CAM) {
            close(sfd);
            return ANCO_ERR_PROTO;
        }
        if ((rh.flags & ANCO_SC_FLAG_EVT) != 0u) {
            continue; /* Skip async preempt broadcast if received on same socket */
        }
        if (rh.status != 0 || rh.payload_len < sizeof(anco_sc_cam_acquire_resp_t) ||
            (size_t)n < sizeof(anco_sc_hdr24_t) + sizeof(anco_sc_cam_acquire_resp_t)) {
            close(sfd);
            return (rh.status < 0) ? rh.status : ANCO_ERR_BUSY;
        }
        anco_sc_cam_acquire_resp_t resp;
        memcpy(&resp, rx_buf + sizeof(anco_sc_hdr24_t), sizeof(resp));
        close(sfd);
        if (resp.granted_route != ANCO_CAM_ROUTE_ANCO_B || resp.session_id == 0ull) {
            return ANCO_ERR_BUSY;
        }
        hub->active_route_b_session = resp.session_id;
        hub->route_b_owned = true;
        hub->hald8_color_route_b_acquires++;
        hub->last_route_b_switch_us = w45_mono_us() - t0_us;
        return ANCO_OK;
    }
    close(sfd);
    return ANCO_ERR_TIMEOUT;
}

int w48_cam_arbiter_release_route_b(w46_daily_hub_t *hub, uint32_t reason) {
    if (!hub) return ANCO_ERR_ARG;
    if (!hub->route_b_owned || hub->active_route_b_session == 0ull) {
        hub->route_b_owned = false;
        return ANCO_OK;
    }
    int sfd = connect_cam_v1_seqpacket(hub->cam_v1_sock);
    if (sfd < 0) {
        hub->route_b_owned = false;
        hub->active_route_b_session = 0ull;
        return sfd;
    }

    struct {
        anco_sc_hdr24_t           hdr;
        anco_sc_cam_release_req_t req;
    } __attribute__((packed)) pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.hdr.magic = ANCO_SC_MAGIC_DJSC;
    pkt.hdr.version = ANCO_SC_VERSION_V1;
    pkt.hdr.subsys = ANCO_SC_SUBSYS_CAM;
    pkt.hdr.opcode = ANCO_CAM_OP_RELEASE_SESSION;
    pkt.hdr.flags = ANCO_SC_FLAG_REQ;
    pkt.hdr.seq_id = (uint32_t)(hub->hald8_color_route_b_releases + 1000u);
    pkt.hdr.payload_len = (uint32_t)sizeof(pkt.req);
    pkt.req.session_id = hub->active_route_b_session;
    pkt.req.reason = reason;

    (void)send(sfd, &pkt, sizeof(pkt), MSG_NOSIGNAL);
    uint8_t rx_buf[128];
    (void)recv(sfd, rx_buf, sizeof(rx_buf), 0);
    close(sfd);

    hub->route_b_owned = false;
    hub->active_route_b_session = 0ull;
    hub->hald8_color_route_b_releases++;
    return ANCO_OK;
}

static bool is_transient_temp_filename(const char *name) {
    if (!name || !name[0] || name[0] == '.') return true;
    if (strstr(name, ".tmp.") != NULL) return true;
    size_t n = strlen(name);
    if (n > 4 && strcmp(name + n - 4, ".tmp") == 0) return true;
    if (n > 5 && strcmp(name + n - 5, ".part") == 0) return true;
    if (n > 11 && strcmp(name + n - 11, ".crdownload") == 0) return true;
    return false;
}

int w46_daily_hub_poll_inotify(w46_daily_hub_t *hub, char *out_cmd, size_t cmd_cap) {
    if (out_cmd && cmd_cap > 0) out_cmd[0] = '\0';
    if (!hub || hub->inotify_fd < 0 || !out_cmd || cmd_cap < 48) return 0;

    for (;;) {
        while (hub->inotify_off + sizeof(struct inotify_event) <= hub->inotify_len) {
            const struct inotify_event *ev =
                (const struct inotify_event *)(hub->inotify_buf + hub->inotify_off);
            hub->inotify_off += sizeof(struct inotify_event) + ev->len;
            if ((ev->mask & IN_ISDIR) != 0 || ev->len == 0 || is_transient_temp_filename(ev->name)) {
                continue;
            }
            if (strchr(ev->name, '/') != NULL || strstr(ev->name, "..") != NULL) continue;
            const char *sub_prefix = (ev->wd == hub->inotify_dcim_wd)
                                     ? "/sdcard/DCIM/Camera"
                                     : "/sdcard/DijunShared";
            int w = snprintf(out_cmd, cmd_cap, "MEDIA_SCAN:%s/%s\n", sub_prefix, ev->name);
            if (w > 0 && (size_t)w < cmd_cap) {
                hub->media_scans_emitted++;
                w45_str_copy(hub->last_scanned_media, sizeof(hub->last_scanned_media), ev->name);
                return 1;
            }
        }
        hub->inotify_off = 0;
        hub->inotify_len = 0;
        ssize_t n = read(hub->inotify_fd, hub->inotify_buf, sizeof(hub->inotify_buf));
        if (n <= 0) return 0;
        hub->inotify_len = (size_t)n;
    }
}

static bool split_pipe_fields(char *buf, char **out_fields, size_t max_fields, size_t *out_cnt) {
    size_t cnt = 0;
    char *cur = buf;
    while (cnt < max_fields) {
        out_fields[cnt++] = cur;
        char *p = strchr(cur, '|');
        if (!p) break;
        *p = '\0';
        cur = p + 1;
    }
    *out_cnt = cnt;
    return cnt > 0;
}

int w46_daily_hub_handle_line(w46_daily_hub_t *hub, const char *raw_line,
                              char *out_broadcast, size_t bcast_cap) {
    if (out_broadcast && bcast_cap > 0) out_broadcast[0] = '\0';
    if (!hub || !raw_line) return ANCO_ERR_ARG;

    char line[1024];
    w45_str_copy(line, sizeof(line), raw_line);
    size_t ln = strlen(line);
    while (ln > 0 && (line[ln - 1] == '\n' || line[ln - 1] == '\r')) {
        line[--ln] = '\0';
    }
    if (ln == 0) return ANCO_OK;

    if (strncmp(line, "CLIP_SET:", 9) == 0) {
        const char *txt = line + 9;
        if (strcmp(txt, hub->last_ohos_clip) != 0) {
            w45_str_copy(hub->last_ohos_clip, sizeof(hub->last_ohos_clip), txt);
            hub->clip_ohos_to_android++;
            if (out_broadcast && bcast_cap > 0) {
                snprintf(out_broadcast, bcast_cap, "CLIP_SET:%s\n", txt);
            }
        }
        return ANCO_OK;
    }

    if (strncmp(line, "CLIP_ANDROID:", 13) == 0) {
        const char *txt = line + 13;
        if (strcmp(txt, hub->last_android_clip) != 0 &&
            strcmp(txt, hub->last_ohos_clip) != 0) {
            w45_str_copy(hub->last_android_clip, sizeof(hub->last_android_clip), txt);
            hub->clip_android_to_ohos++;
            if (out_broadcast && bcast_cap > 0) {
                snprintf(out_broadcast, bcast_cap, "CLIP_ANDROID:%s\n", txt);
            }
        }
        return ANCO_OK;
    }

    /* Structured NOTIFY_V2:<slot>|<key>|<pkg>|<title>|<text>|<icon_rel> */
    if (strncmp(line, "NOTIFY_V2:", 10) == 0) {
        char copy[960];
        w45_str_copy(copy, sizeof(copy), line + 10);
        char *f[6] = {0};
        size_t nf = 0;
        (void)split_pipe_fields(copy, f, 6, &nf);
        if (nf < 5 || !is_safe_pkg_token(f[2])) return ANCO_ERR_ARG;
        uint32_t slot = (uint32_t)(strtoul(f[0], NULL, 10) % ANCO_MAX_NOTIF_SLOTS);
        anco_notif_entry_t *ne = &hub->notifs[slot];
        memset(ne, 0, sizeof(*ne));
        ne->active = true;
        ne->slot_id = slot;
        w45_str_copy(ne->key_hash, sizeof(ne->key_hash), f[1]);
        w45_str_copy(ne->pkg, sizeof(ne->pkg), f[2]);
        w45_str_copy(ne->title, sizeof(ne->title), f[3]);
        w45_str_copy(ne->text, sizeof(ne->text), f[4]);
        if (nf >= 6 && f[5] && is_safe_flat_filename(f[5])) {
            w45_str_copy(ne->icon_rel, sizeof(ne->icon_rel), f[5]);
        }
        ne->posted_mono_ms = w45_mono_ms();
        hub->notif_posted_v2++;
        if (out_broadcast && bcast_cap > 0) {
            snprintf(out_broadcast, bcast_cap, "%s\n", line);
        }
        return ANCO_OK;
    }

    /* Read/dismiss synchronization: NOTIFY_CANCEL:<key> */
    if (strncmp(line, "NOTIFY_CANCEL:", 14) == 0) {
        const char *key = line + 14;
        if (!key[0]) return ANCO_ERR_ARG;
        for (size_t i = 0; i < ANCO_MAX_NOTIF_SLOTS; ++i) {
            if (hub->notifs[i].active && strcmp(hub->notifs[i].key_hash, key) == 0) {
                hub->notifs[i].active = false;
            }
        }
        hub->notif_canceled++;
        if (out_broadcast && bcast_cap > 0) {
            snprintf(out_broadcast, bcast_cap, "NOTIFY_CANCEL:%s\n", key);
        }
        return ANCO_OK;
    }

    /* Banner click -> <5ms Freezer thaw -> PendingIntent jump into chat/session window */
    if (strncmp(line, "NOTIFY_CLICK:", 13) == 0) {
        uint64_t t0 = w45_mono_us();
        (void)w46_freezer_mtalk_push_thaw(hub->sysroot, W48_NOTIF_CLICK_THAW_HOLD_MS, NULL);
        hub->last_click_thaw_us = w45_mono_us() - t0;
        hub->notif_clicks_dispatched++;
        if (out_broadcast && bcast_cap > 0) {
            snprintf(out_broadcast, bcast_cap, "%s\n", line);
        }
        return ANCO_OK;
    }

    /* OHOS -> Android Zero-Copy Share Sheet: SHARE_IN:<host_src_path>|<mime>|<text> */
    if (strncmp(line, "SHARE_IN:", 9) == 0) {
        char copy[960];
        w45_str_copy(copy, sizeof(copy), line + 9);
        char *f[3] = {0};
        size_t nf = 0;
        (void)split_pipe_fields(copy, f, 3, &nf);
        const char *src_p = (nf >= 1) ? f[0] : "";
        const char *mime = (nf >= 2 && f[1][0]) ? f[1] : "text/plain";
        const char *txt = (nf >= 3) ? f[2] : "";
        (void)w46_freezer_mtalk_push_thaw(hub->sysroot, W46_MTALK_THAW_HOLD_MS, NULL);

        if (src_p[0] == '/') {
            char staged_rel[192] = {0};
            bool hlinked = false;
            int src = w48_share_stage_file_zerocopy(hub, src_p, NULL, staged_rel, sizeof(staged_rel), &hlinked);
            if (src != ANCO_OK) return src;
            hub->share_in_staged++;
            if (out_broadcast && bcast_cap > 0) {
                snprintf(out_broadcast, bcast_cap,
                         "SHARE_IN:/sdcard/DijunShared/.share_staging/%s|%s|%s\n",
                         staged_rel, mime, txt);
            }
            return ANCO_OK;
        } else if (txt[0] != '\0') {
            hub->share_in_staged++;
            if (out_broadcast && bcast_cap > 0) {
                snprintf(out_broadcast, bcast_cap, "SHARE_IN:|%s|%s\n", mime, txt);
            }
            return ANCO_OK;
        }
        return ANCO_ERR_ARG;
    }

    /* Android -> OHOS Reverse Zero-Copy Share Sheet: SHARE_OUT:<rel_name>|<mime>|<text> */
    if (strncmp(line, "SHARE_OUT:", 10) == 0) {
        char copy[960];
        w45_str_copy(copy, sizeof(copy), line + 10);
        char *f[3] = {0};
        size_t nf = 0;
        (void)split_pipe_fields(copy, f, 3, &nf);
        const char *rel = (nf >= 1) ? f[0] : "";
        const char *mime = (nf >= 2 && f[1][0]) ? f[1] : "text/plain";
        const char *txt = (nf >= 3) ? f[2] : "";
        if (rel[0] != '\0') {
            if (!is_safe_flat_filename(rel)) return ANCO_ERR_TRAVERSAL;
            char host_staged[W45_PATH_MAX];
            snprintf(host_staged, sizeof(host_staged), "%s/%s", hub->share_staging_dir, rel);
            hub->share_out_relayed++;
            if (out_broadcast && bcast_cap > 0) {
                snprintf(out_broadcast, bcast_cap, "SHARE_OUT:%s|%s|%s\n", host_staged, mime, txt);
            }
            return ANCO_OK;
        } else if (txt[0] != '\0') {
            hub->share_out_relayed++;
            if (out_broadcast && bcast_cap > 0) {
                snprintf(out_broadcast, bcast_cap, "SHARE_OUT:|%s|%s\n", mime, txt);
            }
            return ANCO_OK;
        }
        return ANCO_ERR_ARG;
    }

    /* Ring-0 Call Preemption Relay (also yields Hald8Color Route-B ISP immediately on incoming call!) */
    if (strncmp(line, "CALL_PREEMPT:", 13) == 0) {
        if (line[13] == '1' && hub->route_b_owned) {
            (void)w48_cam_arbiter_release_route_b(hub, 1u);
        }
        if (out_broadcast && bcast_cap > 0) {
            snprintf(out_broadcast, bcast_cap, "%s\n", line);
        }
        return ANCO_OK;
    }

    /* Hald8Color Route-B Lifecycle Commands from DijunAncoImeService / Viewport */
    if (strncmp(line, "ROUTE_B:ACQUIRE:", 16) == 0) {
        const char *rest = line + 16;
        char pkg[128] = {0};
        uint32_t sid = 0u;
        const char *col = strchr(rest, ':');
        if (col) {
            size_t pl = (size_t)(col - rest);
            if (pl < sizeof(pkg)) memcpy(pkg, rest, pl);
            sid = (uint32_t)strtoul(col + 1, NULL, 10);
        } else {
            w45_str_copy(pkg, sizeof(pkg), rest);
        }
        int arc = w48_cam_arbiter_acquire_route_b(hub, pkg, sid);
        if (arc == ANCO_OK && out_broadcast && bcast_cap > 0) {
            snprintf(out_broadcast, bcast_cap, "ROUTE_B:GRANTED:%llu\n",
                     (unsigned long long)hub->active_route_b_session);
        }
        return arc;
    }

    if (strncmp(line, "ROUTE_B:RELEASE", 15) == 0) {
        uint32_t reason = 0u;
        if (line[15] == ':') reason = (uint32_t)strtoul(line + 16, NULL, 10);
        int rrc = w48_cam_arbiter_release_route_b(hub, reason);
        if (out_broadcast && bcast_cap > 0) {
            snprintf(out_broadcast, bcast_cap, "ROUTE_B:RELEASED\n");
        }
        return rrc;
    }

    if (strncmp(line, "LAUNCH:", 7) == 0) {
        (void)w46_freezer_mtalk_push_thaw(hub->sysroot, W46_MTALK_THAW_HOLD_MS, NULL);
        hub->app_launches_forwarded++;
        /* Auto-negotiate Route-B when launching stock Hald8Color Camera (com.android.camera) */
        if (strncmp(line + 7, "com.android.camera/", 19) == 0 ||
            strcmp(line + 7, "com.android.camera") == 0) {
            (void)w48_cam_arbiter_acquire_route_b(hub, ANCO_HALD8_COLOR_WHITESPACE_PKG, 0u);
        } else if (hub->route_b_owned) {
            (void)w48_cam_arbiter_release_route_b(hub, 0u);
        }
        if (out_broadcast && bcast_cap > 0) {
            snprintf(out_broadcast, bcast_cap, "%s\n", line);
        }
        return ANCO_OK;
    }

    if (strncmp(line, "PKG_ADDED:", 10) == 0) {
        const char *rest = line + 10;
        const char *colon = strchr(rest, ':');
        if (!colon || colon == rest) return ANCO_ERR_ARG;
        char pkg[192] = {0};
        size_t plen = (size_t)(colon - rest);
        if (plen >= sizeof(pkg)) return ANCO_ERR_ARG;
        memcpy(pkg, rest, plen);
        pkg[plen] = '\0';
        const char *cont_apk = colon + 1;
        if (!is_safe_pkg_token(pkg) || !cont_apk[0] || strstr(cont_apk, "..") != NULL) {
            return ANCO_ERR_ARG;
        }

        char host_apk[W45_PATH_MAX] = {0};
        if (strncmp(cont_apk, "/data/", 6) == 0) {
            char cont_data[W45_PATH_MAX];
            (void)w45_join_root(cont_data, sizeof(cont_data), hub->sysroot, W45_CONTAINER_DATA_DIR);
            snprintf(host_apk, sizeof(host_apk), "%s/%s", cont_data, cont_apk + 6);
        } else if (strcmp(hub->sysroot, "/") != 0 &&
                   strncmp(cont_apk, hub->sysroot, strlen(hub->sysroot)) == 0) {
            w45_str_copy(host_apk, sizeof(host_apk), cont_apk);
        } else {
            return ANCO_ERR_REDLINE_PATH;
        }

        char stage_rel[320], stage_dir[W45_PATH_MAX];
        snprintf(stage_rel, sizeof(stage_rel), "/data/virt_service/apk_stage_%s", pkg);
        (void)w45_join_root(stage_dir, sizeof(stage_dir), hub->sysroot, stage_rel);
        (void)w45_mkdir_p(stage_dir, 0755);

        char *argv_sync[14];
        int ac = 0;
        argv_sync[ac++] = hub->installer_bin;
        argv_sync[ac++] = "--apk";
        argv_sync[ac++] = host_apk;
        argv_sync[ac++] = "--stage-dir";
        argv_sync[ac++] = stage_dir;
        argv_sync[ac++] = "--json";
        argv_sync[ac++] = "--sync-only";
        argv_sync[ac++] = "--sysroot";
        argv_sync[ac++] = hub->sysroot;
        if (hub->sqlite3_bin[0]) {
            argv_sync[ac++] = "--sqlite3-bin";
            argv_sync[ac++] = hub->sqlite3_bin;
        }
        argv_sync[ac] = NULL;

        if (run_installer_child(hub->installer_bin, argv_sync) == ANCO_OK) {
            hub->pkg_sync_added++;
            w45_str_copy(hub->last_synced_pkg, sizeof(hub->last_synced_pkg), pkg);
            if (out_broadcast && bcast_cap > 0) {
                snprintf(out_broadcast, bcast_cap, "SYNCED_PKG:%s\n", pkg);
            }
            return ANCO_OK;
        }
        return ANCO_ERR_IO;
    }

    if (strncmp(line, "PKG_REMOVED:", 12) == 0) {
        const char *pkg = line + 12;
        if (!is_safe_pkg_token(pkg)) return ANCO_ERR_ARG;
        char *argv_rm[10];
        int ac = 0;
        argv_rm[ac++] = hub->installer_bin;
        argv_rm[ac++] = "--live-uninstall";
        argv_rm[ac++] = (char *)pkg;
        argv_rm[ac++] = "--sysroot";
        argv_rm[ac++] = hub->sysroot;
        if (hub->sqlite3_bin[0]) {
            argv_rm[ac++] = "--sqlite3-bin";
            argv_rm[ac++] = hub->sqlite3_bin;
        }
        argv_rm[ac] = NULL;

        if (run_installer_child(hub->installer_bin, argv_rm) == ANCO_OK) {
            hub->pkg_sync_removed++;
            return ANCO_OK;
        }
        return ANCO_ERR_IO;
    }

    if (out_broadcast && bcast_cap > 0) {
        snprintf(out_broadcast, bcast_cap, "%s\n", line);
    }
    return ANCO_OK;
}

#endif /* !__ANDROID__ */
