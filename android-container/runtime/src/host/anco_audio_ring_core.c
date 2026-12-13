/* SPDX-License-Identifier: Apache-2.0
 * anco_audio_ring_core.c - Full-Duplex Lock-Free SPSC 48kHz Stereo PCM memfd Ring
 * (Playback + On-Demand Mic Capture + <10ms Ring-0 Call Preemption) & SCM_RIGHTS
 * control transport shared by container HAL and host OHAudio bridge.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int w45_audio_shm_init(w45_audio_shm_ring_t *ring) {
    if (!ring) return ANCO_ERR_ARG;
    memset(ring, 0, sizeof(*ring));
    ring->magic = W45_AUDIO_MAGIC;
    ring->sample_rate = W45_AUDIO_SAMPLE_RATE;
    ring->channels = W45_AUDIO_CHANNELS;
    ring->period_frames = W45_AUDIO_PERIOD_FRAMES;
    ring->ring_frames = W45_AUDIO_RING_FRAMES;
    ring->active = 1u;
    atomic_init(&ring->write_frames, 0ull);
    atomic_init(&ring->read_frames, 0ull);
    atomic_init(&ring->underruns, 0ull);
    atomic_init(&ring->overruns, 0ull);
    atomic_init(&ring->mic_capture_active, 0u);
    atomic_init(&ring->call_preempt_active, 0u);
    atomic_init(&ring->call_preempt_seq, 0ull);
    atomic_init(&ring->last_preempt_ts_ns, 0ull);
    atomic_init(&ring->cap_write_frames, 0ull);
    atomic_init(&ring->cap_read_frames, 0ull);
    atomic_init(&ring->cap_underruns, 0ull);
    atomic_init(&ring->cap_overruns, 0ull);
    return ANCO_OK;
}

void w48_audio_set_call_preempt(w45_audio_shm_ring_t *ring, bool preempt_on) {
    if (!ring || ring->magic != W45_AUDIO_MAGIC) return;
    atomic_store_explicit(&ring->last_preempt_ts_ns, w48_mono_ns(), memory_order_relaxed);
    if (preempt_on) {
        atomic_store_explicit(&ring->mic_capture_active, 0u, memory_order_release);
    }
    atomic_store_explicit(&ring->call_preempt_active, preempt_on ? 1u : 0u, memory_order_release);
    atomic_fetch_add_explicit(&ring->call_preempt_seq, 1ull, memory_order_acq_rel);
}

bool w48_audio_is_call_preempted(const w45_audio_shm_ring_t *ring) {
    if (!ring || ring->magic != W45_AUDIO_MAGIC) return false;
    return atomic_load_explicit(&ring->call_preempt_active, memory_order_acquire) != 0u;
}

size_t w45_audio_ring_write_frames(w45_audio_shm_ring_t *ring, const int16_t *pcm, size_t frames) {
    if (!ring || ring->magic != W45_AUDIO_MAGIC || !pcm || frames == 0) return 0;
    if (atomic_load_explicit(&ring->call_preempt_active, memory_order_acquire) != 0u) {
        /* Drop container media samples immediately during Ring-0 cellular call preemption */
        return frames;
    }
    uint64_t wr = atomic_load_explicit(&ring->write_frames, memory_order_relaxed);
    uint64_t rd = atomic_load_explicit(&ring->read_frames, memory_order_acquire);
    uint64_t used = (wr >= rd) ? (wr - rd) : 0ull;
    if (used >= W45_AUDIO_RING_FRAMES) {
        atomic_fetch_add_explicit(&ring->overruns, 1ull, memory_order_relaxed);
        return 0;
    }
    size_t avail = (size_t)(W45_AUDIO_RING_FRAMES - used);
    size_t to_write = (frames < avail) ? frames : avail;
    const uint8_t *src = (const uint8_t *)pcm;
    size_t pos = (size_t)(wr % W45_AUDIO_RING_FRAMES);
    size_t first = W45_AUDIO_RING_FRAMES - pos;
    if (first > to_write) first = to_write;

    memcpy(ring->pcm_data + pos * W45_AUDIO_BYTES_PER_FRAME,
           src, first * W45_AUDIO_BYTES_PER_FRAME);
    if (to_write > first) {
        memcpy(ring->pcm_data,
               src + first * W45_AUDIO_BYTES_PER_FRAME,
               (to_write - first) * W45_AUDIO_BYTES_PER_FRAME);
    }
    atomic_store_explicit(&ring->write_frames, wr + to_write, memory_order_release);
    return to_write;
}

size_t w45_audio_ring_read_frames(w45_audio_shm_ring_t *ring, int16_t *out_pcm, size_t max_frames) {
    if (!ring || ring->magic != W45_AUDIO_MAGIC || !out_pcm || max_frames == 0) return 0;
    uint64_t rd = atomic_load_explicit(&ring->read_frames, memory_order_relaxed);
    uint64_t wr = atomic_load_explicit(&ring->write_frames, memory_order_acquire);
    if (atomic_load_explicit(&ring->call_preempt_active, memory_order_acquire) != 0u) {
        /* Hard silence & drain any residual pre-call buffer so 0 samples leak into call audio */
        if (wr > rd) {
            atomic_store_explicit(&ring->read_frames, wr, memory_order_release);
        }
        memset(out_pcm, 0, max_frames * W45_AUDIO_BYTES_PER_FRAME);
        return 0;
    }
    if (wr <= rd) {
        atomic_fetch_add_explicit(&ring->underruns, 1ull, memory_order_relaxed);
        return 0;
    }
    size_t avail = (size_t)(wr - rd);
    if (avail > W45_AUDIO_RING_FRAMES) {
        rd = wr - W45_AUDIO_RING_FRAMES;
        avail = W45_AUDIO_RING_FRAMES;
    }
    size_t to_read = (max_frames < avail) ? max_frames : avail;
    uint8_t *dst = (uint8_t *)out_pcm;
    size_t pos = (size_t)(rd % W45_AUDIO_RING_FRAMES);
    size_t first = W45_AUDIO_RING_FRAMES - pos;
    if (first > to_read) first = to_read;

    memcpy(dst, ring->pcm_data + pos * W45_AUDIO_BYTES_PER_FRAME,
           first * W45_AUDIO_BYTES_PER_FRAME);
    if (to_read > first) {
        memcpy(dst + first * W45_AUDIO_BYTES_PER_FRAME,
               ring->pcm_data,
               (to_read - first) * W45_AUDIO_BYTES_PER_FRAME);
    }
    atomic_store_explicit(&ring->read_frames, rd + to_read, memory_order_release);
    return to_read;
}

size_t w48_audio_cap_write_frames(w45_audio_shm_ring_t *ring, const int16_t *pcm, size_t frames) {
    if (!ring || ring->magic != W45_AUDIO_MAGIC || !pcm || frames == 0) return 0;
    if (atomic_load_explicit(&ring->call_preempt_active, memory_order_acquire) != 0u ||
        atomic_load_explicit(&ring->mic_capture_active, memory_order_acquire) == 0u) {
        return 0;
    }
    uint64_t wr = atomic_load_explicit(&ring->cap_write_frames, memory_order_relaxed);
    uint64_t rd = atomic_load_explicit(&ring->cap_read_frames, memory_order_acquire);
    uint64_t used = (wr >= rd) ? (wr - rd) : 0ull;
    if (used >= W45_AUDIO_RING_FRAMES) {
        atomic_fetch_add_explicit(&ring->cap_overruns, 1ull, memory_order_relaxed);
        return 0;
    }
    size_t avail = (size_t)(W45_AUDIO_RING_FRAMES - used);
    size_t to_write = (frames < avail) ? frames : avail;
    const uint8_t *src = (const uint8_t *)pcm;
    size_t pos = (size_t)(wr % W45_AUDIO_RING_FRAMES);
    size_t first = W45_AUDIO_RING_FRAMES - pos;
    if (first > to_write) first = to_write;

    memcpy(ring->cap_pcm_data + pos * W45_AUDIO_BYTES_PER_FRAME,
           src, first * W45_AUDIO_BYTES_PER_FRAME);
    if (to_write > first) {
        memcpy(ring->cap_pcm_data,
               src + first * W45_AUDIO_BYTES_PER_FRAME,
               (to_write - first) * W45_AUDIO_BYTES_PER_FRAME);
    }
    atomic_store_explicit(&ring->cap_write_frames, wr + to_write, memory_order_release);
    return to_write;
}

size_t w48_audio_cap_read_frames(w45_audio_shm_ring_t *ring, int16_t *out_pcm, size_t max_frames) {
    if (!ring || ring->magic != W45_AUDIO_MAGIC || !out_pcm || max_frames == 0) return 0;
    if (atomic_load_explicit(&ring->call_preempt_active, memory_order_acquire) != 0u) {
        memset(out_pcm, 0, max_frames * W45_AUDIO_BYTES_PER_FRAME);
        return 0;
    }
    uint64_t rd = atomic_load_explicit(&ring->cap_read_frames, memory_order_relaxed);
    uint64_t wr = atomic_load_explicit(&ring->cap_write_frames, memory_order_acquire);
    if (wr <= rd) {
        atomic_fetch_add_explicit(&ring->cap_underruns, 1ull, memory_order_relaxed);
        return 0;
    }
    size_t avail = (size_t)(wr - rd);
    if (avail > W45_AUDIO_RING_FRAMES) {
        rd = wr - W45_AUDIO_RING_FRAMES;
        avail = W45_AUDIO_RING_FRAMES;
    }
    size_t to_read = (max_frames < avail) ? max_frames : avail;
    uint8_t *dst = (uint8_t *)out_pcm;
    size_t pos = (size_t)(rd % W45_AUDIO_RING_FRAMES);
    size_t first = W45_AUDIO_RING_FRAMES - pos;
    if (first > to_read) first = to_read;

    memcpy(dst, ring->cap_pcm_data + pos * W45_AUDIO_BYTES_PER_FRAME,
           first * W45_AUDIO_BYTES_PER_FRAME);
    if (to_read > first) {
        memcpy(dst + first * W45_AUDIO_BYTES_PER_FRAME,
               ring->cap_pcm_data,
               (to_read - first) * W45_AUDIO_BYTES_PER_FRAME);
    }
    atomic_store_explicit(&ring->cap_read_frames, rd + to_read, memory_order_release);
    return to_read;
}

int w45_audio_send_ctrl(int sock_fd, const w45_audio_wire_msg_t *msg, int mem_fd, int evt_fd) {
    if (sock_fd < 0 || !msg) return ANCO_ERR_ARG;
    w45_audio_wire_msg_t wire = *msg;
    struct iovec iov = { .iov_base = &wire, .iov_len = sizeof(wire) };
    struct msghdr mhdr;
    memset(&mhdr, 0, sizeof(mhdr));
    mhdr.msg_iov = &iov;
    mhdr.msg_iovlen = 1;

    int fds[2];
    int fd_cnt = 0;
    if (mem_fd >= 0) fds[fd_cnt++] = mem_fd;
    if (evt_fd >= 0) fds[fd_cnt++] = evt_fd;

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

    ssize_t s = sendmsg(sock_fd, &mhdr, MSG_NOSIGNAL);
    if (s != (ssize_t)sizeof(wire)) return (s < 0) ? -errno : ANCO_ERR_IO;
    return ANCO_OK;
}

int w45_audio_recv_ctrl(int sock_fd, w45_audio_wire_msg_t *out_msg, int *out_mem_fd, int *out_evt_fd) {
    if (out_mem_fd) *out_mem_fd = -1;
    if (out_evt_fd) *out_evt_fd = -1;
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

    int recv_fds[2] = {-1, -1};
    size_t got = 0;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mhdr); cm != NULL; cm = CMSG_NXTHDR(&mhdr, cm)) {
#pragma clang diagnostic pop
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            size_t n_fds = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            int tmp[4] = {-1, -1, -1, -1};
            if (n_fds > 4) n_fds = 4;
            memcpy(tmp, CMSG_DATA(cm), n_fds * sizeof(int));
            for (size_t k = 0; k < n_fds; ++k) {
                if (got < 2) recv_fds[got++] = tmp[k];
                else if (tmp[k] >= 0) close(tmp[k]);
            }
        }
    }
    if (got >= 1) {
        if (out_mem_fd) *out_mem_fd = recv_fds[0];
        else close(recv_fds[0]);
    }
    if (got >= 2) {
        if (out_evt_fd) *out_evt_fd = recv_fds[1];
        else close(recv_fds[1]);
    }
    return ANCO_OK;
}
