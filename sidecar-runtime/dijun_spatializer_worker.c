/* SPDX-License-Identifier: Apache-2.0
 * dijun_spatializer_worker.c - Dedicated Isolated Bionic Sidecar Worker Process
 * (/vendor/bin/dijun_spatializer_worker) for SpatialDap BT Spatializer + Dynamic Head-Tracking.
 *
 * Architecture Invariants:
 *   1. Loads ONLY libswspatializeraidl.so (NEVER libswdapaidl.so -> zero 1,452-symbol clash).
 *   2. Verifies ro.product.brand=Xiaomi legitimate device compatibility before activating DSP.
 *   3. Holds persistent cross-process mutex connection to dijun_sidecar_bridge (audio.v1):
 *        - Spatializer ON  -> sets dax3_spatial_bypass=1 (prevents double virtualization).
 *        - Spatializer OFF or worker exit/crash -> audio.v1 SessionReaper clears dax3_spatial_bypass=0.
 *   4. Supports SBC / AAC / LDAC / LHDC V5 codec PCM pipelines without conflict.
 *
 * Strict hygiene: ZERO abort(), assert(), exit(), fchmod().
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "xr_spatializer_engine.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define SPAT_WORKER_MAX_CLIENTS   16u
#define SPAT_WORKER_MAX_MSG_BYTES (sizeof(struct dijun_spat_ipc_hdr) + \
                                   sizeof(struct dijun_spat_pcm_req_hdr) + \
                                   (DIJUN_SPAT_MAX_PCM_FRAMES * XR_SPAT_MAX_CHANNELS * sizeof(int16_t)))

struct dijun_spat_worker {
    struct xr_spat_ctx eng;
    int                listen_fd;
    int                audio_mutex_fd;
    uint32_t           audio_req_seq;
    bool               dax3_mutex_held;
    char               sock_path[256];
    char               audio_sock_path[256];
    int                clients[SPAT_WORKER_MAX_CLIENTS];
    volatile int       stop_flag;
    uint8_t            rx_buf[SPAT_WORKER_MAX_MSG_BYTES];
    uint8_t            tx_buf[SPAT_WORKER_MAX_MSG_BYTES];
};

static int spat_connect_audio_mutex(struct dijun_spat_worker *w)
{
    if (!w || w->audio_sock_path[0] == '\0') return -ENOENT;
    if (w->audio_mutex_fd >= 0) return 0;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(w->audio_sock_path) >= sizeof(addr.sun_path)) return -ENAMETOOLONG;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", w->audio_sock_path);

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct timeval tv = { .tv_sec = 0, .tv_usec = 300000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    w->audio_mutex_fd = fd;
    return 0;
}

static int spat_sync_dax3_mutex(struct dijun_spat_worker *w,
                                bool bypass_dax3,
                                bool ht_active,
                                uint32_t bt_codec)
{
    if (!w || w->audio_sock_path[0] == '\0') {
        w->dax3_mutex_held = bypass_dax3;
        return 0;
    }
    int crc = spat_connect_audio_mutex(w);
    if (crc != 0) {
        w->dax3_mutex_held = false;
        return crc;
    }

    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = DIJUN_SC_MAGIC;
    hdr.version     = DIJUN_SC_VERSION;
    hdr.subsys      = DIJUN_SUBSYS_AUDIO;
    hdr.msg_type    = DIJUN_MSG_REQ;
    hdr.opcode      = DIJUN_AUDIO_OP_SET_SPATIAL_MUTEX;
    hdr.req_id      = ++w->audio_req_seq;
    hdr.payload_len = sizeof(struct dijun_audio_spatial_mutex_cfg);

    struct dijun_audio_spatial_mutex_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.dax3_spatial_bypass  = bypass_dax3 ? 1u : 0u;
    cfg.spatial_active       = bypass_dax3 ? 1u : 0u;
    cfg.head_tracking_active = (bypass_dax3 && ht_active) ? 1u : 0u;
    cfg.bt_codec_type        = bt_codec;
    cfg.owner_pid            = (uint32_t)getpid();
    cfg.flags                = bypass_dax3 ? 0u : 1u;

    uint8_t sbuf[sizeof(hdr) + sizeof(cfg)];
    memcpy(sbuf, &hdr, sizeof(hdr));
    memcpy(sbuf + sizeof(hdr), &cfg, sizeof(cfg));

    ssize_t sn = send(w->audio_mutex_fd, sbuf, sizeof(sbuf), MSG_NOSIGNAL);
    if (sn != (ssize_t)sizeof(sbuf)) {
        close(w->audio_mutex_fd);
        w->audio_mutex_fd = -1;
        w->dax3_mutex_held = false;
        return -EIO;
    }

    uint8_t rbuf[sizeof(hdr) + sizeof(cfg)];
    ssize_t rn = recv(w->audio_mutex_fd, rbuf, sizeof(rbuf), 0);
    if (rn < (ssize_t)sizeof(hdr)) {
        close(w->audio_mutex_fd);
        w->audio_mutex_fd = -1;
        w->dax3_mutex_held = false;
        return -ECONNRESET;
    }
    struct dijun_sc_hdr rhdr;
    memcpy(&rhdr, rbuf, sizeof(rhdr));
    if (rhdr.magic != DIJUN_SC_MAGIC || rhdr.status != 0) {
        if (!bypass_dax3 && w->audio_mutex_fd >= 0) {
            close(w->audio_mutex_fd);
            w->audio_mutex_fd = -1;
        }
        w->dax3_mutex_held = false;
        return rhdr.status ? rhdr.status : -EPROTO;
    }
    if ((size_t)rn < sizeof(hdr) + sizeof(cfg) || rhdr.payload_len != sizeof(cfg)) {
        /* Fail-Closed (R4P10-r2 W6 P1-03): reject truncated/malformed mutex reply */
        close(w->audio_mutex_fd);
        w->audio_mutex_fd = -1;
        w->dax3_mutex_held = false;
        return -EPROTO;
    }
    struct dijun_audio_spatial_mutex_cfg rcfg;
    memcpy(&rcfg, rbuf + sizeof(hdr), sizeof(rcfg));
    w->dax3_mutex_held = (rcfg.dax3_spatial_bypass != 0u);
    if (bypass_dax3 && !w->dax3_mutex_held) {
        return -EBUSY;
    }
    if (!bypass_dax3 && w->dax3_mutex_held) {
        /* Fail-Closed (R4P10-r3 P1-1): peer refused to clear spatial audio effect bypass -> drop link
         * so bridge SessionReaper can also reclaim on EOF, and propagate -EBUSY! */
        if (w->audio_mutex_fd >= 0) {
            close(w->audio_mutex_fd);
            w->audio_mutex_fd = -1;
        }
        return -EBUSY;
    }
    return 0;
}

struct dijun_spat_worker *dijun_spat_worker_alloc(void)
{
    return (struct dijun_spat_worker *)calloc(1u, sizeof(struct dijun_spat_worker));
}

void dijun_spat_worker_free(struct dijun_spat_worker *w)
{
    free(w);
}

void dijun_spat_worker_request_stop(struct dijun_spat_worker *w)
{
    if (w) __atomic_store_n(&w->stop_flag, 1, __ATOMIC_RELEASE);
}

void dijun_spat_worker_drop_audio_link_for_test(struct dijun_spat_worker *w)
{
    if (w && w->audio_mutex_fd >= 0) {
        close(w->audio_mutex_fd);
        w->audio_mutex_fd = -1;
        w->dax3_mutex_held = false;
    }
}

int dijun_spat_worker_init(struct dijun_spat_worker *w,
                           const char *sock_path,
                           const char *audio_sock_path,
                           const char *lib_path_override,
                           const char *xml_path_override)
{
    if (!w || !sock_path || sock_path[0] == '\0') return -EINVAL;
    memset(w, 0, sizeof(*w));
    w->listen_fd = -1;
    w->audio_mutex_fd = -1;
    for (size_t i = 0u; i < SPAT_WORKER_MAX_CLIENTS; i++) {
        w->clients[i] = -1;
    }
    snprintf(w->sock_path, sizeof(w->sock_path), "%s", sock_path);
    if (audio_sock_path && audio_sock_path[0] != '\0') {
        snprintf(w->audio_sock_path, sizeof(w->audio_sock_path), "%s", audio_sock_path);
    }

    (void)xr_spat_init(&w->eng, lib_path_override, xml_path_override);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        xr_spat_deinit(&w->eng);
        return -ENAMETOOLONG;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        int e = -errno;
        xr_spat_deinit(&w->eng);
        return e;
    }
    (void)unlink(sock_path);
    if (bind(lfd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(lfd);
        xr_spat_deinit(&w->eng);
        return e;
    }
    (void)chmod(sock_path, 0660);
    if (listen(lfd, 8) != 0) {
        int e = -errno;
        close(lfd);
        (void)unlink(sock_path);
        xr_spat_deinit(&w->eng);
        return e;
    }
    w->listen_fd = lfd;
    return 0;
}

void dijun_spat_worker_deinit(struct dijun_spat_worker *w)
{
    if (!w) return;
    if (w->dax3_mutex_held) {
        (void)spat_sync_dax3_mutex(w, false, false, DIJUN_BT_CODEC_UNKNOWN);
    }
    for (size_t i = 0u; i < SPAT_WORKER_MAX_CLIENTS; i++) {
        if (w->clients[i] >= 0) {
            close(w->clients[i]);
            w->clients[i] = -1;
        }
    }
    if (w->audio_mutex_fd >= 0) {
        close(w->audio_mutex_fd);
        w->audio_mutex_fd = -1;
    }
    if (w->listen_fd >= 0) {
        close(w->listen_fd);
        w->listen_fd = -1;
    }
    if (w->sock_path[0] != '\0') {
        (void)unlink(w->sock_path);
    }
    xr_spat_deinit(&w->eng);
}

static void spat_handle_client_msg(struct dijun_spat_worker *w, int cfd)
{
    ssize_t n = recv(cfd, w->rx_buf, sizeof(w->rx_buf), 0);
    if (n <= 0) {
        return;
    }
    if ((size_t)n < sizeof(struct dijun_spat_ipc_hdr)) return;

    struct dijun_spat_ipc_hdr req, resp;
    memcpy(&req, w->rx_buf, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    resp.magic   = DIJUN_SPAT_IPC_MAGIC;
    resp.version = DIJUN_SPAT_IPC_VERSION;
    resp.opcode  = req.opcode;
    resp.req_id  = req.req_id;

    if (req.magic != DIJUN_SPAT_IPC_MAGIC || req.version != DIJUN_SPAT_IPC_VERSION ||
        sizeof(req) + req.payload_len > (size_t)n) {
        resp.status = -EPROTO;
        (void)send(cfd, &resp, sizeof(resp), MSG_NOSIGNAL);
        return;
    }

    const uint8_t *rpay = w->rx_buf + sizeof(req);
    uint8_t *tpay = w->tx_buf + sizeof(resp);
    int rc = 0;
    uint32_t out_len = 0u;

    switch (req.opcode) {
    case DIJUN_SPAT_OP_PING:
    case DIJUN_SPAT_OP_GET_STATE: {
        struct dijun_spat_state_resp st;
        xr_spat_get_state(&w->eng, &st);
        st.dax3_mutex_held = w->dax3_mutex_held ? 1u : 0u;
        memcpy(tpay, &st, sizeof(st));
        out_len = sizeof(st);
        break;
    }
    case DIJUN_SPAT_OP_CONFIGURE: {
        if (req.payload_len != sizeof(struct dijun_spat_cfg_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_spat_cfg_req creq;
        memcpy(&creq, rpay, sizeof(creq));
        rc = xr_spat_configure(&w->eng, creq.sample_rate_hz, creq.input_channels,
                               creq.bt_codec_type, creq.enable_spatial != 0u,
                               creq.enable_head_track != 0u);
        struct dijun_spat_state_resp st;
        xr_spat_get_state(&w->eng, &st);
        /* Fail-Closed (W6 P1-03): NEVER acquire or retain spatial audio effect bypass unless brand is verified
         * AND real libswspatializeraidl engine is active (never in PASSTHROUGH_FALLBACK/init error). */
        bool engine_ready = (rc == 0) &&
                            (st.brand_verified != 0u) &&
                            (st.active != 0u) &&
                            (st.engine_state == XR_SPAT_STATE_LIBSWSPATIALIZERAIDL);
        bool want_bypass = (creq.enable_spatial != 0u) && engine_ready;
        if (want_bypass || w->dax3_mutex_held || creq.enable_spatial == 0u) {
            int mrc = spat_sync_dax3_mutex(w, want_bypass,
                                           want_bypass && (creq.enable_head_track != 0u),
                                           want_bypass ? creq.bt_codec_type : DIJUN_BT_CODEC_UNKNOWN);
            if (mrc != 0) {
                /* Fail-Closed (R4P10-r3 P1-1): NEVER leave spatializer active on spatial audio effect mutex
                 * acquire OR release failure; keep safe disabled state and return error! */
                (void)xr_spat_configure(&w->eng, creq.sample_rate_hz, creq.input_channels,
                                        creq.bt_codec_type, false, false);
                xr_spat_get_state(&w->eng, &st);
                if (rc == 0) rc = mrc;
            }
        }
        st.dax3_mutex_held = w->dax3_mutex_held ? 1u : 0u;
        memcpy(tpay, &st, sizeof(st));
        out_len = sizeof(st);
        break;
    }
    case DIJUN_SPAT_OP_SET_HEAD_POSE: {
        if (req.payload_len != sizeof(struct dijun_spat_pose_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_spat_pose_req preq;
        memcpy(&preq, rpay, sizeof(preq));
        if ((preq.flags & 1u) != 0u || preq.valid == 0u) {
            rc = xr_spat_recenter(&w->eng);
        } else {
            rc = xr_spat_set_head_pose(&w->eng, preq.yaw_rad, preq.pitch_rad, preq.roll_rad, true);
        }
        break;
    }
    case DIJUN_SPAT_OP_RECENTER:
        rc = xr_spat_recenter(&w->eng);
        break;
    case DIJUN_SPAT_OP_SET_BYPASS: {
        if (req.payload_len != sizeof(uint32_t)) {
            rc = -EINVAL;
            break;
        }
        uint32_t bypass = 0u;
        memcpy(&bypass, rpay, sizeof(bypass));
        bool enable_sp = (bypass == 0u);
        struct dijun_spat_state_resp pre_st;
        xr_spat_get_state(&w->eng, &pre_st);
        rc = xr_spat_configure(&w->eng, pre_st.sample_rate_hz, pre_st.input_channels,
                               pre_st.bt_codec_type, enable_sp,
                               enable_sp && (pre_st.head_tracking_on != 0u));
        struct dijun_spat_state_resp st;
        xr_spat_get_state(&w->eng, &st);
        bool want_bypass = (rc == 0) && enable_sp &&
                           (st.brand_verified != 0u) &&
                           (st.active != 0u) &&
                           (st.engine_state == XR_SPAT_STATE_LIBSWSPATIALIZERAIDL);
        if (want_bypass || w->dax3_mutex_held || !enable_sp) {
            int mrc = spat_sync_dax3_mutex(w, want_bypass,
                                           want_bypass && (st.head_tracking_on != 0u),
                                           want_bypass ? st.bt_codec_type : DIJUN_BT_CODEC_UNKNOWN);
            if (mrc != 0) {
                /* Fail-Closed (R4P10-r3 P1-1): keep spatializer safely disabled and propagate
                 * explicit negative error whether spatial audio effect mutex acquire OR release failed! */
                (void)xr_spat_configure(&w->eng, pre_st.sample_rate_hz, pre_st.input_channels,
                                        pre_st.bt_codec_type, false, false);
                if (rc == 0) rc = mrc;
            }
        }
        break;
    }
    case DIJUN_SPAT_OP_PROCESS_PCM: {
        if (req.payload_len < sizeof(struct dijun_spat_pcm_req_hdr)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_spat_pcm_req_hdr phdr;
        memcpy(&phdr, rpay, sizeof(phdr));
        if (phdr.frames == 0u || phdr.frames > DIJUN_SPAT_MAX_PCM_FRAMES ||
            (phdr.input_channels != 2u && phdr.input_channels != 6u)) {
            rc = -EINVAL;
            break;
        }
        size_t need_in = (size_t)phdr.frames * phdr.input_channels * sizeof(int16_t);
        if (req.payload_len != sizeof(phdr) + need_in) {
            rc = -EINVAL;
            break;
        }
        struct dijun_spat_pcm_resp_hdr orh;
        memset(&orh, 0, sizeof(orh));
        int16_t *out_pcm = (int16_t *)(tpay + sizeof(orh));
        const int16_t *in_pcm = (const int16_t *)(rpay + sizeof(phdr));
        rc = xr_spat_process_s16(&w->eng, in_pcm, out_pcm, phdr.frames,
                                 phdr.sample_rate_hz, phdr.input_channels);
        if (rc == 0) {
            struct dijun_spat_state_resp st;
            xr_spat_get_state(&w->eng, &st);
            if (w->dax3_mutex_held && st.engine_state != XR_SPAT_STATE_LIBSWSPATIALIZERAIDL) {
                /* Engine degraded to PASSTHROUGH_FALLBACK mid-stream -> release spatial audio effect bypass immediately */
                (void)spat_sync_dax3_mutex(w, false, false, DIJUN_BT_CODEC_UNKNOWN);
            }
            orh.frames          = phdr.frames;
            orh.output_channels = 2u;
            orh.ht_q7_yaw       = st.ht_q7_ypr[0];
            orh.ht_q7_pitch     = st.ht_q7_ypr[1];
            orh.ht_q7_roll      = st.ht_q7_ypr[2];
            orh.engine_state    = st.engine_state;
            memcpy(tpay, &orh, sizeof(orh));
            out_len = (uint32_t)(sizeof(orh) + (size_t)phdr.frames * 2u * sizeof(int16_t));
        }
        break;
    }
    case DIJUN_SPAT_OP_STOP:
        __atomic_store_n(&w->stop_flag, 1, __ATOMIC_RELEASE);
        rc = 0;
        break;
    default:
        rc = -ENOTSUP;
        break;
    }

    resp.status = rc;
    resp.payload_len = out_len;
    memcpy(w->tx_buf, &resp, sizeof(resp));
    (void)send(cfd, w->tx_buf, sizeof(resp) + out_len, MSG_NOSIGNAL);
}

int dijun_spat_worker_step(struct dijun_spat_worker *w, int timeout_ms)
{
    if (!w || w->listen_fd < 0) return -EINVAL;
    struct pollfd pfds[2u + SPAT_WORKER_MAX_CLIENTS];
    nfds_t nfds = 0u;
    pfds[nfds].fd = w->listen_fd;
    pfds[nfds].events = POLLIN;
    pfds[nfds].revents = 0;
    nfds++;

    int audio_pfd_idx = -1;
    if (w->audio_mutex_fd >= 0) {
        audio_pfd_idx = (int)nfds;
        pfds[nfds].fd = w->audio_mutex_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
    }

    nfds_t client_start = nfds;
    size_t idx_map[SPAT_WORKER_MAX_CLIENTS];
    for (size_t i = 0u; i < SPAT_WORKER_MAX_CLIENTS; i++) {
        if (w->clients[i] >= 0) {
            idx_map[nfds - client_start] = i;
            pfds[nfds].fd = w->clients[i];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
    }

    int prc = poll(pfds, nfds, timeout_ms);
    if (prc <= 0) return prc;

    /* R4P10-r2 W6 P1-04: Detect peer audio.v1 disconnect/crash immediately via poll() */
    if (audio_pfd_idx >= 0 &&
        (pfds[audio_pfd_idx].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
        bool peer_dead = ((pfds[audio_pfd_idx].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0);
        if (!peer_dead) {
            char peek_b = 0;
            ssize_t pk = recv(w->audio_mutex_fd, &peek_b, 1u, MSG_PEEK | MSG_DONTWAIT);
            if (pk <= 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                peer_dead = true;
            } else if (pk > 0) {
                uint8_t drain[256];
                (void)recv(w->audio_mutex_fd, drain, sizeof(drain), MSG_DONTWAIT);
            }
        }
        if (peer_dead) {
            close(w->audio_mutex_fd);
            w->audio_mutex_fd = -1;
            w->dax3_mutex_held = false;
            struct dijun_spat_state_resp st;
            xr_spat_get_state(&w->eng, &st);
            if (st.brand_verified != 0u && st.active != 0u &&
                st.engine_state == XR_SPAT_STATE_LIBSWSPATIALIZERAIDL) {
                /* Attempt single immediate re-sync; if audio.v1 stays down, disable spatializer Fail-Closed */
                if (spat_sync_dax3_mutex(w, true, st.head_tracking_on != 0u, st.bt_codec_type) != 0) {
                    (void)xr_spat_configure(&w->eng, st.sample_rate_hz, st.input_channels,
                                            st.bt_codec_type, false, false);
                }
            }
        }
    }

    if (pfds[0].revents & POLLIN) {
        int cfd = accept4(w->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd >= 0) {
            bool placed = false;
            for (size_t i = 0u; i < SPAT_WORKER_MAX_CLIENTS; i++) {
                if (w->clients[i] < 0) {
                    w->clients[i] = cfd;
                    placed = true;
                    break;
                }
            }
            if (!placed) close(cfd);
        }
    }

    for (nfds_t k = client_start; k < nfds; k++) {
        size_t slot = idx_map[k - client_start];
        if (pfds[k].revents & POLLIN) {
            char peek_b = 0;
            ssize_t pk = recv(w->clients[slot], &peek_b, 1u, MSG_PEEK | MSG_DONTWAIT);
            if (pk <= 0) {
                close(w->clients[slot]);
                w->clients[slot] = -1;
            } else {
                spat_handle_client_msg(w, w->clients[slot]);
            }
        } else if (pfds[k].revents & (POLLHUP | POLLERR | POLLNVAL)) {
            close(w->clients[slot]);
            w->clients[slot] = -1;
        }
    }
    return prc;
}

#ifdef DIJUN_SPATIALIZER_WORKER_MAIN
static volatile sig_atomic_t g_spat_stop = 0;

static void on_spat_sig(int sig)
{
    (void)sig;
    g_spat_stop = 1;
}

int main(int argc, char **argv)
{
    const char *sock_path = XR_SPAT_SOCK_DEFAULT;
    const char *audio_sock = DIJUN_SC_SOCK_DIR "/audio.v1";
    const char *lib_override = NULL;
    const char *xml_override = NULL;
    bool probe_only = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--audio-sock") == 0 && i + 1 < argc) {
            audio_sock = argv[++i];
        } else if (strcmp(argv[i], "--lib") == 0 && i + 1 < argc) {
            lib_override = argv[++i];
        } else if (strcmp(argv[i], "--xml") == 0 && i + 1 < argc) {
            xml_override = argv[++i];
        } else if (strcmp(argv[i], "--probe") == 0) {
            probe_only = true;
        }
    }

    if (probe_only) {
        struct xr_spat_ctx ctx;
        int rc = xr_spat_init(&ctx, lib_override, xml_override);
        struct dijun_spat_state_resp st;
        xr_spat_get_state(&ctx, &st);
        printf("SPAT_PROBE rc=%d brand_ok=%u engine=%u xml=%u ver=%s\n",
               rc, st.brand_verified, st.engine_state, st.xml_loaded, st.dap_version);
        xr_spat_deinit(&ctx);
        return (rc == 0 && st.brand_verified == 1u &&
                st.engine_state == XR_SPAT_STATE_LIBSWSPATIALIZERAIDL) ? 0 : 1;
    }

    signal(SIGINT, on_spat_sig);
    signal(SIGTERM, on_spat_sig);
    signal(SIGPIPE, SIG_IGN);

    struct dijun_spat_worker *w = (struct dijun_spat_worker *)calloc(1u, sizeof(*w));
    if (!w) return 1;
    if (dijun_spat_worker_init(w, sock_path, audio_sock, lib_override, xml_override) != 0) {
        free(w);
        return 1;
    }

    while (!g_spat_stop && !__atomic_load_n(&w->stop_flag, __ATOMIC_ACQUIRE)) {
        (void)dijun_spat_worker_step(w, 100);
    }

    dijun_spat_worker_deinit(w);
    free(w);
    return 0;
}
#endif
