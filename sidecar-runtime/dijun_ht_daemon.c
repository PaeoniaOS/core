/* SPDX-License-Identifier: Apache-2.0
 * dijun_ht_daemon.c - Head-Tracking Bridge Daemon (/vendor/bin/dijun_ht_daemon).
 *
 * Bridges universal BT headset HID/GATT/Xiaomi-Buds head-tracking poses through xr_head_tracker
 * fusion into:
 *   1. Isolated dijun_spatializer_worker (/dev/unix/socket/dijun/spatializer.v1) via SET_HEAD_POSE
 *   2. OHOS sensor bridge consumers (/dev/unix/socket/dijun/headtracker.v1) as SENSOR_TYPE_ID_HEADPOSTURE = 268
 * Automatically disables spatializer & clears head posture on headset disconnect/unplug.
 *
 * Strict hygiene: ZERO abort(), assert(), exit(), fchmod().
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "xr_head_tracker.h"
#include "xr_spatializer_engine.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_ht_ipc_hdr) == 24u, "dijun_ht_ipc_hdr must be 24B");
_Static_assert(sizeof(struct dijun_ht_connect_req) == 16u, "dijun_ht_connect_req must be 16B");
_Static_assert(sizeof(struct dijun_ht_quat_req) == 36u, "dijun_ht_quat_req must be 36B");
_Static_assert(sizeof(struct dijun_ht_bt_dev_event_req) == 52u, "dijun_ht_bt_dev_event_req must be 52B");
_Static_assert(sizeof(struct dijun_ht_stats_resp) == 56u, "dijun_ht_stats_resp must be 56B");
#endif

#define DIJUN_HT_MAX_CLIENTS 16u

struct dijun_ht_client_slot {
    int      fd;
    bool     subscribed_sensor;
    uint64_t last_rx_mono_ms;
};

struct dijun_ht_daemon_ctx {
    struct xr_ht_state          ht;
    int                         listen_fd;
    int                         spat_fd;
    uint32_t                    spat_seq;
    uint32_t                    sensor_push_seq;
    uint64_t                    sensor_events_pushed;
    uint64_t                    last_pose_rx_mono_ms;
    bool                        pose_active_for_timeout;
    char                        sock_path[256];
    char                        spat_sock_path[256];
    struct dijun_ht_client_slot clients[DIJUN_HT_MAX_CLIENTS];
    size_t                      nclients;
    volatile int                stop_flag;
};

struct dijun_ht_daemon_ctx *dijun_ht_daemon_alloc(void)
{
    return (struct dijun_ht_daemon_ctx *)calloc(1u, sizeof(struct dijun_ht_daemon_ctx));
}

void dijun_ht_daemon_free(struct dijun_ht_daemon_ctx *d)
{
    free(d);
}

void dijun_ht_daemon_request_stop(struct dijun_ht_daemon_ctx *d)
{
    if (d) __atomic_store_n(&d->stop_flag, 1, __ATOMIC_RELEASE);
}

static uint64_t ht_mono_ns(void)
{
    struct timespec ts = {0, 0};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static int ht_connect_spatializer(struct dijun_ht_daemon_ctx *d)
{
    if (!d || d->spat_sock_path[0] == '\0') return -ENOENT;
    if (d->spat_fd >= 0) return 0;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(d->spat_sock_path) >= sizeof(addr.sun_path)) return -ENAMETOOLONG;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", d->spat_sock_path);

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    d->spat_fd = fd;
    return 0;
}

static int ht_rpc_spatializer(struct dijun_ht_daemon_ctx *d, uint16_t opcode,
                              const void *pay, uint32_t pay_len)
{
    if (ht_connect_spatializer(d) != 0) return -ENOTCONN;
    struct dijun_spat_ipc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = DIJUN_SPAT_IPC_MAGIC;
    hdr.version     = DIJUN_SPAT_IPC_VERSION;
    hdr.opcode      = opcode;
    hdr.req_id      = ++d->spat_seq;
    hdr.payload_len = pay_len;

    uint8_t sbuf[256];
    if (sizeof(hdr) + pay_len > sizeof(sbuf)) return -EMSGSIZE;
    memcpy(sbuf, &hdr, sizeof(hdr));
    if (pay && pay_len > 0u) memcpy(sbuf + sizeof(hdr), pay, pay_len);

    ssize_t sn = send(d->spat_fd, sbuf, sizeof(hdr) + pay_len, MSG_NOSIGNAL);
    if (sn != (ssize_t)(sizeof(hdr) + pay_len)) {
        close(d->spat_fd);
        d->spat_fd = -1;
        return -EIO;
    }
    uint8_t rbuf[256];
    ssize_t rn = recv(d->spat_fd, rbuf, sizeof(rbuf), 0);
    if (rn < (ssize_t)sizeof(hdr)) {
        close(d->spat_fd);
        d->spat_fd = -1;
        return -ECONNRESET;
    }
    struct dijun_spat_ipc_hdr rhdr;
    memcpy(&rhdr, rbuf, sizeof(rhdr));
    return rhdr.status;
}

int dijun_ht_daemon_init(struct dijun_ht_daemon_ctx *d,
                         const char *sock_path,
                         const char *spat_sock_path,
                         const struct xr_ht_config *cfg)
{
    if (!d || !sock_path || sock_path[0] == '\0') return -EINVAL;
    memset(d, 0, sizeof(*d));
    d->listen_fd = -1;
    d->spat_fd   = -1;
    for (size_t i = 0u; i < DIJUN_HT_MAX_CLIENTS; i++) {
        d->clients[i].fd = -1;
    }
    snprintf(d->sock_path, sizeof(d->sock_path), "%s", sock_path);
    if (spat_sock_path && spat_sock_path[0] != '\0') {
        snprintf(d->spat_sock_path, sizeof(d->spat_sock_path), "%s", spat_sock_path);
    }
    int rc = xr_ht_init(&d->ht, cfg);
    if (rc != 0) return rc;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        xr_ht_deinit(&d->ht);
        return -ENAMETOOLONG;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        int e = -errno;
        xr_ht_deinit(&d->ht);
        return e;
    }
    (void)unlink(sock_path);
    if (bind(lfd, (const struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 8) != 0) {
        int e = -errno;
        close(lfd);
        (void)unlink(sock_path);
        xr_ht_deinit(&d->ht);
        return e;
    }
    (void)chmod(sock_path, 0660);
    d->listen_fd = lfd;
    return 0;
}

void dijun_ht_daemon_deinit(struct dijun_ht_daemon_ctx *d)
{
    if (!d) return;
    if (xr_ht_is_active(&d->ht)) {
        (void)xr_ht_on_headset_disconnect(&d->ht);
        uint32_t bypass = 1u;
        (void)ht_rpc_spatializer(d, DIJUN_SPAT_OP_SET_BYPASS, &bypass, sizeof(bypass));
    }
    for (size_t i = 0u; i < d->nclients; i++) {
        if (d->clients[i].fd >= 0) {
            close(d->clients[i].fd);
            d->clients[i].fd = -1;
        }
    }
    d->nclients = 0u;
    if (d->spat_fd >= 0) {
        close(d->spat_fd);
        d->spat_fd = -1;
    }
    if (d->listen_fd >= 0) {
        close(d->listen_fd);
        d->listen_fd = -1;
    }
    if (d->sock_path[0] != '\0') (void)unlink(d->sock_path);
    xr_ht_deinit(&d->ht);
}

static void ht_forward_pose(struct dijun_ht_daemon_ctx *d, const struct xr_ht_euler *eu, bool valid)
{
    struct dijun_spat_pose_req preq;
    memset(&preq, 0, sizeof(preq));
    if (valid && eu) {
        preq.yaw_rad   = eu->yaw_rad;
        preq.pitch_rad = eu->pitch_rad;
        preq.roll_rad  = eu->roll_rad;
        preq.valid     = 1u;
    } else {
        preq.flags = 1u;
    }
    preq.timestamp_ns = ht_mono_ns();
    (void)ht_rpc_spatializer(d, DIJUN_SPAT_OP_SET_HEAD_POSE, &preq, sizeof(preq));
}

static void ht_broadcast_sensor_posture(struct dijun_ht_daemon_ctx *d, uint64_t ts_ns)
{
    if (!d) return;
    struct xr_ohos_headposture_evt evt;
    if (xr_ht_get_ohos_headposture(&d->ht, ts_ns, &evt) != 0) return;

    struct dijun_ht_ipc_hdr push_hdr;
    memset(&push_hdr, 0, sizeof(push_hdr));
    push_hdr.magic       = DIJUN_HT_IPC_MAGIC;
    push_hdr.version     = DIJUN_HT_IPC_VER;
    push_hdr.opcode      = DIJUN_HT_OP_SENSOR_EVENT_PUSH;
    push_hdr.req_id      = ++d->sensor_push_seq;
    push_hdr.payload_len = (uint32_t)sizeof(evt);
    push_hdr.status      = 0;

    uint8_t pkt[sizeof(push_hdr) + sizeof(evt)];
    memcpy(pkt, &push_hdr, sizeof(push_hdr));
    memcpy(pkt + sizeof(push_hdr), &evt, sizeof(evt));

    for (size_t i = 0u; i < d->nclients; i++) {
        if (!d->clients[i].subscribed_sensor || d->clients[i].fd < 0) continue;
        ssize_t sn = send(d->clients[i].fd, pkt, sizeof(pkt), MSG_NOSIGNAL | MSG_DONTWAIT);
        if (sn == (ssize_t)sizeof(pkt)) {
            d->sensor_events_pushed++;
        } else if (sn < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            d->clients[i].subscribed_sensor = false;
        }
    }
}

static void ht_check_daemon_pose_timeout(struct dijun_ht_daemon_ctx *d)
{
    if (!d || !d->pose_active_for_timeout || d->last_pose_rx_mono_ms == 0ull) return;
    uint64_t now_ms = ht_mono_ns() / 1000000ull;
    uint64_t limit = d->ht.cfg.pose_stale_timeout_ms ? d->ht.cfg.pose_stale_timeout_ms : XR_HT_POSE_STALE_DEFAULT_MS;
    if (now_ms > d->last_pose_rx_mono_ms && (now_ms - d->last_pose_rx_mono_ms) >= limit) {
        bool expired_now = false;
        /* Pass synthetic expiry timestamp guaranteed >= last_sample_ms + limit */
        pthread_mutex_lock(&d->ht.lock);
        uint64_t expiry_ts = d->ht.last_sample_ms + limit + 1ull;
        pthread_mutex_unlock(&d->ht.lock);
        (void)xr_ht_check_pose_timeout(&d->ht, expiry_ts, &expired_now);
        d->pose_active_for_timeout = false;
        if (expired_now) {
            ht_forward_pose(d, NULL, false);
        }
    }
}

static bool ht_handle_client_msg(struct dijun_ht_daemon_ctx *d, struct dijun_ht_client_slot *cl)
{
    uint8_t rx[256];
    uint8_t tx[256];
    ssize_t n = recv(cl->fd, rx, sizeof(rx), MSG_DONTWAIT);
    if (n == 0) return false;
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return true;
        return false;
    }
    if ((size_t)n < sizeof(struct dijun_ht_ipc_hdr)) return false;

    uint64_t now_ns = ht_mono_ns();
    uint64_t now_ms = now_ns / 1000000ull;
    cl->last_rx_mono_ms = now_ms;

    struct dijun_ht_ipc_hdr req, resp;
    memcpy(&req, rx, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    resp.magic   = DIJUN_HT_IPC_MAGIC;
    resp.version = DIJUN_HT_IPC_VER;
    resp.opcode  = req.opcode;
    resp.req_id  = req.req_id;

    if (req.magic != DIJUN_HT_IPC_MAGIC || req.version != DIJUN_HT_IPC_VER ||
        sizeof(req) + req.payload_len > (size_t)n) {
        resp.status = -EPROTO;
        (void)send(cl->fd, &resp, sizeof(resp), MSG_NOSIGNAL | MSG_DONTWAIT);
        return true;
    }

    const uint8_t *rpay = rx + sizeof(req);
    uint8_t *tpay = tx + sizeof(resp);
    int rc = 0;
    uint32_t out_len = 0u;
    struct xr_ht_euler eu = {0};
    bool pose_updated = false;

    switch (req.opcode) {
    case DIJUN_HT_OP_CONNECT: {
        if (req.payload_len != sizeof(struct dijun_ht_connect_req)) { rc = -EINVAL; break; }
        struct dijun_ht_connect_req creq;
        memcpy(&creq, rpay, sizeof(creq));
        rc = xr_ht_on_headset_connect(&d->ht, creq.source_kind, creq.bt_codec_type);
        if (rc == 0) {
            d->pose_active_for_timeout = false;
            d->last_pose_rx_mono_ms    = 0ull;
            struct dijun_spat_cfg_req scfg;
            memset(&scfg, 0, sizeof(scfg));
            scfg.sample_rate_hz    = creq.sample_rate_hz ? creq.sample_rate_hz : 48000u;
            scfg.input_channels    = creq.input_channels ? creq.input_channels : 2u;
            scfg.bt_codec_type     = creq.bt_codec_type;
            scfg.enable_spatial    = 1u;
            scfg.enable_head_track = 1u;
            (void)ht_rpc_spatializer(d, DIJUN_SPAT_OP_CONFIGURE, &scfg, sizeof(scfg));
        }
        break;
    }
    case DIJUN_HT_OP_DISCONNECT: {
        rc = xr_ht_on_headset_disconnect(&d->ht);
        d->pose_active_for_timeout = false;
        d->last_pose_rx_mono_ms    = 0ull;
        uint32_t bypass = 1u;
        (void)ht_rpc_spatializer(d, DIJUN_SPAT_OP_SET_BYPASS, &bypass, sizeof(bypass));
        ht_forward_pose(d, NULL, false);
        break;
    }
    case DIJUN_HT_OP_BT_DEV_EVENT: {
        if (req.payload_len != sizeof(struct dijun_ht_bt_dev_event_req)) { rc = -EINVAL; break; }
        struct dijun_ht_bt_dev_event_req ereq;
        memcpy(&ereq, rpay, sizeof(ereq));
        ereq.bt_addr[sizeof(ereq.bt_addr) - 1u] = '\0';
        rc = xr_ht_on_bt_device_event(&d->ht, ereq.event_type, ereq.source_kind,
                                      ereq.bt_codec_type, ereq.bt_addr);
        if (rc == 0) {
            d->pose_active_for_timeout = false;
            d->last_pose_rx_mono_ms    = 0ull;
            if (ereq.event_type == XR_HT_BT_EVT_CONNECTED ||
                ereq.event_type == XR_HT_BT_EVT_A2DP_ACTIVE) {
                struct dijun_spat_cfg_req scfg;
                memset(&scfg, 0, sizeof(scfg));
                scfg.sample_rate_hz    = ereq.sample_rate_hz ? ereq.sample_rate_hz : 48000u;
                scfg.input_channels    = ereq.input_channels ? ereq.input_channels : 2u;
                scfg.bt_codec_type     = ereq.bt_codec_type;
                scfg.enable_spatial    = 1u;
                scfg.enable_head_track = 1u;
                (void)ht_rpc_spatializer(d, DIJUN_SPAT_OP_CONFIGURE, &scfg, sizeof(scfg));
            } else {
                uint32_t bypass = 1u;
                (void)ht_rpc_spatializer(d, DIJUN_SPAT_OP_SET_BYPASS, &bypass, sizeof(bypass));
                ht_forward_pose(d, NULL, false);
            }
        }
        break;
    }
    case DIJUN_HT_OP_FEED_HID: {
        rc = xr_ht_feed_android_hid_report(&d->ht, rpay, req.payload_len, now_ms, &eu);
        if (rc == 0) {
            d->last_pose_rx_mono_ms    = now_ms;
            d->pose_active_for_timeout = true;
            pose_updated = true;
        }
        break;
    }
    case DIJUN_HT_OP_FEED_XIAOMI: {
        rc = xr_ht_feed_xiaomi_buds_frame(&d->ht, rpay, req.payload_len, now_ms, &eu);
        if (rc == 0) {
            d->last_pose_rx_mono_ms    = now_ms;
            d->pose_active_for_timeout = true;
            pose_updated = true;
        }
        break;
    }
    case DIJUN_HT_OP_FEED_QUAT: {
        if (req.payload_len != sizeof(struct dijun_ht_quat_req)) { rc = -EINVAL; break; }
        struct dijun_ht_quat_req qreq;
        memcpy(&qreq, rpay, sizeof(qreq));
        struct xr_ht_quat q = { qreq.w, qreq.x, qreq.y, qreq.z };
        uint64_t ts_ms = qreq.now_ms ? qreq.now_ms : now_ms;
        rc = xr_ht_feed_quaternion(&d->ht, q, qreq.wx, qreq.wy, qreq.wz, ts_ms, &eu);
        if (rc == 0) {
            d->last_pose_rx_mono_ms    = now_ms;
            d->pose_active_for_timeout = true;
            pose_updated = true;
        }
        break;
    }
    case DIJUN_HT_OP_RECENTER:
        rc = xr_ht_recenter(&d->ht);
        if (rc == 0) (void)ht_rpc_spatializer(d, DIJUN_SPAT_OP_RECENTER, NULL, 0u);
        break;
    case DIJUN_HT_OP_GET_POSTURE: {
        ht_check_daemon_pose_timeout(d);
        struct xr_ohos_headposture_evt evt;
        rc = xr_ht_get_ohos_headposture(&d->ht, now_ns, &evt);
        if (rc == 0) {
            memcpy(tpay, &evt, sizeof(evt));
            out_len = sizeof(evt);
        }
        break;
    }
    case DIJUN_HT_OP_SUBSCRIBE_SENSOR: {
        if (req.payload_len != sizeof(uint32_t)) { rc = -EINVAL; break; }
        uint32_t en = 0u;
        memcpy(&en, rpay, sizeof(en));
        cl->subscribed_sensor = (en != 0u);
        rc = 0;
        break;
    }
    case DIJUN_HT_OP_GET_STATS: {
        ht_check_daemon_pose_timeout(d);
        struct dijun_ht_stats_resp st_resp;
        memset(&st_resp, 0, sizeof(st_resp));
        uint32_t subs = 0u;
        for (size_t i = 0u; i < d->nclients; i++) {
            if (d->clients[i].subscribed_sensor) subs++;
        }
        pthread_mutex_lock(&d->ht.lock);
        st_resp.connected            = d->ht.connected ? 1u : 0u;
        st_resp.active               = (d->ht.connected && d->ht.active && !d->ht.pose_stale) ? 1u : 0u;
        st_resp.pose_stale           = d->ht.pose_stale ? 1u : 0u;
        st_resp.active_clients       = (uint32_t)d->nclients;
        st_resp.sensor_subscribers   = subs;
        st_resp.bt_device_events     = d->ht.bt_device_events;
        st_resp.samples_accepted     = d->ht.samples_accepted;
        st_resp.stale_expirations    = d->ht.stale_expirations;
        st_resp.sensor_events_pushed = d->sensor_events_pushed;
        st_resp.recenter_count       = d->ht.recenter_count;
        st_resp.disconnect_count     = d->ht.disconnect_count;
        pthread_mutex_unlock(&d->ht.lock);
        memcpy(tpay, &st_resp, sizeof(st_resp));
        out_len = sizeof(st_resp);
        rc = 0;
        break;
    }
    case DIJUN_HT_OP_STOP:
        __atomic_store_n(&d->stop_flag, 1, __ATOMIC_RELEASE);
        rc = 0;
        break;
    default:
        rc = -ENOTSUP;
        break;
    }

    resp.status = rc;
    resp.payload_len = out_len;
    memcpy(tx, &resp, sizeof(resp));
    ssize_t sn = send(cl->fd, tx, sizeof(resp) + out_len, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (sn < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        return false;
    }
    if (pose_updated) {
        ht_forward_pose(d, &eu, true);
        ht_broadcast_sensor_posture(d, now_ns);
    }
    return true;
}

int dijun_ht_daemon_step(struct dijun_ht_daemon_ctx *d, int timeout_ms)
{
    if (!d || d->listen_fd < 0) return -EINVAL;
    ht_check_daemon_pose_timeout(d);

    struct pollfd pfds[1u + DIJUN_HT_MAX_CLIENTS];
    size_t poll_cnt = d->nclients;
    pfds[0].fd      = d->listen_fd;
    pfds[0].events  = POLLIN;
    pfds[0].revents = 0;
    for (size_t i = 0u; i < poll_cnt; i++) {
        pfds[1u + i].fd      = d->clients[i].fd;
        pfds[1u + i].events  = POLLIN;
        pfds[1u + i].revents = 0;
    }

    int prc = poll(pfds, (nfds_t)(1u + poll_cnt), timeout_ms);
    ht_check_daemon_pose_timeout(d);
    if (prc <= 0) return prc;

    /* 1. Service existing clients using fixed poll_cnt snapshot */
    size_t out_n = 0u;
    for (size_t i = 0u; i < poll_cnt; i++) {
        short rev = pfds[1u + i].revents;
        bool keep = true;
        if (rev & (POLLERR | POLLHUP | POLLNVAL)) {
            if (rev & POLLIN) {
                keep = ht_handle_client_msg(d, &d->clients[i]);
            } else {
                keep = false;
            }
        } else if (rev & POLLIN) {
            keep = ht_handle_client_msg(d, &d->clients[i]);
        }
        if (keep) {
            if (out_n != i) d->clients[out_n] = d->clients[i];
            out_n++;
        } else {
            close(d->clients[i].fd);
            d->clients[i].fd = -1;
            d->clients[i].subscribed_sensor = false;
        }
    }
    d->nclients = out_n;

    /* 2. Accept new non-blocking clients bounded by DIJUN_HT_MAX_CLIENTS */
    if (pfds[0].revents & POLLIN) {
        for (int a = 0; a < 16; a++) {
            int cfd = accept4(d->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd < 0) break;
            if (d->nclients < DIJUN_HT_MAX_CLIENTS) {
                d->clients[d->nclients].fd                = cfd;
                d->clients[d->nclients].subscribed_sensor = false;
                d->clients[d->nclients].last_rx_mono_ms   = ht_mono_ns() / 1000000ull;
                d->nclients++;
            } else {
                close(cfd);
            }
        }
    }
    return 1;
}

#ifdef DIJUN_HT_DAEMON_MAIN
static volatile sig_atomic_t g_ht_stop = 0;

static void on_ht_sig(int sig)
{
    (void)sig;
    g_ht_stop = 1;
}

int main(int argc, char **argv)
{
    const char *sock_path = XR_HT_SOCK_DEFAULT;
    const char *spat_sock = XR_SPAT_SOCK_DEFAULT;
    bool selftest = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--spat-sock") == 0 && i + 1 < argc) {
            spat_sock = argv[++i];
        } else if (strcmp(argv[i], "--selftest") == 0) {
            selftest = true;
        }
    }

    if (selftest) {
        struct xr_ht_state st;
        if (xr_ht_init(&st, NULL) != 0) return 1;
        if (xr_ht_on_headset_connect(&st, XR_HT_SRC_ANDROID_HID_GATT, DIJUN_BT_CODEC_LHDC_V5) != 0) {
            xr_ht_deinit(&st);
            return 2;
        }
        struct xr_ht_quat q = xr_ht_rotvec_to_quat(0.0f, 0.0f, 0.785398f);
        struct xr_ht_euler eu = {0};
        if (xr_ht_feed_quaternion(&st, q, 0.2f, 0.0f, 0.0f, 1000ull, &eu) != 0) {
            xr_ht_deinit(&st);
            return 3;
        }
        struct xr_ohos_headposture_evt evt_on, evt_off;
        int prc = xr_ht_get_ohos_headposture(&st, 1000000000ull, &evt_on);
        (void)xr_ht_on_headset_disconnect(&st);
        int disc_rc = xr_ht_get_ohos_headposture(&st, 2000000000ull, &evt_off);
        printf("HT_SELFTEST yaw=%.3f posture_rc=%d sensor_id=%u disc_rc=%d off_id=%u\n",
               eu.yaw_rad, prc, evt_on.sensor_type_id, disc_rc, evt_off.sensor_type_id);
        xr_ht_deinit(&st);
        return (prc == 0 && evt_on.sensor_type_id == OHOS_SENSOR_TYPE_ID_HEADPOSTURE &&
                disc_rc == -ENODEV && evt_off.sensor_type_id == 0u) ? 0 : 4;
    }

    signal(SIGINT, on_ht_sig);
    signal(SIGTERM, on_ht_sig);
    signal(SIGPIPE, SIG_IGN);

    struct dijun_ht_daemon_ctx *d = (struct dijun_ht_daemon_ctx *)calloc(1u, sizeof(*d));
    if (!d) return 1;
    if (dijun_ht_daemon_init(d, sock_path, spat_sock, NULL) != 0) {
        free(d);
        return 1;
    }
    while (!g_ht_stop && !__atomic_load_n(&d->stop_flag, __ATOMIC_ACQUIRE)) {
        (void)dijun_ht_daemon_step(d, 100);
    }
    dijun_ht_daemon_deinit(d);
    free(d);
    return 0;
}
#endif
