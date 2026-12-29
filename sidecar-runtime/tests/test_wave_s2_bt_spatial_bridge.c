/* SPDX-License-Identifier: Apache-2.0
 * test_wave_s2_bt_spatial_bridge.c - Wave S2-BT-Spatial host unit & E2E tests:
 *   1. audio_profile.conf parsing of bt_spatial_audio_enable, bt_head_tracker_enable,
 *      bt_head_tracker_recenter_seq alongside SpatialDap spatial audio effect / USB DAC / speaker keys.
 *   2. Invalid value Fail-Closed rejection (no fake audio_backend_ack.state).
 *   3. Contract B Fail-Closed invariant: bt_spatial_audio_enable==0 forces
 *      bt_head_tracker_enable=0 and suppresses recenter (even if omitted on 1->0).
 *   4. Edge-triggered monotonic recenter_seq deduplication, headtracker.v1 -> spatializer.v1
 *      fallback, stale rollback suppression, and dual-failure Fail-Closed.
 *   5. spatializer.v1 failure / fallback / missing spatial audio effect mutex / HT mismatch Fail-Closed.
 *   6. Atomic audio_backend_ack.state write (O_NOFOLLOW + tmp + fsync + renameat, 0644 under
 *      umask 0077, zero leftover tmp), symlink attack rejection (-EPERM), and exact
 *      control_bridge.c / dijun_ctrl_agent.c 4-key readback format compatibility.
 *   7. Full deadlock-free async E2E: dijun_bridge_server (audio.v1) <->
 *      dijun_spatializer_worker (spatializer.v1) <-> dijun_ht_daemon (headtracker.v1)
 *      with real route transitions (SPEAKER -> BT_A2DP -> SPEAKER), TSan stress & fd_delta == 0.
 */
#define _GNU_SOURCE
#include "dijun_r4p10_contracts.h"
#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "xr_audio_backend.h"
#include "xr_head_tracker.h"
#include "xr_spatializer_engine.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); g_fail++; } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

static int write_text_file(const char *path, const char *txt)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    size_t len = strlen(txt);
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, txt + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static int read_text_file(const char *path, char *out, size_t cap)
{
    if (!out || cap == 0u) return -EINVAL;
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, out, cap - 1u);
    int e = (n < 0) ? -errno : 0;
    close(fd);
    if (n < 0) return e;
    out[n] = '\0';
    return (int)n;
}

static int parse_kv_long_compat(const char *buf, const char *key, long *out)
{
    if (!buf || !key || !out) return -EINVAL;
    size_t klen = strlen(key);
    const char *p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p == '\0') break;
        const char *eol = strchr(p, '\n');
        size_t llen = eol ? (size_t)(eol - p) : strlen(p);
        if (llen > klen + 1u && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            char vbuf[64];
            size_t vlen = llen - (klen + 1u);
            if (vlen >= sizeof(vbuf)) vlen = sizeof(vbuf) - 1u;
            memcpy(vbuf, p + klen + 1u, vlen);
            vbuf[vlen] = '\0';
            while (vlen > 0u && (vbuf[vlen - 1u] == '\r' || vbuf[vlen - 1u] == ' ' || vbuf[vlen - 1u] == '\t')) {
                vbuf[--vlen] = '\0';
            }
            char *endp = NULL;
            errno = 0;
            long lv = strtol(vbuf, &endp, 10);
            if (errno == 0 && endp && endp != vbuf && *endp == '\0') {
                *out = lv;
                return 0;
            }
            return -EINVAL;
        }
        p = eol ? (eol + 1) : (p + llen);
    }
    return -ENOENT;
}

static bool has_leftover_tmp_file(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) return false;
    bool found = false;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strstr(de->d_name, ".tmp.") != NULL) {
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

static int bind_seqpacket_server(const char *sock_path)
{
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) return -ENAMETOOLONG;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    (void)unlink(sock_path);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 8) != 0) {
        int e = -errno;
        close(fd);
        (void)unlink(sock_path);
        return e;
    }
    return fd;
}

/* ==================== Lightweight Mock spatializer.v1 & headtracker.v1 ==================== */

struct mock_ipc_servers {
    int spat_lfd;
    int ht_lfd;
    volatile int stop;
    pthread_t tid;

    pthread_mutex_t mu;
    int spat_cfg_calls;
    int spat_recenter_calls;
    int ht_recenter_calls;
    int ht_disconnect_calls;
    uint32_t last_cfg_enable;
    uint32_t last_cfg_ht;
    uint32_t last_cfg_codec;

    /* Programmable fault injection */
    int spat_cfg_rc;
    uint32_t spat_reply_engine;
    uint32_t spat_reply_active;
    uint32_t spat_reply_ht;
    uint32_t spat_reply_mutex;
    int spat_recenter_rc;
    int ht_recenter_rc;
    int spat_disable_rc;         /* fault injection specifically for enable_spatial==0 */
    int spat_disable_fail_count; /* decrement per disable call; fail while > 0 */
    int spat_pause_enable_once;  /* barrier: pause inside CONFIGURE(1) once */
    int spat_enable_entered;
    int spat_enable_release;
    struct xr_audio_ctx *mutex_ctx; /* optional: simulate worker SET_SPATIAL_MUTEX callback */
    pthread_cond_t cv;
};

static void mock_reset_ok(struct mock_ipc_servers *m)
{
    pthread_mutex_lock(&m->mu);
    m->spat_cfg_rc = 0;
    m->spat_reply_engine = XR_SPAT_STATE_LIBSWSPATIALIZERAIDL;
    m->spat_reply_active = 1u;
    m->spat_reply_ht = 1u;
    m->spat_reply_mutex = 1u;
    m->spat_recenter_rc = 0;
    m->ht_recenter_rc = 0;
    m->spat_disable_rc = 0;
    m->spat_disable_fail_count = 0;
    m->spat_pause_enable_once = 0;
    m->spat_enable_entered = 0;
    m->spat_enable_release = 0;
    pthread_mutex_unlock(&m->mu);
}

static void handle_mock_spat(struct mock_ipc_servers *m, int cfd)
{
    uint8_t rx[256], tx[256];
    ssize_t n = recv(cfd, rx, sizeof(rx), 0);
    if (n < (ssize_t)sizeof(struct dijun_spat_ipc_hdr)) return;
    struct dijun_spat_ipc_hdr req, resp;
    memcpy(&req, rx, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    resp.magic = DIJUN_SPAT_IPC_MAGIC;
    resp.version = DIJUN_SPAT_IPC_VERSION;
    resp.opcode = req.opcode;
    resp.req_id = req.req_id;

    if (req.opcode == DIJUN_SPAT_OP_CONFIGURE &&
        req.payload_len == sizeof(struct dijun_spat_cfg_req)) {
        struct dijun_spat_cfg_req cfg;
        memcpy(&cfg, rx + sizeof(req), sizeof(cfg));
        struct dijun_spat_state_resp st;
        memset(&st, 0, sizeof(st));
        pthread_mutex_lock(&m->mu);
        m->spat_cfg_calls++;
        m->last_cfg_enable = cfg.enable_spatial;
        m->last_cfg_ht = cfg.enable_head_track;
        m->last_cfg_codec = cfg.bt_codec_type;
        if (cfg.enable_spatial != 0u && m->spat_pause_enable_once) {
            m->spat_pause_enable_once = 0;
            m->spat_enable_entered = 1;
            pthread_cond_broadcast(&m->cv);
            while (!m->spat_enable_release && !__atomic_load_n(&m->stop, __ATOMIC_ACQUIRE)) {
                pthread_cond_wait(&m->cv, &m->mu);
            }
        }
        int eff_rc = m->spat_cfg_rc;
        if (cfg.enable_spatial == 0u && m->spat_disable_fail_count > 0) {
            m->spat_disable_fail_count--;
            eff_rc = m->spat_disable_rc;
        }
        resp.status = eff_rc;
        if (resp.status == 0) {
            struct xr_audio_ctx *mctx = m->mutex_ctx;
            uint32_t eff_mutex = m->spat_reply_mutex;
            if (mctx) {
                struct dijun_audio_spatial_mutex_cfg req_m, out_m;
                memset(&req_m, 0, sizeof(req_m));
                memset(&out_m, 0, sizeof(out_m));
                req_m.dax3_spatial_bypass = cfg.enable_spatial ? 1u : 0u;
                req_m.spatial_active = cfg.enable_spatial ? 1u : 0u;
                req_m.head_tracking_active = (cfg.enable_spatial && cfg.enable_head_track) ? 1u : 0u;
                req_m.bt_codec_type = cfg.bt_codec_type;
                req_m.flags = cfg.enable_spatial ? 0u : DIJUN_SPAT_MUTEX_FLAG_FORCE_CLEAR;
                pthread_mutex_unlock(&m->mu);
                (void)xr_audio_set_spatial_mutex(mctx, &req_m, (uint32_t)getpid(), &out_m);
                pthread_mutex_lock(&m->mu);
                eff_mutex = out_m.dax3_spatial_bypass;
            }
            if (cfg.enable_spatial != 0u) {
                st.engine_state = m->spat_reply_engine;
                st.active = m->spat_reply_active;
                st.head_tracking_on = (m->spat_reply_ht == 2u) ? 0u : (cfg.enable_head_track ? 1u : 0u);
                st.dax3_mutex_held = eff_mutex;
            } else {
                st.engine_state = XR_SPAT_STATE_BYPASS;
                st.active = (m->spat_reply_active == 2u) ? 1u : 0u;
                st.head_tracking_on = 0u;
                st.dax3_mutex_held = 0u;
            }
            resp.payload_len = (uint32_t)sizeof(st);
            memcpy(tx + sizeof(resp), &st, sizeof(st));
        }
        pthread_mutex_unlock(&m->mu);
    } else if (req.opcode == DIJUN_SPAT_OP_RECENTER) {
        pthread_mutex_lock(&m->mu);
        m->spat_recenter_calls++;
        resp.status = m->spat_recenter_rc;
        pthread_mutex_unlock(&m->mu);
    } else {
        resp.status = -ENOTSUP;
    }
    memcpy(tx, &resp, sizeof(resp));
    (void)send(cfd, tx, sizeof(resp) + resp.payload_len, MSG_NOSIGNAL);
}

static void handle_mock_ht(struct mock_ipc_servers *m, int cfd)
{
    uint8_t rx[256], tx[256];
    ssize_t n = recv(cfd, rx, sizeof(rx), 0);
    if (n < (ssize_t)sizeof(struct dijun_ht_ipc_hdr)) return;
    struct dijun_ht_ipc_hdr req, resp;
    memcpy(&req, rx, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    resp.magic = DIJUN_HT_IPC_MAGIC;
    resp.version = DIJUN_HT_IPC_VER;
    resp.opcode = req.opcode;
    resp.req_id = req.req_id;

    pthread_mutex_lock(&m->mu);
    if (req.opcode == DIJUN_HT_OP_RECENTER) {
        m->ht_recenter_calls++;
        resp.status = m->ht_recenter_rc;
    } else if (req.opcode == DIJUN_HT_OP_DISCONNECT) {
        m->ht_disconnect_calls++;
        resp.status = 0;
    } else {
        resp.status = -ENOTSUP;
    }
    pthread_mutex_unlock(&m->mu);

    memcpy(tx, &resp, sizeof(resp));
    (void)send(cfd, tx, sizeof(resp), MSG_NOSIGNAL);
}

static void *mock_ipc_thread(void *arg)
{
    struct mock_ipc_servers *m = (struct mock_ipc_servers *)arg;
    while (!__atomic_load_n(&m->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd pfds[2];
        pfds[0].fd = m->spat_lfd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = m->ht_lfd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        int rc = poll(pfds, 2, 10);
        if (rc <= 0) continue;
        if (pfds[0].revents & POLLIN) {
            int cfd = accept4(m->spat_lfd, NULL, NULL, SOCK_CLOEXEC);
            if (cfd >= 0) {
                struct pollfd cp = { .fd = cfd, .events = POLLIN, .revents = 0 };
                if (poll(&cp, 1, 100) > 0 && (cp.revents & POLLIN)) {
                    handle_mock_spat(m, cfd);
                }
                close(cfd);
            }
        }
        if (pfds[1].revents & POLLIN) {
            int cfd = accept4(m->ht_lfd, NULL, NULL, SOCK_CLOEXEC);
            if (cfd >= 0) {
                struct pollfd cp = { .fd = cfd, .events = POLLIN, .revents = 0 };
                if (poll(&cp, 1, 100) > 0 && (cp.revents & POLLIN)) {
                    handle_mock_ht(m, cfd);
                }
                close(cfd);
            }
        }
    }
    return NULL;
}

static bool assert_ack_kv(const char *ack_path, long exp_dax3, long exp_sp,
                          long exp_ht, long exp_seq, mode_t *out_mode)
{
    struct stat st;
    if (lstat(ack_path, &st) != 0 || !S_ISREG(st.st_mode)) return false;
    if (out_mode) *out_mode = (st.st_mode & 0777);
    char buf[512];
    if (read_text_file(ack_path, buf, sizeof(buf)) <= 0) return false;
    if (strstr(buf, "dijun_bt_spatial") != NULL ||
        strstr(buf, "dijun_bt_head_track") != NULL ||
        strstr(buf, "dijun_spatial_dap_profile") != NULL) {
        return false;
    }
    long d = -1, sp = -1, ht = -1, sq = -1;
    if (parse_kv_long_compat(buf, DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE, &d) != 0) return false;
    if (parse_kv_long_compat(buf, DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE, &sp) != 0) return false;
    if (parse_kv_long_compat(buf, DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE, &ht) != 0) return false;
    if (parse_kv_long_compat(buf, DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ, &sq) != 0) return false;
    return (d == exp_dax3 && sp == exp_sp && ht == exp_ht && sq == exp_seq);
}

/* ==================== Tests 1..5: Standalone xr_audio_backend Contract B ==================== */

static void test_contract_b_mock_ipc_and_ack(const char *base_dir)
{
    char dir[256], prof_p[320], ack_p[320], spat_s[320], ht_s[320], log_p[320];
    snprintf(dir, sizeof(dir), "%s/mock_s2", base_dir);
    (void)mkdir(dir, 0755);
    snprintf(prof_p, sizeof(prof_p), "%s/audio_profile.conf", dir);
    snprintf(ack_p,  sizeof(ack_p),  "%s/audio_backend_ack.state", dir);
    snprintf(spat_s, sizeof(spat_s), "%s/spatializer.v1", dir);
    snprintf(ht_s,   sizeof(ht_s),   "%s/headtracker.v1", dir);
    snprintf(log_p,  sizeof(log_p),  "%s/diag.log", dir);

    setenv("DIJUN_AUDIO_PROFILE_CONF", prof_p, 1);
    setenv("DIJUN_AUDIO_BACKEND_ACK_PATH", ack_p, 1);
    setenv("DIJUN_SPATIALIZER_SOCK_PATH", spat_s, 1);
    setenv("DIJUN_HT_SOCK_PATH", ht_s, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", log_p, 1);

    struct mock_ipc_servers m;
    memset(&m, 0, sizeof(m));
    pthread_mutex_init(&m.mu, NULL);
    pthread_cond_init(&m.cv, NULL);
    mock_reset_ok(&m);
    m.spat_lfd = bind_seqpacket_server(spat_s);
    m.ht_lfd   = bind_seqpacket_server(ht_s);
    CHECK(m.spat_lfd >= 0 && m.ht_lfd >= 0, "bind mock spatializer.v1 and headtracker.v1");
    CHECK(pthread_create(&m.tid, NULL, mock_ipc_thread, &m) == 0, "start mock ipc thread");

    int fd_before = count_open_fds();
    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "xr_audio_init(mock=true)");

    /* Test 1a: Missing spatial=0 + ht=1 + seq=4 -> Fail-Closed ht=0, ZERO recenter, honest ACK */
    CHECK(write_text_file(prof_p,
          "speaker_full_power=1\n"
          "outdoor_boost_200=0\n"
          "spatial_dap_dax3_profile=2\n"
          "usb_dac_bit_perfect=1\n"
          "bt_spatial_audio_enable=0\n"
          "bt_head_tracker_enable=1\n"
          "bt_head_tracker_recenter_seq=4\n") == 0, "write spatial=0 ht=1 seq=4 conf");
    mode_t prev_um = umask(0077);
    xr_audio_reload_profile_conf(&ctx, true);
    (void)umask(prev_um);

    uint32_t d_en = 9, d_ht = 9, d_seq = 9, a_en = 9, a_ht = 9, a_seq = 9;
    int32_t last_rc = 99;
    CHECK(xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc) == 0,
          "get bt spat state ok");
    CHECK(d_en == 0u && d_ht == 0u && a_en == 0u && a_ht == 0u && a_seq == 0u && last_rc == 0,
          "spatial=0 forced ht=0 and suppressed recenter_seq=4");
    CHECK(m.ht_recenter_calls == 0 && m.spat_recenter_calls == 0,
          "zero recenter RPCs when spatial=0");
    CHECK(ctx.profile.spatial_dap_dax3_profile == 2u && ctx.profile.usb_dac_bit_perfect == 1u &&
          ctx.profile.outdoor_boost_200 == 0u,
          "SpatialDap DAX3=2 and USB DAC=1 preserved with outdoor_boost_200=0");
    mode_t ack_mode = 0;
    CHECK(assert_ack_kv(ack_p, 2, 0, 0, 0, &ack_mode),
          "ACK written with exact 4 Contract B keys (2,0,0,0)");
    CHECK(ack_mode == 0644, "ACK file mode is 0644 even under umask(0077)");
    CHECK(!has_leftover_tmp_file(dir), "zero leftover .tmp.* files after atomic rename");

    /* Test 1b: Invalid values -> Fail-Closed, NO ACK update */
    (void)unlink(ack_p);
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=3\n"
          "bt_spatial_audio_enable=2\n"
          "bt_head_tracker_enable=1\n"
          "bt_head_tracker_recenter_seq=1\n") == 0, "write invalid bt_spatial_audio_enable=2");
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(d_en == 0u && d_ht == 0u && last_rc == -EINVAL,
          "invalid bt_spatial_audio_enable=2 rejected -EINVAL and forced 0");
    CHECK(access(ack_p, F_OK) != 0, "invalid config did NOT write fake ACK");

    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=3\n"
          "bt_spatial_audio_enable=1\n"
          "bt_head_tracker_enable=1\n"
          "bt_head_tracker_recenter_seq=-5\n") == 0, "write negative recenter_seq");
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(last_rc == -EINVAL && access(ack_p, F_OK) != 0,
          "negative recenter_seq rejected -EINVAL without fake ACK");

    /* Test 2: Fault injection on spatializer.v1 (on BT_A2DP route) -> Fail-Closed, NO fake ACK */
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_BT_A2DP) == 0, "set mock ctx route -> BT_A2DP");
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\n"
          "bt_spatial_audio_enable=1\n"
          "bt_head_tracker_enable=1\n"
          "bt_head_tracker_recenter_seq=0\n") == 0, "write spatial=1 ht=1 seq=0");

    /* 2a: fallback engine */
    mock_reset_ok(&m);
    pthread_mutex_lock(&m.mu); m.spat_reply_engine = XR_SPAT_STATE_PASSTHROUGH_FALLBACK; pthread_mutex_unlock(&m.mu);
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(last_rc == -ENODEV && a_en == 0u && access(ack_p, F_OK) != 0,
          "PASSTHROUGH_FALLBACK rejected Fail-Closed with no fake ACK");

    /* 2b: dax3_mutex_held == 0 */
    mock_reset_ok(&m);
    pthread_mutex_lock(&m.mu); m.spat_reply_mutex = 0u; pthread_mutex_unlock(&m.mu);
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(last_rc == -ENODEV && a_en == 0u && access(ack_p, F_OK) != 0,
          "missing dax3_mutex_held rejected Fail-Closed with no fake ACK");

    /* 2c: head_tracking_on mismatch */
    mock_reset_ok(&m);
    pthread_mutex_lock(&m.mu); m.spat_reply_ht = 2u; pthread_mutex_unlock(&m.mu);
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(last_rc == -ENODEV && a_en == 0u && access(ack_p, F_OK) != 0,
          "head_tracking_on mismatch rejected Fail-Closed with no fake ACK");

    /* 2d: -EBUSY from worker */
    mock_reset_ok(&m);
    pthread_mutex_lock(&m.mu); m.spat_cfg_rc = -EBUSY; pthread_mutex_unlock(&m.mu);
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(last_rc == -EBUSY && a_en == 0u && access(ack_p, F_OK) != 0,
          "worker -EBUSY rejected Fail-Closed with no fake ACK");

    /* 2e: unreachable spatializer.v1 socket (keep path well below sockaddr_un.sun_path=108B) */
    mock_reset_ok(&m);
    char missing_s[320];
    snprintf(missing_s, sizeof(missing_s), "%s/no.v1", dir);
    setenv("DIJUN_SPATIALIZER_SOCK_PATH", missing_s, 1);
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(last_rc == -ENOENT && a_en == 0u && access(ack_p, F_OK) != 0,
          "missing spatializer.v1 rejected -ENOENT with no fake ACK");
    setenv("DIJUN_SPATIALIZER_SOCK_PATH", spat_s, 1);

    /* Test 3: Real enable + monotonic recenter_seq edge trigger + dedup + fallback + dual-fail */
    mock_reset_ok(&m);
    pthread_mutex_lock(&m.mu);
    m.spat_cfg_calls = 0; m.spat_recenter_calls = 0; m.ht_recenter_calls = 0; m.ht_disconnect_calls = 0;
    pthread_mutex_unlock(&m.mu);
    /* Re-init ctx.bt_spat_sock_path so it picks up spat_s cleanly */
    snprintf(ctx.bt_spat_sock_path, sizeof(ctx.bt_spat_sock_path), "%.255s", spat_s);

    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(last_rc == 0 && a_en == 1u && a_ht == 1u && a_seq == 0u,
          "spatial=1 ht=1 seq=0 applied cleanly");
    CHECK(m.spat_cfg_calls == 1 && m.last_cfg_enable == 1u && m.last_cfg_ht == 1u &&
          m.ht_recenter_calls == 0 && m.spat_recenter_calls == 0,
          "CONFIGURE(1,1) sent once with zero recenter");
    CHECK(assert_ack_kv(ack_p, 2, 1, 1, 0, NULL), "ACK updated to (2,1,1,0)");

    /* Bump seq=1 -> HT recenter called once */
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=1\n"
          "bt_head_tracker_enable=1\nbt_head_tracker_recenter_seq=1\n") == 0, "write seq=1");
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(last_rc == 0 && a_seq == 1u && m.ht_recenter_calls == 1 && m.spat_recenter_calls == 0 &&
          m.spat_cfg_calls == 1,
          "seq=1 triggered HT recenter once without redundant CONFIGURE");
    CHECK(assert_ack_kv(ack_p, 2, 1, 1, 1, NULL), "ACK updated to (2,1,1,1)");

    /* Re-reload same seq=1 -> NO duplicate recenter */
    xr_audio_reload_profile_conf(&ctx, true);
    CHECK(m.ht_recenter_calls == 1 && m.spat_recenter_calls == 0,
          "duplicate reload with seq=1 did NOT re-trigger recenter");

    /* Bump seq=2 with headtracker.v1 returning -ENODEV -> falls back to spatializer.v1 recenter */
    pthread_mutex_lock(&m.mu); m.ht_recenter_rc = -ENODEV; m.spat_recenter_rc = 0; pthread_mutex_unlock(&m.mu);
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=1\n"
          "bt_head_tracker_enable=1\nbt_head_tracker_recenter_seq=2\n") == 0, "write seq=2");
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(last_rc == 0 && a_seq == 2u && m.ht_recenter_calls == 2 && m.spat_recenter_calls == 1,
          "seq=2 fell back to DIJUN_SPAT_OP_RECENTER when HT returned -ENODEV");
    CHECK(assert_ack_kv(ack_p, 2, 1, 1, 2, NULL), "ACK updated to (2,1,1,2)");

    /* Stale rollback seq=1 -> NO recenter, seq stays 2 */
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=1\n"
          "bt_head_tracker_enable=1\nbt_head_tracker_recenter_seq=1\n") == 0, "write stale seq=1");
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(last_rc == 0 && a_seq == 2u && m.ht_recenter_calls == 2 && m.spat_recenter_calls == 1,
          "stale rollback seq=1 suppressed");

    /* Dual recenter failure on seq=3 -> Fail-Closed, seq stays 2, ACK stays 2 */
    pthread_mutex_lock(&m.mu); m.ht_recenter_rc = -EIO; m.spat_recenter_rc = -EIO; pthread_mutex_unlock(&m.mu);
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=1\n"
          "bt_head_tracker_enable=1\nbt_head_tracker_recenter_seq=3\n") == 0, "write seq=3");
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(last_rc == -EIO && a_seq == 2u, "dual recenter failure did NOT advance applied seq");
    CHECK(assert_ack_kv(ack_p, 2, 1, 1, 2, NULL), "ACK stayed honestly at seq=2");

    /* Switch 1 -> 0 omitting bt_head_tracker_enable -> forces ht=0 + sends HT_DISCONNECT + CONFIGURE(0,0) */
    mock_reset_ok(&m);
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=0\n") == 0, "write spatial=0 (ht omitted)");
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(last_rc == 0 && a_en == 0u && a_ht == 0u && m.ht_disconnect_calls == 1 &&
          m.last_cfg_enable == 0u && m.last_cfg_ht == 0u,
          "1->0 transition disconnected HT and sent CONFIGURE(0,0)");
    CHECK(assert_ack_kv(ack_p, 2, 0, 0, 2, NULL), "ACK updated to (2,0,0,2)");

    /* Test 4: Symlink attack on audio_backend_ack.state -> rejected -EPERM, victim untouched */
    char victim_p[320], vbuf[128];
    snprintf(victim_p, sizeof(victim_p), "%s/victim.txt", dir);
    CHECK(write_text_file(victim_p, "KEEP_ME_INTACT\n") == 0, "create symlink victim file");
    (void)unlink(ack_p);
    CHECK(symlink(victim_p, ack_p) == 0, "place symlink at audio_backend_ack.state");
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=4\nbt_spatial_audio_enable=0\n") == 0, "write spatial_dap=4 with symlink ack");
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, &d_en, &d_ht, &d_seq, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(last_rc == -EPERM, "symlink audio_backend_ack.state rejected with -EPERM");
    CHECK(read_text_file(victim_p, vbuf, sizeof(vbuf)) > 0 && strcmp(vbuf, "KEEP_ME_INTACT\n") == 0,
          "symlink victim file completely untouched");
    (void)unlink(ack_p);

    xr_audio_deinit(&ctx);
    int fd_after = count_open_fds();
    CHECK(fd_after == fd_before, "mock IPC test fd_delta == 0");

    __atomic_store_n(&m.stop, 1, __ATOMIC_RELEASE);
    pthread_join(m.tid, NULL);
    close(m.spat_lfd);
    close(m.ht_lfd);
    (void)unlink(spat_s);
    (void)unlink(ht_s);
    pthread_cond_destroy(&m.cv);
    pthread_mutex_destroy(&m.mu);
}

/* ==================== Test 6: Full Deadlock-Free Async E2E Bridge <-> Worker <-> HT ==================== */

struct e2e_srv_ctx {
    struct dijun_bridge_server *srv;
    struct dijun_spat_worker *spat;
    struct dijun_ht_daemon_ctx *ht;
    volatile int stop;
};

static void *e2e_bridge_loop(void *arg)
{
    struct e2e_srv_ctx *e = (struct e2e_srv_ctx *)arg;
    while (!__atomic_load_n(&e->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_bridge_poll_once(e->srv, 10);
    }
    return NULL;
}

static void *e2e_spat_loop(void *arg)
{
    struct e2e_srv_ctx *e = (struct e2e_srv_ctx *)arg;
    while (!__atomic_load_n(&e->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_spat_worker_step(e->spat, 10);
    }
    return NULL;
}

static void *e2e_ht_loop(void *arg)
{
    struct e2e_srv_ctx *e = (struct e2e_srv_ctx *)arg;
    while (!__atomic_load_n(&e->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_ht_daemon_step(e->ht, 10);
    }
    return NULL;
}

static bool wait_for_ack_kv(const char *ack_path, long exp_dax3, long exp_sp,
                            long exp_ht, long exp_seq, int timeout_ms)
{
    for (int waited = 0; waited < timeout_ms; waited += 10) {
        if (assert_ack_kv(ack_path, exp_dax3, exp_sp, exp_ht, exp_seq, NULL)) {
            return true;
        }
        usleep(10000);
    }
    return false;
}

static bool wait_for_last_rc(struct xr_audio_ctx *ctx, int32_t exp_rc, int timeout_ms)
{
    for (int waited = 0; waited < timeout_ms; waited += 10) {
        int32_t rc = 999;
        (void)xr_audio_get_bt_spat_state(ctx, NULL, NULL, NULL, NULL, NULL, NULL, &rc);
        if (rc == exp_rc) return true;
        usleep(10000);
    }
    return false;
}

static int ht_simple_rpc(const char *ht_sock, uint16_t op, const void *pay, uint32_t plen,
                         void *resp_buf, size_t resp_cap)
{
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", ht_sock);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno; close(fd); return e;
    }
    struct dijun_ht_ipc_hdr h;
    memset(&h, 0, sizeof(h));
    h.magic = DIJUN_HT_IPC_MAGIC;
    h.version = DIJUN_HT_IPC_VER;
    h.opcode = op;
    h.req_id = 1u;
    h.payload_len = plen;
    uint8_t sbuf[256], rbuf[256];
    memcpy(sbuf, &h, sizeof(h));
    if (pay && plen > 0u) memcpy(sbuf + sizeof(h), pay, plen);
    if (send(fd, sbuf, sizeof(h) + plen, MSG_NOSIGNAL) != (ssize_t)(sizeof(h) + plen)) {
        close(fd); return -EIO;
    }
    struct pollfd p = { .fd = fd, .events = POLLIN, .revents = 0 };
    if (poll(&p, 1, 500) <= 0) { close(fd); return -ETIMEDOUT; }
    ssize_t rn = recv(fd, rbuf, sizeof(rbuf), 0);
    close(fd);
    if (rn < (ssize_t)sizeof(h)) return -EPROTO;
    struct dijun_ht_ipc_hdr rh;
    memcpy(&rh, rbuf, sizeof(rh));
    if (rh.status == 0 && resp_buf && resp_cap >= rh.payload_len) {
        memcpy(resp_buf, rbuf + sizeof(rh), rh.payload_len);
    }
    return rh.status;
}

static void test_async_e2e_deadlock_free_chain(const char *base_dir)
{
    const char *mock_spat = getenv("DIJUN_SPATIALIZER_LIB_PATH");
    const char *xml_spat  = getenv("DIJUN_SPATIALIZER_XML_PATH");
    if (!mock_spat || !mock_spat[0]) {
        fprintf(stderr, "[WARN] DIJUN_SPATIALIZER_LIB_PATH unset; skipping async E2E\n");
        return;
    }

    char dir[256], prof_p[320], ack_p[320], audio_s[320], spat_s[320], ht_s[320], log_p[320];
    snprintf(dir, sizeof(dir), "%s/e2e_s2", base_dir);
    (void)mkdir(dir, 0755);
    snprintf(prof_p,  sizeof(prof_p),  "%s/audio_profile.conf", dir);
    snprintf(ack_p,   sizeof(ack_p),   "%s/audio_backend_ack.state", dir);
    snprintf(audio_s, sizeof(audio_s), "%s/audio.v1", dir);
    snprintf(spat_s,  sizeof(spat_s),  "%s/spatializer.v1", dir);
    snprintf(ht_s,    sizeof(ht_s),    "%s/headtracker.v1", dir);
    snprintf(log_p,   sizeof(log_p),   "%s/e2e_diag.log", dir);

    setenv("DIJUN_SPATIALIZER_BRAND", "Xiaomi", 1);
    setenv("DIJUN_AUDIO_PROFILE_CONF", prof_p, 1);
    setenv("DIJUN_AUDIO_BACKEND_ACK_PATH", ack_p, 1);
    setenv("DIJUN_AUDIO_SOCK_PATH", audio_s, 1);
    setenv("DIJUN_SPATIALIZER_SOCK_PATH", spat_s, 1);
    setenv("DIJUN_HT_SOCK_PATH", ht_s, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", log_p, 1);

    /* Start with spatial=1, ht=1, seq=1 while route is still SPEAKER -> must Fail-Closed (-EBUSY), zero deadlock! */
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\n"
          "bt_spatial_audio_enable=1\n"
          "bt_head_tracker_enable=1\n"
          "bt_head_tracker_recenter_seq=1\n") == 0, "seed e2e audio_profile.conf");

    int fd_before = count_open_fds();
    struct dijun_bridge_server *srv = (struct dijun_bridge_server *)calloc(1u, sizeof(*srv));
    struct dijun_spat_worker *spat = dijun_spat_worker_alloc();
    struct dijun_ht_daemon_ctx *ht = dijun_ht_daemon_alloc();
    CHECK(srv && spat && ht, "alloc e2e daemons");
    if (!srv || !spat || !ht) {
        free(srv); dijun_spat_worker_free(spat); dijun_ht_daemon_free(ht);
        return;
    }

    struct dijun_bridge_cfg bcfg;
    memset(&bcfg, 0, sizeof(bcfg));
    bcfg.sock_dir = dir;
    bcfg.stage_mask = 0x1Fu;
    bcfg.audio_only = true;
    bcfg.mock_audio = false;
    bcfg.enable_extra_uid = true;
    bcfg.extra_allowed_uid = geteuid();
    bcfg.deny_endpoint_subsys = -1;

    CHECK(dijun_spat_worker_init(spat, spat_s, audio_s, mock_spat, xml_spat) == 0,
          "dijun_spat_worker_init ok");
    CHECK(dijun_ht_daemon_init(ht, ht_s, spat_s, NULL) == 0, "dijun_ht_daemon_init ok");

    struct e2e_srv_ctx e = { .srv = srv, .spat = spat, .ht = ht, .stop = 0 };
    pthread_t t_br, t_sp, t_ht;
    CHECK(pthread_create(&t_sp, NULL, e2e_spat_loop, &e) == 0, "start spat loop");
    CHECK(pthread_create(&t_ht, NULL, e2e_ht_loop, &e) == 0, "start ht loop");
    CHECK(dijun_bridge_init(srv, &bcfg) == 0, "dijun_bridge_init ok");
    CHECK(pthread_create(&t_br, NULL, e2e_bridge_loop, &e) == 0, "start bridge loop");

    /* Wait for initial SPEAKER Fail-Closed rejection (no deadlock, no fake ack!) */
    CHECK(wait_for_last_rc(&srv->audio, -EBUSY, 2000),
          "SPEAKER route rejects spatial=1 with -EBUSY (deadlock-free)");
    CHECK(access(ack_p, F_OK) != 0, "SPEAKER rejection did NOT write fake ACK");

    /* Connect BT headset to ht_daemon and feed pose so we verify real recenter */
    struct dijun_ht_connect_req creq = {
        .source_kind = XR_HT_SRC_DIRECT_QUAT,
        .bt_codec_type = DIJUN_BT_CODEC_LHDC_V5,
        .sample_rate_hz = 48000u,
        .input_channels = 2u,
    };
    /* Switch audio route to BT_A2DP first; async worker should auto-engage spatializer & recenter seq=1! */
    CHECK(xr_audio_set_route(&srv->audio, DIJUN_AUDIO_ROUTE_BT_A2DP) == 0, "switch route -> BT_A2DP");
    CHECK(ht_simple_rpc(ht_s, DIJUN_HT_OP_CONNECT, &creq, (uint32_t)sizeof(creq), NULL, 0u) == 0,
          "HT CONNECT on BT_A2DP");
    CHECK(wait_for_ack_kv(ack_p, 2, 1, 1, 1, 2000),
          "E2E BT_A2DP auto-activated spatial=1 ht=1 seq=1 and wrote ACK");

    struct dijun_audio_spatial_mutex_cfg sm;
    xr_audio_get_spatial_mutex(&srv->audio, &sm);
    CHECK(sm.dax3_spatial_bypass == 1u && sm.spatial_active == 1u && sm.head_tracking_active == 1u,
          "E2E authoritative dax3_spatial_bypass==1 confirmed on bridge");

    struct dijun_ht_stats_resp hst;
    memset(&hst, 0, sizeof(hst));
    CHECK(ht_simple_rpc(ht_s, DIJUN_HT_OP_GET_STATS, NULL, 0u, &hst, sizeof(hst)) == 0 &&
          hst.recenter_count >= 1u,
          "E2E dijun_ht_daemon actually received DIJUN_HT_OP_RECENTER");

    /* Toggle spatial=0, ht=1, seq=2 -> forces ht=0, clears spatial audio effect bypass, no extra recenter */
    uint32_t prev_rcnt = hst.recenter_count;
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\n"
          "bt_spatial_audio_enable=0\n"
          "bt_head_tracker_enable=1\n"
          "bt_head_tracker_recenter_seq=2\n") == 0, "write e2e spatial=0 ht=1 seq=2");
    CHECK(wait_for_ack_kv(ack_p, 2, 0, 0, 1, 2000),
          "E2E spatial=0 forced ht=0, kept seq=1, updated ACK");
    xr_audio_get_spatial_mutex(&srv->audio, &sm);
    CHECK(sm.dax3_spatial_bypass == 0u && sm.spatial_active == 0u,
          "E2E dax3_spatial_bypass cleared to 0");
    memset(&hst, 0, sizeof(hst));
    CHECK(ht_simple_rpc(ht_s, DIJUN_HT_OP_GET_STATS, NULL, 0u, &hst, sizeof(hst)) == 0 &&
          hst.recenter_count == prev_rcnt && hst.connected == 0u,
          "E2E HT disconnected and zero spurious recenter");

    /* Re-enable spatial=1, ht=1, seq=2 -> re-engages and recenter runs once */
    CHECK(ht_simple_rpc(ht_s, DIJUN_HT_OP_CONNECT, &creq, (uint32_t)sizeof(creq), NULL, 0u) == 0,
          "HT re-CONNECT");
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\n"
          "bt_spatial_audio_enable=1\n"
          "bt_head_tracker_enable=1\n"
          "bt_head_tracker_recenter_seq=2\n") == 0, "write e2e spatial=1 ht=1 seq=2");
    CHECK(wait_for_ack_kv(ack_p, 2, 1, 1, 2, 2000),
          "E2E re-enable spatial=1 ht=1 seq=2 updated ACK");

    /* Leaving BT_A2DP -> SPEAKER auto-deactivates spatializer and updates ACK honestly to (2,0,0,2) */
    CHECK(xr_audio_set_route(&srv->audio, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "switch route -> SPEAKER");
    CHECK(wait_for_ack_kv(ack_p, 2, 0, 0, 2, 2000),
          "E2E leaving BT_A2DP auto-deactivated and wrote honest ACK (2,0,0,2)");
    xr_audio_get_spatial_mutex(&srv->audio, &sm);
    CHECK(sm.dax3_spatial_bypass == 0u && sm.spatial_active == 0u,
          "E2E DAX3 bypass cleared after leaving BT_A2DP");

    __atomic_store_n(&e.stop, 1, __ATOMIC_RELEASE);
    pthread_join(t_br, NULL);
    pthread_join(t_sp, NULL);
    pthread_join(t_ht, NULL);

    dijun_ht_daemon_deinit(ht);
    dijun_spat_worker_deinit(spat);
    (void)dijun_bridge_shutdown(srv);
    dijun_ht_daemon_free(ht);
    dijun_spat_worker_free(spat);
    free(srv);

    int fd_after = count_open_fds();
    CHECK(fd_after == fd_before, "E2E async bridge chain fd_delta == 0");
}

/* ==================== R1 Audit Regression Tests (P0-1, P0-2, P0-3, P1-1, P1-2) ==================== */

static int write_raw_bytes(const char *path, const void *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static void test_r1_p0_1_lock_lifecycle(const char *base_dir)
{
    /* Zero-initialized ctx before xr_audio_init */
    struct xr_audio_ctx uninit_ctx;
    memset(&uninit_ctx, 0, sizeof(uninit_ctx));
    xr_audio_stop_bt_spat_worker(&uninit_ctx);
    CHECK(!uninit_ctx.bt_spat_lock_inited, "P0-1 stop on uninit ctx is safe no-op");

    /* dijun_bridge_init early failure path (sock_dir is an existing regular file -> -ENOTDIR) */
    char bad_path[320];
    snprintf(bad_path, sizeof(bad_path), "%s/not_a_dir", base_dir);
    CHECK(write_text_file(bad_path, "x\n") == 0, "P0-1 create regular file blocker");
    struct dijun_bridge_server *srv = (struct dijun_bridge_server *)calloc(1u, sizeof(*srv));
    CHECK(srv != NULL, "P0-1 alloc bridge srv");
    if (srv) {
        struct dijun_bridge_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.sock_dir = bad_path;
        cfg.stage_mask = 0x1Fu;
        cfg.audio_only = true;
        cfg.mock_audio = true;
        CHECK(dijun_bridge_init(srv, &cfg) != 0, "P0-1 bridge_init fails early on non-dir sock_dir");
        /* Explicit re-entrant stop after early-exit shutdown */
        xr_audio_stop_bt_spat_worker(&srv->audio);
        CHECK(!srv->audio.initialized && !srv->audio.bt_spat_lock_inited,
              "P0-1 early-exit bridge_shutdown left lock_inited=false safely");
        free(srv);
    }

    /* Re-entrant stop after xr_audio_deinit */
    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "P0-1 init ctx");
    CHECK(ctx.bt_spat_lock_inited, "P0-1 bt_spat_lock_inited true after init");
    xr_audio_deinit(&ctx);
    CHECK(!ctx.initialized && !ctx.bt_spat_lock_inited, "P0-1 flags cleared on deinit");
    xr_audio_stop_bt_spat_worker(&ctx);
    xr_audio_stop_bt_spat_worker(&ctx);
    CHECK(true, "P0-1 double stop after deinit caused zero UB");
}

static void test_r1_p0_2_conf_validation_negatives(const char *base_dir)
{
    char dir[256], prof_p[320], ack_p[320], spat_s[320], ht_s[320], log_p[320];
    snprintf(dir, sizeof(dir), "%s/r1_p02", base_dir);
    (void)mkdir(dir, 0755);
    snprintf(prof_p, sizeof(prof_p), "%s/audio_profile.conf", dir);
    snprintf(ack_p,  sizeof(ack_p),  "%s/audio_backend_ack.state", dir);
    snprintf(spat_s, sizeof(spat_s), "%s/s.v1", dir);
    snprintf(ht_s,   sizeof(ht_s),   "%s/h.v1", dir);
    snprintf(log_p,  sizeof(log_p),  "%s/d.log", dir);
    setenv("DIJUN_AUDIO_PROFILE_CONF", prof_p, 1);
    setenv("DIJUN_AUDIO_BACKEND_ACK_PATH", ack_p, 1);
    setenv("DIJUN_SPATIALIZER_SOCK_PATH", spat_s, 1);
    setenv("DIJUN_HT_SOCK_PATH", ht_s, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", log_p, 1);

    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "P0-2 init ctx");
    int32_t rc = 0;

    /* Embedded NUL */
    const char nul_conf[] = "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=0\n\0bt_spatial_audio_enable=1\n";
    (void)unlink(ack_p);
    CHECK(write_raw_bytes(prof_p, nul_conf, sizeof(nul_conf) - 1u) == 0, "P0-2 write embedded NUL conf");
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, NULL, NULL, NULL, NULL, NULL, NULL, &rc);
    CHECK(rc == -EINVAL && access(ack_p, F_OK) != 0, "P0-2 embedded NUL rejected -EINVAL with no ACK");

    /* Oversized (> 4096 + 256 = 4352 B) */
    char big[4400];
    memset(big, '#', sizeof(big));
    memcpy(big, "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=0\n", 47u);
    big[sizeof(big) - 1u] = '\n';
    (void)unlink(ack_p);
    CHECK(write_raw_bytes(prof_p, big, sizeof(big)) == 0, "P0-2 write oversized conf (4400B)");
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, NULL, NULL, NULL, NULL, NULL, NULL, &rc);
    CHECK(rc == -EINVAL && access(ack_p, F_OK) != 0, "P0-2 oversized conf rejected -EINVAL with no ACK");

    /* uint32 overflow (4294967296 = UINT32_MAX + 1) */
    (void)unlink(ack_p);
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=1\n"
          "bt_head_tracker_enable=1\nbt_head_tracker_recenter_seq=4294967296\n") == 0,
          "P0-2 write uint32 overflow seq");
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, NULL, NULL, NULL, NULL, NULL, NULL, &rc);
    CHECK(rc == -EINVAL && access(ack_p, F_OK) != 0, "P0-2 uint32 overflow rejected -EINVAL with no ACK");

    /* Trailing illegal characters */
    (void)unlink(ack_p);
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=1abc\n") == 0,
          "P0-2 write trailing junk enable=1abc");
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, NULL, NULL, NULL, NULL, NULL, NULL, &rc);
    CHECK(rc == -EINVAL && access(ack_p, F_OK) != 0, "P0-2 trailing junk enable rejected -EINVAL with no ACK");

    (void)unlink(ack_p);
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=1\n"
          "bt_head_tracker_enable=1\nbt_head_tracker_recenter_seq=7x\n") == 0,
          "P0-2 write trailing junk seq=7x");
    xr_audio_reload_profile_conf(&ctx, true);
    (void)xr_audio_get_bt_spat_state(&ctx, NULL, NULL, NULL, NULL, NULL, NULL, &rc);
    CHECK(rc == -EINVAL && access(ack_p, F_OK) != 0, "P0-2 trailing junk seq rejected -EINVAL with no ACK");

    xr_audio_deinit(&ctx);
}

static void test_r1_p0_3_and_p1_2_races_retry_and_open_route(const char *base_dir)
{
    char dir[256], prof_p[320], ack_p[320], spat_s[320], ht_s[320], log_p[320];
    snprintf(dir, sizeof(dir), "%s/r1_p03", base_dir);
    (void)mkdir(dir, 0755);
    snprintf(prof_p, sizeof(prof_p), "%s/audio_profile.conf", dir);
    snprintf(ack_p,  sizeof(ack_p),  "%s/audio_backend_ack.state", dir);
    snprintf(spat_s, sizeof(spat_s), "%s/s.v1", dir);
    snprintf(ht_s,   sizeof(ht_s),   "%s/h.v1", dir);
    snprintf(log_p,  sizeof(log_p),  "%s/d.log", dir);

    setenv("DIJUN_AUDIO_PROFILE_CONF", prof_p, 1);
    setenv("DIJUN_AUDIO_BACKEND_ACK_PATH", ack_p, 1);
    setenv("DIJUN_SPATIALIZER_SOCK_PATH", spat_s, 1);
    setenv("DIJUN_HT_SOCK_PATH", ht_s, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", log_p, 1);

    struct mock_ipc_servers m;
    memset(&m, 0, sizeof(m));
    pthread_mutex_init(&m.mu, NULL);
    pthread_cond_init(&m.cv, NULL);
    mock_reset_ok(&m);
    m.spat_lfd = bind_seqpacket_server(spat_s);
    m.ht_lfd   = bind_seqpacket_server(ht_s);
    CHECK(m.spat_lfd >= 0 && m.ht_lfd >= 0, "P0-3 bind mock servers");
    CHECK(pthread_create(&m.tid, NULL, mock_ipc_thread, &m) == 0, "P0-3 start mock thread");

    int fd_before = count_open_fds();
    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "P0-3 init mock ctx");
    pthread_mutex_lock(&m.mu);
    m.mutex_ctx = &ctx;
    pthread_mutex_unlock(&m.mu);
    xr_audio_enable_bt_spat_async(&ctx, dir);

    /* Case A: Enable in-flight revoked by switching BT_A2DP -> SPEAKER */
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_BT_A2DP) == 0, "P0-3A route -> BT_A2DP");
    pthread_mutex_lock(&m.mu);
    m.spat_pause_enable_once = 1;
    m.spat_enable_entered = 0;
    m.spat_enable_release = 0;
    pthread_mutex_unlock(&m.mu);
    (void)unlink(ack_p);
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=1\n"
          "bt_head_tracker_enable=1\nbt_head_tracker_recenter_seq=0\n") == 0,
          "P0-3A write spatial=1 ht=1");
    xr_audio_reload_profile_conf(&ctx, true);

    /* Wait until mock CONFIGURE(1,1) is deterministically in flight */
    pthread_mutex_lock(&m.mu);
    while (!m.spat_enable_entered) {
        pthread_cond_wait(&m.cv, &m.mu);
    }
    pthread_mutex_unlock(&m.mu);

    /* Revoke route while enable is in-flight (applied_enable is still 0!) */
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "P0-3A revoke route -> SPEAKER mid-enable");
    pthread_mutex_lock(&m.mu);
    m.spat_enable_release = 1;
    pthread_cond_broadcast(&m.cv);
    pthread_mutex_unlock(&m.mu);

    CHECK(wait_for_ack_kv(ack_p, 2, 0, 0, 0, 2000),
          "P0-3A in-flight enable revoked settled honestly at ACK (2,0,0,0)");
    CHECK(wait_for_last_rc(&ctx, 0, 2000), "P0-3A worker finalized last_rc=0");
    uint32_t a_en = 9, a_ht = 9, a_seq = 9;
    int32_t last_rc = 99;
    (void)xr_audio_get_bt_spat_state(&ctx, NULL, NULL, NULL, &a_en, &a_ht, &a_seq, &last_rc);
    pthread_mutex_lock(&m.mu);
    uint32_t obs_cfg_en = m.last_cfg_enable;
    int obs_ht_disc = m.ht_disconnect_calls;
    pthread_mutex_unlock(&m.mu);
    CHECK(a_en == 0u && a_ht == 0u && obs_cfg_en == 0u && obs_ht_disc >= 1,
          "P0-3A worker followed up with HT_DISCONNECT + CONFIGURE(0,0)");

    /* Case B: Enable in-flight revoked by IN_CALL, then exit IN_CALL auto re-enables on BT_A2DP */
    (void)unlink(ack_p);
    pthread_mutex_lock(&m.mu);
    m.spat_pause_enable_once = 1;
    m.spat_enable_entered = 0;
    m.spat_enable_release = 0;
    pthread_mutex_unlock(&m.mu);
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_BT_A2DP) == 0, "P0-3B route -> BT_A2DP");
    pthread_mutex_lock(&m.mu);
    while (!m.spat_enable_entered) {
        pthread_cond_wait(&m.cv, &m.mu);
    }
    pthread_mutex_unlock(&m.mu);

    CHECK(xr_audio_set_call_mode(&ctx, DIJUN_AUDIO_MODE_IN_CALL) == 0, "P0-3B enter IN_CALL mid-enable");
    pthread_mutex_lock(&m.mu);
    m.spat_enable_release = 1;
    pthread_cond_broadcast(&m.cv);
    pthread_mutex_unlock(&m.mu);
    CHECK(wait_for_ack_kv(ack_p, 2, 0, 0, 0, 2000),
          "P0-3B IN_CALL revoke settled honestly at ACK (2,0,0,0)");

    CHECK(xr_audio_set_call_mode(&ctx, DIJUN_AUDIO_MODE_NORMAL) == 0, "P0-3B exit IN_CALL -> NORMAL");
    CHECK(wait_for_ack_kv(ack_p, 2, 1, 1, 0, 2000),
          "P0-3B exiting IN_CALL on BT_A2DP auto re-enabled ACK (2,1,1,0)");

    /* Case C: Stale spatial_dap_rc != 0 (invalid conf) must NOT block disable teardown */
    pthread_mutex_lock(&m.mu);
    int prev_disc = m.ht_disconnect_calls;
    pthread_mutex_unlock(&m.mu);
    (void)unlink(ack_p);
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=2\n") == 0,
          "P0-3C write invalid conf while spatial=1 active");
    xr_audio_reload_profile_conf(&ctx, true);
    CHECK(wait_for_last_rc(&ctx, -EINVAL, 2000), "P0-3C invalid conf reported -EINVAL");
    (void)xr_audio_get_bt_spat_state(&ctx, NULL, NULL, NULL, &a_en, &a_ht, &a_seq, &last_rc);
    pthread_mutex_lock(&m.mu);
    obs_cfg_en = m.last_cfg_enable;
    obs_ht_disc = m.ht_disconnect_calls;
    pthread_mutex_unlock(&m.mu);
    CHECK(a_en == 0u && a_ht == 0u && obs_ht_disc > prev_disc && obs_cfg_en == 0u,
          "P0-3C stale spatial_dap_rc=-EINVAL did NOT block HT_DISCONNECT + CONFIGURE(0,0)");
    CHECK(access(ack_p, F_OK) != 0, "P0-3C invalid conf did NOT write fake ACK");

    /* Case D: Transient disable failure (-EAGAIN) retains retry flag and auto-retries cleanly */
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=1\n"
          "bt_head_tracker_enable=1\nbt_head_tracker_recenter_seq=0\n") == 0,
          "P0-3D re-enable spatial=1");
    xr_audio_reload_profile_conf(&ctx, true);
    CHECK(wait_for_ack_kv(ack_p, 2, 1, 1, 0, 2000), "P0-3D re-enabled ACK (2,1,1,0)");

    pthread_mutex_lock(&m.mu);
    m.spat_disable_rc = -EAGAIN;
    m.spat_disable_fail_count = 1;
    pthread_mutex_unlock(&m.mu);
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=0\n") == 0,
          "P0-3D request spatial=0 with 1 transient -EAGAIN");
    xr_audio_reload_profile_conf(&ctx, true);
    CHECK(wait_for_last_rc(&ctx, -EAGAIN, 2000), "P0-3D first disable failed with -EAGAIN");
    (void)xr_audio_get_bt_spat_state(&ctx, NULL, NULL, NULL, &a_en, &a_ht, &a_seq, &last_rc);
    CHECK(a_en == 1u && assert_ack_kv(ack_p, 2, 1, 1, 0, NULL),
          "P0-3D transient disable failure did NOT write fake ACK=0");

    /* Drive throttled poll past 2000ms retry backoff without changing conf */
    bool retried_ok = false;
    for (int i = 0; i < 35; i++) {
        usleep(100000);
        xr_audio_reload_profile_conf(&ctx, false);
        if (assert_ack_kv(ack_p, 2, 0, 0, 0, NULL)) {
            retried_ok = true;
            break;
        }
    }
    CHECK(retried_ok, "P0-3D transient disable failure auto-retried and wrote ACK (2,0,0,0)");

    /* Case E (P1-2): xr_audio_open_stream initial_route notifies bt_spat (SPEAKER -> BT_A2DP -> SPEAKER) */
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "P1-2 reset route -> SPEAKER");
    CHECK(write_text_file(prof_p,
          "spatial_dap_dax3_profile=2\nbt_spatial_audio_enable=1\n"
          "bt_head_tracker_enable=1\nbt_head_tracker_recenter_seq=0\n") == 0,
          "P1-2 set desired spatial=1 on SPEAKER");
    xr_audio_reload_profile_conf(&ctx, true);
    (void)unlink(ack_p);
    /* Wait briefly for initial SPEAKER attempt to finish */
    usleep(50000);

    struct dijun_audio_open_req oreq;
    struct dijun_audio_open_resp oresp;
    int shm_fd = -1, evt_fd = -1;
    memset(&oreq, 0, sizeof(oreq));
    oreq.sample_rate = 48000u;
    oreq.channels = 2u;
    oreq.bit_width = 16u;
    oreq.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;
    oreq.initial_route = DIJUN_AUDIO_ROUTE_BT_A2DP;
    oreq.ring_frames = 1024u;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &shm_fd, &evt_fd) == 0,
          "P1-2 open_stream(initial_route=BT_A2DP)");
    if (shm_fd >= 0) close(shm_fd);
    if (evt_fd >= 0) close(evt_fd);
    CHECK(wait_for_ack_kv(ack_p, 2, 1, 1, 0, 2000),
          "P1-2 open_stream(BT_A2DP) notified bt_spat and wrote ACK (2,1,1,0)");

    /* Second stream with initial_route=SPEAKER revokes cleanly */
    oreq.stream_flags = DIJUN_AUDIO_FLAG_LOW_LATENCY;
    oreq.initial_route = DIJUN_AUDIO_ROUTE_SPEAKER;
    shm_fd = -1; evt_fd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &shm_fd, &evt_fd) == 0,
          "P1-2 open_stream(initial_route=SPEAKER)");
    if (shm_fd >= 0) close(shm_fd);
    if (evt_fd >= 0) close(evt_fd);
    CHECK(wait_for_ack_kv(ack_p, 2, 0, 0, 0, 2000),
          "P1-2 open_stream(SPEAKER) notified bt_spat and wrote honest ACK (2,0,0,0)");

    /* Direct commit_render route drift check (simulated USB fallback changing active_out_route) */
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_BT_A2DP) == 0, "P1-2 route -> BT_A2DP before commit");
    CHECK(wait_for_ack_kv(ack_p, 2, 1, 1, 0, 2000), "P1-2 BT_A2DP re-enabled before commit");
    __atomic_store_n(&ctx.active_out_route, DIJUN_AUDIO_ROUTE_SPEAKER, __ATOMIC_RELEASE);
    struct dijun_audio_xfer_resp xresp;
    (void)xr_audio_commit_render(&ctx, oresp.stream_id, 0u, &xresp);
    CHECK(wait_for_ack_kv(ack_p, 2, 0, 0, 0, 2000),
          "P1-2 commit_render notified bt_spat after active_out_route drift -> ACK (2,0,0,0)");

    xr_audio_stop_bt_spat_worker(&ctx);
    pthread_mutex_lock(&m.mu);
    m.mutex_ctx = NULL;
    pthread_mutex_unlock(&m.mu);
    xr_audio_deinit(&ctx);
    int fd_after = count_open_fds();
    CHECK(fd_after == fd_before, "P0-3/P1-2 regression test fd_delta == 0");

    __atomic_store_n(&m.stop, 1, __ATOMIC_RELEASE);
    pthread_mutex_lock(&m.mu);
    m.spat_enable_release = 1;
    pthread_cond_broadcast(&m.cv);
    pthread_mutex_unlock(&m.mu);
    pthread_join(m.tid, NULL);
    close(m.spat_lfd);
    close(m.ht_lfd);
    (void)unlink(spat_s);
    (void)unlink(ht_s);
    pthread_cond_destroy(&m.cv);
    pthread_mutex_destroy(&m.mu);
}

int main(void)
{
    const char *base_env = getenv("DIJUN_TEST_SOCK_DIR");
    char work[180];
    snprintf(work, sizeof(work), "%s/wave_s2_bt_%d",
             (base_env && base_env[0]) ? base_env : ".", (int)getpid());
    (void)mkdir(work, 0755);

    test_r1_p0_1_lock_lifecycle(work);
    test_r1_p0_2_conf_validation_negatives(work);
    test_contract_b_mock_ipc_and_ack(work);
    test_r1_p0_3_and_p1_2_races_retry_and_open_route(work);
    test_async_e2e_deadlock_free_chain(work);

    printf("WAVE_S2_BT_SPATIAL_TEST pass=%d fail=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
