/* SPDX-License-Identifier: Apache-2.0
 * test_b000030_t2_ctrl_agent_display_color.c - 3-Mode Host Verification Suite (Normal/ASan/TSan)
 * for b000030 Track-2 dijun_ctrl_agent color_mode_preset, no-dbi_raw=0, auto primary sync,
 * and display_color_runtime.state readback IPC contract.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_ctrl_agent.h"
#include "dijun_log_ipc.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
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
    if (cond) { \
        g_pass++; \
        printf("[PASS] %s\n", (msg)); \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    while (readdir(d) != NULL) cnt++;
    closedir(d);
    return cnt - 3;
}

static int read_file_str(const char *path, char *out, size_t cap) {
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, cap - 1U);
    close(fd);
    if (n < 0) return -1;
    out[n] = '\0';
    return (int)n;
}

static void write_file_str(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        (void)write(fd, s, strlen(s));
        close(fd);
    }
}

static int send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else return -1;
    }
    return 0;
}

static int recv_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t r = recv(fd, p + off, len - off, 0);
        if (r > 0) off += (size_t)r;
        else if (r < 0 && errno == EINTR) continue;
        else return -1;
    }
    return 0;
}

static int ipc_call(const char *sock_path, uint16_t opcode, const char *payload,
                    char *resp_out, size_t resp_cap, int32_t *status_out) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    dijun_ipc_hdr_t req;
    memset(&req, 0, sizeof(req));
    req.magic = DIJUN_IPC_MAGIC;
    req.version = DIJUN_IPC_VERSION;
    req.opcode = opcode;
    req.payload_len = payload ? (uint32_t)strlen(payload) : 0U;
    if (send_all(fd, &req, sizeof(req)) != 0 ||
        (req.payload_len > 0U && send_all(fd, payload, req.payload_len) != 0)) {
        close(fd);
        return -EIO;
    }
    dijun_ipc_hdr_t hdr;
    if (recv_all(fd, &hdr, sizeof(hdr)) != 0 || hdr.magic != DIJUN_IPC_MAGIC) {
        close(fd);
        return -EPROTO;
    }
    if (status_out) *status_out = hdr.status;
    if (hdr.payload_len >= resp_cap) {
        close(fd);
        return -ENOSPC;
    }
    if (hdr.payload_len > 0U && recv_all(fd, resp_out, hdr.payload_len) != 0) {
        close(fd);
        return -EIO;
    }
    resp_out[hdr.payload_len] = '\0';
    close(fd);
    return 0;
}

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t cmd;
    uint32_t ambient_lux;
    uint8_t  prox_near;
    uint8_t  force_off;
    uint8_t  battery_pct;
    uint8_t  charging;
    uint32_t dwell_ms;
    uint32_t shift_step;
    uint64_t timestamp_ns;
} test_aod_wire_msg_t;

static int bind_aod_dgram_sock(const char *path) {
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);
    unlink(path);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

typedef struct {
    dijun_ctrl_server_t *srv;
} srv_arg_t;

static void *srv_thread(void *arg) {
    (void)dijun_ctrl_server_run(((srv_arg_t *)arg)->srv);
    return NULL;
}

typedef struct {
    const char *sock_path;
    int tid;
    int ok_cnt;
} stress_ctx_t;

static void *ipc_stress_worker(void *arg) {
    stress_ctx_t *c = (stress_ctx_t *)arg;
    for (int i = 0; i < 8; ++i) {
        char req[128];
        char resp[4096] = "";
        int32_t st = -1;
        snprintf(req, sizeof(req), "action=set_feature\nfeature=%u\nvalue=%d\n",
                 (unsigned)DIJUN_WAVE_H2_FEAT_COLOR_MODE_PRESET, (c->tid + i) & 3);
        if (ipc_call(c->sock_path, DIJUN_OP_WAVE_H2_DISPLAY, req, resp, sizeof(resp), &st) == 0 &&
            st == 0 && strstr(resp, "\"ok\":true") != NULL &&
            strstr(resp, "\"dispCie2015Source\":\"vendor_o2s\"") != NULL) {
            c->ok_cnt++;
        }
    }
    return NULL;
}

int main(void) {
    int fd_before = count_open_fds();

    /* 1. Policy validation, backward-compat missing keys, and no-dbi_raw=0 formatting */
    {
        char err[160] = "";
        dijun_ctrl_display_policy_t pol;
        CHECK(dijun_ctrl_parse_display_policy("dbi_enable=1\n", &pol, err, sizeof(err)) == 0 &&
              pol.color_mode_preset == 0U && pol.multi_screen_same_color == 1U &&
              pol.dbi_raw == 0U,
              "P1: missing color_mode_preset defaults to 0 (backward compatible)");
        CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "color_mode_preset=3\n", err, sizeof(err)) == 0,
              "P2: color_mode_preset=3 accepted");
        CHECK(dijun_ctrl_validate_conf("mi_disp_policy.conf", "color_mode_preset=4\n", err, sizeof(err)) == -ERANGE,
              "P3: color_mode_preset=4 rejected (-ERANGE)");

        char fmt[512] = "";
        pol.color_mode_preset = 2U;
        pol.dbi_raw = 0U;
        CHECK(dijun_ctrl_format_display_policy(&pol, fmt, sizeof(fmt)) > 0 &&
              strstr(fmt, "color_mode_preset=2\n") != NULL &&
              strstr(fmt, "dbi_raw=") == NULL,
              "P4: dbi_raw=0 omitted from formatted mi_disp_policy.conf");

        pol.dbi_raw = 36U;
        CHECK(dijun_ctrl_format_display_policy(&pol, fmt, sizeof(fmt)) > 0 &&
              strstr(fmt, "dbi_raw=36\n") != NULL,
              "P5: explicit dbi_raw=36 emitted when active");
    }

    /* 2. E2E IPC: cold-start self-seed COLOR_UPDATE, absent-runtime T4-R2 JSON, runtime readback */
    const char *tmp_base = getenv("TMPDIR");
    if (!tmp_base || !tmp_base[0]) tmp_base = "/tmp";
    char tmpl[160];
    snprintf(tmpl, sizeof(tmpl), "%s/b30_t2_ctrl_XXXXXX", tmp_base);
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "Setup: mkdtemp");
    if (!root) return 1;

    char vendor_dir[192], disp_dir[192], sysfs_dir[192], sock_path[108], aod_sock[108];
    snprintf(vendor_dir, sizeof(vendor_dir), "%s/vendor", root);
    snprintf(disp_dir, sizeof(disp_dir), "%s/display", root);
    snprintf(sysfs_dir, sizeof(sysfs_dir), "%s/sys", root);
    snprintf(sock_path, sizeof(sock_path), "%s/ctrl.sock", root);
    snprintf(aod_sock, sizeof(aod_sock), "%s/aod.sock", root);
    mkdir(vendor_dir, 0755);
    mkdir(disp_dir, 0755);
    mkdir(sysfs_dir, 0755);

    int aod_rx_fd = bind_aod_dgram_sock(aod_sock);
    CHECK(aod_rx_fd >= 0, "Setup: bind mock composer_host aod_ipc.sock");

    /* Plant mirror ONLY (no primary mi_disp_policy.conf, NO display_color_runtime.state yet) */
    char mpath[256], ppath[256], rtpath[256];
    snprintf(mpath, sizeof(mpath), "%s/mi_disp_policy.conf", vendor_dir);
    snprintf(ppath, sizeof(ppath), "%s/mi_disp_policy.conf", disp_dir);
    snprintf(rtpath, sizeof(rtpath), "%s/display_color_runtime.state", disp_dir);
    write_file_str(mpath, "multi_screen_same_color=1\ncolor_mode_preset=1\ndbi_enable=1\n");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vendor_dir);
    snprintf(cfg.display_policy_dir, sizeof(cfg.display_policy_dir), "%s", disp_dir);
    snprintf(cfg.aod_ipc_sock, sizeof(cfg.aod_ipc_sock), "%s", aod_sock);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sysfs_dir);
    cfg.policy.has_explicit_uid = 1;
    cfg.policy.explicit_uid = getuid();
    cfg.policy.require_cmdline_for_explicit = 0;
    cfg.policy.require_peersec = 0;
    cfg.idle_timeout_ms = 5000U;

    int lfd = dijun_ctrl_bind_unix_socket(sock_path, 0600);
    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    srv_arg_t sarg = { .srv = srv };
    pthread_t sthr;
    CHECK(pthread_create(&sthr, NULL, srv_thread, &sarg) == 0, "Setup: spawn ctrl server");

    /* P1-3A: Cold-start GET_STATE auto-seeds primary from mirror, emits COLOR_UPDATE datagram,
     * and when display_color_runtime.state is ABSENT omits misleading dispCie2015* details! */
    char resp[4096] = "";
    int32_t st = -1;
    CHECK(ipc_call(sock_path, DIJUN_OP_GET_STATE, NULL, resp, sizeof(resp), &st) == 0 && st == 0,
          "E1a: cold-start GET_STATE succeeds (mirror->primary seed, runtime absent)");
    CHECK(strstr(resp, "\"dispColorModePreset\":1") != NULL &&
          strstr(resp, "\"dispPolicySynced\":true") != NULL &&
          strstr(resp, "\"dispRuntimeStatePresent\":false") != NULL &&
          strstr(resp, "\"dispRuntimePolicySynced\":false") != NULL &&
          strstr(resp, "\"policy_synced\":true") != NULL &&
          strstr(resp, "\"dispCie2015Active\"") == NULL &&
          strstr(resp, "\"dispCie2015Source\"") == NULL &&
          strstr(resp, "\"dispCie2015LutFile\"") == NULL &&
          strstr(resp, "\"dispDcHwSupported\"") == NULL &&
          strstr(resp, "\"dispFlatmodeHwSupported\"") == NULL &&
          strstr(resp, "\"dispDbiHwVal\"") == NULL &&
          strstr(resp, "\"dispAmbientCctK\"") == NULL,
          "E1b: P1-3 absent runtime omits misleading dispCie2015* details & exposes policy_synced (T4-R2 aligned)");

    test_aod_wire_msg_t rx_seed;
    memset(&rx_seed, 0, sizeof(rx_seed));
    ssize_t rn_seed = recv(aod_rx_fd, &rx_seed, sizeof(rx_seed), 0);
    CHECK(rn_seed == 32 && rx_seed.magic == 0x44414F44U && rx_seed.version == 1U && rx_seed.cmd == 11U,
          "E1c: P1-3 mirror->primary self-seed sends 32B COLOR_UPDATE datagram to composer_host");

    char pbuf[512] = "";
    CHECK(read_file_str(ppath, pbuf, sizeof(pbuf)) > 0 &&
          strstr(pbuf, "color_mode_preset=1\n") != NULL &&
          strstr(pbuf, "dbi_raw=0") == NULL,
          "E1d: primary /data/vendor/display/mi_disp_policy.conf auto-synced without dbi_raw=0");

    /* P1-3B: Cold-start with NEITHER primary nor mirror seeds canonical defaults & sends COLOR_UPDATE */
    unlink(ppath);
    unlink(mpath);
    resp[0] = '\0';
    CHECK(ipc_call(sock_path, DIJUN_OP_GET_STATE, NULL, resp, sizeof(resp), &st) == 0 && st == 0 &&
          strstr(resp, "\"dispColorModePreset\":0") != NULL &&
          strstr(resp, "\"dispPolicySynced\":true") != NULL &&
          strstr(resp, "\"dispRuntimeStatePresent\":false") != NULL &&
          strstr(resp, "\"policy_synced\":true") != NULL &&
          strstr(resp, "\"dispCie2015Source\"") == NULL,
          "E1e: P1-3 empty cold-boot GET_STATE seeds canonical defaults & omits absent runtime details");
    memset(&rx_seed, 0, sizeof(rx_seed));
    rn_seed = recv(aod_rx_fd, &rx_seed, sizeof(rx_seed), 0);
    CHECK(rn_seed == 32 && rx_seed.magic == 0x44414F44U && rx_seed.cmd == 11U,
          "E1f: P1-3 empty cold-boot default self-seed also sends 32B COLOR_UPDATE datagram");

    /* WAVE_H2_DISPLAY status while runtime absent also omits misleading dispCie2015* details */
    resp[0] = '\0';
    CHECK(ipc_call(sock_path, DIJUN_OP_WAVE_H2_DISPLAY, "action=status\n",
                   resp, sizeof(resp), &st) == 0 && st == 0 &&
          strstr(resp, "\"dispRuntimeStatePresent\":false") != NULL &&
          strstr(resp, "\"dispRuntimePolicySynced\":false") != NULL &&
          strstr(resp, "\"policy_synced\":true") != NULL &&
          strstr(resp, "\"dispCie2015Active\"") == NULL,
          "E1g: P1-3 WAVE_H2_DISPLAY status omits dispCie2015* when runtime absent");

    /* Now plant display_color_runtime.state (present=1, policy_synced=1) and verify full fields */
    write_file_str(ppath, "multi_screen_same_color=1\ncolor_mode_preset=1\ndbi_enable=1\n");
    write_file_str(rtpath,
        "cie2015_active=1\n"
        "cie2015_source=vendor_o2s\n"
        "cie2015_lut_file=miLut_16.txt\n"
        "dc_hw_supported=0\n"
        "flatmode_hw_supported=0\n"
        "dbi_hw_val=32\n"
        "ambient_cct_k=5200\n"
        "policy_synced=1\n");

    resp[0] = '\0';
    CHECK(ipc_call(sock_path, DIJUN_OP_GET_STATE, NULL, resp, sizeof(resp), &st) == 0 && st == 0,
          "E2a: GET_STATE succeeds with runtime state present");
    CHECK(strstr(resp, "\"dispColorModePreset\":1") != NULL &&
          strstr(resp, "\"dispPolicySynced\":true") != NULL &&
          strstr(resp, "\"dispRuntimeStatePresent\":true") != NULL &&
          strstr(resp, "\"dispCie2015Active\":true") != NULL &&
          strstr(resp, "\"dispCie2015Source\":\"vendor_o2s\"") != NULL &&
          strstr(resp, "\"dispCie2015LutFile\":\"miLut_16.txt\"") != NULL &&
          strstr(resp, "\"dispDcHwSupported\":false") != NULL &&
          strstr(resp, "\"dispFlatmodeHwSupported\":false") != NULL &&
          strstr(resp, "\"dispDbiHwVal\":32") != NULL &&
          strstr(resp, "\"dispAmbientCctK\":5200") != NULL &&
          strstr(resp, "\"dispRuntimePolicySynced\":true") != NULL &&
          strstr(resp, "\"policy_synced\":true") != NULL,
          "E2b: GET_STATE exposes color_mode_preset + all 8 runtime fields + policy_synced (T4-R2)");

    /* Verify runtime policy_synced=0 propagates honestly to both dispRuntimePolicySynced & policy_synced */
    write_file_str(rtpath,
        "cie2015_active=1\n"
        "cie2015_source=vendor_o2s\n"
        "cie2015_lut_file=miLut_16.txt\n"
        "dc_hw_supported=0\n"
        "flatmode_hw_supported=0\n"
        "dbi_hw_val=32\n"
        "ambient_cct_k=5200\n"
        "policy_synced=0\n");
    resp[0] = '\0';
    CHECK(ipc_call(sock_path, DIJUN_OP_GET_STATE, NULL, resp, sizeof(resp), &st) == 0 && st == 0 &&
          strstr(resp, "\"dispRuntimeStatePresent\":true") != NULL &&
          strstr(resp, "\"dispRuntimePolicySynced\":false") != NULL &&
          strstr(resp, "\"policy_synced\":false") != NULL,
          "E2c: P1-3 runtime policy_synced=0 honestly propagates to policy_synced=false");
    write_file_str(rtpath,
        "cie2015_active=1\n"
        "cie2015_source=vendor_o2s\n"
        "cie2015_lut_file=miLut_16.txt\n"
        "dc_hw_supported=0\n"
        "flatmode_hw_supported=0\n"
        "dbi_hw_val=32\n"
        "ambient_cct_k=5200\n"
        "policy_synced=1\n");

    /* WAVE_H2_DISPLAY set_feature feature=9 (color_mode_preset=3) */
    resp[0] = '\0';
    CHECK(ipc_call(sock_path, DIJUN_OP_WAVE_H2_DISPLAY,
                   "action=set_feature\nfeature=9\nvalue=3\n",
                   resp, sizeof(resp), &st) == 0 && st == 0 &&
          strstr(resp, "\"dispColorModePreset\":3") != NULL &&
          strstr(resp, "\"dispCie2015LutFile\":\"miLut_16.txt\"") != NULL &&
          strstr(resp, "\"policy_synced\":true") != NULL,
          "E4: set_feature(COLOR_MODE_PRESET=3) persists and returns runtime state + policy_synced");
    CHECK(read_file_str(ppath, pbuf, sizeof(pbuf)) > 0 &&
          strstr(pbuf, "color_mode_preset=3\n") != NULL &&
          strstr(pbuf, "dbi_raw=") == NULL,
          "E5: primary mi_disp_policy.conf updated to color_mode_preset=3 without dbi_raw=0");

    /* WAVE_H2_DISPLAY set_policy with explicit dbi_raw=36, then clear via set_feature DBI=1 */
    resp[0] = '\0';
    CHECK(ipc_call(sock_path, DIJUN_OP_WAVE_H2_DISPLAY,
                   "action=set_policy\nmulti_screen_same_color=1\ncolor_mode_preset=0\ndbi_enable=1\ndbi_raw=36\n",
                   resp, sizeof(resp), &st) == 0 && st == 0 &&
          strstr(resp, "\"dispDbiRaw\":36") != NULL,
          "E6: set_policy with dbi_raw=36 accepted");
    CHECK(read_file_str(ppath, pbuf, sizeof(pbuf)) > 0 && strstr(pbuf, "dbi_raw=36\n") != NULL,
          "E7: primary file contains explicit dbi_raw=36");

    resp[0] = '\0';
    CHECK(ipc_call(sock_path, DIJUN_OP_WAVE_H2_DISPLAY,
                   "action=set_feature\nfeature=3\nvalue=1\n",
                   resp, sizeof(resp), &st) == 0 && st == 0 &&
          strstr(resp, "\"dispDbiRaw\":0") != NULL,
          "E8: set_feature(DBI=1 auto) clears manual dbi_raw");
    CHECK(read_file_str(ppath, pbuf, sizeof(pbuf)) > 0 && strstr(pbuf, "dbi_raw=") == NULL,
          "E9: returning to auto DBI omits dbi_raw=0 from primary file");

    /* TSan multi-threaded stress */
    pthread_t wthr[4];
    stress_ctx_t wctx[4];
    for (int i = 0; i < 4; ++i) {
        wctx[i].sock_path = sock_path;
        wctx[i].tid = i;
        wctx[i].ok_cnt = 0;
        pthread_create(&wthr[i], NULL, ipc_stress_worker, &wctx[i]);
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(wthr[i], NULL);
        CHECK(wctx[i].ok_cnt == 8, "E10: 4-thread concurrent preset IPC + runtime readback stress");
    }

    dijun_ctrl_server_stop(srv);
    pthread_join(sthr, NULL);
    dijun_ctrl_server_destroy(srv);
    close(aod_rx_fd);

    unlink(ppath);
    unlink(mpath);
    unlink(rtpath);
    unlink(sock_path);
    unlink(aod_sock);
    rmdir(disp_dir);
    rmdir(vendor_dir);
    rmdir(sysfs_dir);
    rmdir(root);

    int fd_after = count_open_fds();
    CHECK(fd_before == fd_after, "Cleanup: zero fd leak (fd_delta == 0)");
    printf("B000030_T2_CTRL_AGENT_DISPLAY_COLOR: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_after - fd_before);
    return (g_fail == 0) ? 0 : 1;
}
