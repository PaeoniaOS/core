/* SPDX-License-Identifier: Apache-2.0
 * test_b000030_t4_display_color_bridge.c - 3-Mode Host Verification Suite
 * (Normal / ASan+UBSan+LSan / TSan) for b000030 T4 control_bridge.c:
 *   1. color_mode_preset (0..3) policy parsing, bounds clamp, and Fail-Closed -ERANGE.
 *   2. display_color_runtime.state 8-field parsing (persist/vendor_o2s/fallback_none,
 *      dc_hw_supported, flatmode_hw_supported, dbi_hw_val, ambient_cct_k, policy_synced).
 *   3. Missing file / missing key / malformed value / symlink O_NOFOLLOW graceful degradation.
 *   4. Mock T2 AF_UNIX server E2E: color_mode_preset=0..3 write + GET_STATE runtime fallback.
 *   5. Legacy pre-b000030 server compatibility: preset=0 auto-retry 10-key, preset>0 Fail-Closed -ENOTSUP.
 *   6. Multi-threaded concurrency stress + zero FD leak (fd_delta == 0).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "control_bridge.h"
#include "dijun_log_ipc.h"

#include <arpa/inet.h>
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
    } else { \
        g_fail++; \
        fprintf(stderr, "[T4_DISP_BRIDGE_FAIL] line=%d: %s\n", __LINE__, (msg)); \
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

static int write_text_file(const char *path, const char *content) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(content);
    ssize_t w = write(fd, content, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -1;
}

static int send_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t w = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else return -1;
    }
    return 0;
}

static int recv_all(int fd, uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t r = recv(fd, buf + off, len - off, 0);
        if (r > 0) off += (size_t)r;
        else if (r < 0 && errno == EINTR) continue;
        else return -1;
    }
    return 0;
}

typedef struct {
    int lfd;
    int legacy_reject_preset;
    int stop;
    pthread_mutex_t mtx;
    int set_policy_calls;
    int last_preset;
    int saw_legacy_10key;
    int get_state_calls;
    char get_state_json[1024];
} mock_t2_server_t;

static void *mock_t2_server_thread(void *arg) {
    mock_t2_server_t *srv = (mock_t2_server_t *)arg;
    for (;;) {
        pthread_mutex_lock(&srv->mtx);
        int do_stop = srv->stop;
        pthread_mutex_unlock(&srv->mtx);
        if (do_stop) break;

        struct timeval tv = { .tv_sec = 0, .tv_usec = 50000 };
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(srv->lfd, &rfds);
        int sret = select(srv->lfd + 1, &rfds, NULL, NULL, &tv);
        if (sret <= 0) continue;

        int cfd = accept(srv->lfd, NULL, NULL);
        if (cfd < 0) continue;

        uint8_t raw_rhdr[DIJUN_IPC_HDR_BYTES];
        dijun_ipc_hdr_t rhdr;
        if (recv_all(cfd, raw_rhdr, sizeof(raw_rhdr)) != 0 ||
            dijun_ipc_decode_hdr(raw_rhdr, &rhdr) != 0 ||
            rhdr.payload_len > 4096U) {
            close(cfd);
            continue;
        }
        char req_buf[4097];
        req_buf[0] = '\0';
        if (rhdr.payload_len > 0U) {
            if (recv_all(cfd, (uint8_t *)req_buf, rhdr.payload_len) != 0) {
                close(cfd);
                continue;
            }
            req_buf[rhdr.payload_len] = '\0';
        }

        int32_t rc = 0;
        char resp[1024];
        resp[0] = '\0';

        pthread_mutex_lock(&srv->mtx);
        if (rhdr.opcode == DIJUN_OP_WAVE_H2_DISPLAY) {
            srv->set_policy_calls++;
            const char *cp = strstr(req_buf, "color_mode_preset=");
            if (cp && srv->legacy_reject_preset) {
                rc = -EINVAL;
                snprintf(resp, sizeof(resp),
                         "{\"ok\":false,\"code\":-22,\"error\":\"mi_disp_policy.conf 包含未知键名\"}");
            } else {
                int preset = 0;
                if (cp) {
                    preset = atoi(cp + strlen("color_mode_preset="));
                } else {
                    srv->saw_legacy_10key = 1;
                }
                srv->last_preset = preset;
                rc = 0;
                snprintf(resp, sizeof(resp),
                         "{\"ok\":true,\"code\":0,\"configSaved\":true,"
                         "\"displayPrimaryWritten\":true,\"dispPolicySynced\":true,"
                         "\"hotNotifySent\":true,\"dispColorModePreset\":%d}",
                         preset);
            }
        } else if (rhdr.opcode == DIJUN_OP_GET_STATE) {
            srv->get_state_calls++;
            snprintf(resp, sizeof(resp), "%s", srv->get_state_json);
            rc = 0;
        } else {
            rc = -ENOTSUP;
            snprintf(resp, sizeof(resp), "{\"ok\":false,\"code\":-95,\"error\":\"unsupported\"}");
        }
        pthread_mutex_unlock(&srv->mtx);

        dijun_ipc_hdr_t shdr;
        memset(&shdr, 0, sizeof(shdr));
        shdr.magic = DIJUN_IPC_MAGIC;
        shdr.version = DIJUN_IPC_VERSION;
        shdr.opcode = rhdr.opcode;
        shdr.status = rc;
        shdr.payload_len = (uint32_t)strlen(resp);
        uint8_t raw_shdr[DIJUN_IPC_HDR_BYTES];
        dijun_ipc_encode_hdr(raw_shdr, &shdr);
        (void)send_all(cfd, raw_shdr, sizeof(raw_shdr));
        if (shdr.payload_len > 0U) {
            (void)send_all(cfd, (const uint8_t *)resp, shdr.payload_len);
        }
        close(cfd);
    }
    return NULL;
}

static int bind_unix_sock(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);
    unlink(path);
    if (bind(fd, (struct sockaddr *)&sa,
             (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(sa.sun_path) + 1U)) != 0 ||
        listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

typedef struct {
    int tid;
    int ok_count;
} stress_ctx_t;

static void *stress_set_display_worker(void *arg) {
    stress_ctx_t *ctx = (stress_ctx_t *)arg;
    for (int i = 0; i < 8; ++i) {
        uint32_t preset = (uint32_t)((ctx->tid + i) & 3);
        char resp[1024] = "";
        int rc = ctrl_bridge_set_display_color_v2(
            (uint32_t)(i & 1), 0U, 0U, 2U, 1U, 0U, 0U, 1U, 0U, 1U, preset,
            resp, sizeof(resp));
        char st_json[4096] = "";
        int jrc = ctrl_bridge_state_to_json(st_json, sizeof(st_json));
        if (rc == 0 && jrc == 0 && strstr(resp, "\"ok\":true") != NULL &&
            strstr(st_json, "\"dispCie2015Source\":") != NULL) {
            ctx->ok_count++;
        }
    }
    return NULL;
}

static void test_policy_and_runtime_parsing(const char *root) {
    char vendor_dir[192], display_dir[192], sysfs_dir[192], sock_path[108];
    char pol_path[256], rt_path[256], victim_path[256];
    snprintf(vendor_dir, sizeof(vendor_dir), "%s/v1", root);
    snprintf(display_dir, sizeof(display_dir), "%s/d1", root);
    snprintf(sysfs_dir, sizeof(sysfs_dir), "%s/s1", root);
    snprintf(sock_path, sizeof(sock_path), "%s/absent.sock", root);
    snprintf(pol_path, sizeof(pol_path), "%s/mi_disp_policy.conf", display_dir);
    snprintf(rt_path, sizeof(rt_path), "%s/display_color_runtime.state", display_dir);
    snprintf(victim_path, sizeof(victim_path), "%s/victim_rt.txt", root);

    CHECK(mkdir(vendor_dir, 0755) == 0, "mkdir v1");
    CHECK(mkdir(display_dir, 0755) == 0, "mkdir d1");
    CHECK(mkdir(sysfs_dir, 0755) == 0, "mkdir s1");

    ctrl_bridge_set_paths(vendor_dir, "/dev/null", sysfs_dir);
    ctrl_bridge_set_display_policy_dir(display_dir);
    ctrl_bridge_set_ctrl_socket_path(sock_path);

    /* Case 1: Empty directory -> graceful defaults */
    dijun_control_state_t st;
    CHECK(ctrl_bridge_load_state(&st) == 0, "load_state empty dir");
    CHECK(st.disp_color_mode_preset == 0U, "default color_mode_preset == 0");
    CHECK(st.disp_runtime_present == 0U, "default runtime_present == 0");
    CHECK(st.disp_cie2015_active == 0U, "default cie2015_active == 0");
    CHECK(strcmp(st.disp_cie2015_source, "fallback_none") == 0, "default cie2015_source == fallback_none");
    CHECK(st.disp_cie2015_lut_file[0] == '\0', "default cie2015_lut_file empty");
    CHECK(st.disp_dc_hw_supported == 0U, "default dc_hw_supported == 0");
    CHECK(st.disp_flatmode_hw_supported == 0U, "default flatmode_hw_supported == 0");
    CHECK(st.disp_dbi_hw_val == 0U, "default dbi_hw_val == 0");
    CHECK(st.disp_ambient_cct_k == 0U, "default ambient_cct_k == 0");
    CHECK(st.disp_policy_synced == 0U, "default policy_synced == 0");

    /* Case 2: Full valid policy + full vendor_o2s runtime state */
    CHECK(write_text_file(
              pol_path,
              "multi_screen_same_color=1\n"
              "color_mode_preset=2\n"
              "dc=0\n"
              "dc_backlight=0\n"
              "gir_policy=2\n"
              "dbi_enable=1\n"
              "dbi_raw=0\n"
              "cie2015_d75=1\n"
              "nonblank_bl_floor_hw=45\n"
              "truetone_enable=1\n"
              "paper_matte_ebook=1\n") == 0,
          "write full mi_disp_policy.conf");
    CHECK(write_text_file(
              rt_path,
              "cie2015_active=1\n"
              "cie2015_source=vendor_o2s\n"
              "cie2015_lut_file=miLut_16.txt\n"
              "dc_hw_supported=0\n"
              "flatmode_hw_supported=0\n"
              "dbi_hw_val=32\n"
              "ambient_cct_k=5420\n"
              "policy_synced=1\n") == 0,
          "write full display_color_runtime.state");

    CHECK(ctrl_bridge_load_state(&st) == 0, "load_state full vendor_o2s");
    CHECK(st.disp_color_mode_preset == 2U, "parsed color_mode_preset == 2");
    CHECK(st.disp_runtime_present == 1U, "runtime_present == 1");
    CHECK(st.disp_cie2015_active == 1U, "cie2015_active == 1");
    CHECK(strcmp(st.disp_cie2015_source, "vendor_o2s") == 0, "cie2015_source == vendor_o2s");
    CHECK(strcmp(st.disp_cie2015_lut_file, "miLut_16.txt") == 0, "cie2015_lut_file == miLut_16.txt");
    CHECK(st.disp_dc_hw_supported == 0U, "dc_hw_supported == 0");
    CHECK(st.disp_flatmode_hw_supported == 0U, "flatmode_hw_supported == 0");
    CHECK(st.disp_dbi_hw_val == 32U, "dbi_hw_val == 32");
    CHECK(st.disp_ambient_cct_k == 5420U, "ambient_cct_k == 5420");
    CHECK(st.disp_policy_synced == 1U, "policy_synced == 1");

    char json[4096] = "";
    CHECK(ctrl_bridge_state_to_json(json, sizeof(json)) == 0, "state_to_json full");
    CHECK(strstr(json, "\"dispColorModePreset\":2") != NULL &&
          strstr(json, "\"dispRuntimeStatePresent\":true") != NULL &&
          strstr(json, "\"dispCie2015Active\":true") != NULL &&
          strstr(json, "\"dispCie2015Source\":\"vendor_o2s\"") != NULL &&
          strstr(json, "\"dispCie2015LutFile\":\"miLut_16.txt\"") != NULL &&
          strstr(json, "\"dispDcHwSupported\":false") != NULL &&
          strstr(json, "\"dispFlatmodeHwSupported\":false") != NULL &&
          strstr(json, "\"dispDbiHwVal\":32") != NULL &&
          strstr(json, "\"dispAmbientCctK\":5420") != NULL &&
          strstr(json, "\"dispPolicySynced\":true") != NULL &&
          strstr(json, "\"dispRuntimePolicySynced\":true") != NULL,
          "state_to_json serializes all new display color fields");
    CHECK(strlen(json) < 3000U, "state_to_json stays compact (<3000B)");

    /* Case 2b: T2 default cie2015_lut_file=none normalized to empty string */
    CHECK(write_text_file(
              rt_path,
              "cie2015_active=0\n"
              "cie2015_source=fallback_none\n"
              "cie2015_lut_file=none\n"
              "dc_hw_supported=0\n"
              "flatmode_hw_supported=0\n"
              "dbi_hw_val=0\n"
              "ambient_cct_k=0\n"
              "policy_synced=0\n") == 0,
          "write T2 default runtime state with lut=none");
    CHECK(ctrl_bridge_load_state(&st) == 0, "load_state lut=none");
    CHECK(st.disp_runtime_present == 1U &&
          st.disp_cie2015_active == 0U &&
          strcmp(st.disp_cie2015_source, "fallback_none") == 0 &&
          st.disp_cie2015_lut_file[0] == '\0' &&
          st.disp_runtime_policy_synced == 0U &&
          st.disp_policy_synced == 0U,
          "cie2015_lut_file=none normalized to empty string");
    CHECK(ctrl_bridge_state_to_json(json, sizeof(json)) == 0 &&
          strstr(json, "\"dispCie2015LutFile\":\"\"") != NULL &&
          strstr(json, "\"dispRuntimePolicySynced\":false") != NULL,
          "state_to_json emits empty dispCie2015LutFile for none");

    /* Case 3: persist source + dc_hw_supported=1 + boolean true/false + CRLF + comments */
    CHECK(write_text_file(pol_path, "color_mode_preset=3\nmulti_screen_same_color=1\n") == 0,
          "write sRGB preset=3");
    CHECK(write_text_file(
              rt_path,
              "  cie2015_active = true # active\r\n"
              "cie2015_source = persist\r\n"
              "cie2015_lut_file = /mnt/vendor/persist/display/panel_cal.lut\r\n"
              "dc_hw_supported = true\r\n"
              "flatmode_hw_supported = 1\r\n"
              "dbi_hw_val = 44\r\n"
              "ambient_cct_k = 6500\r\n"
              "policy_synced = false\r\n") == 0,
          "write persist + dc_hw_supported=1 runtime state");
    CHECK(ctrl_bridge_load_state(&st) == 0, "load_state persist");
    CHECK(st.disp_color_mode_preset == 3U &&
          st.disp_cie2015_active == 1U &&
          strcmp(st.disp_cie2015_source, "persist") == 0 &&
          strcmp(st.disp_cie2015_lut_file, "/mnt/vendor/persist/display/panel_cal.lut") == 0 &&
          st.disp_dc_hw_supported == 1U &&
          st.disp_flatmode_hw_supported == 1U &&
          st.disp_dbi_hw_val == 44U &&
          st.disp_ambient_cct_k == 6500U &&
          st.disp_policy_synced == 0U,
          "persist + dc_hw_supported=1 + honest policy_synced=0 override");

    /* Case 4: Partial keys & malformed values -> sanitize & clamp gracefully */
    CHECK(write_text_file(pol_path, "color_mode_preset=99\n") == 0, "write oob preset=99");
    CHECK(write_text_file(
              rt_path,
              "cie2015_active=maybe\n"
              "cie2015_source=evil_source\n"
              "cie2015_lut_file=../../etc/passwd\n"
              "dbi_hw_val=999\n"
              "ambient_cct_k=500\n") == 0,
          "write malformed runtime state");
    CHECK(ctrl_bridge_load_state(&st) == 0, "load_state malformed");
    CHECK(st.disp_color_mode_preset == 3U, "oob preset clamped to 3");
    CHECK(st.disp_cie2015_active == 0U, "invalid bool falls back to 0");
    CHECK(strcmp(st.disp_cie2015_source, "fallback_none") == 0, "unknown source normalized to fallback_none");
    CHECK(st.disp_cie2015_lut_file[0] == '\0', "path traversal lut file rejected to empty");
    CHECK(st.disp_dbi_hw_val == 255U, "dbi_hw_val clamped to 255");
    CHECK(st.disp_ambient_cct_k == 0U, "out-of-range ambient_cct_k=500 sanitized to 0");
    CHECK(st.disp_policy_synced == 1U, "missing policy_synced key preserves primary policy presence");

    /* Case 5: Symlink display_color_runtime.state blocked by O_NOFOLLOW */
    CHECK(write_text_file(victim_path, "cie2015_active=1\ncie2015_source=persist\n") == 0,
          "write victim file");
    unlink(rt_path);
    CHECK(symlink(victim_path, rt_path) == 0, "symlink display_color_runtime.state");
    CHECK(ctrl_bridge_load_state(&st) == 0, "load_state with symlink runtime state");
    CHECK(st.disp_runtime_present == 0U && st.disp_cie2015_active == 0U &&
          strcmp(st.disp_cie2015_source, "fallback_none") == 0,
          "symlink display_color_runtime.state ignored via O_NOFOLLOW");

    /* Cleanup */
    unlink(rt_path);
    unlink(pol_path);
    unlink(victim_path);
    rmdir(display_dir);
    rmdir(vendor_dir);
    rmdir(sysfs_dir);
}

static void test_ipc_v2_and_legacy_compat(const char *root) {
    char vendor_dir[192], display_dir[192], sysfs_dir[192], sock_path[108];
    snprintf(vendor_dir, sizeof(vendor_dir), "%s/v2", root);
    snprintf(display_dir, sizeof(display_dir), "%s/d2", root);
    snprintf(sysfs_dir, sizeof(sysfs_dir), "%s/s2", root);
    snprintf(sock_path, sizeof(sock_path), "%s/t2.sock", root);
    CHECK(mkdir(vendor_dir, 0755) == 0, "mkdir v2");
    CHECK(mkdir(display_dir, 0755) == 0, "mkdir d2");
    CHECK(mkdir(sysfs_dir, 0755) == 0, "mkdir s2");

    int lfd = bind_unix_sock(sock_path);
    CHECK(lfd >= 0, "bind mock T2 socket");
    if (lfd < 0) return;

    mock_t2_server_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.lfd = lfd;
    srv.legacy_reject_preset = 0;
    pthread_mutex_init(&srv.mtx, NULL);
    snprintf(srv.get_state_json, sizeof(srv.get_state_json),
             "{\"ok\":true,\"battHealthPct\":98,"
             "\"cie2015_active\":true,\"cie2015_source\":\"vendor_o2s\","
             "\"cie2015_lut_file\":\"miLut_16.txt\",\"dc_hw_supported\":false,"
             "\"flatmode_hw_supported\":false,\"dbi_hw_val\":32,"
             "\"ambient_cct_k\":4850,\"policy_synced\":true}");

    pthread_t sthr;
    CHECK(pthread_create(&sthr, NULL, mock_t2_server_thread, &srv) == 0, "spawn mock T2 server");

    ctrl_bridge_set_paths(vendor_dir, "/dev/null", sysfs_dir);
    ctrl_bridge_set_display_policy_dir(display_dir);
    ctrl_bridge_set_ctrl_socket_path(sock_path);

    /* 1. Out-of-range color_mode_preset=4 rejected Fail-Closed before IPC */
    char resp[1024] = "";
    int rc = ctrl_bridge_set_display_color_v2(
        0U, 0U, 0U, 2U, 1U, 0U, 0U, 0U, 0U, 1U, 4U, resp, sizeof(resp));
    CHECK(rc == -ERANGE && strstr(resp, "\"ok\":false") != NULL,
          "color_mode_preset=4 rejected with -ERANGE");

    /* 2. All 4 presets 0..3 succeed against T2 server in single roundtrip */
    for (uint32_t preset = 0U; preset <= 3U; ++preset) {
        resp[0] = '\0';
        rc = ctrl_bridge_set_display_color_v2(
            0U, 0U, 0U, 2U, 1U, 0U, 0U, 1U, 0U, 1U, preset, resp, sizeof(resp));
        CHECK(rc == 0 && strstr(resp, "\"ok\":true") != NULL, "T2 set_display_color_v2 preset ok");
        pthread_mutex_lock(&srv.mtx);
        CHECK(srv.last_preset == (int)preset, "T2 server received exact color_mode_preset");
        pthread_mutex_unlock(&srv.mtx);
    }

    /* 3A. T2 exact real GET_STATE JSON when display_color_runtime.state is ABSENT
     *     (dispRuntimeStatePresent=false, lut="none"): MUST NOT falsely set present=1! */
    pthread_mutex_lock(&srv.mtx);
    snprintf(srv.get_state_json, sizeof(srv.get_state_json),
             "{\"ok\":true,\"battHealthPct\":97,\"dispMultiScreenSameColor\":true,"
             "\"dispColorModePreset\":0,\"dispPolicySynced\":true,"
             "\"dispRuntimeStatePresent\":false,\"dispCie2015Active\":false,"
             "\"dispCie2015Source\":\"fallback_none\",\"dispCie2015LutFile\":\"none\","
             "\"dispDcHwSupported\":false,\"dispFlatmodeHwSupported\":false,"
             "\"dispDbiHwVal\":0,\"dispAmbientCctK\":0,\"dispRuntimePolicySynced\":false}");
    pthread_mutex_unlock(&srv.mtx);
    dijun_control_state_t st;
    CHECK(ctrl_bridge_load_state(&st) == 0, "load_state via T2 absent-runtime GET_STATE");
    CHECK(st.disp_runtime_present == 0U &&
          st.disp_cie2015_active == 0U &&
          strcmp(st.disp_cie2015_source, "fallback_none") == 0 &&
          st.disp_cie2015_lut_file[0] == '\0' &&
          st.disp_policy_synced == 1U &&
          st.disp_runtime_policy_synced == 0U,
          "T2 dispRuntimeStatePresent=false keeps present=0, lut empty, dispPolicySynced=1");

    /* 3B. T2 exact real GET_STATE JSON when runtime state is PRESENT (camelCase + dispRuntimePolicySynced) */
    pthread_mutex_lock(&srv.mtx);
    snprintf(srv.get_state_json, sizeof(srv.get_state_json),
             "{\"ok\":true,\"battHealthPct\":98,\"dispMultiScreenSameColor\":true,"
             "\"dispColorModePreset\":0,\"dispPolicySynced\":true,"
             "\"dispRuntimeStatePresent\":true,\"dispCie2015Active\":true,"
             "\"dispCie2015Source\":\"vendor_o2s\",\"dispCie2015LutFile\":\"miLut_16.txt\","
             "\"dispDcHwSupported\":false,\"dispFlatmodeHwSupported\":false,"
             "\"dispDbiHwVal\":32,\"dispAmbientCctK\":5200,\"dispRuntimePolicySynced\":true}");
    pthread_mutex_unlock(&srv.mtx);
    CHECK(ctrl_bridge_load_state(&st) == 0, "load_state via T2 present-runtime GET_STATE");
    CHECK(st.disp_runtime_present == 1U &&
          st.disp_cie2015_active == 1U &&
          strcmp(st.disp_cie2015_source, "vendor_o2s") == 0 &&
          strcmp(st.disp_cie2015_lut_file, "miLut_16.txt") == 0 &&
          st.disp_dc_hw_supported == 0U &&
          st.disp_flatmode_hw_supported == 0U &&
          st.disp_dbi_hw_val == 32U &&
          st.disp_ambient_cct_k == 5200U &&
          st.disp_runtime_policy_synced == 1U &&
          st.disp_policy_synced == 1U,
          "T2 real GET_STATE JSON populates all fields + dispRuntimePolicySynced=1");

    /* 3C. T2 real GET_STATE with present=true, lut="none", dispPolicySynced=true, dispRuntimePolicySynced=false */
    pthread_mutex_lock(&srv.mtx);
    snprintf(srv.get_state_json, sizeof(srv.get_state_json),
             "{\"ok\":true,\"battHealthPct\":98,\"dispPolicySynced\":true,"
             "\"dispRuntimeStatePresent\":true,\"dispCie2015Active\":false,"
             "\"dispCie2015Source\":\"fallback_none\",\"dispCie2015LutFile\":\"none\","
             "\"dispDcHwSupported\":false,\"dispFlatmodeHwSupported\":false,"
             "\"dispDbiHwVal\":0,\"dispAmbientCctK\":0,\"dispRuntimePolicySynced\":false}");
    pthread_mutex_unlock(&srv.mtx);
    CHECK(ctrl_bridge_load_state(&st) == 0, "load_state via T2 unsynced-runtime GET_STATE");
    CHECK(st.disp_runtime_present == 1U &&
          st.disp_cie2015_active == 0U &&
          st.disp_cie2015_lut_file[0] == '\0' &&
          st.disp_runtime_policy_synced == 0U &&
          st.disp_policy_synced == 0U,
          "T2 dispRuntimePolicySynced=false overrides dispPolicySynced & normalizes lut=none");

    /* 3D. Snake-case fallback compatibility when dispRuntimeStatePresent is omitted */
    pthread_mutex_lock(&srv.mtx);
    snprintf(srv.get_state_json, sizeof(srv.get_state_json),
             "{\"ok\":true,\"battHealthPct\":98,"
             "\"cie2015_active\":true,\"cie2015_source\":\"vendor_o2s\","
             "\"cie2015_lut_file\":\"miLut_16.txt\",\"dc_hw_supported\":false,"
             "\"flatmode_hw_supported\":false,\"dbi_hw_val\":32,"
             "\"ambient_cct_k\":4850,\"policy_synced\":true}");
    pthread_mutex_unlock(&srv.mtx);
    CHECK(ctrl_bridge_load_state(&st) == 0, "load_state via snake_case GET_STATE fallback");
    CHECK(st.disp_runtime_present == 1U &&
          st.disp_cie2015_active == 1U &&
          strcmp(st.disp_cie2015_source, "vendor_o2s") == 0 &&
          strcmp(st.disp_cie2015_lut_file, "miLut_16.txt") == 0 &&
          st.disp_dc_hw_supported == 0U &&
          st.disp_dbi_hw_val == 32U &&
          st.disp_ambient_cct_k == 4850U &&
          st.disp_runtime_policy_synced == 1U &&
          st.disp_policy_synced == 1U,
          "snake_case GET_STATE IPC fallback populates all 8 display runtime fields");

    /* 4. Multi-threaded concurrency stress (4 threads x 8 iterations) */
    pthread_t workers[4];
    stress_ctx_t wctx[4];
    for (int i = 0; i < 4; ++i) {
        wctx[i].tid = i;
        wctx[i].ok_count = 0;
        CHECK(pthread_create(&workers[i], NULL, stress_set_display_worker, &wctx[i]) == 0,
              "spawn stress thread");
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(workers[i], NULL);
        CHECK(wctx[i].ok_count == 8, "all 8 concurrent display color updates + json reads passed");
    }

    /* 5. Legacy pre-b000030 ctrl-agent compatibility */
    pthread_mutex_lock(&srv.mtx);
    srv.legacy_reject_preset = 1;
    srv.saw_legacy_10key = 0;
    pthread_mutex_unlock(&srv.mtx);

    resp[0] = '\0';
    rc = ctrl_bridge_set_display_color_v2(
        1U, 0U, 0U, 2U, 1U, 0U, 0U, 0U, 0U, 1U, 0U, resp, sizeof(resp));
    CHECK(rc == 0 && strstr(resp, "\"ok\":true") != NULL,
          "legacy server + preset=0 transparently retries 10-key payload");
    pthread_mutex_lock(&srv.mtx);
    CHECK(srv.saw_legacy_10key == 1, "legacy 10-key retry actually sent");
    pthread_mutex_unlock(&srv.mtx);

    resp[0] = '\0';
    rc = ctrl_bridge_set_display_color_v2(
        0U, 0U, 0U, 2U, 1U, 0U, 0U, 0U, 0U, 1U, 2U, resp, sizeof(resp));
    CHECK(rc == -ENOTSUP && strstr(resp, "\"ok\":false") != NULL,
          "legacy server + preset=2 Fails Closed with -ENOTSUP (no silent fake success)");

    pthread_mutex_lock(&srv.mtx);
    srv.stop = 1;
    pthread_mutex_unlock(&srv.mtx);
    pthread_join(sthr, NULL);
    close(lfd);
    pthread_mutex_destroy(&srv.mtx);

    unlink(sock_path);
    rmdir(display_dir);
    rmdir(vendor_dir);
    rmdir(sysfs_dir);
}

int main(int argc, char **argv) {
    char tmpl[192];
    const char *base_dir = (argc >= 2 && argv[1] && argv[1][0]) ? argv[1] : "/tmp";
    snprintf(tmpl, sizeof(tmpl), "%s/t4_disp_br_XXXXXX", base_dir);
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "mkdtemp root");
    if (!root) return 1;

    int fd_before = count_open_fds();
    test_policy_and_runtime_parsing(root);
    test_ipc_v2_and_legacy_compat(root);
    int fd_after = count_open_fds();
    CHECK(fd_before == fd_after, "zero fd leak (fd_delta == 0)");
    rmdir(root);

    printf("T4_DISPLAY_COLOR_BRIDGE_SUITE: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_after - fd_before);
    return (g_fail == 0) ? 0 : 1;
}
