/* SPDX-License-Identifier: Apache-2.0
 * control_bridge.c - Thread-Safe Sandboxed AF_UNIX IPC Bridge for DijunControl.
 *
 * All privileged actions that previously wrote /data/vendor/dijun config files,
 * wrote /dev/block/by-name/misc, or invoked fork()+execv() inside the HAP
 * sandbox are now strictly routed over explicit binary-framed AF_UNIX
 * SOCK_STREAM IPC to the on-demand oneshot agent (SO_PEERCRED verified).
 * Every unreachable / unprivileged / invalid path returns a Fail-Closed
 * negative errno code and populates an explicit UTF-8 error explanation.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "control_bridge.h"
#include "dijun_boot_ctrl.h"
#include "dijun_log_ipc.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

static pthread_mutex_t g_ctrl_mtx = PTHREAD_MUTEX_INITIALIZER;
static char g_vendor_dir[256]    = "/data/vendor/dijun";
static char g_misc_path[256]     = "/dev/block/by-name/misc"; /* Retained only for API compatibility; never written! */
static char g_sysfs_root[256]    = "/sys";
static char g_log_sock_path[108] = DIJUN_LOG_SOCKET_PATH;
static char g_ctrl_sock_path[108]= DIJUN_CTRL_SOCKET_PATH;
static char g_last_err[256]      = "";
static uint32_t g_djbc_nonce     = 2000U;

static const uint32_t kTorchGearMa[CTRL_TORCH_MAX_GEAR + 1U] = {
    0U, 80U, 160U, 260U, 380U, 500U
};

static const char *const kPurityKeys[CTRL_PURITY_MOD_COUNT] = {
    "hiview_telemetry",
    "oaid_zero_lock",
    "security_guard_cloud",
    "install_cloud_scan",
    "browser_url_check",
    "ad_bidding_sink"
};

static uint32_t clamp_u32(uint32_t v, uint32_t lo, uint32_t hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static int32_t clamp_i32(int32_t v, int32_t lo, int32_t hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static uint32_t snap_power_cap_w(uint32_t w) {
    if (w <= 35U) return 30U;
    if (w <= 55U) return 45U;
    if (w <= 78U) return 67U;
    return 90U;
}

static void set_last_error(const char *msg) {
    pthread_mutex_lock(&g_ctrl_mtx);
    snprintf(g_last_err, sizeof(g_last_err), "%s", msg ? msg : "");
    pthread_mutex_unlock(&g_ctrl_mtx);
}

void ctrl_bridge_get_last_error(char *out, size_t cap) {
    if (!out || cap == 0U) return;
    pthread_mutex_lock(&g_ctrl_mtx);
    snprintf(out, cap, "%s", g_last_err);
    pthread_mutex_unlock(&g_ctrl_mtx);
}

static void json_escape_local(const char *src, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    if (!src) { out[0] = '\0'; return; }
    size_t oi = 0U;
    for (size_t i = 0U; src[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)src[i];
        const char *esc = NULL;
        if (c == '"') esc = "\\\"";
        else if (c == '\\') esc = "\\\\";
        else if (c == '\n') esc = "\\n";
        else if (c == '\r') esc = "\\r";
        else if (c == '\t') esc = "\\t";
        if (esc) {
            if (oi + 2U >= cap) break;
            out[oi++] = esc[0];
            out[oi++] = esc[1];
        } else if (c >= 0x20U) {
            if (oi + 1U >= cap) break;
            out[oi++] = (char)c;
        }
    }
    out[oi] = '\0';
}

static void format_err_json(char *out, size_t cap, int code, const char *msg) {
    if (!out || cap < 32U) return;
    char esc[512];
    json_escape_local(msg ? msg : "unknown error", esc, sizeof(esc));
    snprintf(out, cap, "{\"ok\":false,\"code\":%d,\"error\":\"%s\"}", code, esc);
}

static int extract_json_str(const char *json, const char *key, char *out, size_t cap) {
    if (!json || !key || !out || cap < 2U) return -1;
    out[0] = '\0';
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    size_t oi = 0U;
    while (*p && *p != '"' && oi + 1U < cap) {
        if (*p == '\\' && p[1] != '\0') {
            p++;
            if (*p == 'n') out[oi++] = '\n';
            else if (*p == 'r') out[oi++] = '\r';
            else if (*p == 't') out[oi++] = '\t';
            else out[oi++] = *p;
            p++;
        } else {
            out[oi++] = *p++;
        }
    }
    out[oi] = '\0';
    return (oi > 0U) ? 0 : -1;
}

static int send_all_nb(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t w = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else return (w < 0) ? -errno : -EPIPE;
    }
    return 0;
}

static int recv_all_nb(int fd, uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t r = recv(fd, buf + off, len - off, 0);
        if (r > 0) off += (size_t)r;
        else if (r == 0) return -ECONNRESET;
        else if (errno == EINTR) continue;
        else return -errno;
    }
    return 0;
}

static const char *describe_sock_errno(int neg_rc, int is_ctrl) {
    int e = -neg_rc;
    if (e == ENOENT) {
        return is_ctrl
            ? "按需控制代理套接字不存在，服务未安装或未激活 (ENOENT)"
            : "按需日志代理套接字不存在，服务未安装或未激活 (ENOENT)";
    }
    if (e == ECONNREFUSED) {
        return is_ctrl
            ? "按需控制代理未响应连接 (ECONNREFUSED)"
            : "按需日志代理未响应连接 (ECONNREFUSED)";
    }
    if (e == EACCES || e == EPERM) return "套接字权限或 SO_PEERCRED/SO_PEERSEC 校验被拒绝 (EACCES)";
    if (e == EAGAIN || e == EWOULDBLOCK || e == ETIMEDOUT) return "代理通信超时 (ETIMEDOUT)";
    if (e == ECONNRESET || e == EPIPE) return "代理连接已断开 (ECONNRESET)";
    if (e == EBADMSG) return "代理返回无效协议帧 (EBADMSG)";
    if (e == EMSGSIZE) return "代理响应超出接收缓冲上限 (EMSGSIZE)";
    return "按需代理通信失败";
}

/* Framed AF_UNIX SOCK_STREAM roundtrip to explicit target socket (no global mutex held during I/O!). */
static int ipc_roundtrip_on(int use_ctrl_sock, uint16_t opcode, const void *payload,
                            uint32_t payload_len, uint32_t timeout_ms,
                            char *resp_out, size_t resp_cap) {
    char spath[108];
    pthread_mutex_lock(&g_ctrl_mtx);
    snprintf(spath, sizeof(spath), "%s", use_ctrl_sock ? g_ctrl_sock_path : g_log_sock_path);
    pthread_mutex_unlock(&g_ctrl_mtx);

    if (payload_len > DIJUN_IPC_MAX_REQ_PAYLOAD) {
        const char *m = "IPC 请求负载超出上限 (EMSGSIZE)";
        set_last_error(m);
        format_err_json(resp_out, resp_cap, -EMSGSIZE, m);
        return -EMSGSIZE;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        int rc = -errno;
        const char *m = "创建本地 Unix 套接字失败";
        set_last_error(m);
        format_err_json(resp_out, resp_cap, rc, m);
        return rc;
    }

    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000U);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000U) * 1000U);
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(spath) >= sizeof(addr.sun_path)) {
        close(fd);
        const char *m = "Unix 套接字路径过长 (ENAMETOOLONG)";
        set_last_error(m);
        format_err_json(resp_out, resp_cap, -ENAMETOOLONG, m);
        return -ENAMETOOLONG;
    }
    memcpy(addr.sun_path, spath, strlen(spath) + 1U);

    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        int rc = -errno;
        close(fd);
        const char *m = describe_sock_errno(rc, use_ctrl_sock);
        set_last_error(m);
        format_err_json(resp_out, resp_cap, rc, m);
        return rc;
    }

    dijun_ipc_hdr_t req_h;
    req_h.magic = DIJUN_IPC_MAGIC;
    req_h.version = DIJUN_IPC_VERSION;
    req_h.opcode = opcode;
    req_h.flags = 0U;
    req_h.payload_len = payload_len;
    req_h.status = 0;
    req_h.reserved = 0U;
    uint8_t raw_h[DIJUN_IPC_HDR_BYTES];
    dijun_ipc_encode_hdr(raw_h, &req_h);

    int rc = send_all_nb(fd, raw_h, sizeof(raw_h));
    if (rc == 0 && payload_len > 0U && payload) {
        rc = send_all_nb(fd, (const uint8_t *)payload, payload_len);
    }
    if (rc != 0) {
        close(fd);
        const char *m = describe_sock_errno(rc, use_ctrl_sock);
        set_last_error(m);
        format_err_json(resp_out, resp_cap, rc, m);
        return rc;
    }

    uint8_t resp_raw[DIJUN_IPC_HDR_BYTES];
    rc = recv_all_nb(fd, resp_raw, sizeof(resp_raw));
    if (rc != 0) {
        close(fd);
        const char *m = describe_sock_errno(rc, use_ctrl_sock);
        set_last_error(m);
        format_err_json(resp_out, resp_cap, rc, m);
        return rc;
    }

    dijun_ipc_hdr_t resp_h;
    if (dijun_ipc_decode_hdr(resp_raw, &resp_h) != 0) {
        close(fd);
        const char *m = describe_sock_errno(-EBADMSG, use_ctrl_sock);
        set_last_error(m);
        format_err_json(resp_out, resp_cap, -EBADMSG, m);
        return -EBADMSG;
    }

    if (resp_h.payload_len > DIJUN_IPC_MAX_RESP_PAYLOAD ||
        (resp_out && resp_cap > 0U && resp_h.payload_len >= resp_cap)) {
        close(fd);
        const char *m = describe_sock_errno(-EMSGSIZE, use_ctrl_sock);
        set_last_error(m);
        format_err_json(resp_out, resp_cap, -EMSGSIZE, m);
        return -EMSGSIZE;
    }

    if (resp_h.payload_len > 0U) {
        if (resp_out && resp_cap > resp_h.payload_len) {
            rc = recv_all_nb(fd, (uint8_t *)resp_out, resp_h.payload_len);
            if (rc != 0) {
                close(fd);
                const char *m = describe_sock_errno(rc, use_ctrl_sock);
                set_last_error(m);
                format_err_json(resp_out, resp_cap, rc, m);
                return rc;
            }
            resp_out[resp_h.payload_len] = '\0';
        } else {
            uint8_t drain[256];
            size_t rem = resp_h.payload_len;
            while (rem > 0U) {
                size_t k = (rem > sizeof(drain)) ? sizeof(drain) : rem;
                if (recv_all_nb(fd, drain, k) != 0) break;
                rem -= k;
            }
        }
    } else if (resp_out && resp_cap > 0U) {
        resp_out[0] = '\0';
    }
    close(fd);

    if (resp_h.status < 0) {
        char emsg[224] = "";
        if (resp_out && extract_json_str(resp_out, "error", emsg, sizeof(emsg)) == 0) {
            set_last_error(emsg);
        } else {
            set_last_error("代理拒绝请求 (Fail-Closed)");
            if (resp_out && resp_cap > 0U && resp_out[0] == '\0') {
                format_err_json(resp_out, resp_cap, resp_h.status, "代理拒绝请求 (Fail-Closed)");
            }
        }
        return resp_h.status;
    }
    set_last_error("");
    return 0;
}

static int ipc_roundtrip(uint16_t opcode, const void *payload, uint32_t payload_len,
                         uint32_t timeout_ms, char *resp_out, size_t resp_cap) {
    int use_ctrl = (opcode >= DIJUN_OP_GET_STATE) ? 1 : 0;
    return ipc_roundtrip_on(use_ctrl, opcode, payload, payload_len, timeout_ms,
                            resp_out, resp_cap);
}

/* Route config writes through AF_UNIX IPC (ZERO direct O_WRONLY writes in sandbox!) */
static int write_conf_via_ipc(const char *filename, const char *body) {
    if (!filename || !filename[0] || !body) return -EINVAL;
    if (strchr(filename, '/') != NULL || strstr(filename, "..") != NULL) return -EINVAL;
    char req[1024];
    int n = snprintf(req, sizeof(req), "%s\n%s", filename, body);
    if (n <= 0 || (size_t)n >= sizeof(req)) return -EMSGSIZE;
    char resp[768];
    return ipc_roundtrip(DIJUN_OP_WRITE_CONF, req, (uint32_t)n, 8000U, resp, sizeof(resp));
}

/* Read-only config inspection (strictly O_RDONLY | O_NOFOLLOW; returns empty on EACCES) */
static void read_conf_ro_locked(const char *filename, char *out, size_t cap) {
    out[0] = '\0';
    if (!filename || strchr(filename, '/') != NULL || strstr(filename, "..") != NULL) return;
    char full[384];
    snprintf(full, sizeof(full), "%s/%s", g_vendor_dir, filename);
    int fd = open(full, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return;
    ssize_t n = read(fd, out, cap - 1U);
    close(fd);
    if (n > 0) out[n] = '\0';
}

static uint32_t parse_kv_u32(const char *text, const char *key, uint32_t def_val) {
    if (!text || !key) return def_val;
    size_t klen = strlen(key);
    const char *p = text;
    while (*p) {
        while (*p == ' ' || *p == '\t') ++p;
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            char *endp = NULL;
            unsigned long v = strtoul(p + klen + 1U, &endp, 10);
            if (endp != p + klen + 1U) return (uint32_t)v;
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return def_val;
}

static int32_t parse_kv_i32(const char *text, const char *key, int32_t def_val) {
    if (!text || !key) return def_val;
    size_t klen = strlen(key);
    const char *p = text;
    while (*p) {
        while (*p == ' ' || *p == '\t') ++p;
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            char *endp = NULL;
            long v = strtol(p + klen + 1U, &endp, 10);
            if (endp != p + klen + 1U) return (int32_t)v;
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return def_val;
}

static int try_read_sysfs_i32_locked(const char *rel_path, int32_t *out_val) {
    char full[384];
    snprintf(full, sizeof(full), "%s/%s", g_sysfs_root, rel_path);
    int fd = open(full, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -1;
    char buf[32] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) return -1;
    char *endp = NULL;
    long v = strtol(buf, &endp, 10);
    if (endp == buf) return -1;
    if (out_val) *out_val = (int32_t)v;
    return 0;
}

static int32_t read_sysfs_i32_locked(const char *rel_path, int32_t def_val) {
    int32_t v = def_val;
    return (try_read_sysfs_i32_locked(rel_path, &v) == 0) ? v : def_val;
}

static uint32_t parse_kv_hex_u32(const char *buf, const char *key, uint32_t def_val) {
    if (!buf || !key) return def_val;
    size_t klen = strlen(key);
    const char *p = buf;
    while (*p) {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            char *endp = NULL;
            unsigned long v = strtoul(p + klen + 1U, &endp, 0);
            if (endp != p + klen + 1U) return (uint32_t)v;
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return def_val;
}

static int parse_json_i32(const char *json, const char *key, int32_t *out_val) {
    if (!json || !key || !out_val) return -1;
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') p++;
    char *endp = NULL;
    long v = strtol(p, &endp, 10);
    if (endp == p) return -1;
    *out_val = (int32_t)v;
    return 0;
}

static int parse_json_hex_u32(const char *json, const char *key, uint32_t *out_val) {
    if (!json || !key || !out_val) return -1;
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    char *endp = NULL;
    unsigned long v = strtoul(p, &endp, 0);
    if (endp == p) return -1;
    *out_val = (uint32_t)v;
    return 0;
}

static int read_guard_telemetry_locked(dijun_control_state_t *st) {
    char buf[1536];
    memset(buf, 0, sizeof(buf));
    read_conf_ro_locked("charge_policy.state", buf, sizeof(buf));
    if (strstr(buf, "capacity_pct=") != NULL) {
        int32_t cap = parse_kv_i32(buf, "capacity_pct", -1);
        if (cap >= 0 && cap <= 100) {
            st->batt_capacity_pct = (uint32_t)cap;
            st->batt_temp_deci_c = parse_kv_i32(buf, "batt_temp_dc", 260);
            st->bypass_armed_live = clamp_u32(parse_kv_u32(buf, "bypass_armed", 0U), 0U, 1U);
            st->bypass_active_live = clamp_u32(parse_kv_u32(buf, "bypass_active", 0U), 0U, 1U);
            st->charge_enable_live = clamp_u32(parse_kv_u32(buf, "charge_enable", 1U), 0U, 1U);
            st->smart_chg_hex_live = parse_kv_hex_u32(buf, "smart_chg_hex", 0x00500010U);
            st->guard_online = 1U;
            return 0;
        }
    }

    char jpath[384];
    snprintf(jpath, sizeof(jpath), "%s/escape_hatch/pd_jeita_guard.status", g_vendor_dir);
    int fd = open(jpath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd >= 0) {
        memset(buf, 0, sizeof(buf));
        ssize_t n = read(fd, buf, sizeof(buf) - 1U);
        close(fd);
        if (n > 0) {
            int32_t cap = -1, temp = 260, ba = 0, barm = 0, cen = 1;
            uint32_t shex = 0x00500010U;
            if (parse_json_i32(buf, "capacity", &cap) == 0 && cap >= 0 && cap <= 100) {
                (void)parse_json_i32(buf, "batt_temp_dc", &temp);
                (void)parse_json_i32(buf, "bypass_active", &ba);
                (void)parse_json_i32(buf, "bypass_armed", &barm);
                (void)parse_json_i32(buf, "charge_enable", &cen);
                (void)parse_json_hex_u32(buf, "smart_chg_hex", &shex);
                st->batt_capacity_pct = (uint32_t)cap;
                st->batt_temp_deci_c = temp;
                st->bypass_active_live = (ba != 0) ? 1U : 0U;
                st->bypass_armed_live = (barm != 0 || ((shex & 0x11U) == 0x11U)) ? 1U : 0U;
                st->charge_enable_live = (cen != 0) ? 1U : 0U;
                st->smart_chg_hex_live = shex;
                st->guard_online = 1U;
                return 0;
            }
        }
    }
    return -1;
}

static void load_state_locked(dijun_control_state_t *st) {
    memset(st, 0, sizeof(*st));
    char buf[640];

    /* Group 1 */
    read_conf_ro_locked("perf_refresh.conf", buf, sizeof(buf));
    st->perf_mode = clamp_u32(parse_kv_u32(buf, "perf_mode", 1U), 0U, 3U);
    st->refresh_mode = clamp_u32(parse_kv_u32(buf, "refresh_mode", 0U), 0U, 2U);

    read_conf_ro_locked("gpu_engine.conf", buf, sizeof(buf));
    st->gpu_mode = clamp_u32(parse_kv_u32(buf, "gpu_mode", 0U), 0U, 2U);

    read_conf_ro_locked("aod_gesture.conf", buf, sizeof(buf));
    st->aod_5s_enabled = clamp_u32(parse_kv_u32(buf, "aod_enabled", 1U), 0U, 1U);
    st->force_aod_off = clamp_u32(parse_kv_u32(buf, "force_aod_off", 0U), 0U, 1U);
    st->double_tap_wake = clamp_u32(parse_kv_u32(buf, "double_tap_wake", 1U), 0U, 1U);

    read_conf_ro_locked("touch_profile.conf", buf, sizeof(buf));
    st->game_touch_boost = clamp_u32(parse_kv_u32(buf, "game_touch_boost", 0U), 0U, 1U);
    st->edge_reject_level = clamp_u32(parse_kv_u32(buf, "edge_reject_level", 2U), 0U, 3U);

    /* Group 2 (default 100% full charge per persist.dijun.unattended_mode=0 policy) */
    read_conf_ro_locked("charging_policy.conf", buf, sizeof(buf));
    st->charge_limit_pct = clamp_u32(parse_kv_u32(buf, "charge_limit_pct", 100U), 50U, 100U);
    st->bypass_80_enabled = clamp_u32(parse_kv_u32(buf, "bypass_80_enabled", 0U), 0U, 1U);
    st->pps_full_unlock = clamp_u32(parse_kv_u32(buf, "pps_full_unlock", 1U), 0U, 1U);
    st->power_cap_w = snap_power_cap_w(parse_kv_u32(buf, "power_cap_w", 90U));
    st->night_temp_guard = clamp_u32(parse_kv_u32(buf, "night_temp_guard", 1U), 0U, 1U);
    st->reverse_10w_enabled = clamp_u32(parse_kv_u32(buf, "reverse_10w_enabled", 0U), 0U, 1U);

    if (read_guard_telemetry_locked(st) != 0) {
        int32_t cap = -1;
        int32_t temp = 260;
        if (try_read_sysfs_i32_locked("class/power_supply/battery/capacity", &cap) == 0 &&
            cap >= 0 && cap <= 100) {
            st->batt_capacity_pct = (uint32_t)cap;
            (void)try_read_sysfs_i32_locked("class/power_supply/battery/temp", &temp);
            st->batt_temp_deci_c = temp;
            st->guard_online = 1U;
            st->bypass_armed_live = (st->bypass_80_enabled && st->charge_limit_pct < 100U) ? 1U : 0U;
            st->bypass_active_live = (st->bypass_armed_live && st->batt_capacity_pct >= st->charge_limit_pct) ? 1U : 0U;
            st->charge_enable_live = st->bypass_active_live ? 0U : 1U;
            st->smart_chg_hex_live = st->bypass_armed_live
                                         ? (((st->charge_limit_pct & 0xFFU) << 16) | 0x0011U)
                                         : 0x00500010U;
        } else {
            st->batt_capacity_pct = 0U;
            st->batt_temp_deci_c = 0;
            st->guard_online = 0U;
            st->bypass_armed_live = 0U;
            st->bypass_active_live = 0U;
            st->charge_enable_live = 1U;
            st->smart_chg_hex_live = 0U;
        }
    }
    int32_t full_uah = read_sysfs_i32_locked("class/power_supply/battery/charge_full", 6100000);
    int32_t des_uah  = read_sysfs_i32_locked("class/power_supply/battery/charge_full_design", 6100000);
    if (des_uah > 100000 && full_uah > 0) {
        int32_t hpct = (int32_t)(((int64_t)full_uah * 100LL + (des_uah / 2)) / des_uah);
        st->batt_health_pct = (uint32_t)clamp_i32(hpct, 50, 100);
    } else {
        st->batt_health_pct = 100U;
    }

    /* Group 3 */
    read_conf_ro_locked("haptics_cs40l26.conf", buf, sizeof(buf));
    st->haptics_preset = clamp_u32(parse_kv_u32(buf, "preset_id", 0U), 0U, 5U);
    st->haptics_tap_pct = clamp_u32(parse_kv_u32(buf, "tap_pct", 52U), 0U, CTRL_HAPTICS_MAX_PCT);
    st->haptics_kbd_pct = clamp_u32(parse_kv_u32(buf, "kbd_pct", 46U), 0U, CTRL_HAPTICS_MAX_PCT);
    st->haptics_ring_pct = clamp_u32(parse_kv_u32(buf, "ring_pct", 58U), 0U, CTRL_HAPTICS_MAX_PCT);
    st->clab_braking_dms = clamp_u32(parse_kv_u32(buf, "clab_braking_dms", 60U),
                                     CTRL_HAPTICS_MIN_CLAB_DMS, CTRL_HAPTICS_MAX_CLAB_DMS);
    st->f0_trim_hz = clamp_i32(parse_kv_i32(buf, "f0_trim_hz", 0), -8, 8);

    read_conf_ro_locked("audio_effects.conf", buf, sizeof(buf));
    st->dual_spk_vocal_200 = clamp_u32(parse_kv_u32(buf, "dual_spk_vocal_200", 0U), 0U, 1U);
    st->spatial_audio_on = clamp_u32(parse_kv_u32(buf, "spatial_audio_on", 1U), 0U, 1U);
    st->usb_dac_bitperfect = clamp_u32(parse_kv_u32(buf, "usb_dac_bitperfect", 0U), 0U, 1U);

    read_conf_ro_locked("torch_level.conf", buf, sizeof(buf));
    st->torch_gear = clamp_u32(parse_kv_u32(buf, "torch_gear", 0U), 0U, CTRL_TORCH_MAX_GEAR);
    st->torch_current_ma = kTorchGearMa[st->torch_gear];

    /* Group 4 */
    read_conf_ro_locked("fp_mode.conf", buf, sizeof(buf));
    st->fp_blind_unlock = clamp_u32(parse_kv_u32(buf, "blind_unlock", 1U), 0U, 1U);

    read_conf_ro_locked("stealth_policy.conf", buf, sizeof(buf));
    st->dual_stealth_on = clamp_u32(parse_kv_u32(buf, "dual_stealth_on", 1U), 0U, 1U);

    read_conf_ro_locked("privacy_state.conf", buf, sizeof(buf));
    for (size_t i = 0U; i < CTRL_PURITY_MOD_COUNT; ++i) {
        st->purity_flags[i] = clamp_u32(parse_kv_u32(buf, kPurityKeys[i], 1U), 0U, 1U);
    }

    read_conf_ro_locked("hotspot_policy.conf", buf, sizeof(buf));
    st->hotspot_band = clamp_u32(parse_kv_u32(buf, "hotspot_band", 0U), 0U, 2U);

    read_conf_ro_locked("call_assist.conf", buf, sizeof(buf));
    st->offline_caller_id = clamp_u32(parse_kv_u32(buf, "offline_caller_id", 1U), 0U, 1U);
    st->silent_call_rec = clamp_u32(parse_kv_u32(buf, "silent_call_rec", 0U), 0U, 1U);

    read_conf_ro_locked("gnss_nlp.conf", buf, sizeof(buf));
    st->offline_nlp_on = clamp_u32(parse_kv_u32(buf, "offline_nlp_on", 1U), 0U, 1U);

    read_conf_ro_locked("euicc_trigger.conf", buf, sizeof(buf));
    st->esim_wake_seq = parse_kv_u32(buf, "esim_wake_seq", 0U);

    /* Group 5 */
    read_conf_ro_locked("anco_freeze.conf", buf, sizeof(buf));
    st->anco_auto_freeze = clamp_u32(parse_kv_u32(buf, "anco_auto_freeze", 1U), 0U, 1U);

    read_conf_ro_locked("oom_flash_swap.conf", buf, sizeof(buf));
    st->emergency_flash_swap = clamp_u32(parse_kv_u32(buf, "emergency_flash_swap_enabled", 0U), 0U, 1U);

    read_conf_ro_locked("storage_display_ext.conf", buf, sizeof(buf));
    st->wireless_cast_enabled = clamp_u32(parse_kv_u32(buf, "wireless_cast_enabled", 0U), 0U, 1U);
    st->usb_eject_seq = parse_kv_u32(buf, "usb_eject_seq", 0U);

    read_conf_ro_locked("dev_connect.conf", buf, sizeof(buf));
    st->usb_hdc_enabled = clamp_u32(parse_kv_u32(buf, "usb_hdc_enabled", 0U), 0U, 1U);
    st->wireless_debug_on = clamp_u32(parse_kv_u32(buf, "wireless_debug_on", 0U), 0U, 1U);
    st->usb_ncm_tether = clamp_u32(parse_kv_u32(buf, "usb_ncm_tether", 0U), 0U, 1U);

    /* Never open /dev/block/by-name/misc directly from HAP sandbox! */
    (void)g_misc_path;
    st->last_reboot_target = 0U;
}

void ctrl_bridge_set_paths(const char *vendor_dir, const char *misc_path,
                           const char *sysfs_root) {
    pthread_mutex_lock(&g_ctrl_mtx);
    if (vendor_dir && vendor_dir[0]) {
        snprintf(g_vendor_dir, sizeof(g_vendor_dir), "%s", vendor_dir);
    }
    if (misc_path && misc_path[0]) {
        snprintf(g_misc_path, sizeof(g_misc_path), "%s", misc_path);
    }
    if (sysfs_root && sysfs_root[0]) {
        snprintf(g_sysfs_root, sizeof(g_sysfs_root), "%s", sysfs_root);
    }
    pthread_mutex_unlock(&g_ctrl_mtx);
}

void ctrl_bridge_set_socket_path(const char *sock_path) {
    pthread_mutex_lock(&g_ctrl_mtx);
    if (sock_path && sock_path[0]) {
        snprintf(g_log_sock_path, sizeof(g_log_sock_path), "%s", sock_path);
        snprintf(g_ctrl_sock_path, sizeof(g_ctrl_sock_path), "%s", sock_path);
    } else {
        snprintf(g_log_sock_path, sizeof(g_log_sock_path), "%s", DIJUN_LOG_SOCKET_PATH);
        snprintf(g_ctrl_sock_path, sizeof(g_ctrl_sock_path), "%s", DIJUN_CTRL_SOCKET_PATH);
    }
    pthread_mutex_unlock(&g_ctrl_mtx);
}

void ctrl_bridge_set_log_socket_path(const char *sock_path) {
    pthread_mutex_lock(&g_ctrl_mtx);
    if (sock_path && sock_path[0]) {
        snprintf(g_log_sock_path, sizeof(g_log_sock_path), "%s", sock_path);
    } else {
        snprintf(g_log_sock_path, sizeof(g_log_sock_path), "%s", DIJUN_LOG_SOCKET_PATH);
    }
    pthread_mutex_unlock(&g_ctrl_mtx);
}

void ctrl_bridge_set_ctrl_socket_path(const char *sock_path) {
    pthread_mutex_lock(&g_ctrl_mtx);
    if (sock_path && sock_path[0]) {
        snprintf(g_ctrl_sock_path, sizeof(g_ctrl_sock_path), "%s", sock_path);
    } else {
        snprintf(g_ctrl_sock_path, sizeof(g_ctrl_sock_path), "%s", DIJUN_CTRL_SOCKET_PATH);
    }
    pthread_mutex_unlock(&g_ctrl_mtx);
}

int ctrl_bridge_load_state(dijun_control_state_t *out_state) {
    if (!out_state) return -EINVAL;
    pthread_mutex_lock(&g_ctrl_mtx);
    load_state_locked(out_state);
    pthread_mutex_unlock(&g_ctrl_mtx);
    return 0;
}

int ctrl_bridge_get_rom_version(char *out, size_t cap) {
    if (!out || cap < 8U) return -EINVAL;
    snprintf(out, cap, "HarmonyOS-NEXT-7.0-dijun-alpha");

    char resp[1024];
    if (ipc_roundtrip(DIJUN_OP_PING, NULL, 0U, 2000U, resp, sizeof(resp)) == 0) {
        char rv[128];
        if (extract_json_str(resp, "romVersion", rv, sizeof(rv)) == 0) {
            snprintf(out, cap, "%s", rv);
            return 0;
        }
    }
    return 0;
}

int ctrl_bridge_set_group1_perf_display(uint32_t perf_mode, uint32_t refresh_mode,
                                        uint32_t gpu_mode, uint32_t aod_5s,
                                        uint32_t force_aod_off, uint32_t dt2w,
                                        uint32_t game_touch, uint32_t edge_level) {
    uint32_t pm = clamp_u32(perf_mode, 0U, 3U);
    uint32_t rm = clamp_u32(refresh_mode, 0U, 2U);
    uint32_t gm = clamp_u32(gpu_mode, 0U, 2U);
    uint32_t a5 = aod_5s ? 1U : 0U;
    uint32_t fo = force_aod_off ? 1U : 0U;
    uint32_t dw = dt2w ? 1U : 0U;
    uint32_t gt = game_touch ? 1U : 0U;
    uint32_t el = clamp_u32(edge_level, 0U, 3U);

    static const char *const kPerfDaemonToks[4] = { "powersave", "balance", "performance", "monster" };
    static const char *const kRefNames[3]       = { "smart", "lock120", "lock60" };
    static const char *const kGpuNames[3]       = { "dual", "mali", "panvk" };

    char b_pm[64], b_pr[160], b_rf[96], b_gpu[128], b_aod[256], b_aod_leg[64], b_tp[160];
    snprintf(b_pm, sizeof(b_pm), "%s\n", kPerfDaemonToks[pm]);
    snprintf(b_pr, sizeof(b_pr), "perf_mode=%u\nperf_profile=%s\nrefresh_mode=%u\n",
             pm, kPerfDaemonToks[pm], rm);
    snprintf(b_rf, sizeof(b_rf), "mode=%s\nmode_id=%u\n", kRefNames[rm], rm);
    snprintf(b_gpu, sizeof(b_gpu), "gpu_mode=%u\ndefault=%s\nhybris_hotbind=%u\n",
             gm, kGpuNames[gm], (gm == 2U) ? 0U : 1U);
    snprintf(b_aod, sizeof(b_aod),
             "aod_enabled=%u\nforce_aod_off=%u\nsingle_tap_aod_5s=%u\n"
             "double_tap_wake=%u\nlockscreen_dt2s=%u\npocket_guard=1\n"
             "aod_duration_ms=5000\naod_max_bri_hw=327\npixel_shift_px=8\n",
             a5, fo, a5, dw, dw);
    snprintf(b_aod_leg, sizeof(b_aod_leg), "enable=%u\nforce_off=%u\n",
             (a5 && !fo) ? 1U : 0U, fo);
    snprintf(b_tp, sizeof(b_tp),
             "edge_reject_level=%u\ngame_touch_boost=%u\nfastchg_antinoise_auto=1\n",
             el, gt);

    int rc;
    if ((rc = write_conf_via_ipc("perf_mode.conf", b_pm)) != 0) return rc;
    if ((rc = write_conf_via_ipc("perf_refresh.conf", b_pr)) != 0) return rc;
    if ((rc = write_conf_via_ipc("refresh_mode.conf", b_rf)) != 0) return rc;
    if ((rc = write_conf_via_ipc("gpu_engine.conf", b_gpu)) != 0) return rc;
    if ((rc = write_conf_via_ipc("aod_gesture.conf", b_aod)) != 0) return rc;
    if ((rc = write_conf_via_ipc("aod.conf", b_aod_leg)) != 0) return rc;
    return write_conf_via_ipc("touch_profile.conf", b_tp);
}

int ctrl_bridge_set_group2_charging(uint32_t limit_pct, uint32_t bypass_80,
                                    uint32_t pps_unlock, uint32_t power_cap_w,
                                    uint32_t night_guard, uint32_t rev_10w) {
    uint32_t lim = clamp_u32(limit_pct, 50U, 100U);
    uint32_t b80 = bypass_80 ? 1U : 0U;
    uint32_t pps = pps_unlock ? 1U : 0U;
    uint32_t cap_w = snap_power_cap_w(power_cap_w);
    uint32_t ng  = night_guard ? 1U : 0U;
    uint32_t r10 = rev_10w ? 1U : 0U;
    if (r10) b80 = 0U;
    if (lim >= 100U) b80 = 0U;

    char body[320];
    snprintf(body, sizeof(body),
             "charge_limit_pct=%u\n"
             "bypass_80_enabled=%u\n"
             "pps_full_unlock=%u\n"
             "smart_fv=0\n"
             "power_cap_w=%u\n"
             "night_temp_guard=%u\n"
             "reverse_10w_enabled=%u\n"
             "policy_source=user\n",
             lim, b80, pps, cap_w, ng, r10);

    char cfg_body[224];
    snprintf(cfg_body, sizeof(cfg_body),
             "cap_pct=%u\n"
             "auto_bypass=%u\n"
             "ui_normalize=0\n"
             "power_tier=%u\n"
             "revchg=%u\n"
             "policy_source=user\n",
             b80 ? lim : 100U, b80, cap_w, r10);

    int rc = write_conf_via_ipc("charging_policy.conf", body);
    if (rc != 0) return rc;
    return write_conf_via_ipc("charge_policy.cfg", cfg_body);
}

int ctrl_bridge_set_group3_haptics_audio(uint32_t preset, uint32_t tap_pct,
                                         uint32_t kbd_pct, uint32_t ring_pct,
                                         uint32_t clab_dms, int32_t f0_trim_hz,
                                         uint32_t vocal_200, uint32_t spatial_on,
                                         uint32_t usb_dac_bp, uint32_t torch_gear) {
    uint32_t pr = clamp_u32(preset, 0U, 5U);
    uint32_t tp = clamp_u32(tap_pct, 0U, CTRL_HAPTICS_MAX_PCT);
    uint32_t kp = clamp_u32(kbd_pct, 0U, CTRL_HAPTICS_MAX_PCT);
    uint32_t rp = clamp_u32(ring_pct, 0U, CTRL_HAPTICS_MAX_PCT);
    uint32_t cb = clamp_u32(clab_dms, CTRL_HAPTICS_MIN_CLAB_DMS, CTRL_HAPTICS_MAX_CLAB_DMS);
    int32_t  f0 = clamp_i32(f0_trim_hz, -8, 8);
    uint32_t tg = clamp_u32(torch_gear, 0U, CTRL_TORCH_MAX_GEAR);
    uint32_t ma = kTorchGearMa[tg];

    char hbody[256], abody[160], tbody[96];
    snprintf(hbody, sizeof(hbody),
             "preset_id=%u\ntap_pct=%u\nkbd_pct=%u\nring_pct=%u\ndial_pct=%u\n"
             "clab_braking_dms=%u\nf0_trim_hz=%d\nvbst_ceiling_pct=64\n",
             pr, tp, kp, rp, kp, cb, (int)f0);
    snprintf(abody, sizeof(abody),
             "dual_spk_vocal_200=%u\nspatial_audio_on=%u\nusb_dac_bitperfect=%u\n",
             vocal_200 ? 1U : 0U, spatial_on ? 1U : 0U, usb_dac_bp ? 1U : 0U);
    snprintf(tbody, sizeof(tbody),
             "torch_gear=%u\ntorch_ma=%u\nmax_ma=500\n", tg, ma);

    int rc;
    if ((rc = write_conf_via_ipc("haptics_cs40l26.conf", hbody)) != 0) return rc;
    if ((rc = write_conf_via_ipc("audio_effects.conf", abody)) != 0) return rc;
    return write_conf_via_ipc("torch_level.conf", tbody);
}

int ctrl_bridge_set_group4_sec_purity_comms(uint32_t fp_blind, uint32_t stealth_on,
                                            uint32_t purity_mask_6bit, uint32_t hotspot_band,
                                            uint32_t caller_id, uint32_t call_rec,
                                            uint32_t offline_nlp, uint32_t wake_esim) {
    uint32_t fb = fp_blind ? 1U : 0U;
    uint32_t st = stealth_on ? 1U : 0U;
    uint32_t hb = clamp_u32(hotspot_band, 0U, 2U);
    static const char *const kHotspotNames[3] = { "5g", "6g-eht", "relay" };

    char fp_b[192], st_b[96], pr_b[288], hs_b[128], ca_b[128], gn_b[96], eu_b[96];
    snprintf(fp_b, sizeof(fp_b),
             "blind_unlock=%u\nlow_bat_cutoff_pct=15\nhaptic_ms=12\n"
             "sensor_center_x_permil=500\nsensor_center_y_permil=782\nsensor_radius_px=92\n",
             fb);
    snprintf(st_b, sizeof(st_b), "dual_stealth_on=%u\nhide_dev_traces=%u\n", st, st);
    snprintf(pr_b, sizeof(pr_b),
             "hiview_telemetry=%u\n"
             "oaid_zero_lock=%u\n"
             "security_guard_cloud=%u\n"
             "install_cloud_scan=%u\n"
             "browser_url_check=%u\n"
             "ad_bidding_sink=%u\n",
             (purity_mask_6bit & (1U << 0)) ? 1U : 0U,
             (purity_mask_6bit & (1U << 1)) ? 1U : 0U,
             (purity_mask_6bit & (1U << 2)) ? 1U : 0U,
             (purity_mask_6bit & (1U << 3)) ? 1U : 0U,
             (purity_mask_6bit & (1U << 4)) ? 1U : 0U,
             (purity_mask_6bit & (1U << 5)) ? 1U : 0U);
    snprintf(hs_b, sizeof(hs_b), "hotspot_band=%u\nhotspot_profile=%s\n", hb, kHotspotNames[hb]);
    snprintf(ca_b, sizeof(ca_b),
             "offline_caller_id=%u\nsilent_call_rec=%u\nprox_ear_lock=1\n",
             caller_id ? 1U : 0U, call_rec ? 1U : 0U);
    snprintf(gn_b, sizeof(gn_b), "offline_nlp_on=%u\nbaro_altitude_assist=1\n",
             offline_nlp ? 1U : 0U);

    pthread_mutex_lock(&g_ctrl_mtx);
    char prev_eu[128];
    read_conf_ro_locked("euicc_trigger.conf", prev_eu, sizeof(prev_eu));
    uint32_t eseq = parse_kv_u32(prev_eu, "esim_wake_seq", 0U);
    pthread_mutex_unlock(&g_ctrl_mtx);
    if (wake_esim) eseq++;
    snprintf(eu_b, sizeof(eu_b), "esim_wake_seq=%u\nidle_exit_ms=60000\n", eseq);

    int rc;
    if ((rc = write_conf_via_ipc("fp_mode.conf", fp_b)) != 0) return rc;
    if ((rc = write_conf_via_ipc("stealth_policy.conf", st_b)) != 0) return rc;
    if ((rc = write_conf_via_ipc("privacy_state.conf", pr_b)) != 0) return rc;
    if ((rc = write_conf_via_ipc("hotspot_policy.conf", hs_b)) != 0) return rc;
    if ((rc = write_conf_via_ipc("call_assist.conf", ca_b)) != 0) return rc;
    if ((rc = write_conf_via_ipc("gnss_nlp.conf", gn_b)) != 0) return rc;
    return write_conf_via_ipc("euicc_trigger.conf", eu_b);
}

int ctrl_bridge_set_group5_system_maint(uint32_t anco_freeze, uint32_t emerg_swap,
                                        uint32_t wireless_cast, uint32_t trigger_usb_eject,
                                        uint32_t usb_hdc, uint32_t wireless_dbg,
                                        uint32_t usb_ncm) {
    uint32_t af = anco_freeze ? 1U : 0U;
    uint32_t es = emerg_swap ? 1U : 0U;

    char af_b[96], sw_b[128], sd_b[128], dc_b[128];
    snprintf(af_b, sizeof(af_b), "anco_auto_freeze=%u\nalarm_exempt=1\n", af);
    snprintf(sw_b, sizeof(sw_b),
             "emergency_flash_swap_enabled=%u\nemergency_swap_mb=%u\nzram_size_mb=8192\n",
             es, es ? 4096U : 0U);
    snprintf(dc_b, sizeof(dc_b),
             "usb_hdc_enabled=%u\nwireless_debug_on=%u\nusb_ncm_tether=%u\n",
             usb_hdc ? 1U : 0U, wireless_dbg ? 1U : 0U, usb_ncm ? 1U : 0U);

    pthread_mutex_lock(&g_ctrl_mtx);
    char prev_sd[192];
    read_conf_ro_locked("storage_display_ext.conf", prev_sd, sizeof(prev_sd));
    uint32_t ej_seq = parse_kv_u32(prev_sd, "usb_eject_seq", 0U);
    pthread_mutex_unlock(&g_ctrl_mtx);
    if (trigger_usb_eject) ej_seq++;
    snprintf(sd_b, sizeof(sd_b),
             "wireless_cast_enabled=%u\nusb_eject_seq=%u\n",
             wireless_cast ? 1U : 0U, ej_seq);

    int rc;
    if ((rc = write_conf_via_ipc("anco_freeze.conf", af_b)) != 0) return rc;
    if ((rc = write_conf_via_ipc("oom_flash_swap.conf", sw_b)) != 0) return rc;
    if ((rc = write_conf_via_ipc("storage_display_ext.conf", sd_b)) != 0) return rc;
    return write_conf_via_ipc("dev_connect.conf", dc_b);
}

int ctrl_bridge_arm_reboot_target(uint32_t target_mode, const char *ota_pkg_path,
                                  char *err_buf, size_t err_cap) {
    if (target_mode != DJBC_MODE_RECOVERY &&
        target_mode != DJBC_MODE_FASTBOOTD &&
        target_mode != DJBC_MODE_AUTO_OTA) {
        const char *m = "无效的重启目标模式";
        set_last_error(m);
        if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "%s", m);
        return -EINVAL;
    }
    const char *pkg = ota_pkg_path ? ota_pkg_path : "";
    if (strstr(pkg, "..") != NULL) {
        const char *m = "OTA 包路径包含非法目录穿越";
        set_last_error(m);
        if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "%s", m);
        return -EINVAL;
    }
    for (size_t i = 0U; pkg[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)pkg[i];
        if (c < 0x20U || c == ';' || c == '|' || c == '&' || c == '`') {
            const char *m = "OTA 包路径包含非法字符";
            set_last_error(m);
            if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "%s", m);
            return -EINVAL;
        }
    }

    pthread_mutex_lock(&g_ctrl_mtx);
    uint32_t nonce = ++g_djbc_nonce;
    pthread_mutex_unlock(&g_ctrl_mtx);

    /* Never write /dev/block/by-name/misc inside HAP sandbox; route via IPC */
    char req[256];
    int n = snprintf(req, sizeof(req), "mode=%u\nnonce=%u\npath=%s\n",
                     target_mode, nonce, pkg);
    if (n <= 0 || (size_t)n >= sizeof(req)) {
        if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "重启指令负载过长");
        return -EMSGSIZE;
    }
    char resp[768];
    int rc = ipc_roundtrip(DIJUN_OP_ARM_REBOOT, req, (uint32_t)n, 8000U, resp, sizeof(resp));
    if (rc != 0 && err_buf && err_cap > 0U) {
        ctrl_bridge_get_last_error(err_buf, err_cap);
    }
    return rc;
}

static int ends_with_ci_local(const char *s, const char *suf) {
    size_t sl = strlen(s), fl = strlen(suf);
    if (sl < fl) return 0;
    for (size_t i = 0U; i < fl; ++i) {
        unsigned char a = (unsigned char)s[sl - fl + i];
        unsigned char b = (unsigned char)suf[i];
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + 32U);
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 32U);
        if (a != b) return 0;
    }
    return 1;
}

static int hex_nibble_local(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10U);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10U);
    return -1;
}

/* Single-pass strict RFC 3986 percent-decoding.
 * Rejects malformed %XX, decoded NUL (%00), decoded backslash (%5C),
 * decoded control bytes (<0x20 or 0x7F), and residual encoded traversal
 * patterns (%252e/%252f/%255c/%2500 -> %2e/%2f/%5c/%00 after single pass). */
static int uri_percent_decode_strict(const char *src, char *dst, size_t dst_cap) {
    if (!src || !dst || dst_cap < 2U) return -EINVAL;
    size_t oi = 0U;
    for (size_t i = 0U; src[i] != '\0'; ) {
        unsigned char c = (unsigned char)src[i];
        unsigned char out_b = c;
        if (c == '%') {
            int hi = (src[i + 1U] != '\0') ? hex_nibble_local((unsigned char)src[i + 1U]) : -1;
            int lo = (hi >= 0 && src[i + 2U] != '\0') ? hex_nibble_local((unsigned char)src[i + 2U]) : -1;
            if (hi < 0 || lo < 0) return -EINVAL;
            out_b = (unsigned char)((hi << 4) | lo);
            if (out_b == 0x00U) return -EINVAL;
            if (out_b == '\\') return -EACCES;
            if (out_b < 0x20U || out_b == 0x7FU) return -EINVAL;
            i += 3U;
        } else {
            if (c == '\\') return -EACCES;
            if (c < 0x20U || c == 0x7FU) return -EINVAL;
            i += 1U;
        }
        if (oi + 1U >= dst_cap) return -ENAMETOOLONG;
        dst[oi++] = (char)out_b;
    }
    dst[oi] = '\0';

    /* Reject double-encoded traversal/NUL sequences that survived as literal %XX */
    for (size_t i = 0U; dst[i] != '\0'; ++i) {
        if (dst[i] == '%' && dst[i + 1U] != '\0' && dst[i + 2U] != '\0') {
            int hi = hex_nibble_local((unsigned char)dst[i + 1U]);
            int lo = hex_nibble_local((unsigned char)dst[i + 2U]);
            if (hi >= 0 && lo >= 0) {
                unsigned char b = (unsigned char)((hi << 4) | lo);
                if (b == 0x00U || b == '.' || b == '/' || b == '\\' || b == '%') {
                    return -EACCES;
                }
            }
        }
    }
    return 0;
}

static int path_has_traversal_or_bad_segments(const char *path) {
    if (!path || path[0] != '/') return 1;
    const char *p = path;
    while (*p) {
        if (*p == '/') {
            if (p[1] == '/') return 1; /* Reject unnormalized '//' */
            p++;
            continue;
        }
        const char *seg = p;
        while (*p && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        if ((slen == 1U && seg[0] == '.') ||
            (slen == 2U && seg[0] == '.' && seg[1] == '.')) {
            return 1;
        }
    }
    if (strstr(path, "..") != NULL) return 1;
    return 0;
}

static int sanitize_uri_to_local_path(const char *uri, char *out_path, size_t out_cap) {
    if (!uri || !uri[0] || !out_path || out_cap < 32U) return -EINVAL;
    if (strchr(uri, '?') != NULL || strchr(uri, '#') != NULL) return -EINVAL;

    char decoded[1024];
    int wn = -1;
    if (strncmp(uri, "file://", 7U) == 0) {
        /* Parse & validate raw authority BEFORE percent-decoding the path component
         * so encoded slashes (%2f) in authority cannot mutate URI structure! */
        const char *raw = uri + 7U;
        if (raw[0] == '/') {
            int drc = uri_percent_decode_strict(raw, decoded, sizeof(decoded));
            if (drc != 0) return drc;
            wn = snprintf(out_path, out_cap, "%s", decoded);
        } else {
            const char *raw_sl = strchr(raw, '/');
            if (!raw_sl || raw_sl == raw || raw_sl[1] == '\0') return -EINVAL;
            size_t auth_len = (size_t)(raw_sl - raw);
            if (auth_len >= 128U) return -EINVAL;
            for (const char *a = raw; a < raw_sl; ++a) {
                unsigned char ac = (unsigned char)*a;
                if (ac == '%' || ac == '\\') return -EACCES;
                if (!((ac >= 'a' && ac <= 'z') || (ac >= 'A' && ac <= 'Z') ||
                      (ac >= '0' && ac <= '9') || ac == '.' || ac == '_' || ac == '-')) {
                    return -EINVAL;
                }
            }
            if ((auth_len == 1U && raw[0] == '.') ||
                (auth_len == 2U && raw[0] == '.' && raw[1] == '.')) {
                return -EACCES;
            }
            for (size_t i = 0U; i + 1U < auth_len; ++i) {
                if (raw[i] == '.' && raw[i + 1U] == '.') return -EACCES;
            }

            int drc = uri_percent_decode_strict(raw_sl, decoded, sizeof(decoded));
            if (drc != 0) return drc;

            if (auth_len == 5U && memcmp(raw, "media", 5U) == 0) {
                const char *rest = decoded;
                while (*rest == '/') rest++;
                if (strncmp(rest, "storage/media/100/local/files/", 30U) == 0) {
                    wn = snprintf(out_path, out_cap, "/%s", rest);
                } else {
                    wn = snprintf(out_path, out_cap, "/storage/media/100/local/files/%s", rest);
                }
            } else if (auth_len == 4U && memcmp(raw, "docs", 4U) == 0) {
                const char *rest = decoded;
                while (*rest == '/') rest++;
                if (strncmp(rest, "storage/Users/currentUser/", 26U) == 0) {
                    wn = snprintf(out_path, out_cap, "/%s", rest);
                } else if (strncmp(rest, "storage/media/100/local/files/", 30U) == 0) {
                    wn = snprintf(out_path, out_cap, "/%s", rest);
                } else {
                    wn = snprintf(out_path, out_cap, "/storage/Users/currentUser/%s", rest);
                }
            } else {
                wn = snprintf(out_path, out_cap, "%s", decoded);
            }
        }
    } else if (uri[0] == '/') {
        size_t ulen = strlen(uri);
        if (ulen >= sizeof(decoded)) return -ENAMETOOLONG;
        memcpy(decoded, uri, ulen + 1U);
        /* Also block encoded traversal smuggled in raw paths */
        for (size_t i = 0U; decoded[i] != '\0'; ++i) {
            if (decoded[i] == '\\') return -EACCES;
            if (decoded[i] == '%' && decoded[i + 1U] != '\0' && decoded[i + 2U] != '\0') {
                int hi = hex_nibble_local((unsigned char)decoded[i + 1U]);
                int lo = hex_nibble_local((unsigned char)decoded[i + 2U]);
                if (hi >= 0 && lo >= 0) {
                    unsigned char b = (unsigned char)((hi << 4) | lo);
                    if (b == 0x00U || b == '.' || b == '/' || b == '\\' || b == '%') {
                        return -EACCES;
                    }
                }
            }
        }
        wn = snprintf(out_path, out_cap, "%s", decoded);
    } else {
        return -EINVAL;
    }

    if (wn <= 0 || (size_t)wn >= out_cap) return -ENAMETOOLONG;
    if (path_has_traversal_or_bad_segments(out_path)) return -EACCES;

    for (size_t i = 0U; out_path[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)out_path[i];
        if (c < 0x20U || c == 0x7FU || c == '\\' ||
            c == ';' || c == '|' || c == '&' || c == '`' || c == '$' ||
            c == '<' || c == '>' || c == '\'' || c == '"') {
            return -EINVAL;
        }
    }
    if (!ends_with_ci_local(out_path, ".hap") &&
        !ends_with_ci_local(out_path, ".hsp") &&
        !ends_with_ci_local(out_path, ".app") &&
        !ends_with_ci_local(out_path, ".apk")) {
        return -EINVAL;
    }
    return 0;
}

int ctrl_bridge_sanitize_uri(const char *uri, char *out_path, size_t out_cap) {
    return sanitize_uri_to_local_path(uri, out_path, out_cap);
}

int ctrl_bridge_ctrl_ping(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 64U) return -EINVAL;
    return ipc_roundtrip_on(1, DIJUN_OP_PING, NULL, 0U, 5000U, json_out, json_cap);
}

int ctrl_bridge_fetch_state_via_ipc(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 256U) return -EINVAL;
    return ipc_roundtrip_on(1, DIJUN_OP_GET_STATE, NULL, 0U, 8000U, json_out, json_cap);
}

int ctrl_bridge_dispatch_package_install(const char *pkg_uri_or_path,
                                         char *summary_out, size_t summary_cap) {
    char local_p[1024];
    int s_rc = sanitize_uri_to_local_path(pkg_uri_or_path, local_p, sizeof(local_p));
    if (s_rc != 0) {
        const char *m = "安装包路径或后缀校验未通过 (仅允许 .hap/.hsp/.app/.apk 且禁止目录穿越)";
        set_last_error(m);
        if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", m);
        return s_rc;
    }

    /* Fail-Closed IPC dispatch to on-demand dijun_ctrl_agent:
     * NEVER fork()+execv() inside HAP sandbox, NEVER write state directly.
     * Timeout 120000ms accommodates container cold start + 4 GiB streaming APK install. */
    char resp[1024];
    int rc = ipc_roundtrip(DIJUN_OP_INSTALL_PKG, local_p, (uint32_t)strlen(local_p),
                           120000U, resp, sizeof(resp));
    if (rc != 0) {
        char emsg[224] = "";
        ctrl_bridge_get_last_error(emsg, sizeof(emsg));
        if (summary_out && summary_cap > 0U) {
            snprintf(summary_out, summary_cap, "安装失败 (rc=%d): %s",
                     rc, emsg[0] ? emsg : "特权安装代理不可用 (Fail-Closed 已拒绝)");
        }
        return rc;
    }

    char msg[224] = "";
    if (extract_json_str(resp, "message", msg, sizeof(msg)) != 0) {
        snprintf(msg, sizeof(msg), "已完成安装包校验与分发");
    }
    if (summary_out && summary_cap > 0U) {
        snprintf(summary_out, summary_cap, "%s", msg);
    }
    return 0;
}

int ctrl_bridge_log_ping(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 64U) return -EINVAL;
    return ipc_roundtrip(DIJUN_OP_PING, NULL, 0U, 5000U, json_out, json_cap);
}

int ctrl_bridge_log_estimate(const char *tier, char *json_out, size_t json_cap) {
    if (!tier || !tier[0] || !json_out || json_cap < 128U) return -EINVAL;
    return ipc_roundtrip(DIJUN_OP_ESTIMATE_SIZE, tier, (uint32_t)strlen(tier),
                         30000U, json_out, json_cap);
}

int ctrl_bridge_log_export(const char *tier, char *json_out, size_t json_cap) {
    if (!tier || !tier[0] || !json_out || json_cap < 256U) return -EINVAL;
    /* Full tier may sanitize & compress many MB; allow up to 120s over async worker */
    return ipc_roundtrip(DIJUN_OP_EXPORT_LOGS, tier, (uint32_t)strlen(tier),
                         120000U, json_out, json_cap);
}

int ctrl_bridge_log_start_record(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 128U) return -EINVAL;
    return ipc_roundtrip(DIJUN_OP_START_RECORD, NULL, 0U, 15000U, json_out, json_cap);
}

int ctrl_bridge_log_record_status(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 128U) return -EINVAL;
    return ipc_roundtrip(DIJUN_OP_RECORD_STATUS, NULL, 0U, 5000U, json_out, json_cap);
}

int ctrl_bridge_log_stop_and_pack(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 256U) return -EINVAL;
    return ipc_roundtrip(DIJUN_OP_STOP_AND_PACK, NULL, 0U, 120000U, json_out, json_cap);
}

int ctrl_bridge_log_cancel_record(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 64U) return -EINVAL;
    return ipc_roundtrip(DIJUN_OP_CANCEL_RECORD, NULL, 0U, 5000U, json_out, json_cap);
}

int ctrl_bridge_state_to_json(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 768U) return -EINVAL;
    dijun_control_state_t st;
    (void)ctrl_bridge_load_state(&st);

    uint32_t pmask = 0U;
    for (uint32_t i = 0U; i < CTRL_PURITY_MOD_COUNT; ++i) {
        if (st.purity_flags[i]) pmask |= (1U << i);
    }

    int n = snprintf(
        json_out, json_cap,
        "{"
        "\"perfMode\":%u,\"refreshMode\":%u,\"gpuMode\":%u,"
        "\"aod5s\":%s,\"forceAodOff\":%s,\"dt2w\":%s,"
        "\"gameTouch\":%s,\"edgeLevel\":%u,"
        "\"chargeLimit\":%u,\"bypass80\":%s,\"ppsUnlock\":%s,\"powerCapW\":%u,"
        "\"nightGuard\":%s,\"reverse10w\":%s,"
        "\"battPct\":%u,\"battTempDeciC\":%d,\"battHealthPct\":%u,"
        "\"guardOnline\":%s,\"bypassArmedLive\":%s,\"bypassActiveLive\":%s,"
        "\"chargeEnableLive\":%s,\"smartChgHex\":\"0x%08x\","
        "\"hapPreset\":%u,\"tapPct\":%u,\"kbdPct\":%u,\"ringPct\":%u,"
        "\"clabDms\":%u,\"f0TrimHz\":%d,"
        "\"vocal200\":%s,\"spatialAudio\":%s,\"usbDacBp\":%s,"
        "\"torchGear\":%u,\"torchMa\":%u,"
        "\"fpBlind\":%s,\"stealthOn\":%s,\"purityMask\":%u,"
        "\"hotspotBand\":%u,\"callerId\":%s,\"callRec\":%s,"
        "\"offlineNlp\":%s,\"esimWakeSeq\":%u,"
        "\"ancoFreeze\":%s,\"emergSwap\":%s,\"wirelessCast\":%s,\"usbEjectSeq\":%u,"
        "\"usbHdc\":%s,\"wirelessDebug\":%s,\"usbNcm\":%s,\"rebootTarget\":%u"
        "}",
        st.perf_mode, st.refresh_mode, st.gpu_mode,
        st.aod_5s_enabled ? "true" : "false",
        st.force_aod_off ? "true" : "false",
        st.double_tap_wake ? "true" : "false",
        st.game_touch_boost ? "true" : "false",
        st.edge_reject_level,
        st.charge_limit_pct,
        st.bypass_80_enabled ? "true" : "false",
        st.pps_full_unlock ? "true" : "false",
        st.power_cap_w,
        st.night_temp_guard ? "true" : "false",
        st.reverse_10w_enabled ? "true" : "false",
        st.batt_capacity_pct, st.batt_temp_deci_c, st.batt_health_pct,
        st.guard_online ? "true" : "false",
        st.bypass_armed_live ? "true" : "false",
        st.bypass_active_live ? "true" : "false",
        st.charge_enable_live ? "true" : "false",
        st.smart_chg_hex_live,
        st.haptics_preset, st.haptics_tap_pct, st.haptics_kbd_pct, st.haptics_ring_pct,
        st.clab_braking_dms, (int)st.f0_trim_hz,
        st.dual_spk_vocal_200 ? "true" : "false",
        st.spatial_audio_on ? "true" : "false",
        st.usb_dac_bitperfect ? "true" : "false",
        st.torch_gear, st.torch_current_ma,
        st.fp_blind_unlock ? "true" : "false",
        st.dual_stealth_on ? "true" : "false",
        pmask,
        st.hotspot_band,
        st.offline_caller_id ? "true" : "false",
        st.silent_call_rec ? "true" : "false",
        st.offline_nlp_on ? "true" : "false",
        st.esim_wake_seq,
        st.anco_auto_freeze ? "true" : "false",
        st.emergency_flash_swap ? "true" : "false",
        st.wireless_cast_enabled ? "true" : "false",
        st.usb_eject_seq,
        st.usb_hdc_enabled ? "true" : "false",
        st.wireless_debug_on ? "true" : "false",
        st.usb_ncm_tether ? "true" : "false",
        st.last_reboot_target);
    return (n > 0 && (size_t)n < json_cap) ? 0 : -ENOSPC;
}
