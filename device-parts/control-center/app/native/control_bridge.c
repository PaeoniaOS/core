/* SPDX-License-Identifier: Apache-2.0
 * control_bridge.c - Thread-Safe Sandboxed AF_UNIX IPC Bridge for PaeoniaOSDeviceServices (R4P10-W4).
 *
 * All privileged actions traverse binary-framed AF_UNIX SOCK_STREAM IPC to the
 * on-demand oneshot dijun_ctrl_agent. Zero direct config/misc writes, zero fork/execv.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "control_bridge.h"
#include "dijun_boot_ctrl.h"
#include "dijun_game_bridge.h"
#include "dijun_log_ipc.h"
#include "dijun_nlp_privacy_conf.h"
#include "dijun_torch_math.h"
#include "anco_planb_validate.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

static pthread_mutex_t g_ctrl_mtx = PTHREAD_MUTEX_INITIALIZER;
static char g_vendor_dir[256]         = "/data/vendor/dijun";
static char g_display_policy_dir[256] = "/data/vendor/display";
static char g_misc_path[256]          = "/dev/block/by-name/misc"; /* Compatibility only; never written */
static char g_sysfs_root[256]     = "/sys";
static char g_log_sock_path[108]  = DIJUN_LOG_SOCKET_PATH;
static char g_ctrl_sock_path[108] = DIJUN_CTRL_SOCKET_PATH;
static char g_last_err[256]       = "";
static uint32_t g_djbc_nonce      = 2000U;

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

int ctrl_bridge_parse_nlp_privacy_text(const char *text, size_t len, int *out_mode) {
    return dijun_nlp_privacy_parse_text(text, len, out_mode);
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

static int ipc_roundtrip_on_ex(int use_ctrl_sock, uint16_t opcode, const void *payload,
                               uint32_t payload_len, uint32_t timeout_ms,
                               int update_last_err,
                               char *resp_out, size_t resp_cap) {
    char spath[108];
    pthread_mutex_lock(&g_ctrl_mtx);
    snprintf(spath, sizeof(spath), "%s", use_ctrl_sock ? g_ctrl_sock_path : g_log_sock_path);
    pthread_mutex_unlock(&g_ctrl_mtx);

    if (payload_len > DIJUN_IPC_MAX_REQ_PAYLOAD) {
        const char *m = "IPC 请求负载超出上限 (EMSGSIZE)";
        if (update_last_err) set_last_error(m);
        format_err_json(resp_out, resp_cap, -EMSGSIZE, m);
        return -EMSGSIZE;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        int rc = -errno;
        const char *m = "创建本地 Unix 套接字失败";
        if (update_last_err) set_last_error(m);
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
        if (update_last_err) set_last_error(m);
        format_err_json(resp_out, resp_cap, -ENAMETOOLONG, m);
        return -ENAMETOOLONG;
    }
    memcpy(addr.sun_path, spath, strlen(spath) + 1U);

    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        int rc = -errno;
        close(fd);
        const char *m = describe_sock_errno(rc, use_ctrl_sock);
        if (update_last_err) set_last_error(m);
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
        if (update_last_err) set_last_error(m);
        format_err_json(resp_out, resp_cap, rc, m);
        return rc;
    }

    uint8_t resp_raw[DIJUN_IPC_HDR_BYTES];
    rc = recv_all_nb(fd, resp_raw, sizeof(resp_raw));
    if (rc != 0) {
        close(fd);
        const char *m = describe_sock_errno(rc, use_ctrl_sock);
        if (update_last_err) set_last_error(m);
        format_err_json(resp_out, resp_cap, rc, m);
        return rc;
    }

    dijun_ipc_hdr_t resp_h;
    if (dijun_ipc_decode_hdr(resp_raw, &resp_h) != 0) {
        close(fd);
        const char *m = describe_sock_errno(-EBADMSG, use_ctrl_sock);
        if (update_last_err) set_last_error(m);
        format_err_json(resp_out, resp_cap, -EBADMSG, m);
        return -EBADMSG;
    }

    if (resp_h.payload_len > DIJUN_IPC_MAX_RESP_PAYLOAD ||
        (resp_out && resp_cap > 0U && resp_h.payload_len >= resp_cap)) {
        close(fd);
        const char *m = describe_sock_errno(-EMSGSIZE, use_ctrl_sock);
        if (update_last_err) set_last_error(m);
        format_err_json(resp_out, resp_cap, -EMSGSIZE, m);
        return -EMSGSIZE;
    }

    if (resp_h.payload_len > 0U) {
        if (resp_out && resp_cap > resp_h.payload_len) {
            rc = recv_all_nb(fd, (uint8_t *)resp_out, resp_h.payload_len);
            if (rc != 0) {
                close(fd);
                const char *m = describe_sock_errno(rc, use_ctrl_sock);
                if (update_last_err) set_last_error(m);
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
            if (update_last_err) set_last_error(emsg);
        } else {
            if (update_last_err) set_last_error("代理拒绝请求 (Fail-Closed)");
            if (resp_out && resp_cap > 0U && resp_out[0] == '\0') {
                format_err_json(resp_out, resp_cap, resp_h.status, "代理拒绝请求 (Fail-Closed)");
            }
        }
        return resp_h.status;
    }
    if (update_last_err) set_last_error("");
    return 0;
}

static int ipc_roundtrip_on(int use_ctrl_sock, uint16_t opcode, const void *payload,
                            uint32_t payload_len, uint32_t timeout_ms,
                            char *resp_out, size_t resp_cap) {
    return ipc_roundtrip_on_ex(use_ctrl_sock, opcode, payload, payload_len, timeout_ms,
                               1, resp_out, resp_cap);
}

static int ipc_opcode_is_ctrl(uint16_t opcode) {
    return ((opcode >= DIJUN_OP_GET_STATE && opcode <= DIJUN_OP_WAVE_H2_DISPLAY) ||
            (opcode >= DIJUN_OP_STAGE_PKG_BEGIN && opcode <= DIJUN_OP_ROLLBACK_5STAGE)) ? 1 : 0;
}

static int ipc_roundtrip(uint16_t opcode, const void *payload, uint32_t payload_len,
                         uint32_t timeout_ms, char *resp_out, size_t resp_cap) {
    int use_ctrl = ipc_opcode_is_ctrl(opcode);
    return ipc_roundtrip_on(use_ctrl, opcode, payload, payload_len, timeout_ms,
                            resp_out, resp_cap);
}

static int write_conf_via_ipc_ex(const char *filename, const char *body,
                                 uint32_t timeout_ms,
                                 char *resp_out, size_t resp_cap) {
    if (!filename || !filename[0] || !body) return -EINVAL;
    if (strchr(filename, '/') != NULL || strstr(filename, "..") != NULL) return -EINVAL;
    char req[1024];
    int n = snprintf(req, sizeof(req), "%s\n%s", filename, body);
    if (n <= 0 || (size_t)n >= sizeof(req)) return -EMSGSIZE;
    char local_resp[768];
    char *dst = (resp_out && resp_cap >= 64U) ? resp_out : local_resp;
    size_t cap = (resp_out && resp_cap >= 64U) ? resp_cap : sizeof(local_resp);
    return ipc_roundtrip(DIJUN_OP_WRITE_CONF, req, (uint32_t)n,
                         timeout_ms ? timeout_ms : 8000U, dst, cap);
}

static int write_conf_via_ipc(const char *filename, const char *body) {
    return write_conf_via_ipc_ex(filename, body, 8000U, NULL, 0U);
}

static void read_conf_in_dir_ro_locked(const char *dir, const char *filename,
                                       char *out, size_t cap) {
    out[0] = '\0';
    if (!dir || !dir[0] || !filename || strchr(filename, '/') != NULL || strstr(filename, "..") != NULL) return;
    char full[384];
    snprintf(full, sizeof(full), "%s/%s", dir, filename);
    int fd = open(full, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return;
    }
    ssize_t n = read(fd, out, cap - 1U);
    close(fd);
    if (n > 0) out[n] = '\0';
}

static void read_conf_ro_locked(const char *filename, char *out, size_t cap) {
    read_conf_in_dir_ro_locked(g_vendor_dir, filename, out, cap);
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

static void parse_kv_str(const char *text, const char *key, char *out, size_t cap, const char *def_val) {
    if (!out || cap == 0U) return;
    snprintf(out, cap, "%s", def_val ? def_val : "");
    if (!text || !key) return;
    size_t klen = strlen(key);
    const char *p = text;
    while (*p) {
        while (*p == ' ' || *p == '\t') ++p;
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > klen + 1U && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            size_t vlen = llen - (klen + 1U);
            if (vlen >= cap) vlen = cap - 1U;
            memcpy(out, p + klen + 1U, vlen);
            out[vlen] = '\0';
            while (vlen > 0U && (out[vlen - 1U] == '\r' || out[vlen - 1U] == ' ' || out[vlen - 1U] == '\t')) {
                out[--vlen] = '\0';
            }
            return;
        }
        if (!nl) break;
        p = nl + 1;
    }
}

static int parse_kv_str_opt(const char *text, const char *key, char *out, size_t cap) {
    if (!out || cap == 0U) return 0;
    out[0] = '\0';
    if (!text || !key) return 0;
    size_t klen = strlen(key);
    const char *p = text;
    while (*p) {
        while (*p == ' ' || *p == '\t') ++p;
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > klen && strncmp(p, key, klen) == 0) {
            const char *eq = p + klen;
            const char *lend = p + llen;
            while (eq < lend && (*eq == ' ' || *eq == '\t')) ++eq;
            if (eq < lend && *eq == '=') {
                const char *vs = eq + 1;
                size_t vlen = (size_t)(lend - vs);
                while (vlen > 0U && (*vs == ' ' || *vs == '\t')) {
                    ++vs;
                    --vlen;
                }
                for (size_t i = 0U; i < vlen; ++i) {
                    if (vs[i] == '#' || vs[i] == ';') {
                        vlen = i;
                        break;
                    }
                }
                while (vlen > 0U && (vs[vlen - 1U] == '\r' || vs[vlen - 1U] == ' ' || vs[vlen - 1U] == '\t')) {
                    --vlen;
                }
                if (vlen >= cap) vlen = cap - 1U;
                memcpy(out, vs, vlen);
                out[vlen] = '\0';
                return 1;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

static int parse_kv_bool_opt(const char *text, const char *key, uint32_t *out_val) {
    char raw[32];
    if (!out_val || !parse_kv_str_opt(text, key, raw, sizeof(raw)) || raw[0] == '\0') return 0;
    if (strcmp(raw, "1") == 0 || strcasecmp(raw, "true") == 0 || strcasecmp(raw, "yes") == 0) {
        *out_val = 1U;
        return 1;
    }
    if (strcmp(raw, "0") == 0 || strcasecmp(raw, "false") == 0 || strcasecmp(raw, "no") == 0) {
        *out_val = 0U;
        return 1;
    }
    return 0;
}

static int parse_kv_u32_opt(const char *text, const char *key, uint32_t *out_val) {
    char raw[32];
    if (!out_val || !parse_kv_str_opt(text, key, raw, sizeof(raw)) || raw[0] == '\0') return 0;
    if (raw[0] < '0' || raw[0] > '9') return 0;
    char *endp = NULL;
    errno = 0;
    unsigned long v = strtoul(raw, &endp, 10);
    if (errno != 0 || !endp || *endp != '\0' || v > 0xFFFFFFFFUL) return 0;
    *out_val = (uint32_t)v;
    return 1;
}

static void normalize_cie2015_source(const char *raw, char *out, size_t cap) {
    if (!out || cap < 16U) return;
    if (raw && strcmp(raw, "persist") == 0) {
        snprintf(out, cap, "persist");
    } else if (raw && strcmp(raw, "vendor_o2s") == 0) {
        snprintf(out, cap, "vendor_o2s");
    } else {
        snprintf(out, cap, "fallback_none");
    }
}

static void sanitize_lut_file_name(const char *raw, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    out[0] = '\0';
    if (!raw || !raw[0] || strstr(raw, "..") != NULL) return;
    if (strcasecmp(raw, "none") == 0 || strcasecmp(raw, "null") == 0) return;
    size_t oi = 0U;
    for (size_t i = 0U; raw[i] != '\0' && oi + 1U < cap; ++i) {
        unsigned char c = (unsigned char)raw[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '/';
        if (!ok) {
            out[0] = '\0';
            return;
        }
        out[oi++] = (char)c;
    }
    out[oi] = '\0';
}

static int parse_json_bool_opt(const char *json, const char *key, uint32_t *out_val) {
    if (!json || !key || !out_val) return 0;
    char pat[80];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') ++p;
    if (strncmp(p, "true", 4U) == 0 || *p == '1') {
        *out_val = 1U;
        return 1;
    }
    if (strncmp(p, "false", 5U) == 0 || *p == '0') {
        *out_val = 0U;
        return 1;
    }
    return 0;
}

static int parse_json_u32_opt(const char *json, const char *key, uint32_t *out_val) {
    if (!json || !key || !out_val) return 0;
    char pat[80];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') ++p;
    if (*p < '0' || *p > '9') return 0;
    char *endp = NULL;
    errno = 0;
    unsigned long v = strtoul(p, &endp, 10);
    if (errno != 0 || endp == p || v > 0xFFFFFFFFUL) return 0;
    *out_val = (uint32_t)v;
    return 1;
}

static int try_read_sysfs_i32_locked(const char *rel_path, int32_t *out_val) {
    char full[384];
    snprintf(full, sizeof(full), "%s/%s", g_sysfs_root, rel_path);
    int fd = open(full, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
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

static int try_read_sysfs_first_pct_locked(const char *rel_path, uint32_t *out_pct) {
    if (!rel_path || !out_pct) return -1;
    *out_pct = 0U;
    char full[384];
    int fn = snprintf(full, sizeof(full), "%s/%s", g_sysfs_root, rel_path);
    if (fn <= 0 || (size_t)fn >= sizeof(full)) return -1;
    int fd = open(full, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    char buf[128];
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0 || memchr(buf, '\0', (size_t)n) != NULL) return -1;
    buf[n] = '\0';
    const char *p = buf;
    while (*p == ' ' || *p == '\t') p++;
    if (!(*p >= '0' && *p <= '9')) return -1;
    char *endp = NULL;
    errno = 0;
    unsigned long v = strtoul(p, &endp, 10);
    if (errno != 0 || endp == p ||
        (*endp != '\0' && *endp != ' ' && *endp != '\t' && *endp != '\r' && *endp != '\n') ||
        v < 1UL || v > 100UL) {
        return -1;
    }
    *out_pct = (uint32_t)v;
    return 0;
}

static uint32_t read_sysfs_batt_health_fallback_locked(void) {
    int32_t full_uah = 0, des_uah = 0;
    if (try_read_sysfs_i32_locked("class/power_supply/battery/charge_full", &full_uah) == 0 &&
        try_read_sysfs_i32_locked("class/power_supply/battery/charge_full_design", &des_uah) == 0 &&
        des_uah > 100000 && full_uah > 0) {
        int32_t hpct = (int32_t)(((int64_t)full_uah * 100LL + (des_uah / 2)) / des_uah);
        return (uint32_t)clamp_i32(hpct, 1, 100);
    }
    return 0U;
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
            int32_t bh = parse_kv_i32(buf, "batt_health_pct", -1);
            if (bh >= 1 && bh <= 100) st->batt_health_pct = (uint32_t)bh;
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
                int32_t bh = -1;
                if ((parse_json_i32(buf, "batt_health_pct", &bh) == 0 ||
                     parse_json_i32(buf, "battHealthPct", &bh) == 0) &&
                    bh >= 1 && bh <= 100) {
                    st->batt_health_pct = (uint32_t)bh;
                }
                st->guard_online = 1U;
                return 0;
            }
        }
    }
    return -1;
}

static void read_nlp_privacy_direct_locked(uint32_t *mode_out, uint32_t *orphan_out) {
    *mode_out = 0U;
    *orphan_out = 0U;
    int dfd = open(g_vendor_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return;

    struct stat ost;
    if (fstatat(dfd, DIJUN_LEGACY_GNSS_NLP_CONF_NAME, &ost, AT_SYMLINK_NOFOLLOW) == 0 &&
        S_ISREG(ost.st_mode)) {
        *orphan_out = 1U;
    }

    int fd = openat(dfd, DIJUN_NLP_PRIVACY_CONF_NAME, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    close(dfd);
    if (fd >= 0) {
        int m = 0, found = 0;
        if (dijun_nlp_privacy_read_fd(fd, &m, &found) == 0 && found) {
            *mode_out = m ? 1U : 0U;
        }
        close(fd);
    }
}

static int is_sysfs_root_path(const char *sysfs_root) {
    if (!sysfs_root || sysfs_root[0] != '/') return 0;
    char norm[256];
    size_t out = 0U;
    const char *p = sysfs_root;
    while (*p) {
        while (*p == '/') p++;
        if (*p == '\0') break;
        const char *seg = p;
        while (*p && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        if (slen == 1U && seg[0] == '.') continue;
        if (slen == 2U && seg[0] == '.' && seg[1] == '.') {
            while (out > 0U && norm[out - 1U] != '/') out--;
            if (out > 0U && norm[out - 1U] == '/') out--;
            continue;
        }
        if (out + 1U + slen >= sizeof(norm)) return 0;
        norm[out++] = '/';
        memcpy(norm + out, seg, slen);
        out += slen;
    }
    if (out == 0U) return 0;
    norm[out] = '\0';
    return (out == 4U && memcmp(norm, "/sys", 4U) == 0) ? 1 : 0;
}

static void load_state_locked(dijun_control_state_t *st, int allow_health_ipc,
                              int *need_health_ipc_out, int *need_torch_ipc_out) {
    memset(st, 0, sizeof(*st));
    if (need_health_ipc_out) *need_health_ipc_out = 0;
    if (need_torch_ipc_out) *need_torch_ipc_out = 0;
    char buf[1024];

    /* Section 1: battery (normal daily bypass strictly decoupled from game bypass) */
    read_conf_ro_locked("charging_policy.conf", buf, sizeof(buf));
    st->charge_limit_pct = clamp_u32(parse_kv_u32(buf, "charge_limit_pct", 100U), 50U, 100U);
    {
        uint32_t legacy_b80 = clamp_u32(parse_kv_u32(buf, "bypass_80_enabled", 0U), 0U, 1U);
        uint32_t norm_bp = clamp_u32(parse_kv_u32(buf, DIJUN_R4P10_KEY_NORMAL_BYPASS_ENABLE, legacy_b80), 0U, 1U);
        st->normal_bypass_enable = norm_bp;
        st->bypass_80_enabled = norm_bp;
    }
    st->game_bypass_enable = clamp_u32(parse_kv_u32(buf, DIJUN_R4P10_GB_KEY_GAME_BYPASS_ENABLE, 0U), 0U, 1U);
    st->game_bypass_soc_min = clamp_u32(
        parse_kv_u32(buf, DIJUN_R4P10_GB_KEY_GAME_BYPASS_SOC_MIN, DIJUN_R4P10_GAME_BYPASS_SOC_DEFAULT),
        DIJUN_R4P10_GAME_BYPASS_SOC_MIN, DIJUN_R4P10_GAME_BYPASS_SOC_MAX);
    st->pps_full_unlock = clamp_u32(parse_kv_u32(buf, "pps_full_unlock", 1U), 0U, 1U);
    st->power_cap_w = snap_power_cap_w(parse_kv_u32(buf, "power_cap_w", 90U));
    st->night_temp_guard = clamp_u32(parse_kv_u32(buf, "night_temp_guard", 1U), 0U, 1U);
    st->reverse_10w_enabled = clamp_u32(parse_kv_u32(buf, "reverse_10w_enabled", 0U), 0U, 1U);

    if (read_guard_telemetry_locked(st) != 0) {
        int32_t cap = -1, temp = 260;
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
            st->guard_online = 0U;
            st->charge_enable_live = 1U;
        }
    }
    if (allow_health_ipc && st->batt_health_pct == 0U) {
        if (is_sysfs_root_path(g_sysfs_root)) {
            /* Under Enforcing=1, system_basic_hap_40 MUST NOT open /sys directly (zero AVC spam);
             * delegate health probing strictly to dijun_ctrl_agent via DIJUN_OP_GET_STATE. */
            if (need_health_ipc_out) *need_health_ipc_out = 1;
        } else {
            uint32_t ui_soh = 0U;
            if (try_read_sysfs_first_pct_locked("class/xm_power/fg_master/ui_soh", &ui_soh) == 0) {
                st->batt_health_pct = ui_soh;
            } else if (need_health_ipc_out) {
                *need_health_ipc_out = 1;
            }
        }
    }

    /* Section 2: audio_haptics */
    read_conf_ro_locked("haptics_cs40l26.conf", buf, sizeof(buf));
    st->haptics_preset = clamp_u32(parse_kv_u32(buf, "preset_id", 0U), 0U, 5U);
    st->haptics_tap_pct = clamp_u32(parse_kv_u32(buf, "tap_pct", 52U), 0U, CTRL_HAPTICS_MAX_PCT);
    st->haptics_kbd_pct = clamp_u32(parse_kv_u32(buf, "kbd_pct", 46U), 0U, CTRL_HAPTICS_MAX_PCT);
    st->haptics_ring_pct = clamp_u32(parse_kv_u32(buf, "ring_pct", 58U), 0U, CTRL_HAPTICS_MAX_PCT);
    st->clab_braking_dms = clamp_u32(parse_kv_u32(buf, "clab_braking_dms", 60U),
                                     CTRL_HAPTICS_MIN_CLAB_DMS, CTRL_HAPTICS_MAX_CLAB_DMS);
    st->f0_trim_hz = clamp_i32(parse_kv_i32(buf, "f0_trim_hz", 0), -8, 8);

    read_conf_ro_locked("audio_effects.conf", buf, sizeof(buf));
    st->usb_dac_bitperfect = clamp_u32(parse_kv_u32(buf, "usb_dac_bitperfect", 1U), 0U, 1U);
    st->spatial_dap_dax3_profile = clamp_u32(parse_kv_u32(buf, DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE, 0U), 0U, 4U);
    st->spatial_dap_dax3_dsp_profile = dijun_r4p10_dax3_ui_to_dsp(st->spatial_dap_dax3_profile);
    st->a2h_sync_enabled = clamp_u32(parse_kv_u32(buf, "a2h_sync_enabled", 0U), 0U, 1U);
    st->bt_spatial_audio_enable = clamp_u32(parse_kv_u32(buf, DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE, 0U), 0U, 1U);
    st->bt_head_tracker_enable = st->bt_spatial_audio_enable
                                     ? clamp_u32(parse_kv_u32(buf, DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE, 0U), 0U, 1U)
                                     : 0U;
    st->bt_head_tracker_recenter_seq = parse_kv_u32(buf, DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ, 0U);

    read_conf_ro_locked("audio_backend_ack.state", buf, sizeof(buf));
    if (buf[0] != '\0') {
        st->audio_backend_confirmed = 1U;
        st->audio_backend_spatial_dap_profile = parse_kv_i32(buf, DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE, -1);
        st->audio_backend_bt_spatial = clamp_u32(parse_kv_u32(buf, DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE, 0U), 0U, 1U);
        st->audio_backend_bt_head_tracker = st->audio_backend_bt_spatial
                                                ? clamp_u32(parse_kv_u32(buf, DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE, 0U), 0U, 1U)
                                                : 0U;
        st->audio_backend_bt_recenter_seq = parse_kv_u32(buf, DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ, 0U);
    } else {
        st->audio_backend_confirmed = 0U;
        st->audio_backend_spatial_dap_profile = -1;
        st->audio_backend_bt_spatial = 0U;
        st->audio_backend_bt_head_tracker = 0U;
        st->audio_backend_bt_recenter_seq = 0U;
    }

    /* Section 3: touch_assist */
    read_conf_ro_locked("touch_profile.conf", buf, sizeof(buf));
    st->edge_reject_level = clamp_u32(parse_kv_u32(buf, "edge_reject_level", 2U), 0U, 3U);
    st->wet_touch_enabled = clamp_u32(parse_kv_u32(buf, "wet_touch_enabled", 1U), 0U, 1U);
    st->glove_film_enabled = clamp_u32(parse_kv_u32(buf, "glove_film_enabled", 0U), 0U, 1U);

    /* Section 4: privacy_purify (privacy_state.conf & nlp_privacy.conf 100% independent) */
    read_conf_ro_locked("privacy_state.conf", buf, sizeof(buf));
    for (size_t i = 0U; i < CTRL_PURITY_MOD_COUNT; ++i) {
        st->purity_flags[i] = clamp_u32(parse_kv_u32(buf, kPurityKeys[i], (i < 3U) ? 1U : 0U), 0U, 1U);
    }
    read_nlp_privacy_direct_locked(&st->offline_nlp_on, &st->legacy_gnss_nlp_orphan);

    /* Section 5: android_compat (P1-01: retired orphan android_compat.conf;
     * derive honest read-only defaults from live runtime status files when readable) */
    st->anco_enabled = 0U;
    st->gms_overlay_ro = 0U;
    st->anco_hw_accel = 0U;
    {
        char nat_raw[2048];
        read_conf_ro_locked("anco_native_status.json", nat_raw, sizeof(nat_raw));
        if (nat_raw[0] == '{' && strstr(nat_raw, "\"running\":true") != NULL) {
            st->anco_enabled = 1U;
            st->anco_hw_accel = 1U;
        }
        char gms_raw[2048];
        read_conf_ro_locked("anco_gms_overlay_status.json", gms_raw, sizeof(gms_raw));
        if (gms_raw[0] == '{' && strstr(gms_raw, "\"active\":true") != NULL &&
            strstr(gms_raw, "\"mode\":\"off\"") == NULL) {
            st->gms_overlay_ro = 1U;
        }
    }

    /* Section 6: system_tools + torch + game_bridge (P0-09: physical power key ALWAYS stock) */
    st->power_menu_advanced = 0U;

    read_conf_ro_locked("torch_capability.conf", buf, sizeof(buf));
    {
        /* Zero direct /sys access from system_basic_hap under Enforcing=1:
         * keep dual-CCT unverified until privileged dijun_ctrl_agent verifies
         * xrisp_flash_torch_dual_curr via DIJUN_OP_GET_STATE. */
        uint32_t cfg_dual = clamp_u32(parse_kv_u32(buf, "torch_dual_cct_verified", 0U), 0U, 1U);
        st->torch_dual_cct_verified = 0U;
        if (allow_health_ipc && cfg_dual == 1U && need_torch_ipc_out) {
            *need_torch_ipc_out = 1;
        }
    }

    read_conf_ro_locked("torch_state.conf", buf, sizeof(buf));
    st->torch_level = clamp_u32(parse_kv_u32(buf, "torch_level", 0U), 0U, CTRL_TORCH_MAX_LEVEL);
    st->torch_cct = clamp_u32(parse_kv_u32(buf, "torch_cct", 50U), 0U, CTRL_TORCH_MAX_CCT);
    st->torch_current_ma = clamp_u32(parse_kv_u32(buf, "torch_ma", 0U), 0U, CTRL_TORCH_MAX_MA);
    st->torch_thermal_state = clamp_u32(parse_kv_u32(buf, "thermal_state", 0U), 0U, 4U);
    st->torch_thermal_sensor_ok = clamp_u32(parse_kv_u32(buf, "thermal_sensor_ok", 1U), 0U, 1U);
    st->torch_thermal_cap_ma = clamp_u32(parse_kv_u32(buf, "thermal_cap_ma", CTRL_TORCH_MAX_MA), 0U, CTRL_TORCH_MAX_MA);
    st->torch_max_level = clamp_u32(parse_kv_u32(buf, "max_effective_level", CTRL_TORCH_MAX_LEVEL), 0U, CTRL_TORCH_MAX_LEVEL);
    {
        /* P1-2: Prefer weighted effective_therm_mc for UI display; fall back to
         * raw flash_therm_mc only when effective_therm_mc is absent or out of range. */
        int32_t eff_mc = parse_kv_i32(buf, "effective_therm_mc", -9999999);
        int32_t disp_mc = (eff_mc >= -40000 && eff_mc <= 150000)
                              ? eff_mc
                              : parse_kv_i32(buf, "flash_therm_mc", -9999999);
        if (st->torch_thermal_sensor_ok && disp_mc >= -40000 && disp_mc <= 150000) {
            st->torch_flash_therm_deci_c = (disp_mc >= 0) ? ((disp_mc + 50) / 100) : ((disp_mc - 50) / 100);
        } else {
            st->torch_flash_therm_deci_c = -9999;
        }
    }
    st->torch_shutoff_latched = clamp_u32(parse_kv_u32(buf, "shutoff_latched", 0U), 0U, 1U);
    if (st->torch_thermal_state == 3U) {
        st->torch_shutoff_latched = 1U;
    }
    {
        uint32_t rem_lvl = clamp_u32(parse_kv_u32(buf, "remembered_level", 0U), 0U, CTRL_TORCH_MAX_LEVEL);
        if (rem_lvl == 0U && st->torch_level > 0U) {
            rem_lvl = st->torch_level;
        }
        st->torch_remembered_level = rem_lvl;
        st->torch_remembered_cct = 50U;
    }
    parse_kv_str(buf, "power_owner", st->torch_power_owner, sizeof(st->torch_power_owner), "none");

    read_conf_ro_locked(DIJUN_GAME_BRIDGE_STATE_FILE, buf, sizeof(buf));
    st->game_bridge_active = clamp_u32(parse_kv_u32(buf, "active", 0U), 0U, 1U);
    st->game_bridge_rate_hz = parse_kv_u32(buf, "touch_report_rate_hz", 135U);
    parse_kv_str(buf, "bundle", st->game_bridge_bundle, sizeof(st->game_bridge_bundle), "none");

    (void)g_misc_path;
    st->last_reboot_target = 0U;

    /* Section 7: display_color (Track-3 primary /data/vendor/display/mi_disp_policy.conf first, mirror fallback) */
    read_conf_in_dir_ro_locked(g_display_policy_dir, "mi_disp_policy.conf", buf, sizeof(buf));
    if (buf[0] != '\0') {
        st->disp_policy_synced = 1U;
    } else {
        read_conf_ro_locked("mi_disp_policy.conf", buf, sizeof(buf));
        st->disp_policy_synced = 0U;
    }
    st->disp_multi_screen_same_color = clamp_u32(
        parse_kv_u32(buf, "multi_screen_same_color", parse_kv_u32(buf, "cie2015_enable", 1U)),
        0U, 1U);
    st->disp_dc_enable = clamp_u32(parse_kv_u32(buf, "dc", parse_kv_u32(buf, "dc_enable", 0U)), 0U, 1U);
    st->disp_dc_backlight = clamp_u32(parse_kv_u32(buf, "dc_backlight", 0U), 0U, 16383U);
    st->disp_gir_policy = clamp_u32(parse_kv_u32(buf, "gir_policy", 2U), 0U, 2U);
    st->disp_dbi_enable = clamp_u32(parse_kv_u32(buf, "dbi_enable", 1U), 0U, 1U);
    {
        uint32_t draw = parse_kv_u32(buf, "dbi_raw", 0U);
        st->disp_dbi_raw = (draw >= 20U && draw <= 52U) ? draw : 0U;
    }
    st->disp_cie2015_d75 = clamp_u32(parse_kv_u32(buf, "cie2015_d75", 0U), 0U, 1U);
    {
        uint32_t fl = parse_kv_u32(buf, "nonblank_bl_floor_hw", 0U);
        st->disp_nonblank_bl_floor_hw = (fl >= 15U && fl <= 411U) ? fl : 0U;
    }
    st->disp_truetone_enable = clamp_u32(parse_kv_u32(buf, "truetone_enable", 0U), 0U, 1U);
    st->disp_paper_matte_ebook = clamp_u32(parse_kv_u32(buf, "paper_matte_ebook", 0U), 0U, 1U);
    {
        uint32_t cmp = 0U;
        if (parse_kv_u32_opt(buf, "color_mode_preset", &cmp)) {
            st->disp_color_mode_preset = clamp_u32(cmp, 0U, 3U);
        } else {
            st->disp_color_mode_preset = 0U;
        }
    }

    /* Read-only display runtime state (/data/vendor/display/display_color_runtime.state) with graceful fallback */
    st->disp_runtime_present = 0U;
    st->disp_cie2015_active = 0U;
    snprintf(st->disp_cie2015_source, sizeof(st->disp_cie2015_source), "fallback_none");
    st->disp_cie2015_lut_file[0] = '\0';
    st->disp_dc_hw_supported = 0U;
    st->disp_flatmode_hw_supported = 0U;
    st->disp_dbi_hw_val = 0U;
    st->disp_ambient_cct_k = 0U;
    st->disp_runtime_policy_synced = 0U;
    {
        char rbuf[1024];
        read_conf_in_dir_ro_locked(g_display_policy_dir, "display_color_runtime.state", rbuf, sizeof(rbuf));
        if (rbuf[0] != '\0') {
            uint32_t bv = 0U, uv = 0U;
            char sv[128];
            st->disp_runtime_present = 1U;
            if (parse_kv_bool_opt(rbuf, "cie2015_active", &bv)) st->disp_cie2015_active = bv;
            if (parse_kv_str_opt(rbuf, "cie2015_source", sv, sizeof(sv))) {
                normalize_cie2015_source(sv, st->disp_cie2015_source, sizeof(st->disp_cie2015_source));
            }
            if (parse_kv_str_opt(rbuf, "cie2015_lut_file", sv, sizeof(sv))) {
                sanitize_lut_file_name(sv, st->disp_cie2015_lut_file, sizeof(st->disp_cie2015_lut_file));
            }
            if (parse_kv_bool_opt(rbuf, "dc_hw_supported", &bv)) st->disp_dc_hw_supported = bv;
            if (parse_kv_bool_opt(rbuf, "flatmode_hw_supported", &bv)) st->disp_flatmode_hw_supported = bv;
            if (parse_kv_u32_opt(rbuf, "dbi_hw_val", &uv)) st->disp_dbi_hw_val = clamp_u32(uv, 0U, 255U);
            if (parse_kv_u32_opt(rbuf, "ambient_cct_k", &uv)) {
                st->disp_ambient_cct_k = (uv >= 1000U && uv <= 15000U) ? uv : 0U;
            }
            if (parse_kv_bool_opt(rbuf, "policy_synced", &bv)) {
                st->disp_runtime_policy_synced = bv;
                st->disp_policy_synced = bv;
            }
        }
    }
}

void ctrl_bridge_set_paths(const char *vendor_dir, const char *misc_path,
                           const char *sysfs_root) {
    pthread_mutex_lock(&g_ctrl_mtx);
    if (vendor_dir && vendor_dir[0]) snprintf(g_vendor_dir, sizeof(g_vendor_dir), "%s", vendor_dir);
    if (misc_path && misc_path[0]) snprintf(g_misc_path, sizeof(g_misc_path), "%s", misc_path);
    if (sysfs_root && sysfs_root[0]) snprintf(g_sysfs_root, sizeof(g_sysfs_root), "%s", sysfs_root);
    pthread_mutex_unlock(&g_ctrl_mtx);
}

void ctrl_bridge_set_display_policy_dir(const char *display_dir) {
    pthread_mutex_lock(&g_ctrl_mtx);
    if (display_dir && display_dir[0]) {
        snprintf(g_display_policy_dir, sizeof(g_display_policy_dir), "%s", display_dir);
    } else {
        snprintf(g_display_policy_dir, sizeof(g_display_policy_dir), "/data/vendor/display");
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
    snprintf(g_log_sock_path, sizeof(g_log_sock_path), "%s",
             (sock_path && sock_path[0]) ? sock_path : DIJUN_LOG_SOCKET_PATH);
    pthread_mutex_unlock(&g_ctrl_mtx);
}

void ctrl_bridge_set_ctrl_socket_path(const char *sock_path) {
    pthread_mutex_lock(&g_ctrl_mtx);
    snprintf(g_ctrl_sock_path, sizeof(g_ctrl_sock_path), "%s",
             (sock_path && sock_path[0]) ? sock_path : DIJUN_CTRL_SOCKET_PATH);
    pthread_mutex_unlock(&g_ctrl_mtx);
}

static int load_state_internal(dijun_control_state_t *out_state, int allow_health_ipc) {
    if (!out_state) return -EINVAL;
    int need_health_ipc = 0;
    int need_torch_ipc = 0;
    pthread_mutex_lock(&g_ctrl_mtx);
    load_state_locked(out_state, allow_health_ipc, &need_health_ipc, &need_torch_ipc);
    pthread_mutex_unlock(&g_ctrl_mtx);

    if (allow_health_ipc && ((need_health_ipc && out_state->batt_health_pct == 0U) ||
                             need_torch_ipc ||
                             !out_state->disp_runtime_present)) {
        char resp[4096];
        resp[0] = '\0';
        if (ipc_roundtrip_on_ex(1, DIJUN_OP_GET_STATE, NULL, 0U, 400U, 0,
                                resp, sizeof(resp)) == 0) {
            int32_t ihp = 0;
            if (need_health_ipc && out_state->batt_health_pct == 0U &&
                parse_json_i32(resp, "battHealthPct", &ihp) == 0 &&
                ihp >= 1 && ihp <= 100) {
                out_state->batt_health_pct = (uint32_t)ihp;
            }
            {
                uint32_t dual_ver = 0U, rem_cct = 50U;
                if (parse_json_bool_opt(resp, "torchDualCctVerified", &dual_ver)) {
                    out_state->torch_dual_cct_verified = dual_ver ? 1U : 0U;
                    if (out_state->torch_dual_cct_verified &&
                        parse_json_u32_opt(resp, "torchRememberedCct", &rem_cct)) {
                        out_state->torch_remembered_cct = clamp_u32(rem_cct, 0U, 100U);
                    } else {
                        out_state->torch_remembered_cct = 50U;
                    }
                }
            }
            if (!out_state->disp_runtime_present) {
                uint32_t bv = 0U, uv = 0U, rt_present = 0U;
                char sv[128];
                if (parse_json_bool_opt(resp, "dispPolicySynced", &bv)) {
                    out_state->disp_policy_synced = bv;
                }
                int has_present = parse_json_bool_opt(resp, "dispRuntimeStatePresent", &rt_present) ||
                                  parse_json_bool_opt(resp, "runtime_state_present", &rt_present);
                if (has_present && rt_present == 0U) {
                    /* T2 explicitly reports display_color_runtime.state absent: keep honest defaults */
                    out_state->disp_runtime_present = 0U;
                    out_state->disp_runtime_policy_synced = 0U;
                    out_state->disp_cie2015_active = 0U;
                    snprintf(out_state->disp_cie2015_source, sizeof(out_state->disp_cie2015_source), "fallback_none");
                    out_state->disp_cie2015_lut_file[0] = '\0';
                    out_state->disp_dc_hw_supported = 0U;
                    out_state->disp_flatmode_hw_supported = 0U;
                    out_state->disp_dbi_hw_val = 0U;
                    out_state->disp_ambient_cct_k = 0U;
                } else {
                    int got_rt = (has_present && rt_present == 1U) ? 1 : 0;
                    if (parse_json_bool_opt(resp, "dispCie2015Active", &bv) ||
                        parse_json_bool_opt(resp, "cie2015_active", &bv)) {
                        out_state->disp_cie2015_active = bv;
                        got_rt = 1;
                    }
                    if (extract_json_str(resp, "dispCie2015Source", sv, sizeof(sv)) == 0 ||
                        extract_json_str(resp, "cie2015_source", sv, sizeof(sv)) == 0) {
                        normalize_cie2015_source(sv, out_state->disp_cie2015_source,
                                                 sizeof(out_state->disp_cie2015_source));
                        got_rt = 1;
                    }
                    if (extract_json_str(resp, "dispCie2015LutFile", sv, sizeof(sv)) == 0 ||
                        extract_json_str(resp, "cie2015_lut_file", sv, sizeof(sv)) == 0) {
                        sanitize_lut_file_name(sv, out_state->disp_cie2015_lut_file,
                                               sizeof(out_state->disp_cie2015_lut_file));
                        got_rt = 1;
                    }
                    if (parse_json_bool_opt(resp, "dispDcHwSupported", &bv) ||
                        parse_json_bool_opt(resp, "dc_hw_supported", &bv)) {
                        out_state->disp_dc_hw_supported = bv;
                        got_rt = 1;
                    }
                    if (parse_json_bool_opt(resp, "dispFlatmodeHwSupported", &bv) ||
                        parse_json_bool_opt(resp, "flatmode_hw_supported", &bv)) {
                        out_state->disp_flatmode_hw_supported = bv;
                        got_rt = 1;
                    }
                    if (parse_json_u32_opt(resp, "dispDbiHwVal", &uv) ||
                        parse_json_u32_opt(resp, "dbi_hw_val", &uv)) {
                        out_state->disp_dbi_hw_val = clamp_u32(uv, 0U, 255U);
                        got_rt = 1;
                    }
                    if (parse_json_u32_opt(resp, "dispAmbientCctK", &uv) ||
                        parse_json_u32_opt(resp, "ambient_cct_k", &uv)) {
                        out_state->disp_ambient_cct_k = (uv >= 1000U && uv <= 15000U) ? uv : 0U;
                        got_rt = 1;
                    }
                    if (got_rt) {
                        out_state->disp_runtime_present = 1U;
                        if (parse_json_bool_opt(resp, "dispRuntimePolicySynced", &bv) ||
                            parse_json_bool_opt(resp, "policy_synced", &bv)) {
                            out_state->disp_runtime_policy_synced = bv;
                            out_state->disp_policy_synced = bv;
                        } else if (parse_json_bool_opt(resp, "dispPolicySynced", &bv)) {
                            out_state->disp_runtime_policy_synced = bv;
                            out_state->disp_policy_synced = bv;
                        }
                    }
                }
            }
        }
        if (need_health_ipc && out_state->batt_health_pct == 0U) {
            pthread_mutex_lock(&g_ctrl_mtx);
            if (!is_sysfs_root_path(g_sysfs_root)) {
                out_state->batt_health_pct = read_sysfs_batt_health_fallback_locked();
            }
            pthread_mutex_unlock(&g_ctrl_mtx);
        }
    }
    return 0;
}

int ctrl_bridge_load_state(dijun_control_state_t *out_state) {
    return load_state_internal(out_state, 1);
}

int ctrl_bridge_get_rom_version(char *out, size_t cap) {
    if (!out || cap < 8U) return -EINVAL;
    snprintf(out, cap, "HarmonyOS-NEXT-7.0-dijun-alpha");
    char resp[1024];
    if (ipc_roundtrip_on_ex(0, DIJUN_OP_PING, NULL, 0U, 2000U, 0, resp, sizeof(resp)) == 0) {
        char rv[128];
        if (extract_json_str(resp, "romVersion", rv, sizeof(rv)) == 0) {
            snprintf(out, cap, "%s", rv);
            return 0;
        }
    }
    return 0;
}

/* ==================== Slimmed 6-Section Setters ==================== */

int ctrl_bridge_set_battery_v2(uint32_t limit_pct, uint32_t normal_bypass,
                               uint32_t pps_unlock, uint32_t power_cap_w,
                               uint32_t night_guard, uint32_t rev_10w,
                               uint32_t game_bypass_enable, uint32_t game_bypass_soc_min) {
    uint32_t lim = clamp_u32(limit_pct, 50U, 100U);
    uint32_t nb  = normal_bypass ? 1U : 0U;
    uint32_t pps = pps_unlock ? 1U : 0U;
    uint32_t cap_w = snap_power_cap_w(power_cap_w);
    uint32_t ng  = night_guard ? 1U : 0U;
    uint32_t r10 = rev_10w ? 1U : 0U;
    uint32_t gb  = game_bypass_enable ? 1U : 0U;
    uint32_t gsoc = clamp_u32(game_bypass_soc_min,
                              DIJUN_R4P10_GAME_BYPASS_SOC_MIN,
                              DIJUN_R4P10_GAME_BYPASS_SOC_MAX);
    if (r10) nb = 0U;
    if (lim >= 100U) nb = 0U;

    char body[448];
    snprintf(body, sizeof(body),
             "charge_limit_pct=%u\n"
             DIJUN_R4P10_KEY_NORMAL_BYPASS_ENABLE "=%u\n"
             "bypass_80_enabled=%u\n"
             DIJUN_R4P10_GB_KEY_GAME_BYPASS_ENABLE "=%u\n"
             DIJUN_R4P10_GB_KEY_GAME_BYPASS_SOC_MIN "=%u\n"
             "pps_full_unlock=%u\nsmart_fv=0\npower_cap_w=%u\n"
             "night_temp_guard=%u\nreverse_10w_enabled=%u\npolicy_source=user\n",
             lim, nb, nb, gb, gsoc, pps, cap_w, ng, r10);

    char cfg_body[224];
    snprintf(cfg_body, sizeof(cfg_body),
             "cap_pct=%u\nauto_bypass=%u\nui_normalize=0\n"
             "power_tier=%u\nrevchg=%u\npolicy_source=user\n",
             nb ? lim : 100U, nb, cap_w, r10);

    int rc = write_conf_via_ipc("charging_policy.conf", body);
    if (rc != 0) return rc;
    return write_conf_via_ipc("charge_policy.cfg", cfg_body);
}

int ctrl_bridge_set_battery(uint32_t limit_pct, uint32_t bypass_80,
                            uint32_t pps_unlock, uint32_t power_cap_w,
                            uint32_t night_guard, uint32_t rev_10w) {
    dijun_control_state_t cur;
    uint32_t gb = 0U, gsoc = DIJUN_R4P10_GAME_BYPASS_SOC_DEFAULT;
    if (load_state_internal(&cur, 0) == 0) {
        gb = cur.game_bypass_enable;
        gsoc = cur.game_bypass_soc_min;
    }
    return ctrl_bridge_set_battery_v2(limit_pct, bypass_80, pps_unlock, power_cap_w,
                                      night_guard, rev_10w, gb, gsoc);
}

int ctrl_bridge_set_audio_haptics_v2(uint32_t preset, uint32_t tap_pct,
                                     uint32_t kbd_pct, uint32_t ring_pct,
                                     uint32_t clab_dms, int32_t f0_trim_hz,
                                     uint32_t usb_dac_bp, uint32_t spatial_dap_dax3_profile,
                                     uint32_t a2h_sync, uint32_t bt_spatial_enable,
                                     uint32_t bt_head_tracker_enable,
                                     uint32_t bt_recenter_seq, uint32_t dirty_mask) {
    if ((dirty_mask & ~CTRL_AH_FIELD_ALL) != 0U) return -EINVAL;
    if (dirty_mask == 0U) return 0;

    if (dirty_mask & CTRL_AH_FIELD_HAPTICS) {
        uint32_t pr = clamp_u32(preset, 0U, 5U);
        uint32_t tp = clamp_u32(tap_pct, 0U, CTRL_HAPTICS_MAX_PCT);
        uint32_t kp = clamp_u32(kbd_pct, 0U, CTRL_HAPTICS_MAX_PCT);
        uint32_t rp = clamp_u32(ring_pct, 0U, CTRL_HAPTICS_MAX_PCT);
        uint32_t cb = clamp_u32(clab_dms, CTRL_HAPTICS_MIN_CLAB_DMS, CTRL_HAPTICS_MAX_CLAB_DMS);
        int32_t  f0 = clamp_i32(f0_trim_hz, -8, 8);
        char hbody[288];
        snprintf(hbody, sizeof(hbody),
                 "preset_id=%u\ntap_pct=%u\nkbd_pct=%u\nring_pct=%u\ndial_pct=%u\n"
                 "clab_braking_dms=%u\nf0_trim_hz=%d\nvbst_ceiling_pct=64\na2h_enabled=%u\n",
                 pr, tp, kp, rp, kp, cb, (int)f0, a2h_sync ? 1U : 0U);
        int rc = write_conf_via_ipc("haptics_cs40l26.conf", hbody);
        if (rc != 0) return rc;
    }

    if (dirty_mask & CTRL_AH_FIELD_AUDIO) {
        uint32_t dax = clamp_u32(spatial_dap_dax3_profile, 0U, 4U);
        uint32_t sp  = bt_spatial_enable ? 1U : 0U;
        uint32_t ht  = (sp && bt_head_tracker_enable) ? 1U : 0U;
        uint32_t seq = bt_recenter_seq;
        char abody[320];
        snprintf(abody, sizeof(abody),
                 "usb_dac_bitperfect=%u\n"
                 DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE "=%u\n"
                 "a2h_sync_enabled=%u\n"
                 DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE "=%u\n"
                 DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE "=%u\n"
                 DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ "=%u\n",
                 usb_dac_bp ? 1U : 0U, dax, a2h_sync ? 1U : 0U, sp, ht, seq);
        int rc = write_conf_via_ipc("audio_effects.conf", abody);
        if (rc != 0) return rc;
    }
    return 0;
}

int ctrl_bridge_set_audio_haptics(uint32_t preset, uint32_t tap_pct,
                                  uint32_t kbd_pct, uint32_t ring_pct,
                                  uint32_t clab_dms, int32_t f0_trim_hz,
                                  uint32_t usb_dac_bp, uint32_t spatial_dap_dax3_profile,
                                  uint32_t a2h_sync, uint32_t dirty_mask) {
    dijun_control_state_t cur;
    uint32_t sp = 0U, ht = 0U, seq = 0U;
    if ((dirty_mask & CTRL_AH_FIELD_AUDIO) && load_state_internal(&cur, 0) == 0) {
        sp = cur.bt_spatial_audio_enable;
        ht = cur.bt_head_tracker_enable;
        seq = cur.bt_head_tracker_recenter_seq;
    }
    return ctrl_bridge_set_audio_haptics_v2(preset, tap_pct, kbd_pct, ring_pct,
                                            clab_dms, f0_trim_hz, usb_dac_bp,
                                            spatial_dap_dax3_profile, a2h_sync,
                                            sp, ht, seq, dirty_mask);
}

int ctrl_bridge_set_touch_assist(uint32_t edge_level, uint32_t wet_touch,
                                 uint32_t glove_film) {
    uint32_t el = clamp_u32(edge_level, 0U, 3U);
    char tbuf[128];
    snprintf(tbuf, sizeof(tbuf),
             "edge_reject_level=%u\nwet_touch_enabled=%u\nglove_film_enabled=%u\n",
             el, wet_touch ? 1U : 0U, glove_film ? 1U : 0U);
    return write_conf_via_ipc("touch_profile.conf", tbuf);
}

int ctrl_bridge_set_privacy_purify_ex(uint32_t purity_mask_6bit, uint32_t offline_nlp,
                                      uint32_t dirty_mask,
                                      char *json_out, size_t json_cap) {
    if ((dirty_mask & ~CTRL_PRIV_FIELD_ALL) != 0U) return -EINVAL;
    if (dirty_mask == 0U) {
        if (json_out && json_cap >= 32U) {
            snprintf(json_out, json_cap, "{\"ok\":true,\"configSaved\":false,\"privacyApplied\":false}");
        }
        return 0;
    }

    if (dirty_mask & CTRL_PRIV_FIELD_PURITY) {
        char pr_b[288];
        snprintf(pr_b, sizeof(pr_b),
                 "hiview_telemetry=%u\noaid_zero_lock=%u\nsecurity_guard_cloud=%u\n"
                 "install_cloud_scan=%u\nbrowser_url_check=%u\nad_bidding_sink=%u\n",
                 (purity_mask_6bit & (1U << 0)) ? 1U : 0U,
                 (purity_mask_6bit & (1U << 1)) ? 1U : 0U,
                 (purity_mask_6bit & (1U << 2)) ? 1U : 0U,
                 (purity_mask_6bit & (1U << 3)) ? 1U : 0U,
                 (purity_mask_6bit & (1U << 4)) ? 1U : 0U,
                 (purity_mask_6bit & (1U << 5)) ? 1U : 0U);
        int rc = write_conf_via_ipc_ex("privacy_state.conf", pr_b, 20000U, json_out, json_cap);
        if (rc != 0) return rc;
    }
    if (dirty_mask & CTRL_PRIV_FIELD_NLP) {
        char nlp_b[192];
        int nn = dijun_nlp_privacy_format_body(offline_nlp ? 1U : 0U, nlp_b, sizeof(nlp_b));
        if (nn <= 0) return -ENOSPC;
        char nlp_resp[512];
        char *dst = (dirty_mask == CTRL_PRIV_FIELD_NLP && json_out && json_cap >= 64U) ? json_out : nlp_resp;
        size_t cap = (dirty_mask == CTRL_PRIV_FIELD_NLP && json_out && json_cap >= 64U) ? json_cap : sizeof(nlp_resp);
        int rc = write_conf_via_ipc_ex(DIJUN_NLP_PRIVACY_CONF_NAME, nlp_b, 8000U, dst, cap);
        if (rc != 0) return rc;
    }
    return 0;
}

int ctrl_bridge_set_privacy_purify(uint32_t purity_mask_6bit, uint32_t offline_nlp,
                                   uint32_t dirty_mask) {
    return ctrl_bridge_set_privacy_purify_ex(purity_mask_6bit, offline_nlp, dirty_mask, NULL, 0U);
}

int ctrl_bridge_set_android_compat(uint32_t anco_enabled, uint32_t gms_overlay_ro,
                                   uint32_t hw_accel) {
    /* P1-01: Retired orphan android_compat.conf fake switches (Fail-Closed). */
    (void)anco_enabled;
    (void)gms_overlay_ro;
    (void)hw_accel;
    set_last_error("android_compat.conf 孤立假开关已废除 (P1-01)，请使用安卓方案真实生命周期与覆层接口");
    return -ENOTSUP;
}

int ctrl_bridge_set_power_menu_advanced(uint32_t enabled) {
    if (enabled != 0U) {
        set_last_error("已禁止劫持物理电源键关机界面 (P0-09)，请在设置内使用高级重启");
        return -EPERM;
    }
    char pbuf[64];
    snprintf(pbuf, sizeof(pbuf), "power_menu_advanced=0\n");
    return write_conf_via_ipc("power_menu_policy.conf", pbuf);
}

int ctrl_bridge_set_display_color_v2(uint32_t cie2015_d75, uint32_t dc_enable,
                                     uint32_t dc_backlight, uint32_t gir_policy,
                                     uint32_t dbi_enable, uint32_t dbi_raw,
                                     uint32_t nonblank_bl_floor_hw,
                                     uint32_t truetone_enable,
                                     uint32_t paper_matte_ebook,
                                     uint32_t multi_screen_same_color,
                                     uint32_t color_mode_preset,
                                     char *json_out, size_t json_cap) {
    if (cie2015_d75 > 1U || dc_enable > 1U || dc_backlight > 16383U ||
        gir_policy > 2U || dbi_enable > 1U ||
        (dbi_raw != 0U && (dbi_raw < 20U || dbi_raw > 52U)) ||
        (nonblank_bl_floor_hw != 0U &&
         (nonblank_bl_floor_hw < 15U || nonblank_bl_floor_hw > 411U)) ||
        truetone_enable > 1U || paper_matte_ebook > 1U ||
        multi_screen_same_color > 1U || color_mode_preset > 3U) {
        const char *m = "显示与多屏同色参数超出安全范围";
        set_last_error(m);
        if (json_out && json_cap >= 32U) format_err_json(json_out, json_cap, -ERANGE, m);
        return -ERANGE;
    }
    char req[576];
    int n = snprintf(
        req, sizeof(req),
        "action=set_policy\n"
        "multi_screen_same_color=%u\n"
        "color_mode_preset=%u\n"
        "dc=%u\n"
        "dc_backlight=%u\n"
        "gir_policy=%u\n"
        "dbi_enable=%u\n"
        "dbi_raw=%u\n"
        "cie2015_d75=%u\n"
        "nonblank_bl_floor_hw=%u\n"
        "truetone_enable=%u\n"
        "paper_matte_ebook=%u\n",
        multi_screen_same_color, color_mode_preset,
        dc_enable, dc_backlight, gir_policy, dbi_enable, dbi_raw,
        cie2015_d75, nonblank_bl_floor_hw, truetone_enable, paper_matte_ebook);
    if (n <= 0 || (size_t)n >= sizeof(req)) return -EMSGSIZE;
    char local_resp[1024];
    char *dst = (json_out && json_cap >= 64U) ? json_out : local_resp;
    size_t cap = (json_out && json_cap >= 64U) ? json_cap : sizeof(local_resp);
    int rc = ipc_roundtrip(DIJUN_OP_WAVE_H2_DISPLAY, req, (uint32_t)n, 8000U, dst, cap);
    /* Backward compatibility with pre-b000030 ctrl-agent lacking color_mode_preset key:
     * - When preset==0 (default CIE 2015 multi-panel), transparently retry legacy 10-key payload.
     * - When preset>0, Fail-Closed with -ENOTSUP instead of silently dropping user preset selection. */
    if (rc == -EINVAL && (strstr(dst, "未知键名") != NULL || strstr(dst, "color_mode_preset") != NULL)) {
        if (color_mode_preset == 0U) {
            int n_leg = snprintf(
                req, sizeof(req),
                "action=set_policy\n"
                "multi_screen_same_color=%u\n"
                "dc=%u\n"
                "dc_backlight=%u\n"
                "gir_policy=%u\n"
                "dbi_enable=%u\n"
                "dbi_raw=%u\n"
                "cie2015_d75=%u\n"
                "nonblank_bl_floor_hw=%u\n"
                "truetone_enable=%u\n"
                "paper_matte_ebook=%u\n",
                multi_screen_same_color,
                dc_enable, dc_backlight, gir_policy, dbi_enable, dbi_raw,
                cie2015_d75, nonblank_bl_floor_hw, truetone_enable, paper_matte_ebook);
            if (n_leg <= 0 || (size_t)n_leg >= sizeof(req)) return -EMSGSIZE;
            return ipc_roundtrip(DIJUN_OP_WAVE_H2_DISPLAY, req, (uint32_t)n_leg, 8000U, dst, cap);
        }
        const char *m = "当前显示控制服务暂不支持切换该色彩模式预设";
        set_last_error(m);
        if (json_out && json_cap >= 32U) format_err_json(json_out, json_cap, -ENOTSUP, m);
        return -ENOTSUP;
    }
    return rc;
}

int ctrl_bridge_set_display_color(uint32_t cie2015_d75, uint32_t dc_enable,
                                  uint32_t dc_backlight, uint32_t gir_policy,
                                  uint32_t dbi_enable, uint32_t dbi_raw,
                                  uint32_t nonblank_bl_floor_hw,
                                  uint32_t truetone_enable,
                                  uint32_t paper_matte_ebook,
                                  uint32_t multi_screen_same_color,
                                  char *json_out, size_t json_cap) {
    return ctrl_bridge_set_display_color_v2(
        cie2015_d75, dc_enable, dc_backlight, gir_policy, dbi_enable, dbi_raw,
        nonblank_bl_floor_hw, truetone_enable, paper_matte_ebook,
        multi_screen_same_color, 0U, json_out, json_cap);
}

int ctrl_bridge_set_wave_h2_feature(uint32_t feature, int32_t value,
                                    char *json_out, size_t json_cap) {
    if (feature < 1U || feature > 8U) {
        const char *m = "不支持的显示特性编号";
        set_last_error(m);
        if (json_out && json_cap >= 32U) format_err_json(json_out, json_cap, -ENOTSUP, m);
        return -ENOTSUP;
    }
    char req[128];
    int n = snprintf(req, sizeof(req), "action=set_feature\nfeature=%u\nvalue=%d\n",
                     feature, (int)value);
    if (n <= 0 || (size_t)n >= sizeof(req)) return -EMSGSIZE;
    char local_resp[1024];
    char *dst = (json_out && json_cap >= 64U) ? json_out : local_resp;
    size_t cap = (json_out && json_cap >= 64U) ? json_cap : sizeof(local_resp);
    return ipc_roundtrip(DIJUN_OP_WAVE_H2_DISPLAY, req, (uint32_t)n, 8000U, dst, cap);
}

int ctrl_bridge_set_torch_ex(uint32_t level_0_255, uint32_t cct_0_100,
                             const char *sync_mode,
                             char *json_out, size_t json_cap) {
    if (level_0_255 > CTRL_TORCH_MAX_LEVEL || cct_0_100 > CTRL_TORCH_MAX_CCT) {
        const char *m = "手电筒挡位或色温超出范围 (Fail-Closed)";
        set_last_error(m);
        if (json_out && json_cap >= 32U) format_err_json(json_out, json_cap, -ERANGE, m);
        return -ERANGE;
    }
    char req[80];
    int n = 0;
    if (!sync_mode || !sync_mode[0] || strcmp(sync_mode, "agent") == 0) {
        n = snprintf(req, sizeof(req), "SET_TORCH %u %u\n", level_0_255, cct_0_100);
    } else if (strcmp(sync_mode, "system") == 0) {
        n = snprintf(req, sizeof(req), "SET_TORCH %u %u system\n", level_0_255, cct_0_100);
    } else if (strcmp(sync_mode, "system_restore") == 0) {
        if (level_0_255 == 0U) {
            const char *m = "system_restore 模式仅允许开灯恢复挡位 1..255 (Fail-Closed)";
            set_last_error(m);
            if (json_out && json_cap >= 32U) format_err_json(json_out, json_cap, -EINVAL, m);
            return -EINVAL;
        }
        n = snprintf(req, sizeof(req), "SET_TORCH %u %u system_restore\n", level_0_255, cct_0_100);
    } else if (strcmp(sync_mode, "sync_off") == 0) {
        if (level_0_255 != 0U) {
            const char *m = "sync_off 模式仅允许关灯挡位 0 (Fail-Closed)";
            set_last_error(m);
            if (json_out && json_cap >= 32U) format_err_json(json_out, json_cap, -EINVAL, m);
            return -EINVAL;
        }
        n = snprintf(req, sizeof(req), "SET_TORCH 0 50 sync_off\n");
    } else if (strcmp(sync_mode, "probe") == 0) {
        n = snprintf(req, sizeof(req), "SET_TORCH %u %u probe\n", level_0_255, cct_0_100);
    } else if (strcmp(sync_mode, "force_off") == 0) {
        if (level_0_255 != 0U) {
            const char *m = "force_off 模式仅允许关灯挡位 0 (Fail-Closed)";
            set_last_error(m);
            if (json_out && json_cap >= 32U) format_err_json(json_out, json_cap, -EINVAL, m);
            return -EINVAL;
        }
        n = snprintf(req, sizeof(req), "SET_TORCH 0 50 force_off\n");
    } else {
        const char *m = "无效的手电筒同步模式 (Fail-Closed)";
        set_last_error(m);
        if (json_out && json_cap >= 32U) format_err_json(json_out, json_cap, -EINVAL, m);
        return -EINVAL;
    }
    if (n <= 0 || (size_t)n >= sizeof(req)) return -EMSGSIZE;
    char local_resp[640];
    char *dst = (json_out && json_cap >= 64U) ? json_out : local_resp;
    size_t cap = (json_out && json_cap >= 64U) ? json_cap : sizeof(local_resp);
    return ipc_roundtrip(DIJUN_OP_SET_TORCH, req, (uint32_t)n, 8000U, dst, cap);
}

int ctrl_bridge_set_torch(uint32_t level_0_255, uint32_t cct_0_100,
                          char *json_out, size_t json_cap) {
    return ctrl_bridge_set_torch_ex(level_0_255, cct_0_100, NULL, json_out, json_cap);
}

int ctrl_bridge_set_torch_gear(uint32_t gear_0_5, char *json_out, size_t json_cap) {
    if (gear_0_5 > CTRL_TORCH_MAX_GEAR) {
        const char *m = "手电筒兼容挡位超出 [0,5] 范围";
        set_last_error(m);
        if (json_out && json_cap >= 32U) format_err_json(json_out, json_cap, -ERANGE, m);
        return -ERANGE;
    }
    char req[48];
    int n = snprintf(req, sizeof(req), "SET_TORCH_GEAR %u\n", gear_0_5);
    if (n <= 0 || (size_t)n >= sizeof(req)) return -EMSGSIZE;
    char local_resp[512];
    char *dst = (json_out && json_cap >= 64U) ? json_out : local_resp;
    size_t cap = (json_out && json_cap >= 64U) ? json_cap : sizeof(local_resp);
    return ipc_roundtrip(DIJUN_OP_SET_TORCH, req, (uint32_t)n, 8000U, dst, cap);
}

int ctrl_bridge_exec_power_action(const char *action, int confirmed,
                                  char *json_out, size_t json_cap) {
    if (!action || !action[0] || confirmed != 1) {
        const char *m = "电源动作无效或未二次确认 (Fail-Closed)";
        set_last_error(m);
        if (json_out && json_cap >= 32U) format_err_json(json_out, json_cap, -EACCES, m);
        return -EACCES;
    }
    if (strcmp(action, "shutdown") != 0 && strcmp(action, "reboot") != 0 &&
        strcmp(action, "recovery") != 0 && strcmp(action, "fastbootd") != 0 &&
        strcmp(action, "bootloader") != 0) {
        const char *m = "未知电源目标动作";
        set_last_error(m);
        if (json_out && json_cap >= 32U) format_err_json(json_out, json_cap, -EINVAL, m);
        return -EINVAL;
    }
    char req[96];
    int n = snprintf(req, sizeof(req), "action=%s\nconfirm=1\n", action);
    if (n <= 0 || (size_t)n >= sizeof(req)) return -EMSGSIZE;
    char local_resp[512];
    char *dst = (json_out && json_cap >= 64U) ? json_out : local_resp;
    size_t cap = (json_out && json_cap >= 64U) ? json_cap : sizeof(local_resp);
    return ipc_roundtrip(DIJUN_OP_POWER_ACTION, req, (uint32_t)n, 8000U, dst, cap);
}

int ctrl_bridge_arm_reboot_target(uint32_t target_mode, const char *ota_pkg_path,
                                  char *err_buf, size_t err_cap) {
    /* HARD REDLINE: Bootloader MUST NEVER write DJBC! */
    if (target_mode != DJBC_MODE_RECOVERY &&
        target_mode != DJBC_MODE_FASTBOOTD &&
        target_mode != DJBC_MODE_AUTO_OTA) {
        const char *m = (target_mode == 4U)
            ? "BLOCKED: Bootloader 严禁写入 DJBC，必须走 DoRebootExt(bootloader)"
            : "无效的 DJBC 重启目标模式";
        set_last_error(m);
        if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "%s", m);
        return (target_mode == 4U) ? -EPERM : -EINVAL;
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

int ctrl_bridge_sync_game_bridge(const char *kv_payload, char *json_out, size_t json_cap) {
    if (!kv_payload || !kv_payload[0]) {
        const char *m = "游戏桥接负载为空";
        set_last_error(m);
        if (json_out && json_cap >= 32U) format_err_json(json_out, json_cap, -EINVAL, m);
        return -EINVAL;
    }
    char local_resp[768];
    char *dst = (json_out && json_cap >= 64U) ? json_out : local_resp;
    size_t cap = (json_out && json_cap >= 64U) ? json_cap : sizeof(local_resp);
    return ipc_roundtrip(DIJUN_OP_GAME_BRIDGE_SYNC, kv_payload, (uint32_t)strlen(kv_payload),
                         5000U, dst, cap);
}

/* ==================== URI Sanitization & Package Direct Install ==================== */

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

#define TRUSTED_STORE_AUTHORITY "org.paeoniaos.store"
#define TRUSTED_STORE_SANDBOX_DL_PREFIX "/data/storage/el2/base/haps/entry/files/paeonia_downloads/"
#define TRUSTED_STORE_HOST_DL_ROOT_DEFAULT "/data/app/el2/100/base/org.paeoniaos.store/haps/entry/files/paeonia_downloads"
#define TRUSTED_STORE_HOST_BASE_PREFIX "/data/app/el2/100/base/org.paeoniaos.store/"

static int has_pkg_suffix_local(const char *path) {
    return ends_with_ci_local(path, ".hap") ||
           ends_with_ci_local(path, ".hsp") ||
           ends_with_ci_local(path, ".app") ||
           ends_with_ci_local(path, ".apk");
}

static int check_encoded_traversal_raw(const char *s) {
    for (size_t i = 0U; s[i] != '\0'; ++i) {
        if (s[i] == '%') {
            int hi = (s[i + 1U] != '\0') ? hex_nibble_local((unsigned char)s[i + 1U]) : -1;
            int lo = (hi >= 0 && s[i + 2U] != '\0') ? hex_nibble_local((unsigned char)s[i + 2U]) : -1;
            if (hi >= 0 && lo >= 0) {
                unsigned char b = (unsigned char)((hi << 4) | lo);
                if (b == 0x00U) return -EINVAL;
                if (b == '.' || b == '/' || b == '\\' || b == '%') return -EACCES;
            }
        }
    }
    return 0;
}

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
            if (out_b == '.' || out_b == '/' || out_b == '\\' || out_b == '%') return -EACCES;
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
    return check_encoded_traversal_raw(dst);
}

static int path_has_traversal_or_bad_segments(const char *path) {
    if (!path || path[0] != '/') return 1;
    const char *p = path;
    while (*p) {
        if (*p == '/') {
            if (p[1] == '/') return 1;
            p++;
            continue;
        }
        const char *seg = p;
        while (*p && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        if ((slen == 1U && seg[0] == '.') || (slen == 2U && seg[0] == '.' && seg[1] == '.')) return 1;
    }
    if (strstr(path, "..") != NULL) return 1;
    return 0;
}

static int path_is_strictly_under_root_local(const char *path, const char *root) {
    if (!path || !root || root[0] != '/') return 0;
    size_t rlen = strlen(root);
    while (rlen > 1U && root[rlen - 1U] == '/') rlen--;
    if (strncmp(path, root, rlen) != 0) return 0;
    return (path[rlen] == '/' && path[rlen + 1U] != '\0') ? 1 : 0;
}

/* Defend against symlinks anywhere inside the trusted paeonia_downloads subtree.
 * Defers to privileged backend only on EACCES/EPERM/ENOENT (never on ELOOP). */
static int check_store_dl_no_symlink_escape(const char *store_dl_root, const char *rel,
                                            int allow_dir, int is_pkg_file) {
    if (!store_dl_root || !rel || !rel[0]) return -EINVAL;
    char root_norm[PATH_MAX];
    size_t rlen = strlen(store_dl_root);
    while (rlen > 1U && store_dl_root[rlen - 1U] == '/') rlen--;
    if (rlen == 0U || rlen >= sizeof(root_norm)) return -ENAMETOOLONG;
    memcpy(root_norm, store_dl_root, rlen);
    root_norm[rlen] = '\0';

    struct stat rst;
    if (lstat(root_norm, &rst) != 0) {
        if (errno == EACCES || errno == EPERM || errno == ENOENT) return 0;
        return -errno;
    }
    if (S_ISLNK(rst.st_mode)) return -ELOOP;
    if (!S_ISDIR(rst.st_mode)) return -ENOTDIR;

    char real_root[PATH_MAX];
    if (!realpath(root_norm, real_root)) {
        if (errno == EACCES || errno == EPERM) return 0;
        return -EACCES;
    }

    char cur[PATH_MAX];
    int cn = snprintf(cur, sizeof(cur), "%s", root_norm);
    if (cn <= 0 || (size_t)cn >= sizeof(cur)) return -ENAMETOOLONG;
    size_t cur_len = (size_t)cn;

    const char *p = rel;
    int final_exists = 0;
    while (*p != '\0') {
        const char *seg = p;
        while (*p != '\0' && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        int is_last = (*p == '\0');
        if (slen == 0U) return -EINVAL;
        if (cur_len + 1U + slen >= sizeof(cur)) return -ENAMETOOLONG;
        cur[cur_len++] = '/';
        memcpy(cur + cur_len, seg, slen);
        cur_len += slen;
        cur[cur_len] = '\0';

        struct stat st;
        if (lstat(cur, &st) != 0) {
            if (errno == EACCES || errno == EPERM) return 0;
            if (errno == ENOENT) break;
            return -errno;
        }
        if (S_ISLNK(st.st_mode)) return -ELOOP;
        if (!is_last) {
            if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
            p++; /* skip '/' */
            continue;
        }
        final_exists = 1;
        if (is_pkg_file) {
            if (!S_ISREG(st.st_mode)) return -EINVAL;
        } else if (!allow_dir || !S_ISDIR(st.st_mode)) {
            return -EINVAL;
        }
    }

    if (final_exists) {
        char real_target[PATH_MAX];
        if (!realpath(cur, real_target)) {
            if (errno == EACCES || errno == EPERM) return 0;
            return -EACCES;
        }
        if (!path_is_strictly_under_root_local(real_target, real_root)) {
            return -EACCES;
        }
    }
    return 0;
}

static int sanitize_uri_to_local_path_at(const char *uri, const char *store_dl_root,
                                         int allow_dir, char *out_path, size_t out_cap) {
    if (!uri || !uri[0] || !out_path || out_cap < 32U) return -EINVAL;
    if (strchr(uri, '?') != NULL || strchr(uri, '#') != NULL) return -EINVAL;

    const char *dl_root = (store_dl_root && store_dl_root[0])
                              ? store_dl_root
                              : TRUSTED_STORE_HOST_DL_ROOT_DEFAULT;
    if (dl_root[0] != '/') return -EINVAL;
    size_t dl_root_len = strlen(dl_root);
    while (dl_root_len > 1U && dl_root[dl_root_len - 1U] == '/') dl_root_len--;
    if (dl_root_len <= 1U || dl_root_len >= 512U) return -EINVAL;
    char root_norm[512];
    memcpy(root_norm, dl_root, dl_root_len);
    root_norm[dl_root_len] = '\0';
    if (path_has_traversal_or_bad_segments(root_norm)) return -EINVAL;

    char decoded[1024];
    char store_rel[1024];
    store_rel[0] = '\0';
    int is_store_dl = 0;
    int wn = -1;

    if (strncmp(uri, "file://", 7U) == 0) {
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
            if ((auth_len == 1U && raw[0] == '.') || (auth_len == 2U && raw[0] == '.' && raw[1] == '.')) {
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
                if (strncmp(rest, "storage/Users/currentUser/", 26U) == 0 ||
                    strncmp(rest, "storage/media/100/local/files/", 30U) == 0) {
                    wn = snprintf(out_path, out_cap, "/%s", rest);
                } else {
                    wn = snprintf(out_path, out_cap, "/storage/Users/currentUser/%s", rest);
                }
            } else if (auth_len == (sizeof(TRUSTED_STORE_AUTHORITY) - 1U) &&
                       memcmp(raw, TRUSTED_STORE_AUTHORITY, sizeof(TRUSTED_STORE_AUTHORITY) - 1U) == 0) {
                const size_t pfx_len = sizeof(TRUSTED_STORE_SANDBOX_DL_PREFIX) - 1U;
                if (strncmp(decoded, TRUSTED_STORE_SANDBOX_DL_PREFIX, pfx_len) != 0) {
                    return -EACCES;
                }
                const char *rel = decoded + pfx_len;
                size_t rel_len = strlen(rel);
                if (rel_len == 0U || rel[0] == '/') return -EACCES;
                if (rel[rel_len - 1U] == '/') {
                    if (!allow_dir || rel_len == 1U) return -EINVAL;
                    if (rel[rel_len - 2U] == '/') return -EACCES;
                    rel_len -= 1U;
                }
                if (rel_len >= sizeof(store_rel)) return -ENAMETOOLONG;
                memcpy(store_rel, rel, rel_len);
                store_rel[rel_len] = '\0';
                is_store_dl = 1;
                wn = snprintf(out_path, out_cap, "%s/%s", root_norm, store_rel);
            } else {
                /* Fail-Closed: reject all untrusted file://<authority>/ URIs */
                return -EACCES;
            }
        }
    } else if (uri[0] == '/') {
        size_t ulen = strlen(uri);
        if (ulen >= sizeof(decoded)) return -ENAMETOOLONG;
        memcpy(decoded, uri, ulen + 1U);
        int crc = check_encoded_traversal_raw(decoded);
        if (crc != 0) return crc;
        for (size_t i = 0U; decoded[i] != '\0'; ++i) {
            if (decoded[i] == '\\') return -EACCES;
        }
        wn = snprintf(out_path, out_cap, "%s", decoded);
    } else {
        return -EINVAL;
    }

    if (wn <= 0 || (size_t)wn >= out_cap) return -ENAMETOOLONG;

    if (!is_store_dl) {
        if (path_is_strictly_under_root_local(out_path, root_norm)) {
            const char *rel = out_path + dl_root_len + 1U;
            size_t rel_len = strlen(rel);
            if (rel_len == 0U) return -EACCES;
            if (rel[rel_len - 1U] == '/') {
                if (!allow_dir || rel_len == 1U) return -EINVAL;
                if (rel[rel_len - 2U] == '/') return -EACCES;
                out_path[dl_root_len + rel_len] = '\0';
                rel_len -= 1U;
            }
            if (rel_len >= sizeof(store_rel)) return -ENAMETOOLONG;
            memcpy(store_rel, rel, rel_len);
            store_rel[rel_len] = '\0';
            is_store_dl = 1;
        } else if (strncmp(out_path, TRUSTED_STORE_HOST_BASE_PREFIX,
                           sizeof(TRUSTED_STORE_HOST_BASE_PREFIX) - 1U) == 0 ||
                   strcmp(out_path, root_norm) == 0) {
            /* Block access to org.paeoniaos.store outside paeonia_downloads/ (e.g. keystore) */
            return -EACCES;
        }
    }

    if (path_has_traversal_or_bad_segments(out_path)) return -EACCES;

    for (size_t i = 0U; out_path[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)out_path[i];
        if (c < 0x20U || c == 0x7FU || c == '\\' ||
            c == ';' || c == '|' || c == '&' || c == '`' || c == '$' ||
            c == '<' || c == '>' || c == '\'' || c == '"') {
            return -EINVAL;
        }
    }

    int is_pkg_file = has_pkg_suffix_local(out_path);
    if (!is_pkg_file && !(is_store_dl && allow_dir)) {
        return -EINVAL;
    }

    if (is_store_dl) {
        int s_rc = check_store_dl_no_symlink_escape(root_norm, store_rel, allow_dir, is_pkg_file);
        if (s_rc != 0) return s_rc;
    }
    return 0;
}

static int sanitize_uri_to_local_path(const char *uri, char *out_path, size_t out_cap) {
    return sanitize_uri_to_local_path_at(uri, TRUSTED_STORE_HOST_DL_ROOT_DEFAULT, 0, out_path, out_cap);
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
    int s_rc = sanitize_uri_to_local_path_at(pkg_uri_or_path,
                                             TRUSTED_STORE_HOST_DL_ROOT_DEFAULT,
                                             1, local_p, sizeof(local_p));
    if (s_rc != 0) {
        const char *m = "安装包路径或后缀校验未通过 (仅允许 .hap/.hsp/.app/.apk 或受信任下载目录且禁止目录穿越)";
        set_last_error(m);
        if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", m);
        return s_rc;
    }
    /* SELinux Enforcing=1 invariant: NEVER pass org.paeoniaos.store private sandbox path
     * (normal_hap_data_file) directly to dijun_ctrl_agent over DIJUN_OP_INSTALL_PKG!
     * Authorized Store URIs MUST open read-only FDs in org.paeoniaos.device.services and
     * stream via ctrl_bridge_install_staged_fds(). */
    if (strncmp(local_p, TRUSTED_STORE_HOST_BASE_PREFIX,
                sizeof(TRUSTED_STORE_HOST_BASE_PREFIX) - 1U) == 0) {
        const char *m = "商店沙箱包必须通过授权 FD 流式暂存接口安装，禁止直接传递商店私有路径";
        set_last_error(m);
        if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", m);
        return -EACCES;
    }
    char resp[1536];
    int rc = ipc_roundtrip(DIJUN_OP_INSTALL_PKG, local_p, (uint32_t)strlen(local_p),
                           120000U, resp, sizeof(resp));
    if (rc != 0) {
        char emsg[512] = "";
        ctrl_bridge_get_last_error(emsg, sizeof(emsg));
        if (summary_out && summary_cap > 0U) {
            if (rc == -ENODEV || strstr(emsg, "CONTAINER_NOT_RUNNING") != NULL) {
                snprintf(summary_out, summary_cap, "%s",
                         emsg[0] ? emsg
                                 : "CONTAINER_NOT_RUNNING: 安卓方案容器未启动，请先开启容器后再安装 APK");
            } else {
                snprintf(summary_out, summary_cap, "安装失败 (rc=%d): %s",
                         rc, emsg[0] ? emsg : "特权安装代理不可用 (Fail-Closed 已拒绝)");
            }
        }
        return rc;
    }
    char msg[512] = "";
    if (extract_json_str(resp, "message", msg, sizeof(msg)) != 0) {
        snprintf(msg, sizeof(msg), "已完成安装包校验与提交");
    }
    if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", msg);
    return 0;
}

static int stage_bridge_has_ext_ci(const char *name, const char *ext) {
    size_t nlen = strlen(name);
    size_t elen = strlen(ext);
    if (nlen <= elen) return 0;
    const char *tail = name + (nlen - elen);
    for (size_t i = 0U; i < elen; ++i) {
        unsigned char a = (unsigned char)tail[i];
        unsigned char b = (unsigned char)ext[i];
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b - 'A' + 'a');
        if (a != b) return 0;
    }
    return 1;
}

static int stage_bridge_streq_ci(const char *a, const char *b) {
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a++;
        unsigned char cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) return 0;
    }
    return (*a == '\0' && *b == '\0') ? 1 : 0;
}

static int stage_bridge_validate_filename(const char *name, int multi_file) {
    if (!name || !name[0]) return -EINVAL;
    size_t len = strlen(name);
    if (len < 5U || len > 180U) return -EINVAL;
    if (strstr(name, "..") != NULL) return -EACCES;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c == '/' || c == '\\') return -EACCES;
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
            return -EINVAL;
        }
    }
    if (name[0] == '.') return -EINVAL;
    int is_hap = stage_bridge_has_ext_ci(name, ".hap");
    int is_hsp = stage_bridge_has_ext_ci(name, ".hsp");
    int is_app = stage_bridge_has_ext_ci(name, ".app");
    int is_apk = stage_bridge_has_ext_ci(name, ".apk");
    if (multi_file) {
        return (is_hap || is_hsp) ? 0 : -EINVAL;
    }
    return (is_hap || is_hsp || is_app || is_apk) ? 0 : -EINVAL;
}

static int stage_bridge_frame_exchange(int sock_fd, uint16_t opcode,
                                       const void *payload, uint32_t payload_len,
                                       char *resp_out, size_t resp_cap,
                                       int32_t *status_out) {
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

    int rc = send_all_nb(sock_fd, raw_h, sizeof(raw_h));
    if (rc == 0 && payload_len > 0U && payload) {
        rc = send_all_nb(sock_fd, (const uint8_t *)payload, payload_len);
    }
    if (rc != 0) return rc;

    uint8_t resp_raw[DIJUN_IPC_HDR_BYTES];
    rc = recv_all_nb(sock_fd, resp_raw, sizeof(resp_raw));
    if (rc != 0) return rc;

    dijun_ipc_hdr_t resp_h;
    if (dijun_ipc_decode_hdr(resp_raw, &resp_h) != 0) return -EBADMSG;
    if (resp_h.payload_len > DIJUN_IPC_MAX_RESP_PAYLOAD) return -EMSGSIZE;

    if (resp_h.payload_len > 0U) {
        if (resp_out && resp_cap > resp_h.payload_len) {
            rc = recv_all_nb(sock_fd, (uint8_t *)resp_out, resp_h.payload_len);
            if (rc != 0) return rc;
            resp_out[resp_h.payload_len] = '\0';
        } else {
            uint8_t drain[256];
            size_t rem = resp_h.payload_len;
            while (rem > 0U) {
                size_t k = (rem > sizeof(drain)) ? sizeof(drain) : rem;
                rc = recv_all_nb(sock_fd, drain, k);
                if (rc != 0) return rc;
                rem -= k;
            }
            if (resp_out && resp_cap > 0U) resp_out[0] = '\0';
        }
    } else if (resp_out && resp_cap > 0U) {
        resp_out[0] = '\0';
    }
    if (status_out) *status_out = resp_h.status;
    return 0;
}

int ctrl_bridge_install_staged_fds(const int *fds,
                                   const char *const *filenames,
                                   size_t count,
                                   char *summary_out, size_t summary_cap) {
    if (summary_out && summary_cap > 0U) summary_out[0] = '\0';
    if (!fds || !filenames || count == 0U || count > CTRL_STAGE_MAX_FILES) {
        const char *m = "暂存安装参数无效或文件数超过 64 上限";
        set_last_error(m);
        if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", m);
        return -EINVAL;
    }

    uint64_t file_sizes[CTRL_STAGE_MAX_FILES];
    uint64_t total_bytes = 0ULL;
    const int is_multi = (count > 1U) ? 1 : 0;

    for (size_t i = 0U; i < count; ++i) {
        if (fds[i] < 0) {
            const char *m = "待投递安装包文件句柄无效";
            set_last_error(m);
            if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", m);
            return -EBADF;
        }
        int vrc = stage_bridge_validate_filename(filenames[i], is_multi);
        if (vrc != 0) {
            const char *m = (vrc == -EACCES)
                                ? "安装包文件名包含非法路径穿越字符"
                                : "安装包文件名或后缀不符合安全要求";
            set_last_error(m);
            if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", m);
            return vrc;
        }
        for (size_t j = 0U; j < i; ++j) {
            if (stage_bridge_streq_ci(filenames[j], filenames[i])) {
                const char *m = "多模块安装列表中存在重复文件名";
                set_last_error(m);
                if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", m);
                return -EEXIST;
            }
        }
        struct stat st;
        if (fstat(fds[i], &st) != 0) {
            int e = errno ? -errno : -EBADF;
            const char *m = "读取授权安装包文件属性失败";
            set_last_error(m);
            if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", m);
            return e;
        }
        if (!S_ISREG(st.st_mode) || st.st_size < 22) {
            const char *m = "授权文件不是有效的常规安装包";
            set_last_error(m);
            if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", m);
            return -EINVAL;
        }
        uint64_t fsz = (uint64_t)st.st_size;
        if (fsz > CTRL_STAGE_MAX_FILE_BYTES || fsz > CTRL_STAGE_MAX_BATCH_BYTES - total_bytes) {
            const char *m = "安装包体积超过单文件 2 GiB 或单批 4 GiB 安全上限";
            set_last_error(m);
            if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", m);
            return -EFBIG;
        }
        file_sizes[i] = fsz;
        total_bytes += fsz;
    }

    char spath[108];
    pthread_mutex_lock(&g_ctrl_mtx);
    snprintf(spath, sizeof(spath), "%s", g_ctrl_sock_path);
    pthread_mutex_unlock(&g_ctrl_mtx);

    int sock_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock_fd < 0) {
        int rc = -errno;
        const char *m = "创建本地安装通道失败";
        set_last_error(m);
        if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", m);
        return rc;
    }

    struct timeval tv;
    tv.tv_sec = 30;
    tv.tv_usec = 0;
    (void)setsockopt(sock_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(sock_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(spath) >= sizeof(addr.sun_path)) {
        close(sock_fd);
        const char *m = "控制代理套接字路径过长";
        set_last_error(m);
        if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", m);
        return -ENAMETOOLONG;
    }
    memcpy(addr.sun_path, spath, strlen(spath) + 1U);

    if (connect(sock_fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        int rc = -errno;
        close(sock_fd);
        const char *m = describe_sock_errno(rc, 1);
        set_last_error(m);
        if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", m);
        return rc;
    }

    uint8_t *chunk = (uint8_t *)malloc(DIJUN_IPC_MAX_STAGE_CHUNK_BYTES);
    if (!chunk) {
        close(sock_fd);
        const char *m = "分配流式投递缓冲区失败";
        set_last_error(m);
        if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", m);
        return -ENOMEM;
    }

    char resp[1536] = "";
    int32_t st_code = 0;
    int began = 0;
    int final_rc = 0;

    /* 1. BEGIN */
    char begin_req[256];
    int bn = snprintf(begin_req, sizeof(begin_req),
                      "file_count=%zu\ntotal_bytes=%llu\nmode=%s\n",
                      count, (unsigned long long)total_bytes, is_multi ? "indir" : "single");
    if (bn <= 0 || (size_t)bn >= sizeof(begin_req)) {
        final_rc = -EINVAL;
        goto stage_bridge_fail;
    }
    final_rc = stage_bridge_frame_exchange(sock_fd, DIJUN_OP_STAGE_PKG_BEGIN,
                                           begin_req, (uint32_t)bn,
                                           resp, sizeof(resp), &st_code);
    if (final_rc != 0) goto stage_bridge_fail;
    if (st_code < 0) {
        final_rc = st_code;
        goto stage_bridge_fail;
    }
    began = 1;

    /* 2. FILE + CHUNK streaming for every pre-opened FD */
    for (size_t i = 0U; i < count; ++i) {
        char f_req[320];
        int fn = snprintf(f_req, sizeof(f_req), "name=%s\nsize=%llu\n",
                          filenames[i], (unsigned long long)file_sizes[i]);
        if (fn <= 0 || (size_t)fn >= sizeof(f_req)) {
            final_rc = -EINVAL;
            goto stage_bridge_fail;
        }
        final_rc = stage_bridge_frame_exchange(sock_fd, DIJUN_OP_STAGE_PKG_FILE,
                                               f_req, (uint32_t)fn,
                                               resp, sizeof(resp), &st_code);
        if (final_rc != 0) goto stage_bridge_fail;
        if (st_code < 0) {
            final_rc = st_code;
            goto stage_bridge_fail;
        }

        uint64_t off = 0ULL;
        while (off < file_sizes[i]) {
            uint64_t rem = file_sizes[i] - off;
            size_t want = (rem > (uint64_t)DIJUN_IPC_MAX_STAGE_CHUNK_BYTES)
                              ? (size_t)DIJUN_IPC_MAX_STAGE_CHUNK_BYTES
                              : (size_t)rem;
            ssize_t r = -1;
            do {
                r = pread(fds[i], chunk, want, (off_t)off);
            } while (r < 0 && errno == EINTR);
            if (r <= 0) {
                final_rc = (r < 0 && errno) ? -errno : -EIO;
                snprintf(resp, sizeof(resp), "{\"ok\":false,\"error\":\"读取授权安装包数据流中断\"}");
                goto stage_bridge_fail;
            }
            final_rc = stage_bridge_frame_exchange(sock_fd, DIJUN_OP_STAGE_PKG_CHUNK,
                                                   chunk, (uint32_t)r,
                                                   resp, sizeof(resp), &st_code);
            if (final_rc != 0) goto stage_bridge_fail;
            if (st_code < 0) {
                final_rc = st_code;
                goto stage_bridge_fail;
            }
            off += (uint64_t)r;
        }
    }

    /* 3. COMMIT (extend receive timeout to cover multi-module 4K-align + v3.2 sign + bm install) */
    tv.tv_sec = 150;
    tv.tv_usec = 0;
    (void)setsockopt(sock_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    final_rc = stage_bridge_frame_exchange(sock_fd, DIJUN_OP_STAGE_PKG_COMMIT,
                                           NULL, 0U, resp, sizeof(resp), &st_code);
    began = 0; /* COMMIT always ends session server-side */
    if (final_rc != 0) goto stage_bridge_fail;
    if (st_code < 0) {
        final_rc = st_code;
        goto stage_bridge_fail;
    }

    free(chunk);
    close(sock_fd);
    set_last_error("");
    {
        char msg[512] = "";
        if (extract_json_str(resp, "message", msg, sizeof(msg)) != 0 || !msg[0]) {
            snprintf(msg, sizeof(msg), "已完成安装包校验与直装");
        }
        if (summary_out && summary_cap > 0U) snprintf(summary_out, summary_cap, "%s", msg);
    }
    return 0;

stage_bridge_fail:
    if (began) {
        char ab_resp[256] = "";
        int32_t ab_st = 0;
        (void)stage_bridge_frame_exchange(sock_fd, DIJUN_OP_STAGE_PKG_ABORT,
                                          NULL, 0U, ab_resp, sizeof(ab_resp), &ab_st);
    }
    free(chunk);
    close(sock_fd);
    {
        char emsg[512] = "";
        if (resp[0] && extract_json_str(resp, "error", emsg, sizeof(emsg)) == 0 && emsg[0]) {
            set_last_error(emsg);
        } else {
            const char *desc = describe_sock_errno(final_rc, 1);
            snprintf(emsg, sizeof(emsg), "%s", desc);
            set_last_error(emsg);
        }
        if (summary_out && summary_cap > 0U) {
            if (final_rc == -ENODEV || strstr(emsg, "CONTAINER_NOT_RUNNING") != NULL) {
                snprintf(summary_out, summary_cap, "%s",
                         emsg[0] ? emsg
                                 : "CONTAINER_NOT_RUNNING: 安卓方案容器未启动，请先开启容器后再安装 APK");
            } else {
                snprintf(summary_out, summary_cap, "安装失败 (rc=%d): %s", final_rc, emsg);
            }
        }
    }
    return final_rc;
}

static int ctrl_bridge_has_wmfw_ci(const char *s) {
    if (!s) return 0;
    for (const char *p = s; p[0] && p[1] && p[2] && p[3]; ++p) {
        unsigned char c0 = (unsigned char)p[0];
        unsigned char c1 = (unsigned char)p[1];
        unsigned char c2 = (unsigned char)p[2];
        unsigned char c3 = (unsigned char)p[3];
        if ((c0 == 'w' || c0 == 'W') && (c1 == 'm' || c1 == 'M') &&
            (c2 == 'f' || c2 == 'F') && (c3 == 'w' || c3 == 'W')) {
            return 1;
        }
    }
    return 0;
}

int ctrl_bridge_f2f3_lut_ctl(const char *action, const char *preset,
                             const char *lut_format,
                             char *json_out, size_t json_cap) {
    if (!action || !action[0] || !json_out || json_cap < 64U) return -EINVAL;
    char req[256];
    int n = 0;
    if (strcmp(action, "enable") == 0) {
        if (!preset || !preset[0]) return -EINVAL;
        for (const char *p = preset; *p != '\0'; ++p) {
            unsigned char c = (unsigned char)*p;
            if (c < 0x20U || c == 0x7FU) return -EINVAL;
        }
        if (strchr(preset, '/') != NULL || strchr(preset, '\\') != NULL ||
            strstr(preset, "..") != NULL || ctrl_bridge_has_wmfw_ci(preset)) {
            return -EACCES;
        }
        const char *fmt = (lut_format && lut_format[0]) ? lut_format : "cube";
        if (strcmp(fmt, "cube") != 0 && strcmp(fmt, "raw") != 0) return -EINVAL;
        n = snprintf(req, sizeof(req), "action=enable\npreset=%s\nformat=%s\n", preset, fmt);
    } else if (strcmp(action, "rollback") == 0 || strcmp(action, "status") == 0) {
        if ((preset && preset[0]) || (lut_format && lut_format[0])) return -EINVAL;
        n = snprintf(req, sizeof(req), "action=%s\n", action);
    } else {
        return -EACCES;
    }
    if (n <= 0 || (size_t)n >= sizeof(req)) return -EMSGSIZE;
    return ipc_roundtrip(DIJUN_OP_F2F3_LUT_CTL, req, (uint32_t)n, 8000U, json_out, json_cap);
}

static int ctrl_bridge_valid_5stage_switch(const char *sw, int allow_all) {
    if (!sw || !sw[0]) return 0;
    if (strcmp(sw, "fas_dvfs") == 0 || strcmp(sw, "dpu_veu") == 0 ||
        strcmp(sw, "npu_oss") == 0 || strcmp(sw, "vpu_oss") == 0 ||
        strcmp(sw, "gpu_dual") == 0 || strcmp(sw, "vpp") == 0 ||
        strcmp(sw, "vpp_aie_dyn_hdr") == 0) {
        return 1;
    }
    if (allow_all && (strcmp(sw, "all") == 0 ||
                      strcmp(sw, "cb1_nscale") == 0 ||
                      strcmp(sw, "xplayer") == 0)) {
        return 1;
    }
    return 0;
}

int ctrl_bridge_get_5stage_state(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 128U) return -EINVAL;
    return ipc_roundtrip(DIJUN_OP_GET_5STAGE_STATE, NULL, 0U, 8000U, json_out, json_cap);
}

int ctrl_bridge_set_5stage_switch(const char *switch_name, const char *kv_params,
                                  char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 64U) return -EINVAL;
    if (!ctrl_bridge_valid_5stage_switch(switch_name, 0)) {
        format_err_json(json_out, json_cap, -EACCES, "目标开关不在五阶段白名单内");
        return -EACCES;
    }
    if (!kv_params || !kv_params[0]) {
        format_err_json(json_out, json_cap, -EINVAL, "缺少五阶段开关参数");
        return -EINVAL;
    }
    size_t klen = strlen(kv_params);
    if (klen > 1536U) {
        format_err_json(json_out, json_cap, -EMSGSIZE, "五阶段开关参数超长");
        return -EMSGSIZE;
    }
    for (size_t i = 0U; i < klen; ++i) {
        unsigned char c = (unsigned char)kv_params[i];
        if ((c < 0x20U && c != '\n') || c == 0x7FU || c == '/' ||
            c == ';' || c == '|' || c == '&' || c == '`' || c == '$' ||
            c == '<' || c == '>' || c == '\\' || c == '\'' || c == '"') {
            format_err_json(json_out, json_cap, -EINVAL, "五阶段开关参数包含非法字符");
            return -EINVAL;
        }
    }
    if (strstr(kv_params, "..") != NULL) {
        format_err_json(json_out, json_cap, -EACCES, "五阶段开关参数禁止包含路径穿越");
        return -EACCES;
    }
    char req[1792];
    int n = snprintf(req, sizeof(req), "switch=%s\n%s%s",
                     switch_name, kv_params,
                     (kv_params[klen - 1U] == '\n') ? "" : "\n");
    if (n <= 0 || (size_t)n >= sizeof(req)) {
        format_err_json(json_out, json_cap, -EMSGSIZE, "五阶段请求超出帧上限");
        return -EMSGSIZE;
    }
    return ipc_roundtrip(DIJUN_OP_SET_5STAGE_SWITCH, req, (uint32_t)n, 8000U, json_out, json_cap);
}

int ctrl_bridge_rollback_5stage(const char *switch_name, int force_baseline,
                                char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 64U) return -EINVAL;
    const char *sw = (switch_name && switch_name[0]) ? switch_name : "all";
    if (!ctrl_bridge_valid_5stage_switch(sw, 1)) {
        format_err_json(json_out, json_cap, -EACCES, "回退目标不在五阶段白名单内");
        return -EACCES;
    }
    char req[128];
    int n = 0;
    if (force_baseline) {
        n = snprintf(req, sizeof(req), "action=force_baseline\nswitch=%s\n", sw);
    } else if (strcmp(sw, "all") == 0) {
        n = snprintf(req, sizeof(req), "action=rollback_all\n");
    } else {
        n = snprintf(req, sizeof(req), "action=rollback\nswitch=%s\n", sw);
    }
    if (n <= 0 || (size_t)n >= sizeof(req)) return -EMSGSIZE;
    return ipc_roundtrip(DIJUN_OP_ROLLBACK_5STAGE, req, (uint32_t)n, 8000U, json_out, json_cap);
}

/* ==================== AnCo Plan B (WO-P2-03) Bridge & Security Validators ==================== */

int ctrl_bridge_anco_validate_apk_uri(const char *uri_or_path,
                                      char *norm_out, size_t norm_cap,
                                      char *err_out, size_t err_cap) {
    if (norm_out && norm_cap > 0U) norm_out[0] = '\0';
    if (err_out && err_cap > 0U) err_out[0] = '\0';
    if (!uri_or_path || !uri_or_path[0] || !norm_out || norm_cap < 32U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "APK 路径参数无效");
        return -EINVAL;
    }
    char local_p[1024];
    int s_rc = sanitize_uri_to_local_path(uri_or_path, local_p, sizeof(local_p));
    if (s_rc != 0) {
        if (err_out && err_cap) {
            if (s_rc == -EACCES) {
                snprintf(err_out, err_cap, "拒绝包含目录穿越或非法编码的 APK 路径");
            } else if (s_rc == -ENAMETOOLONG) {
                snprintf(err_out, err_cap, "APK 路径超长");
            } else {
                snprintf(err_out, err_cap, "APK 路径包含非法字符或后缀不合规");
            }
        }
        return s_rc;
    }
    int v_rc = anco_validate_apk_path_strict(local_p, err_out, err_cap);
    if (v_rc != 0) return v_rc;
    if (strlen(local_p) >= norm_cap) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "规范化 APK 路径超出缓冲区上限");
        return -ENAMETOOLONG;
    }
    snprintf(norm_out, norm_cap, "%s", local_p);
    return 0;
}

typedef struct {
    char *json_buf;
    size_t json_len;
    const char *state; /* "ok" | "absent" | "invalid" | "symlink" | "oversized" | "denied" */
    long long mtime_ms;
    int need_ipc;
} anco_json_read_t;

static void anco_read_vendor_json_ro(const char *vendor_dir, const char *filename,
                                     anco_json_read_t *out) {
    memset(out, 0, sizeof(*out));
    out->state = "absent";
    if (!vendor_dir || !vendor_dir[0] || !filename || !filename[0]) return;

    int dfd = open(vendor_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        if (errno == EACCES || errno == EPERM) {
            out->state = "denied";
            out->need_ipc = 1;
        } else if (errno == ELOOP) {
            out->state = "symlink";
        }
        return;
    }
    int fd = openat(dfd, filename, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int oerr = (fd < 0) ? errno : 0;
    close(dfd);
    if (fd < 0) {
        if (oerr == EACCES || oerr == EPERM) {
            out->state = "denied";
            out->need_ipc = 1;
        } else if (oerr == ELOOP) {
            out->state = "symlink";
        } else if (oerr != ENOENT) {
            out->state = "invalid";
        }
        return;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        out->state = "invalid";
        return;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)ANCO_PLANB_MAX_STATUS_BYTES) {
        close(fd);
        out->state = "oversized";
        return;
    }

    char *buf = (char *)malloc((size_t)ANCO_PLANB_MAX_STATUS_BYTES + 2U);
    if (!buf) {
        close(fd);
        out->state = "invalid";
        return;
    }
    size_t got = 0U;
    int oversized = 0;
    for (;;) {
        if (got >= ANCO_PLANB_MAX_STATUS_BYTES) {
            char extra = 0;
            ssize_t er = read(fd, &extra, 1U);
            if (er > 0) oversized = 1;
            break;
        }
        ssize_t r = read(fd, buf + got, ANCO_PLANB_MAX_STATUS_BYTES - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            out->state = "invalid";
            return;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = '\0';

    if (oversized) {
        free(buf);
        out->state = "oversized";
        return;
    }
    if (!anco_is_valid_json_object_bounded(buf, got)) {
        free(buf);
        out->state = "invalid";
        return;
    }
    out->mtime_ms = (long long)st.st_mtim.tv_sec * 1000 + st.st_mtim.tv_nsec / 1000000;
    out->json_buf = buf;
    out->json_len = got;
    out->state = "ok";
}

int ctrl_bridge_anco_get_status(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 256U) return -EINVAL;

    char vdir[256];
    char af_buf[256];
    uint32_t auto_freeze = 1U;
    pthread_mutex_lock(&g_ctrl_mtx);
    snprintf(vdir, sizeof(vdir), "%s", g_vendor_dir);
    read_conf_ro_locked("anco_freeze.conf", af_buf, sizeof(af_buf));
    auto_freeze = clamp_u32(parse_kv_u32(af_buf, "anco_auto_freeze", 1U), 0U, 1U);
    pthread_mutex_unlock(&g_ctrl_mtx);

    anco_json_read_t nat_r, frz_r, gms_r;
    anco_read_vendor_json_ro(vdir, "anco_native_status.json", &nat_r);
    anco_read_vendor_json_ro(vdir, "anco_freezer_status.json", &frz_r);
    anco_read_vendor_json_ro(vdir, "anco_gms_overlay_status.json", &gms_r);

    if (nat_r.need_ipc || frz_r.need_ipc || gms_r.need_ipc) {
        free(nat_r.json_buf);
        free(frz_r.json_buf);
        free(gms_r.json_buf);
        const char *req = "action=status\n";
        int irc = ipc_roundtrip_on_ex(1, DIJUN_OP_ANCO_CTL, req, (uint32_t)strlen(req),
                                      8000U, 0, json_out, json_cap);
        if (irc == 0) return 0;
        int fn = snprintf(json_out, json_cap,
                          "{\"ok\":true,\"source\":\"direct_denied\",\"autoFreeze\":%s,"
                          "\"nativeStatusState\":\"denied\",\"freezerStatusState\":\"denied\","
                          "\"gmsOverlayStatusState\":\"denied\","
                          "\"nativeStatus\":null,\"freezerStatus\":null,\"gmsOverlayStatus\":null}",
                          auto_freeze ? "true" : "false");
        return (fn > 0 && (size_t)fn < json_cap) ? 0 : -ENOSPC;
    }

    const char *nat_json = (nat_r.json_buf && nat_r.json_len > 0U) ? nat_r.json_buf : "null";
    const char *frz_json = (frz_r.json_buf && frz_r.json_len > 0U) ? frz_r.json_buf : "null";
    const char *gms_json = (gms_r.json_buf && gms_r.json_len > 0U) ? gms_r.json_buf : "null";
    int n = snprintf(json_out, json_cap,
                     "{\"ok\":true,\"source\":\"direct\",\"autoFreeze\":%s,"
                     "\"nativeStatusMtimeMs\":%lld,\"nativeStatusState\":\"%s\",\"freezerStatusState\":\"%s\","
                     "\"gmsOverlayStatusState\":\"%s\","
                     "\"nativeStatus\":%s,\"freezerStatus\":%s,\"gmsOverlayStatus\":%s}",
                     auto_freeze ? "true" : "false",
                     nat_r.mtime_ms, nat_r.state, frz_r.state, gms_r.state,
                     nat_json, frz_json, gms_json);
    free(nat_r.json_buf);
    free(frz_r.json_buf);
    free(gms_r.json_buf);
    if (n <= 0 || (size_t)n >= json_cap) {
        format_err_json(json_out, json_cap, -ENOSPC, "容器状态 JSON 超过输出缓冲上限");
        return -ENOSPC;
    }
    return 0;
}

static int anco_parse_epoch_arg(const char *arg, unsigned long long *out_epoch) {
    if (!arg || !out_epoch || strncmp(arg, "epoch=", 6U) != 0) return -EINVAL;
    const char *p = arg + 6U;
    size_t len = strlen(p);
    if (len == 0U || len > 18U) return -EINVAL;
    unsigned long long val = 0ULL;
    for (size_t i = 0U; i < len; ++i) {
        if (p[i] < '0' || p[i] > '9') return -EINVAL;
        val = val * 10ULL + (unsigned long long)(p[i] - '0');
    }
    if (val == 0ULL) return -EINVAL;
    *out_epoch = val;
    return 0;
}

int ctrl_bridge_anco_ctl(const char *action, const char *arg,
                         char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 128U) return -EINVAL;
    if (!action || !action[0]) {
        format_err_json(json_out, json_cap, -EINVAL, "安卓容器操作类型为空");
        return -EINVAL;
    }

    char req[512];
    int n = 0;
    uint32_t timeout_ms = 10000U;

    if (strcmp(action, "enable") == 0 || strcmp(action, "disable") == 0) {
        if (arg && arg[0]) {
            unsigned long long ep = 0ULL;
            if (anco_parse_epoch_arg(arg, &ep) != 0) {
                format_err_json(json_out, json_cap, -EINVAL, "非法的容器启停代次参数");
                return -EINVAL;
            }
            n = snprintf(req, sizeof(req), "action=%s\nepoch=%llu\n", action, ep);
        } else {
            n = snprintf(req, sizeof(req), "action=%s\n", action);
        }
    } else if (strcmp(action, "status") == 0 ||
        strcmp(action, "mitee_pay_enable") == 0 ||
        strcmp(action, "mitee_pay_disable") == 0 || strcmp(action, "freeze") == 0 ||
        strcmp(action, "thaw") == 0 || strcmp(action, "list_apks") == 0 ||
        strcmp(action, "gms_off") == 0 || strcmp(action, "gms_microg") == 0 ||
        strcmp(action, "gms_gms") == 0 || strcmp(action, "gms_rollback") == 0 ||
        strcmp(action, "gms_probe") == 0) {
        if (arg && arg[0]) {
            format_err_json(json_out, json_cap, -EINVAL, "该安卓方案操作不接受额外参数");
            return -EINVAL;
        }
        n = snprintf(req, sizeof(req), "action=%s\n", action);
        if (strncmp(action, "gms_", 4U) == 0) {
            timeout_ms = 15000U;
        }
    } else if (strcmp(action, "restart") == 0) {
        if (arg && arg[0]) {
            format_err_json(json_out, json_cap, -EINVAL, "重启操作不接受额外参数");
            return -EINVAL;
        }
        n = snprintf(req, sizeof(req), "action=restart\n");
        timeout_ms = 35000U;
    } else if (strcmp(action, "uninstall") == 0) {
        char verr[160] = "";
        int vrc = anco_validate_android_pkg_name(arg, verr, sizeof(verr));
        if (vrc != 0) {
            set_last_error(verr);
            format_err_json(json_out, json_cap, vrc, verr);
            return vrc;
        }
        n = snprintf(req, sizeof(req), "action=uninstall\npkg=%s\n", arg);
        timeout_ms = 35000U;
    } else {
        format_err_json(json_out, json_cap, -EACCES, "未知或未授权的安卓容器控制指令");
        return -EACCES;
    }

    if (n <= 0 || (size_t)n >= sizeof(req)) {
        format_err_json(json_out, json_cap, -EMSGSIZE, "容器控制请求报文超长");
        return -EMSGSIZE;
    }
    return ipc_roundtrip(DIJUN_OP_ANCO_CTL, req, (uint32_t)n, timeout_ms, json_out, json_cap);
}

/* Only consume exact installer tokens before the free-form warning. */
static int install_flag(const char *msg, const char *key, int pair) {
    int value = -1;
    size_t k = strlen(key);
    while (*msg) {
        msg += strspn(msg, " \r\n\t");
        size_t n = strcspn(msg, " \r\n\t");
        if (!n || !strncmp(msg, "warn=", 5)) break;
        if (n > k && !memcmp(msg,key,k) && msg[k] == '=') {
            const char *p = msg+k+1;
            if (value >= 0 || n != k+(pair ? 4U : 2U) || (*p != '0' && *p != '1') ||
                (pair && (p[1] != '/' || (p[2] != '0' && p[2] != '1')))) return -2;
            value = *p-'0';
        }
        msg += n;
    }
    return value;
}

int ctrl_bridge_anco_install_apk(const char *apk_uri_or_path,
                                 char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 128U) return -EINVAL;
    char norm_p[1024];
    char verr[192] = "";
    int vrc = ctrl_bridge_anco_validate_apk_uri(apk_uri_or_path, norm_p, sizeof(norm_p),
                                                verr, sizeof(verr));
    if (vrc != 0) {
        set_last_error(verr);
        format_err_json(json_out, json_cap, vrc, verr);
        return vrc;
    }

    /* Pre-check local APK magic & EOCD when readable in sandbox;
     * strictly Fail-Closed on symlink (-ELOOP) or corrupted ZIP/APK (-EBADMSG).
     * Only EACCES/EPERM/ENOENT defers file-open to privileged dijun_ctrl_agent. */
    int fd = open(norm_p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) {
        int mrc = anco_verify_zip_apk_magic_fd(fd, 1, verr, sizeof(verr));
        close(fd);
        if (mrc != 0) {
            set_last_error(verr);
            format_err_json(json_out, json_cap, mrc, verr);
            return mrc;
        }
    } else if (errno == ELOOP) {
        snprintf(verr, sizeof(verr), "拒绝符号链接 APK 安装包");
        set_last_error(verr);
        format_err_json(json_out, json_cap, -ELOOP, verr);
        return -ELOOP;
    } else if (errno != EACCES && errno != EPERM && errno != ENOENT) {
        int e = -errno;
        snprintf(verr, sizeof(verr), "APK 文件无法打开校验 (rc=%d)", e);
        set_last_error(verr);
        format_err_json(json_out, json_cap, e, verr);
        return e;
    }

    char msg[512] = "";
    int irc = ctrl_bridge_dispatch_package_install(norm_p, msg, sizeof(msg));
    int not_running = (irc == -ENODEV || strstr(msg, "CONTAINER_NOT_RUNNING") != NULL) ? 1 : 0;
    int no_space = (irc == -ENOSPC || strstr(msg, "INSUFFICIENT_SPACE") != NULL) ? 1 : 0;

    /* P1-22: Parse honest sub-status tokens emitted by dijun_pkg_direct_install;
     * NEVER fabricate freezer/lease/PMS/BMS/cleanup/record success when unconfirmed,
     * and NEVER infer pmsInstalled from pm_invocations. */
    const char *receipt = strstr(msg, "INSTALL_OK ");
    int has_detail = receipt && (receipt == msg || receipt[-1] == ' ' || receipt[-1] == '\n');
    const char *tokens = has_detail ? receipt : msg;
    int unfrozen = install_flag(tokens,"unfrozen",0) == 1;
    int explicit_lease = install_flag(tokens,"freezer_lease",0);
    int summary_lease = install_flag(tokens,"lease",1);
    int conflict = explicit_lease == -2 || summary_lease == -2 ||
        (explicit_lease >= 0 && summary_lease >= 0 && explicit_lease != summary_lease);
    int freezer_lease = !conflict && (explicit_lease == 1 || summary_lease == 1);
    int cont_run = install_flag(tokens,"container_running",0) == 1;
    int pms_ok = has_detail && install_flag(tokens,"pms",0) == 1;
    int rec_ok = install_flag(tokens,"rec_written",0) == 1;
    int clean_ok = install_flag(tokens,"cleaned",0) == 1;
    int sa_synced = install_flag(tokens,"sa66816",0) == 1;
    int has_warn = install_flag(tokens,"warnings",0) == 1;
    if (conflict) {
        irc = -EBADMSG;
        set_last_error("安装回执的冷冻租约字段无效或冲突");
    }
    char bms_state[32] = "pending_bms_sync";
    const char *bp = strstr(msg, " bms_sync=");
    if (bp) {
        bp += 10;
        size_t bi = 0U;
        while (bp[bi] != '\0' && bp[bi] != ' ' && bp[bi] != '\t' &&
               bp[bi] != '\r' && bp[bi] != '\n' && bi + 1U < sizeof(bms_state)) {
            bms_state[bi] = bp[bi];
            bi++;
        }
        bms_state[bi] = '\0';
        if (!bms_state[0]) snprintf(bms_state, sizeof(bms_state), "pending_bms_sync");
    } else if (sa_synced) {
        snprintf(bms_state, sizeof(bms_state), "verified_synced");
    }
    char warn_str[192] = "";
    const char *wp = strstr(msg, " warn=");
    if (wp) {
        wp += 6;
        size_t wi = 0U;
        while (wp[wi] != '\0' && wp[wi] != '\r' && wp[wi] != '\n' && wi + 1U < sizeof(warn_str)) {
            if (wp[wi] == ':' && wp[wi + 1U] == ' ') break;
            warn_str[wi] = wp[wi];
            wi++;
        }
        while (wi > 0U && (warn_str[wi - 1U] == ' ' || warn_str[wi - 1U] == '\t')) {
            wi--;
        }
        warn_str[wi] = '\0';
    }

    if (irc == 0 && (!has_detail || !pms_ok)) {
        irc = -EBADMSG;
    }

    char esc_msg[768], esc_path[512], esc_bms[64], esc_warn[384];
    const char *fallback_msg = (irc == 0)
        ? "容器内 PMS 安装完成，宿主 BMS 桌面同步状态待核验 (pending_bms_sync)"
        : (not_running
               ? "安卓方案容器未启动，请先开启容器后再安装 APK"
               : (no_space
                      ? "存储空间不足，已拒绝暂存并终止 APK 安装 (ENOSPC)"
                      : (irc == -EBADMSG
                             ? "APK 安装缺少有效的容器 PMS 成功结构化回执 (Fail-Closed)"
                             : "APK 安装失败")));
    json_escape_local(msg[0] ? msg : fallback_msg, esc_msg, sizeof(esc_msg));
    json_escape_local(norm_p, esc_path, sizeof(esc_path));
    json_escape_local(bms_state, esc_bms, sizeof(esc_bms));
    json_escape_local(warn_str, esc_warn, sizeof(esc_warn));

    int n = 0;
    if (irc == 0) {
        n = snprintf(
            json_out, json_cap,
            "{\"ok\":true,\"code\":0,\"path\":\"%s\",\"message\":\"%s\","
            "\"installDetail\":{"
            "\"freezerUnfrozen\":%s,\"freezerLeaseAcquired\":%s,\"containerRunning\":%s,\"pmsInstalled\":%s,"
            "\"installedRecordWritten\":%s,\"stagingCleaned\":%s,"
            "\"bmsSyncState\":\"%s\",\"sa66816Synced\":%s,\"hasWarnings\":%s,\"cleanupError\":\"%s\"}}",
            esc_path, esc_msg,
            unfrozen ? "true" : "false",
            freezer_lease ? "true" : "false",
            cont_run ? "true" : "false",
            pms_ok ? "true" : "false",
            rec_ok ? "true" : "false",
            clean_ok ? "true" : "false",
            esc_bms,
            sa_synced ? "true" : "false",
            has_warn ? "true" : "false",
            esc_warn);
    } else {
        int out_code = not_running ? -ENODEV : (no_space ? -ENOSPC : irc);
        const char *ecode = not_running ? "CONTAINER_NOT_RUNNING"
                                        : (no_space ? "INSUFFICIENT_SPACE"
                                                    : (irc == -EBADMSG ? "PMS_INSTALL_UNCONFIRMED" : "INSTALL_FAILED"));
        n = snprintf(
            json_out, json_cap,
            "{\"ok\":false,\"code\":%d,\"errorCode\":\"%s\",\"containerNotRunning\":%s,"
            "\"path\":\"%s\",\"message\":\"%s\","
            "\"installDetail\":{"
            "\"freezerUnfrozen\":%s,\"freezerLeaseAcquired\":%s,\"containerRunning\":%s,\"pmsInstalled\":false,"
            "\"installedRecordWritten\":false,\"stagingCleaned\":%s,"
            "\"bmsSyncState\":\"not_started\",\"sa66816Synced\":false,\"hasWarnings\":%s,\"cleanupError\":\"%s\"}}",
            out_code,
            ecode,
            not_running ? "true" : "false",
            esc_path, esc_msg,
            unfrozen ? "true" : "false",
            freezer_lease ? "true" : "false",
            cont_run ? "true" : "false",
            clean_ok ? "true" : "false",
            (has_warn || !clean_ok || warn_str[0]) ? "true" : "false",
            esc_warn);
    }
    if (n <= 0 || (size_t)n >= json_cap) {
        format_err_json(json_out, json_cap, irc ? irc : -ENOSPC, "安装回执序列化溢出");
        return irc ? irc : -ENOSPC;
    }
    return irc;
}

int ctrl_bridge_anco_uninstall_apk(const char *pkg_name,
                                   char *json_out, size_t json_cap) {
    return ctrl_bridge_anco_ctl("uninstall", pkg_name, json_out, json_cap);
}

int ctrl_bridge_anco_list_apks(char *json_out, size_t json_cap) {
    return ctrl_bridge_anco_ctl("list_apks", NULL, json_out, json_cap);
}


int ctrl_bridge_log_ping(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 64U) return -EINVAL;
    return ipc_roundtrip_on(0, DIJUN_OP_PING, NULL, 0U, 5000U, json_out, json_cap);
}

int ctrl_bridge_log_estimate_ex(const char *tier, const char *category,
                                char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 128U) return -EINVAL;
    if (!tier || !tier[0]) {
        set_last_error("日志体积预估缺少 tier 参数");
        format_err_json(json_out, json_cap, -EINVAL, "日志体积预估缺少 tier 参数");
        return -EINVAL;
    }
    char payload[96];
    if (category && category[0]) {
        int n = snprintf(payload, sizeof(payload), "%s %s", tier, category);
        if (n <= 0 || (size_t)n >= sizeof(payload)) {
            set_last_error("日志体积预估参数过长");
            format_err_json(json_out, json_cap, -EMSGSIZE, "日志体积预估参数过长");
            return -EMSGSIZE;
        }
        return ipc_roundtrip_on(0, DIJUN_OP_ESTIMATE_SIZE, payload, (uint32_t)n,
                                30000U, json_out, json_cap);
    }
    size_t tlen = strlen(tier);
    if (tlen >= sizeof(payload)) {
        set_last_error("日志体积预估 tier 参数过长");
        format_err_json(json_out, json_cap, -EMSGSIZE, "日志体积预估 tier 参数过长");
        return -EMSGSIZE;
    }
    return ipc_roundtrip_on(0, DIJUN_OP_ESTIMATE_SIZE, tier, (uint32_t)tlen,
                            30000U, json_out, json_cap);
}

int ctrl_bridge_log_estimate(const char *tier, char *json_out, size_t json_cap) {
    return ctrl_bridge_log_estimate_ex(tier, NULL, json_out, json_cap);
}

int ctrl_bridge_log_export_ex(const char *tier, const char *category,
                              char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 256U) return -EINVAL;
    if (!tier || !tier[0]) {
        set_last_error("日志导出缺少 tier 参数");
        format_err_json(json_out, json_cap, -EINVAL, "日志导出缺少 tier 参数");
        return -EINVAL;
    }
    char payload[96];
    if (category && category[0]) {
        int n = snprintf(payload, sizeof(payload), "%s %s", tier, category);
        if (n <= 0 || (size_t)n >= sizeof(payload)) {
            set_last_error("日志导出参数过长");
            format_err_json(json_out, json_cap, -EMSGSIZE, "日志导出参数过长");
            return -EMSGSIZE;
        }
        return ipc_roundtrip_on(0, DIJUN_OP_EXPORT_LOGS, payload, (uint32_t)n,
                                120000U, json_out, json_cap);
    }
    size_t tlen = strlen(tier);
    if (tlen >= sizeof(payload)) {
        set_last_error("日志导出 tier 参数过长");
        format_err_json(json_out, json_cap, -EMSGSIZE, "日志导出 tier 参数过长");
        return -EMSGSIZE;
    }
    return ipc_roundtrip_on(0, DIJUN_OP_EXPORT_LOGS, tier, (uint32_t)tlen,
                            120000U, json_out, json_cap);
}

int ctrl_bridge_log_export(const char *tier, char *json_out, size_t json_cap) {
    return ctrl_bridge_log_export_ex(tier, NULL, json_out, json_cap);
}

int ctrl_bridge_log_start_record_ex(const char *category,
                                    char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 128U) return -EINVAL;
    if (category && category[0]) {
        size_t clen = strlen(category);
        if (clen >= 64U) {
            set_last_error("录制分类参数过长");
            format_err_json(json_out, json_cap, -EMSGSIZE, "录制分类参数过长");
            return -EMSGSIZE;
        }
        return ipc_roundtrip_on(0, DIJUN_OP_START_RECORD, category, (uint32_t)clen,
                                15000U, json_out, json_cap);
    }
    return ipc_roundtrip_on(0, DIJUN_OP_START_RECORD, NULL, 0U, 15000U, json_out, json_cap);
}

int ctrl_bridge_log_start_record(char *json_out, size_t json_cap) {
    return ctrl_bridge_log_start_record_ex(NULL, json_out, json_cap);
}

int ctrl_bridge_log_record_status(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 128U) return -EINVAL;
    return ipc_roundtrip_on(0, DIJUN_OP_RECORD_STATUS, NULL, 0U, 5000U, json_out, json_cap);
}

int ctrl_bridge_log_stop_and_pack(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 256U) return -EINVAL;
    return ipc_roundtrip_on(0, DIJUN_OP_STOP_AND_PACK, NULL, 0U, 120000U, json_out, json_cap);
}

int ctrl_bridge_log_cancel_record(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 64U) return -EINVAL;
    return ipc_roundtrip_on(0, DIJUN_OP_CANCEL_RECORD, NULL, 0U, 5000U, json_out, json_cap);
}

int ctrl_bridge_log_health_summary(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 256U) return -EINVAL;
    return ipc_roundtrip_on(0, DIJUN_OP_HEALTH_SUMMARY, NULL, 0U, 5000U, json_out, json_cap);
}

int ctrl_bridge_log_list_exports(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 256U) return -EINVAL;
    return ipc_roundtrip_on(0, DIJUN_OP_LIST_EXPORTS, NULL, 0U, 5000U, json_out, json_cap);
}

int ctrl_bridge_log_delete_export(const char *archive_name,
                                  char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 128U) return -EINVAL;
    if (!archive_name || !archive_name[0]) {
        set_last_error("缺少要删除的日志包文件名");
        format_err_json(json_out, json_cap, -EINVAL, "缺少要删除的日志包文件名");
        return -EINVAL;
    }
    size_t nlen = strlen(archive_name);
    if (nlen >= 128U) {
        set_last_error("待删除日志包文件名过长");
        format_err_json(json_out, json_cap, -EMSGSIZE, "待删除日志包文件名过长");
        return -EMSGSIZE;
    }
    return ipc_roundtrip_on(0, DIJUN_OP_DELETE_EXPORT, archive_name,
                            (uint32_t)nlen, 10000U, json_out, json_cap);
}

int ctrl_bridge_state_to_json(char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 1024U) return -EINVAL;
    dijun_control_state_t st;
    (void)ctrl_bridge_load_state(&st);

    uint32_t pmask = 0U;
    for (uint32_t i = 0U; i < CTRL_PURITY_MOD_COUNT; ++i) {
        if (st.purity_flags[i]) pmask |= (1U << i);
    }
    char gb_esc[192], own_esc[32], cie_src_esc[64], cie_lut_esc[192];
    json_escape_local(st.game_bridge_bundle[0] ? st.game_bridge_bundle : "none", gb_esc, sizeof(gb_esc));
    json_escape_local(st.torch_power_owner[0] ? st.torch_power_owner : "none", own_esc, sizeof(own_esc));
    json_escape_local(st.disp_cie2015_source[0] ? st.disp_cie2015_source : "fallback_none", cie_src_esc, sizeof(cie_src_esc));
    json_escape_local(st.disp_cie2015_lut_file, cie_lut_esc, sizeof(cie_lut_esc));

    int n = snprintf(
        json_out, json_cap,
        "{"
        "\"chargeLimit\":%u,\"bypass80\":%s,\"normalBypassEnable\":%s,"
        "\"gameBypassEnable\":%s,\"gameBypassSocMin\":%u,"
        "\"ppsUnlock\":%s,\"powerCapW\":%u,"
        "\"nightGuard\":%s,\"reverse10w\":%s,"
        "\"battPct\":%u,\"battTempDeciC\":%d,\"battHealthPct\":%u,"
        "\"guardOnline\":%s,\"bypassArmedLive\":%s,\"bypassActiveLive\":%s,"
        "\"chargeEnableLive\":%s,\"smartChgHex\":\"0x%08x\","
        "\"hapPreset\":%u,\"tapPct\":%u,\"kbdPct\":%u,\"ringPct\":%u,"
        "\"clabDms\":%u,\"f0TrimHz\":%d,"
        "\"usbDacBp\":%s,\"spatial_dapDax3Profile\":%u,\"spatial_dapDax3DspProfile\":%d,\"a2hSync\":%s,"
        "\"btSpatialAudioEnable\":%s,\"btHeadTrackerEnable\":%s,\"btHeadTrackerRecenterSeq\":%u,"
        "\"audioBackendConfirmed\":%s,\"audioBackendSpatialDapDax3Profile\":%d,"
        "\"audioBackendBtSpatialEnable\":%s,\"audioBackendBtHeadTrackerEnable\":%s,"
        "\"audioBackendBtRecenterSeq\":%u,"
        "\"edgeLevel\":%u,\"wetTouch\":%s,\"gloveFilm\":%s,"
        "\"purityMask\":%u,\"offlineNlp\":%s,\"legacyGnssNlpOrphan\":%s,"
        "\"ancoEnabled\":%s,\"gmsOverlayRo\":%s,\"ancoHwAccel\":%s,"
        "\"powerMenuAdvanced\":false,\"physicalPowerKeyStock\":true,"
        "\"torchLevel\":%u,\"torchCct\":%u,\"torchMa\":%u,"
        "\"torchDualCctVerified\":%s,\"torchThermalState\":%u,"
        "\"torchThermalSensorOk\":%s,\"torchThermalCapMa\":%u,\"torchMaxLevel\":%u,"
        "\"torchFlashThermDeciC\":%d,\"torchShutoffLatched\":%s,\"torchPowerOwner\":\"%s\","
        "\"torchRememberedLevel\":%u,\"torchRememberedCct\":%u,"
        "\"gameBridgeActive\":%s,\"gameBridgeBundle\":\"%s\",\"gameBridgeRateHz\":%u,"
        "\"rebootTarget\":%u,"
        "\"dispMultiScreenSameColor\":%s,"
        "\"dispDcEnable\":%s,\"dispDcBacklight\":%u,\"dispGirPolicy\":%u,"
        "\"dispDbiEnable\":%s,\"dispDbiRaw\":%u,\"dispCie2015D75\":%s,"
        "\"dispNonblankBlFloorHw\":%u,\"dispTruetoneEnable\":%s,"
        "\"dispPaperMatteEbook\":%s,\"dispPolicySynced\":%s,"
        "\"dispColorModePreset\":%u,\"dispRuntimeStatePresent\":%s,"
        "\"dispCie2015Active\":%s,\"dispCie2015Source\":\"%s\","
        "\"dispCie2015LutFile\":\"%s\",\"dispDcHwSupported\":%s,"
        "\"dispFlatmodeHwSupported\":%s,\"dispDbiHwVal\":%u,"
        "\"dispAmbientCctK\":%u,\"dispRuntimePolicySynced\":%s"
        "}",
        st.charge_limit_pct,
        st.normal_bypass_enable ? "true" : "false",
        st.normal_bypass_enable ? "true" : "false",
        st.game_bypass_enable ? "true" : "false",
        st.game_bypass_soc_min,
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
        st.usb_dac_bitperfect ? "true" : "false",
        st.spatial_dap_dax3_profile, (int)st.spatial_dap_dax3_dsp_profile,
        st.a2h_sync_enabled ? "true" : "false",
        st.bt_spatial_audio_enable ? "true" : "false",
        st.bt_head_tracker_enable ? "true" : "false",
        st.bt_head_tracker_recenter_seq,
        st.audio_backend_confirmed ? "true" : "false",
        (int)st.audio_backend_spatial_dap_profile,
        st.audio_backend_bt_spatial ? "true" : "false",
        st.audio_backend_bt_head_tracker ? "true" : "false",
        st.audio_backend_bt_recenter_seq,
        st.edge_reject_level,
        st.wet_touch_enabled ? "true" : "false",
        st.glove_film_enabled ? "true" : "false",
        pmask,
        st.offline_nlp_on ? "true" : "false",
        st.legacy_gnss_nlp_orphan ? "true" : "false",
        st.anco_enabled ? "true" : "false",
        st.gms_overlay_ro ? "true" : "false",
        st.anco_hw_accel ? "true" : "false",
        st.torch_level, st.torch_cct, st.torch_current_ma,
        st.torch_dual_cct_verified ? "true" : "false",
        st.torch_thermal_state,
        st.torch_thermal_sensor_ok ? "true" : "false",
        st.torch_thermal_cap_ma, st.torch_max_level,
        (int)st.torch_flash_therm_deci_c,
        st.torch_shutoff_latched ? "true" : "false",
        own_esc,
        st.torch_remembered_level,
        st.torch_remembered_cct,
        st.game_bridge_active ? "true" : "false",
        gb_esc, st.game_bridge_rate_hz,
        st.last_reboot_target,
        st.disp_multi_screen_same_color ? "true" : "false",
        st.disp_dc_enable ? "true" : "false",
        st.disp_dc_backlight,
        st.disp_gir_policy,
        st.disp_dbi_enable ? "true" : "false",
        st.disp_dbi_raw,
        st.disp_cie2015_d75 ? "true" : "false",
        st.disp_nonblank_bl_floor_hw,
        st.disp_truetone_enable ? "true" : "false",
        st.disp_paper_matte_ebook ? "true" : "false",
        st.disp_policy_synced ? "true" : "false",
        st.disp_color_mode_preset,
        st.disp_runtime_present ? "true" : "false",
        st.disp_cie2015_active ? "true" : "false",
        cie_src_esc,
        cie_lut_esc,
        st.disp_dc_hw_supported ? "true" : "false",
        st.disp_flatmode_hw_supported ? "true" : "false",
        st.disp_dbi_hw_val,
        st.disp_ambient_cct_k,
        st.disp_runtime_policy_synced ? "true" : "false");
    return (n > 0 && (size_t)n < json_cap) ? 0 : -ENOSPC;
}

/* ==================== Local Encrypted Backup (`--pass-fd` Pipe + SCM_RIGHTS IPC) ==================== */

static char g_lb_sock_path[108] = CTRL_LOCAL_BACKUP_SOCKET_PATH;

void ctrl_bridge_explicit_bzero(void *ptr, size_t len) {
    if (!ptr || len == 0U) return;
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
    explicit_bzero(ptr, len);
#else
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0U; i < len; ++i) {
        p[i] = 0U;
    }
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
}

void ctrl_bridge_set_local_backup_socket_path(const char *sock_path) {
    pthread_mutex_lock(&g_ctrl_mtx);
    if (sock_path && sock_path[0] && strlen(sock_path) < sizeof(g_lb_sock_path)) {
        snprintf(g_lb_sock_path, sizeof(g_lb_sock_path), "%s", sock_path);
    } else if (!sock_path || !sock_path[0]) {
        snprintf(g_lb_sock_path, sizeof(g_lb_sock_path), "%s", CTRL_LOCAL_BACKUP_SOCKET_PATH);
    }
    pthread_mutex_unlock(&g_ctrl_mtx);
}

static void lb_format_err_json(const char *err_code, const char *msg,
                               char *out, size_t cap) {
    if (!out || cap == 0U) return;
    char ec_esc[64];
    char msg_esc[384];
    json_escape_local((err_code && err_code[0]) ? err_code : "LB_ERR_UNKNOWN", ec_esc, sizeof(ec_esc));
    json_escape_local(msg ? msg : "", msg_esc, sizeof(msg_esc));
    snprintf(out, cap, "{\"ok\":false,\"errorCode\":\"%s\",\"error\":\"%s\"}", ec_esc, msg_esc);
}

static int lb_has_bad_ctrl_or_shell(const char *s, int allow_colon_slash) {
    if (!s) return 1;
    for (size_t i = 0U; s[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20U || c == 0x7FU) return 1;
        if (c == ';' || c == '&' || c == '|' || c == '`' || c == '$' ||
            c == '<' || c == '>' || c == '\'' || c == '"' || c == '\\' ||
            c == '?' || c == '#' || c == '%') {
            return 1;
        }
        if (!allow_colon_slash && (c == ':' || c == '/')) return 1;
    }
    return 0;
}

static int lb_validate_abs_path(const char *p) {
    if (!p || p[0] != '/' || p[1] == '\0' || strlen(p) > 400U) return -EINVAL;
    if (lb_has_bad_ctrl_or_shell(p, 1) != 0) return -EINVAL;
    if (strstr(p, "..") != NULL || strstr(p, "//") != NULL) return -EINVAL;
    return 0;
}

static int lb_validate_leaf_name(const char *s) {
    if (!s || !s[0] || strlen(s) > 96U) return -EINVAL;
    for (size_t i = 0U; s[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)s[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return -EINVAL;
    }
    if (strstr(s, "..") != NULL || s[0] == '.' || s[0] == '-') return -EINVAL;
    return 0;
}

static int lb_is_private_lan_host(const char *host) {
    if (!host || !host[0]) return 0;
    size_t hlen = strlen(host);
    if (strcasecmp(host, "localhost") == 0 || strcmp(host, "::1") == 0) return 1;
    if (hlen > 6U && strcasecmp(host + hlen - 6U, ".local") == 0) return 1;
    if (hlen > 4U && strcasecmp(host + hlen - 4U, ".lan") == 0) return 1;

    unsigned int o[4] = {0U, 0U, 0U, 0U};
    int parts = 0;
    const char *p = host;
    while (*p != '\0') {
        if (parts >= 4 || *p < '0' || *p > '9') return 0;
        unsigned int v = 0U;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            v = v * 10U + (unsigned int)(*p - '0');
            if (v > 255U || ++digits > 3) return 0;
            p++;
        }
        o[parts++] = v;
        if (*p == '.') {
            p++;
            if (*p == '\0') return 0;
        } else if (*p != '\0') {
            return 0;
        }
    }
    if (parts != 4) return 0;
    if (o[0] == 127U || o[0] == 10U) return 1;
    if (o[0] == 192U && o[1] == 168U) return 1;
    if (o[0] == 172U && o[1] >= 16U && o[1] <= 31U) return 1;
    if (o[0] == 169U && o[1] == 254U) return 1;
    return 0;
}

int ctrl_bridge_validate_local_backup_nas_url(const char *url,
                                              const char **out_err_code) {
    if (out_err_code) *out_err_code = "LB_ERR_NAS_URL";
    if (!url || !url[0] || strlen(url) > 380U) return -EINVAL;
    for (size_t i = 0U; url[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)url[i];
        if (c <= 0x20U || c == 0x7FU) return -EINVAL;
    }
    if (lb_has_bad_ctrl_or_shell(url, 1) != 0 || strstr(url, "..") != NULL) return -EINVAL;
    const char *sep = strstr(url, "://");
    if (!sep || sep == url) return -EINVAL;
    size_t slen = (size_t)(sep - url);
    int is_tls = 0;
    if (slen == 3U && strncasecmp(url, "smb", 3U) == 0) {
        is_tls = 0;
    } else if (slen == 6U && strncasecmp(url, "webdav", 6U) == 0) {
        is_tls = 0;
    } else if (slen == 7U && strncasecmp(url, "webdavs", 7U) == 0) {
        is_tls = 1;
    } else if (slen == 4U && strncasecmp(url, "http", 4U) == 0) {
        is_tls = 0;
    } else if (slen == 5U && strncasecmp(url, "https", 5U) == 0) {
        is_tls = 1;
    } else {
        return -EINVAL;
    }

    const char *auth_start = sep + 3U;
    const char *slash = strchr(auth_start, '/');
    size_t auth_len = slash ? (size_t)(slash - auth_start) : strlen(auth_start);
    if (auth_len == 0U || auth_len >= 256U) return -EINVAL;
    if (slash && strstr(slash, "//") != NULL) return -EINVAL;

    char auth[256];
    memcpy(auth, auth_start, auth_len);
    auth[auth_len] = '\0';
    if (strchr(auth, '@') != NULL) {
        if (out_err_code) *out_err_code = "LB_ERR_NAS_CREDS_IN_URL";
        return -EACCES;
    }

    char host[256] = "";
    if (auth[0] == '[') {
        const char *rb = strchr(auth + 1, ']');
        if (!rb || rb == auth + 1) return -EINVAL;
        size_t hl = (size_t)(rb - (auth + 1));
        memcpy(host, auth + 1, hl);
        host[hl] = '\0';
        if (strchr(host, ':') == NULL) return -EINVAL;
        if (rb[1] != '\0') {
            if (rb[1] != ':' || !rb[2]) return -EINVAL;
            char *ep = NULL;
            unsigned long port = strtoul(rb + 2, &ep, 10);
            if (!ep || *ep != '\0' || port == 0UL || port > 65535UL) return -EINVAL;
        }
    } else {
        const char *c1 = strchr(auth, ':');
        if (c1) {
            if (strchr(c1 + 1, ':') != NULL || !c1[1]) return -EINVAL;
            char *ep = NULL;
            unsigned long port = strtoul(c1 + 1, &ep, 10);
            if (!ep || *ep != '\0' || port == 0UL || port > 65535UL) return -EINVAL;
            size_t hl = (size_t)(c1 - auth);
            memcpy(host, auth, hl);
            host[hl] = '\0';
        } else {
            snprintf(host, sizeof(host), "%s", auth);
        }
    }
    if (!host[0]) return -EINVAL;
    if (!is_tls && !lb_is_private_lan_host(host)) {
        if (out_err_code) *out_err_code = "LB_ERR_NAS_NON_LAN_HTTP";
        return -EACCES;
    }
    if (out_err_code) *out_err_code = "LB_OK";
    return 0;
}

int ctrl_bridge_prepare_pass_pipe(const uint8_t *passphrase, size_t pass_len,
                                  int *out_read_fd) {
    if (out_read_fd) *out_read_fd = -1;
    if (!passphrase || !out_read_fd) return -EINVAL;
    if (pass_len < CTRL_LOCAL_BACKUP_PASS_MIN || pass_len > CTRL_LOCAL_BACKUP_PASS_MAX) {
        return -EINVAL;
    }
    for (size_t i = 0U; i < pass_len; ++i) {
        if (passphrase[i] == 0U || passphrase[i] == '\r' || passphrase[i] == '\n') {
            return -EINVAL;
        }
    }
    int pfd[2] = { -1, -1 };
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        return errno ? -errno : -EMFILE;
    }
    size_t sent = 0U;
    while (sent < pass_len) {
        ssize_t w = write(pfd[1], passphrase + sent, pass_len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = errno ? -errno : -EIO;
            close(pfd[1]);
            close(pfd[0]);
            return e;
        }
        if (w == 0) {
            close(pfd[1]);
            close(pfd[0]);
            return -EIO;
        }
        sent += (size_t)w;
    }
    close(pfd[1]);
    *out_read_fd = pfd[0];
    return 0;
}

static int lb_pool_append(char *pool, size_t pool_cap, size_t *off,
                          const char *s, char **out_ptr) {
    size_t n = strlen(s) + 1U;
    if (*off + n > pool_cap) return -ENOSPC;
    *out_ptr = pool + *off;
    memcpy(*out_ptr, s, n);
    *off += n;
    return 0;
}

#define LB_PUSH_ARG(val) do { \
    if (argc + 1U >= argv_cap) { \
        if (out_err_code) *out_err_code = "LB_ERR_INVALID_ARG"; \
        return -ENOSPC; \
    } \
    char *_p = NULL; \
    if (lb_pool_append(str_pool, pool_cap, &poff, (val), &_p) != 0) { \
        if (out_err_code) *out_err_code = "LB_ERR_INVALID_ARG"; \
        return -ENOSPC; \
    } \
    argv_out[argc++] = _p; \
} while (0)

int ctrl_bridge_build_local_backup_argv(const char *mode,
                                        const ctrl_local_backup_req_t *b_req,
                                        const char *archive_path,
                                        const char *restore_dir,
                                        const char *recovery_dir,
                                        int pass_fd,
                                        char **argv_out, size_t argv_cap,
                                        char *str_pool, size_t pool_cap,
                                        size_t *out_argc,
                                        const char **out_err_code) {
    if (out_argc) *out_argc = 0U;
    if (out_err_code) *out_err_code = "LB_ERR_INVALID_ARG";
    if (!mode || !argv_out || argv_cap < 8U || !str_pool || pool_cap < 64U) return -EINVAL;

    size_t argc = 0U;
    size_t poff = 0U;
    LB_PUSH_ARG("dijun_local_backup");

    if (strcmp(mode, "inspect-recovery") == 0) {
        if (!recovery_dir || lb_validate_abs_path(recovery_dir) != 0) {
            if (out_err_code) *out_err_code = "LB_ERR_RECOVERY_META";
            return -EINVAL;
        }
        LB_PUSH_ARG("inspect-recovery");
        LB_PUSH_ARG("--recovery-dir");
        LB_PUSH_ARG(recovery_dir);
        argv_out[argc] = NULL;
        if (out_argc) *out_argc = argc;
        if (out_err_code) *out_err_code = "LB_OK";
        return 0;
    }

    if (pass_fd < 3 || pass_fd > 1024) {
        if (out_err_code) *out_err_code = "LB_ERR_BAD_PASSPHRASE";
        return -EBADF;
    }
    char fd_buf[16];
    snprintf(fd_buf, sizeof(fd_buf), "%d", pass_fd);

    if (strcmp(mode, "backup") == 0) {
        if (!b_req || !b_req->medium) return -EINVAL;
        if ((b_req->domains_mask & 0x0FU) == 0U) {
            if (out_err_code) *out_err_code = "LB_ERR_NO_DOMAIN_SELECTED";
            return -EINVAL;
        }
        const char *med = b_req->medium;
        if (strcmp(med, "hdc") != 0 && strcmp(med, "otg") != 0 && strcmp(med, "nas") != 0) {
            return -EINVAL;
        }
        const char *eff_out = b_req->out_dir;
        if (strcmp(med, "otg") == 0) {
            if (!b_req->otg_path || lb_validate_abs_path(b_req->otg_path) != 0) return -EINVAL;
            eff_out = b_req->otg_path;
        } else if (strcmp(med, "nas") == 0) {
            const char *ne = NULL;
            if (ctrl_bridge_validate_local_backup_nas_url(b_req->nas_url, &ne) != 0) {
                if (out_err_code) *out_err_code = ne;
                return -EINVAL;
            }
            if (!eff_out || !eff_out[0]) eff_out = "/data/local/tmp/paeonia_backup";
        } else {
            if (!eff_out || !eff_out[0]) eff_out = "/data/local/tmp/paeonia_backup";
        }
        if (lb_validate_abs_path(eff_out) != 0) return -EINVAL;

        LB_PUSH_ARG("backup");
        LB_PUSH_ARG("--out-dir");
        LB_PUSH_ARG(eff_out);
        LB_PUSH_ARG("--medium");
        LB_PUSH_ARG(med);
        LB_PUSH_ARG("--pass-fd");
        LB_PUSH_ARG(fd_buf);

        if (b_req->backup_name && b_req->backup_name[0]) {
            if (lb_validate_leaf_name(b_req->backup_name) != 0) return -EINVAL;
            LB_PUSH_ARG("--name");
            LB_PUSH_ARG(b_req->backup_name);
        }
        if (strcmp(med, "nas") == 0) {
            LB_PUSH_ARG("--nas-url");
            LB_PUSH_ARG(b_req->nas_url);
        }
        if ((b_req->domains_mask & CTRL_LB_DOM_APP_MANIFEST) &&
            b_req->app_manifest && b_req->app_manifest[0]) {
            if (lb_validate_abs_path(b_req->app_manifest) != 0) return -EINVAL;
            LB_PUSH_ARG("--app-manifest");
            LB_PUSH_ARG(b_req->app_manifest);
        }
        if ((b_req->domains_mask & CTRL_LB_DOM_USER_FILES) &&
            b_req->user_dir && b_req->user_dir[0]) {
            if (lb_validate_abs_path(b_req->user_dir) != 0) return -EINVAL;
            LB_PUSH_ARG("--user-dir");
            LB_PUSH_ARG(b_req->user_dir);
        }
        if ((b_req->domains_mask & CTRL_LB_DOM_SYS_CONFIG) &&
            b_req->sys_config_dir && b_req->sys_config_dir[0]) {
            if (lb_validate_abs_path(b_req->sys_config_dir) != 0) return -EINVAL;
            LB_PUSH_ARG("--sys-config-dir");
            LB_PUSH_ARG(b_req->sys_config_dir);
        }
        if ((b_req->domains_mask & CTRL_LB_DOM_RECOVERY_META) &&
            b_req->recovery_dir && b_req->recovery_dir[0]) {
            if (lb_validate_abs_path(b_req->recovery_dir) != 0) return -EINVAL;
            LB_PUSH_ARG("--recovery-dir");
            LB_PUSH_ARG(b_req->recovery_dir);
        }
        argv_out[argc] = NULL;
        if (out_argc) *out_argc = argc;
        if (out_err_code) *out_err_code = "LB_OK";
        return 0;
    }

    if (strcmp(mode, "restore") == 0 || strcmp(mode, "verify") == 0) {
        if (!archive_path || lb_validate_abs_path(archive_path) != 0) return -EINVAL;
        LB_PUSH_ARG(mode);
        LB_PUSH_ARG("--archive");
        LB_PUSH_ARG(archive_path);
        if (strcmp(mode, "restore") == 0) {
            if (!restore_dir || lb_validate_abs_path(restore_dir) != 0) return -EINVAL;
            LB_PUSH_ARG("--out-dir");
            LB_PUSH_ARG(restore_dir);
        }
        LB_PUSH_ARG("--pass-fd");
        LB_PUSH_ARG(fd_buf);
        argv_out[argc] = NULL;
        if (out_argc) *out_argc = argc;
        if (out_err_code) *out_err_code = "LB_OK";
        return 0;
    }

    return -EINVAL;
}

#undef LB_PUSH_ARG

static int lb_send_framed_with_fd(int sock_fd, const char *req_json, size_t req_len,
                                  int pass_rfd) {
    if (req_len == 0U || req_len > 4096U) return -EMSGSIZE;
    uint8_t frame[4U + 4096U];
    frame[0] = (uint8_t)(req_len & 0xFFU);
    frame[1] = (uint8_t)((req_len >> 8) & 0xFFU);
    frame[2] = (uint8_t)((req_len >> 16) & 0xFFU);
    frame[3] = (uint8_t)((req_len >> 24) & 0xFFU);
    memcpy(frame + 4U, req_json, req_len);
    size_t total = 4U + req_len;

    struct iovec iov;
    iov.iov_base = frame;
    iov.iov_len = total;

    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1U;
    if (pass_rfd >= 0) {
        msg.msg_control = ctrl.buf;
        msg.msg_controllen = sizeof(ctrl.buf);
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cmsg), &pass_rfd, sizeof(int));
    }

    ssize_t sent = -1;
    do {
        sent = sendmsg(sock_fd, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) return errno ? -errno : -EIO;
    size_t off = (size_t)sent;
    while (off < total) {
        ssize_t n = send(sock_fd, frame + off, total - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return errno ? -errno : -EIO;
        }
        if (n == 0) return -EPIPE;
        off += (size_t)n;
    }
    return 0;
}

static int lb_scm_roundtrip(const char *req_json, int pass_rfd,
                            char *json_out, size_t json_cap) {
    if (!req_json || !json_out || json_cap < 64U) return -EINVAL;
    size_t rlen = strlen(req_json);
    if (rlen == 0U || rlen > 4096U) {
        lb_format_err_json("LB_ERR_INVALID_ARG", "备份请求内容超出长度限制", json_out, json_cap);
        return -EMSGSIZE;
    }
    if (pass_rfd >= 0) {
        int fd_flags = fcntl(pass_rfd, F_GETFD);
        if (fd_flags < 0 || (fd_flags & FD_CLOEXEC) == 0) {
            lb_format_err_json("LB_ERR_BAD_PASSPHRASE", "口令内存管道句柄安全标志无效", json_out, json_cap);
            return -EBADF;
        }
    }

    char spath[108];
    pthread_mutex_lock(&g_ctrl_mtx);
    snprintf(spath, sizeof(spath), "%s", g_lb_sock_path);
    pthread_mutex_unlock(&g_ctrl_mtx);

    int sock_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock_fd < 0) {
        int rc = errno ? -errno : -EIO;
        lb_format_err_json("LB_ERR_IO", "创建本地备份安全通道失败", json_out, json_cap);
        return rc;
    }

    struct timeval rtv = { 120, 0 };
    struct timeval stv = { 15, 0 };
    (void)setsockopt(sock_fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
    (void)setsockopt(sock_fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(spath) >= sizeof(addr.sun_path)) {
        close(sock_fd);
        lb_format_err_json("LB_ERR_INVALID_ARG", "本地备份服务地址过长", json_out, json_cap);
        return -ENAMETOOLONG;
    }
    memcpy(addr.sun_path, spath, strlen(spath) + 1U);

    if (connect(sock_fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        int rc = errno ? -errno : -ECONNREFUSED;
        close(sock_fd);
        lb_format_err_json("LB_ERR_CRYPTO", "本地加密备份服务当前未就绪，请稍后重试", json_out, json_cap);
        return rc;
    }

    int src = lb_send_framed_with_fd(sock_fd, req_json, rlen, pass_rfd);
    if (src != 0) {
        close(sock_fd);
        lb_format_err_json("LB_ERR_IO", "向本地备份服务发送安全请求失败", json_out, json_cap);
        return src;
    }

    uint8_t lbuf[4] = {0U, 0U, 0U, 0U};
    if (recv_all_nb(sock_fd, lbuf, 4U) != 0) {
        close(sock_fd);
        lb_format_err_json("LB_ERR_IO", "读取本地备份服务响应头失败", json_out, json_cap);
        return -EIO;
    }
    uint32_t resp_len = ((uint32_t)lbuf[0]) |
                        ((uint32_t)lbuf[1] << 8) |
                        ((uint32_t)lbuf[2] << 16) |
                        ((uint32_t)lbuf[3] << 24);
    if (resp_len == 0U || resp_len > CTRL_LOCAL_BACKUP_MAX_JSON || resp_len >= json_cap) {
        close(sock_fd);
        lb_format_err_json("LB_ERR_UNKNOWN", "本地备份服务返回长度异常", json_out, json_cap);
        return -EMSGSIZE;
    }
    if (recv_all_nb(sock_fd, (uint8_t *)json_out, resp_len) != 0) {
        close(sock_fd);
        lb_format_err_json("LB_ERR_IO", "读取本地备份服务响应数据中断", json_out, json_cap);
        return -EIO;
    }
    json_out[resp_len] = '\0';
    close(sock_fd);

    if (json_out[0] != '{' || json_out[resp_len - 1U] != '}') {
        lb_format_err_json("LB_ERR_UNKNOWN", "本地备份服务返回格式无效", json_out, json_cap);
        return -EBADMSG;
    }
    return 0;
}

static int lb_ascii_ci_contains(const char *hay, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0U) return 1;
    for (size_t i = 0U; hay[i] != '\0'; ++i) {
        size_t j = 0U;
        while (j < nlen && hay[i + j] != '\0') {
            unsigned char a = (unsigned char)hay[i + j];
            unsigned char b = (unsigned char)needle[j];
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + ('a' - 'A'));
            if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + ('a' - 'A'));
            if (a != b) break;
            j++;
        }
        if (j == nlen) return 1;
    }
    return 0;
}

static int lb_has_forbidden_secret_key(const char *json) {
    if (!json) return 1;
    if (strstr(json, "\\u") != NULL || strstr(json, "\\U") != NULL) return 1;
    if (lb_ascii_ci_contains(json, "\"passphrase\"") ||
        lb_ascii_ci_contains(json, "\"password\"")) {
        return 1;
    }
    return 0;
}

static const char *lb_json_find_top_key(const char *json, const char *key) {
    if (!json || !key) return NULL;
    size_t klen = strlen(key);
    const char *p = json;
    while (*p != '\0' && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (*p != '{') return NULL;
    p++;
    int depth = 1;
    while (*p != '\0' && depth > 0) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',') p++;
        if (*p == '}') { depth--; p++; break; }
        if (*p != '"') return NULL;
        const char *ks = ++p;
        while (*p != '\0' && *p != '"') {
            if (*p == '\\') {
                if (!p[1]) return NULL;
                p += 2;
            } else {
                p++;
            }
        }
        if (*p != '"') return NULL;
        size_t cur_len = (size_t)(p - ks);
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p != ':') return NULL;
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (depth == 1 && cur_len == klen && memcmp(ks, key, klen) == 0) {
            return p;
        }
        /* Skip current JSON value cleanly */
        if (*p == '"') {
            p++;
            while (*p != '\0' && *p != '"') {
                if (*p == '\\') {
                    if (!p[1]) return NULL;
                    p += 2;
                } else {
                    p++;
                }
            }
            if (*p != '"') return NULL;
            p++;
        } else if (*p == '{' || *p == '[') {
            int sub = 1;
            p++;
            while (*p != '\0' && sub > 0) {
                if (*p == '"') {
                    p++;
                    while (*p != '\0' && *p != '"') {
                        if (*p == '\\') { if (!p[1]) return NULL; p += 2; }
                        else p++;
                    }
                    if (*p != '"') return NULL;
                } else if (*p == '{' || *p == '[') {
                    sub++;
                } else if (*p == '}' || *p == ']') {
                    sub--;
                }
                p++;
            }
            if (sub != 0) return NULL;
        } else {
            while (*p != '\0' && *p != ',' && *p != '}' && *p != ']' &&
                   *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
                p++;
            }
        }
    }
    return NULL;
}

static int lb_json_get_str(const char *json, const char *key,
                           char *out, size_t cap, int *found_out) {
    if (found_out) *found_out = 0;
    if (!json || !key || !out || cap == 0U) return -EINVAL;
    out[0] = '\0';
    const char *p = lb_json_find_top_key(json, key);
    if (!p) return 0;
    if (*p != '"') return -EINVAL;
    p++;
    size_t oi = 0U;
    while (*p != '\0' && *p != '"') {
        char ch = *p++;
        if (ch == '\\') {
            char esc = *p++;
            if (esc == '"' || esc == '\\' || esc == '/') ch = esc;
            else return -EINVAL;
        } else if ((unsigned char)ch < 0x20U) {
            return -EINVAL;
        }
        if (oi + 1U >= cap) return -EMSGSIZE;
        out[oi++] = ch;
    }
    if (*p != '"') return -EINVAL;
    out[oi] = '\0';
    if (found_out) *found_out = 1;
    return 0;
}

static int lb_json_get_bool(const char *json, const char *key, int def_val, int *out) {
    *out = def_val;
    if (!json || !key) return -EINVAL;
    const char *p = lb_json_find_top_key(json, key);
    if (!p) return 0;
    if (strncmp(p, "true", 4U) == 0) { *out = 1; return 0; }
    if (strncmp(p, "false", 5U) == 0) { *out = 0; return 0; }
    return -EINVAL;
}

int ctrl_bridge_local_backup_backup_fd(const ctrl_local_backup_req_t *req,
                                       int pass_rfd,
                                       char *json_out, size_t json_cap) {
    if (!req || !json_out || json_cap < 64U) return -EINVAL;
    if (pass_rfd < 0) {
        lb_format_err_json("LB_ERR_BAD_PASSPHRASE", "缺少口令内存管道句柄", json_out, json_cap);
        return -EBADF;
    }
    char *argv_chk[CTRL_LOCAL_BACKUP_MAX_ARGS];
    char pool[2048];
    size_t argc_chk = 0U;
    const char *err_code = "LB_ERR_INVALID_ARG";
    int vrc = ctrl_bridge_build_local_backup_argv("backup", req, NULL, NULL, NULL,
                                                  (pass_rfd >= 3 && pass_rfd <= 1024) ? pass_rfd : 3,
                                                  argv_chk, CTRL_LOCAL_BACKUP_MAX_ARGS,
                                                  pool, sizeof(pool), &argc_chk, &err_code);
    if (vrc != 0) {
        lb_format_err_json(err_code, "备份参数校验未通过", json_out, json_cap);
        return vrc;
    }
    char e_med[16], e_out[512], e_name[128], e_nas[512];
    char e_app[512], e_usr[512], e_sys[512], e_rec[512];
    json_escape_local(req->medium ? req->medium : "", e_med, sizeof(e_med));
    json_escape_local(req->otg_path && strcmp(req->medium, "otg") == 0 ? req->otg_path
                      : (req->out_dir ? req->out_dir : ""), e_out, sizeof(e_out));
    json_escape_local(req->backup_name ? req->backup_name : "", e_name, sizeof(e_name));
    json_escape_local(req->nas_url ? req->nas_url : "", e_nas, sizeof(e_nas));
    json_escape_local(req->app_manifest ? req->app_manifest : "", e_app, sizeof(e_app));
    json_escape_local(req->user_dir ? req->user_dir : "", e_usr, sizeof(e_usr));
    json_escape_local(req->sys_config_dir ? req->sys_config_dir : "", e_sys, sizeof(e_sys));
    json_escape_local(req->recovery_dir ? req->recovery_dir : "", e_rec, sizeof(e_rec));

    char jreq[3584];
    int n = snprintf(
        jreq, sizeof(jreq),
        "{\"op\":\"backup\",\"passMode\":\"pass-fd\",\"medium\":\"%s\",\"outDir\":\"%s\","
        "\"backupName\":\"%s\",\"nasUrl\":\"%s\",\"appManifest\":\"%s\",\"userDir\":\"%s\","
        "\"sysConfigDir\":\"%s\",\"recoveryDir\":\"%s\",\"domainsMask\":%u}",
        e_med, e_out, e_name, e_nas, e_app, e_usr, e_sys, e_rec, (unsigned)req->domains_mask);
    if (n <= 0 || (size_t)n >= sizeof(jreq)) {
        lb_format_err_json("LB_ERR_INVALID_ARG", "备份请求参数过长", json_out, json_cap);
        return -EMSGSIZE;
    }
    return lb_scm_roundtrip(jreq, pass_rfd, json_out, json_cap);
}

int ctrl_bridge_local_backup_restore_fd(const char *archive_path,
                                        const char *restore_dir,
                                        int verify_only,
                                        int pass_rfd,
                                        char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 64U) return -EINVAL;
    if (pass_rfd < 0) {
        lb_format_err_json("LB_ERR_BAD_PASSPHRASE", "缺少口令内存管道句柄", json_out, json_cap);
        return -EBADF;
    }
    const char *mode = verify_only ? "verify" : "restore";
    char *argv_chk[CTRL_LOCAL_BACKUP_MAX_ARGS];
    char pool[1536];
    size_t argc_chk = 0U;
    const char *err_code = "LB_ERR_INVALID_ARG";
    int vrc = ctrl_bridge_build_local_backup_argv(mode, NULL, archive_path, restore_dir, NULL,
                                                  (pass_rfd >= 3 && pass_rfd <= 1024) ? pass_rfd : 3,
                                                  argv_chk, CTRL_LOCAL_BACKUP_MAX_ARGS,
                                                  pool, sizeof(pool), &argc_chk, &err_code);
    if (vrc != 0) {
        lb_format_err_json(err_code, "还原或校验路径参数无效", json_out, json_cap);
        return vrc;
    }
    char e_arc[512], e_dst[512];
    json_escape_local(archive_path ? archive_path : "", e_arc, sizeof(e_arc));
    json_escape_local(restore_dir ? restore_dir : "", e_dst, sizeof(e_dst));
    char jreq[1536];
    int n = snprintf(
        jreq, sizeof(jreq),
        "{\"op\":\"%s\",\"passMode\":\"pass-fd\",\"archivePath\":\"%s\",\"restoreDir\":\"%s\","
        "\"verifyOnly\":%s}",
        mode, e_arc, e_dst, verify_only ? "true" : "false");
    if (n <= 0 || (size_t)n >= sizeof(jreq)) {
        lb_format_err_json("LB_ERR_INVALID_ARG", "还原请求参数过长", json_out, json_cap);
        return -EMSGSIZE;
    }
    return lb_scm_roundtrip(jreq, pass_rfd, json_out, json_cap);
}

int ctrl_bridge_local_backup_backup_json_fd(const char *params_json,
                                            int pass_rfd,
                                            char *json_out, size_t json_cap) {
    if (!params_json || !json_out || json_cap < 64U) return -EINVAL;
    /* Hard security gate: reject any JSON payload attempting to carry passphrase text */
    if (lb_has_forbidden_secret_key(params_json) != 0) {
        lb_format_err_json("LB_ERR_POLICY", "安全拦截：严禁通过参数报文传递明文口令", json_out, json_cap);
        return -EACCES;
    }
    char medium[16] = "", otg[420] = "", out_dir[420] = "", bname[100] = "";
    char nas[400] = "", app_m[420] = "", usr_d[420] = "", sys_d[420] = "", rec_d[420] = "";
    int f_dom = 0, d_app = 0, d_usr = 0, d_sys = 0, d_rec = 0;
    if (lb_json_get_str(params_json, "medium", medium, sizeof(medium), &f_dom) != 0 || !medium[0] ||
        lb_json_get_str(params_json, "otgPath", otg, sizeof(otg), NULL) != 0 ||
        lb_json_get_str(params_json, "outDir", out_dir, sizeof(out_dir), NULL) != 0 ||
        lb_json_get_str(params_json, "backupName", bname, sizeof(bname), NULL) != 0 ||
        lb_json_get_str(params_json, "nasUrl", nas, sizeof(nas), NULL) != 0 ||
        lb_json_get_str(params_json, "appManifest", app_m, sizeof(app_m), NULL) != 0 ||
        lb_json_get_str(params_json, "userDir", usr_d, sizeof(usr_d), NULL) != 0 ||
        lb_json_get_str(params_json, "sysConfigDir", sys_d, sizeof(sys_d), NULL) != 0 ||
        lb_json_get_str(params_json, "recoveryDir", rec_d, sizeof(rec_d), NULL) != 0 ||
        lb_json_get_bool(params_json, "appManifestEnabled", 0, &d_app) != 0 ||
        lb_json_get_bool(params_json, "userFilesEnabled", 0, &d_usr) != 0 ||
        lb_json_get_bool(params_json, "sysConfigEnabled", 0, &d_sys) != 0 ||
        lb_json_get_bool(params_json, "linkRecoveryMetaEnabled", 0, &d_rec) != 0) {
        lb_format_err_json("LB_ERR_INVALID_ARG", "备份请求 JSON 参数解析失败", json_out, json_cap);
        return -EINVAL;
    }
    uint32_t dmask = 0U;
    if (d_app) dmask |= CTRL_LB_DOM_APP_MANIFEST;
    if (d_usr) dmask |= CTRL_LB_DOM_USER_FILES;
    if (d_sys) dmask |= CTRL_LB_DOM_SYS_CONFIG;
    if (d_rec) dmask |= CTRL_LB_DOM_RECOVERY_META;
    ctrl_local_backup_req_t req;
    memset(&req, 0, sizeof(req));
    req.medium = medium;
    req.out_dir = out_dir[0] ? out_dir : NULL;
    req.backup_name = bname[0] ? bname : NULL;
    req.otg_path = otg[0] ? otg : NULL;
    req.nas_url = nas[0] ? nas : NULL;
    req.app_manifest = app_m[0] ? app_m : NULL;
    req.user_dir = usr_d[0] ? usr_d : NULL;
    req.sys_config_dir = sys_d[0] ? sys_d : NULL;
    req.recovery_dir = rec_d[0] ? rec_d : NULL;
    req.domains_mask = dmask;
    return ctrl_bridge_local_backup_backup_fd(&req, pass_rfd, json_out, json_cap);
}

int ctrl_bridge_local_backup_restore_json_fd(const char *params_json,
                                             int pass_rfd,
                                             char *json_out, size_t json_cap) {
    if (!params_json || !json_out || json_cap < 64U) return -EINVAL;
    if (lb_has_forbidden_secret_key(params_json) != 0) {
        lb_format_err_json("LB_ERR_POLICY", "安全拦截：严禁通过参数报文传递明文口令", json_out, json_cap);
        return -EACCES;
    }
    char arc[420] = "", dst[420] = "";
    int verify_only = 0;
    if (lb_json_get_str(params_json, "archivePath", arc, sizeof(arc), NULL) != 0 ||
        lb_json_get_str(params_json, "restoreDir", dst, sizeof(dst), NULL) != 0 ||
        lb_json_get_bool(params_json, "verifyOnly", 0, &verify_only) != 0) {
        lb_format_err_json("LB_ERR_INVALID_ARG", "还原请求 JSON 参数解析失败", json_out, json_cap);
        return -EINVAL;
    }
    return ctrl_bridge_local_backup_restore_fd(arc, dst, verify_only, pass_rfd, json_out, json_cap);
}

int ctrl_bridge_local_backup_backup(const ctrl_local_backup_req_t *req,
                                    const uint8_t *passphrase, size_t pass_len,
                                    char *json_out, size_t json_cap) {
    int pass_rfd = -1;
    int prc = ctrl_bridge_prepare_pass_pipe(passphrase, pass_len, &pass_rfd);
    if (prc != 0) {
        lb_format_err_json("LB_ERR_BAD_PASSPHRASE", "口令长度不符合要求（需 8..511 字节且不含换行）",
                           json_out, json_cap);
        return prc;
    }
    int rc = ctrl_bridge_local_backup_backup_fd(req, pass_rfd, json_out, json_cap);
    close(pass_rfd);
    return rc;
}

int ctrl_bridge_local_backup_restore(const char *archive_path,
                                     const char *restore_dir,
                                     int verify_only,
                                     const uint8_t *passphrase, size_t pass_len,
                                     char *json_out, size_t json_cap) {
    int pass_rfd = -1;
    int prc = ctrl_bridge_prepare_pass_pipe(passphrase, pass_len, &pass_rfd);
    if (prc != 0) {
        lb_format_err_json("LB_ERR_BAD_PASSPHRASE", "口令长度不符合要求（需 8..511 字节且不含换行）",
                           json_out, json_cap);
        return prc;
    }
    int rc = ctrl_bridge_local_backup_restore_fd(archive_path, restore_dir, verify_only,
                                                 pass_rfd, json_out, json_cap);
    close(pass_rfd);
    return rc;
}

int ctrl_bridge_local_backup_inspect_recovery(const char *recovery_dir,
                                              char *json_out, size_t json_cap) {
    if (!json_out || json_cap < 64U) return -EINVAL;
    if (!recovery_dir || lb_validate_abs_path(recovery_dir) != 0) {
        lb_format_err_json("LB_ERR_RECOVERY_META", "Recovery 备份目录路径无效", json_out, json_cap);
        return -EINVAL;
    }
    char e_rec[512];
    json_escape_local(recovery_dir, e_rec, sizeof(e_rec));
    char jreq[640];
    int n = snprintf(jreq, sizeof(jreq), "{\"op\":\"inspect-recovery\",\"recoveryDir\":\"%s\"}", e_rec);
    if (n <= 0 || (size_t)n >= sizeof(jreq)) {
        lb_format_err_json("LB_ERR_RECOVERY_META", "Recovery 目录参数过长", json_out, json_cap);
        return -EMSGSIZE;
    }
    return lb_scm_roundtrip(jreq, -1, json_out, json_cap);
}
