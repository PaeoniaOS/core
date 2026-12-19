/* SPDX-License-Identifier: Apache-2.0
 * anco_opt1_pkg_ctl.c - Option 1 Native Android Container (rgm_hmos) APK Sideload,
 * Uninstall & Live Query Controller via Native Huawei isulad (/ContainerService/Exec).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "anco_opt1_pkg_ctl.h"
#include "../app/native/anco_planb_validate.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

_Static_assert(ANCO_OPT1_MAX_APK_BYTES == 4293918720ULL,
               "P1-20: ANCO_OPT1_MAX_APK_BYTES must equal 4095 MiB (4,293,918,720 B)");

#define OPT1_IO_BUF_SIZE       (65536U)
#define OPT1_MAX_HTTP_RESP     (524288U)
#define OPT1_MAX_PM_OUT_READ   (262144U)
#define OPT1_MAX_QUERY_APPS    (128U)
#define OPT1_MAX_REC_JSON      (8192U)
#define OPT1_EOCD_SCAN_MAX     (65558U)
#define OPT1_DEFAULT_MIN_FREE  (64ULL * 1024ULL * 1024ULL)

static uint32_t g_opt1_tmp_seq = 0U;
static pthread_mutex_t g_opt1_umask_mtx = PTHREAD_MUTEX_INITIALIZER;
static volatile sig_atomic_t g_opt1_cancel_flag = 0;

void anco_opt1_pkg_request_cancel(void) {
    __atomic_store_n(&g_opt1_cancel_flag, 1, __ATOMIC_RELEASE);
}

void anco_opt1_pkg_reset_cancel(void) {
    __atomic_store_n(&g_opt1_cancel_flag, 0, __ATOMIC_RELEASE);
}

static int opt1_is_cancelled(void) {
    return __atomic_load_n(&g_opt1_cancel_flag, __ATOMIC_ACQUIRE) != 0;
}

static void set_errf(char *buf, size_t cap, const char *fmt, ...) {
    if (!buf || cap == 0U || !fmt) return;
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
}

void anco_opt1_pkg_cfg_defaults(anco_opt1_pkg_cfg_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->isulad_sock = ANCO_OPT1_DEFAULT_ISULAD_SOCK;
    cfg->freezer_sock = ANCO_OPT1_DEFAULT_FREEZER_SOCK;
    cfg->stage_host_dir = ANCO_OPT1_DEFAULT_STAGE_HOST_DIR;
    cfg->stage_cont_dir = ANCO_OPT1_DEFAULT_STAGE_CONT_DIR;
    cfg->installed_dir = ANCO_OPT1_DEFAULT_INSTALLED_DIR;
    cfg->container_name = ANCO_OPT1_DEFAULT_CONTAINER_NAME;
    cfg->exec_timeout_sec = 90U;
    cfg->min_free_bytes = OPT1_DEFAULT_MIN_FREE;
    cfg->space_budget_override_bytes = 0ULL;
}

static int is_shell_metachar_byte(unsigned char c) {
    if (c < 0x20U || c == 0x7FU) return 1;
    switch (c) {
    case ';': case '|': case '&': case '$': case '`':
    case '\'': case '"': case '<': case '>':
    case '(': case ')': case '{': case '}':
    case '[': case ']': case '*': case '?': case '\\':
        return 1;
    default:
        return 0;
    }
}

static int is_protected_android_pkg(const char *pkg) {
    static const char *const kProtectedExact[] = {
        "android",
        "com.android.systemui",
        "com.android.settings",
        "com.android.shell",
        "com.android.phone",
        "com.android.server.telecom",
        "com.android.providers.settings",
        "com.android.providers.contacts",
        "com.android.providers.media",
        "com.android.providers.telephony",
        "com.android.webview",
        "com.android.packageinstaller",
        "com.android.permissioncontroller",
        "com.android.keychain",
        "com.android.inputdevices"
    };
    for (size_t i = 0U; i < sizeof(kProtectedExact) / sizeof(kProtectedExact[0]); ++i) {
        if (strcmp(pkg, kProtectedExact[i]) == 0) return 1;
    }
    if (strncmp(pkg, "com.huawei.anco.", 16U) == 0) return 1;
    if (strncmp(pkg, "com.ohos.", 9U) == 0) return 1;
    return 0;
}

int anco_opt1_validate_pkg_name(const char *pkg, int forbid_protected_system,
                                char *err_buf, size_t err_cap) {
    if (!pkg || !pkg[0]) {
        set_errf(err_buf, err_cap, "Android package name is empty");
        return -EINVAL;
    }
    size_t len = strlen(pkg);
    if (len < 3U || len > 180U) {
        set_errf(err_buf, err_cap, "Android package name length out of bounds (3..180)");
        return -EINVAL;
    }
    if (pkg[0] == '.' || pkg[len - 1U] == '.' || strstr(pkg, "..") != NULL) {
        set_errf(err_buf, err_cap, "Android package name has invalid dot placement");
        return -EINVAL;
    }
    int dots = 0;
    int seg_start = 1;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)pkg[i];
        if (c == '.') {
            if (seg_start) {
                set_errf(err_buf, err_cap, "Android package name has empty segment");
                return -EINVAL;
            }
            dots++;
            seg_start = 1;
            continue;
        }
        if (seg_start) {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) {
                set_errf(err_buf, err_cap, "Android package segment must start with ASCII letter");
                return -EINVAL;
            }
            seg_start = 0;
        } else {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_')) {
                set_errf(err_buf, err_cap, "Android package name contains illegal character");
                return -EINVAL;
            }
        }
    }
    if (dots < 1 || seg_start) {
        set_errf(err_buf, err_cap, "Android package name requires at least two segments");
        return -EINVAL;
    }
    if (forbid_protected_system && is_protected_android_pkg(pkg)) {
        set_errf(err_buf, err_cap, "Protected Android system package cannot be uninstalled: %s", pkg);
        return -EPERM;
    }
    return 0;
}

int anco_opt1_validate_abs_path(const char *path, size_t max_len,
                                char *err_buf, size_t err_cap) {
    if (!path || !path[0]) {
        set_errf(err_buf, err_cap, "Path is empty");
        return -EINVAL;
    }
    if (path[0] != '/') {
        set_errf(err_buf, err_cap, "Path must be absolute");
        return -EACCES;
    }
    size_t len = strlen(path);
    if (max_len == 0U) max_len = 511U;
    if (len > max_len) {
        set_errf(err_buf, err_cap, "Path exceeds maximum allowed length (%zu)", max_len);
        return -ENAMETOOLONG;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (is_shell_metachar_byte(c) || c == ' ') {
            set_errf(err_buf, err_cap, "Path contains forbidden metacharacter or whitespace");
            return -EINVAL;
        }
    }
    /* Reject any '..' or '.' segment cleanly */
    const char *p = path;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *sl = strchr(p, '/');
        size_t slen = sl ? (size_t)(sl - p) : strlen(p);
        if ((slen == 2U && p[0] == '.' && p[1] == '.') ||
            (slen == 1U && p[0] == '.')) {
            set_errf(err_buf, err_cap, "Path traversal component rejected");
            return -EACCES;
        }
        if (!sl) break;
        p = sl + 1;
    }
    return 0;
}

int anco_opt1_validate_container_id(const char *cid) {
    if (!cid || !cid[0]) return -EINVAL;
    size_t len = strlen(cid);
    if (len > 127U) return -ENAMETOOLONG;
    unsigned char c0 = (unsigned char)cid[0];
    if (!isalnum(c0)) return -EINVAL;
    for (size_t i = 1U; i < len; ++i) {
        unsigned char c = (unsigned char)cid[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.')) return -EINVAL;
    }
    if (strstr(cid, "..") != NULL) return -EINVAL;
    return 0;
}

/* Walk an absolute path strictly segment-by-segment using O_PATH|O_DIRECTORY|O_NOFOLLOW
 * to prevent BOTH intermediate and final symlink escapes without requiring dir:open/read
 * on intermediate directories under Day-0 SELinux Enforcing=1.
 * When leaf_open_ro != 0, opens the final leaf with O_RDONLY|O_DIRECTORY (for fsync(dirfd)).
 * Optionally creates the final leaf dir (mode 0755 under scoped umask(0022), zero chmod/fchmod). */
static int open_dir_nofollow_walk(const char *abs_path, int create_leaf, int leaf_open_ro,
                                  char *err_buf, size_t err_cap) {
    int vrc = anco_opt1_validate_abs_path(abs_path, 511U, err_buf, err_cap);
    if (vrc != 0) return vrc;

    const char *p = abs_path;
    while (*p == '/') p++;
    int root_flags = (!*p && leaf_open_ro)
                         ? (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
                         : (O_PATH | O_DIRECTORY | O_CLOEXEC);
    int cur = open("/", root_flags);
    if (cur < 0) return -errno;

    while (*p) {
        const char *sl = strchr(p, '/');
        size_t slen = sl ? (size_t)(sl - p) : strlen(p);
        if (slen == 0U || slen >= 256U) {
            close(cur);
            set_errf(err_buf, err_cap, "Invalid directory segment in path");
            return -ENAMETOOLONG;
        }
        char seg[256];
        memcpy(seg, p, slen);
        seg[slen] = '\0';

        int is_last = 1;
        if (sl) {
            const char *q = sl;
            while (*q == '/') q++;
            if (*q) is_last = 0;
        }

        int seg_flags = (is_last && leaf_open_ro)
                            ? (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                            : (O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int nxt = openat(cur, seg, seg_flags);
        if (nxt < 0 && errno == ENOENT && is_last && create_leaf) {
            pthread_mutex_lock(&g_opt1_umask_mtx);
            mode_t prev_um = umask(0022);
            int mrc = mkdirat(cur, seg, 0755);
            int merr = (mrc != 0) ? errno : 0;
            (void)umask(prev_um);
            pthread_mutex_unlock(&g_opt1_umask_mtx);
            if (mrc != 0 && merr != EEXIST) {
                close(cur);
                set_errf(err_buf, err_cap, "Cannot create directory %s: errno=%d", abs_path, merr);
                return -merr;
            }
            nxt = openat(cur, seg, seg_flags);
        }
        if (nxt < 0) {
            int e = errno;
            close(cur);
            if (e == ELOOP || e == ENOTDIR) {
                set_errf(err_buf, err_cap, "Symlink or non-directory component rejected in %s", abs_path);
                return -ELOOP;
            }
            set_errf(err_buf, err_cap, "Cannot open directory %s: errno=%d", abs_path, e);
            return -e;
        }
        close(cur);
        cur = nxt;
        if (!sl) break;
        p = sl + 1;
        while (*p == '/') p++;
    }
    return cur;
}

/* Open a regular file strictly with O_NOFOLLOW on every parent directory AND leaf. */
static int open_reg_ro_nofollow_walk(const char *abs_path, char *err_buf, size_t err_cap) {
    int vrc = anco_opt1_validate_abs_path(abs_path, 511U, err_buf, err_cap);
    if (vrc != 0) return vrc;

    const char *sl = strrchr(abs_path, '/');
    if (!sl || sl[1] == '\0') {
        set_errf(err_buf, err_cap, "Invalid file path");
        return -EINVAL;
    }
    const char *base = sl + 1;
    char dirp[512];
    if (sl == abs_path) {
        dirp[0] = '/';
        dirp[1] = '\0';
    } else {
        size_t dlen = (size_t)(sl - abs_path);
        if (dlen >= sizeof(dirp)) return -ENAMETOOLONG;
        memcpy(dirp, abs_path, dlen);
        dirp[dlen] = '\0';
    }

    int dfd = open_dir_nofollow_walk(dirp, 0, 0, err_buf, err_cap);
    if (dfd < 0) return dfd;

    int fd = openat(dfd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int e = (fd < 0) ? errno : 0;
    close(dfd);
    if (fd < 0) {
        if (e == ELOOP) {
            set_errf(err_buf, err_cap, "Symlink file rejected: %s", abs_path);
            return -ELOOP;
        }
        set_errf(err_buf, err_cap, "Cannot open file %s: errno=%d", abs_path, e);
        return -e;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        set_errf(err_buf, err_cap, "Target is not a regular file: %s", abs_path);
        return -ELOOP;
    }
    return fd;
}

static void json_escape_str(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0U) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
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
            dst[oi++] = esc[0];
            dst[oi++] = esc[1];
        } else if (c >= 0x20U && c != 0x7FU) {
            if (oi + 1U >= cap) break;
            dst[oi++] = (char)c;
        }
    }
    dst[oi] = '\0';
}

/* ==================== Best-Effort Freezer UDS Thaw ==================== */

static void best_effort_freezer_thaw(const char *freezer_sock, const char *reason,
                                     uint32_t lease_ms, int *out_thawed,
                                     int *out_lease_acquired) {
    if (out_thawed) *out_thawed = 0;
    if (out_lease_acquired) *out_lease_acquired = 0;
    if (!freezer_sock || !freezer_sock[0]) return;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(freezer_sock) >= sizeof(addr.sun_path)) return;
    if (anco_opt1_validate_abs_path(freezer_sock, sizeof(addr.sun_path) - 1U, NULL, 0U) != 0) {
        return;
    }

    const char *sl = strrchr(freezer_sock, '/');
    if (!sl || sl[1] == '\0') return;
    char fdir[256];
    size_t fdlen = (size_t)(sl - freezer_sock);
    if (fdlen == 0U || fdlen >= sizeof(fdir)) return;
    memcpy(fdir, freezer_sock, fdlen);
    fdir[fdlen] = '\0';

    int dfd = open_dir_nofollow_walk(fdir, 0, 0, NULL, 0U);
    if (dfd < 0) return;
    struct stat st;
    int st_rc = fstatat(dfd, sl + 1, &st, AT_SYMLINK_NOFOLLOW);
    close(dfd);
    if (st_rc != 0 || !S_ISSOCK(st.st_mode)) return;

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return;

    struct timeval tv;
    tv.tv_sec = 1;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", freezer_sock);
    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        close(fd);
        return;
    }

    char cmd[128];
    int n = snprintf(cmd, sizeof(cmd), "THAW reason=%s lease_ms=%u\n",
                     reason ? reason : "apk_ctl", lease_ms);
    int thawed = 0;
    int lease_ok = 0;
    if (n > 0 && (size_t)n < sizeof(cmd)) {
        size_t off = 0U;
        while (off < (size_t)n) {
            ssize_t w = send(fd, cmd + off, (size_t)n - off, MSG_NOSIGNAL);
            if (w > 0) off += (size_t)w;
            else if (w < 0 && errno == EINTR) continue;
            else break;
        }
        if (off == (size_t)n) {
            char ack[256];
            ssize_t r = recv(fd, ack, sizeof(ack) - 1U, 0);
            if (r > 0) {
                ack[r] = '\0';
                if (anco_is_valid_json_object_bounded(ack,(size_t)r)) {
                    int ok = 0, primary = 0, alias = 0;
                    int a = anco_field_bool(ack,(size_t)r,"lease_acquired",&primary);
                    int b = anco_field_bool(ack,(size_t)r,"freezerLeaseAcquired",&alias);
                    thawed = anco_field_bool(ack,(size_t)r,"ok",&ok) == 1 && ok;
                    lease_ok = thawed && a >= 0 && b >= 0 && (!a || !b || primary == alias) && (primary || alias);
                } else if (!strcmp(ack,"OK THAWED\n") || !strcmp(ack,"OK\n") || !strcmp(ack,"OK")) {
                    thawed = 1;
                }
            }
        }
    }
    close(fd);
    if (out_thawed) *out_thawed = thawed;
    if (out_lease_acquired) *out_lease_acquired = lease_ok;
}

/* ==================== Native isulad AF_UNIX HTTP/1.1 Client ==================== */

static int decode_chunked_body(const char *src, size_t slen, char **out_body, size_t *out_len) {
    char *dst = (char *)malloc(slen + 1U);
    if (!dst) return -ENOMEM;
    size_t pos = 0U, di = 0U;
    int saw_zero_chunk = 0;
    while (pos < slen) {
        size_t line_start = pos;
        while (pos < slen && src[pos] != '\n') pos++;
        if (pos >= slen || pos == line_start || src[pos - 1U] != '\r') {
            free(dst);
            return -EBADMSG;
        }
        size_t line_end = pos - 1U;
        pos++; /* skip '\n' */

        char hbuf[32];
        size_t hlen = line_end - line_start;
        if (hlen == 0U || hlen >= sizeof(hbuf)) {
            free(dst);
            return -EBADMSG;
        }
        memcpy(hbuf, src + line_start, hlen);
        hbuf[hlen] = '\0';
        char *semi = strchr(hbuf, ';');
        if (semi) *semi = '\0';
        size_t dlen = strlen(hbuf);
        while (dlen > 0U && (hbuf[dlen - 1U] == ' ' || hbuf[dlen - 1U] == '\t')) {
            hbuf[--dlen] = '\0';
        }
        if (dlen == 0U) {
            free(dst);
            return -EBADMSG;
        }
        for (size_t k = 0U; k < dlen; ++k) {
            if (!isxdigit((unsigned char)hbuf[k])) {
                free(dst);
                return -EBADMSG;
            }
        }
        errno = 0;
        char *endp = NULL;
        unsigned long csz = strtoul(hbuf, &endp, 16);
        if (errno == ERANGE || endp != hbuf + dlen || csz > OPT1_MAX_HTTP_RESP) {
            free(dst);
            return -EBADMSG;
        }
        if (csz == 0UL) {
            /* Require terminating CRLF (or optional trailer headers ending in CRLFCRLF) */
            if (pos + 2U <= slen && src[pos] == '\r' && src[pos + 1U] == '\n') {
                saw_zero_chunk = 1;
                break;
            }
            const char *tend = strstr(src + pos, "\r\n\r\n");
            if (tend != NULL && (size_t)(tend - src) + 4U <= slen) {
                saw_zero_chunk = 1;
                break;
            }
            free(dst);
            return -EBADMSG;
        }
        if ((size_t)csz > slen - pos || pos + (size_t)csz + 2U > slen ||
            di > OPT1_MAX_HTTP_RESP - (size_t)csz) {
            free(dst);
            return -EBADMSG;
        }
        if (src[pos + (size_t)csz] != '\r' || src[pos + (size_t)csz + 1U] != '\n') {
            free(dst);
            return -EBADMSG;
        }
        memcpy(dst + di, src + pos, (size_t)csz);
        di += (size_t)csz;
        pos += (size_t)csz + 2U;
    }
    if (!saw_zero_chunk) {
        free(dst);
        return -EBADMSG;
    }
    dst[di] = '\0';
    *out_body = dst;
    *out_len = di;
    return 0;
}

static int ci_header_match(const char *line, size_t llen, const char *prefix) {
    size_t plen = strlen(prefix);
    if (llen < plen) return 0;
    for (size_t i = 0U; i < plen; ++i) {
        if (tolower((unsigned char)line[i]) != tolower((unsigned char)prefix[i])) return 0;
    }
    return 1;
}

static int isulad_http_post(const char *sock_path, const char *uri,
                            const char *json_body, uint32_t timeout_sec,
                            int *out_http_status, char **out_body, size_t *out_body_len,
                            char *err_buf, size_t err_cap) {
    if (!sock_path || !uri || !json_body || !out_http_status || !out_body || !out_body_len) {
        return -EINVAL;
    }
    *out_http_status = 0;
    *out_body = NULL;
    *out_body_len = 0U;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        set_errf(err_buf, err_cap, "isulad socket path too long");
        return -ENAMETOOLONG;
    }

    int vrc = anco_opt1_validate_abs_path(sock_path, sizeof(addr.sun_path) - 1U, err_buf, err_cap);
    if (vrc != 0) return vrc;

    /* Verify parent directories have no symlink escape and leaf is a socket */
    const char *sl = strrchr(sock_path, '/');
    if (!sl || sl[1] == '\0') return -EINVAL;
    char sdir[256];
    size_t sdlen = (size_t)(sl - sock_path);
    if (sdlen == 0U || sdlen >= sizeof(sdir)) return -ENAMETOOLONG;
    memcpy(sdir, sock_path, sdlen);
    sdir[sdlen] = '\0';
    int sdf = open_dir_nofollow_walk(sdir, 0, 0, err_buf, err_cap);
    if (sdf < 0) {
        if (sdf == -ENOENT) {
            set_errf(err_buf, err_cap, "isulad socket dir absent (container stopped)");
            return -ENOTCONN;
        }
        return sdf;
    }
    struct stat sst;
    int st_rc = fstatat(sdf, sl + 1, &sst, AT_SYMLINK_NOFOLLOW);
    int st_err = (st_rc != 0) ? errno : 0;
    close(sdf);
    if (st_rc != 0) {
        set_errf(err_buf, err_cap, "isulad.sock unavailable (errno=%d)", st_err);
        return (st_err == ENOENT) ? -ENOTCONN : -st_err;
    }
    if (!S_ISSOCK(sst.st_mode)) {
        set_errf(err_buf, err_cap, "isulad.sock target is not a UNIX socket (symlink/file rejected)");
        return -ELOOP;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_sec ? timeout_sec : 30U);
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        int e = errno;
        close(fd);
        set_errf(err_buf, err_cap, "Cannot connect to native isulad.sock (errno=%d)", e);
        return (e == ECONNREFUSED || e == ENOENT) ? -ENOTCONN : -e;
    }

    size_t blen = strlen(json_body);
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
                        "POST %s HTTP/1.1\r\n"
                        "Host: localhost\r\n"
                        "Accept: */*\r\n"
                        "Content-Type: application/json\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n",
                        uri, blen);
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) {
        close(fd);
        return -ENOSPC;
    }

    size_t off = 0U;
    while (off < (size_t)hlen) {
        ssize_t w = send(fd, hdr + off, (size_t)hlen - off, MSG_NOSIGNAL);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else {
            int e = (w < 0) ? -errno : -EIO;
            close(fd);
            set_errf(err_buf, err_cap, "Failed sending HTTP header to isulad (rc=%d)", e);
            return e;
        }
    }
    off = 0U;
    while (off < blen) {
        ssize_t w = send(fd, json_body + off, blen - off, MSG_NOSIGNAL);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else {
            int e = (w < 0) ? -errno : -EIO;
            close(fd);
            set_errf(err_buf, err_cap, "Failed sending HTTP body to isulad (rc=%d)", e);
            return e;
        }
    }

    size_t cap = 4096U;
    size_t got = 0U;
    char *raw = (char *)malloc(cap);
    if (!raw) {
        close(fd);
        return -ENOMEM;
    }

    int have_hdr_end = 0;
    size_t hdr_end_pos = 0U;
    int has_content_len = 0;
    size_t content_len = 0U;
    int is_chunked = 0;

    for (;;) {
        if (got + 1U >= cap) {
            if (cap >= OPT1_MAX_HTTP_RESP) {
                free(raw);
                close(fd);
                set_errf(err_buf, err_cap, "isulad HTTP response exceeds safety limit");
                return -EFBIG;
            }
            size_t ncap = cap * 2U;
            if (ncap > OPT1_MAX_HTTP_RESP) ncap = OPT1_MAX_HTTP_RESP;
            char *nraw = (char *)realloc(raw, ncap);
            if (!nraw) {
                free(raw);
                close(fd);
                return -ENOMEM;
            }
            raw = nraw;
            cap = ncap;
        }
        ssize_t r = recv(fd, raw + got, cap - 1U - got, 0);
        if (r < 0) {
            if (errno == EINTR) {
                if (opt1_is_cancelled()) {
                    free(raw);
                    close(fd);
                    set_errf(err_buf, err_cap, "INSTALL_CANCELLED: APK operation cancelled while awaiting isulad");
                    return -ECANCELED;
                }
                continue;
            }
            int e = errno;
            free(raw);
            close(fd);
            set_errf(err_buf, err_cap, "isulad HTTP recv failed or timed out (errno=%d)", e);
            return (e == EAGAIN || e == EWOULDBLOCK) ? -ETIMEDOUT : -e;
        }
        if (r == 0) break;
        got += (size_t)r;
        raw[got] = '\0';

        if (!have_hdr_end) {
            char *sep = strstr(raw, "\r\n\r\n");
            if (sep) {
                have_hdr_end = 1;
                hdr_end_pos = (size_t)(sep - raw) + 4U;
                const char *lp = raw;
                while (lp < sep) {
                    const char *eol = strstr(lp, "\r\n");
                    if (!eol || eol > sep) eol = sep;
                    size_t ll = (size_t)(eol - lp);
                    if (ci_header_match(lp, ll, "Content-Length:")) {
                        const char *vp = lp + 15U;
                        const char *ve = eol;
                        while (vp < ve && (*vp == ' ' || *vp == '\t')) vp++;
                        while (ve > vp && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
                        size_t vlen = (size_t)(ve - vp);
                        if (vlen == 0U || vlen >= 24U) {
                            free(raw);
                            close(fd);
                            set_errf(err_buf, err_cap, "Malformed Content-Length header from isulad");
                            return -EBADMSG;
                        }
                        char clbuf[24];
                        for (size_t k = 0U; k < vlen; ++k) {
                            if (!isdigit((unsigned char)vp[k])) {
                                free(raw);
                                close(fd);
                                set_errf(err_buf, err_cap, "Non-numeric Content-Length header from isulad");
                                return -EBADMSG;
                            }
                            clbuf[k] = vp[k];
                        }
                        clbuf[vlen] = '\0';
                        errno = 0;
                        char *ep = NULL;
                        unsigned long cl = strtoul(clbuf, &ep, 10);
                        if (errno == ERANGE || cl > OPT1_MAX_HTTP_RESP) {
                            free(raw);
                            close(fd);
                            set_errf(err_buf, err_cap, "isulad Content-Length exceeds safety limit");
                            return -EFBIG;
                        }
                        if (has_content_len && content_len != (size_t)cl) {
                            free(raw);
                            close(fd);
                            set_errf(err_buf, err_cap, "Conflicting Content-Length headers from isulad");
                            return -EBADMSG;
                        }
                        has_content_len = 1;
                        content_len = (size_t)cl;
                    } else if (ci_header_match(lp, ll, "Transfer-Encoding:")) {
                        char tbuf[64];
                        size_t tl = (ll - 18U < sizeof(tbuf) - 1U) ? (ll - 18U) : (sizeof(tbuf) - 1U);
                        memcpy(tbuf, lp + 18U, tl);
                        tbuf[tl] = '\0';
                        for (size_t k = 0U; k < tl; ++k) tbuf[k] = (char)tolower((unsigned char)tbuf[k]);
                        if (strstr(tbuf, "chunked") != NULL) is_chunked = 1;
                    }
                    if (eol >= sep) break;
                    lp = eol + 2U;
                }
                if (has_content_len && is_chunked) {
                    free(raw);
                    close(fd);
                    set_errf(err_buf, err_cap, "Conflicting Content-Length and Transfer-Encoding from isulad");
                    return -EBADMSG;
                }
                if (has_content_len && content_len > OPT1_MAX_HTTP_RESP - hdr_end_pos) {
                    free(raw);
                    close(fd);
                    set_errf(err_buf, err_cap, "isulad HTTP response exceeds total buffer cap");
                    return -EFBIG;
                }
            }
        }
        if (have_hdr_end && has_content_len && got >= hdr_end_pos + content_len) {
            break;
        }
    }
    close(fd);

    if (!have_hdr_end || got < 12U || strncmp(raw, "HTTP/1.", 7U) != 0) {
        free(raw);
        set_errf(err_buf, err_cap, "Malformed HTTP response from isulad");
        return -EBADMSG;
    }
    const char *first_eol = strstr(raw, "\r\n");
    if (!first_eol || (size_t)(first_eol - raw) > hdr_end_pos) {
        free(raw);
        set_errf(err_buf, err_cap, "Malformed HTTP status line from isulad");
        return -EBADMSG;
    }
    const char *sp = (const char *)memchr(raw, ' ', (size_t)(first_eol - raw));
    if (!sp) {
        free(raw);
        set_errf(err_buf, err_cap, "Missing HTTP status code from isulad");
        return -EBADMSG;
    }
    while (sp < first_eol && *sp == ' ') sp++;
    if (first_eol - sp < 3 ||
        !isdigit((unsigned char)sp[0]) || !isdigit((unsigned char)sp[1]) || !isdigit((unsigned char)sp[2]) ||
        (sp + 3 < first_eol && sp[3] != ' ')) {
        free(raw);
        set_errf(err_buf, err_cap, "Invalid HTTP status code from isulad");
        return -EBADMSG;
    }
    int code = (sp[0] - '0') * 100 + (sp[1] - '0') * 10 + (sp[2] - '0');
    if (code < 100 || code > 599) {
        free(raw);
        set_errf(err_buf, err_cap, "Out-of-range HTTP status code from isulad");
        return -EBADMSG;
    }
    *out_http_status = code;

    const char *bptr = raw + hdr_end_pos;
    size_t bl = got - hdr_end_pos;
    if (has_content_len) {
        if (bl < content_len) {
            free(raw);
            set_errf(err_buf, err_cap, "Truncated HTTP body from isulad (%zu < %zu)", bl, content_len);
            return -EBADMSG;
        }
        bl = content_len;
    }

    if (is_chunked) {
        int drc = decode_chunked_body(bptr, bl, out_body, out_body_len);
        free(raw);
        if (drc != 0) {
            set_errf(err_buf, err_cap, "Malformed chunked HTTP body from isulad");
        }
        return drc;
    }

    char *body = (char *)malloc(bl + 1U);
    if (!body) {
        free(raw);
        return -ENOMEM;
    }
    if (bl > 0U) memcpy(body, bptr, bl);
    body[bl] = '\0';
    free(raw);
    *out_body = body;
    *out_body_len = bl;
    return 0;
}

/* ==================== Minimal Bounded JSON Parsers ==================== */

static void jskip_ws(const char *s, size_t len, size_t *pos) {
    while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t' || s[*pos] == '\r' || s[*pos] == '\n')) {
        (*pos)++;
    }
}

static int jparse_str_skip(const char *s, size_t len, size_t *pos) {
    if (*pos >= len || s[*pos] != '"') return 0;
    (*pos)++;
    while (*pos < len) {
        char c = s[(*pos)++];
        if (c == '\\') {
            if (*pos >= len) return 0;
            char e = s[(*pos)++];
            if (e == 'u') {
                if (*pos + 4U > len) return 0;
                for (size_t k = 0U; k < 4U; ++k) {
                    if (!isxdigit((unsigned char)s[(*pos)++])) return 0;
                }
            } else if (!(e == '"' || e == '\\' || e == '/' || e == 'b' ||
                         e == 'f' || e == 'n' || e == 'r' || e == 't')) {
                return 0;
            }
        } else if (c == '"') {
            return 1;
        } else if ((unsigned char)c < 0x20U) {
            return 0;
        }
    }
    return 0;
}

static int jdecode_str(const char *s, size_t len, size_t start,
                       char *out, size_t cap, int *out_truncated) {
    if (out_truncated) *out_truncated = 0;
    if (!out || cap == 0U || start >= len || s[start] != '"') return -EINVAL;
    size_t p = start + 1U;
    size_t oi = 0U;
    while (p < len && s[p] != '"') {
        char c = s[p++];
        if (c == '\\') {
            if (p >= len) return -EBADMSG;
            char e = s[p++];
            if (e == 'n') c = '\n';
            else if (e == 'r') c = '\r';
            else if (e == 't') c = '\t';
            else if (e == 'b') c = '\b';
            else if (e == 'f') c = '\f';
            else if (e == '"' || e == '\\' || e == '/') c = e;
            else if (e == 'u') {
                if (p + 4U > len) return -EBADMSG;
                unsigned cp = 0U;
                for (size_t k = 0U; k < 4U; ++k) {
                    unsigned char h = (unsigned char)s[p++];
                    unsigned d;
                    if (h >= '0' && h <= '9') d = (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') d = (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') d = (unsigned)(h - 'A' + 10);
                    else return -EBADMSG;
                    cp = (cp << 4) | d;
                }
                c = (cp >= 0x20U && cp <= 0x7EU) ? (char)cp : '?';
            } else {
                return -EBADMSG;
            }
        }
        if (oi + 1U < cap) {
            out[oi++] = c;
        } else if (out_truncated) {
            *out_truncated = 1;
        }
    }
    out[oi] = '\0';
    return (p < len && s[p] == '"') ? 0 : -EBADMSG;
}

static int jskip_val(const char *s, size_t len, size_t *pos, unsigned depth) {
    if (depth > 8U) return 0;
    jskip_ws(s, len, pos);
    if (*pos >= len) return 0;
    char c = s[*pos];
    if (c == '"') return jparse_str_skip(s, len, pos);
    if (c == '{') {
        (*pos)++;
        jskip_ws(s, len, pos);
        if (*pos < len && s[*pos] == '}') { (*pos)++; return 1; }
        while (*pos < len) {
            jskip_ws(s, len, pos);
            if (!jparse_str_skip(s, len, pos)) return 0;
            jskip_ws(s, len, pos);
            if (*pos >= len || s[*pos] != ':') return 0;
            (*pos)++;
            if (!jskip_val(s, len, pos, depth + 1U)) return 0;
            jskip_ws(s, len, pos);
            if (*pos < len && s[*pos] == '}') { (*pos)++; return 1; }
            if (*pos >= len || s[*pos] != ',') return 0;
            (*pos)++;
        }
        return 0;
    }
    if (c == '[') {
        (*pos)++;
        jskip_ws(s, len, pos);
        if (*pos < len && s[*pos] == ']') { (*pos)++; return 1; }
        while (*pos < len) {
            if (!jskip_val(s, len, pos, depth + 1U)) return 0;
            jskip_ws(s, len, pos);
            if (*pos < len && s[*pos] == ']') { (*pos)++; return 1; }
            if (*pos >= len || s[*pos] != ',') return 0;
            (*pos)++;
        }
        return 0;
    }
    if (c == 't' && *pos + 4U <= len && memcmp(s + *pos, "true", 4U) == 0) { *pos += 4U; return 1; }
    if (c == 'f' && *pos + 5U <= len && memcmp(s + *pos, "false", 5U) == 0) { *pos += 5U; return 1; }
    if (c == 'n' && *pos + 4U <= len && memcmp(s + *pos, "null", 4U) == 0) { *pos += 4U; return 1; }
    if (c == '-' || isdigit((unsigned char)c)) {
        if (s[*pos] == '-') (*pos)++;
        if (*pos >= len || !isdigit((unsigned char)s[*pos])) return 0;
        while (*pos < len && isdigit((unsigned char)s[*pos])) (*pos)++;
        if (*pos < len && s[*pos] == '.') {
            (*pos)++;
            while (*pos < len && isdigit((unsigned char)s[*pos])) (*pos)++;
        }
        if (*pos < len && (s[*pos] == 'e' || s[*pos] == 'E')) {
            (*pos)++;
            if (*pos < len && (s[*pos] == '+' || s[*pos] == '-')) (*pos)++;
            while (*pos < len && isdigit((unsigned char)s[*pos])) (*pos)++;
        }
        return 1;
    }
    return 0;
}

static int is_valid_json_object_exact(const char *s, size_t len) {
    if (!s || len < 2U) return 0;
    size_t pos = 0U;
    jskip_ws(s, len, &pos);
    if (pos >= len || s[pos] != '{') return 0;
    if (!jskip_val(s, len, &pos, 0U)) return 0;
    jskip_ws(s, len, &pos);
    return (pos == len) ? 1 : 0;
}

static int jget_top_str(const char *s, size_t len, const char *key,
                        char *out, size_t cap, int *out_truncated) {
    if (out_truncated) *out_truncated = 0;
    if (!s || !key || !out || cap == 0U) return 0;
    out[0] = '\0';
    size_t pos = 0U;
    jskip_ws(s, len, &pos);
    if (pos >= len || s[pos] != '{') return 0;
    pos++;
    jskip_ws(s, len, &pos);
    if (pos < len && s[pos] == '}') return 0;
    while (pos < len) {
        jskip_ws(s, len, &pos);
        size_t ks = pos;
        if (!jparse_str_skip(s, len, &pos)) return 0;
        char kbuf[64] = "";
        int ktrunc = 0;
        (void)jdecode_str(s, len, ks, kbuf, sizeof(kbuf), &ktrunc);
        jskip_ws(s, len, &pos);
        if (pos >= len || s[pos] != ':') return 0;
        pos++;
        jskip_ws(s, len, &pos);
        size_t vs = pos;
        if (!jskip_val(s, len, &pos, 1U)) return 0;
        if (!ktrunc && strcmp(kbuf, key) == 0 && vs < len && s[vs] == '"') {
            return (jdecode_str(s, len, vs, out, cap, out_truncated) == 0) ? 1 : 0;
        }
        jskip_ws(s, len, &pos);
        if (pos >= len || s[pos] == '}') return 0;
        if (s[pos] != ',') return 0;
        pos++;
    }
    return 0;
}

static int jget_top_int(const char *s, size_t len, const char *key, long *out_val) {
    if (!s || !key || !out_val) return 0;
    size_t pos = 0U;
    jskip_ws(s, len, &pos);
    if (pos >= len || s[pos] != '{') return 0;
    pos++;
    jskip_ws(s, len, &pos);
    if (pos < len && s[pos] == '}') return 0;
    while (pos < len) {
        jskip_ws(s, len, &pos);
        size_t ks = pos;
        if (!jparse_str_skip(s, len, &pos)) return 0;
        char kbuf[64] = "";
        int ktrunc = 0;
        (void)jdecode_str(s, len, ks, kbuf, sizeof(kbuf), &ktrunc);
        jskip_ws(s, len, &pos);
        if (pos >= len || s[pos] != ':') return 0;
        pos++;
        jskip_ws(s, len, &pos);
        size_t vs = pos;
        if (!jskip_val(s, len, &pos, 1U)) return 0;
        if (!ktrunc && strcmp(kbuf, key) == 0 && vs < len && (s[vs] == '-' || isdigit((unsigned char)s[vs]))) {
            size_t vl = pos - vs;
            if (vl > 0U && vl < 32U) {
                char nbuf[32];
                memcpy(nbuf, s + vs, vl);
                nbuf[vl] = '\0';
                errno = 0;
                char *ep = NULL;
                long v = strtol(nbuf, &ep, 10);
                if (errno != ERANGE && ep != nbuf && *ep == '\0') {
                    *out_val = v;
                    return 1;
                }
            }
        }
        jskip_ws(s, len, &pos);
        if (pos >= len || s[pos] == '}') return 0;
        if (s[pos] != ',') return 0;
        pos++;
    }
    return 0;
}

/* Locate running Option 1 container (default "rgm_hmos") via POST /ContainerService/List. */
static int isulad_resolve_running_container(const char *sock_path,
                                            const char *want_name,
                                            uint32_t list_timeout_sec,
                                            char *out_cid, size_t out_cid_cap,
                                            char *err_buf, size_t err_cap) {
    if (!want_name || !want_name[0]) want_name = ANCO_OPT1_DEFAULT_CONTAINER_NAME;
    if (anco_opt1_validate_container_id(want_name) != 0) {
        set_errf(err_buf, err_cap, "Invalid container name: %s", want_name);
        return -EINVAL;
    }

    uint32_t lto = (list_timeout_sec > 0U && list_timeout_sec < 10U) ? list_timeout_sec : 10U;
    int http_st = 0;
    char *body = NULL;
    size_t blen = 0U;
    int rc = isulad_http_post(sock_path, "/ContainerService/List", "{\"all\":false}",
                              lto, &http_st, &body, &blen, err_buf, err_cap);
    if (rc != 0) {
        if (rc == -ENOTCONN || rc == -ENOENT || rc == -ECONNREFUSED) {
            set_errf(err_buf, err_cap,
                     "CONTAINER_NOT_RUNNING: 安卓方案容器 '%s' 未启动，请先开启容器后再安装 APK",
                     want_name);
            return -ENODEV;
        }
        return rc;
    }
    if (http_st != 200) {
        free(body);
        set_errf(err_buf, err_cap, "isulad /ContainerService/List HTTP %d", http_st);
        return -EIO;
    }
    if (!is_valid_json_object_exact(body, blen)) {
        free(body);
        set_errf(err_buf, err_cap, "Malformed JSON from isulad List");
        return -EBADMSG;
    }

    long cc = 0;
    if (jget_top_int(body, blen, "cc", &cc) && cc != 0) {
        char emsg[128] = "";
        (void)jget_top_str(body, blen, "errmsg", emsg, sizeof(emsg), NULL);
        free(body);
        set_errf(err_buf, err_cap, "isulad List error cc=%ld: %s", cc, emsg);
        return -EIO;
    }

    /* Walk top-level JSON to locate "containers": [ { ... }, ... ] */
    size_t pos = 0U;
    jskip_ws(body, blen, &pos);
    pos++; /* validated '{' above */
    int found = 0;
    while (pos < blen) {
        jskip_ws(body, blen, &pos);
        if (pos < blen && body[pos] == '}') break;
        size_t ks = pos;
        if (!jparse_str_skip(body, blen, &pos)) break;
        char kbuf[64] = "";
        int ktrunc = 0;
        (void)jdecode_str(body, blen, ks, kbuf, sizeof(kbuf), &ktrunc);
        jskip_ws(body, blen, &pos);
        if (pos >= blen || body[pos] != ':') break;
        pos++;
        jskip_ws(body, blen, &pos);
        size_t vs = pos;
        if (!jskip_val(body, blen, &pos, 1U)) break;

        if (!ktrunc && strcmp(kbuf, "containers") == 0 && vs < blen && body[vs] == '[') {
            size_t ap = vs + 1U;
            size_t aend = pos;
            while (ap < aend) {
                jskip_ws(body, aend, &ap);
                if (ap < aend && body[ap] == ']') break;
                size_t os = ap;
                if (!jskip_val(body, aend, &ap, 2U)) break;
                size_t olen = ap - os;
                if (os < aend && body[os] == '{' && olen >= 2U) {
                    char cid[128] = "";
                    char cname[128] = "";
                    int cid_trunc = 0, cname_trunc = 0;
                    long status = -1;
                    long pid = 0;
                    (void)jget_top_str(body + os, olen, "id", cid, sizeof(cid), &cid_trunc);
                    (void)jget_top_str(body + os, olen, "name", cname, sizeof(cname), &cname_trunc);
                    (void)jget_top_int(body + os, olen, "status", &status);
                    (void)jget_top_int(body + os, olen, "pid", &pid);

                    if (!cid_trunc && !cname_trunc) {
                        int name_match = (strcmp(cname, want_name) == 0 || strcmp(cid, want_name) == 0);
                        /* Require verified running status (isulad CONTAINER_STATUS_RUNNING == 3) and pid > 0 */
                        if (name_match && status == ANCO_OPT1_ISULA_STATUS_RUNNING && pid > 0) {
                            const char *use_id = cid[0] ? cid : cname;
                            if (anco_opt1_validate_container_id(use_id) == 0 &&
                                strlen(use_id) < out_cid_cap) {
                                snprintf(out_cid, out_cid_cap, "%s", use_id);
                                found = 1;
                                break;
                            }
                        }
                    }
                }
                jskip_ws(body, aend, &ap);
                if (ap < aend && body[ap] == ',') ap++;
            }
            if (found) break;
        }
        jskip_ws(body, blen, &pos);
        if (pos < blen && body[pos] == ',') pos++;
    }
    free(body);

    if (!found) {
        set_errf(err_buf, err_cap,
                 "CONTAINER_NOT_RUNNING: 安卓方案容器 '%s' 未启动，请先开启容器后再安装 APK",
                 want_name);
        return -ENODEV;
    }
    return 0;
}

static int isulad_exec_argv(const char *sock_path, const char *cid,
                            const char *const argv[], uint32_t timeout_sec,
                            int *out_http_status, int *out_cc, int *out_exit_code,
                            char *err_buf, size_t err_cap) {
    char req[4096];
    char ecid[160];
    json_escape_str(cid, ecid, sizeof(ecid));

    int n = snprintf(req, sizeof(req),
                     "{\"container_id\":\"%s\",\"tty\":false,"
                     "\"attach_stdin\":false,\"attach_stdout\":false,\"attach_stderr\":false,"
                     "\"argv\":[",
                     ecid);
    if (n <= 0 || (size_t)n >= sizeof(req)) return -ENOSPC;
    size_t pos = (size_t)n;

    for (size_t i = 0U; argv[i] != NULL; ++i) {
        char earg[640];
        json_escape_str(argv[i], earg, sizeof(earg));
        int an = snprintf(req + pos, sizeof(req) - pos, "%s\"%s\"", (i > 0U) ? "," : "", earg);
        if (an <= 0 || pos + (size_t)an >= sizeof(req)) return -ENOSPC;
        pos += (size_t)an;
    }

    uint32_t to_s = timeout_sec ? timeout_sec : 90U;
    int tn = snprintf(req + pos, sizeof(req) - pos,
                      "],\"env\":[\"PATH=/system/bin:/vendor/bin\"],\"timeout\":%u}",
                      to_s);
    if (tn <= 0 || pos + (size_t)tn >= sizeof(req)) return -ENOSPC;

    int http_st = 0;
    char *body = NULL;
    size_t blen = 0U;
    int rc = isulad_http_post(sock_path, "/ContainerService/Exec", req,
                              to_s + 2U, &http_st, &body, &blen, err_buf, err_cap);
    if (out_http_status) *out_http_status = http_st;
    if (rc != 0) return rc;

    if (http_st != 200) {
        free(body);
        set_errf(err_buf, err_cap, "isulad /ContainerService/Exec HTTP %d", http_st);
        return -EIO;
    }
    if (!is_valid_json_object_exact(body, blen)) {
        free(body);
        set_errf(err_buf, err_cap, "Malformed JSON response from isulad Exec");
        return -EBADMSG;
    }

    /* Native Huawei isulad serializes container_exec_response with OPT_GEN_SIMPLIFY (0x4,
     * OPT_GEN_KEY_VALUE == 0), omitting both "cc" and "exit_code" when equal to 0 so a
     * clean successful Exec returns HTTP 200 with body "{}" (verified on libisula_libutils.so
     * gen_container_exec_response). Treat omitted cc/exit_code as 0 ONLY on a syntactically
     * validated JSON object with empty errmsg; reject any non-empty errmsg or non-zero cc. */
    long cc = 0;
    long exit_code = 0;
    char errmsg[192] = "";
    int has_cc = jget_top_int(body, blen, "cc", &cc);
    int has_ec = jget_top_int(body, blen, "exit_code", &exit_code);
    (void)jget_top_str(body, blen, "errmsg", errmsg, sizeof(errmsg), NULL);
    free(body);

    if (!has_cc) cc = 0;
    if (cc != 0) {
        if (out_cc) *out_cc = (int)cc;
        if (out_exit_code) *out_exit_code = has_ec ? (int)exit_code : -1;
        set_errf(err_buf, err_cap, "isulad Exec failed cc=%ld: %s",
                 cc, errmsg[0] ? errmsg : "daemon error");
        return -EIO;
    }
    if (!has_ec) {
        if (errmsg[0] != '\0') {
            if (out_cc) *out_cc = 0;
            if (out_exit_code) *out_exit_code = -1;
            set_errf(err_buf, err_cap, "isulad Exec reported error without exit_code: %s", errmsg);
            return -EIO;
        }
        exit_code = 0;
    }
    if (out_cc) *out_cc = (int)cc;
    if (out_exit_code) *out_exit_code = (int)exit_code;
    return 0;
}

/* ==================== Staging, ZIP Validation & Atomic Helpers ==================== */

static int create_empty_reg_0644_excl(int dfd, const char *name) {
    pthread_mutex_lock(&g_opt1_umask_mtx);
    mode_t prev_um = umask(0022);
    int fd = openat(dfd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    int err = (fd < 0) ? errno : 0;
    (void)umask(prev_um);
    pthread_mutex_unlock(&g_opt1_umask_mtx);
    if (fd < 0) return -err;
    close(fd);
    return 0;
}

static int read_reg_at_bounded(int dfd, const char *name, char *out, size_t cap, size_t *out_len) {
    if (!out || cap < 2U) return -EINVAL;
    out[0] = '\0';
    if (out_len) *out_len = 0U;
    int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -ELOOP;
    }
    size_t got = 0U;
    while (got < cap - 1U) {
        ssize_t r = read(fd, out + got, cap - 1U - got);
        if (r > 0) got += (size_t)r;
        else if (r == 0) break;
        else if (errno == EINTR) continue;
        else {
            int e = -errno;
            close(fd);
            out[0] = '\0';
            return e;
        }
    }
    close(fd);
    out[got] = '\0';
    if (out_len) *out_len = got;
    return 0;
}

static int verify_staged_apk_eocd(int fd, uint64_t total_bytes) {
    if (total_bytes < ANCO_OPT1_MIN_APK_BYTES || total_bytes > ANCO_OPT1_MAX_APK_BYTES) {
        return -EINVAL;
    }
    size_t scan_len = (total_bytes < (uint64_t)OPT1_EOCD_SCAN_MAX)
                          ? (size_t)total_bytes
                          : (size_t)OPT1_EOCD_SCAN_MAX;
    uint64_t start_off = total_bytes - (uint64_t)scan_len;
    uint8_t *tail = (uint8_t *)malloc(scan_len);
    if (!tail) return -ENOMEM;

    size_t got = 0U;
    while (got < scan_len) {
        ssize_t r = pread(fd, tail + got, scan_len - got, (off_t)(start_off + (uint64_t)got));
        if (r > 0) got += (size_t)r;
        else if (r < 0 && errno == EINTR) continue;
        else break;
    }
    int found = 0;
    if (got == scan_len && got >= 22U) {
        for (size_t i = got - 22U; ; --i) {
            if (tail[i] == 0x50U && tail[i + 1U] == 0x4BU &&
                tail[i + 2U] == 0x05U && tail[i + 3U] == 0x06U) {
                uint16_t clen = (uint16_t)tail[i + 20U] | ((uint16_t)tail[i + 21U] << 8);
                if (i + 22U + (size_t)clen == got) {
                    uint32_t cd_sz = (uint32_t)tail[i + 12U] |
                                     ((uint32_t)tail[i + 13U] << 8) |
                                     ((uint32_t)tail[i + 14U] << 16) |
                                     ((uint32_t)tail[i + 15U] << 24);
                    uint32_t cd_off = (uint32_t)tail[i + 16U] |
                                      ((uint32_t)tail[i + 17U] << 8) |
                                      ((uint32_t)tail[i + 18U] << 16) |
                                      ((uint32_t)tail[i + 19U] << 24);
                    uint64_t eocd_off = start_off + (uint64_t)i;
                    if ((cd_sz == 0xFFFFFFFFU && cd_off == 0xFFFFFFFFU) ||
                        ((uint64_t)cd_off <= eocd_off && (uint64_t)cd_sz <= eocd_off - (uint64_t)cd_off)) {
                        found = 1;
                        break;
                    }
                }
            }
            if (i == 0U) break;
        }
    }
    free(tail);
    return found ? 0 : -EBADMSG;
}

static int stream_apk_to_stage_fd(int src_fd, int stage_dfd, const char *dst_name,
                                  uint64_t max_budget_bytes, uint64_t *out_bytes,
                                  int *out_clean_ok, int *out_clean_err,
                                  char *err_buf, size_t err_cap) {
    if (out_clean_ok) *out_clean_ok = 1;
    if (out_clean_err) *out_clean_err = 0;
    if (src_fd < 0 || stage_dfd < 0 || !dst_name || !dst_name[0]) return -EINVAL;

    pthread_mutex_lock(&g_opt1_umask_mtx);
    mode_t prev_um = umask(0022);
    int out_fd = openat(stage_dfd, dst_name, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    int oerr = (out_fd < 0) ? errno : 0;
    (void)umask(prev_um);
    pthread_mutex_unlock(&g_opt1_umask_mtx);
    if (out_fd < 0) {
        set_errf(err_buf, err_cap, "Cannot create staged APK file (errno=%d)", oerr);
        return -oerr;
    }

    uint8_t *buf = (uint8_t *)malloc(OPT1_IO_BUF_SIZE);
    if (!buf) {
        close(out_fd);
        if (unlinkat(stage_dfd, dst_name, 0) != 0 && errno != ENOENT) {
            if (out_clean_ok) *out_clean_ok = 0;
            if (out_clean_err) *out_clean_err = errno;
        }
        return -ENOMEM;
    }

    uint64_t total = 0ULL;
    uint8_t magic4[4] = {0, 0, 0, 0};
    size_t magic_got = 0U;
    int rc = 0;

    for (;;) {
        if (opt1_is_cancelled()) {
            rc = -ECANCELED;
            set_errf(err_buf, err_cap, "INSTALL_CANCELLED: APK staging cancelled mid-stream");
            break;
        }
        ssize_t r = read(src_fd, buf, OPT1_IO_BUF_SIZE);
        if (r < 0) {
            if (errno == EINTR) {
                if (opt1_is_cancelled()) {
                    rc = -ECANCELED;
                    set_errf(err_buf, err_cap, "INSTALL_CANCELLED: APK staging cancelled mid-stream");
                    break;
                }
                continue;
            }
            rc = -errno;
            set_errf(err_buf, err_cap, "Failed reading APK stream (errno=%d)", -rc);
            break;
        }
        if (r == 0) break;

        if (magic_got < 4U) {
            size_t take = 4U - magic_got;
            if ((size_t)r < take) take = (size_t)r;
            memcpy(magic4 + magic_got, buf, take);
            magic_got += take;
            if (magic_got == 4U &&
                !(magic4[0] == 0x50U && magic4[1] == 0x4BU &&
                  magic4[2] == 0x03U && magic4[3] == 0x04U)) {
                rc = -EBADMSG;
                set_errf(err_buf, err_cap, "APK stream missing ZIP PK\\x03\\x04 header");
                break;
            }
        }

        if (total + (uint64_t)r > ANCO_OPT1_MAX_APK_BYTES) {
            rc = -EFBIG;
            set_errf(err_buf, err_cap, "APK exceeds 4095 MiB (4,293,918,720 B) staging limit");
            break;
        }
        if (max_budget_bytes > 0ULL && total + (uint64_t)r > max_budget_bytes) {
            rc = -ENOSPC;
            set_errf(err_buf, err_cap,
                     "INSUFFICIENT_SPACE: APK stream exceeds available staging space budget (%llu B)",
                     (unsigned long long)max_budget_bytes);
            break;
        }

        size_t off = 0U;
        while (off < (size_t)r) {
            ssize_t w = write(out_fd, buf + off, (size_t)r - off);
            if (w > 0) off += (size_t)w;
            else if (w < 0 && errno == EINTR) {
                if (opt1_is_cancelled()) {
                    rc = -ECANCELED;
                    set_errf(err_buf, err_cap, "INSTALL_CANCELLED: APK staging cancelled during write");
                    break;
                }
                continue;
            } else {
                rc = (w < 0) ? -errno : -EIO;
                set_errf(err_buf, err_cap,
                         (rc == -ENOSPC)
                             ? "INSUFFICIENT_SPACE: Staging filesystem full while writing APK (ENOSPC)"
                             : "Failed writing staged APK (errno=%d)",
                         -rc);
                break;
            }
        }
        if (rc != 0) break;
        total += (uint64_t)r;
    }
    free(buf);

    if (rc == 0 && opt1_is_cancelled()) {
        set_errf(err_buf, err_cap, "INSTALL_CANCELLED");
        rc = -ECANCELED;
    }
    if (rc == 0) {
        if (total < ANCO_OPT1_MIN_APK_BYTES) {
            rc = -EBADMSG;
            set_errf(err_buf, err_cap, "APK is empty or truncated (%llu bytes)",
                     (unsigned long long)total);
        } else if (magic_got < 4U ||
                   !(magic4[0] == 0x50U && magic4[1] == 0x4BU &&
                     magic4[2] == 0x03U && magic4[3] == 0x04U)) {
            rc = -EBADMSG;
            set_errf(err_buf, err_cap, "APK missing valid ZIP magic");
        } else if (verify_staged_apk_eocd(out_fd, total) != 0) {
            rc = -EBADMSG;
            set_errf(err_buf, err_cap, "APK missing valid ZIP EOCD tail");
        } else if (fsync(out_fd) != 0) {
            rc = -errno;
            set_errf(err_buf, err_cap, "fsync staged APK failed (errno=%d)", -rc);
        }
    }

    close(out_fd);
    if (rc != 0) {
        if (unlinkat(stage_dfd, dst_name, 0) != 0 && errno != ENOENT) {
            if (out_clean_ok) *out_clean_ok = 0;
            if (out_clean_err) *out_clean_err = errno;
        }
        return rc;
    }
    if (out_bytes) *out_bytes = total;
    return 0;
}

/* Open (or create on first use) the Option 1 container staging dir strictly without symlinks.
 * Host dijun_ctrl_agent -> dijun_pkg_direct_install -> dijun_anco_opt1_pkg_ctl runs with
 * uid=root, supplementary gid including "shell" (2000), and caps=[] (zero CAP_DAC_OVERRIDE).
 * Because Android /data/local/tmp is 0771 shell:shell (2000:2000), supplementary gid=shell
 * matches g=rwx so host mkdirat(..., "dijun_pkg_stage", 0755) creates an inode owned by uid=0
 * (0755, shell_data_file) directly on the host with zero init AVCs and zero container
 * CAP_DAC_OVERRIDE (which stock SELinux denies for aoco_shell). Inside rgm_hmos, isulad exec
 * runs as uid=0 (aoco_shell), matching owner uid=0 on both dijun_pkg_stage (0755) and staged
 * files (0644), so aoco_shell also needs zero CAP_DAC_OVERRIDE. */
static int ensure_stage_dir_ready(const anco_opt1_pkg_cfg_t *cfg,
                                  char *err_buf, size_t err_cap) {
    return open_dir_nofollow_walk(cfg->stage_host_dir, 1, 0, err_buf, err_cap);
}

static int atomic_write_installed_record(const char *installed_dir, const char *pkg_name,
                                         const char *record_json_path,
                                         char *out_path, size_t out_cap,
                                         char *err_buf, size_t err_cap) {
    int idfd = open_dir_nofollow_walk(installed_dir, 1, 1, err_buf, err_cap);
    if (idfd < 0) return idfd;

    char content[OPT1_MAX_REC_JSON + 2U];
    size_t clen = 0U;

    if (record_json_path && record_json_path[0]) {
        char rerr[128] = "";
        int rfd = open_reg_ro_nofollow_walk(record_json_path, rerr, sizeof(rerr));
        if (rfd >= 0) {
            size_t got = 0U;
            while (got < OPT1_MAX_REC_JSON + 1U) {
                ssize_t r = read(rfd, content + got, OPT1_MAX_REC_JSON + 1U - got);
                if (r > 0) got += (size_t)r;
                else if (r == 0) break;
                else if (errno == EINTR) continue;
                else { got = 0U; break; }
            }
            close(rfd);
            if (got >= 2U && got <= OPT1_MAX_REC_JSON &&
                memchr(content, '\0', got) == NULL &&
                is_valid_json_object_exact(content, got)) {
                content[got] = '\0';
                clen = got;
            }
        }
    }
    if (clen == 0U) {
        char epkg[256];
        json_escape_str(pkg_name, epkg, sizeof(epkg));
        int n = snprintf(content, sizeof(content),
                         "{\"package\":\"%s\",\"label\":\"%s\","
                         "\"mainActivity\":\"\",\"versionName\":\"\","
                         "\"runtime\":\"option1_native_bms_broker\"}\n",
                         epkg, epkg);
        if (n <= 0 || (size_t)n >= sizeof(content)) {
            close(idfd);
            return -ENOSPC;
        }
        clen = (size_t)n;
    }

    char dst_name[224];
    int dn = snprintf(dst_name, sizeof(dst_name), "%s.json", pkg_name);
    if (dn <= 0 || (size_t)dn >= sizeof(dst_name)) {
        close(idfd);
        return -ENAMETOOLONG;
    }

    struct stat est;
    if (fstatat(idfd, dst_name, &est, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(est.st_mode)) {
        close(idfd);
        set_errf(err_buf, err_cap, "Refusing to overwrite non-regular installed record");
        return -ELOOP;
    }

    uint32_t seq = __atomic_fetch_add(&g_opt1_tmp_seq, 1U, __ATOMIC_RELAXED);
    char tmp_name[256];
    int tn = snprintf(tmp_name, sizeof(tmp_name), ".%s.tmp.%ld.%u", pkg_name, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) {
        close(idfd);
        return -ENAMETOOLONG;
    }

    pthread_mutex_lock(&g_opt1_umask_mtx);
    mode_t prev_um = umask(0022);
    int tfd = openat(idfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    int terr = (tfd < 0) ? errno : 0;
    (void)umask(prev_um);
    pthread_mutex_unlock(&g_opt1_umask_mtx);
    if (tfd < 0) {
        close(idfd);
        set_errf(err_buf, err_cap, "Cannot create temp installed record (errno=%d)", terr);
        return -terr;
    }

    size_t off = 0U;
    int wrc = 0;
    while (off < clen) {
        ssize_t w = write(tfd, content + off, clen - off);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else { wrc = (w < 0) ? -errno : -EIO; break; }
    }
    if (wrc == 0 && fsync(tfd) != 0) wrc = -errno;
    close(tfd);

    if (wrc != 0) {
        (void)unlinkat(idfd, tmp_name, 0);
        close(idfd);
        set_errf(err_buf, err_cap, "Failed writing installed record (rc=%d)", wrc);
        return wrc;
    }

    if (fstatat(idfd, dst_name, &est, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(est.st_mode)) {
        (void)unlinkat(idfd, tmp_name, 0);
        close(idfd);
        return -ELOOP;
    }
    if (renameat(idfd, tmp_name, idfd, dst_name) != 0) {
        int re = -errno;
        (void)unlinkat(idfd, tmp_name, 0);
        close(idfd);
        set_errf(err_buf, err_cap, "renameat installed record failed (errno=%d)", -re);
        return re;
    }
    if (fsync(idfd) != 0) {
        int fe = errno;
        close(idfd);
        set_errf(err_buf, err_cap, "fsync installed record directory failed (errno=%d)", fe);
        return -fe;
    }
    close(idfd);

    if (out_path && out_cap > 0U) {
        (void)snprintf(out_path, out_cap, "%s/%s", installed_dir, dst_name);
    }
    return 0;
}

static int pm_output_is_success(const char *pm_out) {
    if (!pm_out || !pm_out[0]) return 0;
    if (strstr(pm_out, "Failure") != NULL || strstr(pm_out, "Exception") != NULL ||
        strstr(pm_out, "Error:") != NULL) {
        return 0;
    }
    /* Match standalone token "Success" (e.g. "Success\n" or "Success") */
    const char *p = strstr(pm_out, "Success");
    if (!p) return 0;
    if (p > pm_out && isalnum((unsigned char)p[-1])) return 0;
    if (isalnum((unsigned char)p[7])) return 0;
    return 1;
}

static void trim_copy_snip(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0U) return;
    dst[0] = '\0';
    if (!src) return;
    while (*src == ' ' || *src == '\t' || *src == '\r' || *src == '\n') src++;
    size_t oi = 0U;
    for (size_t i = 0U; src[i] != '\0' && oi + 1U < cap; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\r' || c == '\n') dst[oi++] = ' ';
        else if (c >= 0x20U && c != 0x7FU) dst[oi++] = (char)c;
    }
    while (oi > 0U && dst[oi - 1U] == ' ') oi--;
    dst[oi] = '\0';
}

/* ==================== Public API: Install / Uninstall / Query ==================== */

int anco_opt1_pkg_install(const anco_opt1_pkg_cfg_t *cfg_in,
                          const char *pkg_name,
                          const char *apk_path,
                          int apk_src_fd,
                          const char *record_json_path,
                          anco_opt1_pkg_res_t *out_res,
                          char *err_buf, size_t err_cap) {
    anco_opt1_pkg_cfg_t cfg;
    anco_opt1_pkg_cfg_defaults(&cfg);
    if (cfg_in) {
        if (cfg_in->isulad_sock && cfg_in->isulad_sock[0]) cfg.isulad_sock = cfg_in->isulad_sock;
        if (cfg_in->freezer_sock) cfg.freezer_sock = cfg_in->freezer_sock;
        if (cfg_in->stage_host_dir && cfg_in->stage_host_dir[0]) cfg.stage_host_dir = cfg_in->stage_host_dir;
        if (cfg_in->stage_cont_dir && cfg_in->stage_cont_dir[0]) cfg.stage_cont_dir = cfg_in->stage_cont_dir;
        if (cfg_in->installed_dir && cfg_in->installed_dir[0]) cfg.installed_dir = cfg_in->installed_dir;
        if (cfg_in->container_name && cfg_in->container_name[0]) cfg.container_name = cfg_in->container_name;
        if (cfg_in->exec_timeout_sec > 0U) cfg.exec_timeout_sec = cfg_in->exec_timeout_sec;
        if (cfg_in->min_free_bytes > 0ULL) cfg.min_free_bytes = cfg_in->min_free_bytes;
        if (cfg_in->space_budget_override_bytes > 0ULL) {
            cfg.space_budget_override_bytes = cfg_in->space_budget_override_bytes;
        }
    }
    if (out_res) memset(out_res, 0, sizeof(*out_res));

    cfg.stage_token = cfg_in ? cfg_in->stage_token : NULL;
    if (cfg.stage_token && (!*cfg.stage_token || strlen(cfg.stage_token) > 48U ||
        strspn(cfg.stage_token, "0123456789_") != strlen(cfg.stage_token))) return -EINVAL;
    int vrc = anco_opt1_validate_pkg_name(pkg_name, 0, err_buf, err_cap);
    if (vrc != 0) return vrc;
    if (anco_opt1_validate_abs_path(cfg.stage_cont_dir, 255U, err_buf, err_cap) != 0) {
        return -EINVAL;
    }
    if ((!apk_path || !apk_path[0]) && apk_src_fd < 0) {
        set_errf(err_buf, err_cap, "Missing APK input path or stream fd");
        return -EINVAL;
    }

    /* Open APK source BEFORE touching container if path-based (strict O_NOFOLLOW) */
    int own_src_fd = -1;
    int use_fd = apk_src_fd;
    uint64_t known_apk_size = 0ULL;
    if (apk_path && apk_path[0]) {
        own_src_fd = open_reg_ro_nofollow_walk(apk_path, err_buf, err_cap);
        if (own_src_fd < 0) return own_src_fd;
        struct stat ast;
        if (fstat(own_src_fd, &ast) != 0 || ast.st_size < (off_t)ANCO_OPT1_MIN_APK_BYTES) {
            close(own_src_fd);
            set_errf(err_buf, err_cap, "APK size below minimum valid bound (64 B)");
            return -EBADMSG;
        }
        if ((uint64_t)ast.st_size > ANCO_OPT1_MAX_APK_BYTES) {
            close(own_src_fd);
            set_errf(err_buf, err_cap, "APK size exceeds 4095 MiB (4,293,918,720 B) upper bound");
            return -EFBIG;
        }
        known_apk_size = (uint64_t)ast.st_size;
        use_fd = own_src_fd;
    }

    int thawed = 0;
    int lease_ok = 0;
    best_effort_freezer_thaw(cfg.freezer_sock, "apk_install", 90000U, &thawed, &lease_ok);
    if (out_res) {
        out_res->freezer_thawed = thawed ? 1U : 0U;
        out_res->freezer_lease_acquired = lease_ok ? 1U : 0U;
        out_res->staging_cleaned = 1U; /* No staging files created yet */
        snprintf(out_res->package_name, sizeof(out_res->package_name), "%s", pkg_name);
        snprintf(out_res->bms_sync_state, sizeof(out_res->bms_sync_state), "not_started");
    }

    /* Verify Option 1 container is live in native isulad BEFORE staging large APK */
    char cid[128] = "";
    int lrc = isulad_resolve_running_container(cfg.isulad_sock, cfg.container_name,
                                               cfg.exec_timeout_sec,
                                               cid, sizeof(cid), err_buf, err_cap);
    if (lrc != 0) {
        if (own_src_fd >= 0) close(own_src_fd);
        return lrc;
    }
    if (out_res) {
        out_res->container_running = 1U;
        snprintf(out_res->container_id, sizeof(out_res->container_id), "%s", cid);
    }

    int stage_dfd = ensure_stage_dir_ready(&cfg, err_buf, err_cap);
    if (stage_dfd < 0) {
        if (own_src_fd >= 0) close(own_src_fd);
        return stage_dfd;
    }

    /* P1-20: Pre-flight staging disk/space budget guard before writing any staged bytes */
    uint64_t max_stage_budget = 0ULL;
    {
        uint64_t avail_bytes = 0ULL;
        int have_avail = 0;
        struct statvfs sv;
        int sv_fd = open_dir_nofollow_walk(cfg.stage_host_dir, 0, 1, NULL, 0U);
        if (sv_fd >= 0) {
            if (fstatvfs(sv_fd, &sv) == 0) {
                uint64_t bsz = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
                if (bsz > 0ULL) {
                    avail_bytes = (uint64_t)sv.f_bavail * bsz;
                    have_avail = 1;
                }
            }
            close(sv_fd);
        }
        if (cfg.space_budget_override_bytes > 0ULL &&
            (!have_avail || cfg.space_budget_override_bytes < avail_bytes)) {
            avail_bytes = cfg.space_budget_override_bytes;
            have_avail = 1;
        }
        if (have_avail) {
            uint64_t headroom = cfg.min_free_bytes;
            uint64_t need = (known_apk_size > 0ULL) ? (known_apk_size + headroom)
                                                    : (headroom + ANCO_OPT1_MIN_APK_BYTES);
            if (avail_bytes < need) {
                if (own_src_fd >= 0) close(own_src_fd);
                close(stage_dfd);
                set_errf(err_buf, err_cap,
                         "INSUFFICIENT_SPACE: Staging dir free space insufficient (need=%llu B, avail=%llu B)",
                         (unsigned long long)need, (unsigned long long)avail_bytes);
                return -ENOSPC;
            }
            max_stage_budget = (avail_bytes > headroom) ? (avail_bytes - headroom) : 0ULL;
        }
    }

    uint32_t seq = __atomic_fetch_add(&g_opt1_tmp_seq, 1U, __ATOMIC_RELAXED);
    char apk_fname[96], out_fname[96];
    char local_token[16];
    snprintf(local_token, sizeof(local_token), "%u", seq);
    const char *token = cfg.stage_token ? cfg.stage_token : local_token;
    snprintf(apk_fname, sizeof(apk_fname), ANCO_STAGE_APK_FMT, (long)getpid(), token);
    snprintf(out_fname, sizeof(out_fname), ANCO_STAGE_OUT_FMT, (long)getpid(), token);

    uint64_t staged_bytes = 0ULL;
    int stage_clean_ok = 1;
    int stage_clean_err = 0;
    int s_rc = stream_apk_to_stage_fd(use_fd, stage_dfd, apk_fname, max_stage_budget,
                                      &staged_bytes, &stage_clean_ok, &stage_clean_err,
                                      err_buf, err_cap);
    if (own_src_fd >= 0) close(own_src_fd);
    if (s_rc != 0) {
        close(stage_dfd);
        if (out_res) {
            out_res->staging_cleaned = stage_clean_ok ? 1U : 0U;
            if (!stage_clean_ok) {
                out_res->has_warnings = 1U;
                snprintf(out_res->cleanup_error, sizeof(out_res->cleanup_error),
                         "staged apk rollback unlink failed (errno=%d)", stage_clean_err);
            }
        }
        return s_rc;
    }
    if (out_res) out_res->apk_bytes_staged = staged_bytes;

    int rc = 0;
    if (create_empty_reg_0644_excl(stage_dfd, out_fname) != 0) {
        set_errf(err_buf, err_cap, "Cannot create container output capture file");
        rc = -EIO;
        goto cleanup_stage;
    }

    {
        char cont_apk[384], cont_out[384];
        int n1 = snprintf(cont_apk, sizeof(cont_apk), "%s/%s", cfg.stage_cont_dir, apk_fname);
        int n2 = snprintf(cont_out, sizeof(cont_out), "%s/%s", cfg.stage_cont_dir, out_fname);
        if (n1 <= 0 || (size_t)n1 >= sizeof(cont_apk) || n2 <= 0 || (size_t)n2 >= sizeof(cont_out)) {
            rc = -ENAMETOOLONG;
            set_errf(err_buf, err_cap, "Container staging path overflow");
            goto cleanup_both;
        }

        /* Compile-time constant -c wrapper; $1/$2/$3 passed strictly as positional argv (zero injection).
         * Executing /system/bin/sh triggers stock ohos_lxc -> aoco_shell SELinux transition.
         * Critical Day-0 Enforcing=1 detail: stock policy denies system_server -> shell_data_file:file (open),
         * while allowing aoco_shell -> shell_data_file:file (open read write) and system_server -> aoco_shell:fd (use)
         * + system_server -> shell_data_file:file (getattr read write append). Therefore aoco_shell opens the staged
         * APK as stdin (FD 0) and output capture file as stdout/stderr (FD 1/2), streaming via `cmd package install -r -S`
         * so PackageManagerService never calls open() on shell_data_file and natively triggers AncoBmsBrokerAdapter
         * -> host bms_broker (SA 66816). */
        char size_str[32];
        snprintf(size_str, sizeof(size_str), "%llu", (unsigned long long)staged_bytes);
        const char *const exec_argv[] = {
            "/system/bin/sh",
            "-c",
            "exec /system/bin/cmd package install -r -S \"$1\" < \"$2\" > \"$3\" 2>&1",
            "dijun_pkg",
            size_str,
            cont_apk,
            cont_out,
            NULL
        };

        int hst = 0, cc = -1, ec = -1;
        rc = isulad_exec_argv(cfg.isulad_sock, cid, exec_argv, cfg.exec_timeout_sec,
                              &hst, &cc, &ec, err_buf, err_cap);
        if (out_res) {
            out_res->http_status = hst;
            out_res->isula_cc = cc;
            out_res->exec_exit_code = ec;
        }

        char pm_raw[4096];
        size_t pm_len = 0U;
        (void)read_reg_at_bounded(stage_dfd, out_fname, pm_raw, sizeof(pm_raw), &pm_len);
        if (out_res) trim_copy_snip(pm_raw, out_res->pm_output, sizeof(out_res->pm_output));

        if (rc != 0) goto cleanup_both;

        if (ec != 0 || !pm_output_is_success(pm_raw)) {
            char snip[224];
            trim_copy_snip(pm_raw, snip, sizeof(snip));
            set_errf(err_buf, err_cap, "Container pm install failed (exit=%d): %s",
                     ec, snip[0] ? snip : "no Success token from PackageManager");
            rc = -EIO;
            goto cleanup_both;
        }
        if (out_res) {
            out_res->pms_installed = 1U;
            /* P1-22: Container PMS succeeded, but host BMS / SA 66816 sync is NOT queried here.
             * Report honest pending_bms_sync rather than fabricating verified sync. */
            snprintf(out_res->bms_sync_state, sizeof(out_res->bms_sync_state), "pending_bms_sync");
        }
    }

    /* Atomically record metadata in /data/virt_service/installed/<pkg>.json for inventory.
     * P1-22: Surface record write failures honestly as warnings rather than silently ignoring them. */
    {
        char rec_out[384] = "";
        char rec_err[128] = "";
        int rrc = atomic_write_installed_record(cfg.installed_dir, pkg_name, record_json_path,
                                                rec_out, sizeof(rec_out), rec_err, sizeof(rec_err));
        if (out_res) {
            if (rrc == 0) {
                out_res->installed_record_written = 1U;
                snprintf(out_res->installed_record_path, sizeof(out_res->installed_record_path),
                         "%s", rec_out);
            } else {
                out_res->installed_record_written = 0U;
                out_res->has_warnings = 1U;
                snprintf(out_res->record_write_error, sizeof(out_res->record_write_error),
                         "%s", rec_err[0] ? rec_err : "installed record atomic write failed");
            }
        }
    }

cleanup_both:
    {
        int out_clean_ok = 1;
        int out_clean_err = 0;
        if (unlinkat(stage_dfd, out_fname, 0) != 0 && errno != ENOENT) {
            out_clean_ok = 0;
            out_clean_err = errno;
        }
        int apk_clean_ok = 1;
        int apk_clean_err = 0;
        if (unlinkat(stage_dfd, apk_fname, 0) != 0 && errno != ENOENT) {
            apk_clean_ok = 0;
            apk_clean_err = errno;
        }
        close(stage_dfd);
        if (out_res) {
            if (out_clean_ok && apk_clean_ok) {
                out_res->staging_cleaned = 1U;
            } else {
                out_res->staging_cleaned = 0U;
                out_res->has_warnings = 1U;
                snprintf(out_res->cleanup_error, sizeof(out_res->cleanup_error),
                         "staging cleanup incomplete (apk_err=%d out_err=%d)",
                         apk_clean_err, out_clean_err);
            }
        }
        return rc;
    }

cleanup_stage:
    {
        int apk_clean_ok = 1;
        int apk_clean_err = 0;
        if (unlinkat(stage_dfd, apk_fname, 0) != 0 && errno != ENOENT) {
            apk_clean_ok = 0;
            apk_clean_err = errno;
        }
        close(stage_dfd);
        if (out_res) {
            if (apk_clean_ok) {
                out_res->staging_cleaned = 1U;
            } else {
                out_res->staging_cleaned = 0U;
                out_res->has_warnings = 1U;
                snprintf(out_res->cleanup_error, sizeof(out_res->cleanup_error),
                         "staging apk unlink failed (errno=%d)", apk_clean_err);
            }
        }
        return rc;
    }
}

int anco_opt1_pkg_uninstall(const anco_opt1_pkg_cfg_t *cfg_in,
                            const char *pkg_name,
                            anco_opt1_pkg_res_t *out_res,
                            char *err_buf, size_t err_cap) {
    anco_opt1_pkg_cfg_t cfg;
    anco_opt1_pkg_cfg_defaults(&cfg);
    cfg.exec_timeout_sec = 30U;
    if (cfg_in) {
        if (cfg_in->isulad_sock && cfg_in->isulad_sock[0]) cfg.isulad_sock = cfg_in->isulad_sock;
        if (cfg_in->freezer_sock) cfg.freezer_sock = cfg_in->freezer_sock;
        if (cfg_in->stage_host_dir && cfg_in->stage_host_dir[0]) cfg.stage_host_dir = cfg_in->stage_host_dir;
        if (cfg_in->stage_cont_dir && cfg_in->stage_cont_dir[0]) cfg.stage_cont_dir = cfg_in->stage_cont_dir;
        if (cfg_in->installed_dir && cfg_in->installed_dir[0]) cfg.installed_dir = cfg_in->installed_dir;
        if (cfg_in->container_name && cfg_in->container_name[0]) cfg.container_name = cfg_in->container_name;
        if (cfg_in->exec_timeout_sec > 0U) cfg.exec_timeout_sec = cfg_in->exec_timeout_sec;
    }
    if (out_res) memset(out_res, 0, sizeof(*out_res));

    int vrc = anco_opt1_validate_pkg_name(pkg_name, 1, err_buf, err_cap);
    if (vrc != 0) return vrc;
    if (anco_opt1_validate_abs_path(cfg.stage_cont_dir, 255U, err_buf, err_cap) != 0) {
        return -EINVAL;
    }

    int thawed = 0;
    int lease_ok = 0;
    best_effort_freezer_thaw(cfg.freezer_sock, "apk_uninstall", 30000U, &thawed, &lease_ok);
    if (out_res) {
        out_res->freezer_thawed = thawed ? 1U : 0U;
        out_res->freezer_lease_acquired = lease_ok ? 1U : 0U;
        out_res->staging_cleaned = 1U;
        snprintf(out_res->package_name, sizeof(out_res->package_name), "%s", pkg_name);
        snprintf(out_res->bms_sync_state, sizeof(out_res->bms_sync_state), "not_started");
    }

    char cid[128] = "";
    int lrc = isulad_resolve_running_container(cfg.isulad_sock, cfg.container_name,
                                               cfg.exec_timeout_sec,
                                               cid, sizeof(cid), err_buf, err_cap);
    if (lrc != 0) return lrc;
    if (out_res) {
        out_res->container_running = 1U;
        snprintf(out_res->container_id, sizeof(out_res->container_id), "%s", cid);
    }

    int stage_dfd = ensure_stage_dir_ready(&cfg, err_buf, err_cap);
    if (stage_dfd < 0) return stage_dfd;

    uint32_t seq = __atomic_fetch_add(&g_opt1_tmp_seq, 1U, __ATOMIC_RELAXED);
    char out_fname[96];
    snprintf(out_fname, sizeof(out_fname), "dijun_uninst_%ld_%u.txt", (long)getpid(), seq);

    int rc = 0;
    if (create_empty_reg_0644_excl(stage_dfd, out_fname) != 0) {
        close(stage_dfd);
        set_errf(err_buf, err_cap, "Cannot create uninstall output capture file");
        return -EIO;
    }

    {
        char cont_out[384];
        int n2 = snprintf(cont_out, sizeof(cont_out), "%s/%s", cfg.stage_cont_dir, out_fname);
        if (n2 <= 0 || (size_t)n2 >= sizeof(cont_out)) {
            rc = -ENAMETOOLONG;
            goto uninst_cleanup;
        }

        const char *const exec_argv[] = {
            "/system/bin/sh",
            "-c",
            "exec /system/bin/cmd package uninstall \"$1\" > \"$2\" 2>&1",
            "dijun_pkg",
            pkg_name,
            cont_out,
            NULL
        };

        int hst = 0, cc = -1, ec = -1;
        rc = isulad_exec_argv(cfg.isulad_sock, cid, exec_argv, cfg.exec_timeout_sec,
                              &hst, &cc, &ec, err_buf, err_cap);
        if (out_res) {
            out_res->http_status = hst;
            out_res->isula_cc = cc;
            out_res->exec_exit_code = ec;
        }

        char pm_raw[4096];
        size_t pm_len = 0U;
        (void)read_reg_at_bounded(stage_dfd, out_fname, pm_raw, sizeof(pm_raw), &pm_len);
        if (out_res) trim_copy_snip(pm_raw, out_res->pm_output, sizeof(out_res->pm_output));

        if (rc != 0) goto uninst_cleanup;

        if (ec != 0 || !pm_output_is_success(pm_raw)) {
            char snip[224];
            trim_copy_snip(pm_raw, snip, sizeof(snip));
            set_errf(err_buf, err_cap, "Container pm uninstall failed (exit=%d): %s",
                     ec, snip[0] ? snip : "no Success token from PackageManager");
            rc = -EIO;
            goto uninst_cleanup;
        }
    }

    /* Container uninstall succeeded (AncoBmsBrokerAdapter natively synced bms_broker SA 66816).
     * Clean up optional /data/virt_service/installed/<pkg>.json safely (O_NOFOLLOW). */
    {
        char dummy_err[64] = "";
        int idfd = open_dir_nofollow_walk(cfg.installed_dir, 0, 0, dummy_err, sizeof(dummy_err));
        if (idfd >= 0) {
            char jname[224];
            int jn = snprintf(jname, sizeof(jname), "%s.json", pkg_name);
            if (jn > 0 && (size_t)jn < sizeof(jname)) {
                struct stat jst;
                if (fstatat(idfd, jname, &jst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(jst.st_mode)) {
                    (void)unlinkat(idfd, jname, 0);
                }
            }
            close(idfd);
        }
    }

uninst_cleanup:
    {
        int u_clean_ok = 1;
        int u_clean_err = 0;
        if (unlinkat(stage_dfd, out_fname, 0) != 0 && errno != ENOENT) {
            u_clean_ok = 0;
            u_clean_err = errno;
        }
        close(stage_dfd);
        if (out_res) {
            if (rc == 0) {
                snprintf(out_res->bms_sync_state, sizeof(out_res->bms_sync_state), "pending_bms_sync");
            }
            if (u_clean_ok) {
                out_res->staging_cleaned = 1U;
            } else {
                out_res->staging_cleaned = 0U;
                out_res->has_warnings = 1U;
                snprintf(out_res->cleanup_error, sizeof(out_res->cleanup_error),
                         "uninstall staging cleanup failed (errno=%d)", u_clean_err);
            }
        }
        return rc;
    }
}

typedef struct {
    char pkg[192];
    char label[128];
    char act[192];
    char ver[64];
    char sign_sha256[80];
    char signer[96];
    char source[64];
} opt1_query_item_t;

static int cmp_opt1_query_item(const void *a, const void *b) {
    const opt1_query_item_t *ea = (const opt1_query_item_t *)a;
    const opt1_query_item_t *eb = (const opt1_query_item_t *)b;
    return strcmp(ea->pkg, eb->pkg);
}

static void enrich_query_item_from_installed(int idfd, opt1_query_item_t *it) {
    snprintf(it->label, sizeof(it->label), "%.127s", it->pkg);
    it->act[0] = '\0';
    it->ver[0] = '\0';
    it->sign_sha256[0] = '\0';
    it->signer[0] = '\0';
    it->source[0] = '\0';
    if (idfd < 0) return;

    char jname[224];
    int jn = snprintf(jname, sizeof(jname), "%s.json", it->pkg);
    if (jn <= 0 || (size_t)jn >= sizeof(jname)) return;

    char raw[OPT1_MAX_REC_JSON + 1U];
    size_t rlen = 0U;
    if (read_reg_at_bounded(idfd, jname, raw, sizeof(raw), &rlen) != 0 || rlen < 2U) return;

    char lbl[128] = "";
    if (jget_top_str(raw, rlen, "label", lbl, sizeof(lbl), NULL) && lbl[0]) {
        snprintf(it->label, sizeof(it->label), "%s", lbl);
    }
    if (!jget_top_str(raw, rlen, "mainActivity", it->act, sizeof(it->act), NULL) || !it->act[0]) {
        (void)jget_top_str(raw, rlen, "main_activity", it->act, sizeof(it->act), NULL);
    }
    if (!jget_top_str(raw, rlen, "versionName", it->ver, sizeof(it->ver), NULL) || !it->ver[0]) {
        (void)jget_top_str(raw, rlen, "version_name", it->ver, sizeof(it->ver), NULL);
    }
    anco_read_cert(raw, rlen, it->pkg, it->sign_sha256, sizeof(it->sign_sha256));
    if (!jget_top_str(raw, rlen, "signer", it->signer, sizeof(it->signer), NULL) || !it->signer[0]) {
        (void)jget_top_str(raw, rlen, "signature_issuer", it->signer, sizeof(it->signer), NULL);
    }
    if (!jget_top_str(raw, rlen, "source", it->source, sizeof(it->source), NULL) || !it->source[0]) {
        (void)jget_top_str(raw, rlen, "runtime", it->source, sizeof(it->source), NULL);
    }
}

int anco_opt1_pkg_query_json(const anco_opt1_pkg_cfg_t *cfg_in,
                             char *resp_json, size_t resp_cap,
                             char *err_buf, size_t err_cap) {
    if (!resp_json || resp_cap < 128U) return -EINVAL;
    resp_json[0] = '\0';

    anco_opt1_pkg_cfg_t cfg;
    anco_opt1_pkg_cfg_defaults(&cfg);
    cfg.exec_timeout_sec = 10U;
    if (cfg_in) {
        if (cfg_in->isulad_sock && cfg_in->isulad_sock[0]) cfg.isulad_sock = cfg_in->isulad_sock;
        if (cfg_in->freezer_sock) cfg.freezer_sock = cfg_in->freezer_sock;
        if (cfg_in->stage_host_dir && cfg_in->stage_host_dir[0]) cfg.stage_host_dir = cfg_in->stage_host_dir;
        if (cfg_in->stage_cont_dir && cfg_in->stage_cont_dir[0]) cfg.stage_cont_dir = cfg_in->stage_cont_dir;
        if (cfg_in->installed_dir && cfg_in->installed_dir[0]) cfg.installed_dir = cfg_in->installed_dir;
        if (cfg_in->container_name && cfg_in->container_name[0]) cfg.container_name = cfg_in->container_name;
        if (cfg_in->exec_timeout_sec > 0U) cfg.exec_timeout_sec = cfg_in->exec_timeout_sec;
    }
    if (anco_opt1_validate_abs_path(cfg.stage_cont_dir, 255U, err_buf, err_cap) != 0) {
        return -EINVAL;
    }

    char cid[128] = "";
    int lrc = isulad_resolve_running_container(cfg.isulad_sock, cfg.container_name,
                                               cfg.exec_timeout_sec,
                                               cid, sizeof(cid), err_buf, err_cap);
    if (lrc != 0) return lrc;

    best_effort_freezer_thaw(cfg.freezer_sock, "apk_query", 10000U, NULL, NULL);

    int stage_dfd = ensure_stage_dir_ready(&cfg, err_buf, err_cap);
    if (stage_dfd < 0) return stage_dfd;

    uint32_t seq = __atomic_fetch_add(&g_opt1_tmp_seq, 1U, __ATOMIC_RELAXED);
    char out_fname[96];
    snprintf(out_fname, sizeof(out_fname), "dijun_query_%ld_%u.txt", (long)getpid(), seq);

    int rc = 0;
    if (create_empty_reg_0644_excl(stage_dfd, out_fname) != 0) {
        close(stage_dfd);
        set_errf(err_buf, err_cap, "Cannot create query output capture file");
        return -EIO;
    }

    char *raw = (char *)malloc(OPT1_MAX_PM_OUT_READ);
    if (!raw) {
        (void)unlinkat(stage_dfd, out_fname, 0);
        close(stage_dfd);
        return -ENOMEM;
    }
    raw[0] = '\0';

    {
        char cont_out[384];
        int n2 = snprintf(cont_out, sizeof(cont_out), "%s/%s", cfg.stage_cont_dir, out_fname);
        if (n2 <= 0 || (size_t)n2 >= sizeof(cont_out)) {
            rc = -ENAMETOOLONG;
            goto query_cleanup;
        }

        const char *const exec_argv[] = {
            "/system/bin/sh",
            "-c",
            "exec /system/bin/cmd package list packages -3 > \"$1\" 2>&1",
            "dijun_pkg",
            cont_out,
            NULL
        };

        int hst = 0, cc = -1, ec = -1;
        rc = isulad_exec_argv(cfg.isulad_sock, cid, exec_argv, cfg.exec_timeout_sec,
                              &hst, &cc, &ec, err_buf, err_cap);
        if (rc != 0) goto query_cleanup;

        size_t rlen = 0U;
        (void)read_reg_at_bounded(stage_dfd, out_fname, raw, OPT1_MAX_PM_OUT_READ, &rlen);
        if (ec != 0) {
            char snip[192];
            trim_copy_snip(raw, snip, sizeof(snip));
            set_errf(err_buf, err_cap, "Container pm list failed (exit=%d): %s", ec, snip);
            rc = -EIO;
            goto query_cleanup;
        }
    }

    {
        opt1_query_item_t *items = (opt1_query_item_t *)calloc(OPT1_MAX_QUERY_APPS, sizeof(opt1_query_item_t));
        if (!items) {
            rc = -ENOMEM;
            goto query_cleanup;
        }
        char dummy_err[64] = "";
        int idfd = open_dir_nofollow_walk(cfg.installed_dir, 0, 0, dummy_err, sizeof(dummy_err));
        int dir_read_error = (idfd < 0 && idfd != -ENOENT) ? 1 : 0;
        int list_complete = dir_read_error ? 0 : 1;
        int truncated = 0;

        uint32_t cnt = 0U;
        const char *p = raw;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t ll = nl ? (size_t)(nl - p) : strlen(p);
            while (ll > 0U && (p[ll - 1U] == '\r' || p[ll - 1U] == ' ' || p[ll - 1U] == '\t')) ll--;
            if (ll > 8U && memcmp(p, "package:", 8U) == 0) {
                size_t plen = ll - 8U;
                if (plen < sizeof(items[0].pkg)) {
                    char cand[192];
                    memcpy(cand, p + 8U, plen);
                    cand[plen] = '\0';
                    if (anco_opt1_validate_pkg_name(cand, 1, NULL, 0U) == 0) {
                        int dup = 0;
                        for (uint32_t j = 0U; j < cnt; ++j) {
                            if (strcmp(items[j].pkg, cand) == 0) { dup = 1; break; }
                        }
                        if (!dup) {
                            if (cnt >= OPT1_MAX_QUERY_APPS) {
                                truncated = 1;
                                list_complete = 0;
                            } else {
                                snprintf(items[cnt].pkg, sizeof(items[cnt].pkg), "%s", cand);
                                enrich_query_item_from_installed(idfd, &items[cnt]);
                                cnt++;
                            }
                        }
                    }
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
        if (idfd >= 0) close(idfd);

        if (cnt > 1U) {
            qsort(items, cnt, sizeof(opt1_query_item_t), cmp_opt1_query_item);
        }

        size_t pos = 0U;
        int hn = snprintf(resp_json, resp_cap,
                          "{\"ok\":true,\"action\":\"list_apks\",\"code\":0,\"source\":\"option1_isulad_live\",\"apps\":[");
        if (hn <= 0 || (size_t)hn >= resp_cap) {
            free(items);
            rc = -ENOSPC;
            goto query_cleanup;
        }
        pos = (size_t)hn;
        uint32_t emitted = 0U;
        for (uint32_t i = 0U; i < cnt; ++i) {
            char epkg[256], elbl[256], eact[256], ever[128], esig[128], esgn[160], esrc[128];
            json_escape_str(items[i].pkg, epkg, sizeof(epkg));
            json_escape_str(items[i].label, elbl, sizeof(elbl));
            json_escape_str(items[i].act, eact, sizeof(eact));
            json_escape_str(items[i].ver, ever, sizeof(ever));
            json_escape_str(items[i].sign_sha256, esig, sizeof(esig));
            json_escape_str(items[i].signer, esgn, sizeof(esgn));
            json_escape_str(items[i].source, esrc, sizeof(esrc));
            int en = snprintf(resp_json + pos, resp_cap - pos,
                              "%s{\"package\":\"%s\",\"label\":\"%s\",\"mainActivity\":\"%s\","
                              "\"versionName\":\"%s\",\"signSha256\":\"%s\",\"signer\":\"%s\",\"source\":\"%s\"}",
                              (emitted > 0U) ? "," : "", epkg, elbl, eact, ever, esig, esgn, esrc);
            if (en <= 0 || pos + (size_t)en + 160U >= resp_cap) {
                truncated = 1;
                list_complete = 0;
                break;
            }
            pos += (size_t)en;
            emitted++;
        }
        free(items);

        int tn = snprintf(resp_json + pos, resp_cap - pos,
                          "],\"count\":%u,\"dirAbsent\":%s,\"dirReadError\":%s,"
                          "\"listComplete\":%s,\"truncated\":%s,\"identityConflict\":false}",
                          emitted,
                          (idfd == -ENOENT) ? "true" : "false",
                          dir_read_error ? "true" : "false",
                          list_complete ? "true" : "false",
                          truncated ? "true" : "false");
        if (tn <= 0 || pos + (size_t)tn >= resp_cap) {
            rc = -ENOSPC;
        }
    }

query_cleanup:
    free(raw);
    (void)unlinkat(stage_dfd, out_fname, 0);
    close(stage_dfd);
    return rc;
}
