/* SPDX-License-Identifier: Apache-2.0
 * dijun_usb_udc_guard.c - USB dwc3 UDC Self-Heal & Developer-Options Guard v3
 * Target: /vendor/bin/dijun_usb_udc_guard (static AArch64 PAC+BTI)
 *
 * Contract:
 *   - Strictly follows persist.hdc.mode.usb (abstract injectable reader for unit tests):
 *       * OFF (disable / unreadable): physically unlinks ffs.dijunhdc (and legacy f2).
 *         Protects boot first-15s ttyACM0 golden rescue window (uptime < 15000ms) and
 *         pre-desktop bringup; once desktop is ready AND uptime >= 15000ms, retracts
 *         early serial (acm.usb0 / f1 + unbind UDC + retraction marker) for zero
 *         exposure on public chargers. Recovery/fastbootd remain unaffected.
 *       * ON (enable): fixes healthy_active false-positive when ep1_ready && !has_ffs;
 *         if continuous >= 1500ms, auto-links ffs.dijunhdc and rebinds UDC with
 *         cooldown/retry backoff; < 1500ms strictly debounces without false trigger.
 *   - Enforces unique singleton flock lock (default /data/vendor/dijun/usb_udc_guard.lock,
 *     fail-closed on lock contention or open failure in daemon mode).
 *   - Zero /proc directory traversal in steady-state healthy or OFF polling.
 *   - Preserves OTG/DP dwc3-absent NOOP & instant reappear rebind.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Frozen Linux UAPI netlink ABI (avoids OHOS SDK linux/socket.h sockaddr_storage collision) */
#ifndef AF_NETLINK
#define AF_NETLINK 16
#endif
#define DIJUN_UDC_NETLINK_KOBJECT_UEVENT 15
struct dijun_udc_sockaddr_nl {
    sa_family_t nl_family;
    unsigned short nl_pad;
    uint32_t nl_pid;
    uint32_t nl_groups;
};
_Static_assert(sizeof(struct dijun_udc_sockaddr_nl) == 12U, "Linux sockaddr_nl ABI must be 12 bytes");

#define DIJUN_USB_GUARD_TAG                  "mod10-b1-usb-udc-guard-v5-20261205"
#define DIJUN_USB_GUARD_DIAG_MAX             (128u * 1024u)
#define DIJUN_USB_GUARD_MAX_RETRIES          3
#define DIJUN_USB_DEFAULT_UDC                "e1ac0000.dwc3"
#define DIJUN_USB_GUARD_FFS_HEAL_DEBOUNCE_MS 1500ULL
#define DIJUN_USB_GUARD_UNBOUND_DEBOUNCE_MS  400ULL
#define DIJUN_USB_GUARD_FFS_HEAL_COOLDOWN_MS 2000u
#define DIJUN_USB_GUARD_EBADFD_BACKOFF_MS    200ULL
#define DIJUN_USB_GUARD_EBADFD_MAX_DEFERS    15
#define DIJUN_USB_GUARD_RESCUE_WINDOW_MS     15000ULL
#define DIJUN_USB_GUARD_PARAM_WS_MAX         (2u * 1024u * 1024u)
#define DIJUN_USB_GUARD_DEFAULT_LOCK_REL     "/data/vendor/dijun/usb_udc_guard.lock"
#define DIJUN_USB_GUARD_FALLBACK_LOCK_REL    "/data/vendor/usb_udc_guard.lock"
#define DIJUN_USB_GUARD_RETRACT_MARKER_REL   "/data/vendor/dijun/early_acm_retracted"
#define DIJUN_USB_GUARD_FUNC_MODE_REL        "/data/vendor/dijun/usb_func_mode"

enum usb_func_mode {
    USB_FUNC_NONE  = 0,
    USB_FUNC_NCM   = 1, /* Driverless USB NCM tethering (kernel built-in), RNDIS fallback */
    USB_FUNC_RNDIS = 2, /* Explicit RNDIS fallback via xring_usb_rndis.ko */
    USB_FUNC_MTP   = 3, /* Native MTP file transfer */
    USB_FUNC_PTP   = 4  /* Native PTP photo transfer */
};

#ifndef DIJUN_USB_GUARD_UNIT_TEST
static volatile sig_atomic_t g_stop = 0;
static int g_sig_pipe[2] = {-1, -1};

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
    if (g_sig_pipe[1] >= 0) {
        uint8_t b = 1U;
        ssize_t w = write(g_sig_pipe[1], &b, 1U);
        (void)w;
    }
}
#endif

static uint64_t mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void join_path(char *dst, size_t cap, const char *root, const char *rel)
{
    if (!root || !root[0] || (root[0] == '/' && root[1] == '\0')) {
        snprintf(dst, cap, "%s", rel);
    } else {
        size_t rlen = strlen(root);
        while (rlen > 0 && root[rlen - 1] == '/') {
            rlen--;
        }
        snprintf(dst, cap, "%.*s%s", (int)rlen, root, rel);
    }
}

/* Reject empty/relative paths, double slashes, /./ segments, and .. traversal. */
static bool is_canonical_safe_path(const char *path)
{
    if (!path || path[0] != '/') return false;
    if (path[1] == '\0') return true;
    for (const char *p = path; *p != '\0'; ++p) {
        if (p[0] == '/' && p[1] == '/') return false;
        if (p[0] == '/') {
            const char *seg = p + 1;
            if (seg[0] == '\0') return false;
            if (seg[0] == '.' && (seg[1] == '\0' || seg[1] == '/')) return false;
            if (seg[0] == '.' && seg[1] == '.' && (seg[2] == '\0' || seg[2] == '/')) return false;
        }
    }
    return true;
}

static int read_trimmed_line_opts(const char *path, char *buf, size_t cap, bool require_reg_nofollow)
{
    if (!path || !buf || cap == 0 || !is_canonical_safe_path(path)) return -EINVAL;
    buf[0] = '\0';
    int flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC;
    if (require_reg_nofollow) flags |= O_NOFOLLOW;
    int fd = open(path, flags);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        return -err;
    }
    if (require_reg_nofollow) {
        if (!S_ISREG(st.st_mode)) {
            close(fd);
            return -EINVAL;
        }
    } else if (S_ISFIFO(st.st_mode) || S_ISDIR(st.st_mode) || S_ISSOCK(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    ssize_t n;
    do {
        n = read(fd, buf, cap - 1u);
    } while (n < 0 && errno == EINTR);
    int err = (n < 0) ? errno : 0;
    close(fd);
    if (n < 0) {
        buf[0] = '\0';
        return -err;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
                     buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
        buf[--n] = '\0';
    }
    return 0;
}

static int read_trimmed_line(const char *path, char *buf, size_t cap)
{
    return read_trimmed_line_opts(path, buf, cap, false);
}

static int write_text_file(const char *path, const char *text)
{
    if (!path || !text || !is_canonical_safe_path(path)) return -EINVAL;
    int fd = open(path, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || S_ISFIFO(st.st_mode) || S_ISDIR(st.st_mode) || S_ISSOCK(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    size_t len = strlen(text);
    ssize_t w;
    do {
        w = write(fd, text, len);
    } while (w < 0 && errno == EINTR);
    int err = (w < 0) ? errno : 0;
    close(fd);
    if (w < 0) return -err;
    if ((size_t)w != len) return -EIO;
    return 0;
}

static int write_create_file(const char *path, const char *text, mode_t mode)
{
    if (!path || !text || !is_canonical_safe_path(path)) return -EINVAL;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, mode);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    size_t len = strlen(text);
    ssize_t w;
    do {
        w = write(fd, text, len);
    } while (w < 0 && errno == EINTR);
    int err = (w < 0) ? errno : 0;
    close(fd);
    if (w < 0) return -err;
    if ((size_t)w != len) return -EIO;
    return 0;
}

static void diag_log(const char *diag_path, const char *msg)
{
    if (!diag_path || !diag_path[0] || !msg || !is_canonical_safe_path(diag_path)) return;
    int fd = open(diag_path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0640);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        (uint64_t)st.st_size < (uint64_t)DIJUN_USB_GUARD_DIAG_MAX) {
        char line[512];
        int n = snprintf(line, sizeof(line), "[%llu] %s: %s\n",
                         (unsigned long long)mono_ms(), DIJUN_USB_GUARD_TAG, msg);
        if (n > 0) {
            size_t len = (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1u;
            ssize_t w = write(fd, line, len);
            (void)w;
        }
    }
    close(fd);
}

static bool path_exists(const char *p)
{
    struct stat st;
    return (lstat(p, &st) == 0);
}

/* ---------------- OpenHarmony param workspace & text fallback reader ---------------- */

static const unsigned char *find_bytes(const unsigned char *hay, size_t hlen,
                                       const char *needle, size_t nlen)
{
    if (!hay || !needle || nlen == 0 || nlen > hlen) return NULL;
    size_t limit = hlen - nlen;
    unsigned char first = (unsigned char)needle[0];
    for (size_t i = 0; i <= limit; ++i) {
        if (hay[i] == first && memcmp(hay + i, needle, nlen) == 0) {
            return hay + i;
        }
    }
    return NULL;
}

/* Matches OHOS ParamNode layout in /dev/__parameters__/u:object_r:*:s0:
 * key starts at offset 0 or right after NUL ('\0'), followed by '=', value, and NUL. */
static bool ohos_param_ws_lookup(const unsigned char *buf, size_t len,
                                 const char *key, char *out, size_t out_cap)
{
    size_t klen = strlen(key);
    size_t pos = 0;
    if (out && out_cap > 0) out[0] = '\0';
    if (!buf || !key || klen == 0 || len < klen + 2u) return false;

    while (pos + klen + 2u <= len) {
        const unsigned char *p = find_bytes(buf + pos, len - pos, key, klen);
        if (!p) return false;
        size_t at = (size_t)(p - buf);
        pos = at + 1u;
        if (at > 0 && buf[at - 1u] != 0) continue;
        if (buf[at + klen] != '=') continue;
        size_t vstart = at + klen + 1u;
        size_t j = 0;
        while (vstart + j < len && buf[vstart + j] != 0 && j + 1u < out_cap) {
            if (out) out[j] = (char)buf[vstart + j];
            j++;
        }
        if (out && out_cap > 0) out[j] = '\0';
        if (vstart + j < len && buf[vstart + j] == 0) {
            return true;
        }
    }
    return false;
}

static bool read_ohos_param_ws_file(const char *root, const char *ws_rel,
                                    const char *key, char *out, size_t out_cap)
{
    char path[448];
    join_path(path, sizeof(path), root, ws_rel);
    if (!is_canonical_safe_path(path)) return false;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return false;
    }
    size_t want = (size_t)st.st_size;
    if (want > DIJUN_USB_GUARD_PARAM_WS_MAX) want = DIJUN_USB_GUARD_PARAM_WS_MAX;
    unsigned char *buf = (unsigned char *)malloc(want);
    if (!buf) {
        close(fd);
        return false;
    }
    size_t got = 0;
    while (got < want) {
        ssize_t r = read(fd, buf + got, want - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    bool ok = (got > 0) && ohos_param_ws_lookup(buf, got, key, out, out_cap);
    free(buf);
    return ok;
}

static bool read_text_kv_file(const char *root, const char *rel,
                              const char *key, char *out, size_t out_cap)
{
    char path[448];
    join_path(path, sizeof(path), root, rel);
    if (!is_canonical_safe_path(path)) return false;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return false;
    }
    size_t klen = strlen(key);
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (*s == '#' || *s == '\0' || *s == '\n' || *s == '\r') continue;
        if (strncmp(s, key, klen) != 0) continue;
        char *p = s + klen;
        while (*p == ' ' || *p == '\t') p++;
        if (*p != '=') continue;
        p++;
        while (*p == ' ' || *p == '\t' || *p == '"') p++;
        char *end = p + strlen(p);
        while (end > p && (end[-1] == '\n' || end[-1] == '\r' ||
                           end[-1] == ' ' || end[-1] == '\t' || end[-1] == '"')) {
            end--;
        }
        size_t vlen = (size_t)(end - p);
        if (out && out_cap > 0) {
            if (vlen >= out_cap) vlen = out_cap - 1u;
            memcpy(out, p, vlen);
            out[vlen] = '\0';
        }
        found = true;
    }
    fclose(fp);
    return found;
}

static int parse_enable_str(const char *val)
{
    if (!val || !val[0]) return -1;
    if (strcmp(val, "enable") == 0 || strcmp(val, "true") == 0 || strcmp(val, "1") == 0) {
        return 1;
    }
    if (strcmp(val, "disable") == 0 || strcmp(val, "false") == 0 || strcmp(val, "0") == 0) {
        return 0;
    }
    return -1;
}

/* Default OHOS persist.hdc.mode.usb reader:
 * 1) /dev/__parameters__/u:object_r:developtools_hdc_auth_param:s0 (live param workspace)
 * 2) /data/service/el1/startup/parameters/public_persist_parameters (OHOS public persist store)
 * 3) /data/service/el1/startup/parameters/persist_parameters (persisted file fallback)
 * 4) /system/etc/param/hdc.para (default para fallback)
 * Fail-closed: returns 0 (disable) if absent or unreadable. */
static int default_read_hdc_usb_mode(void *ctx, const char *root)
{
    (void)ctx;
    char val[64];
    if (read_ohos_param_ws_file(root,
            "/dev/__parameters__/u:object_r:developtools_hdc_auth_param:s0",
            "persist.hdc.mode.usb", val, sizeof(val))) {
        int parsed = parse_enable_str(val);
        if (parsed >= 0) return parsed;
    }
    if (read_text_kv_file(root,
            "/data/service/el1/startup/parameters/public_persist_parameters",
            "persist.hdc.mode.usb", val, sizeof(val))) {
        int parsed = parse_enable_str(val);
        if (parsed >= 0) return parsed;
    }
    if (read_text_kv_file(root,
            "/data/service/el1/startup/parameters/persist_parameters",
            "persist.hdc.mode.usb", val, sizeof(val))) {
        int parsed = parse_enable_str(val);
        if (parsed >= 0) return parsed;
    }
    if (read_text_kv_file(root, "/system/etc/param/hdc.para",
            "persist.hdc.mode.usb", val, sizeof(val))) {
        int parsed = parse_enable_str(val);
        if (parsed >= 0) return parsed;
    }
    return 0;
}

/* Default OHOS desktop-ready reader:
 * Checks bootevent.boot.completed=true (devinfo_public_param / bootevent_param)
 * and bootevent.wms.fullscreen.ready=true (bootevent_wms_param / bootevent_param). */
static int default_read_desktop_ready(void *ctx, const char *root)
{
    (void)ctx;
    char val[64];
    if (read_ohos_param_ws_file(root,
            "/dev/__parameters__/u:object_r:devinfo_public_param:s0",
            "bootevent.boot.completed", val, sizeof(val)) &&
        strcmp(val, "true") == 0) {
        return 1;
    }
    if (read_ohos_param_ws_file(root,
            "/dev/__parameters__/u:object_r:bootevent_wms_param:s0",
            "bootevent.wms.fullscreen.ready", val, sizeof(val)) &&
        strcmp(val, "true") == 0) {
        return 1;
    }
    if (read_ohos_param_ws_file(root,
            "/dev/__parameters__/u:object_r:bootevent_param:s0",
            "bootevent.boot.completed", val, sizeof(val)) &&
        strcmp(val, "true") == 0) {
        return 1;
    }
    if (read_ohos_param_ws_file(root,
            "/dev/__parameters__/u:object_r:bootevent_param:s0",
            "bootevent.wms.fullscreen.ready", val, sizeof(val)) &&
        strcmp(val, "true") == 0) {
        return 1;
    }
    char fpath[448];
    join_path(fpath, sizeof(fpath), root, "/data/vendor/dijun/desktop_ready");
    if (read_trimmed_line_opts(fpath, val, sizeof(val), true) == 0 &&
        (strcmp(val, "1") == 0 || strcmp(val, "true") == 0)) {
        return 1;
    }
    return 0;
}

/* Single-file uptime reader (reads <root>/proc/uptime directly, never scans /proc). */
static uint64_t default_read_uptime_ms(void *ctx, const char *root)
{
    (void)ctx;
    char path[448], buf[128];
    join_path(path, sizeof(path), root, "/proc/uptime");
    if (read_trimmed_line(path, buf, sizeof(buf)) == 0 && isdigit((unsigned char)buf[0])) {
        char *end = NULL;
        errno = 0;
        unsigned long long sec = strtoull(buf, &end, 10);
        if (errno == ERANGE || sec > (UINT64_MAX / 1000ULL - 1ULL)) {
            return UINT64_MAX;
        }
        unsigned long long frac_ms = 0ULL;
        if (end && *end == '.') {
            const char *f = end + 1;
            unsigned long long mult = 100ULL;
            while (*f && isdigit((unsigned char)*f) && mult > 0ULL) {
                frac_ms += (unsigned long long)(*f - '0') * mult;
                mult /= 10ULL;
                f++;
            }
        }
        return (uint64_t)sec * 1000ULL + (uint64_t)frac_ms;
    }
    struct timespec ts;
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
#endif
    return mono_ms();
}

static uint64_t default_now_ms(void *ctx)
{
    (void)ctx;
    return mono_ms();
}

static bool func_list_has_token(const char *val, const char *tok)
{
    if (!val || !tok || !tok[0]) return false;
    size_t tlen = strlen(tok);
    const char *p = val;
    while (*p) {
        while (*p == ',' || *p == '_' || *p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            ++p;
        }
        if (!*p) break;
        const char *start = p;
        while (*p && *p != ',' && *p != '_' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
            ++p;
        }
        size_t len = (size_t)(p - start);
        if (len == tlen && strncmp(start, tok, tlen) == 0) {
            return true;
        }
    }
    return false;
}

static int parse_usb_func_mode_str(const char *val)
{
    if (!val || !val[0]) return USB_FUNC_NONE;
    if (func_list_has_token(val, "ncm")) return USB_FUNC_NCM;
    if (func_list_has_token(val, "rndis")) return USB_FUNC_RNDIS;
    if (func_list_has_token(val, "mtp")) return USB_FUNC_MTP;
    if (func_list_has_token(val, "ptp")) return USB_FUNC_PTP;
    return USB_FUNC_NONE;
}

static const char *usb_func_mode_name(int mode)
{
    switch (mode) {
    case USB_FUNC_NCM:   return "ncm";
    case USB_FUNC_RNDIS: return "rndis";
    case USB_FUNC_MTP:   return "mtp";
    case USB_FUNC_PTP:   return "ptp";
    default:             return "none";
    }
}

/* Orthogonal USB data function reader (strictly independent of persist.hdc.mode.usb):
 * 1) /data/vendor/dijun/usb_func_mode (explicit single-token override)
 * 2) OHOS live sys.usb.config / persist.sys.usb.config param workspace */
static int default_read_usb_func_mode(void *ctx, const char *root)
{
    (void)ctx;
    char fpath[448], val[96];
    join_path(fpath, sizeof(fpath), root, DIJUN_USB_GUARD_FUNC_MODE_REL);
    if (read_trimmed_line_opts(fpath, val, sizeof(val), true) == 0 && val[0] != '\0') {
        return parse_usb_func_mode_str(val);
    }
    if (read_ohos_param_ws_file(root,
            "/dev/__parameters__/u:object_r:sys_usb_param:s0",
            "sys.usb.config", val, sizeof(val)) && val[0] != '\0') {
        return parse_usb_func_mode_str(val);
    }
    if (read_ohos_param_ws_file(root,
            "/dev/__parameters__/u:object_r:sys_usb_param:s0",
            "persist.sys.usb.config", val, sizeof(val)) && val[0] != '\0') {
        return parse_usb_func_mode_str(val);
    }
    if (read_ohos_param_ws_file(root,
            "/dev/__parameters__/u:object_r:devinfo_public_param:s0",
            "sys.usb.config", val, sizeof(val)) && val[0] != '\0') {
        return parse_usb_func_mode_str(val);
    }
    if (read_text_kv_file(root,
            "/data/service/el1/startup/parameters/public_persist_parameters",
            "persist.sys.usb.config", val, sizeof(val)) && val[0] != '\0') {
        return parse_usb_func_mode_str(val);
    }
    if (read_text_kv_file(root,
            "/data/service/el1/startup/parameters/persist_parameters",
            "persist.sys.usb.config", val, sizeof(val)) && val[0] != '\0') {
        return parse_usb_func_mode_str(val);
    }
    return USB_FUNC_NONE;
}

struct guard_ops {
    void *ctx;
    uint64_t (*now_ms)(void *ctx);
    uint64_t (*uptime_ms)(void *ctx, const char *root);
    int (*read_hdc_usb_mode)(void *ctx, const char *root);
    int (*read_desktop_ready)(void *ctx, const char *root);
    int (*read_usb_func_mode)(void *ctx, const char *root);
    int (*write_udc)(void *ctx, const char *udc_path, const char *val);
};

static int ops_write_udc(const struct guard_ops *ops, const char *udc_path, const char *val)
{
    return (ops && ops->write_udc)
               ? ops->write_udc(ops->ctx, udc_path, val)
               : write_text_file(udc_path, val);
}

static int ops_usb_func_mode(const struct guard_ops *ops, const char *root)
{
    return (ops && ops->read_usb_func_mode)
               ? ops->read_usb_func_mode(ops->ctx, root)
               : default_read_usb_func_mode(NULL, root);
}

static uint64_t ops_now_ms(const struct guard_ops *ops)
{
    return (ops && ops->now_ms) ? ops->now_ms(ops->ctx) : default_now_ms(NULL);
}

static uint64_t ops_uptime_ms(const struct guard_ops *ops, const char *root)
{
    return (ops && ops->uptime_ms) ? ops->uptime_ms(ops->ctx, root) : default_read_uptime_ms(NULL, root);
}

static int ops_hdc_usb_mode(const struct guard_ops *ops, const char *root)
{
    return (ops && ops->read_hdc_usb_mode)
               ? ops->read_hdc_usb_mode(ops->ctx, root)
               : default_read_hdc_usb_mode(NULL, root);
}

static int ops_desktop_ready(const struct guard_ops *ops, const char *root)
{
    return (ops && ops->read_desktop_ready)
               ? ops->read_desktop_ready(ops->ctx, root)
               : default_read_desktop_ready(NULL, root);
}

/* ---------------- Hardware / gadget / proc helpers ---------------- */

static bool detect_udc_name(const char *root, const char *override_udc, char *out, size_t cap)
{
    if (override_udc && override_udc[0]) {
        if (strchr(override_udc, '/') != NULL ||
            strcmp(override_udc, ".") == 0 ||
            strstr(override_udc, "..") != NULL) {
            return false;
        }
        snprintf(out, cap, "%s", override_udc);
        return true;
    }
    char p_pref[384];
    join_path(p_pref, sizeof(p_pref), root, "/sys/class/udc/e1ac0000.dwc3");
    struct stat st;
    if (stat(p_pref, &st) == 0 && S_ISDIR(st.st_mode)) {
        snprintf(out, cap, "e1ac0000.dwc3");
        return true;
    }
    char dirp[384];
    join_path(dirp, sizeof(dirp), root, "/sys/class/udc");
    DIR *d = opendir(dirp);
    if (!d) return false;
    struct dirent *de;
    bool found = false;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (strstr(de->d_name, "dummy") != NULL) continue;
        snprintf(out, cap, "%s", de->d_name);
        found = true;
        break;
    }
    closedir(d);
    return found;
}

static bool detect_gadget_dir(const char *root, const char *override_gadget, char *out, size_t cap)
{
    if (override_gadget && override_gadget[0]) {
        if (!is_canonical_safe_path(override_gadget)) {
            return false;
        }
        snprintf(out, cap, "%s", override_gadget);
        return true;
    }
    /* #00-C: Prefer standard OpenHarmony /config/usb_gadget/g1 (used by usb_host UsbdWaitUdc
     * and init.usb.configfs.cfg so Developer Options USB Debugging never snaps back),
     * falling back to legacy /config/usb_gadget/dijun when g1 is absent. */
    const char *cands[2] = { "/config/usb_gadget/g1", "/config/usb_gadget/dijun" };
    for (int i = 0; i < 2; ++i) {
        char p[384];
        join_path(p, sizeof(p), root, cands[i]);
        struct stat st;
        if (stat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
            snprintf(out, cap, "%s", p);
            return true;
        }
    }
    return false;
}

static int read_usb_vbus_online(const char *root)
{
    static const char *const kPaths[] = {
        "/sys/class/power_supply/usb/online",
        "/sys/class/power_supply/usb/present",
        "/sys/class/power_supply/pc_port/online",
        "/sys/class/power_supply/charger/online"
    };
    char p[384], val[32];
    int saw_any = 0;
    for (size_t i = 0; i < sizeof(kPaths) / sizeof(kPaths[0]); ++i) {
        join_path(p, sizeof(p), root, kPaths[i]);
        if (read_trimmed_line(p, val, sizeof(val)) == 0) {
            saw_any = 1;
            if (val[0] == '1') return 1;
        }
    }
    return saw_any ? 0 : -1;
}

static int find_hdcd_pid(const char *root)
{
    char procp[384];
    join_path(procp, sizeof(procp), root, "/proc");
    DIR *d = opendir(procp);
    if (!d) return -1;
    struct dirent *de;
    int best_pid = -1;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        bool all_dig = true;
        for (const char *q = de->d_name; *q; ++q) {
            if (!isdigit((unsigned char)*q)) {
                all_dig = false;
                break;
            }
        }
        if (!all_dig) continue;
        char commp[448], comm[64];
        snprintf(commp, sizeof(commp), "%s/%s/comm", procp, de->d_name);
        if (read_trimmed_line(commp, comm, sizeof(comm)) == 0 && strcmp(comm, "hdcd") == 0) {
            int pid = atoi(de->d_name);
            if (pid > best_pid) best_pid = pid;
        }
    }
    closedir(d);
    return best_pid;
}

static bool is_state_attached_unconfigured(const char *state)
{
    return (strcmp(state, "attached") == 0 ||
            strcmp(state, "powered") == 0 ||
            strcmp(state, "default") == 0 ||
            strcmp(state, "addressed") == 0 ||
            strcmp(state, "suspended") == 0);
}

static bool probe_cached_hdcd_pid(const char *root, int pid)
{
    if (pid <= 0) return false;
    char rel[64], path[448], comm[64];
    snprintf(rel, sizeof(rel), "/proc/%d/comm", pid);
    join_path(path, sizeof(path), root, rel);
    return (read_trimmed_line(path, comm, sizeof(comm)) == 0 && strcmp(comm, "hdcd") == 0);
}

static void ensure_parent_dirs(const char *path)
{
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return;
    memcpy(tmp, path, len + 1u);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
}

static int try_lock_path(const char *lock_path, int *out_fd)
{
    if (!lock_path || !is_canonical_safe_path(lock_path)) return -EINVAL;
    ensure_parent_dirs(lock_path);
    int fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int err = errno;
        close(fd);
        if (err == EWOULDBLOCK || err == EAGAIN) return 1;
        return -err;
    }
    (void)ftruncate(fd, 0);
    char pidbuf[32];
    int n = snprintf(pidbuf, sizeof(pidbuf), "%d\n", (int)getpid());
    if (n > 0) {
        ssize_t w = pwrite(fd, pidbuf, (size_t)n, 0);
        (void)w;
    }
    if (out_fd) *out_fd = fd;
    else close(fd);
    return 0;
}

static int acquire_singleton_lock_ex(const char *root, const char *override_lock, int *out_fd)
{
    if (out_fd) *out_fd = -1;
    if (override_lock && override_lock[0]) {
        return try_lock_path(override_lock, out_fd);
    }
    char primary[448], fallback[448];
    join_path(primary, sizeof(primary), root, DIJUN_USB_GUARD_DEFAULT_LOCK_REL);
    int rc = try_lock_path(primary, out_fd);
    if (rc == 0 || rc == 1) return rc;
    join_path(fallback, sizeof(fallback), root, DIJUN_USB_GUARD_FALLBACK_LOCK_REL);
    return try_lock_path(fallback, out_fd);
}

#ifdef DIJUN_USB_GUARD_UNIT_TEST
static int acquire_singleton_lock(const char *root, int *out_fd)
{
    return acquire_singleton_lock_ex(root, NULL, out_fd);
}
#endif

struct guard_state {
    int      last_hdcd_pid;
    int      last_vbus;
    int      unconf_streak;
    int      retries_in_episode;
    uint64_t last_rebind_ms;
    uint64_t last_proc_scan_ms;
    uint64_t proc_scan_count;
    uint64_t ffs_missing_since_ms;
    uint64_t ffs_heal_count;
    uint64_t off_unlink_count;
    uint64_t serial_retract_count;
    bool     udc_was_absent;
    bool     instant_rebind_armed;
    bool     serial_retracted;
    bool     last_hdc_enabled;
    bool     initialized;
    int      active_usb_func;
    int      last_want_extra_func;
    bool     ncm_fallback_rndis;
    uint64_t usb_func_switch_count;
    bool     pure_charger_logged;
    bool     last_attached;
    bool     last_pure_charger;
    bool     last_ep1_ready;
    bool     ohos_usb_mode_synced;
    int      last_ohos_usb_mode; /* 0=device, 1=host */
    uint64_t ohos_usb_mode_writes;
    bool     unbound_debounce_active;
    uint64_t unbound_since_ms;
    uint64_t ebadfd_backoff_until_ms;
    int      ebadfd_defer_streak;
    uint64_t last_ffs_heal_ms;
    uint64_t busy_already_bound_count;
    uint64_t ebadfd_defer_count;
    char     last_host_reason[48];
};

static bool udc_dir_present(const char *root, const char *udc_name)
{
    char dir_rel[192], dir_path[448];
    snprintf(dir_rel, sizeof(dir_rel), "/sys/class/udc/%s", udc_name);
    join_path(dir_path, sizeof(dir_path), root, dir_rel);
    struct stat st;
    return (stat(dir_path, &st) == 0 && S_ISDIR(st.st_mode));
}

static ssize_t read_sysfs_bounded(const char *path, char *buf, size_t cap)
{
    if (!path || !buf || cap < 2u || !is_canonical_safe_path(path)) return -1;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || S_ISFIFO(st.st_mode) || S_ISDIR(st.st_mode) || S_ISSOCK(st.st_mode)) {
        close(fd);
        return -1;
    }
    ssize_t n;
    do {
        n = read(fd, buf, cap - 1u);
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (n < 0) {
        buf[0] = '\0';
        return -1;
    }
    buf[n] = '\0';
    return n;
}

static bool extcon_state_has_usb_device(const char *text)
{
    if (!text || !text[0]) return false;
    const char *p = text;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (!*p) break;
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') ++eol;
        size_t len = (size_t)(eol - p);
        if (len >= 5u && strncmp(p, "USB=1", 5u) == 0 &&
            (len == 5u || p[5] == ' ' || p[5] == '\t')) {
            return true;
        }
        p = eol;
    }
    return false;
}

static bool str_eq_ci(const char *a, const char *b)
{
    if (!a || !b) return false;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        ++a;
        ++b;
    }
    return (*a == '\0' && *b == '\0');
}

/* Read-only pure wall-charger classifier: returns true ONLY when a charger-only protocol
 * (DCP/FLOAT/HVDCP/QC/PD_PPS/PD_VERIFY/PD) is reported AND extcon does NOT assert USB=1
 * data enumeration. Never writes force_role, dynamic_mode, or port0/data_role. */
static bool is_pure_charger_connected(const char *root)
{
    static const char *const kTypePaths[3] = {
        "/sys/class/xm_power/charger/charger_common/real_type",
        "/sys/class/power_supply/usb/real_type",
        "/sys/class/power_supply/usb/type",
    };
    char path[448], tbuf[64];
    tbuf[0] = '\0';
    for (size_t i = 0; i < 3u; ++i) {
        join_path(path, sizeof(path), root, kTypePaths[i]);
        if (read_trimmed_line(path, tbuf, sizeof(tbuf)) == 0 &&
            tbuf[0] != '\0' && !str_eq_ci(tbuf, "Unknown")) {
            break;
        }
        tbuf[0] = '\0';
    }
    if (tbuf[0] == '\0') {
        return false;
    }
    /* Explicit USB data host port types (PC SDP / CDP) are never pure chargers */
    if (str_eq_ci(tbuf, "USB") || str_eq_ci(tbuf, "SDP") || str_eq_ci(tbuf, "USB_SDP") ||
        str_eq_ci(tbuf, "CDP") || str_eq_ci(tbuf, "USB_CDP")) {
        return false;
    }
    bool is_chg_proto =
        str_eq_ci(tbuf, "DCP") || str_eq_ci(tbuf, "USB_DCP") ||
        str_eq_ci(tbuf, "FLOAT") || str_eq_ci(tbuf, "USB_FLOAT") ||
        str_eq_ci(tbuf, "HVDCP") || str_eq_ci(tbuf, "USB_HVDCP") ||
        str_eq_ci(tbuf, "HVDCP_3") || str_eq_ci(tbuf, "HVDCP_3_B") ||
        str_eq_ci(tbuf, "HVDCP_3P5") ||
        str_eq_ci(tbuf, "USB_HVDCP_3") || str_eq_ci(tbuf, "USB_HVDCP_3P5") ||
        str_eq_ci(tbuf, "QC2") || str_eq_ci(tbuf, "QC3") || str_eq_ci(tbuf, "QC3P5") ||
        str_eq_ci(tbuf, "PPS") || str_eq_ci(tbuf, "PD_PPS") || str_eq_ci(tbuf, "USB_PD_PPS") ||
        str_eq_ci(tbuf, "PD_VERIFY") || str_eq_ci(tbuf, "PD") || str_eq_ci(tbuf, "USB_PD");
    if (!is_chg_proto) {
        return false;
    }
    /* If extcon explicitly asserts USB=1 (e.g. Type-C laptop providing PD + USB data), treat as host */
    static const char *const kExtcons[2] = {
        "/sys/class/extcon/extcon1/state",
        "/sys/class/extcon/extcon0/state",
    };
    char ebuf[512];
    for (size_t i = 0; i < 2u; ++i) {
        join_path(path, sizeof(path), root, kExtcons[i]);
        if (read_sysfs_bounded(path, ebuf, sizeof(ebuf)) > 0 &&
            extcon_state_has_usb_device(ebuf)) {
            return false;
        }
    }
    return true;
}

static bool extcon_state_indicates_host_only(const char *text)
{
    if (!text || !text[0]) return false;
    bool host_on = false;
    bool dev_on = false;
    const char *p = text;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (!*p) break;
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') ++eol;
        size_t len = (size_t)(eol - p);
        if ((len >= 10u && strncmp(p, "USB-HOST=1", 10u) == 0) ||
            (len >= 6u && strncmp(p, "HOST=1", 6u) == 0)) {
            host_on = true;
        } else if (len >= 5u && strncmp(p, "USB=1", 5u) == 0 &&
                   (len == 5u || p[5] == ' ' || p[5] == '\t')) {
            dev_on = true;
        }
        p = eol;
    }
    return (host_on && !dev_on);
}

static bool dir_has_xhci_bound_device(const char *root)
{
    char path[448];
    join_path(path, sizeof(path), root, "/sys/bus/platform/drivers/xring-xhci-hcd");
    DIR *d = opendir(path);
    if (!d) return false;
    bool found = false;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "xhci-hcd", 8u) == 0) {
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

static bool dir_has_external_usb_host_device(const char *root)
{
    char path[448];
    join_path(path, sizeof(path), root, "/sys/bus/usb/devices");
    DIR *d = opendir(path);
    if (!d) return false;
    bool found = false;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        const char *n = de->d_name;
        if (n[0] == '.' || strncmp(n, "usb", 3u) == 0) continue;
        if (isdigit((unsigned char)n[0]) && strchr(n, '-') != NULL && strchr(n, ':') == NULL) {
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

/* BUG-USB-2B + R3P3-B strict contract:
 *   - NEVER write to /sys/class/typec/port0/data_role (zero PD DR_Swap!).
 *   - Read-only multi-source Host / OTG / Analog-Audio-Accessory classifier. */
static bool is_typec_host_mode_active_ex(const char *root, char *reason_out, size_t reason_cap)
{
    char path[448], buf[512];
    if (reason_out && reason_cap > 0u) reason_out[0] = '\0';

    join_path(path, sizeof(path), root, "/sys/class/typec/port0/data_role");
    if (read_sysfs_bounded(path, buf, sizeof(buf)) > 0 && strstr(buf, "[host]") != NULL) {
        if (reason_out && reason_cap > 0u) snprintf(reason_out, reason_cap, "port0_data_host");
        return true;
    }
    join_path(path, sizeof(path), root, "/sys/class/typec/port0/power_role");
    if (read_sysfs_bounded(path, buf, sizeof(buf)) > 0 && strstr(buf, "[source]") != NULL) {
        if (reason_out && reason_cap > 0u) snprintf(reason_out, reason_cap, "port0_power_source");
        return true;
    }
    static const char *const kExtcons[2] = {
        "/sys/class/extcon/extcon1/state",
        "/sys/class/extcon/extcon0/state",
    };
    for (size_t i = 0; i < 2u; ++i) {
        join_path(path, sizeof(path), root, kExtcons[i]);
        if (read_sysfs_bounded(path, buf, sizeof(buf)) > 0 &&
            extcon_state_indicates_host_only(buf)) {
            if (reason_out && reason_cap > 0u) snprintf(reason_out, reason_cap, "extcon_usb_host");
            return true;
        }
    }
    join_path(path, sizeof(path), root, "/sys/class/xm_power/typec/typec_mode");
    if (read_trimmed_line(path, buf, sizeof(buf)) == 0 && buf[0] != '\0') {
        char *ep = NULL;
        long tm = strtol(buf, &ep, 10);
        if (ep != buf && *ep == '\0' && (tm == 5L || tm == 6L || tm == 8L)) {
            if (reason_out && reason_cap > 0u) snprintf(reason_out, reason_cap, "xm_typec_mode_%ld", tm);
            return true;
        }
    }
    join_path(path, sizeof(path), root, "/sys/class/xm_power/typec/typec_accessory_mode");
    if (read_trimmed_line(path, buf, sizeof(buf)) == 0 && strcmp(buf, "1") == 0) {
        if (reason_out && reason_cap > 0u) snprintf(reason_out, reason_cap, "xm_typec_audio_acc");
        return true;
    }
    static const char *const kAccPaths[2] = {
        "/sys/class/typec/port0-partner/accessory_mode",
        "/sys/class/typec/port0/port0-partner/accessory_mode",
    };
    for (size_t i = 0; i < 2u; ++i) {
        join_path(path, sizeof(path), root, kAccPaths[i]);
        if (read_sysfs_bounded(path, buf, sizeof(buf)) > 0 && strstr(buf, "audio") != NULL) {
            if (reason_out && reason_cap > 0u) snprintf(reason_out, reason_cap, "typec_partner_audio");
            return true;
        }
    }
    join_path(path, sizeof(path), root, "/sys/bus/i2c/devices/0-0042/audio_sw_switch_mode");
    if (read_sysfs_bounded(path, buf, sizeof(buf)) > 0 &&
        (strstr(buf, "HEADSET_MODE") != NULL || strstr(buf, ": 3") != NULL || strcmp(buf, "3") == 0)) {
        if (reason_out && reason_cap > 0u) snprintf(reason_out, reason_cap, "fsa4480_headset");
        return true;
    }
    if (dir_has_xhci_bound_device(root)) {
        if (reason_out && reason_cap > 0u) snprintf(reason_out, reason_cap, "xhci_bound");
        return true;
    }
    if (dir_has_external_usb_host_device(root)) {
        if (reason_out && reason_cap > 0u) snprintf(reason_out, reason_cap, "usb_host_child");
        return true;
    }
    return false;
}

__attribute__((unused))
__attribute__((unused)) static bool is_typec_host_mode_active(const char *root)
{
    return is_typec_host_mode_active_ex(root, NULL, 0u);
}

/* R3P3-B Layer D: Mirror live Type-C role into /data/service/el1/public/usb/mode
 * for OHOS libusb_port_interface_service_2.0.z.so UsbdPort::QueryPdPort.
 * Exact binary contract: "host" (4B) or "device" (6B) with NO trailing newline. */
static void sync_ohos_usb_mode_mirror(const char *root, bool is_host, bool dry_run, struct guard_state *gs)
{
    if (dry_run || !gs) return;
    int want = is_host ? 1 : 0;
    if (gs->ohos_usb_mode_synced && gs->last_ohos_usb_mode == want) {
        return;
    }
    char dirp[448], final_p[480], tmp_p[512];
    join_path(dirp, sizeof(dirp), root, "/data/service/el1/public/usb");
    if (!is_canonical_safe_path(dirp)) return;
    struct stat dst;
    if (lstat(dirp, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        return;
    }
    snprintf(final_p, sizeof(final_p), "%s/mode", dirp);
    snprintf(tmp_p, sizeof(tmp_p), "%s/.mode.dijun.tmp", dirp);
    struct stat fst;
    if (lstat(final_p, &fst) == 0 && !S_ISREG(fst.st_mode)) {
        return;
    }
    const char *payload = is_host ? "host" : "device";
    size_t plen = is_host ? 4u : 6u;
    int fd = open(tmp_p, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return;
    ssize_t w = write(fd, payload, plen);
    close(fd);
    if (w != (ssize_t)plen) {
        (void)unlink(tmp_p);
        return;
    }
    if (rename(tmp_p, final_p) != 0) {
        (void)unlink(tmp_p);
        return;
    }
    gs->ohos_usb_mode_synced = true;
    gs->last_ohos_usb_mode = want;
    gs->ohos_usb_mode_writes++;
}

static const char *resolve_ffs_func_name(const char *gadget_dir)
{
    char fn_hdc[448], fn_dijun[448];
    snprintf(fn_hdc, sizeof(fn_hdc), "%s/functions/ffs.hdc", gadget_dir);
    if (path_exists(fn_hdc)) return "ffs.hdc";
    snprintf(fn_dijun, sizeof(fn_dijun), "%s/functions/ffs.dijunhdc", gadget_dir);
    if (path_exists(fn_dijun)) return "ffs.dijunhdc";
    return "ffs.hdc";
}

static const char *path_basename_c(const char *p)
{
    const char *sl = strrchr(p, '/');
    return sl ? (sl + 1) : p;
}

static bool link_points_to_hdc_ffs(const char *link_path)
{
    char ltarget[448];
    ssize_t rl = readlink(link_path, ltarget, sizeof(ltarget) - 1u);
    if (rl <= 0) {
        return false;
    }
    ltarget[rl] = '\0';
    const char *base = path_basename_c(ltarget);
    return (strcmp(base, "ffs.hdc") == 0 || strcmp(base, "ffs.dijunhdc") == 0);
}

static const char *link_extra_func_name(const char *link_path)
{
    static const char *const kNames[5] = {
        "ncm.gs7", "ncm.usb0", "rndis.rn0", "ffs.mtp", "ffs.ptp"
    };
    char ltarget[448];
    ssize_t rl = readlink(link_path, ltarget, sizeof(ltarget) - 1u);
    if (rl <= 0) {
        return NULL;
    }
    ltarget[rl] = '\0';
    const char *base = path_basename_c(ltarget);
    for (size_t i = 0; i < 5u; ++i) {
        if (strcmp(base, kNames[i]) == 0) {
            return kNames[i];
        }
    }
    return NULL;
}

static bool link_points_to_acm(const char *link_path)
{
    char ltarget[448];
    ssize_t rl = readlink(link_path, ltarget, sizeof(ltarget) - 1u);
    if (rl <= 0) {
        return false;
    }
    ltarget[rl] = '\0';
    if (strstr(ltarget, "ffs.") != NULL) {
        return false;
    }
    return (strstr(ltarget, "acm.") != NULL || strstr(ltarget, "gser.") != NULL);
}

static void resolve_gadget_func_links(const char *gadget_dir,
                                      char *acm_link, size_t acm_cap, bool *out_has_acm,
                                      char *ffs_link, size_t ffs_cap, bool *out_has_ffs)
{
    static const char *const kFfsNames[4] = { "ffs.hdc", "ffs.dijunhdc", "f1", "f2" };
    bool has_acm = false;
    char cand_acm0[448], cand_f1[448];
    snprintf(cand_acm0, sizeof(cand_acm0), "%s/configs/b.1/acm.usb0", gadget_dir);
    snprintf(cand_f1, sizeof(cand_f1), "%s/configs/b.1/f1", gadget_dir);
    if (path_exists(cand_acm0)) {
        snprintf(acm_link, acm_cap, "%s", cand_acm0);
        has_acm = true;
    } else if (path_exists(cand_f1) && link_points_to_acm(cand_f1)) {
        snprintf(acm_link, acm_cap, "%s", cand_f1);
        has_acm = true;
    } else {
        snprintf(acm_link, acm_cap, "%s", cand_acm0);
    }

    bool has_ffs = false;
    for (size_t i = 0; i < 4u; ++i) {
        char cand[448];
        snprintf(cand, sizeof(cand), "%s/configs/b.1/%s", gadget_dir, kFfsNames[i]);
        if (!path_exists(cand)) continue;
        if (strcmp(kFfsNames[i], "f1") == 0) {
            /* f1 may be acm.usb0, ncm.gs7, ffs.mtp, ffs.ptp, or ffs.hdc:
             * match ONLY ffs.hdc / ffs.dijunhdc! */
            if (!link_points_to_hdc_ffs(cand)) continue;
        } else if (strcmp(kFfsNames[i], "f2") == 0) {
            /* If f2 is a symlink, match ONLY ffs.hdc / ffs.dijunhdc (protect ffs.mtp/ncm.gs7). */
            char ltarget[448];
            if (readlink(cand, ltarget, sizeof(ltarget) - 1u) > 0 &&
                !link_points_to_hdc_ffs(cand)) {
                continue;
            }
        }
        snprintf(ffs_link, ffs_cap, "%s", cand);
        has_ffs = true;
        break;
    }
    if (!has_ffs) {
        snprintf(ffs_link, ffs_cap, "%s/configs/b.1/%s", gadget_dir, resolve_ffs_func_name(gadget_dir));
    }
    if (out_has_acm) *out_has_acm = has_acm;
    if (out_has_ffs) *out_has_ffs = has_ffs;
}

static void unlink_all_ffs_links(const char *gadget_dir)
{
    static const char *const kFfsDirect[4] = {
        "configs/b.1/ffs.hdc",
        "configs/b.1/ffs.dijunhdc",
        "configs/c.1/ffs.hdc",
        "configs/c.1/ffs.dijunhdc"
    };
    for (size_t i = 0; i < 4u; ++i) {
        char p[448];
        snprintf(p, sizeof(p), "%s/%s", gadget_dir, kFfsDirect[i]);
        if (path_exists(p)) (void)unlink(p);
    }
    /* Unlink configs/{b,c}.1/f1 ONLY if it points specifically to ffs.hdc / ffs.dijunhdc */
    static const char *const kF1Rel[2] = { "configs/b.1/f1", "configs/c.1/f1" };
    for (size_t i = 0; i < 2u; ++i) {
        char p[448];
        snprintf(p, sizeof(p), "%s/%s", gadget_dir, kF1Rel[i]);
        if (path_exists(p) && link_points_to_hdc_ffs(p)) (void)unlink(p);
    }
    /* Unlink configs/{b,c}.1/f2 only if it points to ffs.hdc / ffs.dijunhdc (or legacy non-symlink) */
    static const char *const kF2Rel[2] = { "configs/b.1/f2", "configs/c.1/f2" };
    for (size_t i = 0; i < 2u; ++i) {
        char p[448];
        char ltarget[448];
        snprintf(p, sizeof(p), "%s/%s", gadget_dir, kF2Rel[i]);
        if (!path_exists(p)) continue;
        ssize_t rl = readlink(p, ltarget, sizeof(ltarget) - 1u);
        if (rl <= 0 || link_points_to_hdc_ffs(p)) {
            (void)unlink(p);
        }
    }
}

static void unlink_all_acm_links(const char *gadget_dir)
{
    static const char *const kAcmDirect[2] = {
        "configs/b.1/acm.usb0",
        "configs/c.1/acm.usb0"
    };
    for (size_t i = 0; i < 2u; ++i) {
        char p[448];
        snprintf(p, sizeof(p), "%s/%s", gadget_dir, kAcmDirect[i]);
        if (path_exists(p)) (void)unlink(p);
    }
    /* Never unlink configs/{b,c}.1/f1 when it points to functions/ffs.hdc! */
    static const char *const kF1Rel[2] = { "configs/b.1/f1", "configs/c.1/f1" };
    for (size_t i = 0; i < 2u; ++i) {
        char p[448];
        snprintf(p, sizeof(p), "%s/%s", gadget_dir, kF1Rel[i]);
        if (path_exists(p) && link_points_to_acm(p)) {
            (void)unlink(p);
        }
    }
}

/* USB-D5 fix (PLAN-CARD-MOD10 §6.1): support both init.O1_asic.usb.cfg's ncm.gs7
 * and legacy ncm.usb0 across b.1 / c.1, resolver, and link-match checks. */
static void unlink_all_extra_func_links(const char *gadget_dir)
{
    static const char *const kExtraRel[10] = {
        "configs/b.1/ncm.gs7",
        "configs/b.1/ncm.usb0",
        "configs/b.1/rndis.rn0",
        "configs/b.1/ffs.mtp",
        "configs/b.1/ffs.ptp",
        "configs/c.1/ncm.gs7",
        "configs/c.1/ncm.usb0",
        "configs/c.1/rndis.rn0",
        "configs/c.1/ffs.mtp",
        "configs/c.1/ffs.ptp"
    };
    for (size_t i = 0; i < 10u; ++i) {
        char p[448];
        snprintf(p, sizeof(p), "%s/%s", gadget_dir, kExtraRel[i]);
        if (path_exists(p)) (void)unlink(p);
    }
    /* Also unlink OHOS init.product.phone.usb.cfg slot symlinks (f1/f2 -> ncm.gs7/ffs.mtp/...) */
    static const char *const kSlotRel[4] = {
        "configs/b.1/f1", "configs/b.1/f2",
        "configs/c.1/f1", "configs/c.1/f2"
    };
    for (size_t i = 0; i < 4u; ++i) {
        char p[448];
        snprintf(p, sizeof(p), "%s/%s", gadget_dir, kSlotRel[i]);
        if (path_exists(p) && link_extra_func_name(p) != NULL) {
            (void)unlink(p);
        }
    }
}

static const char *resolve_extra_func_name(const char *gadget_dir, int want_func, bool *out_rndis_fb)
{
    if (out_rndis_fb) *out_rndis_fb = false;
    char fn_ncm_gs7[448], fn_ncm_usb0[448], fn_rndis[448], fn_mtp[448], fn_ptp[448];
    snprintf(fn_ncm_gs7, sizeof(fn_ncm_gs7), "%s/functions/ncm.gs7", gadget_dir);
    snprintf(fn_ncm_usb0, sizeof(fn_ncm_usb0), "%s/functions/ncm.usb0", gadget_dir);
    snprintf(fn_rndis, sizeof(fn_rndis), "%s/functions/rndis.rn0", gadget_dir);
    snprintf(fn_mtp, sizeof(fn_mtp), "%s/functions/ffs.mtp", gadget_dir);
    snprintf(fn_ptp, sizeof(fn_ptp), "%s/functions/ffs.ptp", gadget_dir);

    if (want_func == USB_FUNC_NCM) {
        if (path_exists(fn_ncm_gs7)) return "ncm.gs7";
        if (path_exists(fn_ncm_usb0)) return "ncm.usb0";
        if (path_exists(fn_rndis)) {
            if (out_rndis_fb) *out_rndis_fb = true;
            return "rndis.rn0";
        }
        return NULL;
    }
    if (want_func == USB_FUNC_RNDIS) {
        if (path_exists(fn_rndis)) {
            if (out_rndis_fb) *out_rndis_fb = true;
            return "rndis.rn0";
        }
        return NULL;
    }
    if (want_func == USB_FUNC_MTP) {
        return path_exists(fn_mtp) ? "ffs.mtp" : NULL;
    }
    if (want_func == USB_FUNC_PTP) {
        return path_exists(fn_ptp) ? "ffs.ptp" : NULL;
    }
    return NULL;
}

static bool extra_func_links_match(const char *gadget_dir, int want_func, bool *out_rndis_fb)
{
    const char *want_name = resolve_extra_func_name(gadget_dir, want_func, out_rndis_fb);
    static const char *const kNames[5] = { "ncm.gs7", "ncm.usb0", "rndis.rn0", "ffs.mtp", "ffs.ptp" };
    int counts[5] = { 0, 0, 0, 0, 0 };
    for (size_t i = 0; i < 5u; ++i) {
        char ln[448];
        snprintf(ln, sizeof(ln), "%s/configs/b.1/%s", gadget_dir, kNames[i]);
        if (path_exists(ln)) counts[i]++;
    }
    static const char *const kSlots[2] = { "f1", "f2" };
    for (size_t s = 0; s < 2u; ++s) {
        char ln[448];
        snprintf(ln, sizeof(ln), "%s/configs/b.1/%s", gadget_dir, kSlots[s]);
        const char *en = path_exists(ln) ? link_extra_func_name(ln) : NULL;
        if (en != NULL) {
            for (size_t i = 0; i < 5u; ++i) {
                if (strcmp(en, kNames[i]) == 0) {
                    counts[i]++;
                    break;
                }
            }
        }
    }
    for (size_t i = 0; i < 5u; ++i) {
        int expected = (want_name != NULL && strcmp(want_name, kNames[i]) == 0) ? 1 : 0;
        if (counts[i] != expected) return false;
    }
    return true;
}

static bool sync_extra_func_links(const char *gadget_dir, int want_func, bool *out_rndis_fb)
{
    const char *want_name = resolve_extra_func_name(gadget_dir, want_func, out_rndis_fb);
    unlink_all_extra_func_links(gadget_dir);
    if (!want_name) return false;
    char fn[448], ln[448];
    snprintf(fn, sizeof(fn), "%s/functions/%s", gadget_dir, want_name);
    snprintf(ln, sizeof(ln), "%s/configs/b.1/%s", gadget_dir, want_name);
    return (symlink(fn, ln) == 0);
}

/* Cleanly unbind Stage-1 dedicated rescue gadget (/config/usb_gadget/dijun/UDC)
 * when Stage-2 /config/usb_gadget/g1 takes over e1ac0000.dwc3 OR when desktop-ready
 * retracts the rescue serial, preventing -EBUSY on g1/UDC while preserving 100%
 * isolation from init.usb.configfs.cfg sys.usb.config=none during cold boot. */
static bool early_dijun_gadget_is_bound(const char *root, const char *gadget_dir)
{
    char dijun_dir[448], dijun_udc[480], cur[128];
    join_path(dijun_dir, sizeof(dijun_dir), root, "/config/usb_gadget/dijun");
    if (gadget_dir && strcmp(gadget_dir, dijun_dir) == 0) {
        return false;
    }
    snprintf(dijun_udc, sizeof(dijun_udc), "%s/UDC", dijun_dir);
    return (read_trimmed_line(dijun_udc, cur, sizeof(cur)) == 0 &&
            cur[0] != '\0' && strcmp(cur, "none") != 0);
}

static void retire_early_dijun_gadget_if_needed(const char *root,
                                                const char *gadget_dir,
                                                uint32_t pulse_ms)
{
    char dijun_dir[448], dijun_udc[480];
    if (!early_dijun_gadget_is_bound(root, gadget_dir)) {
        return;
    }
    join_path(dijun_dir, sizeof(dijun_dir), root, "/config/usb_gadget/dijun");
    snprintf(dijun_udc, sizeof(dijun_udc), "%s/UDC", dijun_dir);
    (void)write_text_file(dijun_udc, "\n");
    if (pulse_ms > 0) {
        usleep((useconds_t)pulse_ms * 1000u);
    }
}

static bool is_hdcd_process_alive(const char *root, int cached_pid)
{
    if (cached_pid > 0 && probe_cached_hdcd_pid(root, cached_pid)) {
        return true;
    }
    return (find_hdcd_pid(root) > 0);
}

static int perform_rebind_pulse_ex(const char *root,
                                   const char *gadget_dir,
                                   const char *udc_name,
                                   const char *bound_udc,
                                   uint32_t pulse_ms,
                                   bool dry_run,
                                   bool allow_acm_link,
                                   bool allow_ffs_link,
                                   int want_extra_func,
                                   bool in_rescue_window,
                                   int cached_hdcd_pid,
                                   const struct guard_ops *ops,
                                   bool *out_rndis_fallback,
                                   bool *out_ebadfd_deferred,
                                   bool *out_busy_already_bound,
                                   const char *diag_path,
                                   const char *reason)
{
    char udc_path[448];
    char ep1_path[384];
    char fn_acm[448], fn_ffs[448], ln_acm[448], ln_ffs[448];
    bool has_acm = false;
    bool has_ffs = false;
    bool rndis_fb = false;

    if (out_ebadfd_deferred) *out_ebadfd_deferred = false;
    if (out_busy_already_bound) *out_busy_already_bound = false;

    snprintf(udc_path, sizeof(udc_path), "%s/UDC", gadget_dir);
    join_path(ep1_path, sizeof(ep1_path), root, "/dev/usb-ffs/hdc/ep1");
    snprintf(fn_acm, sizeof(fn_acm), "%s/functions/acm.usb0", gadget_dir);
    snprintf(fn_ffs, sizeof(fn_ffs), "%s/functions/%s", gadget_dir, resolve_ffs_func_name(gadget_dir));
    resolve_gadget_func_links(gadget_dir, ln_acm, sizeof(ln_acm), &has_acm,
                              ln_ffs, sizeof(ln_ffs), &has_ffs);

    bool hdc_ready = allow_ffs_link && path_exists(ep1_path);
    const char *extra_name = resolve_extra_func_name(gadget_dir, want_extra_func, &rndis_fb);
    if (out_rndis_fallback) *out_rndis_fallback = rndis_fb;
    if (dry_run) {
        char msg[384];
        snprintf(msg, sizeof(msg),
                 "dry_rebind reason=%s udc=%s hdc_ready=%d has_acm=%d has_ffs=%d allow_acm=%d allow_ffs=%d extra=%s",
                 reason, udc_name, hdc_ready ? 1 : 0, has_acm ? 1 : 0,
                 has_ffs ? 1 : 0, allow_acm_link ? 1 : 0, allow_ffs_link ? 1 : 0,
                 extra_name ? extra_name : "none");
        diag_log(diag_path, msg);
        return 0;
    }

    /* Step 1: Retire Stage-1 /config/usb_gadget/dijun/UDC if still holding dwc3,
     * then unbind target gadget UDC cleanly only when currently bound. */
    retire_early_dijun_gadget_if_needed(root, gadget_dir, pulse_ms);
    int rc_unbind = 0;
    if (bound_udc && bound_udc[0] != '\0' && strcmp(bound_udc, "none") != 0) {
        rc_unbind = ops_write_udc(ops, udc_path, "\n");
        if (pulse_ms > 0) {
            usleep((useconds_t)pulse_ms * 1000u);
        }
    }

    /* Step 2: Synchronize acm.usb0, ffs.dijunhdc & orthogonal NCM/RNDIS/MTP/PTP links */
    if (!allow_acm_link && has_acm) {
        unlink_all_acm_links(gadget_dir);
        has_acm = false;
    } else if (allow_acm_link && !has_acm && path_exists(fn_acm)) {
        if (symlink(fn_acm, ln_acm) == 0) {
            has_acm = true;
        }
    }

    if (!allow_ffs_link && has_ffs) {
        unlink_all_ffs_links(gadget_dir);
        has_ffs = false;
    } else if (hdc_ready && !has_ffs && path_exists(fn_ffs)) {
        if (symlink(fn_ffs, ln_ffs) == 0) {
            has_ffs = true;
        }
    }

    bool has_extra = sync_extra_func_links(gadget_dir, want_extra_func, &rndis_fb);
    if (out_rndis_fallback) *out_rndis_fallback = rndis_fb;

    /* Step 3: Rebind UDC with NEW-K anti-spiral rules */
    char udc_line[160];
    snprintf(udc_line, sizeof(udc_line), "%s\n", udc_name);
    int rc_bind = ops_write_udc(ops, udc_path, udc_line);
    bool acm_fallback = false;
    bool busy_already_bound = false;
    bool ebadfd_deferred = false;
    if (rc_bind == -EBUSY) {
        char cur_udc[128];
        if (read_trimmed_line(udc_path, cur_udc, sizeof(cur_udc)) == 0 &&
            cur_udc[0] != '\0' && strcmp(cur_udc, "none") != 0) {
            rc_bind = 0;
            busy_already_bound = true;
        }
    } else if (rc_bind == -EBADFD) {
        bool hdcd_alive = is_hdcd_process_alive(root, cached_hdcd_pid);
        if (hdcd_alive || hdc_ready) {
            ebadfd_deferred = true;
        } else if (in_rescue_window && has_ffs && path_exists(ln_ffs) &&
                   ((allow_acm_link && has_acm) || has_extra)) {
            (void)unlink(ln_ffs);
            if (pulse_ms > 0) usleep(50000);
            rc_bind = ops_write_udc(ops, udc_path, udc_line);
            acm_fallback = true;
        }
    } else if (rc_bind != 0 && rc_bind != -ENODEV && has_ffs && path_exists(ln_ffs)) {
        bool hdcd_alive = is_hdcd_process_alive(root, cached_hdcd_pid);
        if (in_rescue_window && !hdc_ready && !hdcd_alive) {
            (void)unlink(ln_ffs);
            if (pulse_ms > 0) usleep(50000);
            if ((allow_acm_link && has_acm) || has_extra) {
                rc_bind = ops_write_udc(ops, udc_path, udc_line);
                acm_fallback = true;
            }
        }
    }
    if (out_ebadfd_deferred) *out_ebadfd_deferred = ebadfd_deferred;
    if (out_busy_already_bound) *out_busy_already_bound = busy_already_bound;

    char msg[384];
    snprintf(msg, sizeof(msg),
             "rebind reason=%s udc=%s unbind_rc=%d bind_rc=%d hdc_ready=%d has_ffs=%d mode=%s extra=%s acm_fallback=%d busy_ok=%d ebadfd_defer=%d",
             reason, udc_name, rc_unbind, rc_bind, hdc_ready ? 1 : 0,
             has_ffs ? 1 : 0, usb_func_mode_name(want_extra_func),
             (has_extra && extra_name) ? extra_name : "none", acm_fallback ? 1 : 0,
             busy_already_bound ? 1 : 0, ebadfd_deferred ? 1 : 0);
    diag_log(diag_path, msg);
    return rc_bind;
}

static int guard_poll_once_ex(const char *root,
                              const char *udc_name,
                              const char *gadget_dir,
                              uint32_t cooldown_ms,
                              uint32_t pulse_ms,
                              bool dry_run,
                              const char *diag_path,
                              const struct guard_ops *ops,
                              struct guard_state *gs,
                              bool *out_rebound)
{
    if (out_rebound) *out_rebound = false;

    /* 1. Check <root>/sys/class/udc/<udc_name> dir AND Type-C Host mode FIRST.
     *    When xr_usb_depopulate_dwc3() removes dwc3 OR Type-C port0 / extcon1 is in
     *    DFP Host mode (dock / 2-in-1 PD+DAC adapter with VBUS=1), strictly NOOP
     *    without touching gadget/UDC or port0/data_role. */
    bool udc_present = udc_dir_present(root, udc_name);
    char host_reason[48];
    bool host_mode = is_typec_host_mode_active_ex(root, host_reason, sizeof(host_reason));
    sync_ohos_usb_mode_mirror(root, host_mode, dry_run, gs);
    if (!udc_present || host_mode) {
        if (!gs->udc_was_absent ||
            (host_mode && strcmp(gs->last_host_reason, host_reason) != 0)) {
            char msg[256];
            if (host_mode) {
                snprintf(msg, sizeof(msg),
                         "typec_host_mode_noop udc=%s reason=%s udc_present=%d",
                         udc_name, host_reason[0] ? host_reason : "host", udc_present ? 1 : 0);
                snprintf(gs->last_host_reason, sizeof(gs->last_host_reason), "%s", host_reason);
            } else {
                snprintf(msg, sizeof(msg), "udc_absent_noop udc=%s", udc_name);
                gs->last_host_reason[0] = '\0';
            }
            diag_log(diag_path, msg);
        }
        gs->last_rebind_ms = 0ULL;
        gs->retries_in_episode = 0;
        gs->unconf_streak = 0;
        gs->ffs_missing_since_ms = 0ULL;
        gs->unbound_debounce_active = false;
        gs->unbound_since_ms = 0ULL;
        gs->ebadfd_backoff_until_ms = 0ULL;
        gs->ebadfd_defer_streak = 0;
        gs->last_ffs_heal_ms = 0ULL;
        gs->udc_was_absent = true;
        gs->instant_rebind_armed = true;
        gs->initialized = true;
        gs->last_vbus = read_usb_vbus_online(root);
        gs->last_attached = false;
        gs->last_pure_charger = false;
        gs->last_ep1_ready = false;
        return 0;
    }

    if (gs->udc_was_absent) {
        gs->udc_was_absent = false;
        gs->last_host_reason[0] = '\0';
        gs->instant_rebind_armed = true;
        gs->last_rebind_ms = 0ULL;
        gs->retries_in_episode = 0;
        gs->unconf_streak = 0;
        gs->ffs_missing_since_ms = 0ULL;
        gs->unbound_debounce_active = false;
        gs->unbound_since_ms = 0ULL;
        gs->ebadfd_backoff_until_ms = 0ULL;
        gs->ebadfd_defer_streak = 0;
        gs->last_ffs_heal_ms = 0ULL;
    }

    uint64_t now = ops_now_ms(ops);
    uint64_t up_ms = ops_uptime_ms(ops, root);
    bool hdc_enabled = (ops_hdc_usb_mode(ops, root) == 1);
    bool desktop_ready = (ops_desktop_ready(ops, root) == 1);
    int want_extra_func = ops_usb_func_mode(ops, root);
    bool want_rndis_fb = false;
    const char *want_extra_name = resolve_extra_func_name(gadget_dir, want_extra_func, &want_rndis_fb);
    bool extra_matches = extra_func_links_match(gadget_dir, want_extra_func, &want_rndis_fb);

    bool prev_hdc_enabled = gs->last_hdc_enabled;
    int  prev_want_extra  = gs->last_want_extra_func;
    bool was_initialized  = gs->initialized;
    gs->last_hdc_enabled = hdc_enabled;
    gs->last_want_extra_func = want_extra_func;

    char state_path[448], udc_file[448], ep1_path[384], fn_acm[448];
    char ln_acm[448], ln_ffs[448], marker_path[448];
    bool has_acm = false;
    bool has_ffs = false;
    char udc_rel[192];
    snprintf(udc_rel, sizeof(udc_rel), "/sys/class/udc/%s/state", udc_name);
    join_path(state_path, sizeof(state_path), root, udc_rel);
    snprintf(udc_file, sizeof(udc_file), "%s/UDC", gadget_dir);
    join_path(ep1_path, sizeof(ep1_path), root, "/dev/usb-ffs/hdc/ep1");
    snprintf(fn_acm, sizeof(fn_acm), "%s/functions/acm.usb0", gadget_dir);
    join_path(marker_path, sizeof(marker_path), root, DIJUN_USB_GUARD_RETRACT_MARKER_REL);
    resolve_gadget_func_links(gadget_dir, ln_acm, sizeof(ln_acm), &has_acm,
                              ln_ffs, sizeof(ln_ffs), &has_ffs);

    char state[64], bound_udc[128];
    if (read_trimmed_line(state_path, state, sizeof(state)) != 0) {
        snprintf(state, sizeof(state), "unknown");
    }
    if (read_trimmed_line(udc_file, bound_udc, sizeof(bound_udc)) != 0) {
        bound_udc[0] = '\0';
    }
    int vbus = read_usb_vbus_online(root);
    bool ep1_ready = path_exists(ep1_path);
    bool cur_attached = (strcmp(state, "configured") == 0) || is_state_attached_unconfigured(state);
    bool cur_pure_charger = (vbus == 1) && is_pure_charger_connected(root);

    if (was_initialized) {
        bool hdc_changed  = (hdc_enabled != prev_hdc_enabled);
        bool func_changed = (want_extra_func != prev_want_extra);
        bool host_vbus_rise = (gs->last_vbus != 1 && vbus == 1 && !cur_pure_charger);
        bool host_attach_rise = (!gs->last_attached && cur_attached && vbus != 0 && !cur_pure_charger);
        bool left_pure_charger = (gs->last_pure_charger && !cur_pure_charger && vbus == 1);
        bool ep1_ready_rise = (hdc_enabled && !gs->last_ep1_ready && ep1_ready && !cur_pure_charger);
        bool unplugged_edge = (vbus == 0 && !cur_attached) &&
                              (gs->last_vbus == 1 || gs->last_attached);

        if (hdc_changed || func_changed) {
            gs->retries_in_episode = 0;
            gs->unconf_streak = 0;
            gs->last_rebind_ms = 0ULL;
            gs->unbound_debounce_active = false;
            gs->unbound_since_ms = 0ULL;
            gs->ebadfd_backoff_until_ms = 0ULL;
            gs->ebadfd_defer_streak = 0;
            gs->last_ffs_heal_ms = 0ULL;
            if (hdc_changed) {
                gs->ffs_missing_since_ms = 0ULL;
                if (hdc_enabled) {
                    gs->instant_rebind_armed = true;
                }
            }
            if (func_changed && want_extra_func != USB_FUNC_NONE && !cur_pure_charger) {
                gs->instant_rebind_armed = true;
            }
        }
        if (host_vbus_rise || host_attach_rise || left_pure_charger || ep1_ready_rise) {
            gs->retries_in_episode = 0;
            gs->unconf_streak = 0;
            gs->last_rebind_ms = 0ULL;
            gs->ffs_missing_since_ms = 0ULL;
            gs->unbound_debounce_active = false;
            gs->unbound_since_ms = 0ULL;
            gs->ebadfd_backoff_until_ms = 0ULL;
            gs->ebadfd_defer_streak = 0;
            gs->last_ffs_heal_ms = 0ULL;
            if (hdc_enabled) {
                gs->instant_rebind_armed = true;
            }
        } else if (unplugged_edge && gs->retries_in_episode > 0) {
            gs->retries_in_episode = 0;
        }
    }
    gs->last_vbus = vbus;
    gs->last_attached = cur_attached;
    gs->last_pure_charger = cur_pure_charger;
    gs->last_ep1_ready = ep1_ready;
    gs->initialized = true;

    /* ---------------- Branch A: persist.hdc.mode.usb != enable (OFF) ---------------- */
    if (!hdc_enabled) {
        gs->ffs_missing_since_ms = 0ULL;
        gs->unconf_streak = 0;
        gs->unbound_debounce_active = false;
        gs->unbound_since_ms = 0ULL;
        gs->ebadfd_backoff_until_ms = 0ULL;
        gs->ebadfd_defer_streak = 0;
        gs->last_ffs_heal_ms = 0ULL;
        bool in_rescue_window = (up_ms < DIJUN_USB_GUARD_RESCUE_WINDOW_MS);
        bool should_retract_serial = (!in_rescue_window && desktop_ready);

        if (want_extra_name != NULL) {
            /* Never disturb fast-charge handshake with UDC rebind pulses on a pure wall charger */
            if (vbus == 1 && is_pure_charger_connected(root)) {
                if (!gs->pure_charger_logged) {
                    char msg[192];
                    snprintf(msg, sizeof(msg), "pure_charger_noop_hdc_off udc=%s state=%s",
                             udc_name, state);
                    diag_log(diag_path, msg);
                    gs->pure_charger_logged = true;
                }
                return 0;
            }
            /* Orthogonal NCM/RNDIS/MTP/PTP while USB debugging stays strictly OFF! */
            bool marker_exists = path_exists(marker_path);
            if (should_retract_serial && !marker_exists && !dry_run) {
                ensure_parent_dirs(marker_path);
                (void)write_create_file(marker_path, "retracted=1\n", 0644);
                gs->serial_retract_count++;
            }
            if (should_retract_serial) {
                gs->serial_retracted = true;
            }
            bool acm_needs_drop = (should_retract_serial && has_acm);
            if (!extra_matches || has_ffs || acm_needs_drop || strcmp(bound_udc, udc_name) != 0) {
                bool used_rndis = false;
                int rc = perform_rebind_pulse_ex(root, gadget_dir, udc_name, bound_udc,
                                                 pulse_ms, dry_run,
                                                 !should_retract_serial /* keep rescue ACM only before retract */,
                                                 false /* strictly unlink ffs.dijunhdc */,
                                                 want_extra_func, in_rescue_window,
                                                 gs->last_hdcd_pid, ops,
                                                 &used_rndis, NULL, NULL,
                                                 diag_path, "hdc_off_orthogonal_usb_func");
                if (has_ffs) gs->off_unlink_count++;
                if (gs->active_usb_func != want_extra_func) gs->usb_func_switch_count++;
                gs->active_usb_func = want_extra_func;
                gs->ncm_fallback_rndis = used_rndis;
                if (out_rebound) *out_rebound = true;
                return rc;
            }
            gs->active_usb_func = want_extra_func;
            gs->ncm_fallback_rndis = want_rndis_fb;
            return 0;
        }

        if (should_retract_serial) {
            bool marker_exists = path_exists(marker_path);
            bool early_dijun_bound = early_dijun_gadget_is_bound(root, gadget_dir);
            if (has_ffs || has_acm || !extra_matches || bound_udc[0] != '\0' || early_dijun_bound || !marker_exists) {
                if (!dry_run) {
                    retire_early_dijun_gadget_if_needed(root, gadget_dir, pulse_ms);
                    if (bound_udc[0] != '\0') {
                        (void)write_text_file(udc_file, "\n");
                        if (pulse_ms > 0) usleep((useconds_t)pulse_ms * 1000u);
                    }
                    unlink_all_ffs_links(gadget_dir);
                    unlink_all_acm_links(gadget_dir);
                    unlink_all_extra_func_links(gadget_dir);
                    ensure_parent_dirs(marker_path);
                    (void)write_create_file(marker_path, "retracted=1\n", 0644);
                }
                if (has_ffs) gs->off_unlink_count++;
                if (gs->active_usb_func != USB_FUNC_NONE) gs->usb_func_switch_count++;
                gs->active_usb_func = USB_FUNC_NONE;
                gs->ncm_fallback_rndis = false;
                gs->serial_retract_count++;
                gs->serial_retracted = true;
                char msg[256];
                snprintf(msg, sizeof(msg),
                         "hdc_off_retract_serial udc=%s up_ms=%llu had_ffs=%d had_acm=%d dry=%d",
                         udc_name, (unsigned long long)up_ms,
                         has_ffs ? 1 : 0, has_acm ? 1 : 0, dry_run ? 1 : 0);
                diag_log(diag_path, msg);
                if (out_rebound) *out_rebound = true;
            } else {
                gs->serial_retracted = true;
                gs->active_usb_func = USB_FUNC_NONE;
                gs->ncm_fallback_rndis = false;
            }
            return 0;
        }

        /* Within first-15s golden rescue window OR desktop not yet ready:
         * Never pulse UDC on a pure wall charger (avoids fast-charge handshake reset). */
        if (vbus == 1 && is_pure_charger_connected(root)) {
            if (!gs->pure_charger_logged) {
                char pmsg[256];
                snprintf(pmsg, sizeof(pmsg),
                         "pure_charger_noop_early_branch_a udc=%s up_ms=%llu has_ffs=%d extra_ok=%d",
                         udc_name, (unsigned long long)up_ms,
                         has_ffs ? 1 : 0, extra_matches ? 1 : 0);
                diag_log(diag_path, pmsg);
                gs->pure_charger_logged = true;
            }
            return 0;
        }
        gs->pure_charger_logged = false;

        /* Physically unlink ffs.dijunhdc if present, but NEVER retract acm.usb0! */
        if (has_ffs || !extra_matches) {
            bool used_rndis = false;
            int rc = perform_rebind_pulse_ex(root, gadget_dir, udc_name, bound_udc,
                                             pulse_ms, dry_run,
                                             true /* keep acm.usb0 rescue window */,
                                             false /* unlink ffs.dijunhdc */,
                                             USB_FUNC_NONE, in_rescue_window,
                                             gs->last_hdcd_pid, ops,
                                             &used_rndis, NULL, NULL,
                                             diag_path, "hdc_off_unlink_ffs_keep_rescue_acm");
            if (has_ffs) gs->off_unlink_count++;
            gs->active_usb_func = USB_FUNC_NONE;
            gs->ncm_fallback_rndis = false;
            if (out_rebound) *out_rebound = true;
            return rc;
        }
        gs->active_usb_func = USB_FUNC_NONE;
        gs->ncm_fallback_rndis = false;
        return 0;
    }

    /* ---------------- Branch B: persist.hdc.mode.usb == enable (ON) ---------------- */
    bool acm_ready = has_acm || (!gs->serial_retracted && path_exists(fn_acm));
    bool udc_bound = (bound_udc[0] != '\0' && strcmp(bound_udc, "none") != 0);
    bool ffs_missing_while_ready = (ep1_ready && !has_ffs);
    bool healthy_active = (strcmp(state, "configured") == 0 &&
                           strcmp(bound_udc, udc_name) == 0 &&
                           !ffs_missing_while_ready &&
                           extra_matches);
    bool healthy_unplugged = (strcmp(state, "not attached") == 0 &&
                              vbus != 1 &&
                              udc_bound &&
                              !ffs_missing_while_ready &&
                              extra_matches);

    /* Healthy active USB connection with ffs + orthogonal func intact -> strictly NOOP, ZERO /proc scan */
    if (healthy_active) {
        gs->ffs_missing_since_ms = 0ULL;
        gs->unbound_debounce_active = false;
        gs->unbound_since_ms = 0ULL;
        gs->ebadfd_backoff_until_ms = 0ULL;
        gs->ebadfd_defer_streak = 0;
        gs->unconf_streak = 0;
        gs->retries_in_episode = 0;
        gs->instant_rebind_armed = false;
        gs->active_usb_func = (want_extra_name != NULL) ? want_extra_func : USB_FUNC_NONE;
        gs->ncm_fallback_rndis = want_rndis_fb;
        return 0;
    }

    /* Physically unplugged while still bound with ffs intact -> strictly NOOP, ZERO /proc scan */
    if (healthy_unplugged) {
        gs->ffs_missing_since_ms = 0ULL;
        gs->unbound_debounce_active = false;
        gs->unbound_since_ms = 0ULL;
        gs->ebadfd_backoff_until_ms = 0ULL;
        gs->ebadfd_defer_streak = 0;
        gs->unconf_streak = 0;
        gs->retries_in_episode = 0;
        gs->instant_rebind_armed = false;
        gs->pure_charger_logged = false;
        gs->active_usb_func = (want_extra_name != NULL) ? want_extra_func : USB_FUNC_NONE;
        gs->ncm_fallback_rndis = want_rndis_fb;
        return 0;
    }

    /* Pure wall charger (DCP/HVDCP/QC/PD_PPS without USB=1 data host):
     * NEVER issue UDC unbind/rebind pulses or role resets that could disturb fast-charge handshake! */
    bool pure_charger = (vbus == 1) && is_pure_charger_connected(root);
    if (pure_charger) {
        if (!gs->pure_charger_logged) {
            char msg[192];
            snprintf(msg, sizeof(msg), "pure_charger_noop udc=%s state=%s bound=%s",
                     udc_name, state, bound_udc[0] ? bound_udc : "none");
            diag_log(diag_path, msg);
            gs->pure_charger_logged = true;
        }
        gs->unconf_streak = 0;
        gs->ffs_missing_since_ms = 0ULL;
        gs->unbound_debounce_active = false;
        gs->unbound_since_ms = 0ULL;
        gs->ebadfd_backoff_until_ms = 0ULL;
        gs->ebadfd_defer_streak = 0;
        return 0;
    }
    gs->pure_charger_logged = false;

    /* Short backoff gate while hdcd is finishing ep0 write after -EBADFD */
    if (gs->ebadfd_backoff_until_ms != 0ULL) {
        if (now < gs->ebadfd_backoff_until_ms) {
            return 0;
        }
        gs->ebadfd_backoff_until_ms = 0ULL;
    }

    /* Track continuous duration of ep1_ready && !has_ffs for 1500ms self-heal debounce */
    if (ffs_missing_while_ready) {
        if (gs->ffs_missing_since_ms == 0ULL) {
            gs->ffs_missing_since_ms = now;
        }
    } else {
        gs->ffs_missing_since_ms = 0ULL;
    }

    /* Track continuous duration of UDC unbound while ready for 400ms anti-race debounce */
    bool unbound_ready_cond = (!udc_bound && (ep1_ready || acm_ready || vbus == 1 || is_state_attached_unconfigured(state)));
    if (unbound_ready_cond && !gs->instant_rebind_armed && !ffs_missing_while_ready) {
        if (!gs->unbound_debounce_active) {
            gs->unbound_debounce_active = true;
            gs->unbound_since_ms = now;
        }
    } else {
        gs->unbound_debounce_active = false;
        gs->unbound_since_ms = 0ULL;
    }

    const char *trigger_reason = NULL;
    bool bypass_cooldown = false;
    bool is_ffs_heal = false;

    if (!extra_matches) {
        trigger_reason = "usb_func_mode_sync";
        bypass_cooldown = true;
    } else if (!udc_bound && gs->instant_rebind_armed && !ffs_missing_while_ready &&
        (ep1_ready || acm_ready || vbus == 1 || is_state_attached_unconfigured(state))) {
        trigger_reason = "udc_reappeared_instant";
        bypass_cooldown = true;
    } else if (ffs_missing_while_ready) {
        uint64_t elapsed_ms = (now >= gs->ffs_missing_since_ms)
                                  ? (now - gs->ffs_missing_since_ms)
                                  : 0ULL;
        if (elapsed_ms >= DIJUN_USB_GUARD_FFS_HEAL_DEBOUNCE_MS) {
            trigger_reason = "ffs_missing_self_heal";
            bypass_cooldown = (gs->last_ffs_heal_ms == 0ULL);
            is_ffs_heal = true;
        } else {
            /* Strictly debounce < 1500ms without triggering premature rebind or /proc scan */
            return 0;
        }
    } else if (unbound_ready_cond) {
        uint64_t u_elapsed = (gs->unbound_debounce_active && now >= gs->unbound_since_ms)
                                 ? (now - gs->unbound_since_ms)
                                 : 0ULL;
        if (u_elapsed >= DIJUN_USB_GUARD_UNBOUND_DEBOUNCE_MS) {
            trigger_reason = "udc_unbound_while_ready";
        } else {
            gs->unconf_streak = 0;
            return 0;
        }
    } else {
        /* Only probe hdcd PID on actual unhealthy recovery paths (never in healthy steady state) */
        int hdcd_pid = -1;
        if (gs->last_hdcd_pid > 0 && probe_cached_hdcd_pid(root, gs->last_hdcd_pid)) {
            hdcd_pid = gs->last_hdcd_pid;
        } else if (gs->last_proc_scan_ms == 0ULL || now < gs->last_proc_scan_ms ||
                   (now - gs->last_proc_scan_ms) >= 15000ULL) {
            hdcd_pid = find_hdcd_pid(root);
            gs->proc_scan_count++;
            gs->last_proc_scan_ms = now;
        } else {
            hdcd_pid = gs->last_hdcd_pid;
        }
        bool hdcd_restarted = (hdcd_pid > 0 && gs->last_hdcd_pid > 0 && hdcd_pid != gs->last_hdcd_pid);
        if (hdcd_restarted) {
            gs->retries_in_episode = 0;
        }
        gs->last_hdcd_pid = hdcd_pid;

        if (hdcd_restarted && (vbus == 1 || is_state_attached_unconfigured(state) || !udc_bound)) {
            trigger_reason = "hdcd_restarted_unconfigured";
            bypass_cooldown = true;
        } else if (is_state_attached_unconfigured(state)) {
            gs->unconf_streak++;
            if (gs->unconf_streak >= 2) {
                trigger_reason = "udc_wedged_unconfigured";
            }
        } else {
            gs->unconf_streak = 0;
        }
    }

    if (!trigger_reason) {
        return 0;
    }

    if (is_ffs_heal) {
        uint32_t ffs_cd_ms = (cooldown_ms < DIJUN_USB_GUARD_FFS_HEAL_COOLDOWN_MS)
                                 ? cooldown_ms
                                 : DIJUN_USB_GUARD_FFS_HEAL_COOLDOWN_MS;
        if (!bypass_cooldown && gs->last_ffs_heal_ms != 0ULL &&
            now >= gs->last_ffs_heal_ms && (now - gs->last_ffs_heal_ms) < (uint64_t)ffs_cd_ms) {
            return 0;
        }
    } else if (!bypass_cooldown && gs->last_rebind_ms != 0ULL &&
               now >= gs->last_rebind_ms && (now - gs->last_rebind_ms) < (uint64_t)cooldown_ms) {
        return 0;
    }
    if (gs->retries_in_episode >= DIJUN_USB_GUARD_MAX_RETRIES) {
        return 0;
    }

    bool allow_acm = !(gs->serial_retracted || (desktop_ready && up_ms >= DIJUN_USB_GUARD_RESCUE_WINDOW_MS && !has_acm));
    bool in_rescue_window = (up_ms < DIJUN_USB_GUARD_RESCUE_WINDOW_MS);
    bool used_rndis = false;
    bool ebadfd_deferred = false;
    bool busy_already_bound = false;
    int rc = perform_rebind_pulse_ex(root, gadget_dir, udc_name, bound_udc,
                                     pulse_ms, dry_run, allow_acm, true,
                                     want_extra_func, in_rescue_window,
                                     gs->last_hdcd_pid, ops,
                                     &used_rndis, &ebadfd_deferred, &busy_already_bound,
                                     diag_path, trigger_reason);
    uint64_t after_ms = ops_now_ms(ops);
    if (ebadfd_deferred) {
        gs->ebadfd_defer_count++;
        gs->ebadfd_defer_streak++;
        if (gs->ebadfd_defer_streak < DIJUN_USB_GUARD_EBADFD_MAX_DEFERS) {
            gs->ebadfd_backoff_until_ms = after_ms + DIJUN_USB_GUARD_EBADFD_BACKOFF_MS;
            return rc;
        }
        gs->ebadfd_backoff_until_ms = 0ULL;
        gs->ebadfd_defer_streak = 0;
    } else {
        gs->ebadfd_backoff_until_ms = 0ULL;
        gs->ebadfd_defer_streak = 0;
    }
    if (busy_already_bound) {
        gs->busy_already_bound_count++;
        gs->unbound_debounce_active = false;
        gs->unbound_since_ms = 0ULL;
        gs->unconf_streak = 0;
        gs->instant_rebind_armed = false;
        if (is_ffs_heal) {
            gs->ffs_missing_since_ms = 0ULL;
        }
        if (out_rebound) *out_rebound = false;
        return 0;
    }
    gs->last_rebind_ms = after_ms;
    gs->retries_in_episode++;
    gs->unconf_streak = 0;
    gs->unbound_debounce_active = false;
    gs->unbound_since_ms = 0ULL;
    gs->instant_rebind_armed = false;
    if (gs->active_usb_func != ((want_extra_name != NULL) ? want_extra_func : USB_FUNC_NONE)) {
        gs->usb_func_switch_count++;
    }
    gs->active_usb_func = (want_extra_name != NULL) ? want_extra_func : USB_FUNC_NONE;
    gs->ncm_fallback_rndis = used_rndis;
    if (is_ffs_heal) {
        gs->ffs_heal_count++;
        gs->ffs_missing_since_ms = 0ULL;
        gs->last_ffs_heal_ms = after_ms;
    }
    if (out_rebound) *out_rebound = true;
    return rc;
}

static int guard_poll_once(const char *root,
                           const char *udc_name,
                           const char *gadget_dir,
                           uint32_t cooldown_ms,
                           uint32_t pulse_ms,
                           bool dry_run,
                           const char *diag_path,
                           struct guard_state *gs,
                           bool *out_rebound)
{
    return guard_poll_once_ex(root, udc_name, gadget_dir, cooldown_ms, pulse_ms,
                              dry_run, diag_path, NULL, gs, out_rebound);
}

/* #10B: Screen-off adaptive backoff helper (fail-open to screen_on=1 when status missing
 * or when panel backlight is actively >0 in case perf_daemon stalled). */
static int usb_guard_read_screen_on(const char *root)
{
    char val[32];
    if (read_text_kv_file(root, "/data/vendor/dijun/perf_daemon.status",
                          "screen_on", val, sizeof(val))) {
        if (strcmp(val, "0") == 0) {
            char bri_path[448], bri_buf[32];
            join_path(bri_path, sizeof(bri_path), root,
                      "/sys/class/backlight/panel0-backlight/brightness");
            if (read_trimmed_line(bri_path, bri_buf, sizeof(bri_buf)) == 0) {
                char *end = NULL;
                long bri = strtol(bri_buf, &end, 10);
                if (end != bri_buf && bri > 0L) {
                    return 1;
                }
            }
            return 0;
        }
        if (strcmp(val, "1") == 0) return 1;
    }
    return 1;
}

__attribute__((unused)) static uint32_t usb_guard_compute_sleep_ms(const char *root,
                                           const char *udc_name,
                                           uint32_t base_interval_ms,
                                           const struct guard_state *gs,
                                           int check_loops)
{
    if (gs && gs->ebadfd_backoff_until_ms != 0ULL) {
        return (base_interval_ms > (uint32_t)DIJUN_USB_GUARD_EBADFD_BACKOFF_MS)
                   ? (uint32_t)DIJUN_USB_GUARD_EBADFD_BACKOFF_MS
                   : base_interval_ms;
    }
    if (gs && gs->unbound_debounce_active) {
        return (base_interval_ms > 200u) ? 200u : base_interval_ms;
    }
    if (gs && (gs->ffs_missing_since_ms != 0ULL || gs->unconf_streak > 0 || gs->instant_rebind_armed)) {
        return (base_interval_ms > 500u) ? 500u : base_interval_ms;
    }
    if (check_loops > 0) {
        return base_interval_ms;
    }
    if (usb_guard_read_screen_on(root) != 0) {
        return base_interval_ms;
    }
    char udc_rel[192], state_path[448], state[64];
    snprintf(udc_rel, sizeof(udc_rel), "/sys/class/udc/%s/state",
             (udc_name && udc_name[0]) ? udc_name : DIJUN_USB_DEFAULT_UDC);
    join_path(state_path, sizeof(state_path), root, udc_rel);
    if (read_trimmed_line(state_path, state, sizeof(state)) != 0) {
        snprintf(state, sizeof(state), "not attached");
    }
    if (is_state_attached_unconfigured(state)) {
        return base_interval_ms;
    }
    int vbus = read_usb_vbus_online(root);
    if (vbus == 0 && (strcmp(state, "not attached") == 0 || strcmp(state, "suspended") == 0)) {
        return (30000u > base_interval_ms) ? 30000u : base_interval_ms;
    }
    if (strcmp(state, "configured") == 0 || vbus == 1) {
        return (15000u > base_interval_ms) ? 15000u : base_interval_ms;
    }
    return base_interval_ms;
}

#ifndef DIJUN_USB_GUARD_UNIT_TEST
static int usb_guard_open_uevent_fd(void)
{
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, DIJUN_UDC_NETLINK_KOBJECT_UEVENT);
    if (fd < 0) return -1;
    int rcvbuf = 256 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    struct dijun_udc_sockaddr_nl nl;
    memset(&nl, 0, sizeof(nl));
    nl.nl_family = AF_NETLINK;
    nl.nl_groups = 1u;
    if (bind(fd, (struct sockaddr *)&nl, sizeof(nl)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool usb_guard_uevent_relevant(const char *buf, ssize_t len)
{
    /* R4P10 P2-01: strictly bounded NUL-delimited netlink parsing; reject truncated packets */
    if (!buf || len <= 0 || buf[len - 1] != '\0') return false;
    size_t ulen = (size_t)len;
    size_t off = 0U;
    while (off < ulen) {
        const char *s = buf + off;
        const char *nul = (const char *)memchr(s, '\0', ulen - off);
        if (!nul) return false;
        size_t slen = (size_t)(nul - s);
        if (strstr(s, "SUBSYSTEM=udc") != NULL ||
            strstr(s, "SUBSYSTEM=usb") != NULL ||
            strstr(s, "SUBSYSTEM=typec") != NULL ||
            strstr(s, "SUBSYSTEM=extcon") != NULL ||
            strstr(s, "power_supply") != NULL ||
            strstr(s, "dwc3") != NULL) {
            return true;
        }
        off += slen + 1U;
    }
    return false;
}

static bool usb_guard_inotify_relevant(const char *name)
{
    if (!name || !name[0]) return false;
    return (strcmp(name, "perf_daemon.status") == 0 ||
            strcmp(name, "usb_func_mode") == 0 ||
            strcmp(name, "desktop_ready") == 0);
}

static int usb_guard_open_inotify_fd(const char *root)
{
    char wdir[448];
    join_path(wdir, sizeof(wdir), root, "/data/vendor/dijun");
    if (!is_canonical_safe_path(wdir)) return -1;
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd < 0) return -1;
    if (inotify_add_watch(fd, wdir, IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}
#endif

#ifndef DIJUN_USB_GUARD_UNIT_TEST
int main(int argc, char **argv)
{
    const char *root = "";
    const char *override_udc = "";
    const char *override_gadget = "";
    const char *override_lock = "";
    const char *diag_path = "/data/vendor/dijun/usb_udc_guard.log";
    uint32_t interval_ms = 2000u;
    uint32_t cooldown_ms = 10000u;
    uint32_t pulse_ms = 250u;
    int check_loops = 0;
    bool check_once = false;
    bool dry_run = false;
    bool unbind_udc_only = false;

    for (int i = 1; i < argc; ++i) {
        if (strncmp(argv[i], "--root=", 7) == 0) {
            root = argv[i] + 7;
        } else if (strncmp(argv[i], "--udc=", 6) == 0) {
            override_udc = argv[i] + 6;
        } else if (strncmp(argv[i], "--gadget=", 9) == 0) {
            override_gadget = argv[i] + 9;
        } else if (strncmp(argv[i], "--lock-file=", 12) == 0) {
            override_lock = argv[i] + 12;
        } else if (strncmp(argv[i], "--diag=", 7) == 0) {
            diag_path = argv[i] + 7;
        } else if (strncmp(argv[i], "--interval-ms=", 14) == 0) {
            interval_ms = (uint32_t)strtoul(argv[i] + 14, NULL, 10);
        } else if (strncmp(argv[i], "--cooldown-ms=", 14) == 0) {
            cooldown_ms = (uint32_t)strtoul(argv[i] + 14, NULL, 10);
        } else if (strncmp(argv[i], "--pulse-ms=", 11) == 0) {
            pulse_ms = (uint32_t)strtoul(argv[i] + 11, NULL, 10);
        } else if (strncmp(argv[i], "--loops=", 8) == 0) {
            check_loops = atoi(argv[i] + 8);
        } else if (strcmp(argv[i], "--check-once") == 0) {
            check_once = true;
        } else if (strcmp(argv[i], "--unbind-udc") == 0) {
            unbind_udc_only = true;
        } else if (strcmp(argv[i], "--daemon") == 0) {
            check_once = false;
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = true;
        }
    }
    if (unbind_udc_only) {
        char gdir[384], ufile[448], cur[128];
        if (!detect_gadget_dir(root, override_gadget, gdir, sizeof(gdir))) return 0;
        snprintf(ufile, sizeof(ufile), "%s/UDC", gdir);
        if (read_trimmed_line(ufile, cur, sizeof(cur)) == 0 && cur[0] != '\0') {
            (void)write_text_file(ufile, "\n");
        }
        return 0;
    }
    if (interval_ms < 200u) interval_ms = 200u;

    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    char udc_name[128], gadget_dir[384];
    if (!detect_udc_name(root, override_udc, udc_name, sizeof(udc_name))) {
        char udc_root[384];
        struct stat st;
        join_path(udc_root, sizeof(udc_root), root, "/sys/class/udc");
        if (stat(udc_root, &st) == 0 && S_ISDIR(st.st_mode)) {
            snprintf(udc_name, sizeof(udc_name), "%s", DIJUN_USB_DEFAULT_UDC);
        } else {
            diag_log(diag_path, "startup_skip reason=no_udc_found");
            return check_once ? 2 : 0;
        }
    }
    if (!detect_gadget_dir(root, override_gadget, gadget_dir, sizeof(gadget_dir))) {
        diag_log(diag_path, "startup_skip reason=no_gadget_found");
        return check_once ? 3 : 0;
    }

    int lock_fd = -1;
    if (!check_once) {
        int lrc = acquire_singleton_lock_ex(root, override_lock, &lock_fd);
        if (lrc == 1) {
            diag_log(diag_path, "startup_skip reason=singleton_lock_held");
            return 0;
        }
        if (lrc < 0) {
            char msg[192];
            snprintf(msg, sizeof(msg), "startup_fail reason=singleton_lock_error rc=%d", lrc);
            diag_log(diag_path, msg);
            return 1;
        }
    }

    {
        char msg[320];
        snprintf(msg, sizeof(msg), "startup udc=%s gadget=%s interval_ms=%u cooldown_ms=%u dry=%d",
                 udc_name, gadget_dir, interval_ms, cooldown_ms, dry_run ? 1 : 0);
        diag_log(diag_path, msg);
    }

    struct guard_state gs;
    memset(&gs, 0, sizeof(gs));

    if (check_once) {
        bool rebound = false;
        int rc = guard_poll_once(root, udc_name, gadget_dir, cooldown_ms, pulse_ms,
                                 dry_run, diag_path, &gs, &rebound);
        printf("USB_UDC_GUARD_ONCE udc=%s rebound=%d rc=%d\n", udc_name, rebound ? 1 : 0, rc);
        return (rc == 0) ? 0 : 1;
    }

    if (pipe(g_sig_pipe) == 0) {
        for (int k = 0; k < 2; ++k) {
            int fl = fcntl(g_sig_pipe[k], F_GETFL, 0);
            if (fl >= 0) (void)fcntl(g_sig_pipe[k], F_SETFL, fl | O_NONBLOCK);
            (void)fcntl(g_sig_pipe[k], F_SETFD, FD_CLOEXEC);
        }
    }

    int uevent_fd = usb_guard_open_uevent_fd();
    int ino_fd = usb_guard_open_inotify_fd(root);

    int iter = 0;
    while (!g_stop) {
        bool rebound = false;
        (void)guard_poll_once(root, udc_name, gadget_dir, cooldown_ms, pulse_ms,
                              dry_run, diag_path, &gs, &rebound);
        iter++;
        if (check_loops > 0 && iter >= check_loops) {
            break;
        }
        if (uevent_fd < 0) {
            uevent_fd = usb_guard_open_uevent_fd();
        }
        if (ino_fd < 0) {
            ino_fd = usb_guard_open_inotify_fd(root);
        }
        /* #10B Event-driven sleep: 30s screen-off unplugged / 15s steady / 2s screen-on / 500ms debounce,
         * waking in <1ms on USB/power_supply netlink uevent or perf_daemon.status inotify! */
        uint32_t sleep_target = usb_guard_compute_sleep_ms(root, udc_name, interval_ms, &gs, check_loops);
        uint64_t deadline = mono_ms() + (uint64_t)sleep_target;
        while (!g_stop) {
            uint64_t cur_ms = mono_ms();
            if (cur_ms >= deadline) break;
            uint64_t rem = deadline - cur_ms;
            int wait_ms = (rem > 60000ULL) ? 60000 : (int)rem;
            struct pollfd pfds[3];
            nfds_t nfds = 0;
            int sig_idx = -1, uev_idx = -1, ino_idx = -1;
            if (g_sig_pipe[0] >= 0) {
                sig_idx = (int)nfds;
                pfds[nfds].fd = g_sig_pipe[0];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
            if (uevent_fd >= 0) {
                uev_idx = (int)nfds;
                pfds[nfds].fd = uevent_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
            if (ino_fd >= 0) {
                ino_idx = (int)nfds;
                pfds[nfds].fd = ino_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
            if (nfds == 0) {
                struct timespec ts;
                ts.tv_sec = wait_ms / 1000;
                ts.tv_nsec = (long)(wait_ms % 1000) * 1000000L;
                (void)nanosleep(&ts, NULL);
                break;
            }
            int pr = poll(pfds, nfds, wait_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) break;
            if (sig_idx >= 0 && (pfds[sig_idx].revents & POLLIN) != 0) break;
            bool wake_now = false;
            if (uev_idx >= 0 && (pfds[uev_idx].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0) {
                if ((pfds[uev_idx].revents & POLLNVAL) != 0) {
                    close(uevent_fd);
                    uevent_fd = -1;
                    wake_now = true;
                } else {
                    char ubuf[2048];
                    for (;;) {
                        ssize_t ur = recv(uevent_fd, ubuf, sizeof(ubuf), MSG_DONTWAIT);
                        if (ur > 0) {
                            if (usb_guard_uevent_relevant(ubuf, ur)) wake_now = true;
                            continue;
                        }
                        if (ur < 0 && errno == EINTR) continue;
                        if (ur < 0 && errno == ENOBUFS) {
                            /* Netlink buffer overrun -> clear sk_err & re-evaluate immediately */
                            wake_now = true;
                            continue;
                        }
                        if (ur < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                        close(uevent_fd);
                        uevent_fd = -1;
                        wake_now = true;
                        break;
                    }
                }
            }
            if (ino_idx >= 0 && (pfds[ino_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                close(ino_fd);
                ino_fd = -1;
                break;
            }
            if (ino_idx >= 0 && (pfds[ino_idx].revents & POLLIN) != 0) {
                char ibuf[1024] __attribute__((aligned(__alignof__(struct inotify_event))));
                bool watch_lost = false;
                ssize_t nr;
                while ((nr = read(ino_fd, ibuf, sizeof(ibuf))) > 0) {
                    size_t off = 0u;
                    while (off + sizeof(struct inotify_event) <= (size_t)nr) {
                        const struct inotify_event *ev =
                            (const struct inotify_event *)(const void *)(ibuf + off);
                        size_t step = sizeof(struct inotify_event) + (size_t)ev->len;
                        if (step == 0u || off + step > (size_t)nr) break;
                        if ((ev->mask & IN_IGNORED) != 0u) watch_lost = true;
                        if (ev->len > 0u && usb_guard_inotify_relevant(ev->name)) wake_now = true;
                        off += step;
                    }
                }
                if (watch_lost) {
                    close(ino_fd);
                    ino_fd = -1;
                    break;
                }
            }
            if (wake_now) break;
        }
    }
    if (ino_fd >= 0) close(ino_fd);
    if (uevent_fd >= 0) close(uevent_fd);
    if (lock_fd >= 0) close(lock_fd);
    if (g_sig_pipe[0] >= 0) {
        close(g_sig_pipe[0]);
        g_sig_pipe[0] = -1;
    }
    if (g_sig_pipe[1] >= 0) {
        close(g_sig_pipe[1]);
        g_sig_pipe[1] = -1;
    }
    return 0;
}
#endif /* DIJUN_USB_GUARD_UNIT_TEST */
