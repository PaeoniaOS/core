/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "dijun_gpu_router.h"
#include "dijun_hybris_lazy.h"
#include "dijun_mali_trace.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#ifdef DIJUN_ROUTER_ENABLE_TEST_MIRROR_ENV
#include <sys/auxv.h>
#endif
#include <unistd.h>

static pthread_mutex_t g_autofb_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_angle_triad_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_angle_triad_state = DIJUN_ANGLE_TRIAD_UNDECIDED;
static void *g_angle_triad_vk = NULL;
static void *g_angle_triad_gles = NULL;
static void *g_angle_triad_egl = NULL;
static char g_angle_triad_reason[64];

int dijun_angle_triad_resolve_once(int auto_fallback_allowed,
                                   const char *self_probe_sym,
                                   const void *addr_in_self,
                                   void **out_vk_hdl,
                                   void **out_gles_hdl,
                                   void **out_egl_hdl,
                                   char *out_reason,
                                   size_t reason_cap) {
    pthread_mutex_lock(&g_angle_triad_lock);
    if (g_angle_triad_state == DIJUN_ANGLE_TRIAD_UNDECIDED) {
        void *vk_h = NULL;
        void *gles_h = NULL;
        void *egl_h = NULL;
        g_angle_triad_reason[0] = '\0';
        if (dijun_angle_open_triad(self_probe_sym, addr_in_self,
                                   &vk_h, &gles_h, &egl_h,
                                   g_angle_triad_reason, sizeof(g_angle_triad_reason)) == 0) {
            g_angle_triad_vk = vk_h;
            g_angle_triad_gles = gles_h;
            g_angle_triad_egl = egl_h;
            g_angle_triad_state = DIJUN_ANGLE_TRIAD_READY;
        } else {
            if (g_angle_triad_reason[0] == '\0') {
                snprintf(g_angle_triad_reason, sizeof(g_angle_triad_reason), "angle_load_failed");
            }
            g_angle_triad_state = auto_fallback_allowed
                ? DIJUN_ANGLE_TRIAD_FALLBACK_MALI
                : DIJUN_ANGLE_TRIAD_FAIL_CLOSED;
        }
    }
    int st = g_angle_triad_state;
    if (out_vk_hdl) *out_vk_hdl = g_angle_triad_vk;
    if (out_gles_hdl) *out_gles_hdl = g_angle_triad_gles;
    if (out_egl_hdl) *out_egl_hdl = g_angle_triad_egl;
    if (out_reason && reason_cap) {
        snprintf(out_reason, reason_cap, "%s", g_angle_triad_reason);
    }
    pthread_mutex_unlock(&g_angle_triad_lock);
    return st;
}

void dijun_angle_triad_reset_for_test(void) {
    pthread_mutex_lock(&g_angle_triad_lock);
    if (g_angle_triad_egl) {
        dlclose(g_angle_triad_egl);
        g_angle_triad_egl = NULL;
    }
    if (g_angle_triad_gles) {
        dlclose(g_angle_triad_gles);
        g_angle_triad_gles = NULL;
    }
    if (g_angle_triad_vk) {
        dlclose(g_angle_triad_vk);
        g_angle_triad_vk = NULL;
    }
    g_angle_triad_reason[0] = '\0';
    g_angle_triad_state = DIJUN_ANGLE_TRIAD_UNDECIDED;
    pthread_mutex_unlock(&g_angle_triad_lock);
}

static void trim_ws(char *s) {
    if (!s) return;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) {
        s[--n] = '\0';
    }
    size_t start = 0;
    while (s[start] && isspace((unsigned char)s[start])) {
        start++;
    }
    if (start > 0) {
        memmove(s, s + start, n - start + 1U);
    }
}

static int validate_abs_path(const char *path) {
    if (!path || path[0] != '/') return -EINVAL;
    size_t len = strlen(path);
    if (len < 2U || len >= 512U) return -EINVAL;
    if (path[len - 1U] == '/') return -EINVAL;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20U || c == 0x7fU) return -EINVAL;
    }
    const char *p = path + 1;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t clen = slash ? (size_t)(slash - p) : strlen(p);
        if (clen == 0U || clen > 255U) return -EINVAL;
        if ((clen == 1U && p[0] == '.') ||
            (clen == 2U && p[0] == '.' && p[1] == '.')) {
            return -EINVAL;
        }
        if (!slash) break;
        p = slash + 1;
    }
    return 0;
}

/* Walk ancestor directories with O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC so
 * execute-only (0771/0711) parents such as /data/vendor never fail with EACCES. */
static int open_parent_dir_opath(const char *abs_path, char *out_leaf, size_t leaf_cap) {
    if (!out_leaf || leaf_cap < 2U) return -EINVAL;
    if (validate_abs_path(abs_path) != 0) return -EINVAL;

    int dirfd = open("/", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) return -errno;

    const char *p = abs_path + 1;
    for (;;) {
        const char *slash = strchr(p, '/');
        if (!slash) {
            size_t llen = strlen(p);
            if (llen == 0U || llen >= leaf_cap || llen > 255U) {
                close(dirfd);
                return -ENAMETOOLONG;
            }
            memcpy(out_leaf, p, llen + 1U);
            return dirfd;
        }
        size_t clen = (size_t)(slash - p);
        char comp[256];
        if (clen == 0U || clen >= sizeof(comp)) {
            close(dirfd);
            return -EINVAL;
        }
        memcpy(comp, p, clen);
        comp[clen] = '\0';

        int next = openat(dirfd, comp, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int saved_err = errno;
        close(dirfd);
        if (next < 0) return -saved_err;
        dirfd = next;
        p = slash + 1;
    }
}

int dijun_router_open_reg_nofollow_ro(const char *abs_path) {
    char leaf[256];
    int dirfd = open_parent_dir_opath(abs_path, leaf, sizeof(leaf));
    if (dirfd < 0) return dirfd;

    /* Pre-check without following symlinks so we never invoke .open() on devices or FIFOs */
    struct stat pre_st;
    if (fstatat(dirfd, leaf, &pre_st, AT_SYMLINK_NOFOLLOW) != 0) {
        int saved_err = errno;
        close(dirfd);
        return -saved_err;
    }
    if (S_ISLNK(pre_st.st_mode)) {
        close(dirfd);
        return -ELOOP;
    }
    if (!S_ISREG(pre_st.st_mode)) {
        close(dirfd);
        return S_ISDIR(pre_st.st_mode) ? -EISDIR : -EINVAL;
    }

    int fd = openat(dirfd, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int saved_err = errno;
    close(dirfd);
    if (fd < 0) return -saved_err;

    struct stat st;
    if (fstat(fd, &st) != 0) {
        saved_err = errno;
        close(fd);
        return -saved_err;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return S_ISDIR(st.st_mode) ? -EISDIR : -EINVAL;
    }
    return fd;
}

/* Read a regular file fd into caller buffer (capacity >= max_bytes + 2).
 * Rejects oversized files (> max_bytes) and any embedded NUL byte. */
static int read_reg_fd_bounded(int fd, char *buf, size_t max_bytes, size_t *out_len) {
    if (fd < 0 || !buf || !out_len) return -EINVAL;
    *out_len = 0U;

    struct stat st;
    if (fstat(fd, &st) != 0) return -errno;
    if (!S_ISREG(st.st_mode)) return -EINVAL;
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) return -EFBIG;

    size_t total = 0U;
    size_t limit = max_bytes + 1U;
    while (total < limit) {
        ssize_t r = read(fd, buf + total, limit - total);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (r == 0) break;
        total += (size_t)r;
        if (total > max_bytes) return -EFBIG;
    }
    if (total > 0U && memchr(buf, '\0', total) != NULL) {
        return -EINVAL;
    }
    buf[total] = '\0';
    *out_len = total;
    return 0;
}

static int write_all_fd(int fd, const char *buf, size_t len) {
    size_t pos = 0U;
    while (pos < len) {
        ssize_t w = write(fd, buf + pos, len - pos);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (w == 0) return -EIO;
        pos += (size_t)w;
    }
    return 0;
}

static ssize_t read_once_eintr(int fd, char *buf, size_t cap) {
    ssize_t n;
    do {
        n = read(fd, buf, cap);
    } while (n < 0 && errno == EINTR);
    return n;
}

static void read_cur_proc_name(char *out, size_t cap) {
    if (!out || cap == 0) return;
    snprintf(out, cap, "unknown");
    int fd = open("/proc/self/cmdline", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        char buf[256];
        ssize_t n = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
                        ? read_once_eintr(fd, buf, sizeof(buf) - 1U)
                        : -1;
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            if (buf[0] != '\0') {
                const char *base = strrchr(buf, '/');
                snprintf(out, cap, "%s", base ? base + 1 : buf);
                return;
            }
        }
    }
    fd = open("/proc/self/comm", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        char buf[128];
        ssize_t n = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
                        ? read_once_eintr(fd, buf, sizeof(buf) - 1U)
                        : -1;
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            trim_ws(buf);
            if (buf[0] != '\0') {
                snprintf(out, cap, "%s", buf);
            }
        }
    }
}

static int parse_strict_bool(const char *val, int *out_bool) {
    if (!val || !out_bool) return 0;
    if (strcmp(val, "1") == 0 || strcmp(val, "true") == 0) {
        *out_bool = 1;
        return 1;
    }
    if (strcmp(val, "0") == 0 || strcmp(val, "false") == 0) {
        *out_bool = 0;
        return 1;
    }
    return 0;
}

static int is_valid_utf8_bytes(const unsigned char *p, size_t len) {
    size_t i = 0U;
    while (i < len) {
        unsigned char c = p[i];
        if (c < 0x80U) {
            i++;
        } else if (c >= 0xC2U && c <= 0xDFU) {
            if (i + 1U >= len || (p[i + 1U] & 0xC0U) != 0x80U) return 0;
            i += 2U;
        } else if (c >= 0xE0U && c <= 0xEFU) {
            if (i + 2U >= len) return 0;
            unsigned char c1 = p[i + 1U];
            unsigned char c2 = p[i + 2U];
            if ((c1 & 0xC0U) != 0x80U || (c2 & 0xC0U) != 0x80U) return 0;
            if (c == 0xE0U && c1 < 0xA0U) return 0;
            if (c == 0xEDU && c1 >= 0xA0U) return 0;
            i += 3U;
        } else if (c >= 0xF0U && c <= 0xF4U) {
            if (i + 3U >= len) return 0;
            unsigned char c1 = p[i + 1U];
            unsigned char c2 = p[i + 2U];
            unsigned char c3 = p[i + 3U];
            if ((c1 & 0xC0U) != 0x80U || (c2 & 0xC0U) != 0x80U || (c3 & 0xC0U) != 0x80U) return 0;
            if (c == 0xF0U && c1 < 0x90U) return 0;
            if (c == 0xF4U && c1 > 0x8FU) return 0;
            i += 4U;
        } else {
            return 0;
        }
    }
    return 1;
}

static int validate_conf_encoding(const char *buf, size_t len) {
    if (!buf) return 0;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)buf[i];
        if (c == 0x7fU || (c < 0x20U && c != '\n' && c != '\r' && c != '\t')) {
            return 0;
        }
    }
    return is_valid_utf8_bytes((const unsigned char *)buf, len);
}

static int validate_rule_pattern(const char *pat) {
    if (!pat || !pat[0]) return 0;
    size_t len = strlen(pat);
    if (len >= 128U) return 0;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)pat[i];
        if (c <= 0x20U || c == 0x7fU || c == '/' || c == '\\' || c == '#') return 0;
    }
    if (strstr(pat, "..") != NULL) return 0;
    return is_valid_utf8_bytes((const unsigned char *)pat, len);
}

static int parse_engine_str_strict(const char *s,
                                   int allow_auto,
                                   dijun_gpu_engine_t *out_eng,
                                   int *out_auto) {
    if (out_auto) *out_auto = 0;
    if (!s || !s[0] || !out_eng) return 0;
    if (strcmp(s, "panvk") == 0 || strcmp(s, "panvk_kbase") == 0 || strcmp(s, "fallback") == 0) {
        *out_eng = DIJUN_ENGINE_PANVK_FALLBACK;
        return 1;
    }
    if (strcmp(s, "angle") == 0 || strcmp(s, "angle_panvk") == 0) {
        *out_eng = DIJUN_ENGINE_ANGLE_PANVK;
        return 1;
    }
    if (strcmp(s, "mali") == 0 || strcmp(s, "mali_only") == 0 || strcmp(s, "mali_hybris") == 0) {
        *out_eng = DIJUN_ENGINE_MALI_HYBRIS;
        return 1;
    }
    if (allow_auto && strcmp(s, "auto") == 0) {
        *out_eng = DIJUN_ENGINE_MALI_HYBRIS;
        if (out_auto) *out_auto = 1;
        return 1;
    }
    return 0;
}

static dijun_gpu_engine_t parse_engine_str(const char *s, int *out_auto) {
    /* Default to Mali-G925 primary with ZERO silent fallback.
     * Only explicit "auto" enables auto_fallback by default unless overridden. */
    dijun_gpu_engine_t eng = DIJUN_ENGINE_MALI_HYBRIS;
    (void)parse_engine_str_strict(s, 1, &eng, out_auto);
    return eng;
}

int dijun_router_check_fallback_flag(const char *opt_flag_path) {
    const char *fp = (opt_flag_path && opt_flag_path[0]) ? opt_flag_path : NULL;
    if (!fp) {
        const char *ep = getenv("DIJUN_GPU_FALLBACK_FLAG");
        fp = (ep && ep[0]) ? ep : DIJUN_GPU_FALLBACK_FLAG_DEFAULT;
    }
    int fd = dijun_router_open_reg_nofollow_ro(fp);
    if (fd < 0) return 0;

    char buf[DIJUN_GPU_FALLBACK_FLAG_MAX_BYTES + 2U];
    size_t n = 0U;
    int rc = read_reg_fd_bounded(fd, buf, DIJUN_GPU_FALLBACK_FLAG_MAX_BYTES, &n);
    close(fd);
    if (rc != 0 || n == 0U) return 0;

    trim_ws(buf);
    if (strcmp(buf, "1") == 0 || strcmp(buf, "true") == 0 ||
        strcmp(buf, "panvk") == 0 || strcmp(buf, "fallback") == 0) {
        return 1;
    }
    return 0;
}

/* Specificity score: exact (3000+len) > prefix (2000+len) > legacy substr (1000+len) > '*' (1).
 * New rules (angle_proc/panvk_proc/mali_proc/proc=) pass allow_legacy_substr=0 so bare names
 * match strictly by exact equality and trailing '*' matches by prefix only. */
static int match_proc_rule_score(const char *proc, const char *pattern, int allow_legacy_substr) {
    if (!proc || !proc[0] || !validate_rule_pattern(pattern)) return 0;
    if (strcmp(pattern, "*") == 0) return 1;
    if (strncmp(pattern, "exact:", 6) == 0) {
        const char *lit = pattern + 6;
        if (!lit[0] || strchr(lit, '*') != NULL) return 0;
        return (strcmp(proc, lit) == 0) ? (3000 + (int)strlen(lit)) : 0;
    }
    if (strncmp(pattern, "prefix:", 7) == 0) {
        const char *lit = pattern + 7;
        size_t plen = strlen(lit);
        if (plen == 0U || strchr(lit, '*') != NULL) return 0;
        return (strncmp(proc, lit, plen) == 0) ? (2000 + (int)plen) : 0;
    }
    const char *star = strchr(pattern, '*');
    if (star) {
        /* Only a single trailing '*' wildcard is supported for prefix matching */
        if (star[1] != '\0' || star == pattern) return 0;
        size_t plen = (size_t)(star - pattern);
        return (strncmp(proc, pattern, plen) == 0) ? (2000 + (int)plen) : 0;
    }
    if (strcmp(proc, pattern) == 0) {
        return 3000 + (int)strlen(pattern);
    }
    if (allow_legacy_substr && strstr(proc, pattern) != NULL) {
        return 1000 + (int)strlen(pattern);
    }
    return 0;
}

static const char *resolve_autofb_list_path(const char *opt_list_path) {
    if (opt_list_path && opt_list_path[0]) return opt_list_path;
    const char *ep = getenv("DIJUN_GPU_AUTO_FALLBACK_LIST");
    return (ep && ep[0]) ? ep : DIJUN_GPU_AUTO_FALLBACK_LIST_DEFAULT;
}

static const char *resolve_sentinel_dir(void) {
    const char *ep = getenv("DIJUN_GPU_SENTINEL_DIR");
    return (ep && ep[0]) ? ep : DIJUN_GPU_SENTINEL_DIR_DEFAULT;
}

static void sanitize_proc_token(const char *proc, char *out, size_t cap) {
    if (!out || cap == 0) return;
    if (!proc || !proc[0]) proc = "unknown";
    size_t j = 0;
    for (size_t i = 0; proc[i] && j + 1 < cap; ++i) {
        unsigned char c = (unsigned char)proc[i];
        if (isalnum(c) || c == '.' || c == '_' || c == '-') {
            out[j++] = (char)c;
        } else {
            out[j++] = '_';
        }
    }
    out[j] = '\0';
}

static int is_listed_unlocked(const char *list_path, const char *proc_name) {
    if (!list_path || !proc_name || !proc_name[0]) return 0;
    int fd = dijun_router_open_reg_nofollow_ro(list_path);
    if (fd < 0) return 0;

    char *raw = (char *)malloc(DIJUN_GPU_CONF_MAX_BYTES + 2U);
    if (!raw) {
        close(fd);
        return 0;
    }
    size_t rlen = 0U;
    int rc = read_reg_fd_bounded(fd, raw, DIJUN_GPU_CONF_MAX_BYTES, &rlen);
    close(fd);
    if (rc != 0) {
        free(raw);
        return 0;
    }

    int hit = 0;
    const char *cur = raw;
    const char *end = raw + rlen;
    while (cur < end) {
        const char *nl = (const char *)memchr(cur, '\n', (size_t)(end - cur));
        size_t llen = nl ? (size_t)(nl - cur) : (size_t)(end - cur);
        if (llen > 0U && llen < 256U) {
            char line[256];
            memcpy(line, cur, llen);
            line[llen] = '\0';
            char *hash = strchr(line, '#');
            if (hash) *hash = '\0';
            /* Format allows optional "<proc_name> <reason>" or plain "<proc_name>" */
            trim_ws(line);
            if (line[0] != '\0') {
                char *sp = line;
                while (*sp && !isspace((unsigned char)*sp)) sp++;
                *sp = '\0';
                if (strcmp(line, proc_name) == 0) {
                    hit = 1;
                    break;
                }
            }
        }
        if (!nl) break;
        cur = nl + 1;
    }
    free(raw);
    return hit;
}

int dijun_router_is_auto_fallback_listed(const char *opt_list_path, const char *proc_name) {
    const char *lp = resolve_autofb_list_path(opt_list_path);
    pthread_mutex_lock(&g_autofb_lock);
    int hit = is_listed_unlocked(lp, proc_name);
    pthread_mutex_unlock(&g_autofb_lock);
    return hit;
}

int dijun_router_record_auto_fallback(const char *opt_list_path,
                                      const char *proc_name,
                                      const char *why) {
    if (!proc_name || !proc_name[0]) return -EINVAL;
    size_t proc_len = strlen(proc_name);
    /* Enforce proc_name[128] ABI bound so formatted record ALWAYS fits under 256B line reader limit */
    if (proc_len == 0U || proc_len >= 128U) return -EINVAL;
    for (size_t i = 0U; i < proc_len; ++i) {
        unsigned char c = (unsigned char)proc_name[i];
        if (c <= 0x20U || c == 0x7fU || c == '#' || isspace(c)) {
            return -EINVAL;
        }
    }
    /* Reserve room for " # " (3B) + '\n' (1B) + '\0' (1B) with llen <= 254 < 256 */
    size_t max_why = 250U - proc_len;
    char clean_why[128];
    if (max_why >= sizeof(clean_why)) {
        max_why = sizeof(clean_why) - 1U;
    }
    const char *raw_why = (why && why[0]) ? why : "auto_fallback";
    size_t wi = 0U;
    for (size_t i = 0U; raw_why[i] != '\0' && wi < max_why; ++i) {
        unsigned char c = (unsigned char)raw_why[i];
        clean_why[wi++] = (c < 0x20U || c == 0x7fU) ? ' ' : (char)c;
    }
    clean_why[wi] = '\0';

    const char *lp = resolve_autofb_list_path(opt_list_path);
    pthread_mutex_lock(&g_autofb_lock);
    if (is_listed_unlocked(lp, proc_name)) {
        pthread_mutex_unlock(&g_autofb_lock);
        return 0;
    }
    char leaf[256];
    int dirfd = open_parent_dir_opath(lp, leaf, sizeof(leaf));
    if (dirfd < 0) {
        pthread_mutex_unlock(&g_autofb_lock);
        return dirfd;
    }
    struct stat pre_st;
    if (fstatat(dirfd, leaf, &pre_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(pre_st.st_mode)) {
            close(dirfd);
            pthread_mutex_unlock(&g_autofb_lock);
            return -ELOOP;
        }
        if (!S_ISREG(pre_st.st_mode)) {
            close(dirfd);
            pthread_mutex_unlock(&g_autofb_lock);
            return S_ISDIR(pre_st.st_mode) ? -EISDIR : -EINVAL;
        }
    } else if (errno != ENOENT) {
        int saved_err = errno;
        close(dirfd);
        pthread_mutex_unlock(&g_autofb_lock);
        return -saved_err;
    }
    int fd = openat(dirfd, leaf,
                    O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                    0644);
    int saved_err = errno;
    close(dirfd);
    if (fd < 0) {
        pthread_mutex_unlock(&g_autofb_lock);
        return -saved_err;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        pthread_mutex_unlock(&g_autofb_lock);
        return -EINVAL;
    }
    char rec[256];
    int n = snprintf(rec, sizeof(rec), "%s # %s\n", proc_name, clean_why);
    if (n <= 0 || (size_t)n >= sizeof(rec)) {
        close(fd);
        pthread_mutex_unlock(&g_autofb_lock);
        return -EINVAL;
    }
    size_t wn = (size_t)n;
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)DIJUN_GPU_CONF_MAX_BYTES - wn) {
        close(fd);
        pthread_mutex_unlock(&g_autofb_lock);
        return -EFBIG;
    }
    int wrc = write_all_fd(fd, rec, wn);
    close(fd);
    pthread_mutex_unlock(&g_autofb_lock);
    if (wrc != 0) return wrc;
    dijun_trace_logf("ROUTER_AUTOFB", 0, "persisted proc=%s list=%s reason=%s",
                     proc_name, lp, clean_why);
    return 0;
}

void dijun_router_eval(const char *opt_conf_path,
                       const char *opt_proc_override,
                       dijun_router_decision_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->configured_mode = DIJUN_ENGINE_MALI_HYBRIS;
    out->selected_engine = DIJUN_ENGINE_MALI_HYBRIS;
    out->auto_fallback_allowed = 0;

    if (opt_proc_override && opt_proc_override[0]) {
        snprintf(out->proc_name, sizeof(out->proc_name), "%s", opt_proc_override);
    } else {
        read_cur_proc_name(out->proc_name, sizeof(out->proc_name));
    }

    const char *conf_path = opt_conf_path;
    int explicit_conf = (opt_conf_path && opt_conf_path[0]) ? 1 : 0;
    if (!explicit_conf) {
        const char *ep = getenv("DIJUN_GPU_CONF");
        if (ep && ep[0]) {
            conf_path = ep;
            explicit_conf = 1;
        } else {
            conf_path = DIJUN_GPU_CONF_DEFAULT;
        }
    }
    snprintf(out->config_path, sizeof(out->config_path), "%s", conf_path);
    snprintf(out->reason, sizeof(out->reason), "default_mali_primary");

    /* Explicit DIJUN_MALI_TRACE env var takes precedence over gpu_engine.conf */
    const char *env_trace = getenv("DIJUN_MALI_TRACE");
    if (env_trace != NULL) {
        int tb = 0;
        dijun_trace_set_enabled(parse_strict_bool(env_trace, &tb) ? tb : 0);
    }

    /* Priority 1: DIJUN_GPU_ENGINE environment variable */
    const char *env_eng = getenv("DIJUN_GPU_ENGINE");
    if (env_eng && env_eng[0]) {
        int allow_fb = 0;
        dijun_gpu_engine_t eng = parse_engine_str(env_eng, &allow_fb);
        out->configured_mode = (strcmp(env_eng, "auto") == 0) ? DIJUN_ENGINE_AUTO : eng;
        out->selected_engine = eng;
        out->auto_fallback_allowed = allow_fb;
        snprintf(out->reason, sizeof(out->reason), "env_DIJUN_GPU_ENGINE=%s", env_eng);
        return;
    }

    /* Priority 2: Explicit reversible fallback flag file (/data/vendor/dijun/mali_hybris/fallback
     * or env DIJUN_GPU_FALLBACK_FLAG). Ignored safely if directory, symlink, FIFO, or invalid. */
    if (dijun_router_check_fallback_flag(NULL)) {
        out->configured_mode = DIJUN_ENGINE_PANVK_FALLBACK;
        out->selected_engine = DIJUN_ENGINE_PANVK_FALLBACK;
        out->auto_fallback_allowed = 0;
        out->fallback_triggered = 1;
        snprintf(out->reason, sizeof(out->reason), "explicit_fallback_flag");
        return;
    }

    /* Priority 3: Config file parsing via hardened O_PATH/O_NOFOLLOW/O_NONBLOCK open.
     * Supports: default=mali|mali_only|mali_hybris|panvk|angle|auto, auto_fallback=0|1|false|true,
     * angle_proc=..., panvk_proc=..., mali_proc=..., proc=<pattern>:<engine>,
     * fallback_proc=..., primary_proc=..., trace=0|1|false|true */
#ifndef DIJUN_ROUTER_ENABLE_TEST_MIRROR_ENV
    int used_mirror = 0;
#endif
    int cfd = dijun_router_open_reg_nofollow_ro(conf_path);
    if (cfd < 0 && !explicit_conf) {
        const char *mpath = DIJUN_GPU_CONF_ISO_MIRROR;
#ifdef DIJUN_ROUTER_ENABLE_TEST_MIRROR_ENV
        if (getauxval(AT_SECURE) == 0UL) {
            const char *mp_env = getenv(DIJUN_GPU_CONF_MIRROR_ENV);
            if (mp_env && mp_env[0]) {
                mpath = mp_env;
            }
        }
#endif
        cfd = dijun_router_open_reg_nofollow_ro(mpath);
        if (cfd >= 0) {
            snprintf(out->config_path, sizeof(out->config_path), "%s", mpath);
#ifndef DIJUN_ROUTER_ENABLE_TEST_MIRROR_ENV
            used_mirror = 1;
#endif
        }
    }
    if (cfd < 0 && !explicit_conf) {
        cfd = dijun_router_open_reg_nofollow_ro(DIJUN_GPU_CONF_VENDOR);
        if (cfd >= 0) {
            snprintf(out->config_path, sizeof(out->config_path), "%s", DIJUN_GPU_CONF_VENDOR);
        }
    }
    if (cfd >= 0) {
        struct stat cst;
        if (fstat(cfd, &cst) != 0 || !S_ISREG(cst.st_mode) ||
            (cst.st_mode & (S_IWOTH | S_ISUID | S_ISGID)) != 0
#ifndef DIJUN_ROUTER_ENABLE_TEST_MIRROR_ENV
            || (used_mirror && cst.st_uid != 0U)
#endif
            ) {
            close(cfd);
            snprintf(out->reason, sizeof(out->reason), "conf_bad_mode");
            dijun_trace_logf("ROUTER_CONF", -EPERM, "rejected config with unsafe mode");
            return;
        }
        char *raw = (char *)malloc(DIJUN_GPU_CONF_MAX_BYTES + 2U);
        size_t rlen = 0U;
        int rrc = raw ? read_reg_fd_bounded(cfd, raw, DIJUN_GPU_CONF_MAX_BYTES, &rlen) : -ENOMEM;
        close(cfd);
        if (rrc != 0) {
            free(raw);
            snprintf(out->reason, sizeof(out->reason),
                     (rrc == -EFBIG) ? "conf_too_large" : "conf_read_error");
            dijun_trace_logf("ROUTER_CONF", rrc, "rejected config read rc=%d", rrc);
            return;
        }
        if (!validate_conf_encoding(raw, rlen)) {
            free(raw);
            snprintf(out->reason, sizeof(out->reason), "conf_invalid_encoding");
            dijun_trace_logf("ROUTER_CONF", -EINVAL, "rejected config with invalid UTF-8/control bytes");
            return;
        }
        if (rrc == 0) {
            int conf_auto_explicit = 0;
            int conf_auto_val = 0;
            int default_mali_only = 0;
            int default_is_auto = 0;
            int invalid_default = 0;
            dijun_gpu_engine_t default_eng = DIJUN_ENGINE_MALI_HYBRIS;
            char default_reason[128];
            snprintf(default_reason, sizeof(default_reason), "default_mali_primary");

            int best_score = 0;
            int best_rank = 0; /* 3=fallback_proc deny-list, 2=explicit v2 rule, 1=primary_proc */
            dijun_gpu_engine_t best_eng = DIJUN_ENGINE_MALI_HYBRIS;
            char best_reason[128];
            best_reason[0] = '\0';

            const char *cur = raw;
            const char *end = raw + rlen;
            while (cur < end) {
                const char *nl = (const char *)memchr(cur, '\n', (size_t)(end - cur));
                size_t llen = nl ? (size_t)(nl - cur) : (size_t)(end - cur);
                if (llen > 0U && llen < 256U) {
                    char line[256];
                    memcpy(line, cur, llen);
                    line[llen] = '\0';
                    char *hash = strchr(line, '#');
                    if (hash) *hash = '\0';
                    trim_ws(line);
                    char *eq = (line[0] != '\0') ? strchr(line, '=') : NULL;
                    if (eq) {
                        *eq = '\0';
                        char *key = line;
                        char *val = eq + 1;
                        trim_ws(key);
                        trim_ws(val);

                        if (strcmp(key, "trace") == 0) {
                            if (getenv("DIJUN_MALI_TRACE") == NULL) {
                                int tb = 0;
                                if (parse_strict_bool(val, &tb)) {
                                    dijun_trace_set_enabled(tb);
                                }
                            }
                        } else if (strcmp(key, "auto_fallback") == 0) {
                            int ab = 0;
                            conf_auto_explicit = 1;
                            /* Fail-closed: malformed value disables silent fallback */
                            conf_auto_val = parse_strict_bool(val, &ab) ? ab : 0;
                        } else if (strcmp(key, "default") == 0) {
                            int def_auto = 0;
                            dijun_gpu_engine_t parsed = DIJUN_ENGINE_MALI_HYBRIS;
                            if (parse_engine_str_strict(val, 1, &parsed, &def_auto)) {
                                default_eng = parsed;
                                default_mali_only = (strcmp(val, "mali_only") == 0);
                                default_is_auto = def_auto;
                                invalid_default = 0;
                                snprintf(default_reason, sizeof(default_reason), "conf_default=%s", val);
                            } else {
                                default_eng = DIJUN_ENGINE_MALI_HYBRIS;
                                default_mali_only = 1;
                                default_is_auto = 0;
                                invalid_default = 1;
                                snprintf(default_reason, sizeof(default_reason), "conf_invalid_default");
                                dijun_trace_logf("ROUTER_CONF", -EINVAL, "invalid default engine token");
                            }
                        } else if (strcmp(key, "fallback_proc") == 0) {
                            int sc = match_proc_rule_score(out->proc_name, val, 1);
                            if (sc > 0 && (sc > best_score || (sc == best_score && 3 > best_rank))) {
                                best_score = sc;
                                best_rank = 3;
                                best_eng = DIJUN_ENGINE_PANVK_FALLBACK;
                                snprintf(best_reason, sizeof(best_reason), "conf_fallback_proc=%s", val);
                            }
                        } else if (strcmp(key, "primary_proc") == 0) {
                            int sc = match_proc_rule_score(out->proc_name, val, 1);
                            if (sc > 0 && (sc > best_score || (sc == best_score && 1 > best_rank))) {
                                best_score = sc;
                                best_rank = 1;
                                best_eng = DIJUN_ENGINE_MALI_HYBRIS;
                                snprintf(best_reason, sizeof(best_reason), "conf_primary_proc=%s", val);
                            }
                        } else if (strcmp(key, "angle_proc") == 0) {
                            int sc = match_proc_rule_score(out->proc_name, val, 0);
                            if (sc > 0 && (sc > best_score || (sc == best_score && 2 >= best_rank))) {
                                best_score = sc;
                                best_rank = 2;
                                best_eng = DIJUN_ENGINE_ANGLE_PANVK;
                                snprintf(best_reason, sizeof(best_reason), "conf_angle_proc=%s", val);
                            }
                        } else if (strcmp(key, "panvk_proc") == 0) {
                            int sc = match_proc_rule_score(out->proc_name, val, 0);
                            if (sc > 0 && (sc > best_score || (sc == best_score && 2 >= best_rank))) {
                                best_score = sc;
                                best_rank = 2;
                                best_eng = DIJUN_ENGINE_PANVK_FALLBACK;
                                snprintf(best_reason, sizeof(best_reason), "conf_panvk_proc=%s", val);
                            }
                        } else if (strcmp(key, "mali_proc") == 0) {
                            int sc = match_proc_rule_score(out->proc_name, val, 0);
                            if (sc > 0 && (sc > best_score || (sc == best_score && 2 >= best_rank))) {
                                best_score = sc;
                                best_rank = 2;
                                best_eng = DIJUN_ENGINE_MALI_HYBRIS;
                                snprintf(best_reason, sizeof(best_reason), "conf_mali_proc=%s", val);
                            }
                        } else if (strcmp(key, "proc") == 0) {
                            char *colon = strrchr(val, ':');
                            if (colon) {
                                *colon = '\0';
                                char *pat = val;
                                char *eng_s = colon + 1;
                                trim_ws(pat);
                                trim_ws(eng_s);
                                dijun_gpu_engine_t p_eng = DIJUN_ENGINE_MALI_HYBRIS;
                                int dummy_auto = 0;
                                if (parse_engine_str_strict(eng_s, 0, &p_eng, &dummy_auto)) {
                                    int sc = match_proc_rule_score(out->proc_name, pat, 0);
                                    if (sc > 0 && (sc > best_score || (sc == best_score && 2 >= best_rank))) {
                                        best_score = sc;
                                        best_rank = 2;
                                        best_eng = p_eng;
                                        snprintf(best_reason, sizeof(best_reason),
                                                 "conf_proc=%s:%s", pat, eng_s);
                                    }
                                }
                            }
                        }
                    }
                }
                if (!nl) break;
                cur = nl + 1;
            }

            if (best_score > 0) {
                out->configured_mode = best_eng;
                out->selected_engine = best_eng;
                snprintf(out->reason, sizeof(out->reason), "%s", best_reason);
            } else {
                out->configured_mode = default_is_auto ? DIJUN_ENGINE_AUTO : default_eng;
                out->selected_engine = default_eng;
                snprintf(out->reason, sizeof(out->reason), "%s", default_reason);
            }

            /* Order-independent final auto_fallback settlement (zero silent fallback by default) */
            if (out->selected_engine == DIJUN_ENGINE_PANVK_FALLBACK) {
                out->auto_fallback_allowed = 0;
            } else if (out->selected_engine == DIJUN_ENGINE_ANGLE_PANVK) {
                out->auto_fallback_allowed = conf_auto_explicit ? conf_auto_val : 0;
            } else if (best_score > 0) {
                out->auto_fallback_allowed = conf_auto_explicit ? conf_auto_val : (default_is_auto ? 1 : 0);
            } else if (invalid_default || default_mali_only) {
                out->auto_fallback_allowed = 0;
            } else if (default_is_auto) {
                out->auto_fallback_allowed = conf_auto_explicit ? conf_auto_val : 1;
            } else {
                out->auto_fallback_allowed = conf_auto_explicit ? conf_auto_val : 0;
            }
        }
        free(raw);
    }

    /* Check persistent auto-fallback list ONLY when auto_fallback is explicitly permitted */
    if (out->selected_engine == DIJUN_ENGINE_MALI_HYBRIS &&
        out->auto_fallback_allowed &&
        dijun_router_is_auto_fallback_listed(NULL, out->proc_name)) {
        out->selected_engine = DIJUN_ENGINE_PANVK_FALLBACK;
        out->fallback_triggered = 1;
        snprintf(out->reason, sizeof(out->reason), "auto_fallback_list");
    }
}

void dijun_router_mark_fallback(dijun_router_decision_t *decision, const char *why) {
    if (!decision) return;
    decision->selected_engine = DIJUN_ENGINE_PANVK_FALLBACK;
    decision->fallback_triggered = 1;
    snprintf(decision->reason, sizeof(decision->reason), "fallback:%s", why ? why : "mali_err");
    dijun_trace_logf("ROUTER_FB", -1, "proc=%s reason=%s",
                     decision->proc_name, decision->reason);
    if (decision->auto_fallback_allowed && decision->proc_name[0]) {
        (void)dijun_router_record_auto_fallback(NULL, decision->proc_name, why ? why : "mali_err");
    }
}

void dijun_router_mark_mali_fallback(dijun_router_decision_t *decision, const char *why) {
    if (!decision) return;
    decision->selected_engine = DIJUN_ENGINE_MALI_HYBRIS;
    decision->fallback_triggered = 1;
    snprintf(decision->reason, sizeof(decision->reason), "fallback_mali:%s", why ? why : "oss_err");
    dijun_trace_logf("ROUTER_FB_MALI", 0, "proc=%s reason=%s",
                     decision->proc_name, decision->reason);
}

int dijun_router_begin_mali_init(dijun_router_decision_t *decision) {
    if (!decision || decision->selected_engine != DIJUN_ENGINE_MALI_HYBRIS ||
        !decision->auto_fallback_allowed || !decision->proc_name[0]) {
        return 0;
    }
    const char *sdir = resolve_sentinel_dir();
    if (validate_abs_path(sdir) != 0) {
        return 0;
    }

    char sp_leaf[256];
    int pfd = open_parent_dir_opath(sdir, sp_leaf, sizeof(sp_leaf));
    if (pfd >= 0) {
        (void)mkdirat(pfd, sp_leaf, 0755);
        close(pfd);
    }

    char tok[128];
    char spath[512];
    sanitize_proc_token(decision->proc_name, tok, sizeof(tok));
    int sn = snprintf(spath, sizeof(spath), "%s/%s.pending", sdir, tok);
    if (sn <= 0 || (size_t)sn >= sizeof(spath)) {
        return 0;
    }

    pthread_mutex_lock(&g_autofb_lock);
    char leaf[256];
    int dirfd = open_parent_dir_opath(spath, leaf, sizeof(leaf));
    if (dirfd < 0) {
        pthread_mutex_unlock(&g_autofb_lock);
        return 0;
    }
    int prev_crashes = 0;
    struct stat pre_st;
    int pre_exists = (fstatat(dirfd, leaf, &pre_st, AT_SYMLINK_NOFOLLOW) == 0);
    if (pre_exists && !S_ISREG(pre_st.st_mode)) {
        close(dirfd);
        pthread_mutex_unlock(&g_autofb_lock);
        return 0;
    }
    int rfd = pre_exists ? openat(dirfd, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC) : -1;
    if (rfd >= 0) {
        char cbuf[34];
        size_t n = 0U;
        if (read_reg_fd_bounded(rfd, cbuf, 31U, &n) == 0 && n > 0U) {
            trim_ws(cbuf);
            char *ep = NULL;
            errno = 0;
            long v = strtol(cbuf, &ep, 10);
            if (errno == 0 && ep != cbuf && *ep == '\0' && v > 0 && v < 1000) {
                prev_crashes = (int)v;
            }
        }
        close(rfd);
    }
    if (prev_crashes >= 2) {
        (void)unlinkat(dirfd, leaf, 0);
        close(dirfd);
        pthread_mutex_unlock(&g_autofb_lock);
        dijun_router_mark_fallback(decision, "crash_sentinel_2x");
        return 1;
    }
    int wfd = openat(dirfd, leaf,
                     O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                     0644);
    if (wfd >= 0) {
        struct stat wst;
        if (fstat(wfd, &wst) == 0 && S_ISREG(wst.st_mode)) {
            char wbuf[32];
            int len = snprintf(wbuf, sizeof(wbuf), "%d\n", prev_crashes + 1);
            if (len > 0) {
                (void)write_all_fd(wfd, wbuf, (size_t)len);
            }
        }
        close(wfd);
    }
    close(dirfd);
    pthread_mutex_unlock(&g_autofb_lock);
    return 0;
}

void dijun_router_end_mali_init(dijun_router_decision_t *decision, int success, const char *why) {
    if (!decision) return;
    if (decision->proc_name[0]) {
        const char *sdir = resolve_sentinel_dir();
        if (validate_abs_path(sdir) == 0) {
            char tok[128];
            char spath[512];
            sanitize_proc_token(decision->proc_name, tok, sizeof(tok));
            int sn = snprintf(spath, sizeof(spath), "%s/%s.pending", sdir, tok);
            if (sn > 0 && (size_t)sn < sizeof(spath)) {
                pthread_mutex_lock(&g_autofb_lock);
                char leaf[256];
                int dirfd = open_parent_dir_opath(spath, leaf, sizeof(leaf));
                if (dirfd >= 0) {
                    (void)unlinkat(dirfd, leaf, 0);
                    close(dirfd);
                }
                pthread_mutex_unlock(&g_autofb_lock);
            }
        }
    }
    if (!success) {
        if (decision->auto_fallback_allowed) {
            dijun_router_mark_fallback(decision, why ? why : "mali_init_failed");
        } else {
            snprintf(decision->reason, sizeof(decision->reason), "mali_fail:%s",
                     why ? why : "mali_init_failed");
            dijun_trace_logf("ROUTER_MALI_FAIL", -1, "proc=%s reason=%s action=fail_closed",
                             decision->proc_name, decision->reason);
        }
    }
}

const char *dijun_router_engine_name(dijun_gpu_engine_t eng) {
    switch (eng) {
    case DIJUN_ENGINE_MALI_HYBRIS:    return "mali_hybris";
    case DIJUN_ENGINE_PANVK_FALLBACK: return "panvk_kbase";
    case DIJUN_ENGINE_ANGLE_PANVK:    return "angle_panvk";
    default:                          return "auto";
    }
}

/* =========================================================================
 * VkSemaphore zero-eviction growing open-addressing + 64-bucket state ledger
 * Inline 64 * 64 = 4096 baseline slots (zero heap allocation for typical
 * workloads); dynamically doubles per bucket on load >= 70% (rehashes in
 * place when dominated by tombstones). Never evicts live entries and never
 * synthesizes eventfd(1) for untracked or non-exportable semaphores.
 * ========================================================================= */

#define SEM_LEDGER_BUCKETS      64U
#define SEM_BUCKET_INLINE_SLOTS 64U /* 64 * 64 = 4096 inline baseline slots */
#define SEM_BUCKET_MAX_SLOTS    (1U << 20)

enum sem_slot_tag {
    SEM_SLOT_EMPTY     = 0,
    SEM_SLOT_OCCUPIED  = 1,
    SEM_SLOT_TOMBSTONE = 2
};

typedef struct sem_ledger_slot {
    uint64_t          handle;
    dijun_sem_state_t state;
    int               exportable;
    uint8_t           tag;
} sem_ledger_slot_t;

typedef struct sem_ledger_bucket {
    pthread_mutex_t    lock;
    sem_ledger_slot_t *slots; /* NULL -> use inline_slots */
    uint32_t           cap;   /* 0 -> SEM_BUCKET_INLINE_SLOTS */
    uint32_t           live;
    uint32_t           tombstones;
    sem_ledger_slot_t  inline_slots[SEM_BUCKET_INLINE_SLOTS];
} sem_ledger_bucket_t;

#define SEM_B1 { PTHREAD_MUTEX_INITIALIZER, NULL, 0U, 0U, 0U, {{0}} }
#define SEM_B8 SEM_B1, SEM_B1, SEM_B1, SEM_B1, SEM_B1, SEM_B1, SEM_B1, SEM_B1
static sem_ledger_bucket_t g_sem_buckets[SEM_LEDGER_BUCKETS] = {
    SEM_B8, SEM_B8, SEM_B8, SEM_B8, SEM_B8, SEM_B8, SEM_B8, SEM_B8,
};
#undef SEM_B8
#undef SEM_B1

static inline uint64_t sem_mix64(uint64_t h) {
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}

static inline sem_ledger_slot_t *bucket_storage(sem_ledger_bucket_t *b, uint32_t *out_cap) {
    if (b->slots != NULL && b->cap >= SEM_BUCKET_INLINE_SLOTS) {
        *out_cap = b->cap;
        return b->slots;
    }
    *out_cap = SEM_BUCKET_INLINE_SLOTS;
    return b->inline_slots;
}

static sem_ledger_slot_t *bucket_find_unlocked(sem_ledger_bucket_t *b, uint64_t h, uint64_t hv) {
    uint32_t cap = 0U;
    sem_ledger_slot_t *arr = bucket_storage(b, &cap);
    uint32_t start = (uint32_t)((hv >> 6) & (cap - 1U));
    for (uint32_t step = 0; step < cap; ++step) {
        uint32_t idx = (start + step) & (cap - 1U);
        uint8_t tag = arr[idx].tag;
        if (tag == SEM_SLOT_EMPTY) {
            return NULL;
        }
        if (tag == SEM_SLOT_OCCUPIED && arr[idx].handle == h) {
            return &arr[idx];
        }
    }
    return NULL;
}

static int bucket_rehash_unlocked(sem_ledger_bucket_t *b) {
    uint32_t old_cap = 0U;
    sem_ledger_slot_t *old_arr = bucket_storage(b, &old_cap);
    uint32_t new_cap = (b->live * 10U < old_cap * 4U) ? old_cap : (old_cap * 2U);
    if (new_cap < SEM_BUCKET_INLINE_SLOTS) new_cap = SEM_BUCKET_INLINE_SLOTS;
    if (new_cap > SEM_BUCKET_MAX_SLOTS) new_cap = SEM_BUCKET_MAX_SLOTS;
    if (new_cap == old_cap && b->tombstones == 0U) {
        return 0;
    }

    if (new_cap == SEM_BUCKET_INLINE_SLOTS && b->slots == NULL) {
        sem_ledger_slot_t tmp[SEM_BUCKET_INLINE_SLOTS];
        memcpy(tmp, b->inline_slots, sizeof(tmp));
        memset(b->inline_slots, 0, sizeof(b->inline_slots));
        for (uint32_t i = 0; i < SEM_BUCKET_INLINE_SLOTS; ++i) {
            if (tmp[i].tag != SEM_SLOT_OCCUPIED) continue;
            uint32_t start = (uint32_t)((sem_mix64(tmp[i].handle) >> 6) & (SEM_BUCKET_INLINE_SLOTS - 1U));
            for (uint32_t step = 0; step < SEM_BUCKET_INLINE_SLOTS; ++step) {
                uint32_t idx = (start + step) & (SEM_BUCKET_INLINE_SLOTS - 1U);
                if (b->inline_slots[idx].tag == SEM_SLOT_EMPTY) {
                    b->inline_slots[idx] = tmp[i];
                    break;
                }
            }
        }
        b->tombstones = 0U;
        return 0;
    }

    sem_ledger_slot_t *new_arr = (sem_ledger_slot_t *)calloc(new_cap, sizeof(sem_ledger_slot_t));
    if (!new_arr) {
        return -ENOMEM;
    }
    for (uint32_t i = 0; i < old_cap; ++i) {
        if (old_arr[i].tag != SEM_SLOT_OCCUPIED) continue;
        uint32_t start = (uint32_t)((sem_mix64(old_arr[i].handle) >> 6) & (new_cap - 1U));
        for (uint32_t step = 0; step < new_cap; ++step) {
            uint32_t idx = (start + step) & (new_cap - 1U);
            if (new_arr[idx].tag == SEM_SLOT_EMPTY) {
                new_arr[idx] = old_arr[i];
                break;
            }
        }
    }
    if (b->slots != NULL) {
        free(b->slots);
    }
    b->slots = new_arr;
    b->cap = new_cap;
    b->tombstones = 0U;
    return 0;
}

void dijun_sem_ledger_reset_all(void) {
    for (size_t i = 0; i < SEM_LEDGER_BUCKETS; ++i) {
        pthread_mutex_lock(&g_sem_buckets[i].lock);
        if (g_sem_buckets[i].slots != NULL) {
            free(g_sem_buckets[i].slots);
            g_sem_buckets[i].slots = NULL;
        }
        g_sem_buckets[i].cap = 0U;
        g_sem_buckets[i].live = 0U;
        g_sem_buckets[i].tombstones = 0U;
        memset(g_sem_buckets[i].inline_slots, 0, sizeof(g_sem_buckets[i].inline_slots));
        pthread_mutex_unlock(&g_sem_buckets[i].lock);
    }
}

void dijun_sem_ledger_track_create(uint64_t sem_handle, int exportable_sync_fd) {
    if (sem_handle == 0ULL) return;
    uint64_t hv = sem_mix64(sem_handle);
    sem_ledger_bucket_t *b = &g_sem_buckets[(uint32_t)(hv & (SEM_LEDGER_BUCKETS - 1U))];

    pthread_mutex_lock(&b->lock);
    sem_ledger_slot_t *existing = bucket_find_unlocked(b, sem_handle, hv);
    if (existing) {
        existing->state = DIJUN_SEM_RESET;
        existing->exportable = exportable_sync_fd ? 1 : 0;
        pthread_mutex_unlock(&b->lock);
        return;
    }

    uint32_t cap = 0U;
    (void)bucket_storage(b, &cap);
    if ((uint64_t)(b->live + b->tombstones + 1U) * 10ULL >= (uint64_t)cap * 7ULL) {
        if (bucket_rehash_unlocked(b) != 0) {
            dijun_trace_logf("SEM_LEDGER_OOM", -ENOMEM,
                             "bucket grow failed cap=%u live=%u; zero-eviction guard active",
                             cap, b->live);
        }
    }

    sem_ledger_slot_t *arr = bucket_storage(b, &cap);
    uint32_t start = (uint32_t)((hv >> 6) & (cap - 1U));
    for (uint32_t step = 0; step < cap; ++step) {
        uint32_t idx = (start + step) & (cap - 1U);
        uint8_t tag = arr[idx].tag;
        if (tag != SEM_SLOT_OCCUPIED) {
            if (tag == SEM_SLOT_TOMBSTONE && b->tombstones > 0U) {
                b->tombstones--;
            }
            arr[idx].handle = sem_handle;
            arr[idx].state = DIJUN_SEM_RESET;
            arr[idx].exportable = exportable_sync_fd ? 1 : 0;
            arr[idx].tag = SEM_SLOT_OCCUPIED;
            b->live++;
            pthread_mutex_unlock(&b->lock);
            return;
        }
    }
    /* Never evict a live entry; untracked handle will forward safely to driver. */
    dijun_trace_logf("SEM_LEDGER_FULL", -ENOMEM,
                     "bucket full cap=%u live=%u sem=%llu not inserted (no eviction)",
                     cap, b->live, (unsigned long long)sem_handle);
    pthread_mutex_unlock(&b->lock);
}

void dijun_sem_ledger_track_destroy(uint64_t sem_handle) {
    if (sem_handle == 0ULL) return;
    uint64_t hv = sem_mix64(sem_handle);
    sem_ledger_bucket_t *b = &g_sem_buckets[(uint32_t)(hv & (SEM_LEDGER_BUCKETS - 1U))];

    pthread_mutex_lock(&b->lock);
    sem_ledger_slot_t *s = bucket_find_unlocked(b, sem_handle, hv);
    if (s) {
        s->handle = 0ULL;
        s->state = DIJUN_SEM_RESET;
        s->exportable = 0;
        s->tag = SEM_SLOT_TOMBSTONE;
        if (b->live > 0U) b->live--;
        b->tombstones++;
    }
    pthread_mutex_unlock(&b->lock);
}

static void sem_ledger_set_state(uint64_t sem_handle, dijun_sem_state_t st) {
    if (sem_handle == 0ULL) return;
    uint64_t hv = sem_mix64(sem_handle);
    sem_ledger_bucket_t *b = &g_sem_buckets[(uint32_t)(hv & (SEM_LEDGER_BUCKETS - 1U))];

    pthread_mutex_lock(&b->lock);
    sem_ledger_slot_t *s = bucket_find_unlocked(b, sem_handle, hv);
    if (s) {
        s->state = st;
    }
    pthread_mutex_unlock(&b->lock);
}

static void sem_ledger_lookup(uint64_t sem_handle, int *out_found, int *out_exportable,
                              dijun_sem_state_t *out_state) {
    if (out_found) *out_found = 0;
    if (out_exportable) *out_exportable = 0;
    if (out_state) *out_state = DIJUN_SEM_RESET;
    if (sem_handle == 0ULL) return;
    uint64_t hv = sem_mix64(sem_handle);
    sem_ledger_bucket_t *b = &g_sem_buckets[(uint32_t)(hv & (SEM_LEDGER_BUCKETS - 1U))];

    pthread_mutex_lock(&b->lock);
    sem_ledger_slot_t *s = bucket_find_unlocked(b, sem_handle, hv);
    if (s) {
        if (out_found) *out_found = 1;
        if (out_exportable) *out_exportable = s->exportable;
        if (out_state) *out_state = s->state;
    }
    pthread_mutex_unlock(&b->lock);
}

void dijun_sem_ledger_on_submit(const uint64_t *wait_sems, uint32_t wait_count,
                                const uint64_t *signal_sems, uint32_t signal_count) {
    for (uint32_t w = 0; wait_sems && w < wait_count; ++w) {
        sem_ledger_set_state(wait_sems[w], DIJUN_SEM_RESET);
    }
    for (uint32_t s = 0; signal_sems && s < signal_count; ++s) {
        sem_ledger_set_state(signal_sems[s], DIJUN_SEM_SIGNALED);
    }
}

dijun_sem_state_t dijun_sem_ledger_query(uint64_t sem_handle, int *out_exportable) {
    dijun_sem_state_t st = DIJUN_SEM_RESET;
    sem_ledger_lookup(sem_handle, NULL, out_exportable, &st);
    return st;
}

int dijun_sem_ledger_export_or_synth_fd(uint64_t sem_handle,
                                        int (*driver_get_fd)(uint64_t sem, int *out_fd, void *ctx),
                                        void *ctx,
                                        int *out_fd,
                                        int *out_was_synthesized) {
    if (!out_fd) return -EINVAL;
    *out_fd = -1;
    if (out_was_synthesized) *out_was_synthesized = 0;

    int found = 0;
    int exp = 0;
    dijun_sem_state_t st = DIJUN_SEM_RESET;
    sem_ledger_lookup(sem_handle, &found, &exp, &st);
    if (found && exp && st == DIJUN_SEM_RESET) {
        int sfd = eventfd(1U, EFD_CLOEXEC | EFD_NONBLOCK);
        if (sfd < 0) {
            return -errno;
        }
        *out_fd = sfd;
        if (out_was_synthesized) *out_was_synthesized = 1;
        dijun_trace_logf("SEM_LEDGER", 0, "RESET exportable sem=%llu -> synth ready fd=%d",
                         (unsigned long long)sem_handle, sfd);
        return 0;
    }
    if (!found) {
        dijun_trace_logf("SEM_LEDGER_MISS", -ENOENT,
                         "untracked sem=%llu; refuse eventfd(1) forge, forward to driver",
                         (unsigned long long)sem_handle);
    } else if (!exp) {
        dijun_trace_logf("SEM_LEDGER_NONEXP", -EINVAL,
                         "non-exportable sem=%llu; refuse eventfd(1) forge, forward to driver",
                         (unsigned long long)sem_handle);
    }

    int fd = -1;
    int rc = driver_get_fd ? driver_get_fd(sem_handle, &fd, ctx) : (found ? -ENOSYS : -ENOENT);
    if (rc == 0) {
        *out_fd = fd;
        if (found) {
            sem_ledger_set_state(sem_handle, DIJUN_SEM_RESET);
        }
        return 0;
    }
    return rc;
}
