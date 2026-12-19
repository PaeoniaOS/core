/* SPDX-License-Identifier: Apache-2.0
 * dijun_nlp_privacy_conf.h - Strict streaming parser and canonical formatter for
 * /data/vendor/dijun/nlp_privacy.conf shared by dijun_ctrl_agent and control_bridge.
 *
 * Contract aligned 1:1 with dijun_nlp_resolver.c (#265 R3-K):
 *   - Safe default when file is absent, empty, comment-only, or malformed: 0
 *     (online GNSS/NLP geolocation and QEPO refresh ALLOWED; pure offline OFF).
 *   - Streaming bounded read: 64 KiB max file size, 256 B max line buffer (255 B
 *     payload + NUL). Oversized lines, embedded NUL lines, and trailing partial
 *     lines beyond 64 KiB are discarded without forging truncated keys.
 *   - Optional UTF-8 BOM stripped on line 1 only; CRLF and horizontal whitespace
 *     trimmed; '#' and ';' full-line and inline comments stripped before '=' split.
 *   - Allowed alias keys (case-sensitive): "offline_privacy_mode", "pure_offline_mode".
 *   - Allowed values on read: "1" / "true" -> 1, "0" / "false" -> 0 (ASCII CI).
 *   - Resolution semantics: per-key last-wins combined with Fail-Closed OR across
 *     the two alias keys so UI always reflects dijun_gnss_bridge's effective block state.
 *   - Canonical write output omits '=' and key literals in comments (zero strstr hazard)
 *     and synchronizes both alias keys to identical '0' or '1' values.
 *   - Legacy orphan gnss_nlp.conf (which previously defaulted offline_nlp_on=1) is
 *     NEVER read or migrated into nlp_privacy.conf.
 */
#ifndef DIJUN_NLP_PRIVACY_CONF_H
#define DIJUN_NLP_PRIVACY_CONF_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_NLP_PRIVACY_CONF_NAME       "nlp_privacy.conf"
#define DIJUN_LEGACY_GNSS_NLP_CONF_NAME   "gnss_nlp.conf"
#ifndef DIJUN_NLP_PRIVACY_MAX_BYTES
#define DIJUN_NLP_PRIVACY_MAX_BYTES 65536u
#endif
#ifndef DIJUN_NLP_PRIVACY_LINE_MAX
#define DIJUN_NLP_PRIVACY_LINE_MAX    256u
#endif

typedef struct {
    char   line[DIJUN_NLP_PRIVACY_LINE_MAX];
    size_t llen;
    int    line_overflow;
    int    line_bad;
    int    first_line;
    int    has_offline;
    int    offline_val;
    int    has_pure;
    int    pure_val;
} dijun_nlp_privacy_parser_t;

static inline int dijun_nlp_is_hws(char c) {
    return (c == ' ' || c == '\t' || c == '\v' || c == '\f');
}

static inline int dijun_nlp_ascii_ieq(const char *a, const char *b) {
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a++;
        unsigned char cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb) return 0;
    }
    return (*a == '\0' && *b == '\0') ? 1 : 0;
}

static inline void dijun_nlp_parser_init(dijun_nlp_privacy_parser_t *ps) {
    memset(ps, 0, sizeof(*ps));
    ps->first_line = 1;
}

static inline void dijun_nlp_parser_flush_line(dijun_nlp_privacy_parser_t *ps) {
    int is_first = ps->first_line;
    ps->first_line = 0;
    if (!ps->line_overflow && !ps->line_bad && ps->llen > 0U) {
        ps->line[ps->llen] = '\0';
        char *s = ps->line;
        size_t slen = ps->llen;
        if (is_first && slen >= 3U &&
            (unsigned char)s[0] == 0xEFU &&
            (unsigned char)s[1] == 0xBBU &&
            (unsigned char)s[2] == 0xBFU) {
            s += 3;
            slen -= 3U;
        }
        while (slen > 0U && (s[slen - 1U] == '\r' || dijun_nlp_is_hws(s[slen - 1U]))) {
            s[--slen] = '\0';
        }
        while (*s && dijun_nlp_is_hws(*s)) s++;
        if (*s != '\0' && *s != '#' && *s != ';') {
            char *cmt = s;
            while (*cmt && *cmt != '#' && *cmt != ';') cmt++;
            *cmt = '\0';
            char *end = cmt;
            while (end > s && (end[-1] == '\r' || dijun_nlp_is_hws(end[-1]))) {
                *--end = '\0';
            }
            char *eq = strchr(s, '=');
            if (eq != NULL) {
                char *kend = eq;
                while (kend > s && dijun_nlp_is_hws(kend[-1])) kend--;
                size_t klen = (size_t)(kend - s);
                char *v = eq + 1;
                while (*v && dijun_nlp_is_hws(*v)) v++;
                int bval = -1;
                if (strcmp(v, "1") == 0 || dijun_nlp_ascii_ieq(v, "true")) {
                    bval = 1;
                } else if (strcmp(v, "0") == 0 || dijun_nlp_ascii_ieq(v, "false")) {
                    bval = 0;
                }
                if (bval >= 0) {
                    static const char k_off[]  = "offline_privacy_mode";
                    static const char k_pure[] = "pure_offline_mode";
                    if (klen == sizeof(k_off) - 1U && memcmp(s, k_off, klen) == 0) {
                        ps->has_offline = 1;
                        ps->offline_val = bval;
                    } else if (klen == sizeof(k_pure) - 1U && memcmp(s, k_pure, klen) == 0) {
                        ps->has_pure = 1;
                        ps->pure_val = bval;
                    }
                }
            }
        }
    }
    ps->llen = 0U;
    ps->line_overflow = 0;
    ps->line_bad = 0;
}

static inline void dijun_nlp_parser_feed(dijun_nlp_privacy_parser_t *ps,
                                         const uint8_t *data, size_t len) {
    for (size_t i = 0U; i < len; ++i) {
        uint8_t ch = data[i];
        if (ch == (uint8_t)'\n') {
            dijun_nlp_parser_flush_line(ps);
        } else if (ch == 0U) {
            ps->line_bad = 1;
        } else if (!ps->line_overflow && !ps->line_bad) {
            if (ps->llen + 1U < sizeof(ps->line)) {
                ps->line[ps->llen++] = (char)ch;
            } else {
                ps->line_overflow = 1;
            }
        }
    }
}

static inline int dijun_nlp_parser_finish(dijun_nlp_privacy_parser_t *ps,
                                          int truncated_eof, int *out_mode) {
    if (truncated_eof) {
        ps->line_overflow = 1;
    }
    dijun_nlp_parser_flush_line(ps);
    if (!ps->has_offline && !ps->has_pure) {
        if (out_mode) *out_mode = 0;
        return 0;
    }
    if (out_mode) {
        *out_mode = ((ps->has_offline && ps->offline_val) ||
                     (ps->has_pure && ps->pure_val)) ? 1 : 0;
    }
    return 1;
}

/* Parse raw nlp_privacy.conf bytes.
 * Returns 1 if at least one valid key was found (*out_mode = 0 or 1),
 * 0 if no valid key was found (*out_mode = 0 safe default),
 * or -EINVAL on invalid arguments. */
static inline int dijun_nlp_privacy_parse_text(const char *text, size_t len, int *out_mode) {
    if (!out_mode || (!text && len > 0U)) return -EINVAL;
    dijun_nlp_privacy_parser_t ps;
    dijun_nlp_parser_init(&ps);
    int truncated_eof = 0;
    size_t feed_len = len;
    if (feed_len > DIJUN_NLP_PRIVACY_MAX_BYTES) {
        feed_len = DIJUN_NLP_PRIVACY_MAX_BYTES;
        truncated_eof = 1;
    }
    if (feed_len > 0U) {
        dijun_nlp_parser_feed(&ps, (const uint8_t *)text, feed_len);
    }
    return dijun_nlp_parser_finish(&ps, truncated_eof, out_mode);
}

/* Stream-parse an already-opened fd after enforcing S_ISREG.
 * Caller retains ownership of fd. Returns 0 on success (sets *out_mode to 0|1,
 * *out_found to 0|1), or negative errno on non-regular file / read error. */
static inline int dijun_nlp_privacy_read_fd(int fd, int *out_mode, int *out_found) {
    if (fd < 0 || !out_mode) return -EINVAL;
    *out_mode = 0;
    if (out_found) *out_found = 0;
    struct stat fst;
    if (fstat(fd, &fst) != 0) return -errno;
    if (!S_ISREG(fst.st_mode)) return -ELOOP;

    dijun_nlp_privacy_parser_t ps;
    dijun_nlp_parser_init(&ps);
    uint8_t chunk[1024];
    size_t total = 0U;
    int truncated_eof = 0;
    while (total < DIJUN_NLP_PRIVACY_MAX_BYTES) {
        size_t want = sizeof(chunk);
        if (want > DIJUN_NLP_PRIVACY_MAX_BYTES - total) {
            want = DIJUN_NLP_PRIVACY_MAX_BYTES - total;
        }
        ssize_t n = read(fd, chunk, want);
        if (n > 0) {
            dijun_nlp_parser_feed(&ps, chunk, (size_t)n);
            total += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            return -errno;
        }
    }
    if (total == DIJUN_NLP_PRIVACY_MAX_BYTES) {
        uint8_t extra = 0U;
        for (;;) {
            ssize_t en = read(fd, &extra, 1U);
            if (en > 0) {
                truncated_eof = 1;
                break;
            }
            if (en < 0 && errno == EINTR) continue;
            if (en < 0) return -errno;
            break;
        }
    }
    int parsed = 0;
    int found = dijun_nlp_parser_finish(&ps, truncated_eof, &parsed);
    *out_mode = (found == 1 && parsed != 0) ? 1 : 0;
    if (out_found) *out_found = (found == 1) ? 1 : 0;
    return 0;
}

/* Format canonical comment-safe nlp_privacy.conf body with synchronized alias keys.
 * Returns written byte length (> 0) or -ENOSPC / -EINVAL. */
static inline int dijun_nlp_privacy_format_body(uint32_t offline_mode, char *out, size_t cap) {
    if (!out || cap == 0U) return -EINVAL;
    unsigned v = offline_mode ? 1U : 0U;
    int n = snprintf(out, cap,
                     "# Pure Offline Location Privacy Mode (managed by Device Services)\n"
                     "offline_privacy_mode=%u\n"
                     "pure_offline_mode=%u\n",
                     v, v);
    if (n <= 0 || (size_t)n >= cap) {
        out[0] = '\0';
        return -ENOSPC;
    }
    return n;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_NLP_PRIVACY_CONF_H */
