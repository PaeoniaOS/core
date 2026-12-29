/* SPDX-License-Identifier: Apache-2.0
 * dijun_log_collector.c - Safe Read-Only 3-Tier Log Collector & Streaming .tar.gz.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_log_collector.h"
#include "dijun_log_ipc.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

#define MINIMAL_HILOG_MAX_FILES    4U
#define MINIMAL_HILOG_TAIL_BYTES   (512U * 1024U)
#define MINIMAL_FAULT_MAX_FILES    8U
#define MINIMAL_FAULT_MAX_BYTES    (512U * 1024U)
#define MINIMAL_PSTORE_MAX_FILES   8U
#define MINIMAL_PSTORE_MAX_BYTES   (512U * 1024U)
#define MINIMAL_DMESG_TAIL_BYTES   (256U * 1024U)

#define RECORD_HILOG_NEW_MAX_BYTES (8U * 1024U * 1024U)
#define RECORD_FAULT_MAX_BYTES     (2U * 1024U * 1024U)
#define RECORD_MAX_BASE_FILES      1024U

#define MEM_STAGE_THRESHOLD        (256U * 1024U)
#define IO_CHUNK_BYTES             32768U
#define MANIFEST_MAX_ENTRIES       256U
#define SKIP_LOG_MAX_ENTRIES       128U
#define FREE_SPACE_MARGIN_BYTES    (4ULL * 1024ULL * 1024ULL)

/* Forbidden private/calibration/secret path components (defense-in-depth over allowlist) */
static const char *const kForbiddenComponents[] = {
    "sms", "mms", "contacts", "calllog", "call_log", "photos",
    "DCIM", "Pictures", "Camera", "Movies", "Music", "media_library",
    "app_private", "el2", "el3", "el4", "keystore", "huks",
    "credentials", "accounts", "nvdata", "nvcfg", "nvram",
    "persist", "protect_f", "protect_s", "proinfo", "modem_nv",
    "calib_raw", "calibration", "frp", "tee_rpmb", "log_agent_state",
    "DijunLogs",
    "fingerprint", "fpdump", "goodix", "goodix_persist_rw",
    "vendor_de_0_fpdata", "mitee", "sec_bridge", "dijun_mitee_pay",
    "agps_supl", "radio", "misc", "local_nlp_cache.json",
    "loc_ap_cache.json", "loc_anon_ids.json", "wifi_scan.txt", "cell_info.txt",
    "recovery_pin.hash", "token", "tokens"
};

/* Case-insensitive forbidden filename/directory substrings (hard denylist) */
static const char *const kForbiddenSubstrings[] = {
    "location_keys",
    "location_key",
    "secret",
    "keystore",
    "private_key",
    "privatekey",
    "privkey",
    "credential",
    "recovery_pin",
    "eeprom",
    "local_nlp_cache",
    "loc_ap_cache",
    "loc_anon_ids",
    "wifi_scan",
    "cell_info"
};

static const char *const kExcludedNoticeZh =
    "严禁并已排除采集: 短信、联系人、相册、媒体库、三方应用私有数据(el2/el3/el4)、"
    "定位与云端密钥(location_keys*/secret/keystore/*.key/*.pem)、指纹与安全芯片私有数据、"
    "原始校准分区(nvdata/nvcfg/persist/protect_f/protect_s/proinfo/frp/rpmb)";

static int64_t get_mono_sec(const dijun_collector_cfg_t *cfg) {
    if (cfg && cfg->mono_sec_fn) return cfg->mono_sec_fn(cfg->clock_ctx);
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) return (int64_t)ts.tv_sec;
    return (int64_t)time(NULL);
}

static int64_t get_wall_sec(const dijun_collector_cfg_t *cfg) {
    if (cfg && cfg->wall_sec_fn) return cfg->wall_sec_fn(cfg->clock_ctx);
    return (int64_t)time(NULL);
}

static int ascii_ci_eq(const char *a, const char *b) {
    while (*a && *b) {
        int ca = (*a >= 'A' && *a <= 'Z') ? (*a + 32) : *a;
        int cb = (*b >= 'A' && *b <= 'Z') ? (*b + 32) : *b;
        if (ca != cb) return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static int ends_with_ci(const char *s, const char *suf) {
    size_t sl = strlen(s), fl = strlen(suf);
    if (sl < fl) return 0;
    return ascii_ci_eq(s + sl - fl, suf);
}

static int starts_with_ci(const char *s, const char *pfx) {
    while (*pfx) {
        if (!*s) return 0;
        int ca = (*s >= 'A' && *s <= 'Z') ? (*s + 32) : *s;
        int cb = (*pfx >= 'A' && *pfx <= 'Z') ? (*pfx + 32) : *pfx;
        if (ca != cb) return 0;
        s++;
        pfx++;
    }
    return 1;
}

static int contains_ci(const char *hay, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0U) return 1;
    size_t hlen = strlen(hay);
    if (hlen < nlen) return 0;
    for (size_t i = 0U; i + nlen <= hlen; ++i) {
        size_t j = 0U;
        for (; j < nlen; ++j) {
            int ca = (hay[i + j] >= 'A' && hay[i + j] <= 'Z') ? (hay[i + j] + 32) : hay[i + j];
            int cb = (needle[j] >= 'A' && needle[j] <= 'Z') ? (needle[j] + 32) : needle[j];
            if (ca != cb) break;
        }
        if (j == nlen) return 1;
    }
    return 0;
}

static int is_faultlogger_crash_name(const char *name) {
    return starts_with_ci(name, "cppcrash-") ||
           starts_with_ci(name, "appfreeze-") ||
           starts_with_ci(name, "jscrash-") ||
           starts_with_ci(name, "syswarning-") ||
           starts_with_ci(name, "rustpanic-");
}

static int is_forbidden_component(const char *name) {
    if (!name || !name[0]) return 1;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return 1;
    if (strchr(name, '/') != NULL) return 1;
    for (size_t i = 0U; i < sizeof(kForbiddenComponents) / sizeof(kForbiddenComponents[0]); ++i) {
        if (ascii_ci_eq(name, kForbiddenComponents[i])) return 1;
    }
    for (size_t i = 0U; i < sizeof(kForbiddenSubstrings) / sizeof(kForbiddenSubstrings[0]); ++i) {
        if (contains_ci(name, kForbiddenSubstrings[i])) return 1;
    }
    if (contains_ci(name, "token") && !is_faultlogger_crash_name(name)) {
        return 1;
    }
    if (ends_with_ci(name, ".key") || ends_with_ci(name, ".pem") ||
        ends_with_ci(name, ".p12") || ends_with_ci(name, ".pfx") ||
        ends_with_ci(name, ".jks")) {
        return 1;
    }
    return 0;
}

static int is_allowed_diag_ext(const char *name, int allow_gz, int allow_no_ext) {
    if (!name || !name[0] || name[0] == '.') return 0;
    /* Reject opaque binary/archive/database/credential extensions explicitly */
    static const char *const kDenyExts[] = {
        ".db", ".sqlite", ".sqlite3", ".db-wal", ".db-shm",
        ".zip", ".hap", ".hsp", ".apk", ".tar", ".xz", ".7z", ".rar",
        ".so", ".ko", ".a", ".o", ".img", ".erofs", ".bin", ".sec", ".ta",
        ".key", ".pem", ".p12", ".pfx", ".jks", ".der", ".cer", ".crt",
        ".data", ".backup", ".hash", ".dat",
        ".jpg", ".jpeg", ".png", ".webp", ".heic", ".mp4", ".mov", ".mp3", ".wav"
    };
    for (size_t i = 0U; i < sizeof(kDenyExts) / sizeof(kDenyExts[0]); ++i) {
        if (ends_with_ci(name, kDenyExts[i])) return 0;
    }
    if (allow_gz && ends_with_ci(name, ".gz")) return 1;
    static const char *const kAllowExts[] = {
        ".log", ".txt", ".state", ".status", ".conf", ".cfg", ".json",
        ".kmsg", ".audit", ".avc", ".crash", ".dmp", ".trace", ".csv", ".para", ".list"
    };
    for (size_t i = 0U; i < sizeof(kAllowExts) / sizeof(kAllowExts[0]); ++i) {
        if (ends_with_ci(name, kAllowExts[i])) return 1;
    }
    if (allow_no_ext) {
        /* Faultlogger & pstore & hilog files often have numeric suffixes or no extension */
        const char *dot = strrchr(name, '.');
        if (!dot) return 1;
        /* Numeric rotation suffix e.g. hilog.001, console-ramoops-0, cppcrash-1234-20261205 */
        int all_dig = 1;
        for (const char *p = dot + 1; *p; ++p) {
            if (!(*p >= '0' && *p <= '9')) { all_dig = 0; break; }
        }
        if (all_dig && dot[1] != '\0') return 1;
    }
    return 0;
}

void dijun_collector_cfg_defaults(dijun_collector_cfg_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->fs_root, sizeof(cfg->fs_root), "/");
    cfg->out_dir[0] = '\0';
    snprintf(cfg->state_dir, sizeof(cfg->state_dir), "/data/vendor/dijun/log_agent_state");
    cfg->dmesg_override[0] = '\0';
    cfg->min_free_bytes = DIJUN_LOG_MIN_FREE_BYTES;
    cfg->record_max_sec = DIJUN_LOG_RECORD_MAX_SEC;
    cfg->max_gz_inflate_file = 64ULL * 1024ULL * 1024ULL;
    cfg->max_gz_inflate_total = 256ULL * 1024ULL * 1024ULL;
    cfg->max_full_raw_bytes = 512ULL * 1024ULL * 1024ULL;
    cfg->max_files = 4096U;
}

int dijun_tier_from_str(const char *s, dijun_log_tier_t *out_tier) {
    if (!s || !out_tier) return -EINVAL;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    char tmp[32];
    size_t i = 0U;
    while (s[i] && i < sizeof(tmp) - 1U &&
           s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n') {
        tmp[i] = (s[i] >= 'A' && s[i] <= 'Z') ? (char)(s[i] + 32) : s[i];
        i++;
    }
    tmp[i] = '\0';
    if (strcmp(tmp, "minimal") == 0) { *out_tier = DIJUN_TIER_MINIMAL; return 0; }
    if (strcmp(tmp, "record") == 0)  { *out_tier = DIJUN_TIER_RECORD;  return 0; }
    if (strcmp(tmp, "full") == 0)    { *out_tier = DIJUN_TIER_FULL;    return 0; }
    return -EINVAL;
}

const char *dijun_tier_to_str(dijun_log_tier_t tier) {
    switch (tier) {
    case DIJUN_TIER_MINIMAL: return "minimal";
    case DIJUN_TIER_RECORD:  return "record";
    case DIJUN_TIER_FULL:    return "full";
    default:                 return "unknown";
    }
}

int dijun_cat_from_str(const char *s, dijun_log_cat_t *out_cat) {
    if (!out_cat) return -EINVAL;
    if (!s) {
        *out_cat = DIJUN_CAT_GENERAL;
        return 0;
    }
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    if (*s == '\0') {
        *out_cat = DIJUN_CAT_GENERAL;
        return 0;
    }
    char tmp[32];
    size_t i = 0U;
    while (s[i] && i < sizeof(tmp) - 1U &&
           s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n' &&
           s[i] != ',' && s[i] != ';' && s[i] != '|') {
        tmp[i] = (s[i] >= 'A' && s[i] <= 'Z') ? (char)(s[i] + 32) : s[i];
        i++;
    }
    tmp[i] = '\0';
    if (strcmp(tmp, "general") == 0) { *out_cat = DIJUN_CAT_GENERAL; return 0; }
    if (strcmp(tmp, "camera") == 0)  { *out_cat = DIJUN_CAT_CAMERA;  return 0; }
    if (strcmp(tmp, "display") == 0) { *out_cat = DIJUN_CAT_DISPLAY; return 0; }
    if (strcmp(tmp, "audio") == 0)   { *out_cat = DIJUN_CAT_AUDIO;   return 0; }
    if (strcmp(tmp, "gnss") == 0)    { *out_cat = DIJUN_CAT_GNSS;    return 0; }
    if (strcmp(tmp, "network") == 0) { *out_cat = DIJUN_CAT_NETWORK; return 0; }
    if (strcmp(tmp, "battery") == 0) { *out_cat = DIJUN_CAT_BATTERY; return 0; }
    if (strcmp(tmp, "crash") == 0)   { *out_cat = DIJUN_CAT_CRASH;   return 0; }
    if (strcmp(tmp, "anco") == 0)    { *out_cat = DIJUN_CAT_ANCO;    return 0; }
    return -EINVAL;
}

const char *dijun_cat_to_str(dijun_log_cat_t cat) {
    switch (cat) {
    case DIJUN_CAT_GENERAL: return "general";
    case DIJUN_CAT_CAMERA:  return "camera";
    case DIJUN_CAT_DISPLAY: return "display";
    case DIJUN_CAT_AUDIO:   return "audio";
    case DIJUN_CAT_GNSS:    return "gnss";
    case DIJUN_CAT_NETWORK: return "network";
    case DIJUN_CAT_BATTERY: return "battery";
    case DIJUN_CAT_CRASH:   return "crash";
    case DIJUN_CAT_ANCO:    return "anco";
    default:                return "general";
    }
}

/* Extract a simple quoted JSON string value for key (e.g. "tier":"minimal") */
static int extract_json_str_field(const char *json, const char *key, char *out, size_t cap) {
    if (!json || !key || !out || cap < 2U) return 0;
    out[0] = '\0';
    char pat[64];
    int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (pn <= 0 || (size_t)pn >= sizeof(pat)) return 0;
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += (size_t)pn;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return 0;
    p++;
    size_t oi = 0U;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1] != '\0') p++;
        if (oi + 1U >= cap) return 0;
        out[oi++] = *p++;
    }
    if (*p != '"') return 0;
    out[oi] = '\0';
    return 1;
}

int dijun_parse_tier_and_category(const char *payload,
                                  dijun_log_tier_t *out_tier,
                                  dijun_log_cat_t *out_cat) {
    if (!payload || !out_tier || !out_cat) return -EINVAL;
    *out_cat = DIJUN_CAT_GENERAL;
    while (*payload == ' ' || *payload == '\t' || *payload == '\r' || *payload == '\n') payload++;
    if (*payload == '\0') return -EINVAL;

    if (*payload == '{') {
        char tbuf[32] = "", cbuf[32] = "";
        if (!extract_json_str_field(payload, "tier", tbuf, sizeof(tbuf))) return -EINVAL;
        if (dijun_tier_from_str(tbuf, out_tier) != 0) return -EINVAL;
        if (extract_json_str_field(payload, "category", cbuf, sizeof(cbuf)) && cbuf[0]) {
            if (dijun_cat_from_str(cbuf, out_cat) != 0) return -EINVAL;
        }
        return 0;
    }

    /* Plain backward-compatible form: "<tier>" or "<tier> <category>" or "tier=<t> category=<c>" */
    char copy[160];
    snprintf(copy, sizeof(copy), "%s", payload);
    char *toks[4] = { NULL, NULL, NULL, NULL };
    int ntok = 0;
    char *p = copy;
    while (*p && ntok < 4) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' ||
               *p == ',' || *p == ';' || *p == '|') {
            p++;
        }
        if (!*p) break;
        toks[ntok++] = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' &&
               *p != ',' && *p != ';' && *p != '|') {
            p++;
        }
        if (*p) *p++ = '\0';
    }
    if (ntok == 0) return -EINVAL;

    int got_tier = 0;
    for (int i = 0; i < ntok; ++i) {
        if (starts_with_ci(toks[i], "tier=")) {
            if (dijun_tier_from_str(toks[i] + 5, out_tier) != 0) return -EINVAL;
            got_tier = 1;
        } else if (starts_with_ci(toks[i], "category=")) {
            if (dijun_cat_from_str(toks[i] + 9, out_cat) != 0) return -EINVAL;
        } else if (starts_with_ci(toks[i], "cat=")) {
            if (dijun_cat_from_str(toks[i] + 4, out_cat) != 0) return -EINVAL;
        } else if (!got_tier) {
            if (dijun_tier_from_str(toks[i], out_tier) != 0) return -EINVAL;
            got_tier = 1;
        } else {
            if (dijun_cat_from_str(toks[i], out_cat) != 0) return -EINVAL;
        }
    }
    return got_tier ? 0 : -EINVAL;
}

int dijun_parse_record_category(const char *payload, dijun_log_cat_t *out_cat) {
    if (!out_cat) return -EINVAL;
    *out_cat = DIJUN_CAT_GENERAL;
    if (!payload) return 0;
    while (*payload == ' ' || *payload == '\t' || *payload == '\r' || *payload == '\n') payload++;
    if (*payload == '\0') return 0;
    if (*payload == '{') {
        char cbuf[32] = "";
        if (extract_json_str_field(payload, "category", cbuf, sizeof(cbuf)) && cbuf[0]) {
            return dijun_cat_from_str(cbuf, out_cat);
        }
        return 0;
    }
    if (starts_with_ci(payload, "category=")) {
        return dijun_cat_from_str(payload + 9, out_cat);
    }
    if (starts_with_ci(payload, "cat=")) {
        return dijun_cat_from_str(payload + 4, out_cat);
    }
    return dijun_cat_from_str(payload, out_cat);
}

/* Allow the isolated sidecar camera diagnostics directory prefix ONLY for
 * explicit allowlisted text log subdirs (never user DCIM/Pictures/Camera). */
static int is_allowed_sidecar_cam_dir_prefix(const char *rel_path, size_t prefix_len) {
    static const char kAllow[] = "data/dijun-sidecar/data_vendor/camera";
    return (prefix_len == sizeof(kAllow) - 1U &&
            strncmp(rel_path, kAllow, prefix_len) == 0);
}

/* Open a directory relative to root_fd component by component with O_NOFOLLOW.
 * Intermediate segments ALWAYS use O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC so SELinux
 * dir:search suffices without dir:open/read; the final leaf uses O_RDONLY ONLY when
 * leaf_open_ro != 0 (for fdopendir/readdir callers).
 * Returns fd >= 0 on success, -ELOOP on symlink, -EACCES on forbidden/traversal, -ENOENT if absent. */
static int open_dir_nofollow_rel_ex(int root_fd, const char *rel_path,
                                    int check_forbidden, int *sym_hits, int *deny_hits,
                                    int leaf_open_ro) {
    if (root_fd < 0 || !rel_path) return -EINVAL;
    while (*rel_path == '/') rel_path++;
    if (*rel_path == '\0') {
        int dupfd = fcntl(root_fd, F_DUPFD_CLOEXEC, 0);
        return (dupfd >= 0) ? dupfd : -errno;
    }

    int cur = fcntl(root_fd, F_DUPFD_CLOEXEC, 0);
    if (cur < 0) return -errno;

    const char *p = rel_path;
    while (*p) {
        while (*p == '/') p++;
        if (*p == '\0') break;
        const char *sl = strchr(p, '/');
        size_t clen = sl ? (size_t)(sl - p) : strlen(p);
        const char *rest = sl ? sl : (p + clen);
        while (*rest == '/') rest++;
        int is_leaf = (*rest == '\0');
        if (clen == 0U || clen >= 128U) {
            close(cur);
            return -EINVAL;
        }
        char comp[128];
        memcpy(comp, p, clen);
        comp[clen] = '\0';

        if (strcmp(comp, ".") == 0 || strcmp(comp, "..") == 0) {
            close(cur);
            if (deny_hits) (*deny_hits)++;
            return -EACCES;
        }
        size_t up_to_end = (size_t)((p + clen) - rel_path);
        if (check_forbidden && is_forbidden_component(comp) &&
            !is_allowed_sidecar_cam_dir_prefix(rel_path, up_to_end)) {
            close(cur);
            if (deny_hits) (*deny_hits)++;
            return -EACCES;
        }
        int seg_flags = (is_leaf && leaf_open_ro)
                            ? (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                            : (O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int next = openat(cur, comp, seg_flags);
        if (next < 0) {
            int e = errno;
            if (e == ELOOP || e == ENOTDIR) {
                struct stat lst;
                if (e == ELOOP || (fstatat(cur, comp, &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode))) {
                    close(cur);
                    if (sym_hits) (*sym_hits)++;
                    return -ELOOP;
                }
            }
            close(cur);
            return -e;
        }
        close(cur);
        cur = next;
        p = rest;
    }
    return cur;
}

static int open_dir_nofollow_rel(int root_fd, const char *rel_path,
                                 int check_forbidden, int *sym_hits, int *deny_hits) {
    return open_dir_nofollow_rel_ex(root_fd, rel_path, check_forbidden, sym_hits, deny_hits, 1);
}

/* Open a regular file relative to root_fd with strict O_NOFOLLOW at every segment. */
static int open_reg_nofollow_rel(int root_fd, const char *rel_path,
                                 int check_forbidden, struct stat *st_out,
                                 int *sym_hits, int *deny_hits) {
    if (root_fd < 0 || !rel_path || !rel_path[0]) return -EINVAL;
    while (*rel_path == '/') rel_path++;
    const char *last_sl = strrchr(rel_path, '/');
    int dfd = -1;
    const char *base = rel_path;
    if (last_sl) {
        size_t dlen = (size_t)(last_sl - rel_path);
        if (dlen >= 384U) return -ENAMETOOLONG;
        char dirp[384];
        memcpy(dirp, rel_path, dlen);
        dirp[dlen] = '\0';
        dfd = open_dir_nofollow_rel_ex(root_fd, dirp, check_forbidden, sym_hits, deny_hits, 0);
        if (dfd < 0) return dfd;
        base = last_sl + 1;
    } else {
        dfd = fcntl(root_fd, F_DUPFD_CLOEXEC, 0);
        if (dfd < 0) return -errno;
    }

    if (strcmp(base, ".") == 0 || strcmp(base, "..") == 0 ||
        (check_forbidden && is_forbidden_component(base))) {
        close(dfd);
        if (deny_hits) (*deny_hits)++;
        return -EACCES;
    }

    int fd = openat(dfd, base, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    int e = errno;
    close(dfd);
    if (fd < 0) {
        if (e == ELOOP && sym_hits) (*sym_hits)++;
        return -e;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        e = errno;
        close(fd);
        return -e;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EACCES;
    }
    if (st_out) *st_out = st;
    return fd;
}

/* Open a safe absolute directory without following symlinks in the tail components.
 * Uses O_PATH|O_DIRECTORY|O_CLOEXEC so SELinux Enforcing requires zero dir:read on '/'. */
static int open_fs_root(const dijun_collector_cfg_t *cfg) {
    const char *root = (cfg && cfg->fs_root[0]) ? cfg->fs_root : "/";
    int fd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    return (fd >= 0) ? fd : -errno;
}

/* Walk an absolute directory path component-by-component with O_NOFOLLOW from '/'.
 * Uses O_PATH|O_DIRECTORY|O_CLOEXEC for '/' and ALL intermediate segments to avoid
 * rootfs/ancestor dir:read AVCs under SELinux Enforcing=1; opens the final leaf with
 * O_RDONLY ONLY when leaf_open_ro != 0 (for fdopendir).
 * Refuses ANY symlink in intermediate OR leaf components (-ELOOP) and any '..' (-EACCES). */
static int open_or_create_leaf_dir_ex(const char *abs_dir, int create_leaf,
                                      mode_t leaf_mode, int leaf_open_ro,
                                      int allow_create_download) {
    if (!abs_dir || abs_dir[0] != '/') return -EINVAL;
    if (strstr(abs_dir, "/../") != NULL || ends_with_ci(abs_dir, "/..")) return -EACCES;

    int cur = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (cur < 0) return -errno;

    const char *p = abs_dir;
    while (*p == '/') p++;
    if (*p == '\0') return cur;

    while (*p) {
        const char *sl = strchr(p, '/');
        size_t clen = sl ? (size_t)(sl - p) : strlen(p);
        const char *rest = sl ? sl : (p + clen);
        while (*rest == '/') rest++;
        int is_leaf = (*rest == '\0');

        if (clen == 0U || clen >= 128U) {
            close(cur);
            return -EINVAL;
        }
        char comp[128];
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        if (strcmp(comp, ".") == 0 || strcmp(comp, "..") == 0) {
            close(cur);
            return -EACCES;
        }
        int is_download_parent = 0;
        if (!is_leaf && create_leaf && allow_create_download && strcmp(comp, "Download") == 0) {
            /* Controlled single-layer parent creation: allow mkdirat("Download") ONLY when
             * immediately above the leaf "DijunLogs" directory (never arbitrary mkdir -p). */
            const char *nsl = strchr(rest, '/');
            size_t nlen = nsl ? (size_t)(nsl - rest) : strlen(rest);
            const char *nrest = nsl ? nsl : (rest + nlen);
            while (*nrest == '/') nrest++;
            if (*nrest == '\0' && nlen == 9U && memcmp(rest, "DijunLogs", 9U) == 0) {
                is_download_parent = 1;
            }
        }

        int seg_flags = (is_leaf && leaf_open_ro)
                            ? (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                            : (O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int next = openat(cur, comp, seg_flags);
        if (next < 0) {
            int oe = errno;
            if (oe == ELOOP || oe == ENOTDIR) {
                struct stat lst;
                if (oe == ELOOP || (fstatat(cur, comp, &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode))) {
                    close(cur);
                    return -ELOOP;
                }
            }
            if ((is_leaf || is_download_parent) && create_leaf && oe == ENOENT) {
                mode_t mk_mode = is_download_parent ? 0775 : leaf_mode;
                if (mkdirat(cur, comp, mk_mode) != 0 && errno != EEXIST) {
                    int me = errno;
                    close(cur);
                    return -me;
                }
                next = openat(cur, comp, seg_flags);
                if (next < 0) {
                    int e2 = errno;
                    if (e2 == ELOOP || e2 == ENOTDIR) {
                        struct stat lst;
                        if (e2 == ELOOP ||
                            (fstatat(cur, comp, &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode))) {
                            close(cur);
                            return -ELOOP;
                        }
                    }
                    close(cur);
                    return -e2;
                }
            } else {
                close(cur);
                return -oe;
            }
        }
        close(cur);
        cur = next;
        p = rest;
    }
    return cur;
}

static int open_or_create_leaf_dir(const char *abs_dir, int create_leaf, mode_t leaf_mode) {
    return open_or_create_leaf_dir_ex(abs_dir, create_leaf, leaf_mode, 0, create_leaf);
}

static int probe_existing_download_ancestor(const char *abs_dir, int allow_grandparent) {
    const char *sl = strrchr(abs_dir, '/');
    if (!sl || sl == abs_dir) return -ENOENT;
    char par[384];
    size_t pl = (size_t)(sl - abs_dir);
    if (pl >= sizeof(par)) return -ENAMETOOLONG;
    memcpy(par, abs_dir, pl);
    par[pl] = '\0';
    int pfd = open_or_create_leaf_dir(par, 0, 0755);
    if (pfd >= 0) {
        close(pfd);
        return 0;
    }
    if (pfd != -ENOENT || !allow_grandparent || strcmp(sl + 1, "DijunLogs") != 0) {
        return pfd;
    }
    const char *psl = strrchr(par, '/');
    if (!psl || psl == par || strcmp(psl + 1, "Download") != 0) {
        return -ENOENT;
    }
    char gpar[384];
    size_t gpl = (size_t)(psl - par);
    if (gpl >= sizeof(gpar)) return -ENAMETOOLONG;
    memcpy(gpar, par, gpl);
    gpar[gpl] = '\0';
    int gfd = open_or_create_leaf_dir(gpar, 0, 0755);
    if (gfd >= 0) {
        close(gfd);
        return 0;
    }
    return gfd;
}

static int is_fatal_out_dir_err(int err) {
    return err == EACCES || err == EPERM || err == EROFS ||
           err == ENOSPC || err == EDQUOT || err == ELOOP ||
           err == ENOTDIR;
}

static int is_fatal_open_ancestor_err(int err) {
    return err == EACCES || err == EPERM || err == EROFS ||
           err == ENOSPC || err == EDQUOT || err == ENOTDIR;
}

static void record_out_dir_diag(dijun_out_dir_diag_t *diag, int pass,
                                int cand_idx, const char *stage,
                                int err_no, int stat_fd) {
    if (!diag) return;
    memset(diag, 0, sizeof(*diag));
    diag->pass = pass;
    diag->cand_idx = cand_idx;
    diag->err_no = (err_no < 0) ? -err_no : err_no;
    snprintf(diag->stage, sizeof(diag->stage), "%s", stage ? stage : "unknown");
    if (stat_fd >= 0) {
        struct stat st;
        if (fstat(stat_fd, &st) == 0) {
            diag->has_fstat = 1;
            diag->mode = (uint32_t)(st.st_mode & 07777U);
            diag->uid = (uint32_t)st.st_uid;
            diag->gid = (uint32_t)st.st_gid;
        }
    }
}

int dijun_format_out_dir_diag(const dijun_out_dir_diag_t *diag,
                              char *out, size_t cap) {
    if (!diag || !out || cap < 8U) return -EINVAL;
    out[0] = '\0';
    int n;
    if (diag->has_fstat) {
        n = snprintf(out, cap,
                     "pass=%d cand=%d stage=%s errno=%d mode=%04o uid=%u gid=%u",
                     diag->pass, diag->cand_idx,
                     diag->stage[0] ? diag->stage : "unknown",
                     diag->err_no, (unsigned)diag->mode,
                     (unsigned)diag->uid, (unsigned)diag->gid);
    } else {
        n = snprintf(out, cap,
                     "pass=%d cand=%d stage=%s errno=%d",
                     diag->pass, diag->cand_idx,
                     diag->stage[0] ? diag->stage : "unknown",
                     diag->err_no);
    }
    if (n < 0 || (size_t)n >= cap) return -ENOSPC;
    return 0;
}

static void emit_out_dir_diag_stderr(const dijun_out_dir_diag_t *diag) {
    if (!diag || diag->err_no == 0) return;
    char buf[128];
    if (dijun_format_out_dir_diag(diag, buf, sizeof(buf)) == 0) {
        fprintf(stderr, "dijun_log_collector: resolve_out_dir failed: %s\n", buf);
    }
}

static int probe_pass1_existing_download(const char *cand, int cand_idx,
                                         int create_leaf,
                                         int *download_opened,
                                         dijun_out_dir_diag_t *diag) {
    if (download_opened) *download_opened = 0;
    const char *sl = strrchr(cand, '/');
    if (!sl || sl == cand || strcmp(sl + 1, "DijunLogs") != 0) {
        record_out_dir_diag(diag, 1, cand_idx, "bad_cand", EINVAL, -1);
        return -EINVAL;
    }
    char par[384];
    size_t pl = (size_t)(sl - cand);
    if (pl >= sizeof(par)) {
        record_out_dir_diag(diag, 1, cand_idx, "path_len", ENAMETOOLONG, -1);
        return -ENAMETOOLONG;
    }
    memcpy(par, cand, pl);
    par[pl] = '\0';

    /* Step 1: open existing Download parent with O_PATH | O_DIRECTORY | O_NOFOLLOW.
     * Absent paths (-ENOENT) or symlinked ancestor/parent (-ELOOP) skip to next candidate. */
    int par_fd = open_or_create_leaf_dir_ex(par, 0, 0755, 0, 0);
    if (par_fd < 0) {
        record_out_dir_diag(diag, 1, cand_idx, "open_par", -par_fd, -1);
        return par_fd;
    }
    if (download_opened) *download_opened = 1;

    const char *leaf = sl + 1;
    int leaf_fd = openat(par_fd, leaf, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (leaf_fd >= 0) {
        int acc_rc = 0;
        if (faccessat(leaf_fd, ".", W_OK | X_OK, 0) != 0) {
            int ae = errno;
            acc_rc = -ae;
            record_out_dir_diag(diag, 1, cand_idx, "acc_leaf", ae, leaf_fd);
        }
        close(leaf_fd);
        close(par_fd);
        return acc_rc;
    }

    int oe = errno;
    if (oe == ELOOP || oe == ENOTDIR) {
        struct stat lst;
        if (oe == ELOOP ||
            (fstatat(par_fd, leaf, &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode))) {
            record_out_dir_diag(diag, 1, cand_idx, "open_leaf_sym", ELOOP, par_fd);
            close(par_fd);
            return -ELOOP;
        }
        record_out_dir_diag(diag, 1, cand_idx, "open_leaf", oe, par_fd);
        close(par_fd);
        return -oe;
    }
    if (oe != ENOENT) {
        record_out_dir_diag(diag, 1, cand_idx, "open_leaf", oe, par_fd);
        close(par_fd);
        return -oe;
    }

    /* Leaf DijunLogs does not exist yet inside existing Download dir. */
    if (!create_leaf) {
        int acc_rc = 0;
        if (faccessat(par_fd, ".", W_OK | X_OK, 0) != 0) {
            int ae = errno;
            acc_rc = -ae;
            record_out_dir_diag(diag, 1, cand_idx, "acc_par", ae, par_fd);
        }
        close(par_fd);
        return acc_rc;
    }

    if (mkdirat(par_fd, leaf, 0755) != 0 && errno != EEXIST) {
        int me = errno;
        record_out_dir_diag(diag, 1, cand_idx, "mkdir_leaf", me, par_fd);
        close(par_fd);
        return -me;
    }
    leaf_fd = openat(par_fd, leaf, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (leaf_fd < 0) {
        int e2 = errno;
        if (e2 == ELOOP || e2 == ENOTDIR) {
            struct stat lst;
            if (e2 == ELOOP ||
                (fstatat(par_fd, leaf, &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode))) {
                record_out_dir_diag(diag, 1, cand_idx, "reopen_leaf_sym", ELOOP, par_fd);
                close(par_fd);
                return -ELOOP;
            }
        }
        record_out_dir_diag(diag, 1, cand_idx, "reopen_leaf", e2, par_fd);
        close(par_fd);
        return -e2;
    }
    int acc_rc = 0;
    if (faccessat(leaf_fd, ".", W_OK | X_OK, 0) != 0) {
        int ae = errno;
        acc_rc = -ae;
        record_out_dir_diag(diag, 1, cand_idx, "acc_leaf", ae, leaf_fd);
    }
    close(leaf_fd);
    close(par_fd);
    return acc_rc;
}

static int probe_pass2_existing_grandparent(const char *cand, int cand_idx,
                                            int create_leaf,
                                            int *grandparent_opened,
                                            dijun_out_dir_diag_t *diag) {
    if (grandparent_opened) *grandparent_opened = 0;
    const char *sl = strrchr(cand, '/');
    if (!sl || sl == cand || strcmp(sl + 1, "DijunLogs") != 0) {
        record_out_dir_diag(diag, 2, cand_idx, "bad_cand", EINVAL, -1);
        return -EINVAL;
    }
    char par[384];
    size_t pl = (size_t)(sl - cand);
    if (pl >= sizeof(par)) {
        record_out_dir_diag(diag, 2, cand_idx, "path_len", ENAMETOOLONG, -1);
        return -ENAMETOOLONG;
    }
    memcpy(par, cand, pl);
    par[pl] = '\0';

    const char *psl = strrchr(par, '/');
    if (!psl || psl == par || strcmp(psl + 1, "Download") != 0) {
        record_out_dir_diag(diag, 2, cand_idx, "bad_par", ENOENT, -1);
        return -ENOENT;
    }
    char gpar[384];
    size_t gpl = (size_t)(psl - par);
    if (gpl >= sizeof(gpar)) {
        record_out_dir_diag(diag, 2, cand_idx, "path_len", ENAMETOOLONG, -1);
        return -ENAMETOOLONG;
    }
    memcpy(gpar, par, gpl);
    gpar[gpl] = '\0';

    int gfd = open_or_create_leaf_dir_ex(gpar, 0, 0755, 0, 0);
    if (gfd < 0) {
        record_out_dir_diag(diag, 2, cand_idx, "open_gpar", -gfd, -1);
        return gfd;
    }
    if (grandparent_opened) *grandparent_opened = 1;

    /* Reject existing symlink or non-dir Download immediately; if Download already
     * exists as a directory, re-verify Download/DijunLogs directly instead of treating
     * a writable grandparent Docs as permission to bypass an unwritable Download. */
    struct stat dl_st;
    if (fstatat(gfd, "Download", &dl_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(dl_st.st_mode)) {
            record_out_dir_diag(diag, 2, cand_idx, "dl_sym", ELOOP, gfd);
            close(gfd);
            return -ELOOP;
        }
        if (!S_ISDIR(dl_st.st_mode)) {
            record_out_dir_diag(diag, 2, cand_idx, "dl_notdir", ENOTDIR, gfd);
            close(gfd);
            return -ENOTDIR;
        }
        int reprobe_opened = 0;
        close(gfd);
        return probe_pass1_existing_download(cand, cand_idx, create_leaf,
                                             &reprobe_opened, diag);
    } else if (errno != ENOENT) {
        int se = errno;
        record_out_dir_diag(diag, 2, cand_idx, "stat_dl", se, gfd);
        close(gfd);
        return -se;
    }

    if (!create_leaf) {
        int acc_rc = 0;
        if (faccessat(gfd, ".", W_OK | X_OK, 0) != 0) {
            int ae = errno;
            acc_rc = -ae;
            record_out_dir_diag(diag, 2, cand_idx, "acc_gpar", ae, gfd);
        }
        close(gfd);
        return acc_rc;
    }

    if (mkdirat(gfd, "Download", 0775) != 0 && errno != EEXIST) {
        int me = errno;
        record_out_dir_diag(diag, 2, cand_idx, "mkdir_dl", me, gfd);
        close(gfd);
        return -me;
    }
    int par_fd = openat(gfd, "Download", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (par_fd < 0) {
        int oe = errno;
        if (oe == ELOOP || oe == ENOTDIR) {
            struct stat lst;
            if (oe == ELOOP ||
                (fstatat(gfd, "Download", &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode))) {
                record_out_dir_diag(diag, 2, cand_idx, "open_dl_sym", ELOOP, gfd);
                close(gfd);
                return -ELOOP;
            }
        }
        record_out_dir_diag(diag, 2, cand_idx, "open_dl", oe, gfd);
        close(gfd);
        return -oe;
    }
    close(gfd);

    if (mkdirat(par_fd, "DijunLogs", 0755) != 0 && errno != EEXIST) {
        int me = errno;
        record_out_dir_diag(diag, 2, cand_idx, "mkdir_leaf", me, par_fd);
        close(par_fd);
        return -me;
    }
    int leaf_fd = openat(par_fd, "DijunLogs", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (leaf_fd < 0) {
        int e2 = errno;
        if (e2 == ELOOP || e2 == ENOTDIR) {
            struct stat lst;
            if (e2 == ELOOP ||
                (fstatat(par_fd, "DijunLogs", &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode))) {
                record_out_dir_diag(diag, 2, cand_idx, "open_leaf_sym", ELOOP, par_fd);
                close(par_fd);
                return -ELOOP;
            }
        }
        record_out_dir_diag(diag, 2, cand_idx, "open_leaf", e2, par_fd);
        close(par_fd);
        return -e2;
    }
    int acc_rc = 0;
    if (faccessat(leaf_fd, ".", W_OK | X_OK, 0) != 0) {
        int ae = errno;
        acc_rc = -ae;
        record_out_dir_diag(diag, 2, cand_idx, "acc_leaf", ae, leaf_fd);
    }
    close(leaf_fd);
    close(par_fd);
    return acc_rc;
}

static int run_pass1_indices(const char *const *cands,
                             const size_t *indices, size_t count,
                             const char *root, int is_slash,
                             int create_leaf,
                             char *out_path, size_t out_cap,
                             int *saw_eloop,
                             dijun_out_dir_diag_t *first_eloop_diag,
                             int *fatal_rc,
                             dijun_out_dir_diag_t *fatal_diag) {
    *fatal_rc = 0;
    memset(fatal_diag, 0, sizeof(*fatal_diag));

    for (size_t k = 0U; k < count; ++k) {
        size_t i = indices[k];
        char cand[384];
        if (is_slash) snprintf(cand, sizeof(cand), "%s", cands[i]);
        else snprintf(cand, sizeof(cand), "%s%s", root, cands[i]);

        int download_opened = 0;
        dijun_out_dir_diag_t cdiag;
        memset(&cdiag, 0, sizeof(cdiag));
        int prc = probe_pass1_existing_download(cand, (int)i, create_leaf,
                                                &download_opened, &cdiag);
        if (prc == 0) {
            snprintf(out_path, out_cap, "%s", cand);
            return 0;
        }
        if ((download_opened && is_fatal_out_dir_err(-prc)) ||
            (!download_opened && is_fatal_open_ancestor_err(-prc))) {
            if (*fatal_rc == 0) {
                *fatal_rc = prc;
                *fatal_diag = cdiag;
            }
        }
        if (prc == -ELOOP) {
            if (!*saw_eloop) *first_eloop_diag = cdiag;
            *saw_eloop = 1;
        }
    }
    return -ENOENT;
}

static int run_pass2_indices(const char *const *cands,
                             const size_t *indices, size_t count,
                             const char *root, int is_slash,
                             int create_leaf,
                             char *out_path, size_t out_cap,
                             int *saw_eloop,
                             dijun_out_dir_diag_t *first_eloop_diag,
                             int *fatal_rc,
                             dijun_out_dir_diag_t *fatal_diag) {
    *fatal_rc = 0;
    memset(fatal_diag, 0, sizeof(*fatal_diag));

    for (size_t k = 0U; k < count; ++k) {
        size_t i = indices[k];
        char cand[384];
        if (is_slash) snprintf(cand, sizeof(cand), "%s", cands[i]);
        else snprintf(cand, sizeof(cand), "%s%s", root, cands[i]);

        int grandparent_opened = 0;
        dijun_out_dir_diag_t cdiag;
        memset(&cdiag, 0, sizeof(cdiag));
        int prc = probe_pass2_existing_grandparent(cand, (int)i, create_leaf,
                                                   &grandparent_opened, &cdiag);
        if (prc == 0) {
            snprintf(out_path, out_cap, "%s", cand);
            return 0;
        }
        if ((grandparent_opened && is_fatal_out_dir_err(-prc)) ||
            (!grandparent_opened && is_fatal_open_ancestor_err(-prc))) {
            if (*fatal_rc == 0) {
                *fatal_rc = prc;
                *fatal_diag = cdiag;
            }
        }
        if (prc == -ELOOP) {
            if (!*saw_eloop) *first_eloop_diag = cdiag;
            *saw_eloop = 1;
        }
    }
    return -ENOENT;
}

int dijun_collector_resolve_out_dir_diag(const dijun_collector_cfg_t *cfg,
                                         char *out_path, size_t out_cap,
                                         int create_leaf,
                                         dijun_out_dir_diag_t *diag_out) {
    if (diag_out) memset(diag_out, 0, sizeof(*diag_out));
    if (!out_path || out_cap < 16U) {
        record_out_dir_diag(diag_out, 0, -1, "bad_arg", EINVAL, -1);
        return -EINVAL;
    }
    out_path[0] = '\0';

    if (cfg && cfg->out_dir[0]) {
        if (strstr(cfg->out_dir, "..") != NULL) {
            dijun_out_dir_diag_t d;
            record_out_dir_diag(&d, 0, -1, "explicit_dotdot", EACCES, -1);
            if (diag_out) *diag_out = d;
            emit_out_dir_diag_stderr(&d);
            return -EACCES;
        }
        int fd = open_or_create_leaf_dir(cfg->out_dir, create_leaf, 0755);
        if (fd < 0) {
            if (!create_leaf && fd == -ENOENT) {
                /* Even if leaf (or Download parent) doesn't exist yet, verify zero symlinks */
                int prc = probe_existing_download_ancestor(cfg->out_dir, 1);
                if (prc == 0) {
                    snprintf(out_path, out_cap, "%s", cfg->out_dir);
                    return 0;
                }
                dijun_out_dir_diag_t d;
                record_out_dir_diag(&d, 0, -1, "explicit_anc", -prc, -1);
                if (diag_out) *diag_out = d;
                emit_out_dir_diag_stderr(&d);
                return prc;
            }
            dijun_out_dir_diag_t d;
            record_out_dir_diag(&d, 0, -1, "explicit_open", -fd, -1);
            if (diag_out) *diag_out = d;
            emit_out_dir_diag_stderr(&d);
            return fd;
        }
        close(fd);
        snprintf(out_path, out_cap, "%s", cfg->out_dir);
        return 0;
    }

    /* Strictly partition HarmonyOS NEXT 7.0 local candidate views [0..6] ahead of
     * cloud/legacy fallback views [7..8]. Local HMDFS permission-mapped views stay
     * ahead of raw underlying f2fs so dijun_log_collector_agent remains strictly
     * zero-CAP_DAC_OVERRIDE. Local Pass 1 -> Local Pass 2 always finish before cloud
     * is ever considered, and any fatal local error (including open_par/open_gpar
     * EACCES/EPERM/EROFS/ENOSPC/EDQUOT/ENOTDIR) fails closed before /storage/cloud. */
    static const char *const kCandidates[] = {
        /* Local candidate group [0..6] */
        "/storage/Users/currentUser/Download/DijunLogs",                        /* 0 */
        "/storage/media/100/local/files/Docs/Download/DijunLogs",               /* 1 */
        "/mnt/hmdfs/100/account/device_view/local/files/Docs/Download/DijunLogs", /* 2 */
        "/mnt/hmdfs/100/account/merge_view/files/Docs/Download/DijunLogs",      /* 3 */
        "/storage/media/100/local/files/Download/DijunLogs",                    /* 4 */
        "/data/service/el2/100/hmdfs/account/files/Docs/Download/DijunLogs",    /* 5 */
        "/data/service/el2/100/hmdfs/account/files/Download/DijunLogs",         /* 6 */
        /* Cloud / legacy candidate group [7..8] */
        "/storage/cloud/100/files/Docs/Download/DijunLogs",                     /* 7 */
        "/data/media/0/Download/DijunLogs"                                      /* 8 */
    };
    static const size_t kLocalAll[]     = { 0U, 1U, 2U, 3U, 4U, 5U, 6U };
    static const size_t kLocalPrimary[] = { 0U, 1U, 2U, 3U, 5U };
    static const size_t kLocalFlat[]    = { 4U, 6U };
    static const size_t kCloudAll[]     = { 7U, 8U };
    const char *root = (cfg && cfg->fs_root[0]) ? cfg->fs_root : "/";
    int is_slash = (strcmp(root, "/") == 0);
    int saw_eloop = 0;
    dijun_out_dir_diag_t first_eloop_diag;
    memset(&first_eloop_diag, 0, sizeof(first_eloop_diag));

    /* Stage 1a: Local Pass 1 across ALL local views [0..6].
     * If one local view (e.g. cand[1]) fails, keep trying remaining local views
     * (cand[2..6]); if ALL local existing-Download candidates fail and any hit a
     * fatal error (including open_par EACCES/ENOTDIR), fail closed BEFORE Pass 2
     * (never synthesize a bogus sibling files/Download) and BEFORE /storage/cloud. */
    int fatal_rc = 0;
    dijun_out_dir_diag_t fatal_diag;
    if (run_pass1_indices(kCandidates, kLocalAll, sizeof(kLocalAll) / sizeof(kLocalAll[0]),
                          root, is_slash, create_leaf, out_path, out_cap,
                          &saw_eloop, &first_eloop_diag, &fatal_rc, &fatal_diag) == 0) {
        return 0;
    }
    if (fatal_rc != 0) {
        if (diag_out) *diag_out = fatal_diag;
        emit_out_dir_diag_stderr(&fatal_diag);
        return fatal_rc;
    }

    /* Stage 1b: Local Pass 2a across primary Docs/currentUser local grandparents [0,1,2,3,5].
     * Prevents an unwritable .../files/Docs (0555) from silently falling into its writable
     * parent .../files (cand[4]/cand[6]) and creating a rogue sibling Download dir. */
    if (run_pass2_indices(kCandidates, kLocalPrimary, sizeof(kLocalPrimary) / sizeof(kLocalPrimary[0]),
                          root, is_slash, create_leaf, out_path, out_cap,
                          &saw_eloop, &first_eloop_diag, &fatal_rc, &fatal_diag) == 0) {
        return 0;
    }
    if (fatal_rc != 0) {
        if (diag_out) *diag_out = fatal_diag;
        emit_out_dir_diag_stderr(&fatal_diag);
        return fatal_rc;
    }

    /* Stage 1c: Local Pass 2b across flat .../files local grandparents [4,6] when no Docs exists. */
    if (run_pass2_indices(kCandidates, kLocalFlat, sizeof(kLocalFlat) / sizeof(kLocalFlat[0]),
                          root, is_slash, create_leaf, out_path, out_cap,
                          &saw_eloop, &first_eloop_diag, &fatal_rc, &fatal_diag) == 0) {
        return 0;
    }
    if (fatal_rc != 0) {
        if (diag_out) *diag_out = fatal_diag;
        emit_out_dir_diag_stderr(&fatal_diag);
        return fatal_rc;
    }

    /* Stage 2: Only when ALL local candidates [0..6] were absent (zero fatal local errors),
     * probe cloud/legacy fallback group [7..8] (Pass 1 -> Pass 2). */
    if (run_pass1_indices(kCandidates, kCloudAll, sizeof(kCloudAll) / sizeof(kCloudAll[0]),
                          root, is_slash, create_leaf, out_path, out_cap,
                          &saw_eloop, &first_eloop_diag, &fatal_rc, &fatal_diag) == 0) {
        return 0;
    }
    if (fatal_rc != 0) {
        if (diag_out) *diag_out = fatal_diag;
        emit_out_dir_diag_stderr(&fatal_diag);
        return fatal_rc;
    }
    if (run_pass2_indices(kCandidates, kCloudAll, sizeof(kCloudAll) / sizeof(kCloudAll[0]),
                          root, is_slash, create_leaf, out_path, out_cap,
                          &saw_eloop, &first_eloop_diag, &fatal_rc, &fatal_diag) == 0) {
        return 0;
    }
    if (fatal_rc != 0) {
        if (diag_out) *diag_out = fatal_diag;
        emit_out_dir_diag_stderr(&fatal_diag);
        return fatal_rc;
    }

    dijun_out_dir_diag_t final_diag;
    if (saw_eloop) {
        final_diag = first_eloop_diag;
    } else {
        record_out_dir_diag(&final_diag, 2, -1, "exhausted", ENOENT, -1);
    }
    if (diag_out) *diag_out = final_diag;
    emit_out_dir_diag_stderr(&final_diag);
    return saw_eloop ? -ELOOP : -ENOENT;
}

int dijun_collector_resolve_out_dir(const dijun_collector_cfg_t *cfg,
                                    char *out_path, size_t out_cap,
                                    int create_leaf) {
    return dijun_collector_resolve_out_dir_diag(cfg, out_path, out_cap, create_leaf, NULL);
}

static int query_free_bytes(const dijun_collector_cfg_t *cfg, const char *dir_path,
                            uint64_t *avail_out) {
    if (!avail_out) return -EINVAL;
    if (cfg && cfg->force_fake_free_valid) {
        *avail_out = cfg->force_fake_free_bytes;
        return 0;
    }
    struct statvfs sv;
    if (statvfs(dir_path, &sv) == 0) {
        *avail_out = (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
        return 0;
    }
    /* Try parent / grandparent if leaf (or Download parent) is not yet created */
    char par[384];
    snprintf(par, sizeof(par), "%s", dir_path);
    for (int hop = 0; hop < 2; ++hop) {
        char *sl = strrchr(par, '/');
        if (!sl || sl == par) break;
        *sl = '\0';
        if (statvfs(par, &sv) == 0) {
            *avail_out = (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
            return 0;
        }
        if (errno != ENOENT) break;
    }
    return -errno;
}

static ssize_t read_small_text_rel(int root_fd, const char *rel_path,
                                   char *buf, size_t cap) {
    if (!buf || cap < 2U) return -EINVAL;
    buf[0] = '\0';
    int fd = open_reg_nofollow_rel(root_fd, rel_path, 0, NULL, NULL, NULL);
    if (fd < 0) return fd;
    size_t tot = 0U;
    while (tot < cap - 1U) {
        ssize_t n = read(fd, buf + tot, cap - 1U - tot);
        if (n > 0) tot += (size_t)n;
        else if (n == 0) break;
        else if (errno == EINTR) continue;
        else break;
    }
    close(fd);
    buf[tot] = '\0';
    return (ssize_t)tot;
}

static int parse_para_key(const char *text, const char *key, char *out, size_t cap) {
    size_t klen = strlen(key);
    const char *p = text;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p != '#' && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *v = p + klen + 1U;
            while (*v == ' ' || *v == '\t') v++;
            size_t vl = 0U;
            while (v[vl] && v[vl] != '\n' && v[vl] != '\r') vl++;
            while (vl > 0U && (v[vl - 1U] == ' ' || v[vl - 1U] == '\t')) vl--;
            if (vl >= 2U && v[0] == '"' && v[vl - 1U] == '"') {
                v++;
                vl -= 2U;
            }
            if (vl > 0U) {
                size_t c = (vl < cap - 1U) ? vl : (cap - 1U);
                memcpy(out, v, c);
                out[c] = '\0';
                return 1;
            }
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

void dijun_collector_read_rom_version(const dijun_collector_cfg_t *cfg,
                                      char *out, size_t cap) {
    if (!out || cap == 0U) return;
    snprintf(out, cap, "HarmonyOS-7.0.0.130-SP10-Alpha1-dijun");
    int rfd = open_fs_root(cfg);
    if (rfd < 0) return;

    /* Priority order matches b000031 real device layout:
     * 1. vendor/etc/param/dijun_core.para -> const.dijun.build.version (Gate-V1)
     * 2. vendor/etc/param/dijun_version.para -> const.dijun.build.version / rom.version
     * 3. system/etc/param/ohos_const/product_build.para & system/etc/param/ohos.para
     * 4. sys_prod/etc/param/zz_about_device_dijun.para & about_device_dijun.para
     * 5. vendor/build.prop fallback */
    static const char *const kParaFiles[] = {
        "vendor/etc/param/dijun_core.para",
        "vendor/etc/param/dijun_version.para",
        "system/etc/param/ohos_const/product_build.para",
        "system/etc/param/ohos.para",
        "sys_prod/etc/param/zz_about_device_dijun.para",
        "sys_prod/etc/param/about_device_dijun.para",
        "vendor/build.prop"
    };
    static const char *const kKeys[] = {
        "const.dijun.build.version",
        "const.dijun.rom.version",
        "const.product.software.version",
        "const.ohos.fullname",
        "const.build.ver.physical",
        "ro.build.display.id",
        "ro.vendor.build.version.incremental",
        "ro.vendor.build.fingerprint"
    };
    char buf[8192];
    for (size_t i = 0U; i < sizeof(kParaFiles) / sizeof(kParaFiles[0]); ++i) {
        if (read_small_text_rel(rfd, kParaFiles[i], buf, sizeof(buf)) > 0) {
            for (size_t k = 0U; k < sizeof(kKeys) / sizeof(kKeys[0]); ++k) {
                char val[128];
                if (parse_para_key(buf, kKeys[k], val, sizeof(val))) {
                    snprintf(out, cap, "%s", val);
                    close(rfd);
                    return;
                }
            }
        }
    }
    close(rfd);
}

static void read_kernel_version_short(int root_fd, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    out[0] = '\0';
    char buf[384];
    if (root_fd >= 0 && read_small_text_rel(root_fd, "proc/version", buf, sizeof(buf)) > 0) {
        size_t l = strlen(buf);
        while (l > 0U && (buf[l - 1U] == '\n' || buf[l - 1U] == '\r')) buf[--l] = '\0';
        if (l > 0U) {
            snprintf(out, cap, "%.*s", (int)(cap - 1U), buf);
            return;
        }
    }
    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    if (uname(&uts) == 0 && uts.release[0]) {
        snprintf(out, cap, "%.32s %.96s (%.32s)", uts.sysname, uts.release, uts.machine);
        return;
    }
    snprintf(out, cap, "unavailable");
}

static void read_selinux_mode_str(int root_fd, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    char buf[32];
    if (root_fd >= 0 && read_small_text_rel(root_fd, "sys/fs/selinux/enforce", buf, sizeof(buf)) > 0) {
        if (buf[0] == '1') { snprintf(out, cap, "enforcing"); return; }
        if (buf[0] == '0') { snprintf(out, cap, "permissive"); return; }
    }
    snprintf(out, cap, "unknown");
}

static uint32_t count_avc_denied_in_buf(const uint8_t *buf, size_t len) {
    if (!buf || len < 10U) return 0U;
    uint32_t cnt = 0U;
    size_t i = 0U;
    while (i < len) {
        size_t ls = i;
        while (i < len && buf[i] != '\n') i++;
        size_t llen = i - ls;
        if (i < len && buf[i] == '\n') i++;
        if (llen < 10U) continue;
        /* Linear scan for "avc:" followed by "denied" on same line */
        int found_avc = 0;
        for (size_t j = ls; j + 4U <= ls + llen; ++j) {
            if (!found_avc) {
                if (memcmp(buf + j, "avc:", 4U) == 0) {
                    found_avc = 1;
                    j += 3U;
                }
            } else {
                if (j + 6U <= ls + llen && memcmp(buf + j, "denied", 6U) == 0) {
                    cnt++;
                    break;
                }
            }
        }
    }
    return cnt;
}

static void extract_fault_proc_name(const char *fname, char *out, size_t cap) {
    if (!out || cap < 2U) return;
    out[0] = '\0';
    if (!fname || !fname[0]) return;
    const char *p = fname;
    static const char *const kPfxs[] = {
        "cppcrash-", "appfreeze-", "jscrash-", "syswarning-", "rustpanic-", "freeze-"
    };
    for (size_t i = 0U; i < sizeof(kPfxs) / sizeof(kPfxs[0]); ++i) {
        size_t pl = strlen(kPfxs[i]);
        if (starts_with_ci(p, kPfxs[i])) {
            p += pl;
            break;
        }
    }
    /* Copy until "-<digits>" segment or extension */
    char tmp[64];
    size_t oi = 0U;
    while (*p && oi + 1U < sizeof(tmp)) {
        if (*p == '-' && p[1] >= '0' && p[1] <= '9') {
            /* Check if numeric uid/pid/timestamp segment follows */
            const char *q = p + 1;
            int digs = 0;
            while (*q >= '0' && *q <= '9') { q++; digs++; }
            if (digs >= 2 && (*q == '-' || *q == '.' || *q == '\0')) break;
        }
        unsigned char c = (unsigned char)*p;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' || c == ':') {
            tmp[oi++] = (char)c;
        }
        p++;
    }
    tmp[oi] = '\0';
    /* Strip trailing .log/.txt/.crash if present */
    char *dot = strrchr(tmp, '.');
    if (dot && (ascii_ci_eq(dot, ".log") || ascii_ci_eq(dot, ".txt") || ascii_ci_eq(dot, ".crash"))) {
        *dot = '\0';
    }
    if (!tmp[0]) snprintf(tmp, sizeof(tmp), "unknown");
    snprintf(out, cap, "%s", tmp);
}

/* Read dmesg via override file (tests) or SYSLOG_ACTION_READ_ALL (device).
 * Returns heap buffer (caller frees) and sets *out_len. */
static uint8_t *read_dmesg_bytes(const dijun_collector_cfg_t *cfg, int root_fd,
                                 size_t *out_len, int *err_out) {
    *out_len = 0U;
    if (err_out) *err_out = 0;

    if (cfg && cfg->dmesg_override[0]) {
        struct stat st;
        int fd = open_reg_nofollow_rel(root_fd, cfg->dmesg_override, 0, &st, NULL, NULL);
        if (fd < 0) {
            if (err_out) *err_out = fd;
            return NULL;
        }
        size_t cap = (st.st_size > 0 && (uint64_t)st.st_size <= 8ULL * 1024ULL * 1024ULL)
                         ? (size_t)st.st_size
                         : (8U * 1024U * 1024U);
        uint8_t *buf = (uint8_t *)malloc(cap + 1U);
        if (!buf) {
            close(fd);
            if (err_out) *err_out = -ENOMEM;
            return NULL;
        }
        size_t got = 0U;
        while (got < cap) {
            ssize_t n = read(fd, buf + got, cap - got);
            if (n > 0) got += (size_t)n;
            else if (n == 0) break;
            else if (errno == EINTR) continue;
            else break;
        }
        close(fd);
        buf[got] = '\0';
        *out_len = got;
        return buf;
    }

#ifdef SYS_syslog
    /* SYSLOG_ACTION_SIZE_BUFFER = 10, SYSLOG_ACTION_READ_ALL = 3 */
    long sz = syscall(SYS_syslog, 10, NULL, 0);
    if (sz <= 0) sz = 256 * 1024;
    if (sz > 4 * 1024 * 1024) sz = 4 * 1024 * 1024;
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1U);
    if (!buf) {
        if (err_out) *err_out = -ENOMEM;
        return NULL;
    }
    long n = syscall(SYS_syslog, 3, (char *)buf, (int)sz);
    if (n < 0) {
        int e = errno;
        free(buf);
        if (err_out) *err_out = -e;
        return NULL;
    }
    buf[n] = '\0';
    *out_len = (size_t)n;
    return buf;
#else
    if (err_out) *err_out = -ENOSYS;
    return NULL;
#endif
}

static uint64_t fnv1a_64(const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0U; i < len; ++i) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/* File candidate descriptor discovered during safe openat walk */
typedef struct {
    char     rel_path[320];  /* relative to fs_root */
    char     tar_path[240];  /* destination path inside .tar.gz */
    uint64_t size;
    uint64_t ino;
    int64_t  mtime;
    uint64_t start_offset;   /* non-zero for incremental record delta */
    uint64_t max_bytes;      /* 0 => unlimited up to global cap */
    int      tail_mode;      /* 1 => read tail max_bytes instead of head */
    int      is_gz;
} file_cand_t;

typedef struct {
    file_cand_t *items;
    size_t       count;
    size_t       cap;
    uint32_t     skipped;
    uint32_t     sym_rejected;
    uint32_t     deny_rejected;
} cand_list_t;

static void cand_list_free(cand_list_t *cl) {
    free(cl->items);
    memset(cl, 0, sizeof(*cl));
}

static int cmp_cand_mtime_desc(const void *a, const void *b);

static int cand_list_has_rel_path(const cand_list_t *cl, const char *rel_path) {
    for (size_t i = 0U; i < cl->count; ++i) {
        if (strcmp(cl->items[i].rel_path, rel_path) == 0) return 1;
    }
    return 0;
}

static int cand_list_push(cand_list_t *cl, const file_cand_t *c) {
    if (cand_list_has_rel_path(cl, c->rel_path)) return 0;
    if (cl->count == cl->cap) {
        size_t ncap = cl->cap ? cl->cap * 2U : 32U;
        if (ncap > 8192U) return -ENOSPC;
        file_cand_t *np = (file_cand_t *)realloc(cl->items, ncap * sizeof(file_cand_t));
        if (!np) return -ENOMEM;
        cl->items = np;
        cl->cap = ncap;
    }
    cl->items[cl->count++] = *c;
    return 0;
}

static void collect_single_file_safe(int root_fd, const char *rel_path,
                                     const char *tar_path, uint64_t max_bytes,
                                     int tail_mode, int allow_no_ext,
                                     cand_list_t *out) {
    if (!rel_path || !tar_path || !out || cand_list_has_rel_path(out, rel_path)) return;
    const char *base = strrchr(rel_path, '/');
    base = base ? (base + 1) : rel_path;
    if (is_forbidden_component(base)) {
        out->deny_rejected++;
        out->skipped++;
        return;
    }
    if (!is_allowed_diag_ext(base, 1, allow_no_ext)) {
        out->skipped++;
        return;
    }
    struct stat st;
    int sym_h = 0, deny_h = 0;
    int fd = open_reg_nofollow_rel(root_fd, rel_path, 1, &st, &sym_h, &deny_h);
    out->sym_rejected += (uint32_t)sym_h;
    out->deny_rejected += (uint32_t)deny_h;
    if (fd < 0) {
        if (fd != -ENOENT) out->skipped++;
        return;
    }
    close(fd);
    file_cand_t fc;
    memset(&fc, 0, sizeof(fc));
    snprintf(fc.rel_path, sizeof(fc.rel_path), "%s", rel_path);
    snprintf(fc.tar_path, sizeof(fc.tar_path), "%s", tar_path);
    fc.size = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
    fc.ino = (uint64_t)st.st_ino;
    fc.mtime = (int64_t)st.st_mtime;
    fc.max_bytes = max_bytes;
    fc.tail_mode = tail_mode;
    fc.is_gz = ends_with_ci(base, ".gz") ? 1 : 0;
    if (fc.is_gz) {
        size_t tl = strlen(fc.tar_path);
        if (tl > 3U) fc.tar_path[tl - 3U] = '\0';
    }
    (void)cand_list_push(out, &fc);
}

static void walk_sidecar_camera_subdir(int root_fd, const char *sub_name,
                                       const char *tar_prefix, uint32_t max_files,
                                       uint64_t max_bytes, cand_list_t *out) {
    char rel_dir[256];
    snprintf(rel_dir, sizeof(rel_dir), "data/dijun-sidecar/data_vendor/camera/%s", sub_name);
    int sym_h = 0, deny_h = 0;
    int dfd = open_dir_nofollow_rel(root_fd, rel_dir, 1, &sym_h, &deny_h);
    out->sym_rejected += (uint32_t)sym_h;
    out->deny_rejected += (uint32_t)deny_h;
    if (dfd < 0) {
        if (dfd != -ENOENT) out->skipped++;
        return;
    }
    DIR *dp = fdopendir(dfd);
    if (!dp) {
        close(dfd);
        return;
    }
    cand_list_t tmp = {0};
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        const char *name = de->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0 || name[0] == '.') continue;
        if (is_forbidden_component(name)) {
            out->deny_rejected++;
            out->skipped++;
            continue;
        }
        /* Sidecar camera subdirs: strictly allow text logs (.txt/.log) only */
        if (!(ends_with_ci(name, ".txt") || ends_with_ci(name, ".log"))) {
            out->skipped++;
            continue;
        }
        struct stat lst;
        if (fstatat(dirfd(dp), name, &lst, AT_SYMLINK_NOFOLLOW) != 0) {
            out->skipped++;
            continue;
        }
        if (S_ISLNK(lst.st_mode)) {
            out->sym_rejected++;
            out->skipped++;
            continue;
        }
        if (!S_ISREG(lst.st_mode)) {
            out->skipped++;
            continue;
        }
        file_cand_t fc;
        memset(&fc, 0, sizeof(fc));
        int nr = snprintf(fc.rel_path, sizeof(fc.rel_path), "%s/%s", rel_dir, name);
        int nt = snprintf(fc.tar_path, sizeof(fc.tar_path), "%s/%s", tar_prefix, name);
        if (nr < 0 || (size_t)nr >= sizeof(fc.rel_path) ||
            nt < 0 || (size_t)nt >= sizeof(fc.tar_path)) {
            out->skipped++;
            continue;
        }
        fc.size = (lst.st_size > 0) ? (uint64_t)lst.st_size : 0ULL;
        fc.ino = (uint64_t)lst.st_ino;
        fc.mtime = (int64_t)lst.st_mtime;
        fc.max_bytes = max_bytes;
        fc.tail_mode = 1;
        (void)cand_list_push(&tmp, &fc);
    }
    closedir(dp);
    if (tmp.count > 1U) qsort(tmp.items, tmp.count, sizeof(file_cand_t), cmp_cand_mtime_desc);
    for (size_t i = 0U; i < tmp.count && i < max_files; ++i) {
        (void)cand_list_push(out, &tmp.items[i]);
    }
    cand_list_free(&tmp);
}

static int cmp_cand_mtime_desc(const void *a, const void *b) {
    const file_cand_t *ca = (const file_cand_t *)a;
    const file_cand_t *cb = (const file_cand_t *)b;
    if (cb->mtime > ca->mtime) return 1;
    if (cb->mtime < ca->mtime) return -1;
    return strcmp(ca->rel_path, cb->rel_path);
}

static int cmp_cand_path_asc(const void *a, const void *b) {
    const file_cand_t *ca = (const file_cand_t *)a;
    const file_cand_t *cb = (const file_cand_t *)b;
    return strcmp(ca->tar_path, cb->tar_path);
}

static void walk_dir_safe(int root_fd, const char *rel_dir, const char *tar_prefix,
                          int max_depth, int allow_gz, int allow_no_ext,
                          uint32_t max_entries, cand_list_t *out) {
    if (max_depth < 0 || out->count >= max_entries) return;

    int sym_h = 0, deny_h = 0;
    int dfd = open_dir_nofollow_rel(root_fd, rel_dir, 1, &sym_h, &deny_h);
    out->sym_rejected += (uint32_t)sym_h;
    out->deny_rejected += (uint32_t)deny_h;
    if (dfd < 0) {
        if (sym_h || deny_h) out->skipped++;
        return;
    }

    DIR *dp = fdopendir(dfd);
    if (!dp) {
        close(dfd);
        return;
    }

    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (out->count >= max_entries) break;
        const char *name = de->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        if (is_forbidden_component(name)) {
            out->deny_rejected++;
            out->skipped++;
            continue;
        }
        /* Reject dotfiles / temporary files */
        if (name[0] == '.') continue;

        struct stat lst;
        if (fstatat(dirfd(dp), name, &lst, AT_SYMLINK_NOFOLLOW) != 0) {
            out->skipped++;
            continue;
        }
        if (S_ISLNK(lst.st_mode)) {
            out->sym_rejected++;
            out->skipped++;
            continue;
        }

        char child_rel[320];
        char child_tar[240];
        int nr = snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_dir, name);
        int nt = snprintf(child_tar, sizeof(child_tar), "%s/%s", tar_prefix, name);
        if (nr < 0 || (size_t)nr >= sizeof(child_rel) ||
            nt < 0 || (size_t)nt >= sizeof(child_tar)) {
            out->skipped++;
            continue;
        }

        if (S_ISDIR(lst.st_mode)) {
            if (strcmp(rel_dir, "data/vendor/dijun") == 0 && strcmp(name, "selinux_audit") == 0) {
                continue; /* Already collected under selinux_audit/vendor */
            }
            if (max_depth > 0) {
                walk_dir_safe(root_fd, child_rel, child_tar, max_depth - 1,
                              allow_gz, allow_no_ext, max_entries, out);
            }
            continue;
        }
        if (!S_ISREG(lst.st_mode)) {
            /* Skip FIFOs, sockets, char/block devices */
            out->skipped++;
            continue;
        }
        if (!is_allowed_diag_ext(name, allow_gz, allow_no_ext)) {
            out->skipped++;
            continue;
        }

        file_cand_t fc;
        memset(&fc, 0, sizeof(fc));
        snprintf(fc.rel_path, sizeof(fc.rel_path), "%s", child_rel);
        snprintf(fc.tar_path, sizeof(fc.tar_path), "%s", child_tar);
        fc.size = (lst.st_size > 0) ? (uint64_t)lst.st_size : 0ULL;
        fc.ino = (uint64_t)lst.st_ino;
        fc.mtime = (int64_t)lst.st_mtime;
        fc.is_gz = ends_with_ci(name, ".gz") ? 1 : 0;
        if (fc.is_gz) {
            /* Output decompressed + sanitized text file without .gz suffix */
            size_t tl = strlen(fc.tar_path);
            if (tl > 3U) fc.tar_path[tl - 3U] = '\0';
        }
        if (cand_list_push(out, &fc) != 0) break;
    }
    closedir(dp);
}

/* Safe sysfs battery reader: Linux /sys/class/power_supply/battery is ALWAYS a kernel
 * symlink to ../../devices/.../power_supply/battery. Allow ONLY a real directory (tests)
 * OR a kernel symlink strictly confined under sys/devices/ with zero '..' escape! */
static ssize_t read_sysfs_battery_attr(int root_fd, const char *attr_name,
                                       char *buf, size_t cap) {
    if (!attr_name || !attr_name[0] || !buf || cap < 2U) return -EINVAL;
    for (const char *p = attr_name; *p; ++p) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '_')) return -EINVAL;
    }
    buf[0] = '\0';

    int ps_fd = open_dir_nofollow_rel_ex(root_fd, "sys/class/power_supply", 0, NULL, NULL, 0);
    if (ps_fd < 0) return ps_fd;

    int batt_fd = openat(ps_fd, "battery", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (batt_fd < 0) {
        int oe = errno;
        struct stat lst;
        if ((oe == ELOOP || oe == ENOTDIR) &&
            fstatat(ps_fd, "battery", &lst, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISLNK(lst.st_mode)) {
            char link_tgt[256];
            ssize_t ln = readlinkat(ps_fd, "battery", link_tgt, sizeof(link_tgt) - 1U);
            close(ps_fd);
            if (ln <= 0) return -ELOOP;
            link_tgt[ln] = '\0';
            /* Strictly require kernel sysfs symlink "../../devices/<safe_rel>" */
            if (strncmp(link_tgt, "../../devices/", 14U) != 0) return -ELOOP;
            const char *dev_sub = link_tgt + 6; /* "devices/..." */
            if (strstr(dev_sub, "..") != NULL) return -ELOOP;
            char sys_rel[300];
            snprintf(sys_rel, sizeof(sys_rel), "sys/%s", dev_sub);
            batt_fd = open_dir_nofollow_rel_ex(root_fd, sys_rel, 0, NULL, NULL, 0);
            if (batt_fd < 0) return batt_fd;
        } else {
            close(ps_fd);
            return -oe;
        }
    } else {
        close(ps_fd);
    }

    int fd = openat(batt_fd, attr_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    int e = errno;
    close(batt_fd);
    if (fd < 0) return -e;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EACCES;
    }
    size_t tot = 0U;
    while (tot < cap - 1U) {
        ssize_t n = read(fd, buf + tot, cap - 1U - tot);
        if (n > 0) tot += (size_t)n;
        else if (n == 0) break;
        else if (errno == EINTR) continue;
        else break;
    }
    close(fd);
    buf[tot] = '\0';
    return (ssize_t)tot;
}

/* Generate sanitized-ready CORE-STATUS.txt content */
static size_t build_core_status(const dijun_collector_cfg_t *cfg, int root_fd,
                                const char *rom_ver, char *out, size_t cap) {
    char boot_id[128] = "unavailable";
    char uptime[128] = "unavailable";
    char loadavg[128] = "unavailable";
    char batt_cap[32] = "unavailable";
    char batt_temp[32] = "unavailable";
    char batt_stat[64] = "unavailable";
    char kernel_ver[256] = "unavailable";
    char meminfo[512] = "";

    (void)read_small_text_rel(root_fd, "proc/sys/kernel/random/boot_id", boot_id, sizeof(boot_id));
    (void)read_small_text_rel(root_fd, "proc/uptime", uptime, sizeof(uptime));
    (void)read_small_text_rel(root_fd, "proc/loadavg", loadavg, sizeof(loadavg));
    (void)read_small_text_rel(root_fd, "proc/version", kernel_ver, sizeof(kernel_ver));
    (void)read_small_text_rel(root_fd, "proc/meminfo", meminfo, sizeof(meminfo));
    (void)read_sysfs_battery_attr(root_fd, "capacity", batt_cap, sizeof(batt_cap));
    (void)read_sysfs_battery_attr(root_fd, "temp", batt_temp, sizeof(batt_temp));
    (void)read_sysfs_battery_attr(root_fd, "status", batt_stat, sizeof(batt_stat));

    /* Strip trailing newlines */
    char *fields[] = { boot_id, uptime, loadavg, batt_cap, batt_temp, batt_stat, kernel_ver };
    for (size_t i = 0U; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        size_t l = strlen(fields[i]);
        while (l > 0U && (fields[i][l - 1U] == '\n' || fields[i][l - 1U] == '\r')) {
            fields[i][--l] = '\0';
        }
        if (l == 0U) snprintf(fields[i], 16U, "unavailable");
    }

    int64_t wall = get_wall_sec(cfg);
    int64_t mono = get_mono_sec(cfg);

    /* Extract first 4 lines of meminfo */
    char mem_short[256] = "unavailable";
    if (meminfo[0]) {
        size_t mi = 0U;
        int lines = 0;
        for (size_t i = 0U; meminfo[i] && mi + 1U < sizeof(mem_short); ++i) {
            mem_short[mi++] = meminfo[i];
            if (meminfo[i] == '\n' && ++lines >= 4) break;
        }
        mem_short[mi] = '\0';
    }

    int n = snprintf(
        out, cap,
        "rom_version=%s\n"
        "device_product=dijun\n"
        "device_model=25042PN24C\n"
        "soc=XRING O1\n"
        "wall_epoch_sec=%lld\n"
        "mono_sec=%lld\n"
        "boot_id=%s\n"
        "uptime=%s\n"
        "loadavg=%s\n"
        "battery_capacity_pct=%s\n"
        "battery_temp_deci_c=%s\n"
        "battery_status=%s\n"
        "kernel_version=%s\n"
        "sanitization=mandatory_always_on\n"
        "network_upload=disabled_offline_only\n"
        "meminfo_head:\n%s\n",
        rom_ver,
        (long long)wall,
        (long long)mono,
        boot_id, uptime, loadavg,
        batt_cap, batt_temp, batt_stat,
        kernel_ver,
        mem_short);
    if (n < 0) return 0U;
    return ((size_t)n >= cap) ? (cap - 1U) : (size_t)n;
}

/* Streaming RFC 1952 gzip + POSIX USTAR tar writer */
typedef struct {
    int      out_fd;
    z_stream zs;
    int      zs_init;
    gz_header gzh;
    uint8_t  zbuf[IO_CHUNK_BYTES];
    uint64_t bytes_written;
    int      dir_fd;
    uint64_t max_archive_bytes;
} targz_writer_t;

static int write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else return (w < 0) ? -errno : -EIO;
    }
    return 0;
}

static int targz_init(targz_writer_t *tw, int out_fd, int dir_fd, uint64_t max_archive_bytes) {
    memset(tw, 0, sizeof(*tw));
    tw->out_fd = out_fd;
    tw->dir_fd = dir_fd;
    tw->max_archive_bytes = max_archive_bytes;
    int zrc = deflateInit2(&tw->zs, 6, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY);
    if (zrc != Z_OK) return -ENOMEM;
    tw->zs_init = 1;
    /* Deterministic gzip header: mtime=0, OS=Unix(3) */
    tw->gzh.os = 3;
    tw->gzh.time = 0;
    (void)deflateSetHeader(&tw->zs, &tw->gzh);
    return 0;
}

static int targz_feed_raw(targz_writer_t *tw, const uint8_t *data, size_t len, int flush) {
    tw->zs.next_in = (Bytef *)(uintptr_t)data;
    tw->zs.avail_in = (uInt)len;
    for (;;) {
        tw->zs.next_out = tw->zbuf;
        tw->zs.avail_out = (uInt)sizeof(tw->zbuf);
        int zrc = deflate(&tw->zs, flush);
        if (zrc != Z_OK && zrc != Z_STREAM_END && zrc != Z_BUF_ERROR) {
            return -EIO;
        }
        size_t have = sizeof(tw->zbuf) - (size_t)tw->zs.avail_out;
        if (have > 0U) {
            if (tw->max_archive_bytes > 0U &&
                tw->bytes_written + have > tw->max_archive_bytes) {
                return -ENOSPC;
            }
            int rc = write_all_fd(tw->out_fd, tw->zbuf, have);
            if (rc != 0) return rc;
            tw->bytes_written += have;
        }
        if (flush == Z_FINISH) {
            if (zrc == Z_STREAM_END) break;
        } else {
            if (tw->zs.avail_in == 0U && tw->zs.avail_out > 0U) break;
        }
    }
    return 0;
}

static int targz_write_ustar_header(targz_writer_t *tw, const char *tar_path,
                                    uint64_t size, int64_t mtime) {
    uint8_t hdr[512];
    memset(hdr, 0, sizeof(hdr));

    while (*tar_path == '/') tar_path++;
    char clean[256];
    snprintf(clean, sizeof(clean), "%s", tar_path);
    size_t plen = strlen(clean);
    if (plen <= 100U) {
        memcpy(hdr, clean, plen);
    } else {
        /* Split into USTAR prefix[155] + name[100] at '/' */
        const char *split = NULL;
        for (size_t i = plen - 1U; i > 0U; --i) {
            if (clean[i] == '/' && (plen - i - 1U) <= 100U && i <= 155U) {
                split = clean + i;
                break;
            }
        }
        if (split) {
            size_t pref_len = (size_t)(split - clean);
            size_t name_len = plen - pref_len - 1U;
            memcpy(hdr + 345, clean, pref_len);
            memcpy(hdr, split + 1, name_len);
        } else {
            /* Safe truncation preserving tail filename */
            memcpy(hdr, clean + (plen - 100U), 100U);
        }
    }

    snprintf((char *)hdr + 100, 8U, "%07o", 0644U);
    snprintf((char *)hdr + 108, 8U, "%07o", 0U);
    snprintf((char *)hdr + 116, 8U, "%07o", 0U);
    if (size > 077777777777ULL) return -EFBIG;
    snprintf((char *)hdr + 124, 12U, "%011llo", (unsigned long long)size);
    uint64_t mt = (mtime > 0) ? (uint64_t)mtime : 0ULL;
    snprintf((char *)hdr + 136, 12U, "%011llo", (unsigned long long)(mt & 077777777777ULL));
    memset(hdr + 148, ' ', 8U);
    hdr[156] = '0'; /* regular file */
    memcpy(hdr + 257, "ustar", 6U);
    hdr[263] = '0';
    hdr[264] = '0';
    snprintf((char *)hdr + 265, 32U, "root");
    snprintf((char *)hdr + 297, 32U, "root");

    unsigned sum = 0U;
    for (size_t i = 0U; i < 512U; ++i) sum += (unsigned)hdr[i];
    snprintf((char *)hdr + 148, 8U, "%06o", sum);
    hdr[154] = '\0';
    hdr[155] = ' ';

    return targz_feed_raw(tw, hdr, 512U, Z_NO_FLUSH);
}

static int targz_pad_512(targz_writer_t *tw, uint64_t size) {
    size_t rem = (size_t)(size & 511ULL);
    if (rem == 0U) return 0;
    uint8_t zeros[512];
    memset(zeros, 0, sizeof(zeros));
    return targz_feed_raw(tw, zeros, 512U - rem, Z_NO_FLUSH);
}

static int targz_add_buffer(targz_writer_t *tw, const char *tar_path,
                            const uint8_t *data, size_t len, int64_t mtime) {
    int rc = targz_write_ustar_header(tw, tar_path, (uint64_t)len, mtime);
    if (rc != 0) return rc;
    size_t off = 0U;
    while (off < len) {
        size_t chunk = (len - off > IO_CHUNK_BYTES) ? IO_CHUNK_BYTES : (len - off);
        rc = targz_feed_raw(tw, data + off, chunk, Z_NO_FLUSH);
        if (rc != 0) return rc;
        off += chunk;
    }
    return targz_pad_512(tw, (uint64_t)len);
}

static int targz_finish(targz_writer_t *tw) {
    if (!tw->zs_init) return 0;
    uint8_t eof_blocks[1024];
    memset(eof_blocks, 0, sizeof(eof_blocks));
    int rc = targz_feed_raw(tw, eof_blocks, sizeof(eof_blocks), Z_NO_FLUSH);
    if (rc == 0) {
        rc = targz_feed_raw(tw, eof_blocks, 0U, Z_FINISH);
    }
    deflateEnd(&tw->zs);
    tw->zs_init = 0;
    return rc;
}

static void targz_abort(targz_writer_t *tw) {
    if (tw->zs_init) {
        deflateEnd(&tw->zs);
        tw->zs_init = 0;
    }
}

/* Hybrid memory / unlinked disk staging sink for sanitized bytes (ONLY sanitized bytes!) */
typedef struct {
    int      dir_fd;
    uint8_t *mem;
    size_t   mem_len;
    size_t   mem_cap;
    int      tmp_fd;
    uint64_t total_len;
    uint64_t max_bytes;
} san_sink_t;

static void san_sink_init(san_sink_t *sk, int dir_fd, uint64_t max_bytes) {
    memset(sk, 0, sizeof(*sk));
    sk->dir_fd = dir_fd;
    sk->tmp_fd = -1;
    sk->max_bytes = max_bytes;
}

static void san_sink_free(san_sink_t *sk) {
    free(sk->mem);
    sk->mem = NULL;
    if (sk->tmp_fd >= 0) {
        close(sk->tmp_fd);
        sk->tmp_fd = -1;
    }
    sk->mem_len = 0U;
    sk->mem_cap = 0U;
    sk->total_len = 0U;
}

static int san_sink_spill_to_fd(san_sink_t *sk) {
    static uint32_t s_seq = 0U;
    uint32_t seq = __atomic_add_fetch(&s_seq, 1U, __ATOMIC_RELAXED);
    char tname[96];
    snprintf(tname, sizeof(tname), ".dijun-san-stage-%ld-%u.tmp",
             (long)getpid(), (unsigned)seq);
    int fd = openat(sk->dir_fd, tname, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    /* Unlink immediately so even abrupt termination leaves zero temp file */
    (void)unlinkat(sk->dir_fd, tname, 0);
    if (sk->mem_len > 0U) {
        int rc = write_all_fd(fd, sk->mem, sk->mem_len);
        if (rc != 0) {
            close(fd);
            return rc;
        }
    }
    free(sk->mem);
    sk->mem = NULL;
    sk->mem_len = 0U;
    sk->mem_cap = 0U;
    sk->tmp_fd = fd;
    return 0;
}

static int san_sink_emit(const uint8_t *data, size_t len, void *ctx) {
    san_sink_t *sk = (san_sink_t *)ctx;
    if (len == 0U) return 0;
    if (sk->max_bytes > 0U && sk->total_len + len > sk->max_bytes) {
        return -EFBIG;
    }
    if (sk->tmp_fd >= 0) {
        int rc = write_all_fd(sk->tmp_fd, data, len);
        if (rc != 0) return rc;
        sk->total_len += len;
        return 0;
    }
    if (sk->mem_len + len > MEM_STAGE_THRESHOLD) {
        int rc = san_sink_spill_to_fd(sk);
        if (rc != 0) return rc;
        rc = write_all_fd(sk->tmp_fd, data, len);
        if (rc != 0) return rc;
        sk->total_len += len;
        return 0;
    }
    if (sk->mem_len + len > sk->mem_cap) {
        size_t ncap = sk->mem_cap ? sk->mem_cap * 2U : 4096U;
        while (ncap < sk->mem_len + len) ncap *= 2U;
        if (ncap > MEM_STAGE_THRESHOLD) ncap = MEM_STAGE_THRESHOLD;
        uint8_t *np = (uint8_t *)realloc(sk->mem, ncap);
        if (!np) return -ENOMEM;
        sk->mem = np;
        sk->mem_cap = ncap;
    }
    memcpy(sk->mem + sk->mem_len, data, len);
    sk->mem_len += len;
    sk->total_len += len;
    return 0;
}

static int targz_add_san_sink(targz_writer_t *tw, const char *tar_path,
                              san_sink_t *sk, int64_t mtime) {
    if (sk->tmp_fd < 0) {
        return targz_add_buffer(tw, tar_path, sk->mem ? sk->mem : (const uint8_t *)"",
                                sk->mem_len, mtime);
    }
    if (lseek(sk->tmp_fd, 0, SEEK_SET) < 0) return -errno;
    int rc = targz_write_ustar_header(tw, tar_path, sk->total_len, mtime);
    if (rc != 0) return rc;
    uint8_t rbuf[IO_CHUNK_BYTES];
    uint64_t rem = sk->total_len;
    while (rem > 0U) {
        size_t want = (rem > sizeof(rbuf)) ? sizeof(rbuf) : (size_t)rem;
        ssize_t n = read(sk->tmp_fd, rbuf, want);
        if (n > 0) {
            rc = targz_feed_raw(tw, rbuf, (size_t)n, Z_NO_FLUSH);
            if (rc != 0) return rc;
            rem -= (uint64_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return -EIO;
        }
    }
    return targz_pad_512(tw, sk->total_len);
}

/* Circular ring buffer for keeping tail of a decompressed .gz in minimal tier */
typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   head;
    size_t   used;
} tail_ring_t;

static void tail_ring_push(tail_ring_t *r, const uint8_t *data, size_t len) {
    if (len >= r->cap) {
        memcpy(r->buf, data + (len - r->cap), r->cap);
        r->head = 0U;
        r->used = r->cap;
        return;
    }
    size_t wpos = (r->head + r->used) % r->cap;
    size_t first = r->cap - wpos;
    if (first > len) first = len;
    memcpy(r->buf + wpos, data, first);
    if (len > first) {
        memcpy(r->buf, data + first, len - first);
    }
    if (r->used + len <= r->cap) {
        r->used += len;
    } else {
        size_t over = (r->used + len) - r->cap;
        r->head = (r->head + over) % r->cap;
        r->used = r->cap;
    }
}

/* Merge per-file sanitize stats atomically ONLY after the file succeeds and enters tar.gz */
static void merge_san_stats(dijun_san_stats_t *dst, const dijun_san_stats_t *src) {
    if (!dst || !src) return;
    for (unsigned c = 0U; c < (unsigned)SAN_CAT_COUNT; ++c) {
        dst->counts[c] += src->counts[c];
    }
    dst->total_redactions += src->total_redactions;
    dst->bytes_in += src->bytes_in;
    dst->bytes_out += src->bytes_out;
    for (uint32_t i = 0U; i < src->preview_count && dst->preview_count < DIJUN_SAN_MAX_PREVIEWS; ++i) {
        int has_new = 0;
        for (unsigned c = 0U; c < (unsigned)SAN_CAT_COUNT; ++c) {
            if (src->preview_cat_seen[c] && !dst->preview_cat_seen[c]) {
                has_new = 1;
                break;
            }
        }
        if (dst->preview_count >= 8U && !has_new) break;
        dst->previews[dst->preview_count++] = src->previews[i];
        for (unsigned c = 0U; c < (unsigned)SAN_CAT_COUNT; ++c) {
            if (src->preview_cat_seen[c]) dst->preview_cat_seen[c] = 1U;
        }
    }
}

/* Sanitize a plain or .gz file strictly via openat(O_NOFOLLOW) and append to tar.gz.
 * NEVER emits raw unsanitized .gz bytes on inflate error or bomb cap (Fail-Closed).
 * Commits sanitize stats and gz_total_inflated atomically ONLY on success. */
static int pack_sanitized_file(const dijun_collector_cfg_t *cfg, int root_fd,
                               targz_writer_t *tw, const file_cand_t *fc,
                               dijun_san_stats_t *san_stats,
                               uint64_t *gz_total_inflated,
                               uint64_t *raw_bytes_accum,
                               uint64_t *out_san_size,
                               int *sym_hits, int *deny_hits,
                               char *skip_reason, size_t skip_cap) {
    *out_san_size = 0U;
    skip_reason[0] = '\0';

    struct stat st;
    int fd = open_reg_nofollow_rel(root_fd, fc->rel_path, 1, &st, sym_hits, deny_hits);
    if (fd < 0) {
        snprintf(skip_reason, skip_cap, "open_failed(%d)", fd);
        return fd;
    }

    uint8_t probe[2] = {0, 0};
    ssize_t pn = pread(fd, probe, 2U, 0);
    int treat_gz = fc->is_gz || (pn == 2 && probe[0] == 0x1FU && probe[1] == 0x8BU);

    uint64_t max_out = cfg->max_full_raw_bytes;
    if (fc->max_bytes > 0U && fc->max_bytes * 2U + 65536U < max_out) {
        max_out = fc->max_bytes * 2U + 65536U;
    }

    dijun_san_stats_t *file_san = (dijun_san_stats_t *)calloc(1U, sizeof(*file_san));
    if (!file_san) {
        close(fd);
        snprintf(skip_reason, skip_cap, "oom");
        return -ENOMEM;
    }

    san_sink_t sink;
    san_sink_init(&sink, tw->dir_fd, max_out);

    dijun_san_stream_t sstrm;
    dijun_san_stream_init(&sstrm, file_san, fc->tar_path);

    int rc = 0;
    uint64_t file_gz_inflated = 0ULL;
    uint64_t file_raw_used = 0ULL;

    if (treat_gz) {
        /* Decompress & sanitize with strict bomb caps */
        z_stream iz;
        memset(&iz, 0, sizeof(iz));
        if (inflateInit2(&iz, 15 + 32) != Z_OK) {
            close(fd);
            san_sink_free(&sink);
            free(file_san);
            snprintf(skip_reason, skip_cap, "gzip_init_failed");
            return -ENOMEM;
        }
        tail_ring_t ring = {0};
        if (fc->tail_mode && fc->max_bytes > 0U) {
            ring.cap = (size_t)fc->max_bytes;
            ring.buf = (uint8_t *)malloc(ring.cap);
            if (!ring.buf) {
                inflateEnd(&iz);
                close(fd);
                san_sink_free(&sink);
                free(file_san);
                return -ENOMEM;
            }
        }
        uint8_t inbuf[IO_CHUNK_BYTES];
        uint8_t outbuf[IO_CHUNK_BYTES];
        uint64_t inflated_this = 0U;
        int eof_in = 0;
        int stream_ok = 0;

        while (rc == 0) {
            if (iz.avail_in == 0U && !eof_in) {
                ssize_t n = read(fd, inbuf, sizeof(inbuf));
                if (n > 0) {
                    iz.next_in = inbuf;
                    iz.avail_in = (uInt)n;
                } else if (n == 0) {
                    eof_in = 1;
                } else if (errno == EINTR) {
                    continue;
                } else {
                    rc = -errno;
                    break;
                }
            }
            iz.next_out = outbuf;
            iz.avail_out = (uInt)sizeof(outbuf);
            int zrc = inflate(&iz, Z_NO_FLUSH);
            size_t have = sizeof(outbuf) - (size_t)iz.avail_out;
            if (have > 0U) {
                inflated_this += have;
                if (inflated_this > cfg->max_gz_inflate_file ||
                    (*gz_total_inflated + inflated_this) > cfg->max_gz_inflate_total) {
                    snprintf(skip_reason, skip_cap, "gzip_bomb_cap_exceeded");
                    rc = -EFBIG;
                    break;
                }
                if (ring.buf) {
                    tail_ring_push(&ring, outbuf, have);
                } else {
                    if (fc->max_bytes > 0U && inflated_this > fc->max_bytes) {
                        size_t allow = have - (size_t)(inflated_this - fc->max_bytes);
                        if (allow > 0U) {
                            rc = dijun_san_stream_feed(&sstrm, outbuf, allow, san_sink_emit, &sink);
                        }
                        stream_ok = 1;
                        break;
                    }
                    rc = dijun_san_stream_feed(&sstrm, outbuf, have, san_sink_emit, &sink);
                }
            }
            if (zrc == Z_STREAM_END) {
                /* Handle concatenated gzip members even when member 1 ends on exact chunk boundary */
                if (iz.avail_in == 0U && !eof_in) {
                    ssize_t n = 0;
                    do { n = read(fd, inbuf, sizeof(inbuf)); } while (n < 0 && errno == EINTR);
                    if (n > 0) {
                        iz.next_in = inbuf;
                        iz.avail_in = (uInt)n;
                    } else if (n == 0) {
                        eof_in = 1;
                    } else {
                        rc = -errno;
                        break;
                    }
                }
                if (iz.avail_in > 0U) {
                    if (inflateReset(&iz) != Z_OK) { rc = -EIO; break; }
                    continue;
                }
                stream_ok = 1;
                break;
            }
            if (zrc == Z_BUF_ERROR && eof_in) {
                snprintf(skip_reason, skip_cap, "gzip_truncated_fail_closed");
                rc = -EILSEQ;
                break;
            }
            if (zrc != Z_OK) {
                snprintf(skip_reason, skip_cap, "gzip_corrupt_fail_closed(%d)", zrc);
                rc = -EILSEQ;
                break;
            }
        }
        inflateEnd(&iz);
        if (rc == 0 && stream_ok && ring.buf && ring.used > 0U) {
            size_t first = ring.cap - ring.head;
            if (first > ring.used) first = ring.used;
            rc = dijun_san_stream_feed(&sstrm, ring.buf + ring.head, first, san_sink_emit, &sink);
            if (rc == 0 && ring.used > first) {
                rc = dijun_san_stream_feed(&sstrm, ring.buf, ring.used - first, san_sink_emit, &sink);
            }
        }
        int used_ring = (ring.buf != NULL);
        size_t ring_used = ring.used;
        free(ring.buf);
        if (rc == 0 && !stream_ok) {
            snprintf(skip_reason, skip_cap, "gzip_incomplete_fail_closed");
            rc = -EILSEQ;
        }
        if (rc == 0) {
            file_gz_inflated = inflated_this;
            file_raw_used = used_ring ? ring_used : inflated_this;
        }
    } else {
        uint64_t fsz = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
        uint64_t off = fc->start_offset;
        if (fc->tail_mode && fc->max_bytes > 0U && fsz > fc->max_bytes) {
            off = fsz - fc->max_bytes;
        }
        if (off > fsz) off = 0ULL; /* truncated/rotated */
        if (off > 0U && lseek(fd, (off_t)off, SEEK_SET) < 0) {
            close(fd);
            san_sink_free(&sink);
            free(file_san);
            snprintf(skip_reason, skip_cap, "lseek_failed");
            return -errno;
        }
        uint64_t read_limit = (fc->max_bytes > 0U) ? fc->max_bytes : cfg->max_full_raw_bytes;
        uint64_t got_tot = 0U;
        uint8_t rbuf[IO_CHUNK_BYTES];
        while (got_tot < read_limit) {
            size_t want = sizeof(rbuf);
            if (read_limit - got_tot < want) want = (size_t)(read_limit - got_tot);
            ssize_t n = read(fd, rbuf, want);
            if (n > 0) {
                if ((*raw_bytes_accum + got_tot + (uint64_t)n) > cfg->max_full_raw_bytes) {
                    snprintf(skip_reason, skip_cap, "global_raw_cap_reached");
                    rc = -EFBIG;
                    break;
                }
                rc = dijun_san_stream_feed(&sstrm, rbuf, (size_t)n, san_sink_emit, &sink);
                if (rc != 0) break;
                got_tot += (uint64_t)n;
            } else if (n == 0) {
                break;
            } else if (errno == EINTR) {
                continue;
            } else {
                rc = -errno;
                break;
            }
        }
        if (rc == 0) file_raw_used = got_tot;
    }
    close(fd);

    if (rc == 0) {
        rc = dijun_san_stream_finish(&sstrm, san_sink_emit, &sink);
    }
    if (rc == 0) {
        rc = targz_add_san_sink(tw, fc->tar_path, &sink, fc->mtime);
        if (rc == 0) {
            *out_san_size = sink.total_len;
            *gz_total_inflated += file_gz_inflated;
            *raw_bytes_accum += file_raw_used;
            merge_san_stats(san_stats, file_san);
        }
    }
    san_sink_free(&sink);
    free(file_san);
    return rc;
}

static int pack_sanitized_buffer(targz_writer_t *tw, const char *tar_path,
                                 const uint8_t *raw, size_t raw_len, int64_t mtime,
                                 dijun_san_stats_t *san_stats, uint64_t *out_san_size) {
    san_sink_t sink;
    san_sink_init(&sink, tw->dir_fd, raw_len * 2U + 65536U);
    dijun_san_stream_t sstrm;
    dijun_san_stream_init(&sstrm, san_stats, tar_path);
    int rc = dijun_san_stream_feed(&sstrm, raw, raw_len, san_sink_emit, &sink);
    if (rc == 0) rc = dijun_san_stream_finish(&sstrm, san_sink_emit, &sink);
    if (rc == 0) rc = targz_add_san_sink(tw, tar_path, &sink, mtime);
    if (rc == 0 && out_san_size) *out_san_size = sink.total_len;
    san_sink_free(&sink);
    return rc;
}

/* Recording session baseline state */
typedef struct {
    char     rel_path[320];
    uint64_t ino;
    uint64_t size;
    int64_t  mtime;
} base_file_t;

typedef struct {
    int64_t         start_mono_sec;
    int64_t         start_wall_sec;
    uint32_t        max_duration_sec;
    dijun_log_cat_t category;
    uint64_t        dmesg_bytes;
    uint64_t        dmesg_tail_hash;
    uint32_t        hilog_count;
    uint32_t        fault_count;
    base_file_t    *files;
    uint32_t        file_count;
    char            start_state[2048];
} record_session_t;

static void record_session_free(record_session_t *rs) {
    free(rs->files);
    memset(rs, 0, sizeof(*rs));
}

static const base_file_t *find_base_file(const record_session_t *rs, const char *rel_path) {
    for (uint32_t i = 0U; i < rs->file_count; ++i) {
        if (strcmp(rs->files[i].rel_path, rel_path) == 0) return &rs->files[i];
    }
    return NULL;
}

static int save_record_session(const dijun_collector_cfg_t *cfg, const record_session_t *rs) {
    int sfd = open_or_create_leaf_dir(cfg->state_dir, 1, 0700);
    if (sfd < 0) return sfd;

    char tmp_name[64];
    snprintf(tmp_name, sizeof(tmp_name), ".record_session.%ld.tmp", (long)getpid());
    (void)unlinkat(sfd, tmp_name, 0);
    int fd = openat(sfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        int e = errno;
        close(sfd);
        return -e;
    }

    char hdr[512];
    int n = snprintf(
        hdr, sizeof(hdr),
        "DIJUN_REC_V1\n"
        "start_mono=%lld\n"
        "start_wall=%lld\n"
        "max_sec=%u\n"
        "category=%s\n"
        "dmesg_bytes=%llu\n"
        "dmesg_tail_hash=%016llx\n"
        "hilog_count=%u\n"
        "fault_count=%u\n"
        "file_count=%u\n",
        (long long)rs->start_mono_sec,
        (long long)rs->start_wall_sec,
        rs->max_duration_sec,
        dijun_cat_to_str(rs->category),
        (unsigned long long)rs->dmesg_bytes,
        (unsigned long long)rs->dmesg_tail_hash,
        rs->hilog_count,
        rs->fault_count,
        rs->file_count);
    int rc = (n > 0) ? write_all_fd(fd, (const uint8_t *)hdr, (size_t)n) : -EIO;

    for (uint32_t i = 0U; rc == 0 && i < rs->file_count; ++i) {
        char line[420];
        int ln = snprintf(line, sizeof(line), "F\t%llu\t%llu\t%lld\t%s\n",
                          (unsigned long long)rs->files[i].ino,
                          (unsigned long long)rs->files[i].size,
                          (long long)rs->files[i].mtime,
                          rs->files[i].rel_path);
        if (ln > 0 && (size_t)ln < sizeof(line)) {
            rc = write_all_fd(fd, (const uint8_t *)line, (size_t)ln);
        }
    }
    if (rc == 0) {
        const char *sep = "STATE_BEGIN\n";
        rc = write_all_fd(fd, (const uint8_t *)sep, strlen(sep));
    }
    if (rc == 0 && rs->start_state[0]) {
        rc = write_all_fd(fd, (const uint8_t *)rs->start_state, strlen(rs->start_state));
    }
    if (rc == 0 && fsync(fd) != 0) rc = -errno;
    close(fd);
    if (rc == 0) {
        if (renameat(sfd, tmp_name, sfd, "record_session.state") != 0) {
            rc = -errno;
            (void)unlinkat(sfd, tmp_name, 0);
        }
    } else {
        (void)unlinkat(sfd, tmp_name, 0);
    }
    close(sfd);
    return rc;
}

static int load_record_session(const dijun_collector_cfg_t *cfg, record_session_t *rs) {
    memset(rs, 0, sizeof(*rs));
    int sfd = open(cfg->state_dir, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) return -errno;
    int fd = openat(sfd, "record_session.state", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    int e = errno;
    close(sfd);
    if (fd < 0) return -e;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 1024 * 1024) {
        close(fd);
        return -EINVAL;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz + 1U);
    if (!buf) { close(fd); return -ENOMEM; }
    size_t got = 0U;
    while (got < sz) {
        ssize_t n = read(fd, buf + got, sz - got);
        if (n > 0) got += (size_t)n;
        else if (n == 0) break;
        else if (errno == EINTR) continue;
        else { free(buf); close(fd); return -errno; }
    }
    close(fd);
    buf[got] = '\0';

    if (strncmp(buf, "DIJUN_REC_V1\n", 13U) != 0) {
        free(buf);
        return -EINVAL;
    }
    char *p = buf + 13U;
    uint32_t cap = 64U;
    rs->files = (base_file_t *)calloc(cap, sizeof(base_file_t));
    if (!rs->files) { free(buf); return -ENOMEM; }
    rs->max_duration_sec = cfg->record_max_sec ? cfg->record_max_sec : DIJUN_LOG_RECORD_MAX_SEC;

    while (*p) {
        if (strncmp(p, "STATE_BEGIN\n", 12U) == 0) {
            snprintf(rs->start_state, sizeof(rs->start_state), "%s", p + 12U);
            break;
        }
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        if (strncmp(p, "start_mono=", 11U) == 0) rs->start_mono_sec = strtoll(p + 11U, NULL, 10);
        else if (strncmp(p, "start_wall=", 11U) == 0) rs->start_wall_sec = strtoll(p + 11U, NULL, 10);
        else if (strncmp(p, "max_sec=", 8U) == 0) rs->max_duration_sec = (uint32_t)strtoul(p + 8U, NULL, 10);
        else if (strncmp(p, "category=", 9U) == 0) (void)dijun_cat_from_str(p + 9U, &rs->category);
        else if (strncmp(p, "dmesg_bytes=", 12U) == 0) rs->dmesg_bytes = strtoull(p + 12U, NULL, 10);
        else if (strncmp(p, "dmesg_tail_hash=", 16U) == 0) rs->dmesg_tail_hash = strtoull(p + 16U, NULL, 16);
        else if (strncmp(p, "hilog_count=", 12U) == 0) rs->hilog_count = (uint32_t)strtoul(p + 12U, NULL, 10);
        else if (strncmp(p, "fault_count=", 12U) == 0) rs->fault_count = (uint32_t)strtoul(p + 12U, NULL, 10);
        else if (p[0] == 'F' && p[1] == '\t' && rs->file_count < RECORD_MAX_BASE_FILES) {
            char *t1 = p + 2;
            char *t2 = strchr(t1, '\t');
            char *t3 = t2 ? strchr(t2 + 1, '\t') : NULL;
            char *t4 = t3 ? strchr(t3 + 1, '\t') : NULL;
            if (t2 && t3 && t4 && t4[1] != '\0') {
                if (rs->file_count == cap) {
                    cap *= 2U;
                    base_file_t *np = (base_file_t *)realloc(rs->files, cap * sizeof(base_file_t));
                    if (!np) { free(buf); record_session_free(rs); return -ENOMEM; }
                    rs->files = np;
                }
                base_file_t *bf = &rs->files[rs->file_count++];
                memset(bf, 0, sizeof(*bf));
                bf->ino = strtoull(t1, NULL, 10);
                bf->size = strtoull(t2 + 1, NULL, 10);
                bf->mtime = strtoll(t3 + 1, NULL, 10);
                snprintf(bf->rel_path, sizeof(bf->rel_path), "%s", t4 + 1);
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(buf);
    if (rs->max_duration_sec == 0U || rs->max_duration_sec > 3600U) {
        rs->max_duration_sec = DIJUN_LOG_RECORD_MAX_SEC;
    }
    return 0;
}

static void gather_candidates_for_category(int root_fd, dijun_log_cat_t cat,
                                           uint32_t max_f, cand_list_t *out) {
    if (cat == DIJUN_CAT_GENERAL) return;
    const uint64_t diag_cap = 512ULL * 1024ULL;

    switch (cat) {
    case DIJUN_CAT_DISPLAY:
        collect_single_file_safe(root_fd, "data/vendor/display/display_color_runtime.state",
                                 "vendor_display/display_color_runtime.state", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/display/ambient_cct.state",
                                 "vendor_display/ambient_cct.state", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/display/mi_disp_policy.conf",
                                 "vendor_display/mi_disp_policy.conf", diag_cap, 0, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/display/dijun-vdi-wait.state",
                                 "vendor_display/dijun-vdi-wait.state", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/ambient_cct.state",
                                 "vendor_dijun/ambient_cct.state", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/mi_disp_policy.conf",
                                 "vendor_dijun/mi_disp_policy.conf", diag_cap, 0, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/ltpo_phaseb.state",
                                 "vendor_dijun/ltpo_phaseb.state", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/aod.conf",
                                 "vendor_dijun/aod.conf", diag_cap, 0, 0, out);
        walk_dir_safe(root_fd, "data/vendor/display", "vendor_display", 1, 0, 0, max_f, out);
        break;
    case DIJUN_CAT_AUDIO:
        collect_single_file_safe(root_fd, "data/vendor/audio_vdi_diag.log",
                                 "vendor_audio/audio_vdi_diag.log", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/dijun-sidecar/data_vendor/audio_vdi_diag.log",
                                 "sidecar_vendor/audio_vdi_diag.log", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/audio_runtime.state",
                                 "vendor_dijun/audio_runtime.state", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/audio_profile.conf",
                                 "vendor_dijun/audio_profile.conf", diag_cap, 0, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/audio_pnp.state",
                                 "vendor_dijun/audio_pnp.state", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/dp_audio.state",
                                 "vendor_dijun/dp_audio.state", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/audio_effects.conf",
                                 "vendor_dijun/audio_effects.conf", diag_cap, 0, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/haptics_cs40l26.conf",
                                 "vendor_dijun/haptics_cs40l26.conf", diag_cap, 0, 0, out);
        break;
    case DIJUN_CAT_CAMERA:
        collect_single_file_safe(root_fd, "data/vendor/dijun/cam_aidl_backend_diag.txt",
                                 "vendor_dijun/cam_aidl_backend_diag.txt", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/cam_host_summary.txt",
                                 "vendor_dijun/cam_host_summary.txt", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/camera_active.state",
                                 "vendor_dijun/camera_active.state", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/dijun-sidecar/data_vendor/xring_cam_host.log",
                                 "sidecar_vendor/xring_cam_host.log", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd,
                                 "data/dijun-sidecar/data_vendor/camera/offlinelog/MiCam_Debug_MiviErrorInfoDump.txt",
                                 "sidecar_camera/offlinelog/MiCam_Debug_MiviErrorInfoDump.txt",
                                 1024ULL * 1024ULL, 1, 0, out);
        walk_sidecar_camera_subdir(root_fd, "offlinelog", "sidecar_camera/offlinelog", 8U, diag_cap, out);
        walk_sidecar_camera_subdir(root_fd, "EdrLog", "sidecar_camera/EdrLog", 8U, diag_cap, out);
        walk_sidecar_camera_subdir(root_fd, "debugDump", "sidecar_camera/debugDump", 8U, diag_cap, out);
        break;
    case DIJUN_CAT_GNSS:
        collect_single_file_safe(root_fd, "data/vendor/sensor_bridge_diag.log",
                                 "vendor_gnss/sensor_bridge_diag.log", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/dijun-sidecar/data_vendor/sensor_bridge_diag.log",
                                 "sidecar_vendor/sensor_bridge_diag.log", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/dijun-sidecar/data_vendor/sensor_calib_runner.log",
                                 "sidecar_vendor/sensor_calib_runner.log", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/sensor_bridge_supervisor.status",
                                 "vendor_dijun/sensor_bridge_supervisor.status", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/sensors_rebind.status",
                                 "vendor_dijun/sensors_rebind.status", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/gnss_bridge.status",
                                 "vendor_dijun/gnss_bridge.status", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/location_engine.status",
                                 "vendor_dijun/location_engine.status", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/nlp_privacy.conf",
                                 "vendor_dijun/nlp_privacy.conf", diag_cap, 0, 0, out);
        /* Safe walk of data/vendor/gnss: location_keys* & local_nlp_cache.json hard-denied */
        walk_dir_safe(root_fd, "data/vendor/gnss", "vendor_gnss", 1, 0, 0, max_f, out);
        break;
    case DIJUN_CAT_NETWORK:
        collect_single_file_safe(root_fd, "data/vendor/dijun/ril_bridge.status",
                                 "vendor_dijun/ril_bridge.status", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/privacy_state.conf",
                                 "vendor_dijun/privacy_state.conf", diag_cap, 0, 0, out);
        collect_single_file_safe(root_fd, "data/dijun-sidecar/data_vendor/nfc_bridge_diag.log",
                                 "sidecar_vendor/nfc_bridge_diag.log", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/dijun-sidecar/data_vendor/ese_bridge_diag.log",
                                 "sidecar_vendor/ese_bridge_diag.log", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/dijun-sidecar/data_vendor/sidecar_diag.log",
                                 "sidecar_vendor/sidecar_diag.log", diag_cap, 1, 0, out);
        break;
    case DIJUN_CAT_BATTERY:
        collect_single_file_safe(root_fd, "data/vendor/dijun/charge_policy.state",
                                 "vendor_dijun/charge_policy.state", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/charging_policy.conf",
                                 "vendor_dijun/charging_policy.conf", diag_cap, 0, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/perf_daemon.status",
                                 "vendor_dijun/perf_daemon.status", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/dijun-sidecar/data_vendor/dijun_suspend_stub.log",
                                 "sidecar_vendor/dijun_suspend_stub.log", diag_cap, 1, 0, out);
        break;
    case DIJUN_CAT_CRASH: {
        cand_list_t fl = {0};
        walk_dir_safe(root_fd, "data/log/faultlog/faultlogger", "faultlogger", 1, 0, 1, max_f, &fl);
        out->skipped += fl.skipped; out->sym_rejected += fl.sym_rejected; out->deny_rejected += fl.deny_rejected;
        if (fl.count > 1U) qsort(fl.items, fl.count, sizeof(file_cand_t), cmp_cand_mtime_desc);
        for (size_t i = 0U; i < fl.count && i < 24U; ++i) {
            fl.items[i].max_bytes = 1024ULL * 1024ULL;
            (void)cand_list_push(out, &fl.items[i]);
        }
        cand_list_free(&fl);
        walk_dir_safe(root_fd, "sys/fs/pstore", "pstore", 1, 0, 1, max_f, out);
        walk_dir_safe(root_fd, "data/log/selinux_audit", "selinux_audit/system", 1, 1, 1, max_f, out);
        walk_dir_safe(root_fd, "data/vendor/dijun/selinux_audit", "selinux_audit/vendor", 1, 1, 1, max_f, out);
        collect_single_file_safe(root_fd, "data/dijun-sidecar/data_vendor/sidecar_diag.log",
                                 "sidecar_vendor/sidecar_diag.log", diag_cap, 1, 0, out);
        break;
    }
    case DIJUN_CAT_ANCO:
        collect_single_file_safe(root_fd, "data/vendor/dijun/anco_native_status.json",
                                 "vendor_dijun/anco_native_status.json", diag_cap, 0, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/anco_freezer_status.json",
                                 "vendor_dijun/anco_freezer_status.json", diag_cap, 0, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/dijun/anco_gms_overlay_status.json",
                                 "vendor_dijun/anco_gms_overlay_status.json", diag_cap, 0, 0, out);
        collect_single_file_safe(root_fd, "data/dijun-sidecar/data_vendor/vpu_bridge_diag.log",
                                 "sidecar_vendor/vpu_bridge_diag.log", diag_cap, 1, 0, out);
        collect_single_file_safe(root_fd, "data/dijun-sidecar/data_vendor/sidecar_diag.log",
                                 "sidecar_vendor/sidecar_diag.log", diag_cap, 1, 0, out);
        break;
    default:
        break;
    }
}

static void gather_candidates_for_tier(const dijun_collector_cfg_t *cfg, int root_fd,
                                       dijun_log_tier_t tier, dijun_log_cat_t cat,
                                       const record_session_t *rs,
                                       cand_list_t *out) {
    memset(out, 0, sizeof(*out));
    uint32_t max_f = cfg->max_files ? cfg->max_files : 4096U;

    if (tier == DIJUN_TIER_MINIMAL) {
        cand_list_t hi = {0};
        walk_dir_safe(root_fd, "data/log/hilog", "hilog", 1, 1, 1, max_f, &hi);
        out->skipped += hi.skipped; out->sym_rejected += hi.sym_rejected; out->deny_rejected += hi.deny_rejected;
        if (hi.count > 1U) qsort(hi.items, hi.count, sizeof(file_cand_t), cmp_cand_mtime_desc);
        for (size_t i = 0U; i < hi.count && i < MINIMAL_HILOG_MAX_FILES; ++i) {
            hi.items[i].max_bytes = MINIMAL_HILOG_TAIL_BYTES;
            hi.items[i].tail_mode = 1;
            (void)cand_list_push(out, &hi.items[i]);
        }
        cand_list_free(&hi);

        cand_list_t fl = {0};
        walk_dir_safe(root_fd, "data/log/faultlog/faultlogger", "faultlogger", 1, 0, 1, max_f, &fl);
        out->skipped += fl.skipped; out->sym_rejected += fl.sym_rejected; out->deny_rejected += fl.deny_rejected;
        if (fl.count > 1U) qsort(fl.items, fl.count, sizeof(file_cand_t), cmp_cand_mtime_desc);
        for (size_t i = 0U; i < fl.count && i < MINIMAL_FAULT_MAX_FILES; ++i) {
            fl.items[i].max_bytes = MINIMAL_FAULT_MAX_BYTES;
            fl.items[i].tail_mode = 0;
            (void)cand_list_push(out, &fl.items[i]);
        }
        cand_list_free(&fl);

        cand_list_t ps = {0};
        walk_dir_safe(root_fd, "sys/fs/pstore", "pstore", 1, 0, 1, max_f, &ps);
        out->skipped += ps.skipped; out->sym_rejected += ps.sym_rejected; out->deny_rejected += ps.deny_rejected;
        if (ps.count > 1U) qsort(ps.items, ps.count, sizeof(file_cand_t), cmp_cand_mtime_desc);
        for (size_t i = 0U; i < ps.count && i < MINIMAL_PSTORE_MAX_FILES; ++i) {
            ps.items[i].max_bytes = MINIMAL_PSTORE_MAX_BYTES;
            ps.items[i].tail_mode = 0;
            (void)cand_list_push(out, &ps.items[i]);
        }
        cand_list_free(&ps);
    } else if (tier == DIJUN_TIER_RECORD && rs != NULL) {
        cand_list_t hi = {0};
        walk_dir_safe(root_fd, "data/log/hilog", "hilog", 1, 1, 1, max_f, &hi);
        out->skipped += hi.skipped; out->sym_rejected += hi.sym_rejected; out->deny_rejected += hi.deny_rejected;
        for (size_t i = 0U; i < hi.count; ++i) {
            const base_file_t *bf = find_base_file(rs, hi.items[i].rel_path);
            if (!bf) {
                hi.items[i].max_bytes = RECORD_HILOG_NEW_MAX_BYTES;
                (void)cand_list_push(out, &hi.items[i]);
            } else if (!hi.items[i].is_gz && bf->ino == hi.items[i].ino && hi.items[i].size > bf->size) {
                hi.items[i].start_offset = bf->size;
                hi.items[i].max_bytes = RECORD_HILOG_NEW_MAX_BYTES;
                (void)cand_list_push(out, &hi.items[i]);
            } else if (bf->ino != hi.items[i].ino || hi.items[i].size != bf->size || hi.items[i].mtime > bf->mtime) {
                hi.items[i].max_bytes = RECORD_HILOG_NEW_MAX_BYTES;
                (void)cand_list_push(out, &hi.items[i]);
            }
        }
        cand_list_free(&hi);

        cand_list_t fl = {0};
        walk_dir_safe(root_fd, "data/log/faultlog/faultlogger", "faultlogger", 1, 0, 1, max_f, &fl);
        out->skipped += fl.skipped; out->sym_rejected += fl.sym_rejected; out->deny_rejected += fl.deny_rejected;
        for (size_t i = 0U; i < fl.count; ++i) {
            const base_file_t *bf = find_base_file(rs, fl.items[i].rel_path);
            if (!bf || bf->ino != fl.items[i].ino || fl.items[i].size > bf->size) {
                fl.items[i].max_bytes = RECORD_FAULT_MAX_BYTES;
                (void)cand_list_push(out, &fl.items[i]);
            }
        }
        cand_list_free(&fl);
    } else if (tier == DIJUN_TIER_FULL) {
        walk_dir_safe(root_fd, "data/log/hilog", "hilog", 2, 1, 1, max_f, out);
        walk_dir_safe(root_fd, "data/log/faultlog/faultlogger", "faultlogger", 2, 1, 1, max_f, out);
        walk_dir_safe(root_fd, "sys/fs/pstore", "pstore", 1, 0, 1, max_f, out);
        walk_dir_safe(root_fd, "data/log/selinux_audit", "selinux_audit/system", 2, 1, 1, max_f, out);
        walk_dir_safe(root_fd, "data/vendor/dijun/selinux_audit", "selinux_audit/vendor", 2, 1, 1, max_f, out);
        walk_dir_safe(root_fd, "data/vendor/dijun", "vendor_dijun", 3, 1, 0, max_f, out);
        walk_dir_safe(root_fd, "data/vendor/display", "vendor_display", 2, 1, 0, max_f, out);
        walk_dir_safe(root_fd, "data/vendor/gnss", "vendor_gnss", 2, 1, 0, max_f, out);
        walk_dir_safe(root_fd, "data/dijun-sidecar/data_vendor", "sidecar_vendor", 3, 1, 0, max_f, out);
        collect_single_file_safe(root_fd, "data/vendor/audio_vdi_diag.log",
                                 "vendor_audio/audio_vdi_diag.log", 2ULL * 1024ULL * 1024ULL, 1, 0, out);
        collect_single_file_safe(root_fd, "data/vendor/sensor_bridge_diag.log",
                                 "vendor_gnss/sensor_bridge_diag.log", 2ULL * 1024ULL * 1024ULL, 1, 0, out);
        walk_sidecar_camera_subdir(root_fd, "offlinelog", "sidecar_camera/offlinelog", 8U, 1024ULL * 1024ULL, out);
        walk_sidecar_camera_subdir(root_fd, "EdrLog", "sidecar_camera/EdrLog", 8U, 512ULL * 1024ULL, out);
        walk_sidecar_camera_subdir(root_fd, "debugDump", "sidecar_camera/debugDump", 8U, 512ULL * 1024ULL, out);
    }

    gather_candidates_for_category(root_fd, cat, max_f, out);

    if (out->count > 1U) {
        qsort(out->items, out->count, sizeof(file_cand_t), cmp_cand_path_asc);
    }
}

static void compute_state_diff(const char *start_s, const char *end_s, char *out, size_t cap) {
    size_t pos = 0U;
    int w = snprintf(out, cap, "# 状态对比 (START-STATE vs END-STATE)\n");
    if (w > 0) pos = (size_t)w;
    int diffs = 0;

    const char *p = end_s;
    while (*p && pos + 64U < cap) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        const char *eq = (const char *)memchr(p, '=', llen);
        if (eq && eq > p && (size_t)(eq - p) < 48U) {
            char key[48], eval[192], sval[192];
            size_t kl = (size_t)(eq - p);
            memcpy(key, p, kl);
            key[kl] = '\0';
            size_t vl = llen - kl - 1U;
            if (vl >= sizeof(eval)) vl = sizeof(eval) - 1U;
            memcpy(eval, eq + 1, vl);
            eval[vl] = '\0';
            sval[0] = '\0';
            int had = parse_para_key(start_s, key, sval, sizeof(sval));
            if (!had || strcmp(sval, eval) != 0) {
                w = snprintf(out + pos, cap - pos, "%s: %s -> %s\n",
                             key, had ? sval : "(absent)", eval);
                if (w > 0 && pos + (size_t)w < cap) pos += (size_t)w;
                diffs++;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (diffs == 0 && pos + 48U < cap) {
        snprintf(out + pos, cap - pos, "(录制窗口内核心状态键值无变化)\n");
    }
}

int dijun_collector_estimate_ex(const dijun_collector_cfg_t *cfg,
                                dijun_log_tier_t tier,
                                dijun_log_cat_t category,
                                dijun_estimate_res_t *res) {
    if (!cfg || !res) return -EINVAL;
    memset(res, 0, sizeof(*res));
    res->tier = tier;
    res->category = category;
    res->min_free_bytes = cfg->min_free_bytes;

    int rfd = open_fs_root(cfg);
    if (rfd < 0) return rfd;

    record_session_t rs;
    memset(&rs, 0, sizeof(rs));
    int has_rs = (tier == DIJUN_TIER_RECORD && load_record_session(cfg, &rs) == 0);
    if (has_rs && category == DIJUN_CAT_GENERAL && rs.category != DIJUN_CAT_GENERAL) {
        category = rs.category;
        res->category = category;
    }

    cand_list_t cands = {0};
    if (tier == DIJUN_TIER_RECORD && !has_rs) {
        /* Estimate baseline minimal window when no recording active yet */
        gather_candidates_for_tier(cfg, rfd, DIJUN_TIER_MINIMAL, category, NULL, &cands);
    } else {
        gather_candidates_for_tier(cfg, rfd, tier, category, has_rs ? &rs : NULL, &cands);
    }

    uint64_t raw_tot = 0U;
    uint64_t est_tot = 4096U; /* manifests + headers */
    for (size_t i = 0U; i < cands.count; ++i) {
        const file_cand_t *fc = &cands.items[i];
        uint64_t fraw = (fc->size > fc->start_offset) ? (fc->size - fc->start_offset) : 0ULL;
        if (fc->is_gz) {
            uint64_t inf_est = fraw * 4ULL;
            if (inf_est > cfg->max_gz_inflate_file) inf_est = cfg->max_gz_inflate_file;
            if (fc->max_bytes > 0U && inf_est > fc->max_bytes) inf_est = fc->max_bytes;
            raw_tot += inf_est;
            uint64_t comp_est = (inf_est / 4ULL) + 512ULL;
            est_tot += comp_est;
        } else {
            if (fc->max_bytes > 0U && fraw > fc->max_bytes) fraw = fc->max_bytes;
            raw_tot += fraw;
            est_tot += (fraw / 4ULL) + 512ULL;
        }
    }

    /* Include estimated dmesg size */
    size_t dlen = 0U;
    uint8_t *dm = read_dmesg_bytes(cfg, rfd, &dlen, NULL);
    if (dm) {
        if (tier == DIJUN_TIER_MINIMAL && dlen > MINIMAL_DMESG_TAIL_BYTES) {
            dlen = MINIMAL_DMESG_TAIL_BYTES;
        }
        raw_tot += dlen;
        est_tot += (dlen / 4ULL) + 512ULL;
        free(dm);
    }
    raw_tot += 4096U; /* CORE-STATUS + manifests */

    res->raw_bytes = raw_tot;
    res->est_archive_bytes = est_tot;
    res->file_count = (uint32_t)cands.count + 5U; /* +dmesg, core-status, summary.txt, sanitize-summary, preview */
    res->skipped_count = cands.skipped;
    res->symlink_rejected = cands.sym_rejected;
    res->denied_rejected = cands.deny_rejected;

    if (dijun_collector_resolve_out_dir(cfg, res->resolved_out_dir, sizeof(res->resolved_out_dir), 0) == 0) {
        if (query_free_bytes(cfg, res->resolved_out_dir, &res->free_bytes) == 0) {
            uint64_t need = res->min_free_bytes + res->est_archive_bytes + FREE_SPACE_MARGIN_BYTES;
            res->enough_space = (res->free_bytes >= need) ? 1 : 0;
        }
    }

    cand_list_free(&cands);
    if (has_rs) record_session_free(&rs);
    close(rfd);
    return 0;
}

int dijun_collector_estimate(const dijun_collector_cfg_t *cfg,
                             dijun_log_tier_t tier,
                             dijun_estimate_res_t *res) {
    return dijun_collector_estimate_ex(cfg, tier, DIJUN_CAT_GENERAL, res);
}

/* Scan local faultlogger / pstore / selinux_audit fast overview (millisecond bounded). */
static void scan_local_health_overview(const dijun_collector_cfg_t *cfg, int root_fd,
                                       dijun_health_summary_t *hs) {
    memset(hs, 0, sizeof(*hs));
    dijun_collector_read_rom_version(cfg, hs->rom_version, sizeof(hs->rom_version));
    read_kernel_version_short(root_fd, hs->kernel_version, sizeof(hs->kernel_version));
    read_selinux_mode_str(root_fd, hs->selinux_mode, sizeof(hs->selinux_mode));

    cand_list_t ps = {0};
    walk_dir_safe(root_fd, "sys/fs/pstore", "pstore", 1, 0, 1, 64U, &ps);
    hs->pstore_count = (uint32_t)ps.count;
    for (size_t i = 0U; i < ps.count; ++i) {
        if (ps.items[i].mtime > hs->latest_pstore_epoch) {
            hs->latest_pstore_epoch = ps.items[i].mtime;
        }
    }
    cand_list_free(&ps);

    cand_list_t fl = {0};
    walk_dir_safe(root_fd, "data/log/faultlog/faultlogger", "faultlogger", 1, 0, 1, 256U, &fl);
    hs->faultlogger_count = (uint32_t)fl.count;
    if (fl.count > 1U) qsort(fl.items, fl.count, sizeof(file_cand_t), cmp_cand_mtime_desc);
    for (size_t i = 0U; i < fl.count; ++i) {
        if (fl.items[i].mtime > hs->latest_fault_epoch) {
            hs->latest_fault_epoch = fl.items[i].mtime;
        }
        if (hs->recent_fault_proc_count < DIJUN_MAX_HEALTH_PROCS) {
            const char *base = strrchr(fl.items[i].rel_path, '/');
            base = base ? (base + 1) : fl.items[i].rel_path;
            char proc[64];
            extract_fault_proc_name(base, proc, sizeof(proc));
            int dup = 0;
            for (uint32_t k = 0U; k < hs->recent_fault_proc_count; ++k) {
                if (strcmp(hs->recent_fault_procs[k], proc) == 0) { dup = 1; break; }
            }
            if (!dup && proc[0]) {
                snprintf(hs->recent_fault_procs[hs->recent_fault_proc_count++],
                         sizeof(hs->recent_fault_procs[0]), "%s", proc);
            }
        }
    }
    cand_list_free(&fl);

    /* Bounded fast AVC denied count from local audit logs (max 8 files, 512 KiB total) */
    cand_list_t au = {0};
    walk_dir_safe(root_fd, "data/log/selinux_audit", "selinux_audit/system", 1, 0, 1, 8U, &au);
    walk_dir_safe(root_fd, "data/vendor/dijun/selinux_audit", "selinux_audit/vendor", 1, 0, 1, 8U, &au);
    if (au.count > 1U) qsort(au.items, au.count, sizeof(file_cand_t), cmp_cand_mtime_desc);
    size_t scan_budget = 512U * 1024U;
    uint8_t *sbuf = (au.count > 0U) ? (uint8_t *)malloc(65536U) : NULL;
    if (sbuf) {
        for (size_t i = 0U; i < au.count && i < 8U && scan_budget > 0U; ++i) {
            int fd = open_reg_nofollow_rel(root_fd, au.items[i].rel_path, 1, NULL, NULL, NULL);
            if (fd < 0) continue;
            size_t file_rem = (scan_budget < 65536U) ? scan_budget : 65536U;
            ssize_t n = read(fd, sbuf, file_rem);
            close(fd);
            if (n > 0) {
                hs->avc_denied_count += count_avc_denied_in_buf(sbuf, (size_t)n);
                scan_budget -= (size_t)n;
            }
        }
        free(sbuf);
    }
    cand_list_free(&au);

    if (dijun_collector_resolve_out_dir(cfg, hs->out_dir, sizeof(hs->out_dir), 0) == 0) {
        (void)query_free_bytes(cfg, hs->out_dir, &hs->free_bytes);
    }
}

static size_t build_summary_txt(const dijun_export_res_t *res,
                                const dijun_health_summary_t *hs,
                                uint32_t dmesg_avc_count,
                                int64_t wall_sec,
                                char *out, size_t cap) {
    uint32_t total_avc = hs->avc_denied_count + dmesg_avc_count;
    char procs_str[384] = "(none)";
    if (hs->recent_fault_proc_count > 0U) {
        size_t pp = 0U;
        procs_str[0] = '\0';
        for (uint32_t i = 0U; i < hs->recent_fault_proc_count; ++i) {
            int w = snprintf(procs_str + pp, sizeof(procs_str) - pp, "%s%s",
                             i ? ", " : "", hs->recent_fault_procs[i]);
            if (w > 0 && pp + (size_t)w < sizeof(procs_str)) pp += (size_t)w;
        }
    }

    size_t pos = 0U;
    int w = snprintf(
        out + pos, cap - pos,
        "# PaeoniaOS / dijun 诊断日志包总览 (SUMMARY.txt)\n"
        "# 纯离线本地生成，全部日志已执行 22 类强制脱敏，绝不含原始个人凭据\n\n"
        "rom_build_id=%s\n"
        "kernel_version=%s\n"
        "selinux_mode=%s\n"
        "collection_tier=%s\n"
        "problem_category=%s\n"
        "generated_wall_epoch=%lld\n"
        "pstore_ramoops_files=%u\n"
        "pstore_abnormal_reboot=%s\n"
        "faultlogger_recent_count=%u\n"
        "faultlogger_top_procs=%s\n"
        "selinux_avc_denied_count=%u\n"
        "packed_files=%u\n"
        "skipped_count=%u\n"
        "symlink_rejected=%u\n"
        "denied_path_rejected=%u\n"
        "sanitize_total_redactions=%llu\n\n"
        "[Sanitize Hits By Category]\n",
        res->rom_version,
        hs->kernel_version,
        hs->selinux_mode,
        dijun_tier_to_str(res->tier),
        dijun_cat_to_str(res->category),
        (long long)wall_sec,
        hs->pstore_count,
        (hs->pstore_count > 0U) ? "detected" : "none",
        hs->faultlogger_count,
        procs_str,
        total_avc,
        res->file_count + 3U,
        res->skipped_count,
        res->symlink_rejected,
        res->denied_rejected,
        (unsigned long long)res->san.total_redactions);
    if (w < 0) return 0U;
    pos = ((size_t)w >= cap) ? (cap - 1U) : (size_t)w;

    int any_hit = 0;
    for (unsigned c = 0U; c < (unsigned)SAN_CAT_COUNT && pos + 64U < cap; ++c) {
        if (res->san.counts[c] > 0U) {
            w = snprintf(out + pos, cap - pos, "  %s=%llu\n",
                         dijun_san_cat_key((dijun_san_cat_t)c),
                         (unsigned long long)res->san.counts[c]);
            if (w > 0 && pos + (size_t)w < cap) pos += (size_t)w;
            any_hit = 1;
        }
    }
    if (!any_hit && pos + 32U < cap) {
        w = snprintf(out + pos, cap - pos, "  (none)\n");
        if (w > 0 && pos + (size_t)w < cap) pos += (size_t)w;
    }
    return pos;
}

typedef struct {
    char     tar_path[192];
    uint64_t san_bytes;
} manifest_item_t;

typedef struct {
    char path[160];
    char reason[64];
} skip_item_t;

static int export_internal(const dijun_collector_cfg_t *cfg,
                           dijun_log_tier_t tier,
                           dijun_log_cat_t category,
                           const record_session_t *rs,
                           int rec_auto_stopped,
                           uint32_t rec_elapsed_sec,
                           dijun_export_res_t *res) {
    memset(res, 0, sizeof(*res));
    res->tier = tier;
    res->category = category;
    res->record_auto_stopped = rec_auto_stopped;
    res->record_elapsed_sec = rec_elapsed_sec;
    dijun_san_stats_init(&res->san);
    dijun_collector_read_rom_version(cfg, res->rom_version, sizeof(res->rom_version));

    char out_dir[256];
    dijun_out_dir_diag_t out_diag;
    memset(&out_diag, 0, sizeof(out_diag));
    int rc = dijun_collector_resolve_out_dir_diag(cfg, out_dir, sizeof(out_dir), 1, &out_diag);
    if (rc != 0) {
        char diag_str[128] = "";
        if (dijun_format_out_dir_diag(&out_diag, diag_str, sizeof(diag_str)) == 0 && diag_str[0]) {
            snprintf(res->err_msg, sizeof(res->err_msg),
                     "无法打开或创建 Download/DijunLogs 输出目录 (rc=%d, %s)", rc, diag_str);
        } else {
            snprintf(res->err_msg, sizeof(res->err_msg),
                     "无法打开或创建 Download/DijunLogs 输出目录 (rc=%d)", rc);
        }
        return rc;
    }

    /* Pre-check estimated size & disk free space BEFORE creating any archive */
    dijun_estimate_res_t est;
    rc = dijun_collector_estimate_ex(cfg, tier, category, &est);
    if (rc != 0) {
        snprintf(res->err_msg, sizeof(res->err_msg), "日志体积预估失败 (rc=%d)", rc);
        return rc;
    }
    uint64_t free_b = 0U;
    rc = query_free_bytes(cfg, out_dir, &free_b);
    if (rc != 0) {
        snprintf(res->err_msg, sizeof(res->err_msg), "无法读取目标分区剩余空间 (rc=%d)", rc);
        return rc;
    }
    uint64_t required_b = cfg->min_free_bytes + est.est_archive_bytes + FREE_SPACE_MARGIN_BYTES;
    if (free_b < required_b) {
        snprintf(res->err_msg, sizeof(res->err_msg),
                 "Download 剩余空间不足: 可用 %.1f MB, 安全导出至少需 %.1f MB",
                 (double)free_b / (1024.0 * 1024.0),
                 (double)required_b / (1024.0 * 1024.0));
        return -ENOSPC;
    }

    int root_fd = open_fs_root(cfg);
    if (root_fd < 0) {
        snprintf(res->err_msg, sizeof(res->err_msg), "无法打开日志根目录 (rc=%d)", root_fd);
        return root_fd;
    }

    int out_dfd = open_or_create_leaf_dir(out_dir, 0, 0755);
    if (out_dfd < 0) {
        rc = out_dfd;
        close(root_fd);
        snprintf(res->err_msg, sizeof(res->err_msg), "输出目录符号链接校验失败 (rc=%d)", rc);
        return rc;
    }

    int64_t wall = get_wall_sec(cfg);
    struct tm tm_utc;
    time_t wt = (time_t)wall;
    gmtime_r(&wt, &tm_utc);
    static uint32_t s_exp_seq = 0U;
    uint32_t seq = __atomic_add_fetch(&s_exp_seq, 1U, __ATOMIC_RELAXED);

    char ts_str[32];
    snprintf(ts_str, sizeof(ts_str), "%04d%02d%02d-%02d%02d%02d",
             tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
             tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);

    char tmp_name[128];
    snprintf(tmp_name, sizeof(tmp_name), ".dijun-logs-%s-%s-%ld-%u.tmp",
             dijun_tier_to_str(tier), ts_str, (long)getpid(), (unsigned)seq);

    /* Mode 0644 so FileManager / chat apps can read and attach sanitized Download/DijunLogs/.tar.gz */
    int afd = openat(out_dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (afd < 0) {
        rc = -errno;
        close(out_dfd);
        close(root_fd);
        snprintf(res->err_msg, sizeof(res->err_msg), "创建临时归档文件失败 (rc=%d)", rc);
        return rc;
    }

    uint64_t max_arch = (free_b > cfg->min_free_bytes) ? (free_b - cfg->min_free_bytes) : 0ULL;
    targz_writer_t tw;
    rc = targz_init(&tw, afd, out_dfd, max_arch);
    if (rc != 0) {
        close(afd);
        (void)unlinkat(out_dfd, tmp_name, 0);
        close(out_dfd);
        close(root_fd);
        snprintf(res->err_msg, sizeof(res->err_msg), "gzip 压缩器初始化失败 (rc=%d)", rc);
        return rc;
    }

    cand_list_t cands = {0};
    gather_candidates_for_tier(cfg, root_fd, tier, category, rs, &cands);
    res->skipped_count = cands.skipped;
    res->symlink_rejected = cands.sym_rejected;
    res->denied_rejected = cands.deny_rejected;

    dijun_health_summary_t health_snap;
    scan_local_health_overview(cfg, root_fd, &health_snap);
    uint32_t dmesg_avc_count = 0U;

    manifest_item_t *manifest = (manifest_item_t *)calloc(MANIFEST_MAX_ENTRIES, sizeof(manifest_item_t));
    skip_item_t *skips = (skip_item_t *)calloc(SKIP_LOG_MAX_ENTRIES, sizeof(skip_item_t));
    uint32_t m_cnt = 0U, s_cnt = 0U;
    if (!manifest || !skips) {
        rc = -ENOMEM;
    }

    uint64_t gz_inflated_tot = 0U;
    uint64_t raw_accum = 0U;

    /* 1. Pack collected allowlisted files through mandatory sanitizer */
    for (size_t i = 0U; rc == 0 && i < cands.count; ++i) {
        uint64_t ssz = 0U;
        int sh = 0, dh = 0;
        char sreason[64] = "";
        int frc = pack_sanitized_file(cfg, root_fd, &tw, &cands.items[i],
                                      &res->san, &gz_inflated_tot, &raw_accum,
                                      &ssz, &sh, &dh, sreason, sizeof(sreason));
        res->symlink_rejected += (uint32_t)sh;
        res->denied_rejected += (uint32_t)dh;
        if (frc == 0) {
            res->file_count++;
            if (m_cnt < MANIFEST_MAX_ENTRIES) {
                snprintf(manifest[m_cnt].tar_path, sizeof(manifest[m_cnt].tar_path),
                         "%.*s", (int)(sizeof(manifest[m_cnt].tar_path) - 1U),
                         cands.items[i].tar_path);
                manifest[m_cnt].san_bytes = ssz;
                m_cnt++;
            }
        } else if (frc == -ENOSPC) {
            rc = -ENOSPC;
            snprintf(res->err_msg, sizeof(res->err_msg), "写入归档过程中磁盘空间不足");
        } else {
            res->skipped_count++;
            if (s_cnt < SKIP_LOG_MAX_ENTRIES) {
                snprintf(skips[s_cnt].path, sizeof(skips[s_cnt].path), "%.*s",
                         (int)(sizeof(skips[s_cnt].path) - 1U), cands.items[i].rel_path);
                snprintf(skips[s_cnt].reason, sizeof(skips[s_cnt].reason), "%s",
                         sreason[0] ? sreason : "skipped");
                s_cnt++;
            }
        }
    }

    /* 2. Pack dmesg (incremental for record, tail for minimal, full for full) */
    if (rc == 0) {
        size_t dlen = 0U;
        int derr = 0;
        uint8_t *dm = read_dmesg_bytes(cfg, root_fd, &dlen, &derr);
        uint64_t dsz = 0U;
        if (dm) {
            const uint8_t *slice = dm;
            size_t slen = dlen;
            if (tier == DIJUN_TIER_MINIMAL && dlen > MINIMAL_DMESG_TAIL_BYTES) {
                slice = dm + (dlen - MINIMAL_DMESG_TAIL_BYTES);
                slen = MINIMAL_DMESG_TAIL_BYTES;
            } else if (tier == DIJUN_TIER_RECORD && rs && dlen >= rs->dmesg_bytes) {
                size_t probe_len = (rs->dmesg_bytes > 512U) ? 512U : (size_t)rs->dmesg_bytes;
                uint64_t h = (probe_len > 0U)
                                 ? fnv1a_64(dm + (rs->dmesg_bytes - probe_len), probe_len)
                                 : 0ULL;
                if (rs->dmesg_bytes == 0U || h == rs->dmesg_tail_hash) {
                    slice = dm + rs->dmesg_bytes;
                    slen = dlen - (size_t)rs->dmesg_bytes;
                }
            }
            raw_accum += slen;
            dmesg_avc_count = count_avc_denied_in_buf(slice, slen);
            rc = pack_sanitized_buffer(&tw, "dmesg.txt", slice, slen, wall, &res->san, &dsz);
            free(dm);
        } else {
            char note[160];
            int nn = snprintf(note, sizeof(note),
                              "# dmesg unavailable (rc=%d, requires CAP_SYSLOG or override)\n", derr);
            rc = pack_sanitized_buffer(&tw, "dmesg.txt", (const uint8_t *)note,
                                       (nn > 0) ? (size_t)nn : 0U, wall, &res->san, &dsz);
        }
        if (rc == 0) {
            res->file_count++;
            if (m_cnt < MANIFEST_MAX_ENTRIES) {
                snprintf(manifest[m_cnt].tar_path, sizeof(manifest[m_cnt].tar_path), "dmesg.txt");
                manifest[m_cnt].san_bytes = dsz;
                m_cnt++;
            }
        }
    }

    /* 3. Pack CORE-STATUS.txt (+ START/END/DIFF/META for record tier) */
    char end_state[2048] = "";
    if (rc == 0) {
        size_t clen = build_core_status(cfg, root_fd, res->rom_version, end_state, sizeof(end_state));
        uint64_t csz = 0U;
        raw_accum += clen;
        rc = pack_sanitized_buffer(&tw, "CORE-STATUS.txt",
                                   (const uint8_t *)end_state, clen, wall, &res->san, &csz);
        if (rc == 0) {
            res->file_count++;
            if (m_cnt < MANIFEST_MAX_ENTRIES) {
                snprintf(manifest[m_cnt].tar_path, sizeof(manifest[m_cnt].tar_path), "CORE-STATUS.txt");
                manifest[m_cnt].san_bytes = csz;
                m_cnt++;
            }
        }
    }

    if (rc == 0 && tier == DIJUN_TIER_RECORD && rs) {
        uint64_t sz_tmp = 0U;
        rc = pack_sanitized_buffer(&tw, "START-STATE.txt",
                                   (const uint8_t *)rs->start_state, strlen(rs->start_state),
                                   rs->start_wall_sec, &res->san, &sz_tmp);
        if (rc == 0) res->file_count++;
        if (rc == 0) {
            rc = pack_sanitized_buffer(&tw, "END-STATE.txt",
                                       (const uint8_t *)end_state, strlen(end_state),
                                       wall, &res->san, &sz_tmp);
            if (rc == 0) res->file_count++;
        }
        if (rc == 0) {
            char diff_buf[2048];
            compute_state_diff(rs->start_state, end_state, diff_buf, sizeof(diff_buf));
            rc = pack_sanitized_buffer(&tw, "STATE-DIFF.txt",
                                       (const uint8_t *)diff_buf, strlen(diff_buf),
                                       wall, &res->san, &sz_tmp);
            if (rc == 0) res->file_count++;
        }
        if (rc == 0) {
            char meta[512];
            int mn = snprintf(meta, sizeof(meta),
                              "{\n"
                              "  \"tier\": \"record\",\n"
                              "  \"startWallSec\": %lld,\n"
                              "  \"endWallSec\": %lld,\n"
                              "  \"elapsedSec\": %u,\n"
                              "  \"maxDurationSec\": %u,\n"
                              "  \"autoStopped\": %s,\n"
                              "  \"baselineHilogFiles\": %u,\n"
                              "  \"baselineFaultFiles\": %u\n"
                              "}\n",
                              (long long)rs->start_wall_sec,
                              (long long)wall,
                              rec_elapsed_sec,
                              rs->max_duration_sec,
                              rec_auto_stopped ? "true" : "false",
                              rs->hilog_count,
                              rs->fault_count);
            if (mn > 0) {
                rc = targz_add_buffer(&tw, "RECORD-META.json",
                                      (const uint8_t *)meta, (size_t)mn, wall);
                if (rc == 0) res->file_count++;
            }
        }
    }

    /* 4. Pack readable top-level SUMMARY.txt */
    if (rc == 0) {
        char sum_txt[4096];
        size_t slen = build_summary_txt(res, &health_snap, dmesg_avc_count, wall,
                                        sum_txt, sizeof(sum_txt));
        rc = targz_add_buffer(&tw, "SUMMARY.txt", (const uint8_t *)sum_txt, slen, wall);
        if (rc == 0) {
            res->file_count++;
            if (m_cnt < MANIFEST_MAX_ENTRIES) {
                snprintf(manifest[m_cnt].tar_path, sizeof(manifest[m_cnt].tar_path), "SUMMARY.txt");
                manifest[m_cnt].san_bytes = (uint64_t)slen;
                m_cnt++;
            }
        }
    }

    /* 5. Pack PREVIEW-EXCERPT.txt (contains ONLY already-sanitized lines + rule tags!) */
    if (rc == 0) {
        size_t pcap = 12288U;
        char *ptxt = (char *)malloc(pcap);
        if (!ptxt) {
            rc = -ENOMEM;
        } else {
            (void)dijun_san_format_preview_txt(&res->san, ptxt, pcap);
            rc = targz_add_buffer(&tw, "PREVIEW-EXCERPT.txt",
                                  (const uint8_t *)ptxt, strlen(ptxt), wall);
            free(ptxt);
            if (rc == 0) res->file_count++;
        }
    }

    /* 6. Pack SANITIZE-SUMMARY.json */
    if (rc == 0) {
        size_t jcap = 32768U;
        char *jbuf = (char *)malloc(jcap);
        if (!jbuf) {
            rc = -ENOMEM;
        } else {
            char cnt_json[1024];
            (void)dijun_san_counts_to_json(&res->san, cnt_json, sizeof(cnt_json));
            char rom_esc[256];
            dijun_json_escape(res->rom_version, rom_esc, sizeof(rom_esc));
            char excl_esc[512];
            dijun_json_escape(kExcludedNoticeZh, excl_esc, sizeof(excl_esc));

            size_t p = 0U;
            int w = snprintf(
                jbuf + p, jcap - p,
                "{\n"
                "  \"schema\": \"dijun.log.sanitize.summary.v1\",\n"
                "  \"sanitizationEnforced\": true,\n"
                "  \"bypassPossible\": false,\n"
                "  \"offlineOnly\": true,\n"
                "  \"tier\": \"%s\",\n"
                "  \"category\": \"%s\",\n"
                "  \"romVersion\": \"%s\",\n"
                "  \"generatedWallSec\": %lld,\n"
                "  \"rawBytesProcessed\": %llu,\n"
                "  \"sanitizedBytesEmitted\": %llu,\n"
                "  \"totalRedactions\": %llu,\n"
                "  \"counts\": %s,\n"
                "  \"fileCount\": %u,\n"
                "  \"skippedCount\": %u,\n"
                "  \"symlinkRejected\": %u,\n"
                "  \"deniedPathRejected\": %u,\n"
                "  \"excludedNotice\": \"%s\",\n"
                "  \"excludedCategories\": [\"sms\",\"contacts\",\"photos\",\"media_library\",\"third_party_app_private\",\"location_keys\",\"huks_keystore\",\"biometric_private\",\"raw_calibration_partitions\"],\n"
                "  \"files\": [",
                dijun_tier_to_str(tier), dijun_cat_to_str(category), rom_esc, (long long)wall,
                (unsigned long long)res->san.bytes_in,
                (unsigned long long)res->san.bytes_out,
                (unsigned long long)res->san.total_redactions,
                cnt_json,
                res->file_count + 1U,
                res->skipped_count,
                res->symlink_rejected,
                res->denied_rejected,
                excl_esc);
            if (w > 0 && p + (size_t)w < jcap) p += (size_t)w;

            for (uint32_t i = 0U; i < m_cnt && p + 320U < jcap; ++i) {
                char pesc[384];
                dijun_json_escape(manifest[i].tar_path, pesc, sizeof(pesc));
                w = snprintf(jbuf + p, jcap - p, "%s{\"path\":\"%s\",\"bytes\":%llu}",
                             i ? "," : "", pesc, (unsigned long long)manifest[i].san_bytes);
                if (w > 0 && p + (size_t)w + 96U < jcap) p += (size_t)w;
                else break;
            }
            w = snprintf(jbuf + p, jcap - p, "],\n  \"skippedSamples\": [");
            if (w > 0 && p + (size_t)w + 32U < jcap) p += (size_t)w;
            for (uint32_t i = 0U; i < s_cnt && p + 320U < jcap; ++i) {
                char pesc[320], resc[128];
                dijun_json_escape(skips[i].path, pesc, sizeof(pesc));
                dijun_json_escape(skips[i].reason, resc, sizeof(resc));
                w = snprintf(jbuf + p, jcap - p, "%s{\"path\":\"%s\",\"reason\":\"%s\"}",
                             i ? "," : "", pesc, resc);
                if (w > 0 && p + (size_t)w + 32U < jcap) p += (size_t)w;
                else break;
            }
            w = snprintf(jbuf + p, jcap - p, "]\n}\n");
            if (w > 0 && p + (size_t)w < jcap) p += (size_t)w;

            rc = targz_add_buffer(&tw, "SANITIZE-SUMMARY.json", (const uint8_t *)jbuf, p, wall);
            free(jbuf);
            if (rc == 0) res->file_count++;
        }
    }

    free(manifest);
    free(skips);
    cand_list_free(&cands);

    if (rc == 0) rc = targz_finish(&tw);
    else targz_abort(&tw);

    if (rc == 0 && fsync(afd) != 0) rc = -errno;
    close(afd);

    if (rc == 0) {
        /* Choose collision-free final filename */
        char final_name[128];
        int placed = 0;
        for (unsigned attempt = 0U; attempt < 64U; ++attempt) {
            if (attempt == 0U) {
                snprintf(final_name, sizeof(final_name), "dijun-logs-%s-%s.tar.gz",
                         dijun_tier_to_str(tier), ts_str);
            } else {
                snprintf(final_name, sizeof(final_name), "dijun-logs-%s-%s-%u.tar.gz",
                         dijun_tier_to_str(tier), ts_str, attempt);
            }
            struct stat est_f;
            if (fstatat(out_dfd, final_name, &est_f, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT) {
                if (renameat(out_dfd, tmp_name, out_dfd, final_name) == 0) {
                    placed = 1;
                    break;
                }
            }
        }
        if (!placed) {
            rc = -EEXIST;
            (void)unlinkat(out_dfd, tmp_name, 0);
            snprintf(res->err_msg, sizeof(res->err_msg), "输出文件名冲突，归档未落盘");
        } else {
            snprintf(res->archive_name, sizeof(res->archive_name), "%s", final_name);
            snprintf(res->archive_path, sizeof(res->archive_path), "%s/%s", out_dir, final_name);
            res->archive_bytes = tw.bytes_written;
            res->raw_bytes = raw_accum;
        }
    } else {
        (void)unlinkat(out_dfd, tmp_name, 0);
        if (!res->err_msg[0]) {
            snprintf(res->err_msg, sizeof(res->err_msg), "日志打包失败 (rc=%d)", rc);
        }
    }

    close(out_dfd);
    close(root_fd);
    return rc;
}

int dijun_collector_export_ex(const dijun_collector_cfg_t *cfg,
                              dijun_log_tier_t tier,
                              dijun_log_cat_t category,
                              dijun_export_res_t *res) {
    if (!cfg || !res) return -EINVAL;
    if (tier == DIJUN_TIER_RECORD) {
        return dijun_collector_stop_and_pack(cfg, res);
    }
    return export_internal(cfg, tier, category, NULL, 0, 0U, res);
}

int dijun_collector_export(const dijun_collector_cfg_t *cfg,
                           dijun_log_tier_t tier,
                           dijun_export_res_t *res) {
    return dijun_collector_export_ex(cfg, tier, DIJUN_CAT_GENERAL, res);
}

int dijun_collector_start_record_ex(const dijun_collector_cfg_t *cfg,
                                    dijun_log_cat_t category,
                                    dijun_record_status_t *out_st,
                                    char *err_msg, size_t err_cap) {
    if (!cfg) return -EINVAL;
    if (err_msg && err_cap > 0U) err_msg[0] = '\0';

    int rfd = open_fs_root(cfg);
    if (rfd < 0) {
        if (err_msg && err_cap) snprintf(err_msg, err_cap, "无法打开日志根目录 (rc=%d)", rfd);
        return rfd;
    }

    record_session_t rs;
    memset(&rs, 0, sizeof(rs));
    rs.start_mono_sec = get_mono_sec(cfg);
    rs.start_wall_sec = get_wall_sec(cfg);
    rs.max_duration_sec = cfg->record_max_sec ? cfg->record_max_sec : DIJUN_LOG_RECORD_MAX_SEC;
    rs.category = category;

    char rom[128];
    dijun_collector_read_rom_version(cfg, rom, sizeof(rom));
    (void)build_core_status(cfg, rfd, rom, rs.start_state, sizeof(rs.start_state));

    size_t dlen = 0U;
    uint8_t *dm = read_dmesg_bytes(cfg, rfd, &dlen, NULL);
    if (dm) {
        rs.dmesg_bytes = (uint64_t)dlen;
        size_t plen = (dlen > 512U) ? 512U : dlen;
        rs.dmesg_tail_hash = plen ? fnv1a_64(dm + (dlen - plen), plen) : 0ULL;
        free(dm);
    }

    cand_list_t hi = {0}, fl = {0};
    walk_dir_safe(rfd, "data/log/hilog", "hilog", 1, 1, 1, RECORD_MAX_BASE_FILES / 2U, &hi);
    walk_dir_safe(rfd, "data/log/faultlog/faultlogger", "faultlogger", 1, 0, 1, RECORD_MAX_BASE_FILES / 2U, &fl);
    close(rfd);

    uint32_t tot = (uint32_t)(hi.count + fl.count);
    if (tot > RECORD_MAX_BASE_FILES) tot = RECORD_MAX_BASE_FILES;
    rs.hilog_count = (uint32_t)hi.count;
    rs.fault_count = (uint32_t)fl.count;
    if (tot > 0U) {
        rs.files = (base_file_t *)calloc(tot, sizeof(base_file_t));
        if (!rs.files) {
            cand_list_free(&hi);
            cand_list_free(&fl);
            return -ENOMEM;
        }
        for (size_t i = 0U; i < hi.count && rs.file_count < tot; ++i) {
            base_file_t *bf = &rs.files[rs.file_count++];
            snprintf(bf->rel_path, sizeof(bf->rel_path), "%s", hi.items[i].rel_path);
            bf->ino = hi.items[i].ino;
            bf->size = hi.items[i].size;
            bf->mtime = hi.items[i].mtime;
        }
        for (size_t i = 0U; i < fl.count && rs.file_count < tot; ++i) {
            base_file_t *bf = &rs.files[rs.file_count++];
            snprintf(bf->rel_path, sizeof(bf->rel_path), "%s", fl.items[i].rel_path);
            bf->ino = fl.items[i].ino;
            bf->size = fl.items[i].size;
            bf->mtime = fl.items[i].mtime;
        }
    }
    cand_list_free(&hi);
    cand_list_free(&fl);

    int rc = save_record_session(cfg, &rs);
    if (rc != 0) {
        if (err_msg && err_cap) snprintf(err_msg, err_cap, "保存录制基线失败 (rc=%d)", rc);
        record_session_free(&rs);
        return rc;
    }

    if (out_st) {
        memset(out_st, 0, sizeof(*out_st));
        out_st->active = 1;
        out_st->auto_stopped = 0;
        out_st->category = rs.category;
        out_st->start_wall_sec = rs.start_wall_sec;
        out_st->start_mono_sec = rs.start_mono_sec;
        out_st->elapsed_sec = 0U;
        out_st->max_sec = rs.max_duration_sec;
        out_st->remaining_sec = rs.max_duration_sec;
        out_st->baseline_hilog_count = rs.hilog_count;
        out_st->baseline_fault_count = rs.fault_count;
    }
    record_session_free(&rs);
    return 0;
}

int dijun_collector_start_record(const dijun_collector_cfg_t *cfg,
                                 dijun_record_status_t *out_st,
                                 char *err_msg, size_t err_cap) {
    return dijun_collector_start_record_ex(cfg, DIJUN_CAT_GENERAL, out_st, err_msg, err_cap);
}

int dijun_collector_record_status(const dijun_collector_cfg_t *cfg,
                                  dijun_record_status_t *out_st) {
    if (!cfg || !out_st) return -EINVAL;
    memset(out_st, 0, sizeof(*out_st));
    out_st->max_sec = cfg->record_max_sec ? cfg->record_max_sec : DIJUN_LOG_RECORD_MAX_SEC;

    record_session_t rs;
    if (load_record_session(cfg, &rs) != 0) {
        return 0; /* not active */
    }
    int64_t now_m = get_mono_sec(cfg);
    int64_t delta = (now_m >= rs.start_mono_sec) ? (now_m - rs.start_mono_sec) : 0;
    out_st->active = 1;
    out_st->category = rs.category;
    out_st->start_wall_sec = rs.start_wall_sec;
    out_st->start_mono_sec = rs.start_mono_sec;
    out_st->max_sec = rs.max_duration_sec;
    out_st->baseline_hilog_count = rs.hilog_count;
    out_st->baseline_fault_count = rs.fault_count;
    if ((uint64_t)delta >= (uint64_t)rs.max_duration_sec) {
        out_st->elapsed_sec = rs.max_duration_sec;
        out_st->remaining_sec = 0U;
        out_st->auto_stopped = 1;
    } else {
        out_st->elapsed_sec = (uint32_t)delta;
        out_st->remaining_sec = rs.max_duration_sec - (uint32_t)delta;
        out_st->auto_stopped = 0;
    }
    record_session_free(&rs);
    return 0;
}

int dijun_collector_cancel_record(const dijun_collector_cfg_t *cfg) {
    if (!cfg) return -EINVAL;
    int sfd = open(cfg->state_dir, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) return (errno == ENOENT) ? 0 : -errno;
    int rc = (unlinkat(sfd, "record_session.state", 0) == 0 || errno == ENOENT) ? 0 : -errno;
    close(sfd);
    return rc;
}

int dijun_collector_stop_and_pack(const dijun_collector_cfg_t *cfg,
                                  dijun_export_res_t *res) {
    if (!cfg || !res) return -EINVAL;
    memset(res, 0, sizeof(*res));
    res->tier = DIJUN_TIER_RECORD;

    record_session_t rs;
    int rc = load_record_session(cfg, &rs);
    if (rc != 0) {
        snprintf(res->err_msg, sizeof(res->err_msg), "当前没有进行中的复现录制会话，请先点击开始录制");
        return -ENOENT;
    }

    int64_t now_m = get_mono_sec(cfg);
    int64_t delta = (now_m >= rs.start_mono_sec) ? (now_m - rs.start_mono_sec) : 0;
    int auto_stopped = 0;
    uint32_t elapsed = 0U;
    if ((uint64_t)delta >= (uint64_t)rs.max_duration_sec) {
        auto_stopped = 1;
        elapsed = rs.max_duration_sec;
    } else {
        elapsed = (uint32_t)delta;
    }

    rc = export_internal(cfg, DIJUN_TIER_RECORD, rs.category, &rs, auto_stopped, elapsed, res);
    record_session_free(&rs);
    if (rc == 0) {
        (void)dijun_collector_cancel_record(cfg);
    }
    return rc;
}

static int is_valid_export_archive_name(const char *name) {
    if (!name || !name[0]) return 0;
    size_t len = strlen(name);
    if (len < 19U || len > 120U) return 0;
    if (name[0] == '.') return 0;
    if (strchr(name, '/') != NULL || strchr(name, '\\') != NULL) return 0;
    if (strstr(name, "..") != NULL) return 0;
    if (!(strncmp(name, "dijun-logs-", 11U) == 0 ||
          strncmp(name, "paeonia-logs-", 13U) == 0)) {
        return 0;
    }
    if (!ends_with_ci(name, ".tar.gz")) return 0;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')) {
            return 0;
        }
    }
    return 1;
}

static int cmp_export_item_desc(const void *a, const void *b) {
    const dijun_export_item_t *ea = (const dijun_export_item_t *)a;
    const dijun_export_item_t *eb = (const dijun_export_item_t *)b;
    if (eb->mtime_epoch > ea->mtime_epoch) return 1;
    if (eb->mtime_epoch < ea->mtime_epoch) return -1;
    return strcmp(eb->name, ea->name);
}

int dijun_collector_health_summary(const dijun_collector_cfg_t *cfg,
                                   dijun_health_summary_t *out_hs) {
    if (!cfg || !out_hs) return -EINVAL;
    int rfd = open_fs_root(cfg);
    if (rfd < 0) return rfd;
    scan_local_health_overview(cfg, rfd, out_hs);
    close(rfd);
    return 0;
}

int dijun_collector_list_exports(const dijun_collector_cfg_t *cfg,
                                 dijun_export_list_t *out_list) {
    if (!cfg || !out_list) return -EINVAL;
    memset(out_list, 0, sizeof(*out_list));

    int rc = dijun_collector_resolve_out_dir(cfg, out_list->out_dir, sizeof(out_list->out_dir), 0);
    if (rc != 0) {
        return (rc == -ENOENT) ? 0 : rc;
    }
    (void)query_free_bytes(cfg, out_list->out_dir, &out_list->free_bytes);

    int dfd = open_or_create_leaf_dir_ex(out_list->out_dir, 0, 0755, 1, 0);
    if (dfd < 0) {
        return (dfd == -ENOENT) ? 0 : dfd;
    }
    DIR *dp = fdopendir(dfd);
    if (!dp) {
        int e = errno;
        close(dfd);
        return -e;
    }

    size_t cap = 32U;
    size_t cnt = 0U;
    dijun_export_item_t *all = (dijun_export_item_t *)calloc(cap, sizeof(*all));
    if (!all) {
        closedir(dp);
        return -ENOMEM;
    }

    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        const char *name = de->d_name;
        if (!is_valid_export_archive_name(name)) continue;
        struct stat lst;
        if (fstatat(dirfd(dp), name, &lst, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (!S_ISREG(lst.st_mode)) continue;
        if (cnt == cap) {
            if (cap >= 512U) break;
            size_t ncap = cap * 2U;
            dijun_export_item_t *np = (dijun_export_item_t *)realloc(all, ncap * sizeof(*all));
            if (!np) break;
            all = np;
            cap = ncap;
        }
        memset(&all[cnt], 0, sizeof(all[cnt]));
        snprintf(all[cnt].name, sizeof(all[cnt].name), "%.*s",
                 (int)(sizeof(all[cnt].name) - 1U), name);
        all[cnt].bytes = (lst.st_size > 0) ? (uint64_t)lst.st_size : 0ULL;
        all[cnt].mtime_epoch = (int64_t)lst.st_mtime;
        cnt++;
    }
    closedir(dp);

    if (cnt > 1U) {
        qsort(all, cnt, sizeof(dijun_export_item_t), cmp_export_item_desc);
    }
    out_list->total_count = (uint32_t)cnt;
    uint32_t take = (cnt > DIJUN_MAX_LIST_EXPORTS) ? DIJUN_MAX_LIST_EXPORTS : (uint32_t)cnt;
    out_list->count = take;
    for (uint32_t i = 0U; i < take; ++i) {
        out_list->items[i] = all[i];
    }
    free(all);
    return 0;
}

int dijun_collector_delete_export(const dijun_collector_cfg_t *cfg,
                                  const char *req_payload,
                                  dijun_delete_export_res_t *out_res) {
    if (!cfg || !out_res) return -EINVAL;
    memset(out_res, 0, sizeof(*out_res));
    if (!req_payload || !req_payload[0]) {
        snprintf(out_res->err_msg, sizeof(out_res->err_msg), "缺少要删除的日志包文件名");
        return -EINVAL;
    }

    char fname[160] = "";
    const char *p = req_payload;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '{') {
        if (!extract_json_str_field(p, "name", fname, sizeof(fname))) {
            snprintf(out_res->err_msg, sizeof(out_res->err_msg), "删除请求缺少 name 字段");
            return -EINVAL;
        }
    } else {
        /* Reject any embedded CR/LF/dirty tail or oversized plain-text filename */
        size_t fl = 0U;
        while (p[fl] != '\0') {
            if (p[fl] == '\r' || p[fl] == '\n') {
                snprintf(out_res->err_msg, sizeof(out_res->err_msg),
                         "拒绝删除: 文件名包含非法换行或脏尾");
                return -EINVAL;
            }
            if (fl + 1U >= sizeof(fname)) {
                snprintf(out_res->err_msg, sizeof(out_res->err_msg),
                         "拒绝删除: 文件名超出长度上限");
                return -EINVAL;
            }
            fname[fl] = p[fl];
            fl++;
        }
        while (fl > 0U && (fname[fl - 1U] == ' ' || fname[fl - 1U] == '\t')) fl--;
        fname[fl] = '\0';
    }

    if (!is_valid_export_archive_name(fname)) {
        snprintf(out_res->err_msg, sizeof(out_res->err_msg),
                 "拒绝删除: 仅允许删除 Download/DijunLogs 下单层 dijun-logs-*.tar.gz 归档");
        return -EINVAL;
    }

    dijun_out_dir_diag_t out_diag;
    memset(&out_diag, 0, sizeof(out_diag));
    int rc = dijun_collector_resolve_out_dir_diag(cfg, out_res->out_dir, sizeof(out_res->out_dir), 0, &out_diag);
    if (rc != 0) {
        char diag_str[128] = "";
        if (dijun_format_out_dir_diag(&out_diag, diag_str, sizeof(diag_str)) == 0 && diag_str[0]) {
            snprintf(out_res->err_msg, sizeof(out_res->err_msg),
                     "无法定位日志输出目录 (rc=%d, %s)", rc, diag_str);
        } else {
            snprintf(out_res->err_msg, sizeof(out_res->err_msg),
                     "无法定位日志输出目录 (rc=%d)", rc);
        }
        return rc;
    }

    int dfd = open_or_create_leaf_dir(out_res->out_dir, 0, 0755);
    if (dfd < 0) {
        snprintf(out_res->err_msg, sizeof(out_res->err_msg), "日志目录校验失败 (rc=%d)", dfd);
        return dfd;
    }

    int tfd = openat(dfd, fname, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (tfd < 0) {
        int e = errno;
        close(dfd);
        snprintf(out_res->err_msg, sizeof(out_res->err_msg),
                 (e == ELOOP) ? "拒绝删除符号链接目标" : "目标日志包不存在或无权访问");
        return -e;
    }

    struct stat st;
    if (fstat(tfd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(tfd);
        close(dfd);
        snprintf(out_res->err_msg, sizeof(out_res->err_msg), "拒绝删除非常规文件");
        return -EACCES;
    }
    struct stat lst;
    if (fstatat(dfd, fname, &lst, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(lst.st_mode) || lst.st_ino != st.st_ino || lst.st_dev != st.st_dev) {
        close(tfd);
        close(dfd);
        snprintf(out_res->err_msg, sizeof(out_res->err_msg), "目标文件状态校验不一致，已取消删除");
        return -EACCES;
    }
    uint64_t fsz = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
    close(tfd);

    if (unlinkat(dfd, fname, 0) != 0) {
        int e = errno;
        close(dfd);
        snprintf(out_res->err_msg, sizeof(out_res->err_msg), "删除文件失败 (errno=%d)", e);
        return -e;
    }
    close(dfd);

    snprintf(out_res->deleted_name, sizeof(out_res->deleted_name), "%.*s",
             (int)(sizeof(out_res->deleted_name) - 1U), fname);
    out_res->freed_bytes = fsz;
    (void)query_free_bytes(cfg, out_res->out_dir, &out_res->free_bytes);
    return 0;
}

int dijun_estimate_to_json(const dijun_estimate_res_t *res, char *out, size_t cap) {
    if (!res || !out || cap < 128U) return -EINVAL;
    char dir_esc[512];
    dijun_json_escape(res->resolved_out_dir, dir_esc, sizeof(dir_esc));
    double est_mb = (double)res->est_archive_bytes / (1024.0 * 1024.0);
    double raw_mb = (double)res->raw_bytes / (1024.0 * 1024.0);
    double free_mb = (double)res->free_bytes / (1024.0 * 1024.0);
    double min_mb = (double)res->min_free_bytes / (1024.0 * 1024.0);
    int n = snprintf(
        out, cap,
        "{\"ok\":true,\"tier\":\"%s\",\"category\":\"%s\",\"rawBytes\":%llu,\"rawMb\":\"%.2f\","
        "\"estArchiveBytes\":%llu,\"estMb\":\"%.2f\",\"fileCount\":%u,"
        "\"skippedCount\":%u,\"symlinkRejected\":%u,\"deniedRejected\":%u,"
        "\"freeBytes\":%llu,\"freeMb\":\"%.1f\",\"minFreeBytes\":%llu,"
        "\"minFreeMb\":\"%.1f\",\"enoughSpace\":%s,\"outDir\":\"%s\"}",
        dijun_tier_to_str(res->tier),
        dijun_cat_to_str(res->category),
        (unsigned long long)res->raw_bytes, raw_mb,
        (unsigned long long)res->est_archive_bytes, est_mb,
        res->file_count, res->skipped_count,
        res->symlink_rejected, res->denied_rejected,
        (unsigned long long)res->free_bytes, free_mb,
        (unsigned long long)res->min_free_bytes, min_mb,
        res->enough_space ? "true" : "false",
        dir_esc);
    return (n > 0 && (size_t)n < cap) ? 0 : -ENOSPC;
}

int dijun_record_status_to_json(const dijun_record_status_t *st, char *out, size_t cap) {
    if (!st || !out || cap < 96U) return -EINVAL;
    int n = snprintf(
        out, cap,
        "{\"ok\":true,\"active\":%s,\"autoStopped\":%s,\"category\":\"%s\",\"startWallSec\":%lld,"
        "\"elapsedSec\":%u,\"maxSec\":%u,\"remainingSec\":%u,"
        "\"baselineHilog\":%u,\"baselineFault\":%u}",
        st->active ? "true" : "false",
        st->auto_stopped ? "true" : "false",
        dijun_cat_to_str(st->category),
        (long long)st->start_wall_sec,
        st->elapsed_sec, st->max_sec, st->remaining_sec,
        st->baseline_hilog_count, st->baseline_fault_count);
    return (n > 0 && (size_t)n < cap) ? 0 : -ENOSPC;
}

int dijun_export_to_json(const dijun_export_res_t *res, char *out, size_t cap) {
    if (!res || !out || cap < 512U) return -EINVAL;
    char name_esc[256], path_esc[768], rom_esc[256], excl_esc[512];
    char cnt_json[1024];
    dijun_json_escape(res->archive_name, name_esc, sizeof(name_esc));
    dijun_json_escape(res->archive_path, path_esc, sizeof(path_esc));
    dijun_json_escape(res->rom_version, rom_esc, sizeof(rom_esc));
    dijun_json_escape(kExcludedNoticeZh, excl_esc, sizeof(excl_esc));
    (void)dijun_san_counts_to_json(&res->san, cnt_json, sizeof(cnt_json));

    /* Format ONLY post-redaction preview text, capped safely for IPC payload */
    char ptxt[4096];
    char pesc[8192];
    (void)dijun_san_format_preview_txt(&res->san, ptxt, sizeof(ptxt));
    dijun_json_escape(ptxt, pesc, sizeof(pesc));

    double arch_mb = (double)res->archive_bytes / (1024.0 * 1024.0);
    int n = snprintf(
        out, cap,
        "{\"ok\":true,\"tier\":\"%s\",\"category\":\"%s\",\"archiveName\":\"%s\",\"archivePath\":\"%s\","
        "\"archiveBytes\":%llu,\"archiveMb\":\"%.2f\",\"rawBytes\":%llu,"
        "\"fileCount\":%u,\"skippedCount\":%u,\"symlinkRejected\":%u,"
        "\"deniedRejected\":%u,\"romVersion\":\"%s\","
        "\"recordAutoStopped\":%s,\"recordElapsedSec\":%u,"
        "\"sanitizationEnforced\":true,\"sanitizeTotal\":%llu,"
        "\"sanitizeCounts\":%s,\"excludedNotice\":\"%s\","
        "\"previewExcerpt\":\"%s\"}",
        dijun_tier_to_str(res->tier),
        dijun_cat_to_str(res->category),
        name_esc, path_esc,
        (unsigned long long)res->archive_bytes, arch_mb,
        (unsigned long long)res->raw_bytes,
        res->file_count, res->skipped_count,
        res->symlink_rejected, res->denied_rejected,
        rom_esc,
        res->record_auto_stopped ? "true" : "false",
        res->record_elapsed_sec,
        (unsigned long long)res->san.total_redactions,
        cnt_json, excl_esc, pesc);
    return (n > 0 && (size_t)n < cap) ? 0 : -ENOSPC;
}

int dijun_health_summary_to_json(const dijun_health_summary_t *hs, char *out, size_t cap) {
    if (!hs || !out || cap < 256U) return -EINVAL;
    char rom_esc[256], ker_esc[384], se_esc[64], dir_esc[512];
    dijun_json_escape(hs->rom_version, rom_esc, sizeof(rom_esc));
    dijun_json_escape(hs->kernel_version, ker_esc, sizeof(ker_esc));
    dijun_json_escape(hs->selinux_mode, se_esc, sizeof(se_esc));
    dijun_json_escape(hs->out_dir, dir_esc, sizeof(dir_esc));

    double free_mb = (double)hs->free_bytes / (1024.0 * 1024.0);
    size_t pos = 0U;
    int n = snprintf(
        out + pos, cap - pos,
        "{\"ok\":true,\"romVersion\":\"%s\",\"kernelVersion\":\"%s\","
        "\"selinuxMode\":\"%s\",\"pstoreCount\":%u,\"faultloggerCount\":%u,"
        "\"latestFaultEpoch\":%lld,\"latestPstoreEpoch\":%lld,"
        "\"avcDeniedCount\":%u,\"outDir\":\"%s\","
        "\"freeBytes\":%llu,\"freeMb\":\"%.1f\",\"recentFaultProcs\":[",
        rom_esc, ker_esc, se_esc,
        hs->pstore_count, hs->faultlogger_count,
        (long long)hs->latest_fault_epoch, (long long)hs->latest_pstore_epoch,
        hs->avc_denied_count, dir_esc,
        (unsigned long long)hs->free_bytes, free_mb);
    if (n < 0 || pos + (size_t)n >= cap) return -ENOSPC;
    pos += (size_t)n;

    for (uint32_t i = 0U; i < hs->recent_fault_proc_count; ++i) {
        char pesc[128];
        dijun_json_escape(hs->recent_fault_procs[i], pesc, sizeof(pesc));
        n = snprintf(out + pos, cap - pos, "%s\"%s\"", i ? "," : "", pesc);
        if (n < 0 || pos + (size_t)n >= cap - 4U) return -ENOSPC;
        pos += (size_t)n;
    }
    n = snprintf(out + pos, cap - pos, "]}");
    if (n < 0 || pos + (size_t)n >= cap) return -ENOSPC;
    return 0;
}

int dijun_export_list_to_json(const dijun_export_list_t *list, char *out, size_t cap) {
    if (!list || !out || cap < 256U) return -EINVAL;
    char dir_esc[512];
    dijun_json_escape(list->out_dir, dir_esc, sizeof(dir_esc));
    double free_mb = (double)list->free_bytes / (1024.0 * 1024.0);
    size_t pos = 0U;
    int n = snprintf(
        out + pos, cap - pos,
        "{\"ok\":true,\"outDir\":\"%s\",\"freeBytes\":%llu,\"freeMb\":\"%.1f\","
        "\"count\":%u,\"totalCount\":%u,\"items\":[",
        dir_esc, (unsigned long long)list->free_bytes, free_mb,
        list->count, list->total_count);
    if (n < 0 || pos + (size_t)n >= cap) return -ENOSPC;
    pos += (size_t)n;

    for (uint32_t i = 0U; i < list->count; ++i) {
        char nesc[256];
        dijun_json_escape(list->items[i].name, nesc, sizeof(nesc));
        double mb = (double)list->items[i].bytes / (1024.0 * 1024.0);
        n = snprintf(out + pos, cap - pos,
                     "%s{\"name\":\"%s\",\"bytes\":%llu,\"sizeMb\":\"%.2f\",\"mtimeEpoch\":%lld}",
                     i ? "," : "", nesc,
                     (unsigned long long)list->items[i].bytes, mb,
                     (long long)list->items[i].mtime_epoch);
        if (n < 0 || pos + (size_t)n >= cap - 4U) return -ENOSPC;
        pos += (size_t)n;
    }
    n = snprintf(out + pos, cap - pos, "]}");
    if (n < 0 || pos + (size_t)n >= cap) return -ENOSPC;
    return 0;
}

int dijun_delete_export_to_json(const dijun_delete_export_res_t *res, char *out, size_t cap) {
    if (!res || !out || cap < 192U) return -EINVAL;
    char nesc[256], dir_esc[512];
    dijun_json_escape(res->deleted_name, nesc, sizeof(nesc));
    dijun_json_escape(res->out_dir, dir_esc, sizeof(dir_esc));
    double free_mb = (double)res->free_bytes / (1024.0 * 1024.0);
    int n = snprintf(
        out, cap,
        "{\"ok\":true,\"deletedName\":\"%s\",\"freedBytes\":%llu,"
        "\"freeBytes\":%llu,\"freeMb\":\"%.1f\",\"outDir\":\"%s\"}",
        nesc, (unsigned long long)res->freed_bytes,
        (unsigned long long)res->free_bytes, free_mb, dir_esc);
    return (n > 0 && (size_t)n < cap) ? 0 : -ENOSPC;
}
