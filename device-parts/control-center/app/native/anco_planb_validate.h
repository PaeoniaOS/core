/* SPDX-License-Identifier: Apache-2.0
 * anco_planb_validate.h - Shared C11 zero-dependency security validators for
 * Device Services AnCo Plan B tab (WO-P2-03):
 *   - Strict .apk path, basename length, traversal & shell metacharacter guard
 *   - Bounded ZIP/APK magic (PK\x03\x04 local header + PK\x05\x06 EOCD) verifier
 *   - Strict Android package identifier validator with system-package denylist
 *   - Bounded JSON object structural validator (defends against truncated/corrupt files)
 *
 * Strictly zero fork/execv/system/popen/chmod/fchmod/abort/bcmp/emutls!
 */
#ifndef DIJUN_ANCO_PLANB_VALIDATE_H
#define DIJUN_ANCO_PLANB_VALIDATE_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ANCO_PLANB_MAX_PATH_LEN        1023U
#define ANCO_PLANB_MAX_BASENAME_LEN    255U
#define ANCO_PLANB_MIN_APK_BYTES       30ULL
#define ANCO_PLANB_MAX_APK_BYTES       (4095ULL * 1024ULL * 1024ULL) /* 4095 MiB = 4,293,918,720 B */
#define ANCO_PLANB_MAX_STATUS_BYTES    65536U
#define ANCO_PLANB_ZIP_TAIL_MAX        65557U /* 22B EOCD + 65535B max comment */
#define ANCO_PLANB_MAX_PKG_LEN         180U
#define ANCO_PLANB_MAX_JSON_DEPTH      32U

static inline unsigned char anco_ascii_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static inline uint16_t anco_rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t anco_rd_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t anco_rd_le64(const uint8_t *p) {
    return ((uint64_t)anco_rd_le32(p)) | (((uint64_t)anco_rd_le32(p + 4U)) << 32);
}

static inline int anco_is_shell_metachar(unsigned char c) {
    if (c < 0x20U || c == 0x7FU) return 1;
    switch (c) {
    case '\\':
    case ';':
    case '|':
    case '&':
    case '`':
    case '$':
    case '<':
    case '>':
    case '\'':
    case '"':
    case '(':
    case ')':
    case '{':
    case '}':
    case '[':
    case ']':
    case '*':
    case '?':
    case '!':
    case '~':
        return 1;
    default:
        return 0;
    }
}

static inline int anco_ends_with_apk_ci(const char *s) {
    if (!s) return 0;
    size_t sl = strlen(s);
    if (sl < 5U) return 0;
    return anco_ascii_lower((unsigned char)s[sl - 4U]) == '.' &&
           anco_ascii_lower((unsigned char)s[sl - 3U]) == 'a' &&
           anco_ascii_lower((unsigned char)s[sl - 2U]) == 'p' &&
           anco_ascii_lower((unsigned char)s[sl - 1U]) == 'k';
}

/* Strict .apk local path validator (runs BEFORE filesystem open or IPC dispatch). */
static inline int anco_validate_apk_path_strict(const char *path,
                                                char *err_out, size_t err_cap) {
    if (!path || !path[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "APK 路径为空");
        return -EINVAL;
    }
    size_t plen = strlen(path);
    if (plen > ANCO_PLANB_MAX_PATH_LEN) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "APK 路径超过 1023 字节上限");
        return -ENAMETOOLONG;
    }
    if (path[0] != '/') {
        if (err_out && err_cap) snprintf(err_out, err_cap, "APK 路径必须为绝对路径");
        return -EACCES;
    }
    if (strstr(path, "..") != NULL) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "拒绝包含路径穿越 (..) 的 APK 路径");
        return -EACCES;
    }
    for (size_t i = 0U; i < plen; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (anco_is_shell_metachar(c)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "APK 路径包含非法或 Shell 元字符");
            return -EINVAL;
        }
    }
    /* Reject unnormalized '//' and '.' / '..' path segments */
    const char *p = path;
    while (*p) {
        if (*p == '/') {
            if (p[1] == '/') {
                if (err_out && err_cap) snprintf(err_out, err_cap, "拒绝包含连续斜杠的 APK 路径");
                return -EACCES;
            }
            p++;
            continue;
        }
        const char *seg = p;
        while (*p && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        if ((slen == 1U && seg[0] == '.') ||
            (slen == 2U && seg[0] == '.' && seg[1] == '.')) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "拒绝包含相对目录段的 APK 路径");
            return -EACCES;
        }
    }
    const char *slash = strrchr(path, '/');
    const char *base = slash ? (slash + 1) : path;
    size_t blen = strlen(base);
    if (blen <= 4U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "APK 文件名无效或缺少主文件名");
        return -EINVAL;
    }
    if (blen > ANCO_PLANB_MAX_BASENAME_LEN) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "APK 文件名超过 255 字节上限");
        return -ENAMETOOLONG;
    }
    if (!anco_ends_with_apk_ci(base)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "安卓容器侧载仅允许 .apk 后缀文件");
        return -EINVAL;
    }
    return 0;
}

static inline ssize_t anco_pread_exact_bounded(int fd, uint8_t *buf, size_t n, off_t off) {
    size_t got = 0U;
    while (got < n) {
        ssize_t r = pread(fd, buf + got, n - got, off + (off_t)got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    return (ssize_t)got;
}

/* Verify ZIP/APK container magic & structure on an already-opened O_NOFOLLOW fd.
 *   - require_eocd == 0: checks S_ISREG, size >= 22, and PK\x03\x04 local header magic.
 *   - require_eocd != 0: additionally enforces full local header bounds (fn_len > 0)
 *     and valid tail PK\x05\x06 EOCD record with consistent CD offset/size & comment len. */
static inline int anco_verify_zip_apk_magic_fd(int fd, int require_eocd,
                                               char *err_out, size_t err_cap) {
    if (fd < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "无效的安装包文件描述符");
        return -EBADF;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = -errno;
        if (err_out && err_cap) snprintf(err_out, err_cap, "读取安装包元数据失败");
        return e;
    }
    if (!S_ISREG(st.st_mode)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包不是常规文件");
        return -EINVAL;
    }
    uint64_t fsz = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
    uint64_t min_sz = require_eocd ? ANCO_PLANB_MIN_APK_BYTES : 22ULL;
    if (fsz < min_sz) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包文件过小或已截断");
        return -EBADMSG;
    }
    if (fsz > ANCO_PLANB_MAX_APK_BYTES) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包体积超过 4095 MiB (4,293,918,720 B) 上限");
        return -EFBIG;
    }

    uint8_t hdr[30];
    size_t hdr_need = require_eocd ? 30U : 4U;
    ssize_t hr = anco_pread_exact_bounded(fd, hdr, hdr_need, 0);
    if (hr < (ssize_t)hdr_need) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "读取 ZIP/APK 文件头失败");
        return -EBADMSG;
    }
    if (hdr[0] != 0x50U || hdr[1] != 0x4BU || hdr[2] != 0x03U || hdr[3] != 0x04U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "ZIP/APK 魔数损坏 (缺少 PK\\x03\\x04 文件头)");
        return -EBADMSG;
    }
    if (!require_eocd) {
        return 0;
    }

    uint16_t fn_len = anco_rd_le16(hdr + 26);
    uint16_t ex_len = anco_rd_le16(hdr + 28);
    if (fn_len == 0U || (30ULL + (uint64_t)fn_len + (uint64_t)ex_len) > fsz) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "ZIP/APK 首条目头长度越界或已损坏");
        return -EBADMSG;
    }

    size_t tail_len = (fsz < (uint64_t)ANCO_PLANB_ZIP_TAIL_MAX)
                          ? (size_t)fsz
                          : (size_t)ANCO_PLANB_ZIP_TAIL_MAX;
    uint64_t tail_off = fsz - (uint64_t)tail_len;
    uint8_t *tail = (uint8_t *)malloc(tail_len);
    if (!tail) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "校验 ZIP/APK 尾部目录时内存不足");
        return -ENOMEM;
    }
    ssize_t tr = anco_pread_exact_bounded(fd, tail, tail_len, (off_t)tail_off);
    if (tr < (ssize_t)tail_len) {
        free(tail);
        if (err_out && err_cap) snprintf(err_out, err_cap, "读取 ZIP/APK 尾部目录失败");
        return -EBADMSG;
    }

    int found_eocd = 0;
    for (size_t pos = tail_len - 22U; ; --pos) {
        if (tail[pos] == 0x50U && tail[pos + 1U] == 0x4BU &&
            tail[pos + 2U] == 0x05U && tail[pos + 3U] == 0x06U) {
            uint16_t cmt_len = anco_rd_le16(tail + pos + 20U);
            if (pos + 22U + (size_t)cmt_len == tail_len) {
                uint16_t entries = anco_rd_le16(tail + pos + 10U);
                uint32_t cd_size = anco_rd_le32(tail + pos + 12U);
                uint32_t cd_off  = anco_rd_le32(tail + pos + 16U);
                uint64_t eocd_file_off = tail_off + (uint64_t)pos;
                if (cd_size == 0xFFFFFFFFU || cd_off == 0xFFFFFFFFU || entries == 0xFFFFU) {
                    /* ZIP64 (R2-F2 hardened): verify PK\x06\x07 locator, PK\x06\x06 ZIP64 EOCD,
                     * bounded CD offset/size, AND PK\x01\x02 Central Directory header. */
                    if (pos >= 20U &&
                        tail[pos - 20U] == 0x50U && tail[pos - 19U] == 0x4BU &&
                        tail[pos - 18U] == 0x06U && tail[pos - 17U] == 0x07U) {
                        uint64_t z64_off = anco_rd_le64(tail + pos - 12U);
                        uint64_t loc_off = eocd_file_off - 20ULL;
                        if (z64_off + 56ULL <= loc_off) {
                            uint8_t z64[56];
                            if (anco_pread_exact_bounded(fd, z64, 56U, (off_t)z64_off) == 56 &&
                                z64[0] == 0x50U && z64[1] == 0x4BU &&
                                z64[2] == 0x06U && z64[3] == 0x06U) {
                                uint64_t z_entries = anco_rd_le64(z64 + 32U);
                                uint64_t z_cd_size = anco_rd_le64(z64 + 40U);
                                uint64_t z_cd_off  = anco_rd_le64(z64 + 48U);
                                if (z_entries > 0ULL && z_cd_size >= 46ULL &&
                                    z_cd_off <= z64_off && z_cd_size <= (z64_off - z_cd_off)) {
                                    uint8_t cd_sig[4];
                                    if (anco_pread_exact_bounded(fd, cd_sig, 4U, (off_t)z_cd_off) == 4 &&
                                        cd_sig[0] == 0x50U && cd_sig[1] == 0x4BU &&
                                        cd_sig[2] == 0x01U && cd_sig[3] == 0x02U) {
                                        found_eocd = 1;
                                    }
                                }
                            }
                        }
                    }
                } else if (entries > 0U && cd_size >= 46U &&
                           ((uint64_t)cd_off + (uint64_t)cd_size) <= eocd_file_off) {
                    /* Cross-check first Central Directory signature PK\x01\x02 */
                    uint8_t cd_sig[4];
                    if (anco_pread_exact_bounded(fd, cd_sig, 4U, (off_t)cd_off) == 4 &&
                        cd_sig[0] == 0x50U && cd_sig[1] == 0x4BU &&
                        cd_sig[2] == 0x01U && cd_sig[3] == 0x02U) {
                        found_eocd = 1;
                    }
                }
                if (found_eocd) break;
            }
        }
        if (pos == 0U) break;
    }
    free(tail);

    if (!found_eocd) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "APK 归档目录 (EOCD/CD) 缺失或已损坏");
        return -EBADMSG;
    }
    return 0;
}

/* Strict Android package identifier validator for uninstall & registry lookup. */
static inline int anco_validate_android_pkg_name(const char *pkg,
                                                 char *err_out, size_t err_cap) {
    if (!pkg || !pkg[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "包名不能为空");
        return -EINVAL;
    }
    size_t len = strlen(pkg);
    if (len < 3U || len > ANCO_PLANB_MAX_PKG_LEN) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "Android 包名长度非法 (需 3..180 字节)");
        return -EINVAL;
    }
    if (strstr(pkg, "..") != NULL) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "Android 包名禁止包含连续点号");
        return -EINVAL;
    }
    int dot_count = 0;
    size_t seg_len = 0U;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)pkg[i];
        if (c == '.') {
            if (seg_len == 0U || i + 1U >= len) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "Android 包名分段格式非法");
                return -EINVAL;
            }
            dot_count++;
            seg_len = 0U;
            continue;
        }
        int is_alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        int is_alnum = is_alpha || (c >= '0' && c <= '9') || (c == '_');
        if (seg_len == 0U) {
            if (!is_alpha) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "Android 包名每段必须以字母开头");
                return -EINVAL;
            }
        } else if (!is_alnum) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "Android 包名仅允许字母、数字、下划线与点号");
            return -EINVAL;
        }
        seg_len++;
    }
    if (dot_count < 1 || seg_len == 0U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "Android 包名至少包含两段 (如 com.example.app)");
        return -EINVAL;
    }

    static const char *const kProtectedPkgs[] = {
        "android",
        "com.android.systemui",
        "com.android.shell",
        "com.android.settings",
        "com.android.providers.settings",
        "com.android.providers.media",
        "com.huawei.hmos.settings",
        "org.paeoniaos.device.services"
    };
    for (size_t i = 0U; i < sizeof(kProtectedPkgs) / sizeof(kProtectedPkgs[0]); ++i) {
        if (strcmp(pkg, kProtectedPkgs[i]) == 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "禁止卸载容器或系统核心受保护包");
            return -EPERM;
        }
    }
    return 0;
}

/* Strict RFC-8259 bounded JSON object validator (R2-F1 hardened: prevents
 * malformed JSON such as {not_json} or trailing commas from corrupting spliced responses). */
static inline void anco_json_skip_ws(const char *buf, size_t len, size_t *pos) {
    while (*pos < len) {
        char c = buf[*pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            (*pos)++;
        } else {
            break;
        }
    }
}

static inline int anco_is_hex_digit(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static inline int anco_json_parse_string(const char *buf, size_t len, size_t *pos) {
    if (*pos >= len || buf[*pos] != '"') return 0;
    (*pos)++;
    while (*pos < len) {
        unsigned char c = (unsigned char)buf[*pos];
        if (c == '"') {
            (*pos)++;
            return 1;
        }
        if (c < 0x20U) return 0;
        if (c == '\\') {
            (*pos)++;
            if (*pos >= len) return 0;
            unsigned char e = (unsigned char)buf[*pos];
            if (e == '"' || e == '\\' || e == '/' || e == 'b' ||
                e == 'f' || e == 'n' || e == 'r' || e == 't') {
                (*pos)++;
                continue;
            }
            if (e == 'u') {
                (*pos)++;
                if (*pos + 4U > len) return 0;
                for (size_t k = 0U; k < 4U; ++k) {
                    if (!anco_is_hex_digit((unsigned char)buf[*pos + k])) return 0;
                }
                *pos += 4U;
                continue;
            }
            return 0;
        }
        (*pos)++;
    }
    return 0;
}

static inline int anco_json_parse_number(const char *buf, size_t len, size_t *pos) {
    if (*pos < len && buf[*pos] == '-') (*pos)++;
    if (*pos >= len) return 0;
    if (buf[*pos] == '0') {
        (*pos)++;
    } else if (buf[*pos] >= '1' && buf[*pos] <= '9') {
        while (*pos < len && buf[*pos] >= '0' && buf[*pos] <= '9') (*pos)++;
    } else {
        return 0;
    }
    if (*pos < len && buf[*pos] == '.') {
        (*pos)++;
        if (*pos >= len || buf[*pos] < '0' || buf[*pos] > '9') return 0;
        while (*pos < len && buf[*pos] >= '0' && buf[*pos] <= '9') (*pos)++;
    }
    if (*pos < len && (buf[*pos] == 'e' || buf[*pos] == 'E')) {
        (*pos)++;
        if (*pos < len && (buf[*pos] == '+' || buf[*pos] == '-')) (*pos)++;
        if (*pos >= len || buf[*pos] < '0' || buf[*pos] > '9') return 0;
        while (*pos < len && buf[*pos] >= '0' && buf[*pos] <= '9') (*pos)++;
    }
    return 1;
}

static inline int anco_json_parse_value(const char *buf, size_t len, size_t *pos, unsigned depth);

static inline int anco_json_parse_object(const char *buf, size_t len, size_t *pos, unsigned depth) {
    if (depth >= ANCO_PLANB_MAX_JSON_DEPTH || *pos >= len || buf[*pos] != '{') return 0;
    (*pos)++;
    anco_json_skip_ws(buf, len, pos);
    if (*pos < len && buf[*pos] == '}') {
        (*pos)++;
        return 1;
    }
    for (;;) {
        anco_json_skip_ws(buf, len, pos);
        if (!anco_json_parse_string(buf, len, pos)) return 0;
        anco_json_skip_ws(buf, len, pos);
        if (*pos >= len || buf[*pos] != ':') return 0;
        (*pos)++;
        anco_json_skip_ws(buf, len, pos);
        if (!anco_json_parse_value(buf, len, pos, depth + 1U)) return 0;
        anco_json_skip_ws(buf, len, pos);
        if (*pos >= len) return 0;
        if (buf[*pos] == '}') {
            (*pos)++;
            return 1;
        }
        if (buf[*pos] != ',') return 0;
        (*pos)++;
    }
}

static inline int anco_json_parse_array(const char *buf, size_t len, size_t *pos, unsigned depth) {
    if (depth >= ANCO_PLANB_MAX_JSON_DEPTH || *pos >= len || buf[*pos] != '[') return 0;
    (*pos)++;
    anco_json_skip_ws(buf, len, pos);
    if (*pos < len && buf[*pos] == ']') {
        (*pos)++;
        return 1;
    }
    for (;;) {
        anco_json_skip_ws(buf, len, pos);
        if (!anco_json_parse_value(buf, len, pos, depth + 1U)) return 0;
        anco_json_skip_ws(buf, len, pos);
        if (*pos >= len) return 0;
        if (buf[*pos] == ']') {
            (*pos)++;
            return 1;
        }
        if (buf[*pos] != ',') return 0;
        (*pos)++;
    }
}

static inline int anco_json_parse_value(const char *buf, size_t len, size_t *pos, unsigned depth) {
    if (depth >= ANCO_PLANB_MAX_JSON_DEPTH || *pos >= len) return 0;
    char c = buf[*pos];
    if (c == '"') return anco_json_parse_string(buf, len, pos);
    if (c == '{') return anco_json_parse_object(buf, len, pos, depth);
    if (c == '[') return anco_json_parse_array(buf, len, pos, depth);
    if (c == '-' || (c >= '0' && c <= '9')) return anco_json_parse_number(buf, len, pos);
    if (c == 't' && *pos + 4U <= len && memcmp(buf + *pos, "true", 4U) == 0) {
        *pos += 4U;
        return 1;
    }
    if (c == 'f' && *pos + 5U <= len && memcmp(buf + *pos, "false", 5U) == 0) {
        *pos += 5U;
        return 1;
    }
    if (c == 'n' && *pos + 4U <= len && memcmp(buf + *pos, "null", 4U) == 0) {
        *pos += 4U;
        return 1;
    }
    return 0;
}

static inline int anco_is_valid_json_object_bounded(const char *buf, size_t len) {
    if (!buf || len < 2U || len > ANCO_PLANB_MAX_STATUS_BYTES) return 0;
    for (size_t k = 0U; k < len; ++k) {
        if (buf[k] == '\0') return 0;
    }
    size_t pos = 0U;
    anco_json_skip_ws(buf, len, &pos);
    if (pos >= len || buf[pos] != '{') return 0;
    if (!anco_json_parse_object(buf, len, &pos, 0U)) return 0;
    anco_json_skip_ws(buf, len, &pos);
    return pos == len;
}

/* Read a validated top-level object only. Reject ambiguous duplicates and
 * escaped field names in this fixed ASCII protocol. No partial conversions. */
static inline int anco_field(const char *s, size_t n, const char *key,
                             const char **v, size_t *len) {
    size_t i = 0, kl = strlen(key);
    int found = 0;
    anco_json_skip_ws(s,n,&i);
    if (i >= n || s[i++] != '{') return -1;
    while (i < n) {
        anco_json_skip_ws(s,n,&i);
        if (i < n && s[i] == '}') return found;
        size_t k = i;
        if (!anco_json_parse_string(s,n,&i) || memchr(s+k,'\\',i-k)) return -1;
        int match = i-k == kl+2 && !memcmp(s+k+1,key,kl);
        anco_json_skip_ws(s,n,&i);
        if (i >= n || s[i++] != ':') return -1;
        anco_json_skip_ws(s,n,&i);
        size_t begin = i;
        if (!anco_json_parse_value(s,n,&i,1)) return -1;
        if (match) {
            if (found) return -1;
            found = 1;
            *v = s + begin;
            *len = i - begin;
        }
        anco_json_skip_ws(s,n,&i);
        if (i < n && s[i] == ',') ++i;
        else if (i >= n || s[i] != '}') return -1;
    }
    return -1;
}

static inline int anco_field_bool(const char *s, size_t n, const char *key, int *out) {
    const char *p = NULL;
    size_t l = 0;
    int rc = anco_field(s,n,key,&p,&l);
    if (rc != 1) return rc;
    if (l == 4 && !memcmp(p,"true",4)) *out = 1;
    else if (l == 5 && !memcmp(p,"false",5)) *out = 0;
    else return -1;
    return 1;
}

static inline int anco_field_long(const char *s, size_t n, const char *key, long *out) {
    const char *p = NULL;
    size_t l = 0;
    int rc = anco_field(s,n,key,&p,&l);
    if (rc != 1) return rc;
    char *end = NULL;
    errno = 0;
    long num = strtol(p,&end,10);
    if (errno || end != p+l || !l) return -1;
    *out = num;
    return 1;
}

static inline int anco_field_text(const char *s, size_t n, const char *key, char *dst, size_t cap) {
    const char *p = NULL;
    size_t l = 0;
    int rc = anco_field(s,n,key,&p,&l);
    if (rc != 1) return rc;
    if (l < 2 || *p != '"' || l-2 >= cap || memchr(p,'\\',l)) return -1;
    memcpy(dst,p+1,l-2);
    dst[l-2] = 0;
    return 1;
}

/* Google product certificates from the audited rootfs and microG release
 * certificate (MicrogUtils.REAL_SIGNATURE). Issuer labels are untrusted. */
static inline int anco_cert_identity(const char *pkg, char *digest) {
    size_t len = strlen(digest);
    if (len != 64 && len != 95) return 0;
    char norm[65];
    for (size_t i=0, j=0; i<64; ++i) {
        if (len == 95 && i && !(i%2) && digest[j++] != ':') return 0;
        unsigned char c = (unsigned char)digest[j++];
        if (!anco_is_hex_digit(c)) return 0;
        norm[i] = (char)(c >= 'A' && c <= 'F' ? c+32 : c);
    }
    norm[64] = 0;
    int core = !strcmp(pkg,"com.google.android.gms"), store = !strcmp(pkg,"com.android.vending");
    int microg = (core || store) && !strcmp(norm,"9bd06727e62796c0130eb6dab39b73157451582cbd138e86c468acc395d14165");
    int google = (core && !strcmp(norm,"5f2391277b1dbd489000467e4c2fa6af802430080457dce2f618992e9dfb5402")) ||
        (store && !strcmp(norm,"f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83")) ||
        (!strcmp(pkg,"com.google.android.gsf") && !strcmp(norm,"7ce83c1b71f3d572fed04c8d40c5cb10ff75e6d87d9df6fbd53f0468c2905053"));
    if (microg || google) memcpy(digest,norm,sizeof(norm));
    return microg ? 2 : google;
}

static inline void anco_read_cert_detailed(const char *raw, size_t len, const char *pkg,
                                           char *digest, size_t cap,
                                           int *has_cert_field_out, int *cert_valid_out) {
    const char *keys[] = {"signSha256","signer_sha256","signer_cert_sha256","sign_sha256"};
    digest[0] = 0;
    if (has_cert_field_out) *has_cert_field_out = 0;
    if (cert_valid_out) *cert_valid_out = 0;
    if (cap < 65 || !anco_is_valid_json_object_bounded(raw,len)) return;
    int any_field = 0;
    for (size_t i=0; i<sizeof(keys)/sizeof(keys[0]); ++i) {
        const char *vp = NULL;
        size_t vl = 0;
        int frc = anco_field(raw,len,keys[i],&vp,&vl);
        if (frc == 0) continue;
        any_field = 1;
        if (has_cert_field_out) *has_cert_field_out = 1;
        if (frc < 0) {
            digest[0] = 0;
            if (cert_valid_out) *cert_valid_out = 0;
            return;
        }
        char value[96] = "";
        int rc = anco_field_text(raw,len,keys[i],value,sizeof(value));
        if (rc != 1 || !value[0] || !anco_cert_identity(pkg,value) || (digest[0] && strcmp(digest,value))) {
            digest[0] = 0;
            if (cert_valid_out) *cert_valid_out = 0;
            return;
        }
        memcpy(digest,value,65);
    }
    if (cert_valid_out) *cert_valid_out = (any_field && digest[0] != 0) ? 1 : 0;
}

static inline void anco_read_cert(const char *raw, size_t len, const char *pkg,
                                  char *digest, size_t cap) {
    anco_read_cert_detailed(raw, len, pkg, digest, cap, NULL, NULL);
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_ANCO_PLANB_VALIDATE_H */
