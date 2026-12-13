/* SPDX-License-Identifier: Apache-2.0
 * pkg_direct_core.c - On-Demand Smart Direct Package Inspector, 4096B .so
 * Store-Aligner, v3.2 Sovereign Signer & Multi-Runtime (.hap/.hsp/.app/.apk)
 * Dispatcher (Zero Resident Background Daemon, Zero abort/fchmod/emutls).
 */
#define _GNU_SOURCE
#include "pkg_direct_core.h"

#include "hap-signer/cms_pkcs7.h"
#include "hap-signer/codesign_block.h"
#include "hap-signer/profile_gen.h"
#include "hap-signer/sha256_p256.h"
#include "hap-signer/zip_inflate_hap.h"

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef DIJUN_PKG_DIRECT_WITH_ANCO_V3
extern int dijun_anco_v2_run(int argc, char **argv);
static pthread_mutex_t g_anco_v3_mtx = PTHREAD_MUTEX_INITIALIZER;
#endif

#define PKG_MAX_ARCHIVE_BYTES     (768UL * 1024UL * 1024UL)
#define PKG_MAX_STREAM_APK_BYTES  (4095ULL * 1024ULL * 1024ULL)
#define PKG_MAX_SINGLE_ENTRY      (256UL * 1024UL * 1024UL)
#define PKG_MAX_ZIP_ENTRIES       4096U
#define PKG_MAX_APK_CD_BYTES      (32U * 1024U * 1024U)
#define PKG_STREAM_CHUNK_BYTES    65536U

static uint32_t g_pkg_tmp_seq = 0U;

static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t crc32_ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

static void set_err(char *buf, size_t cap, const char *msg) {
    if (buf && cap > 0U) {
        snprintf(buf, cap, "%s", msg ? msg : "error");
    }
}

static int mkdir_p_mode(const char *dir_path, mode_t mode) {
    char tmp[384];
    size_t len = strlen(dir_path);
    if (len == 0U || len >= sizeof(tmp)) return -1;
    memcpy(tmp, dir_path, len + 1U);
    for (size_t i = 1U; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int pread_exact_u64(int fd, void *buf, size_t len, uint64_t off) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0U;
    while (got < len) {
        ssize_t r = pread(fd, p + got, len - got, (off_t)(off + (uint64_t)got));
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int stream_copy_file_64k(const char *src_path, const char *dst_path) {
    int sfd = open(src_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) return -1;
    struct stat sst;
    if (fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode)) {
        close(sfd);
        return -2;
    }

    char tmp_p[448];
    uint32_t seq = __atomic_fetch_add(&g_pkg_tmp_seq, 1U, __ATOMIC_RELAXED);
    int tn = snprintf(tmp_p, sizeof(tmp_p), "%s.tmp.%ld.%u", dst_path, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_p)) {
        close(sfd);
        return -3;
    }
    int dfd = open(tmp_p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (dfd < 0) {
        close(sfd);
        return -4;
    }

    uint8_t *chunk = (uint8_t *)malloc(PKG_STREAM_CHUNK_BYTES);
    if (!chunk) {
        close(dfd);
        (void)unlink(tmp_p);
        close(sfd);
        return -5;
    }

    int rc = 0;
    for (;;) {
        ssize_t r = read(sfd, chunk, PKG_STREAM_CHUNK_BYTES);
        if (r < 0) {
            if (errno == EINTR) continue;
            rc = -6;
            break;
        }
        if (r == 0) break;
        size_t off = 0U;
        while (off < (size_t)r) {
            ssize_t w = write(dfd, chunk + off, (size_t)r - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                rc = -7;
                break;
            }
            if (w == 0) { rc = -7; break; }
            off += (size_t)w;
        }
        if (rc != 0) break;
    }
    free(chunk);
    close(sfd);
    if (rc == 0) (void)fsync(dfd);
    close(dfd);
    if (rc != 0) {
        (void)unlink(tmp_p);
        return rc;
    }
    if (rename(tmp_p, dst_path) != 0) {
        (void)unlink(tmp_p);
        return -8;
    }
    return 0;
}

static int read_file_alloc(const char *path, uint8_t **out_buf, size_t *out_len) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 22 ||
        (size_t)st.st_size > PKG_MAX_ARCHIVE_BYTES) {
        close(fd);
        return -2;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) {
        close(fd);
        return -3;
    }
    size_t got = 0U;
    while (got < sz) {
        ssize_t r = read(fd, buf + got, sz - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            free(buf);
            close(fd);
            return -4;
        }
        got += (size_t)r;
    }
    close(fd);
    *out_buf = buf;
    *out_len = sz;
    return 0;
}

static int write_file_atomic_bytes(const char *path, const uint8_t *data, size_t len) {
    char tmp_p[448];
    uint32_t seq = __atomic_fetch_add(&g_pkg_tmp_seq, 1U, __ATOMIC_RELAXED);
    int tn = snprintf(tmp_p, sizeof(tmp_p), "%s.tmp.%ld.%u", path, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_p)) return -1;
    int fd = open(tmp_p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            close(fd);
            (void)unlink(tmp_p);
            return -2;
        }
        off += (size_t)w;
    }
    (void)fsync(fd);
    close(fd);
    if (rename(tmp_p, path) != 0) {
        (void)unlink(tmp_p);
        return -3;
    }
    return 0;
}

static int is_safe_zip_entry_name(const char *name, size_t nlen) {
    if (!name || nlen == 0U || nlen >= 240U) return 0;
    if (name[0] == '/' || name[0] == '\\') return 0;
    for (size_t i = 0U; i < nlen; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c < 0x20U || c == '\\') return 0;
        if (name[i] == '.' && i + 1U < nlen && name[i + 1U] == '.') {
            if ((i == 0U || name[i - 1U] == '/') &&
                (i + 2U == nlen || name[i + 2U] == '/')) {
                return 0; /* Reject ZipSlip '..' segment */
            }
        }
    }
    return 1;
}

static int has_suffix_icase(const char *s, const char *sfx) {
    size_t sl = strlen(s), xl = strlen(sfx);
    if (sl < xl) return 0;
    for (size_t i = 0U; i < xl; ++i) {
        if (tolower((unsigned char)s[sl - xl + i]) != tolower((unsigned char)sfx[i])) {
            return 0;
        }
    }
    return 1;
}

static void extract_json_str_field(const char *json, size_t jlen, const char *key,
                                   char *out, size_t out_cap) {
    if (!out || out_cap == 0U) return;
    out[0] = '\0';
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    size_t plen = strlen(pat);
    for (size_t i = 0U; i + plen < jlen; ++i) {
        if (memcmp(json + i, pat, plen) == 0) {
            size_t k = i + plen;
            while (k < jlen && (json[k] == ' ' || json[k] == '\t' || json[k] == '\n' || json[k] == '\r')) ++k;
            if (k >= jlen || json[k] != ':') continue;
            ++k;
            while (k < jlen && (json[k] == ' ' || json[k] == '\t' || json[k] == '\n' || json[k] == '\r')) ++k;
            if (k >= jlen || json[k] != '"') continue;
            ++k;
            size_t w = 0U;
            while (k < jlen && json[k] != '"' && w + 1U < out_cap) {
                out[w++] = json[k++];
            }
            out[w] = '\0';
            if (w > 0U) return;
        }
    }
}

/* Scan binary or text AndroidManifest.xml (UTF-8 or UTF-16LE string pool) for Java package identifier */
static void extract_apk_package_name(const uint8_t *axml, size_t alen,
                                     char *out, size_t out_cap) {
    snprintf(out, out_cap, "com.android.sideload.app");
    if (!axml || alen < 8U) return;

    /* 1. Try UTF-8 text / raw string pool scan for "package=" or reverse-DNS com.xxx.yyy */
    const char *pkg_attr = "package=\"";
    for (size_t i = 0U; i + 12U < alen; ++i) {
        if (memcmp(axml + i, pkg_attr, 9U) == 0) {
            size_t k = i + 9U, w = 0U;
            while (k < alen && axml[k] != '"' && w + 1U < out_cap) {
                unsigned char ch = axml[k++];
                if (isalnum(ch) || ch == '.' || ch == '_') out[w++] = (char)ch;
                else break;
            }
            out[w] = '\0';
            if (w >= 5U && strchr(out, '.') != NULL) return;
        }
    }

    /* 2. Scan UTF-16LE or UTF-8 string pool for first valid reverse-domain package name (not android.*) */
    for (size_t step = 1U; step <= 2U; ++step) {
        for (size_t i = 0U; i + 10U * step < alen; ++i) {
            if (step == 2U && axml[i + 1U] != 0U) continue;
            char cand[192];
            size_t w = 0U, k = i;
            int dots = 0;
            while (k + (step - 1U) < alen && w + 1U < sizeof(cand)) {
                unsigned char lo = axml[k];
                if (step == 2U && axml[k + 1U] != 0U) break;
                if (isalnum(lo) || lo == '.' || lo == '_') {
                    if (lo == '.') dots++;
                    cand[w++] = (char)lo;
                    k += step;
                } else {
                    break;
                }
            }
            cand[w] = '\0';
            if (dots >= 2 && w >= 7U && cand[0] >= 'a' && cand[0] <= 'z' &&
                cand[w - 1U] != '.' &&
                strncmp(cand, "android.", 8) != 0 &&
                strstr(cand, "..") == NULL &&
                strstr(cand, ".permission.") == NULL &&
                strstr(cand, ".intent.") == NULL) {
                snprintf(out, out_cap, "%s", cand);
                return;
            }
        }
    }
}

typedef struct {
    char     name[240];
    uint16_t method;
    uint32_t comp_size;
    uint32_t uncomp_size;
    uint32_t lfh_off;
    uint32_t data_off;
} zip_cd_item_t;

static int parse_cd_items(const uint8_t *data, size_t len, const hap_layout_t *lay,
                          zip_cd_item_t **out_items, size_t *out_count,
                          char *err_buf, size_t err_cap) {
    size_t pos = lay->cd_off;
    size_t end = lay->cd_off + lay->cd_size;
    if (end > len) {
        set_err(err_buf, err_cap, "corrupt ZIP central directory bounds");
        return -1;
    }
    zip_cd_item_t *arr = (zip_cd_item_t *)calloc(PKG_MAX_ZIP_ENTRIES, sizeof(zip_cd_item_t));
    if (!arr) return -2;

    size_t cnt = 0U;
    while (pos + 46U <= end) {
        if (rd_le32(data + pos) != 0x02014B50U) {
            free(arr);
            set_err(err_buf, err_cap, "invalid central directory signature");
            return -3;
        }
        uint16_t method = rd_le16(data + pos + 10U);
        uint32_t csz = rd_le32(data + pos + 20U);
        uint32_t usz = rd_le32(data + pos + 24U);
        uint16_t fn_len = rd_le16(data + pos + 28U);
        uint16_t ex_len = rd_le16(data + pos + 30U);
        uint16_t cm_len = rd_le16(data + pos + 32U);
        uint32_t lfh_off = rd_le32(data + pos + 42U);

        uint64_t next_pos = (uint64_t)pos + 46ULL + (uint64_t)fn_len + (uint64_t)ex_len + (uint64_t)cm_len;
        if (next_pos > (uint64_t)end || cnt >= PKG_MAX_ZIP_ENTRIES) {
            free(arr);
            set_err(err_buf, err_cap, "ZIP central directory overflow");
            return -4;
        }
        const char *fn_ptr = (const char *)(data + pos + 46U);
        if (!is_safe_zip_entry_name(fn_ptr, fn_len)) {
            free(arr);
            set_err(err_buf, err_cap, "unsafe ZipSlip entry path rejected");
            return -5;
        }
        if ((uint64_t)lfh_off + 30ULL > (uint64_t)lay->sb_start || rd_le32(data + lfh_off) != 0x04034B50U) {
            free(arr);
            set_err(err_buf, err_cap, "invalid ZIP local file header");
            return -6;
        }
        uint16_t l_fn = rd_le16(data + lfh_off + 26U);
        uint16_t l_ex = rd_le16(data + lfh_off + 28U);
        uint64_t data_off = (uint64_t)lfh_off + 30ULL + (uint64_t)l_fn + (uint64_t)l_ex;
        if (data_off + (uint64_t)csz > (uint64_t)lay->sb_start || usz > PKG_MAX_SINGLE_ENTRY) {
            free(arr);
            set_err(err_buf, err_cap, "ZIP entry payload out of bounds");
            return -7;
        }

        memcpy(arr[cnt].name, fn_ptr, fn_len);
        arr[cnt].name[fn_len] = '\0';
        arr[cnt].method = method;
        arr[cnt].comp_size = csz;
        arr[cnt].uncomp_size = usz;
        arr[cnt].lfh_off = lfh_off;
        arr[cnt].data_off = (uint32_t)data_off;
        cnt++;
        pos = (size_t)next_pos;
    }
    *out_items = arr;
    *out_count = cnt;
    return 0;
}

/* Streaming pread() APK Signing Block v2/v3 detector (64-bit safe, <16 MiB cap). */
static uint32_t stream_detect_apk_sig_scheme(int fd, uint64_t cd_off) {
    if (cd_off < 32ULL) return 0U;
    uint8_t footer[24];
    if (pread_exact_u64(fd, footer, sizeof(footer), cd_off - 24ULL) != 0) return 0U;
    if (memcmp(footer + 8, "APK Sig Block 42", 16U) != 0) return 0U;

    uint64_t blk_sz = rd_le64(footer);
    if (blk_sz < 24ULL || blk_sz > 16ULL * 1024ULL * 1024ULL || blk_sz + 8ULL > cd_off) {
        return 0U;
    }
    uint64_t blk_start = cd_off - (blk_sz + 8ULL);
    size_t total = (size_t)(blk_sz + 8ULL);
    uint8_t *blk = (uint8_t *)malloc(total);
    if (!blk) return 0U;
    if (pread_exact_u64(fd, blk, total, blk_start) != 0 || rd_le64(blk) != blk_sz) {
        free(blk);
        return 0U;
    }

    uint32_t scheme = 0U;
    size_t pairs_end = total - 24U;
    size_t p = 8U;
    while (p + 12U <= pairs_end) {
        uint64_t plen = rd_le64(blk + p);
        if (plen < 4ULL || plen > (uint64_t)(pairs_end - (p + 8U))) break;
        uint32_t id = rd_le32(blk + p + 8U);
        if (id == 0xF05368C0U) {
            if (3U > scheme) scheme = 3U;
        } else if (id == 0x7109871AU) {
            if (2U > scheme) scheme = 2U;
        }
        p += 8U + (size_t)plen;
    }
    free(blk);
    return scheme;
}

/* Bounded streaming pread() ZIP pre-inspector for APKs up to 4 GiB (<16 MiB RAM).
 * Returns:
 *   1 if classified and fully populated as PKG_KIND_ANDROID_APK
 *   0 if valid non-APK ZIP (caller proceeds with HAP/HSP/APP inspection)
 *  <0 on corrupt / ZipSlip / unreadable archive */
static int stream_preinspect_apk(const char *pkg_path, pkg_direct_info_t *out_info,
                                 char *err_buf, size_t err_cap) {
    int fd = open(pkg_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        set_err(err_buf, err_cap, "cannot open package file");
        return -2;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 22 ||
        (uint64_t)st.st_size > PKG_MAX_STREAM_APK_BYTES) {
        close(fd);
        set_err(err_buf, err_cap, "package size invalid or exceeds 4 GiB limit");
        return -2;
    }
    uint64_t fsz = (uint64_t)st.st_size;
    out_info->archive_size_bytes = fsz;

    size_t tail_len = (fsz > 65557ULL) ? 65557U : (size_t)fsz;
    uint8_t *tail = (uint8_t *)malloc(tail_len);
    if (!tail) { close(fd); return -2; }
    if (pread_exact_u64(fd, tail, tail_len, fsz - (uint64_t)tail_len) != 0) {
        free(tail); close(fd);
        set_err(err_buf, err_cap, "failed reading ZIP tail");
        return -3;
    }

    size_t eocd_rel = SIZE_MAX;
    for (size_t pos = tail_len - 22U; ; --pos) {
        if (rd_le32(tail + pos) == 0x06054B50U) {
            uint16_t cmlen = rd_le16(tail + pos + 20U);
            if (pos + 22U + cmlen == tail_len) {
                eocd_rel = pos;
                break;
            }
        }
        if (pos == 0U) break;
    }
    if (eocd_rel == SIZE_MAX) {
        free(tail); close(fd);
        set_err(err_buf, err_cap, "not a valid ZIP/HAP/APP/APK archive");
        return -3;
    }

    uint32_t cd_size = rd_le32(tail + eocd_rel + 12U);
    uint32_t cd_off  = rd_le32(tail + eocd_rel + 16U);
    uint64_t eocd_abs = (fsz - (uint64_t)tail_len) + (uint64_t)eocd_rel;
    free(tail);

    if ((uint64_t)cd_off + (uint64_t)cd_size > eocd_abs || cd_size > PKG_MAX_APK_CD_BYTES) {
        close(fd);
        set_err(err_buf, err_cap, "corrupt ZIP central directory bounds");
        return -4;
    }

    uint8_t *cd = (uint8_t *)malloc(cd_size ? cd_size : 1U);
    if (!cd) { close(fd); return -4; }
    if (cd_size > 0U && pread_exact_u64(fd, cd, cd_size, (uint64_t)cd_off) != 0) {
        free(cd); close(fd);
        set_err(err_buf, err_cap, "failed reading ZIP central directory");
        return -4;
    }

    int has_module_json = 0, has_android_manifest = 0, has_dex = 0;
    uint32_t entry_cnt = 0U;
    uint16_t mf_method = 0U;
    uint32_t mf_csz = 0U, mf_usz = 0U, mf_lhoff = 0U;

    size_t pos = 0U;
    while (pos + 46U <= cd_size) {
        if (rd_le32(cd + pos) != 0x02014B50U) {
            free(cd); close(fd);
            set_err(err_buf, err_cap, "invalid central directory signature");
            return -4;
        }
        uint16_t method = rd_le16(cd + pos + 10U);
        uint32_t csz = rd_le32(cd + pos + 20U);
        uint32_t usz = rd_le32(cd + pos + 24U);
        uint16_t fn_len = rd_le16(cd + pos + 28U);
        uint16_t ex_len = rd_le16(cd + pos + 30U);
        uint16_t cm_len = rd_le16(cd + pos + 32U);
        uint32_t lfh_off = rd_le32(cd + pos + 42U);

        uint64_t next_pos = (uint64_t)pos + 46ULL + (uint64_t)fn_len + (uint64_t)ex_len + (uint64_t)cm_len;
        if (next_pos > (uint64_t)cd_size || entry_cnt >= 65535U) {
            free(cd); close(fd);
            set_err(err_buf, err_cap, "ZIP central directory overflow");
            return -4;
        }
        const char *fn_ptr = (const char *)(cd + pos + 46U);
        if (!is_safe_zip_entry_name(fn_ptr, fn_len)) {
            free(cd); close(fd);
            set_err(err_buf, err_cap, "unsafe ZipSlip entry path rejected");
            return -4;
        }
        if ((uint64_t)lfh_off + 30ULL > (uint64_t)cd_off) {
            free(cd); close(fd);
            set_err(err_buf, err_cap, "ZIP local header offset out of bounds");
            return -4;
        }

        if (fn_len == 11U && memcmp(fn_ptr, "module.json", 11U) == 0) has_module_json = 1;
        else if (fn_len == 11U && memcmp(fn_ptr, "config.json", 11U) == 0) has_module_json = 1;
        else if (fn_len == 19U && memcmp(fn_ptr, "AndroidManifest.xml", 19U) == 0) {
            has_android_manifest = 1;
            mf_method = method;
            mf_csz = csz;
            mf_usz = usz;
            mf_lhoff = lfh_off;
        } else if (fn_len == 11U && memcmp(fn_ptr, "classes.dex", 11U) == 0) {
            has_dex = 1;
        }

        entry_cnt++;
        pos = (size_t)next_pos;
    }
    free(cd);

    if (!has_module_json && has_android_manifest && (has_dex || has_suffix_icase(pkg_path, ".apk"))) {
        out_info->kind = PKG_KIND_ANDROID_APK;
        out_info->entry_count = entry_cnt;
        snprintf(out_info->module_type, sizeof(out_info->module_type), "apk");
        out_info->apk_sig_scheme = stream_detect_apk_sig_scheme(fd, (uint64_t)cd_off);

        snprintf(out_info->bundle_or_pkg, sizeof(out_info->bundle_or_pkg), "com.android.sideload.app");
        /* Bounded pread extraction of AndroidManifest.xml only (<= 4 MiB) */
        if (mf_usz > 0U && mf_usz <= 4U * 1024U * 1024U && mf_csz <= 4U * 1024U * 1024U) {
            uint8_t lhdr[30];
            if (pread_exact_u64(fd, lhdr, 30U, (uint64_t)mf_lhoff) == 0 &&
                rd_le32(lhdr) == 0x04034B50U) {
                uint16_t l_fn = rd_le16(lhdr + 26U);
                uint16_t l_ex = rd_le16(lhdr + 28U);
                uint64_t pay_off = (uint64_t)mf_lhoff + 30ULL + (uint64_t)l_fn + (uint64_t)l_ex;
                if (pay_off + (uint64_t)mf_csz <= (uint64_t)cd_off) {
                    uint8_t *comp = (uint8_t *)malloc(mf_csz ? mf_csz : 1U);
                    if (comp && (mf_csz == 0U || pread_exact_u64(fd, comp, mf_csz, pay_off) == 0)) {
                        if (mf_method == 0U && mf_csz == mf_usz) {
                            extract_apk_package_name(comp, mf_usz, out_info->bundle_or_pkg,
                                                     sizeof(out_info->bundle_or_pkg));
                        } else if (mf_method == 8U) {
                            uint8_t *infl = NULL;
                            size_t ilen = 0U;
                            if (rfc1951_inflate(comp, mf_csz, mf_usz, &infl, &ilen) == 0 && infl) {
                                extract_apk_package_name(infl, ilen, out_info->bundle_or_pkg,
                                                         sizeof(out_info->bundle_or_pkg));
                                free(infl);
                            }
                        }
                    }
                    free(comp);
                }
            }
        }
        close(fd);
        return 1;
    }

    close(fd);
    return 0;
}

int pkg_direct_inspect(const char *pkg_path, const char *cert_dir_opt,
                       pkg_direct_info_t *out_info,
                       char *err_buf, size_t err_cap) {
    if (!pkg_path || !out_info) return -1;
    memset(out_info, 0, sizeof(*out_info));

    /* Streaming 64-bit pre-inspection first: handles up to 4 GiB APKs with <16 MiB RAM! */
    int s_rc = stream_preinspect_apk(pkg_path, out_info, err_buf, err_cap);
    if (s_rc < 0) return s_rc;
    if (s_rc == 1) return 0;

    uint8_t *data = NULL;
    size_t len = 0U;
    if (read_file_alloc(pkg_path, &data, &len) != 0) {
        set_err(err_buf, err_cap, "cannot read package file");
        return -2;
    }

    hap_layout_t lay;
    if (hap_parse_layout(data, len, &lay) != 0) {
        free(data);
        set_err(err_buf, err_cap, "not a valid ZIP/HAP/APP/APK archive");
        return -3;
    }

    zip_cd_item_t *items = NULL;
    size_t item_cnt = 0U;
    if (parse_cd_items(data, len, &lay, &items, &item_cnt, err_buf, err_cap) != 0) {
        free(data);
        return -4;
    }
    out_info->entry_count = (uint32_t)item_cnt;

    int has_module_json = 0, has_pack_info = 0, has_android_manifest = 0, has_dex = 0;
    for (size_t i = 0U; i < item_cnt; ++i) {
        const char *nm = items[i].name;
        if (strcmp(nm, "module.json") == 0 || strcmp(nm, "config.json") == 0) {
            has_module_json = 1;
        } else if (strcmp(nm, "pack.info") == 0) {
            has_pack_info = 1;
        } else if (strcmp(nm, "AndroidManifest.xml") == 0) {
            has_android_manifest = 1;
        } else if (strcmp(nm, "classes.dex") == 0) {
            has_dex = 1;
        }
        if (has_suffix_icase(nm, ".so")) {
            out_info->so_count++;
            if (items[i].method != 0U || (items[i].data_off % 4096U) != 0U) {
                out_info->unaligned_or_compressed_so_count++;
            }
        } else if (strcmp(nm, "ets/modules.abc") == 0) {
            if (items[i].method != 0U || (items[i].data_off % 4096U) != 0U) {
                out_info->unaligned_or_compressed_so_count++;
            }
        }
        if (!has_module_json && has_suffix_icase(nm, ".hap")) {
            out_info->child_hap_count++;
        } else if (!has_module_json && has_suffix_icase(nm, ".hsp")) {
            out_info->child_hsp_count++;
        }
    }

    /* Case A: Multi-module .app archive */
    if (!has_module_json && (out_info->child_hap_count > 0U || out_info->child_hsp_count > 0U)) {
        out_info->kind = PKG_KIND_HMOS_MULTI_APP;
        snprintf(out_info->module_type, sizeof(out_info->module_type), "multi");
        if (has_pack_info) {
            uint8_t *pinfo = NULL;
            size_t plen = 0U;
            if (hap_extract_entry(data, &lay, "pack.info", 2U * 1024U * 1024U, &pinfo, &plen) == 0) {
                extract_json_str_field((const char *)pinfo, plen, "bundleName",
                                       out_info->bundle_or_pkg, sizeof(out_info->bundle_or_pkg));
                free(pinfo);
            }
        }
        if (!out_info->bundle_or_pkg[0]) {
            snprintf(out_info->bundle_or_pkg, sizeof(out_info->bundle_or_pkg), "com.ohos.app.bundle");
        }
        free(items);
        free(data);
        return 0;
    }

    /* Case B: Android .apk archive */
    if (has_android_manifest && (has_dex || has_suffix_icase(pkg_path, ".apk"))) {
        out_info->kind = PKG_KIND_ANDROID_APK;
        snprintf(out_info->module_type, sizeof(out_info->module_type), "apk");
        uint8_t *axml = NULL;
        size_t alen = 0U;
        if (hap_extract_entry(data, &lay, "AndroidManifest.xml", 4U * 1024U * 1024U, &axml, &alen) == 0) {
            extract_apk_package_name(axml, alen, out_info->bundle_or_pkg, sizeof(out_info->bundle_or_pkg));
            free(axml);
        } else {
            snprintf(out_info->bundle_or_pkg, sizeof(out_info->bundle_or_pkg), "com.android.sideload.app");
        }
        free(items);
        free(data);
        return 0;
    }

    /* Case C: Single .hap / .hsp module */
    if (has_module_json) {
        uint8_t *mjson = NULL;
        size_t mlen = 0U;
        if (hap_extract_entry(data, &lay, "module.json", 4U * 1024U * 1024U, &mjson, &mlen) == 0 ||
            hap_extract_entry(data, &lay, "config.json", 4U * 1024U * 1024U, &mjson, &mlen) == 0) {
            hap_module_meta_t meta;
            if (parse_module_json_meta((const char *)mjson, mlen, &meta) == 0) {
                snprintf(out_info->bundle_or_pkg, sizeof(out_info->bundle_or_pkg), "%s", meta.bundle_name);
            }
            extract_json_str_field((const char *)mjson, mlen, "type",
                                   out_info->module_type, sizeof(out_info->module_type));
            free(mjson);
        }
        int is_hsp = (strcmp(out_info->module_type, "shared") == 0 || has_suffix_icase(pkg_path, ".hsp"));

        /* Check if it already carries a valid v3.2 CodeSign + PKCS7 block */
        if (lay.has_sb) {
            const hap_subblock_desc_t *prof_sub = hap_find_subblock(&lay, HAP_SUBBLOCK_PROFILE);
            const hap_subblock_desc_t *sig_sub  = hap_find_subblock(&lay, HAP_SUBBLOCK_APP_SIG);
            const hap_subblock_desc_t *cs_sub   = hap_find_subblock(&lay, HAP_SUBBLOCK_CODESIGN);
            if (prof_sub && sig_sub && cs_sub) {
                const uint8_t *cs_der = data + lay.sb_start + cs_sub->offset;
                const uint8_t *app_der = data + lay.sb_start + sig_sub->offset;
                size_t cs_libs = 0U;
                uint8_t *ec = NULL;
                size_t ec_len = 0U;
                if (codesign_verify_block(data, &lay, cs_der, cs_sub->length, 1, NULL, &cs_libs) == 0 &&
                    cms_verify_signed_data(app_der, sig_sub->length, NULL, &ec, &ec_len) == 0) {
                    free(ec);
                    out_info->has_valid_codesign = 1U;
                    if (cert_dir_opt && cert_dir_opt[0]) {
                        char rca_p[384];
                        x509_cert_info_t rca = {0};
                        snprintf(rca_p, sizeof(rca_p), "%s/dijun_root_ca.cert.pem", cert_dir_opt);
                        if (x509_load_cert_pem(rca_p, &rca) == 0) {
                            uint8_t *ec2 = NULL;
                            size_t ec2_len = 0U;
                            if (cms_verify_signed_data(app_der, sig_sub->length, &rca, &ec2, &ec2_len) == 0) {
                                out_info->signed_by_dijun_ca = 1U;
                                free(ec2);
                            }
                            x509_cert_info_free(&rca);
                        }
                    }
                }
            }
        }

        if (!is_hsp && out_info->has_valid_codesign && !out_info->signed_by_dijun_ca &&
            out_info->unaligned_or_compressed_so_count == 0U) {
            out_info->kind = PKG_KIND_HMOS_COMMERCIAL_HAP;
        } else if (is_hsp) {
            out_info->kind = PKG_KIND_HMOS_SIDELOAD_HSP;
        } else {
            out_info->kind = PKG_KIND_HMOS_SIDELOAD_HAP;
        }
        free(items);
        free(data);
        return 0;
    }

    free(items);
    free(data);
    set_err(err_buf, err_cap, "unrecognized archive content (no module.json or AndroidManifest.xml)");
    return -5;
}

typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
} mem_sink_t;

static int sink_append(mem_sink_t *s, const void *src, size_t n) {
    if (n == 0U) return 0;
    if (s->len + n > s->cap) {
        size_t ncap = (s->cap == 0U) ? 65536U : (s->cap * 2U);
        while (ncap < s->len + n) ncap *= 2U;
        uint8_t *nb = (uint8_t *)realloc(s->buf, ncap);
        if (!nb) return -1;
        s->buf = nb;
        s->cap = ncap;
    }
    memcpy(s->buf + s->len, src, n);
    s->len += n;
    return 0;
}

int pkg_direct_repack_align_4k(const char *in_zip_path, const char *out_zip_path,
                               uint32_t *out_realigned_count,
                               char *err_buf, size_t err_cap) {
    uint8_t *data = NULL;
    size_t len = 0U;
    if (read_file_alloc(in_zip_path, &data, &len) != 0) {
        set_err(err_buf, err_cap, "cannot open input HAP/HSP for 4K alignment");
        return -1;
    }
    hap_layout_t lay;
    if (hap_parse_layout(data, len, &lay) != 0) {
        free(data);
        set_err(err_buf, err_cap, "invalid ZIP layout in repack");
        return -2;
    }
    zip_cd_item_t *items = NULL;
    size_t item_cnt = 0U;
    if (parse_cd_items(data, len, &lay, &items, &item_cnt, err_buf, err_cap) != 0) {
        free(data);
        return -3;
    }

    mem_sink_t body = {0};
    mem_sink_t cd = {0};
    uint32_t realigned = 0U;

    for (size_t i = 0U; i < item_cnt; ++i) {
        const char *nm = items[i].name;
        size_t fn_len = strlen(nm);
        int need_4k_store = (has_suffix_icase(nm, ".so") || strcmp(nm, "ets/modules.abc") == 0);
        int need_4b_store = (strcmp(nm, "resources.index") == 0);

        uint8_t *extracted = NULL;
        size_t extracted_len = 0U;
        const uint8_t *payload = NULL;
        size_t payload_len = 0U;
        uint16_t out_method = items[i].method;
        uint32_t out_crc = rd_le32(data + items[i].lfh_off + 14U);
        uint32_t out_usz = items[i].uncomp_size;

        if ((need_4k_store || need_4b_store) && items[i].method != 0U) {
            if (hap_extract_entry(data, &lay, nm, PKG_MAX_SINGLE_ENTRY, &extracted, &extracted_len) != 0) {
                free(body.buf); free(cd.buf); free(items); free(data);
                set_err(err_buf, err_cap, "failed to inflate compressed native lib/.abc");
                return -4;
            }
            payload = extracted;
            payload_len = extracted_len;
            out_method = 0U;
            out_usz = (uint32_t)extracted_len;
            out_crc = crc32_ieee(extracted, extracted_len);
            realigned++;
        } else {
            payload = data + items[i].data_off;
            payload_len = items[i].comp_size;
            if (out_method == 0U && out_crc == 0U && payload_len > 0U) {
                out_crc = crc32_ieee(payload, payload_len);
            }
        }

        uint32_t align = need_4k_store ? 4096U : (need_4b_store ? 4U : 1U);
        uint8_t extra_buf[4112];
        uint16_t ex_len = 0U;
        uint32_t lfh_off = (uint32_t)body.len;
        if (align > 1U) {
            size_t base_off = body.len + 30U + fn_len;
            size_t rem = base_off % align;
            if (rem != 0U) {
                size_t pad = align - rem;
                if (pad < 4U) pad += align;
                wr_le16(extra_buf + 0, 0xD190U);
                wr_le16(extra_buf + 2, (uint16_t)(pad - 4U));
                memset(extra_buf + 4, 0, pad - 4U);
                ex_len = (uint16_t)pad;
                if ((items[i].data_off % align) != 0U) realigned++;
            }
        }

        uint8_t lfh[30];
        memset(lfh, 0, sizeof(lfh));
        wr_le32(lfh + 0, 0x04034B50U);
        wr_le16(lfh + 4, 20U);
        wr_le16(lfh + 6, 0U); /* clear data-descriptor bit 3 */
        wr_le16(lfh + 8, out_method);
        wr_le16(lfh + 10, 0U);
        wr_le16(lfh + 12, 0x577CU); /* deterministic 2026-11-28 */
        wr_le32(lfh + 14, out_crc);
        wr_le32(lfh + 18, (uint32_t)payload_len);
        wr_le32(lfh + 22, out_usz);
        wr_le16(lfh + 26, (uint16_t)fn_len);
        wr_le16(lfh + 28, ex_len);

        if (sink_append(&body, lfh, 30U) != 0 ||
            sink_append(&body, nm, fn_len) != 0 ||
            sink_append(&body, extra_buf, ex_len) != 0 ||
            sink_append(&body, payload, payload_len) != 0) {
            free(extracted); free(body.buf); free(cd.buf); free(items); free(data);
            return -5;
        }
        free(extracted);

        uint8_t cdh[46];
        memset(cdh, 0, sizeof(cdh));
        wr_le32(cdh + 0, 0x02014B50U);
        wr_le16(cdh + 4, (3U << 8) | 20U);
        wr_le16(cdh + 6, 20U);
        wr_le16(cdh + 8, 0U);
        wr_le16(cdh + 10, out_method);
        wr_le16(cdh + 12, 0U);
        wr_le16(cdh + 14, 0x577CU);
        wr_le32(cdh + 16, out_crc);
        wr_le32(cdh + 20, (uint32_t)payload_len);
        wr_le32(cdh + 24, out_usz);
        wr_le16(cdh + 28, (uint16_t)fn_len);
        wr_le16(cdh + 30, 0U);
        wr_le16(cdh + 32, 0U);
        wr_le32(cdh + 38, (uint32_t)0644 << 16);
        wr_le32(cdh + 42, lfh_off);

        if (sink_append(&cd, cdh, 46U) != 0 ||
            sink_append(&cd, nm, fn_len) != 0) {
            free(body.buf); free(cd.buf); free(items); free(data);
            return -6;
        }
    }

    /* Pad central directory offset to 4 bytes per HAP v3 requirement */
    while ((body.len % 4U) != 0U) {
        uint8_t z = 0U;
        (void)sink_append(&body, &z, 1U);
    }

    uint32_t cd_off = (uint32_t)body.len;
    uint32_t cd_sz  = (uint32_t)cd.len;
    uint8_t eocd[22];
    memset(eocd, 0, sizeof(eocd));
    wr_le32(eocd + 0, 0x06054B50U);
    wr_le16(eocd + 8, (uint16_t)item_cnt);
    wr_le16(eocd + 10, (uint16_t)item_cnt);
    wr_le32(eocd + 12, cd_sz);
    wr_le32(eocd + 16, cd_off);

    if (sink_append(&body, cd.buf, cd.len) != 0 ||
        sink_append(&body, eocd, sizeof(eocd)) != 0) {
        free(body.buf); free(cd.buf); free(items); free(data);
        return -7;
    }

    int wrc = write_file_atomic_bytes(out_zip_path, body.buf, body.len);
    free(body.buf);
    free(cd.buf);
    free(items);
    free(data);
    if (wrc != 0) {
        set_err(err_buf, err_cap, "failed writing aligned ZIP");
        return -8;
    }
    if (out_realigned_count) *out_realigned_count = realigned;
    return 0;
}

static void resolve_signing_time(const char *override_utc, char out[14]) {
    if (override_utc && strlen(override_utc) == 13U && override_utc[12] == 'Z') {
        memcpy(out, override_utc, 14U);
        return;
    }
    time_t now = time(NULL);
    if (now < 1735689600L) {
        snprintf(out, 14U, "261128000000Z");
        return;
    }
    struct tm tmb;
    struct tm *p = gmtime_r(&now, &tmb);
    if (!p) {
        snprintf(out, 14U, "261128000000Z");
        return;
    }
    snprintf(out, 14U, "%02d%02d%02d%02d%02d%02dZ",
             p->tm_year % 100, p->tm_mon + 1, p->tm_mday,
             p->tm_hour, p->tm_min, p->tm_sec);
}

int pkg_direct_sign_hmos_module(const char *aligned_in_path, const char *signed_out_path,
                                const char *cert_dir, const char *bundle_override,
                                const char *signing_time_utc,
                                char *err_buf, size_t err_cap) {
    uint8_t *data = NULL;
    size_t len = 0U;
    if (read_file_alloc(aligned_in_path, &data, &len) != 0) {
        set_err(err_buf, err_cap, "cannot read aligned module for signing");
        return -1;
    }
    hap_layout_t lay;
    if (hap_parse_layout(data, len, &lay) != 0) {
        free(data);
        set_err(err_buf, err_cap, "invalid HAP layout before signing");
        return -2;
    }

    uint8_t *mod_json = NULL;
    size_t mod_json_len = 0U;
    if (hap_extract_entry(data, &lay, "module.json", 4U * 1024U * 1024U, &mod_json, &mod_json_len) != 0 &&
        hap_extract_entry(data, &lay, "config.json", 4U * 1024U * 1024U, &mod_json, &mod_json_len) != 0) {
        free(data);
        set_err(err_buf, err_cap, "missing module.json/config.json");
        return -3;
    }

    hap_module_meta_t meta;
    memset(&meta, 0, sizeof(meta));
    if (parse_module_json_meta((const char *)mod_json, mod_json_len, &meta) != 0 &&
        (!bundle_override || !bundle_override[0])) {
        free(mod_json);
        free(data);
        set_err(err_buf, err_cap, "failed parsing bundleName from module.json");
        return -4;
    }
    if (bundle_override && bundle_override[0]) {
        snprintf(meta.bundle_name, sizeof(meta.bundle_name), "%s", bundle_override);
    }
    free(mod_json);

    char p_sub[384], p_app[384], p_akey[384], p_prof[384], p_pkey[384];
    snprintf(p_sub,  sizeof(p_sub),  "%s/dijun_sub_ca.cert.pem", cert_dir);
    snprintf(p_app,  sizeof(p_app),  "%s/dijun_app_signing.cert.pem", cert_dir);
    snprintf(p_akey, sizeof(p_akey), "%s/dijun_app_signing.key.pem", cert_dir);
    snprintf(p_prof, sizeof(p_prof), "%s/dijun_profile_signing.cert.pem", cert_dir);
    snprintf(p_pkey, sizeof(p_pkey), "%s/dijun_profile_signing.key.pem", cert_dir);

    x509_cert_info_t sub_cert = {0}, app_cert = {0}, prof_cert = {0};
    uint8_t app_priv[32], prof_priv[32];
    if (x509_load_cert_pem(p_sub, &sub_cert) != 0 ||
        x509_load_cert_pem(p_app, &app_cert) != 0 ||
        x509_load_cert_pem(p_prof, &prof_cert) != 0 ||
        ec_load_private_key_pem(p_akey, app_priv) != 0 ||
        ec_load_private_key_pem(p_pkey, prof_priv) != 0) {
        x509_cert_info_free(&sub_cert);
        x509_cert_info_free(&app_cert);
        x509_cert_info_free(&prof_cert);
        free(data);
        set_err(err_buf, err_cap, "failed loading sovereign signing certs/keys");
        return -5;
    }

    char sig_time[14];
    resolve_signing_time(signing_time_utc, sig_time);

    char *p7b_json = NULL;
    size_t p7b_json_len = 0U;
    if (generate_provision_profile_json_ex(&meta, p_app, &app_cert, "normal",
                                           "enterprise_normal", "release",
                                           &p7b_json, &p7b_json_len) != 0) {
        x509_cert_info_free(&sub_cert); x509_cert_info_free(&app_cert); x509_cert_info_free(&prof_cert);
        free(data);
        set_err(err_buf, err_cap, "failed generating provision profile");
        return -6;
    }

    uint8_t *p7b_der = NULL, *cs_der = NULL, *appsig_der = NULL;
    size_t p7b_len = 0U, cs_len = 0U, appsig_len = 0U, cs_libs = 0U;
    int rc = 0;

    if (cms_build_signed_data((const uint8_t *)p7b_json, p7b_json_len,
                              &prof_cert, &sub_cert, 1U, prof_priv, sig_time,
                              &p7b_der, &p7b_len) != 0) {
        rc = -7;
        goto cleanup;
    }
    if (codesign_build_block(data, &lay, (uint32_t)(lay.sb_start + 48U),
                             &app_cert, &sub_cert, app_priv, sig_time,
                             &cs_der, &cs_len, &cs_libs) != 0) {
        rc = -8;
        goto cleanup;
    }
    {
        uint8_t hap_digest[32], econtent[52];
        if (hap_compute_merkle_sha256_ex(data, &lay, cs_der, cs_len,
                                         p7b_der, p7b_len, hap_digest) != 0) {
            rc = -9;
            goto cleanup;
        }
        hap_encode_econtent_52(hap_digest, econtent);
        if (cms_build_signed_data(econtent, sizeof(econtent),
                                  &app_cert, &sub_cert, 1U, app_priv, sig_time,
                                  &appsig_der, &appsig_len) != 0) {
            rc = -10;
            goto cleanup;
        }
        if (hap_write_signed_ex(signed_out_path, data, &lay,
                                cs_der, cs_len, p7b_der, p7b_len,
                                appsig_der, appsig_len) != 0) {
            rc = -11;
            goto cleanup;
        }
    }

cleanup:
    free(p7b_json);
    free(p7b_der);
    free(cs_der);
    free(appsig_der);
    x509_cert_info_free(&sub_cert);
    x509_cert_info_free(&app_cert);
    x509_cert_info_free(&prof_cert);
    free(data);
    if (rc != 0) {
        set_err(err_buf, err_cap, "v3.2 sovereign signing failed");
    }
    return rc;
}

static int run_subproc_cmd_stdin(const pkg_direct_cfg_t *cfg, const char *const argv[],
                                 const char *stdin_path) {
    if (cfg && cfg->exec_hook) {
        return cfg->exec_hook(argv, cfg->exec_user);
    }
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int in_fd = (stdin_path && stdin_path[0])
                        ? open(stdin_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
                        : open("/dev/null", O_RDWR);
        if (in_fd >= 0) {
            (void)dup2(in_fd, STDIN_FILENO);
            if (in_fd > STDERR_FILENO) close(in_fd);
        } else if (stdin_path && stdin_path[0]) {
            _exit(126);
        }
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR) return -2;
    }
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -3;
}

static int read_text_file_alloc_nul(const char *path, size_t max_bytes,
                                    char **out_buf, size_t *out_len) {
    if (!path || !out_buf || !out_len || max_bytes == 0U) return -1;
    *out_buf = NULL;
    *out_len = 0U;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size > (uint64_t)max_bytes) {
        close(fd);
        return -2;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz + 1U);
    if (!buf) {
        close(fd);
        return -3;
    }
    size_t got = 0U;
    while (got < sz) {
        ssize_t r = read(fd, buf + got, sz - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            free(buf);
            close(fd);
            return -4;
        }
        got += (size_t)r;
    }
    close(fd);
    buf[sz] = '\0';
    if (memchr(buf, '\0', sz) != NULL) {
        free(buf);
        return -5;
    }
    *out_buf = buf;
    *out_len = sz;
    return 0;
}

static void cleanup_sa_stage_dir(const char *stage_dir) {
    if (!stage_dir || !stage_dir[0]) return;
    int dfd = open(stage_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd >= 0) {
        static const char *const kStageFiles[] = {
            "icon.png",
            "bundle_sync_record.json",
            "installed_record.json",
            "sync_anco_new_data.parcel.bin",
            "sync_anco_ability_info.parcel.bin",
            "bms_broker_register.sql",
            "bms_broker_db1.sql",
            "bundle_res_db2.sql",
            "install_and_sync_cmds.sh",
            "store_handoff_receipt.json",
        };
        for (size_t i = 0U; i < sizeof(kStageFiles) / sizeof(kStageFiles[0]); ++i) {
            (void)unlinkat(dfd, kStageFiles[i], 0);
        }
        close(dfd);
    }
    (void)rmdir(stage_dir);
}

static int apply_sql_file_via_libsqlite(const char *db_path, const char *sql_path) {
    if (!db_path || !db_path[0] || !sql_path || !sql_path[0]) return -1;
    char *sql_buf = NULL;
    size_t sql_len = 0U;
    if (read_text_file_alloc_nul(sql_path, 16U * 1024U * 1024U, &sql_buf, &sql_len) != 0 ||
        !sql_buf || sql_len == 0U) {
        free(sql_buf);
        return -2;
    }

    typedef struct sqlite3 pkg_sq_db_t;
    typedef int (*fn_open_v2_t)(const char *, pkg_sq_db_t **, int, const char *);
    typedef int (*fn_busy_t)(pkg_sq_db_t *, int);
    typedef int (*fn_exec_t)(pkg_sq_db_t *, const char *,
                             int (*)(void *, int, char **, char **), void *, char **);
    typedef void (*fn_free_t)(void *);
    typedef int (*fn_close_t)(pkg_sq_db_t *);

    void *dl = NULL;
#ifdef __OHOS__
    dl = dlopen("/system/lib64/platformsdk/libsqlite.z.so", RTLD_LAZY | RTLD_LOCAL);
#else
    static const char *const k_libs[] = {
        "/usr/lib/libsqlite3.so",
        "libsqlite3.so.0",
        "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0",
        "/system/lib64/platformsdk/libsqlite.z.so",
    };
    for (size_t i = 0U; i < sizeof(k_libs) / sizeof(k_libs[0]); ++i) {
        dl = dlopen(k_libs[i], RTLD_LAZY | RTLD_LOCAL);
        if (dl) break;
    }
#endif
    if (!dl) {
        free(sql_buf);
        return -3;
    }

    fn_open_v2_t f_open = NULL;
    fn_busy_t f_busy = NULL;
    fn_exec_t f_exec = NULL;
    fn_free_t f_free = NULL;
    fn_close_t f_close = NULL;

    /* Prefer OHOS 7.0 libsqlite.z.so sqlite3_export_symbols vtable, fallback to direct symbols */
    const uint8_t **exp_sym = (const uint8_t **)dlsym(dl, "sqlite3_export_symbols");
    if (exp_sym && *exp_sym) {
        const uint8_t *tbl = *exp_sym;
        memcpy(&f_busy,  tbl + 0x070, sizeof(f_busy));
        memcpy(&f_close, tbl + 0x080, sizeof(f_close));
        memcpy(&f_exec,  tbl + 0x1b8, sizeof(f_exec));
        memcpy(&f_free,  tbl + 0x1d0, sizeof(f_free));
        memcpy(&f_open,  tbl + 0x438, sizeof(f_open));
    } else {
        void *s_open  = dlsym(dl, "sqlite3_open_v2");
        void *s_busy  = dlsym(dl, "sqlite3_busy_timeout");
        void *s_exec  = dlsym(dl, "sqlite3_exec");
        void *s_free  = dlsym(dl, "sqlite3_free");
        void *s_close = dlsym(dl, "sqlite3_close");
        memcpy(&f_open,  &s_open,  sizeof(f_open));
        memcpy(&f_busy,  &s_busy,  sizeof(f_busy));
        memcpy(&f_exec,  &s_exec,  sizeof(f_exec));
        memcpy(&f_free,  &s_free,  sizeof(f_free));
        memcpy(&f_close, &s_close, sizeof(f_close));
    }

    if (!f_open || !f_exec || !f_close) {
        dlclose(dl);
        free(sql_buf);
        return -4;
    }

    pkg_sq_db_t *db = NULL;
    /* SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE = 0x00000006 */
    int rc = f_open(db_path, &db, 0x00000006, NULL);
    if (rc != 0 || !db) {
        if (db) (void)f_close(db);
        dlclose(dl);
        free(sql_buf);
        return -5;
    }
    if (f_busy) (void)f_busy(db, 3000);

    char *errmsg = NULL;
    rc = f_exec(db, (const char *)sql_buf, NULL, NULL, &errmsg);
    if (errmsg && f_free) f_free(errmsg);
    (void)f_close(db);
    dlclose(dl);
    free(sql_buf);
    return (rc == 0) ? 0 : -6;
}

static int exec_sa66816_sql(const pkg_direct_cfg_t *cfg, const char *sqlite3_bin,
                            const char *db_path, const char *sql_path) {
    /* Unit tests with exec_hook intercept via hook; production uses in-process libsqlite.z.so
     * (zero /system/bin/sqlite3 exec -> 100% SELinux Enforcing=1 neverallow clean!). */
    if (cfg && cfg->exec_hook) {
        const char *argv[] = { sqlite3_bin, db_path, NULL };
        return run_subproc_cmd_stdin(cfg, argv, sql_path);
    }
    return apply_sql_file_via_libsqlite(db_path, sql_path);
}

static int run_subproc_cmd(const pkg_direct_cfg_t *cfg, const char *const argv[]) {
    return run_subproc_cmd_stdin(cfg, argv, NULL);
}

static int read_small_text_file(const char *path, char *out, size_t cap) {
    if (!path || !out || cap < 2U) return -1;
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t got = 0U;
    while (got + 1U < cap) {
        ssize_t r = read(fd, out + got, cap - 1U - got);
        if (r > 0) got += (size_t)r;
        else if (r == 0) break;
        else if (errno == EINTR) continue;
        else { close(fd); return -1; }
    }
    close(fd);
    out[got] = '\0';
    return 0;
}

static int file_exists_nonempty(const char *path) {
    struct stat st;
    return (lstat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) ? 1 : 0;
}

static int is_safe_pkg_identifier(const char *pkg) {
    if (!pkg || !pkg[0] || strlen(pkg) > 180U || strstr(pkg, "..") != NULL) return 0;
    if (!isalpha((unsigned char)pkg[0])) return 0;
    int has_dot = 0;
    for (size_t i = 0U; pkg[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)pkg[i];
        if (c == '.') has_dot = 1;
        else if (!(isalnum(c) || c == '_')) return 0;
    }
    return has_dot;
}

int pkg_direct_install_file(const pkg_direct_cfg_t *cfg, const char *pkg_path,
                            pkg_direct_result_t *out_res,
                            char *err_buf, size_t err_cap) {
    if (!cfg || !pkg_path || !out_res) return -1;
    memset(out_res, 0, sizeof(*out_res));

    const char *cert_dir = (cfg->cert_dir && cfg->cert_dir[0])
                               ? cfg->cert_dir
                               : "/data/service/el1/public/dijun_hap_installd/certs";
    const char *work_root = (cfg->work_root && cfg->work_root[0])
                                ? cfg->work_root
                                : "/data/service/el1/public/dijun_pkg_stage";

    pkg_direct_info_t info;
    if (pkg_direct_inspect(pkg_path, cert_dir, &info, err_buf, err_cap) != 0) {
        return -2;
    }
    out_res->kind = info.kind;
    snprintf(out_res->bundle_or_pkg, sizeof(out_res->bundle_or_pkg), "%s", info.bundle_or_pkg);

    if (mkdir_p_mode(work_root, 0755) != 0) {
        set_err(err_buf, err_cap, "cannot create staging directory");
        return -3;
    }

    /* Route 1: Commercial signed .hap -> direct bm install without re-signing */
    if (info.kind == PKG_KIND_HMOS_COMMERCIAL_HAP) {
        const char *argv[] = { "/system/bin/bm", "install", "-r", "-p", pkg_path, "-u", "100", NULL };
        if (run_subproc_cmd(cfg, argv) != 0) {
            set_err(err_buf, err_cap, "bm install commercial HAP failed");
            return -10;
        }
        out_res->bm_invocations = 1U;
        snprintf(out_res->staged_output_path, sizeof(out_res->staged_output_path), "%s", pkg_path);
        return 0;
    }

    /* Route 2 & 3: Open-source / unsigned / unaligned .hap or .hsp */
    if (info.kind == PKG_KIND_HMOS_SIDELOAD_HAP || info.kind == PKG_KIND_HMOS_SIDELOAD_HSP) {
        const char *ext = (info.kind == PKG_KIND_HMOS_SIDELOAD_HSP) ? "hsp" : "hap";
        uint32_t seq = __atomic_fetch_add(&g_pkg_tmp_seq, 1U, __ATOMIC_RELAXED);
        char aligned_p[384], signed_p[384];
        snprintf(aligned_p, sizeof(aligned_p), "%s/aligned_%ld_%u.%s", work_root, (long)getpid(), seq, ext);
        snprintf(signed_p,  sizeof(signed_p),  "%s/signed_%ld_%u.%s", work_root, (long)getpid(), seq, ext);

        uint32_t realigned = 0U;
        if (pkg_direct_repack_align_4k(pkg_path, aligned_p, &realigned, err_buf, err_cap) != 0) {
            return -11;
        }
        if (pkg_direct_sign_hmos_module(aligned_p, signed_p, cert_dir, info.bundle_or_pkg,
                                        cfg->signing_time_utc, err_buf, err_cap) != 0) {
            (void)unlink(aligned_p);
            return -12;
        }
        (void)unlink(aligned_p);
        out_res->realigned_entries = realigned;
        out_res->signed_modules = 1U;
        snprintf(out_res->staged_output_path, sizeof(out_res->staged_output_path), "%s", signed_p);

        if (info.kind == PKG_KIND_HMOS_SIDELOAD_HSP) {
            const char *argv[] = { "/system/bin/bm", "install", "-r", "-s", signed_p, "-u", "100", NULL };
            if (run_subproc_cmd(cfg, argv) != 0) {
                set_err(err_buf, err_cap, "bm install -s HSP failed");
                return -13;
            }
        } else {
            const char *argv[] = { "/system/bin/bm", "install", "-r", "-p", signed_p, "-u", "100", NULL };
            if (run_subproc_cmd(cfg, argv) != 0) {
                set_err(err_buf, err_cap, "bm install signed HAP failed");
                return -14;
            }
        }
        out_res->bm_invocations = 1U;
        return 0;
    }

    /* Route 4: Multi-module .app archive (.hsp shared modules + .hap entry/feature modules) */
    if (info.kind == PKG_KIND_HMOS_MULTI_APP) {
        uint8_t *adata = NULL;
        size_t alen = 0U;
        if (read_file_alloc(pkg_path, &adata, &alen) != 0) return -20;
        hap_layout_t lay;
        if (hap_parse_layout(adata, alen, &lay) != 0) { free(adata); return -21; }
        zip_cd_item_t *items = NULL;
        size_t item_cnt = 0U;
        if (parse_cd_items(adata, alen, &lay, &items, &item_cnt, err_buf, err_cap) != 0) {
            free(adata);
            return -22;
        }

        uint32_t app_seq = __atomic_fetch_add(&g_pkg_tmp_seq, 1U, __ATOMIC_RELAXED);
        char bundle_dir[384], hsp_dir[384];
        snprintf(bundle_dir, sizeof(bundle_dir), "%s/app_haps_%ld_%u", work_root, (long)getpid(), app_seq);
        snprintf(hsp_dir, sizeof(hsp_dir), "%s/app_hsps_%ld_%u", work_root, (long)getpid(), app_seq);
        (void)mkdir_p_mode(bundle_dir, 0755);
        (void)mkdir_p_mode(hsp_dir, 0755);

        uint32_t mod_idx = 0U;
        for (size_t i = 0U; i < item_cnt; ++i) {
            int is_hap = has_suffix_icase(items[i].name, ".hap");
            int is_hsp = has_suffix_icase(items[i].name, ".hsp");
            if (!is_hap && !is_hsp) continue;

            uint8_t *child_buf = NULL;
            size_t child_len = 0U;
            if (hap_extract_entry(adata, &lay, items[i].name, PKG_MAX_SINGLE_ENTRY, &child_buf, &child_len) != 0) {
                free(items); free(adata);
                set_err(err_buf, err_cap, "failed extracting child module from .app");
                return -23;
            }

            char raw_p[416], aln_p[416], sig_p[416];
            const char *ext = is_hsp ? "hsp" : "hap";
            snprintf(raw_p, sizeof(raw_p), "%s/raw_%u.%s", work_root, mod_idx, ext);
            snprintf(aln_p, sizeof(aln_p), "%s/aln_%u.%s", work_root, mod_idx, ext);
            snprintf(sig_p, sizeof(sig_p), "%s/mod_%u.%s", is_hsp ? hsp_dir : bundle_dir, mod_idx, ext);
            (void)write_file_atomic_bytes(raw_p, child_buf, child_len);
            free(child_buf);

            uint32_t realn = 0U;
            int r1 = pkg_direct_repack_align_4k(raw_p, aln_p, &realn, err_buf, err_cap);
            (void)unlink(raw_p);
            if (r1 != 0) { free(items); free(adata); return -24; }

            int r2 = pkg_direct_sign_hmos_module(aln_p, sig_p, cert_dir, info.bundle_or_pkg,
                                                 cfg->signing_time_utc, err_buf, err_cap);
            (void)unlink(aln_p);
            if (r2 != 0) { free(items); free(adata); return -25; }

            out_res->realigned_entries += realn;
            out_res->signed_modules++;
            if (is_hsp) {
                const char *hsp_argv[] = { "/system/bin/bm", "install", "-r", "-s", sig_p, "-u", "100", NULL };
                if (run_subproc_cmd(cfg, hsp_argv) != 0) {
                    free(items); free(adata);
                    set_err(err_buf, err_cap, "bm install -s child HSP failed");
                    return -26;
                }
                out_res->bm_invocations++;
            }
            mod_idx++;
        }
        free(items);
        free(adata);

        if (info.child_hap_count > 0U) {
            const char *hap_argv[] = { "/system/bin/bm", "install", "-r", "-p", bundle_dir, "-u", "100", NULL };
            if (run_subproc_cmd(cfg, hap_argv) != 0) {
                set_err(err_buf, err_cap, "bm install multi-HAP directory failed");
                return -27;
            }
            out_res->bm_invocations++;
        }
        snprintf(out_res->staged_output_path, sizeof(out_res->staged_output_path), "%s", bundle_dir);
        return 0;
    }

    /* Route 5 (MOD11-W6 Streaming 4 GiB Refactor):
     *   1. Stream-parse APK (<16 MiB RAM, APK v2/v3 sig + AXML + ARSC + HB-3 ABI + real SA 66816 Parcels/SQL)
     *      via dijun_anco_apk_install_v3_core.c (ZERO whole-file read_file_alloc!)
     *   2. Acquire container lease: dijun_anco_lease_ctl acquire --owner apk_install
     *   3. Stream-copy APK (64 KiB buffer) -> dijun-anco-ctl exec -- pm install -r <cont_apk>
     *   4. Real SA 66816 DB + Parcel + installed_record + CEM sync (replaces dead anco_sync_66816 dir)
     *   5. Guaranteed cleanup: unlink staged APK + dijun_anco_lease_ctl release --owner apk_install
     */
    if (info.kind == PKG_KIND_ANDROID_APK) {
        const char *lease_bin = (cfg->lease_ctl_bin && cfg->lease_ctl_bin[0])
                                    ? cfg->lease_ctl_bin
                                    : "/vendor/bin/dijun_anco_lease_ctl";
        const char *anco_ctl  = (cfg->anco_ctl_bin && cfg->anco_ctl_bin[0])
                                    ? cfg->anco_ctl_bin
                                    : "/vendor/bin/dijun-anco-ctl";
        const char *host_stage_dir = (cfg->anco_stage_host_dir && cfg->anco_stage_host_dir[0])
                                         ? cfg->anco_stage_host_dir
                                         : "/data/virt_service/anco_data/local/tmp";
        const char *broker_db = (cfg->sa66816_broker_db && cfg->sa66816_broker_db[0])
                                    ? cfg->sa66816_broker_db
                                    : "/data/service/el1/public/bundle_framework_broker/bundle_framework_broker.db";
        const char *res_db    = (cfg->sa66816_res_db && cfg->sa66816_res_db[0])
                                    ? cfg->sa66816_res_db
                                    : "/data/service/el1/public/bms/bundle_resources/bundleResource.db";
        const char *res_slave = (cfg->sa66816_res_slave_db && cfg->sa66816_res_slave_db[0])
                                    ? cfg->sa66816_res_slave_db
                                    : "/data/service/el1/public/bms/bundle_resources/bundleResource_slave.db";
        const char *reg_dir   = (cfg->installed_reg_dir && cfg->installed_reg_dir[0])
                                    ? cfg->installed_reg_dir
                                    : "/data/virt_service/installed";
        const char *sqlite3_b = (cfg->sqlite3_bin && cfg->sqlite3_bin[0])
                                    ? cfg->sqlite3_bin
                                    : "/system/bin/sqlite3";
        const char *cem_b     = (cfg->cem_bin && cfg->cem_bin[0])
                                    ? cfg->cem_bin
                                    : "/system/bin/cem";

        out_res->apk_sig_scheme = info.apk_sig_scheme;

        char sa_stage_dir[384];
        uint32_t seq = __atomic_fetch_add(&g_pkg_tmp_seq, 1U, __ATOMIC_RELAXED);
        snprintf(sa_stage_dir, sizeof(sa_stage_dir), "%s/apk_v3_%ld_%u",
                 work_root, (long)getpid(), seq);
        if (mkdir_p_mode(sa_stage_dir, 0755) != 0) {
            set_err(err_buf, err_cap, "cannot create streaming APK v3 staging dir");
            return -30;
        }

        /* Step 1: Streaming 4 GiB APK v3 engine (AXML + ARSC + APK v2/v3 sig + SA 66816 Parcels & SQL) */
        int v3_rc = -1;
#ifdef DIJUN_PKG_DIRECT_WITH_ANCO_V3
        {
            char *v3_argv[] = {
                (char *)"dijun-anco-apk-install",
                (char *)"--apk", (char *)pkg_path,
                (char *)"--stage-dir", sa_stage_dir,
                NULL
            };
            pthread_mutex_lock(&g_anco_v3_mtx);
            v3_rc = dijun_anco_v2_run(5, v3_argv);
            pthread_mutex_unlock(&g_anco_v3_mtx);
        }
#else
        {
            const char *v3_argv[] = {
                "/vendor/bin/dijun-anco-apk-install",
                "--apk", pkg_path,
                "--stage-dir", sa_stage_dir,
                NULL
            };
            v3_rc = run_subproc_cmd(cfg, v3_argv);
        }
#endif
        if (v3_rc != 0) {
            if (v3_rc == 3) {
                set_err(err_buf, err_cap, "pure 32-bit native APK rejected (HB-3 arm64-v8a required)");
            } else {
                set_err(err_buf, err_cap, "streaming 4 GiB APK v3 parse/validation failed");
            }
            cleanup_sa_stage_dir(sa_stage_dir);
            return -30;
        }

        /* Read authoritative package name, SHA-256 and sig_scheme from v3 output */
        char rec_src[448], rec_txt[4096];
        snprintf(rec_src, sizeof(rec_src), "%s/installed_record.json", sa_stage_dir);
        if (read_small_text_file(rec_src, rec_txt, sizeof(rec_txt)) == 0) {
            char v3_pkg[192] = "";
            extract_json_str_field(rec_txt, strlen(rec_txt), "package", v3_pkg, sizeof(v3_pkg));
            if (v3_pkg[0] && is_safe_pkg_identifier(v3_pkg)) {
                snprintf(out_res->bundle_or_pkg, sizeof(out_res->bundle_or_pkg), "%s", v3_pkg);
            }
            extract_json_str_field(rec_txt, strlen(rec_txt), "apk_sha256",
                                   out_res->apk_sha256, sizeof(out_res->apk_sha256));
            if (!out_res->apk_sha256[0]) {
                extract_json_str_field(rec_txt, strlen(rec_txt), "apkSha256",
                                       out_res->apk_sha256, sizeof(out_res->apk_sha256));
            }
        }
        if (!is_safe_pkg_identifier(out_res->bundle_or_pkg)) {
            set_err(err_buf, err_cap, "APK package identifier failed safety validation");
            cleanup_sa_stage_dir(sa_stage_dir);
            return -30;
        }

        char p17_path[448], p18_path[448], sql1_path[448], sql2_path[448];
        snprintf(p17_path, sizeof(p17_path), "%s/sync_anco_new_data.parcel.bin", sa_stage_dir);
        snprintf(p18_path, sizeof(p18_path), "%s/sync_anco_ability_info.parcel.bin", sa_stage_dir);
        snprintf(sql1_path, sizeof(sql1_path), "%s/bms_broker_db1.sql", sa_stage_dir);
        snprintf(sql2_path, sizeof(sql2_path), "%s/bundle_res_db2.sql", sa_stage_dir);
        if (file_exists_nonempty(p17_path) && file_exists_nonempty(p18_path)) {
            out_res->sa66816_parcel_ready = 1U;
        }

        if (cfg->require_apk_v2v3_sig && out_res->apk_sig_scheme < 2U) {
            set_err(err_buf, err_cap, "APK missing required v2/v3 signing block");
            cleanup_sa_stage_dir(sa_stage_dir);
            return -34;
        }

        /* Step 2: Acquire zero-resident AnCo container lease */
        const char *acq_argv[] = { lease_bin, "acquire", "--owner", "apk_install", NULL };
        if (run_subproc_cmd(cfg, acq_argv) != 0) {
            set_err(err_buf, err_cap, "failed to acquire AnCo container lease (apk_install)");
            cleanup_sa_stage_dir(sa_stage_dir);
            return -31;
        }
        out_res->lease_acquired = 1U;

        int r5_rc = 0;
        char staged_apk_host[448] = "";
        char staged_apk_cont[256] = "";

        /* Step 3: Unfreeze AnCo cgroup if frozen (zero symlink traversal) */
        const char *frz_p = (cfg->anco_freezer_path && cfg->anco_freezer_path[0])
                                ? cfg->anco_freezer_path
                                : "/sys/fs/cgroup/unified/anco_hmos/cgroup.freeze";
        int ffd = open(frz_p, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
        if (ffd >= 0) {
            struct stat fst;
            char fbuf[8] = {0};
            if (fstat(ffd, &fst) == 0 && S_ISREG(fst.st_mode) &&
                read(ffd, fbuf, sizeof(fbuf) - 1U) > 0 && fbuf[0] == '1') {
                (void)lseek(ffd, 0, SEEK_SET);
                if (write(ffd, "0\n", 2U) == 2) {
                    out_res->anco_unfrozen = 1U;
                }
            }
            close(ffd);
        }

        /* Step 4: Fixed 64 KiB streaming copy into container staging (ZERO whole-file malloc!) */
        if (mkdir_p_mode(host_stage_dir, 0755) != 0) {
            set_err(err_buf, err_cap, "cannot create AnCo APK staging directory");
            r5_rc = -32;
            goto route5_cleanup;
        }
        snprintf(staged_apk_host, sizeof(staged_apk_host), "%s/dijun_direct_%ld_%u.apk",
                 host_stage_dir, (long)getpid(), seq);
        snprintf(staged_apk_cont, sizeof(staged_apk_cont), "/data/local/tmp/dijun_direct_%ld_%u.apk",
                 (long)getpid(), seq);
        if (stream_copy_file_64k(pkg_path, staged_apk_host) != 0) {
            set_err(err_buf, err_cap, "streaming 64 KiB copy of APK to container staging failed");
            r5_rc = -32;
            goto route5_cleanup;
        }
        snprintf(out_res->staged_output_path, sizeof(out_res->staged_output_path), "%s", staged_apk_host);

        /* Step 5: Real container install via dijun-anco-ctl exec -- pm install -r */
        const char *pm_argv[] = {
            anco_ctl, "exec", "--", "pm", "install", "-r", staged_apk_cont, NULL
        };
        if (run_subproc_cmd(cfg, pm_argv) != 0) {
            set_err(err_buf, err_cap, "dijun-anco-ctl exec pm install failed");
            r5_rc = -33;
            goto route5_cleanup;
        }
        out_res->pm_invocations = 1U;

        /* Step 6: Real SA 66816 sync (broker DB + bundleResource DB + installed record + CEM) */
        if (!out_res->sa66816_parcel_ready ||
            !file_exists_nonempty(sql1_path) || !file_exists_nonempty(sql2_path)) {
            set_err(err_buf, err_cap, "missing SA 66816 parcel/SQL payloads from v3 engine");
            r5_rc = -35;
            goto route5_cleanup;
        }

        if (exec_sa66816_sql(cfg, sqlite3_b, broker_db, sql1_path) != 0 ||
            exec_sa66816_sql(cfg, sqlite3_b, res_db, sql2_path) != 0) {
            set_err(err_buf, err_cap, "SA 66816 broker DB sync failed");
            r5_rc = -36;
            goto route5_cleanup;
        }
        if (file_exists_nonempty(res_slave)) {
            (void)exec_sa66816_sql(cfg, sqlite3_b, res_slave, sql2_path);
        }

        if (mkdir_p_mode(reg_dir, 0755) == 0) {
            char reg_dst[448];
            snprintf(reg_dst, sizeof(reg_dst), "%s/%s.json", reg_dir, out_res->bundle_or_pkg);
            if (stream_copy_file_64k(rec_src, reg_dst) == 0) {
                snprintf(out_res->sa66816_record_path, sizeof(out_res->sa66816_record_path), "%s", reg_dst);
            }
        }
        const char *cem_argv[] = {
            cem_b, "publish", "-e", "usual.event.PACKAGE_ADDED", "-b", out_res->bundle_or_pkg, NULL
        };
        (void)run_subproc_cmd(cfg, cem_argv);
        out_res->sa66816_synced = 1U;

route5_cleanup:
        if (staged_apk_host[0]) {
            (void)unlink(staged_apk_host);
        }
        cleanup_sa_stage_dir(sa_stage_dir);
        {
            const char *rel_argv[] = { lease_bin, "release", "--owner", "apk_install", NULL };
            if (run_subproc_cmd(cfg, rel_argv) == 0) {
                out_res->lease_released = 1U;
            }
        }
        return r5_rc;
    }

    set_err(err_buf, err_cap, "unsupported package kind");
    return -40;
}
