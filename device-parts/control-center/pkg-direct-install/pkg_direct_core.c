/* SPDX-License-Identifier: Apache-2.0
 * pkg_direct_core.c - On-Demand Smart Direct Package Inspector, 4096B .so
 * Store-Aligner, v3.2 Sovereign Signer & Multi-Runtime (.hap/.hsp/.app/.apk)
 * Streaming 4 GiB Dispatcher (Zero Resident Background Daemon, Zero abort/fchmod/emutls).
 */
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#define _GNU_SOURCE
#include "pkg_direct_core.h"
#include "anco_opt1_pkg_ctl.h"
#include "../app/native/anco_planb_validate.h"

#include "hap-signer/cms_pkcs7.h"
#include "hap-signer/codesign_block.h"
#include "hap-signer/profile_gen.h"
#include "hap-signer/sha256_p256.h"
#include "hap-signer/zip_inflate_hap.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

_Static_assert(sizeof(off_t) == 8, "64-bit off_t required for 4 GiB streaming");

#ifdef DIJUN_PKG_DIRECT_WITH_ANCO_V3
extern int dijun_anco_v2_run(int argc, char **argv);
static pthread_mutex_t g_anco_v3_mtx = PTHREAD_MUTEX_INITIALIZER;
#endif

#define PKG_MAX_STREAM_APK_BYTES  HAP_MAX_ARCHIVE_BYTES
#define PKG_MAX_ARCHIVE_BYTES     PKG_MAX_STREAM_APK_BYTES
_Static_assert(PKG_MAX_STREAM_APK_BYTES == PKG_DIRECT_MAX_APK_BYTES &&
               PKG_DIRECT_MAX_APK_BYTES == 4293918720ULL,
               "P1-20: PKG_MAX_STREAM_APK_BYTES must match unified 4095 MiB (4,293,918,720 B)");
#define PKG_MAX_SINGLE_ENTRY      HAP_MAX_SINGLE_ENTRY
#define PKG_MAX_APP_CHILD_BYTES   HAP_MAX_SINGLE_ENTRY
#define PKG_MAX_ZIP_ENTRIES       65535U
#define PKG_MAX_APP_CHILDREN      PKG_DIRECT_MAX_APP_CHILDREN
#define PKG_MAX_APK_CD_BYTES      HAP_MAX_CD_BYTES
#define PKG_MAX_JSON_META_BYTES   HAP_MAX_JSON_META_BYTES
#define PKG_MAX_SIGN_BLOCK_BYTES  HAP_MAX_SIGN_BLOCK_BYTES
#define PKG_STREAM_CHUNK_BYTES    HAP_STREAM_CHUNK_BYTES
#define PKG_MAX_ENTRY_NAME_LEN    511U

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

static const uint32_t k_crc32_tab[256] = {
    0x00000000U, 0x77073096U, 0xEE0E612CU, 0x990951BAU, 0x076DC419U, 0x706AF48FU, 0xE963A535U, 0x9E6495A3U,
    0x0EDB8832U, 0x79DCB8A4U, 0xE0D5E91EU, 0x97D2D988U, 0x09B64C2BU, 0x7EB17CBDU, 0xE7B82D07U, 0x90BF1D91U,
    0x1DB71064U, 0x6AB020F2U, 0xF3B97148U, 0x84BE41DEU, 0x1ADAD47DU, 0x6DDDE4EBU, 0xF4D4B551U, 0x83D385C7U,
    0x136C9856U, 0x646BA8C0U, 0xFD62F97AU, 0x8A65C9ECU, 0x14015C4FU, 0x63066CD9U, 0xFA0F3D63U, 0x8D080DF5U,
    0x3B6E20C8U, 0x4C69105EU, 0xD56041E4U, 0xA2677172U, 0x3C03E4D1U, 0x4B04D447U, 0xD20D85FDU, 0xA50AB56BU,
    0x35B5A8FAU, 0x42B2986CU, 0xDBBBC9D6U, 0xACBCF940U, 0x32D86CE3U, 0x45DF5C75U, 0xDCD60DCFU, 0xABD13D59U,
    0x26D930ACU, 0x51DE003AU, 0xC8D75180U, 0xBFD06116U, 0x21B4F4B5U, 0x56B3C423U, 0xCFBA9599U, 0xB8BDA50FU,
    0x2802B89EU, 0x5F058808U, 0xC60CD9B2U, 0xB10BE924U, 0x2F6F7C87U, 0x58684C11U, 0xC1611DABU, 0xB6662D3DU,
    0x76DC4190U, 0x01DB7106U, 0x98D220BCU, 0xEFD5102AU, 0x71B18589U, 0x06B6B51FU, 0x9FBFE4A5U, 0xE8B8D433U,
    0x7807C9A2U, 0x0F00F934U, 0x9609A88EU, 0xE10E9818U, 0x7F6A0DBBU, 0x086D3D2DU, 0x91646C97U, 0xE6635C01U,
    0x6B6B51F4U, 0x1C6C6162U, 0x856530D8U, 0xF262004EU, 0x6C0695EDU, 0x1B01A57BU, 0x8208F4C1U, 0xF50FC457U,
    0x65B0D9C6U, 0x12B7E950U, 0x8BBEB8EAU, 0xFCB9887CU, 0x62DD1DDFU, 0x15DA2D49U, 0x8CD37CF3U, 0xFBD44C65U,
    0x4DB26158U, 0x3AB551CEU, 0xA3BC0074U, 0xD4BB30E2U, 0x4ADFA541U, 0x3DD895D7U, 0xA4D1C46DU, 0xD3D6F4FBU,
    0x4369E96AU, 0x346ED9FCU, 0xAD678846U, 0xDA60B8D0U, 0x44042D73U, 0x33031DE5U, 0xAA0A4C5FU, 0xDD0D7CC9U,
    0x5005713CU, 0x270241AAU, 0xBE0B1010U, 0xC90C2086U, 0x5768B525U, 0x206F85B3U, 0xB966D409U, 0xCE61E49FU,
    0x5EDEF90EU, 0x29D9C998U, 0xB0D09822U, 0xC7D7A8B4U, 0x59B33D17U, 0x2EB40D81U, 0xB7BD5C3BU, 0xC0BA6CADU,
    0xEDB88320U, 0x9ABFB3B6U, 0x03B6E20CU, 0x74B1D29AU, 0xEAD54739U, 0x9DD277AFU, 0x04DB2615U, 0x73DC1683U,
    0xE3630B12U, 0x94643B84U, 0x0D6D6A3EU, 0x7A6A5AA8U, 0xE40ECF0BU, 0x9309FF9DU, 0x0A00AE27U, 0x7D079EB1U,
    0xF00F9344U, 0x8708A3D2U, 0x1E01F268U, 0x6906C2FEU, 0xF762575DU, 0x806567CBU, 0x196C3671U, 0x6E6B06E7U,
    0xFED41B76U, 0x89D32BE0U, 0x10DA7A5AU, 0x67DD4ACCU, 0xF9B9DF6FU, 0x8EBEEFF9U, 0x17B7BE43U, 0x60B08ED5U,
    0xD6D6A3E8U, 0xA1D1937EU, 0x38D8C2C4U, 0x4FDFF252U, 0xD1BB67F1U, 0xA6BC5767U, 0x3FB506DDU, 0x48B2364BU,
    0xD80D2BDAU, 0xAF0A1B4CU, 0x36034AF6U, 0x41047A60U, 0xDF60EFC3U, 0xA867DF55U, 0x316E8EEFU, 0x4669BE79U,
    0xCB61B38CU, 0xBC66831AU, 0x256FD2A0U, 0x5268E236U, 0xCC0C7795U, 0xBB0B4703U, 0x220216B9U, 0x5505262FU,
    0xC5BA3BBEU, 0xB2BD0B28U, 0x2BB45A92U, 0x5CB36A04U, 0xC2D7FFA7U, 0xB5D0CF31U, 0x2CD99E8BU, 0x5BDEAE1DU,
    0x9B64C2B0U, 0xEC63F226U, 0x756AA39CU, 0x026D930AU, 0x9C0906A9U, 0xEB0E363FU, 0x72076785U, 0x05005713U,
    0x95BF4A82U, 0xE2B87A14U, 0x7BB12BAEU, 0x0CB61B38U, 0x92D28E9BU, 0xE5D5BE0DU, 0x7CDCEFB7U, 0x0BDBDF21U,
    0x86D3D2D4U, 0xF1D4E242U, 0x68DDB3F8U, 0x1FDA836EU, 0x81BE16CDU, 0xF6B9265BU, 0x6FB077E1U, 0x18B74777U,
    0x88085AE6U, 0xFF0F6A70U, 0x66063BCAU, 0x11010B5CU, 0x8F659EFFU, 0xF862AE69U, 0x616BFFD3U, 0x166CCF45U,
    0xA00AE278U, 0xD70DD2EEU, 0x4E048354U, 0x3903B3C2U, 0xA7672661U, 0xD06016F7U, 0x4969474DU, 0x3E6E77DBU,
    0xAED16A4AU, 0xD9D65ADCU, 0x40DF0B66U, 0x37D83BF0U, 0xA9BCAE53U, 0xDEBB9EC5U, 0x47B2CF7FU, 0x30B5FFE9U,
    0xBDBDF21CU, 0xCABAC28AU, 0x53B39330U, 0x24B4A3A6U, 0xBAD03605U, 0xCDD70693U, 0x54DE5729U, 0x23D967BFU,
    0xB3667A2EU, 0xC4614AB8U, 0x5D681B02U, 0x2A6F2B94U, 0xB40BBE37U, 0xC30C8EA1U, 0x5A05DF1BU, 0x2D02EF8DU
};

static uint32_t crc32_ieee_update(uint32_t crc, const uint8_t *data, size_t len) {
    for (size_t i = 0U; i < len; ++i) {
        crc = (crc >> 8) ^ k_crc32_tab[(crc ^ data[i]) & 0xFFU];
    }
    return crc;
}

static void set_err(char *buf, size_t cap, const char *msg) {
    if (buf && cap > 0U) {
        snprintf(buf, cap, "%s", msg ? msg : "error");
    }
}

static int mkdir_p_mode(const char *dir_path, mode_t mode) {
    char tmp[640];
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
        uint64_t cur = off + (uint64_t)got;
        if (cur > (uint64_t)INT64_MAX) return -1;
        ssize_t r = pread(fd, p + got, len - got, (off_t)cur);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int pwrite_exact_u64(int fd, const void *buf, size_t len, uint64_t off) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t put = 0U;
    while (put < len) {
        uint64_t cur = off + (uint64_t)put;
        if (cur > (uint64_t)INT64_MAX) return -1;
        ssize_t w = pwrite(fd, p + put, len - put, (off_t)cur);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        put += (size_t)w;
    }
    return 0;
}

static int write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static uint64_t pkg_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static int open_regular_pkg_fd(const char *path, uint64_t *size_out) {
    if (!path || !path[0] || !size_out) return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 22 ||
        (uint64_t)st.st_size > PKG_MAX_ARCHIVE_BYTES) {
        close(fd);
        return -2;
    }
    *size_out = (uint64_t)st.st_size;
    return fd;
}

static int stream_copy_fd_to_file_64k_bounded(int sfd, const char *dst_path, uint64_t max_bytes) {
    if (sfd < 0 || !dst_path || !dst_path[0]) return -1;
    struct stat sst;
    if (fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode)) {
        return -2;
    }
    if (max_bytes == 0ULL || sst.st_size < 0 || (uint64_t)sst.st_size > max_bytes) {
        return -EFBIG;
    }

    char tmp_p[640];
    uint32_t seq = __atomic_fetch_add(&g_pkg_tmp_seq, 1U, __ATOMIC_RELAXED);
    int tn = snprintf(tmp_p, sizeof(tmp_p), "%s.tmp.%ld.%u", dst_path, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_p)) {
        return -3;
    }
    int dfd = open(tmp_p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (dfd < 0) {
        return -4;
    }

    uint8_t *chunk = (uint8_t *)malloc(PKG_STREAM_CHUNK_BYTES);
    if (!chunk) {
        close(dfd);
        (void)unlink(tmp_p);
        return -5;
    }

    uint64_t total_written = 0ULL;
    int rc = 0;
    for (;;) {
        ssize_t r = read(sfd, chunk, PKG_STREAM_CHUNK_BYTES);
        if (r < 0) {
            if (errno == EINTR) continue;
            rc = -6;
            break;
        }
        if (r == 0) break;
        if ((uint64_t)r > max_bytes - total_written) {
            rc = -EFBIG;
            break;
        }
        if (write_all_fd(dfd, chunk, (size_t)r) != 0) {
            rc = -7;
            break;
        }
        total_written += (uint64_t)r;
    }
    free(chunk);
    if (rc == 0 && fsync(dfd) != 0) rc = -7;
    if (close(dfd) != 0 && rc == 0) rc = -7;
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

int pkg_direct_stream_copy_fd_bounded(int sfd, const char *dst_path, uint64_t max_bytes) {
    return stream_copy_fd_to_file_64k_bounded(sfd, dst_path, max_bytes);
}

static int stream_copy_fd_to_file_64k(int sfd, const char *dst_path) {
    return stream_copy_fd_to_file_64k_bounded(sfd, dst_path, PKG_MAX_ARCHIVE_BYTES);
}

static int stream_copy_file_64k(const char *src_path, const char *dst_path) {
    int sfd = open(src_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (sfd < 0) return -1;
    int rc = stream_copy_fd_to_file_64k(sfd, dst_path);
    close(sfd);
    return rc;
}

static int is_safe_zip_entry_name(const char *name, size_t nlen) {
    if (!name || nlen == 0U || nlen > PKG_MAX_ENTRY_NAME_LEN) return 0;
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

static int streq_icase(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0') ? 1 : 0;
}

static int has_suffix_icase_n(const char *s, size_t sl, const char *sfx) {
    size_t xl = strlen(sfx);
    if (sl < xl) return 0;
    for (size_t i = 0U; i < xl; ++i) {
        if (tolower((unsigned char)s[sl - xl + i]) != tolower((unsigned char)sfx[i])) {
            return 0;
        }
    }
    return 1;
}

static int has_suffix_icase(const char *s, const char *sfx) {
    return has_suffix_icase_n(s, strlen(s), sfx);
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
    uint32_t name_off;
    uint16_t name_len;
    uint16_t method;
    uint32_t comp_size;
    uint32_t uncomp_size;
    uint32_t crc32;
    uint32_t lfh_crc32;
    uint32_t lfh_off;
    uint64_t data_off;
} zip_cd_item_t;

typedef struct {
    zip_cd_item_t *items;
    size_t         count;
    char          *names;
    size_t         names_len;
    size_t         names_cap;
} zip_cd_list_t;

static const char *cd_item_name(const zip_cd_list_t *list, size_t idx) {
    return list->names + list->items[idx].name_off;
}

static void free_cd_list(zip_cd_list_t *list) {
    if (!list) return;
    free(list->items);
    free(list->names);
    memset(list, 0, sizeof(*list));
}

static int parse_cd_items_reader(const hap_reader_t *r, const hap_layout_t *lay,
                                 zip_cd_list_t *out_list,
                                 char *err_buf, size_t err_cap) {
    memset(out_list, 0, sizeof(*out_list));
    if (!r || !r->read_at || !lay || lay->cd_size > HAP_MAX_CD_BYTES ||
        lay->cd_off > r->size || lay->cd_size > r->size - lay->cd_off) {
        set_err(err_buf, err_cap, "corrupt ZIP central directory bounds");
        return -1;
    }

    size_t cd_sz = (size_t)lay->cd_size;
    uint8_t *cd_buf = (uint8_t *)malloc(cd_sz ? cd_sz : 1U);
    if (!cd_buf) return -2;
    if (cd_sz > 0U && r->read_at(r->ctx, cd_buf, cd_sz, lay->cd_off) != 0) {
        free(cd_buf);
        set_err(err_buf, err_cap, "failed reading ZIP central directory");
        return -2;
    }

    /* Pass 1: count & validate CD framing up to PKG_MAX_ZIP_ENTRIES */
    size_t entry_cnt = 0U;
    size_t total_names_bytes = 0U;
    size_t pos = 0U;
    while (pos + 46U <= cd_sz) {
        if (rd_le32(cd_buf + pos) != 0x02014B50U) {
            free(cd_buf);
            set_err(err_buf, err_cap, "invalid central directory signature");
            return -3;
        }
        uint16_t fn_len = rd_le16(cd_buf + pos + 28U);
        uint16_t ex_len = rd_le16(cd_buf + pos + 30U);
        uint16_t cm_len = rd_le16(cd_buf + pos + 32U);
        uint64_t next_pos = (uint64_t)pos + 46ULL + (uint64_t)fn_len + (uint64_t)ex_len + (uint64_t)cm_len;
        if (next_pos > (uint64_t)cd_sz || entry_cnt >= PKG_MAX_ZIP_ENTRIES) {
            free(cd_buf);
            set_err(err_buf, err_cap, "ZIP central directory overflow");
            return -4;
        }
        total_names_bytes += (size_t)fn_len + 1U;
        entry_cnt++;
        pos = (size_t)next_pos;
    }
    if (pos != cd_sz) {
        free(cd_buf);
        set_err(err_buf, err_cap, "ZIP central directory truncated");
        return -4;
    }

    zip_cd_item_t *arr = (zip_cd_item_t *)calloc(entry_cnt ? entry_cnt : 1U, sizeof(zip_cd_item_t));
    char *names = (char *)malloc(total_names_bytes ? total_names_bytes : 1U);
    size_t ht_cap = 256U;
    while (ht_cap < entry_cnt * 2U) ht_cap *= 2U;
    uint32_t *ht = (uint32_t *)calloc(ht_cap, sizeof(uint32_t));
    if (!arr || !names || !ht) {
        free(ht);
        free(names);
        free(arr);
        free(cd_buf);
        return -2;
    }
    size_t ht_mask = ht_cap - 1U;

    size_t cnt = 0U;
    size_t n_off = 0U;
    pos = 0U;
    while (pos + 46U <= cd_sz) {
        const uint8_t *cd = cd_buf + pos;
        uint16_t method  = rd_le16(cd + 10U);
        uint32_t cd_crc  = rd_le32(cd + 16U);
        uint32_t csz     = rd_le32(cd + 20U);
        uint32_t usz     = rd_le32(cd + 24U);
        uint16_t fn_len  = rd_le16(cd + 28U);
        uint16_t ex_len  = rd_le16(cd + 30U);
        uint16_t cm_len  = rd_le16(cd + 32U);
        uint32_t lfh_off = rd_le32(cd + 42U);
        size_t next_pos  = pos + 46U + (size_t)fn_len + (size_t)ex_len + (size_t)cm_len;

        const char *fn_ptr = (const char *)(cd + 46U);
        if (!is_safe_zip_entry_name(fn_ptr, fn_len)) {
            free(ht); free(names); free(arr); free(cd_buf);
            set_err(err_buf, err_cap, "unsafe ZipSlip entry path rejected");
            return -5;
        }
        uint8_t lfh[30];
        if ((uint64_t)lfh_off + 30ULL > lay->sb_start ||
            r->read_at(r->ctx, lfh, sizeof(lfh), (uint64_t)lfh_off) != 0 ||
            rd_le32(lfh) != 0x04034B50U) {
            free(ht); free(names); free(arr); free(cd_buf);
            set_err(err_buf, err_cap, "invalid ZIP local file header");
            return -6;
        }
        uint16_t l_fn = rd_le16(lfh + 26U);
        uint16_t l_ex = rd_le16(lfh + 28U);
        uint64_t data_off = (uint64_t)lfh_off + 30ULL + (uint64_t)l_fn + (uint64_t)l_ex;
        if (data_off > lay->sb_start ||
            (uint64_t)csz > lay->sb_start - data_off ||
            (uint64_t)usz > PKG_MAX_SINGLE_ENTRY ||
            (method == 0U && csz != usz)) {
            free(ht); free(names); free(arr); free(cd_buf);
            set_err(err_buf, err_cap, "ZIP entry payload out of bounds");
            return -7;
        }

        uint32_t h = 2166136261U;
        for (size_t k = 0U; k < fn_len; ++k) {
            h ^= (uint8_t)fn_ptr[k];
            h *= 16777619U;
        }
        size_t slot = (size_t)h & ht_mask;
        while (ht[slot] != 0U) {
            size_t prev = (size_t)(ht[slot] - 1U);
            if (arr[prev].name_len == fn_len &&
                memcmp(names + arr[prev].name_off, fn_ptr, fn_len) == 0) {
                free(ht); free(names); free(arr); free(cd_buf);
                set_err(err_buf, err_cap, "duplicate ZIP entry name rejected");
                return -8;
            }
            slot = (slot + 1U) & ht_mask;
        }
        ht[slot] = (uint32_t)(cnt + 1U);

        arr[cnt].name_off = (uint32_t)n_off;
        arr[cnt].name_len = fn_len;
        memcpy(names + n_off, fn_ptr, fn_len);
        names[n_off + fn_len] = '\0';
        n_off += (size_t)fn_len + 1U;

        arr[cnt].method = method;
        arr[cnt].comp_size = csz;
        arr[cnt].uncomp_size = usz;
        arr[cnt].crc32 = cd_crc;
        arr[cnt].lfh_crc32 = rd_le32(lfh + 14U);
        arr[cnt].lfh_off = lfh_off;
        arr[cnt].data_off = data_off;
        cnt++;
        pos = next_pos;
    }

    free(ht);
    free(cd_buf);
    out_list->items = arr;
    out_list->count = cnt;
    out_list->names = names;
    out_list->names_len = n_off;
    out_list->names_cap = total_names_bytes;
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
static int stream_preinspect_apk_fd(int fd, uint64_t fsz, const char *display_hint,
                                    pkg_direct_info_t *out_info,
                                    char *err_buf, size_t err_cap) {
    if (fd < 0 || !out_info || fsz < 22ULL || fsz > PKG_MAX_STREAM_APK_BYTES) {
        set_err(err_buf, err_cap, "package size invalid or exceeds 4095 MiB (4,293,918,720 B) limit");
        return -2;
    }
    out_info->archive_size_bytes = fsz;

    size_t tail_len = (fsz > 65557ULL) ? 65557U : (size_t)fsz;
    uint8_t *tail = (uint8_t *)malloc(tail_len);
    if (!tail) return -2;
    if (pread_exact_u64(fd, tail, tail_len, fsz - (uint64_t)tail_len) != 0) {
        free(tail);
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
        free(tail);
        set_err(err_buf, err_cap, "not a valid ZIP/HAP/APP/APK archive");
        return -3;
    }

    uint32_t cd_size = rd_le32(tail + eocd_rel + 12U);
    uint32_t cd_off  = rd_le32(tail + eocd_rel + 16U);
    uint64_t eocd_abs = (fsz - (uint64_t)tail_len) + (uint64_t)eocd_rel;
    free(tail);

    if ((uint64_t)cd_off + (uint64_t)cd_size > eocd_abs || cd_size > PKG_MAX_APK_CD_BYTES) {
        set_err(err_buf, err_cap, "corrupt ZIP central directory bounds");
        return -4;
    }

    uint8_t *cd = (uint8_t *)malloc(cd_size ? cd_size : 1U);
    if (!cd) return -4;
    if (cd_size > 0U && pread_exact_u64(fd, cd, cd_size, (uint64_t)cd_off) != 0) {
        free(cd);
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
            free(cd);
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
        if (next_pos > (uint64_t)cd_size || entry_cnt >= PKG_MAX_ZIP_ENTRIES) {
            free(cd);
            set_err(err_buf, err_cap, "ZIP central directory overflow");
            return -4;
        }
        const char *fn_ptr = (const char *)(cd + pos + 46U);
        if (!is_safe_zip_entry_name(fn_ptr, fn_len)) {
            free(cd);
            set_err(err_buf, err_cap, "unsafe ZipSlip entry path rejected");
            return -4;
        }
        if ((uint64_t)lfh_off + 30ULL > (uint64_t)cd_off) {
            free(cd);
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

    if (!has_module_json && has_android_manifest &&
        (has_dex || (display_hint && has_suffix_icase(display_hint, ".apk")))) {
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
        return 1;
    }

    return 0;
}

static int verify_profile_subblock_basic(const uint8_t *buf, size_t len, hap_profile_meta_t *out_pmeta) {
    if (!out_pmeta) return -1;
    memset(out_pmeta, 0, sizeof(*out_pmeta));
    if (!buf || len < 32U || len > PKG_MAX_JSON_META_BYTES) return -1;
    const char *jptr = NULL;
    size_t jlen = 0U;
    uint8_t *alloc_json = NULL;
    /* Commercial AppGallery plaintext release HAPs store raw JSON in 0x20000002 */
    if (buf[0] == '{') {
        jptr = (const char *)buf;
        jlen = len;
    } else if (buf[0] == 0x30U) {
        /* System/self-signed HAPs & HSPs wrap profile JSON in CMS SignedData (DER SEQUENCE) */
        int crypto_ok = 0;
        if (cms_verify_commercial_signed_data(buf, len, &crypto_ok, &alloc_json, &jlen) != 0) {
            return -1;
        }
        jptr = (const char *)alloc_json;
    } else {
        return -1;
    }

    int prc = parse_provision_profile_json_meta(jptr, jlen, out_pmeta);
    free(alloc_json);
    return prc;
}

static void secure_zero_bytes(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0U) *p++ = 0U;
}

static int is_regular_nonempty_file(const char *path) {
    struct stat st;
    return (path && path[0] && lstat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) ? 1 : 0;
}

static uint32_t count_missing_signing_certs(const char *cert_dir,
                                            const char **first_missing_out) {
    static const char *const kRequiredFiles[5] = {
        "dijun_sub_ca.cert.pem",
        "dijun_app_signing.cert.pem",
        "dijun_app_signing.key.pem",
        "dijun_profile_signing.cert.pem",
        "dijun_profile_signing.key.pem",
    };
    const char *eff_dir = (cert_dir && cert_dir[0])
                              ? cert_dir
                              : "/data/service/el1/public/dijun_hap_installd/certs";
    uint32_t missing = 0U;
    const char *first_missing = NULL;
    for (size_t i = 0U; i < 5U; ++i) {
        char p[512];
        int n = snprintf(p, sizeof(p), "%s/%s", eff_dir, kRequiredFiles[i]);
        if (n <= 0 || (size_t)n >= sizeof(p) || !is_regular_nonempty_file(p)) {
            if (!first_missing) first_missing = kRequiredFiles[i];
            missing++;
        }
    }
    if (first_missing_out) *first_missing_out = first_missing;
    return missing;
}

static int check_sovereign_signing_certs(const char *cert_dir, char *err_buf, size_t err_cap) {
    const char *eff_dir = (cert_dir && cert_dir[0])
                              ? cert_dir
                              : "/data/service/el1/public/dijun_hap_installd/certs";
    const char *first_missing = NULL;
    uint32_t missing = count_missing_signing_certs(eff_dir, &first_missing);
    if (missing > 0U) {
        if (err_buf && err_cap > 0U) {
            snprintf(err_buf, err_cap,
                     "CERT_MISSING(missing=%u/5 dir=%s first=%s): unsigned pkg needs local certs; "
                     "plaintext commercial pkg installs directly without certs, or sign unsigned pkg "
                     "on host / deploy user certs (never bundle private keys in /vendor)",
                     missing, eff_dir, first_missing ? first_missing : "unknown");
        }
        return -5;
    }
    return 0;
}

static int is_safe_device_profile_str(const char *s) {
    if (!s || !s[0]) return 0;
    size_t n = strlen(s);
    if (n > 63U) return 0;
    for (size_t i = 0U; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) return 0;
    }
    return 1;
}

int pkg_direct_probe_caps(const char *cert_dir_opt, pkg_direct_caps_t *out_caps) {
    if (!out_caps) return -1;
    memset(out_caps, 0, sizeof(*out_caps));
    snprintf(out_caps->engine, sizeof(out_caps->engine), "%s", "paeonia-pkg-direct");
    snprintf(out_caps->compat_binary, sizeof(out_caps->compat_binary), "%s", "dijun_pkg_direct_install");
    const char *env_prof = getenv("PAEONIA_DEVICE_PROFILE");
    if (is_safe_device_profile_str(env_prof)) {
        snprintf(out_caps->device_profile, sizeof(out_caps->device_profile), "%s", env_prof);
    } else {
        snprintf(out_caps->device_profile, sizeof(out_caps->device_profile), "%s", "dijun");
    }
    out_caps->max_native_libs = CSB_MAX_NATIVE_LIBS;
    out_caps->max_archive_bytes = PKG_DIRECT_MAX_APK_BYTES;
    out_caps->supports_in_dir = 1U;
    out_caps->supports_on_device_resign = 1U;

    const char *eff_dir = (cert_dir_opt && cert_dir_opt[0])
                              ? cert_dir_opt
                              : "/data/service/el1/public/dijun_hap_installd/certs";
    snprintf(out_caps->cert_dir, sizeof(out_caps->cert_dir), "%s", eff_dir);
    uint32_t missing = count_missing_signing_certs(eff_dir, NULL);
    out_caps->missing_cert_count = missing;
    out_caps->local_certs_ready = (missing == 0U) ? 1U : 0U;
    return 0;
}

/* Streaming inspection of a single .hap/.hsp archive from pre-parsed layout + CD list.
 * Rejects ZipSlip, duplicates, oversized metadata/signatures, and Huawei codeProtect
 * encrypted packages (encrypt/metadata.info) fail-closed with < 16 MiB heap. */
static int inspect_hmos_module_reader(const hap_reader_t *r, const hap_layout_t *lay,
                                      const zip_cd_list_t *cd_list,
                                      const char *filename_hint, const char *cert_dir_opt,
                                      pkg_direct_info_t *out_info,
                                      char *err_buf, size_t err_cap) {
    if (!r || !r->read_at || !lay || !cd_list || !out_info) return -1;
    memset(out_info, 0, sizeof(*out_info));
    out_info->archive_size_bytes = r->size;
    out_info->entry_count = (uint32_t)cd_list->count;

    int has_module_json = 0;
    for (size_t i = 0U; i < cd_list->count; ++i) {
        const char *nm = cd_item_name(cd_list, i);
        if (strcmp(nm, "module.json") == 0 || strcmp(nm, "config.json") == 0) {
            has_module_json = 1;
        }
        if (streq_icase(nm, "encrypt/metadata.info")) {
            out_info->has_code_protect_enc = 1U;
            set_err(err_buf, err_cap,
                    "CODE_PROTECT_ENCRYPTED: Huawei codeProtect encrypted package (encrypt/metadata.info) "
                    "cannot be installed or re-signed without Huawei HiTEE hardware root-of-trust; "
                    "please obtain a plaintext signed package");
            return -6;
        }
        if (has_suffix_icase(nm, ".so")) {
            out_info->so_count++;
            if (cd_list->items[i].method != 0U || (cd_list->items[i].data_off % 4096ULL) != 0ULL) {
                out_info->unaligned_or_compressed_so_count++;
            }
        } else if (strcmp(nm, "ets/modules.abc") == 0) {
            if (cd_list->items[i].method != 0U || (cd_list->items[i].data_off % 4096ULL) != 0ULL) {
                out_info->unaligned_or_compressed_so_count++;
            }
        }
    }

    if (!has_module_json) {
        set_err(err_buf, err_cap, "missing module.json/config.json in HAP/HSP module");
        return -5;
    }

    uint8_t *mjson = NULL;
    size_t mlen = 0U;
    if (hap_extract_entry_reader(r, lay, "module.json", PKG_MAX_JSON_META_BYTES, &mjson, &mlen) != 0 &&
        hap_extract_entry_reader(r, lay, "config.json", PKG_MAX_JSON_META_BYTES, &mjson, &mlen) != 0) {
        set_err(err_buf, err_cap, "module.json/config.json corrupted or exceeds 16 MiB limit");
        return -5;
    }
    hap_module_meta_t meta;
    if (parse_module_json_meta((const char *)mjson, mlen, &meta) == 0) {
        snprintf(out_info->bundle_or_pkg, sizeof(out_info->bundle_or_pkg), "%.*s",
                 (int)(sizeof(out_info->bundle_or_pkg) - 1U), meta.bundle_name);
        if (meta.bundle_type[0]) {
            snprintf(out_info->bundle_type, sizeof(out_info->bundle_type), "%s", meta.bundle_type);
        }
        if (meta.module_type[0]) {
            snprintf(out_info->module_type, sizeof(out_info->module_type), "%s", meta.module_type);
        }
    }
    if (!out_info->module_type[0]) {
        extract_json_str_field((const char *)mjson, mlen, "type",
                               out_info->module_type, sizeof(out_info->module_type));
    }
    free(mjson);

    int is_hsp = (strcmp(out_info->module_type, "shared") == 0 ||
                  (filename_hint && has_suffix_icase(filename_hint, ".hsp")));

    /* Verify HAP v2/v3 signing block via streaming pread (zero whole-file or Merkle-tree malloc).
     * Fail-Closed on tampered/corrupted CMS signatures, Merkle digest mismatches, tampered
     * CodeSign blocks, or bundle-name mismatch between profile and module.json. */
    if (lay->has_sb) {
        const hap_subblock_desc_t *prof_sub = hap_find_subblock(lay, HAP_SUBBLOCK_PROFILE);
        const hap_subblock_desc_t *sig_sub  = hap_find_subblock(lay, HAP_SUBBLOCK_APP_SIG);
        const hap_subblock_desc_t *cs_sub   = hap_find_subblock(lay, HAP_SUBBLOCK_CODESIGN);
        if (prof_sub && sig_sub && cs_sub) {
            if (prof_sub->length > PKG_MAX_JSON_META_BYTES) {
                set_err(err_buf, err_cap,
                        "SIGNATURE_TAMPERED: signing profile block exceeds 16 MiB bound");
                return -7;
            }
            if (sig_sub->length > PKG_MAX_SIGN_BLOCK_BYTES) {
                set_err(err_buf, err_cap,
                        "SIGNATURE_TAMPERED: app signature CMS block exceeds 32 MiB bound");
                return -7;
            }

            uint8_t *prof_raw = (uint8_t *)malloc(prof_sub->length ? (size_t)prof_sub->length : 1U);
            uint8_t *app_der  = (uint8_t *)malloc(sig_sub->length ? (size_t)sig_sub->length : 1U);
            if (!prof_raw || !app_der) {
                free(prof_raw);
                free(app_der);
                set_err(err_buf, err_cap, "out of memory reading signature subblocks");
                return -7;
            }
            if ((prof_sub->length > 0U &&
                 r->read_at(r->ctx, prof_raw, prof_sub->length,
                            lay->sb_start + (uint64_t)prof_sub->offset) != 0) ||
                (sig_sub->length > 0U &&
                 r->read_at(r->ctx, app_der, sig_sub->length,
                            lay->sb_start + (uint64_t)sig_sub->offset) != 0)) {
                free(prof_raw);
                free(app_der);
                set_err(err_buf, err_cap,
                        "SIGNATURE_TAMPERED: failed reading profile or app signature subblock");
                return -7;
            }

            hap_profile_meta_t pmeta;
            int app_crypto_ok = 0;
            uint8_t *ec = NULL;
            size_t ec_len = 0U;

            if (verify_profile_subblock_basic(prof_raw, prof_sub->length, &pmeta) != 0) {
                free(prof_raw);
                free(app_der);
                set_err(err_buf, err_cap,
                        "SIGNATURE_TAMPERED: signing profile block is corrupted or fails CMS verification");
                return -7;
            }
            if (cms_verify_commercial_signed_data(app_der, sig_sub->length,
                                                  &app_crypto_ok, &ec, &ec_len) != 0) {
                free(ec);
                free(prof_raw);
                free(app_der);
                set_err(err_buf, err_cap,
                        "SIGNATURE_TAMPERED: app signature CMS block is corrupted or invalid");
                return -7;
            }

            uint64_t cs_file_off = lay->sb_start + (uint64_t)cs_sub->offset;
            uint8_t signed_digest[32], calc_digest[32];
            int econtent_ok = (hap_decode_econtent_52(ec, ec_len, signed_digest) == 0 &&
                               hap_compute_merkle_sha256_reader(r, lay, NULL, cs_file_off,
                                                                (size_t)cs_sub->length,
                                                                prof_raw, prof_sub->length,
                                                                calc_digest) == 0);
            free(ec);
            free(prof_raw);
            if (!econtent_ok || memcmp(signed_digest, calc_digest, 32U) != 0) {
                free(app_der);
                set_err(err_buf, err_cap,
                        "SIGNATURE_TAMPERED: package bytes do not match signed Merkle digest "
                        "(corrupted or tampered archive)");
                return -7;
            }

            if (out_info->bundle_or_pkg[0] &&
                strcmp(pmeta.bundle_name, "*") != 0 &&
                strcmp(pmeta.bundle_name, out_info->bundle_or_pkg) != 0) {
                free(app_der);
                set_err(err_buf, err_cap,
                        "PROFILE_BUNDLE_MISMATCH: signing profile bundle-name does not match module.json");
                return -7;
            }

            int prof_is_release = (strcmp(pmeta.type, "release") == 0) ? 1 : 0;
            int prof_dist_allowed = (strcmp(pmeta.dist_type, "app_gallery") == 0 ||
                                     strcmp(pmeta.dist_type, "os_integration") == 0) ? 1 : 0;
            if (prof_is_release && prof_dist_allowed) {
                size_t cs_libs = 0U;
                int cs_mode = app_crypto_ok ? ((out_info->so_count <= 8U) ? 1 : 2) : 0;
                if (codesign_verify_block_reader(r, lay, cs_file_off, cs_sub->length,
                                                 cs_mode, NULL, &cs_libs) != 0) {
                    free(app_der);
                    set_err(err_buf, err_cap,
                            "SIGNATURE_TAMPERED: invalid or tampered CodeSign block (0x20000003)");
                    return -7;
                }
                out_info->has_valid_codesign = 1U;
                if (app_crypto_ok && cert_dir_opt && cert_dir_opt[0]) {
                    char rca_p[512];
                    x509_cert_info_t rca = {0};
                    int rn = snprintf(rca_p, sizeof(rca_p), "%s/dijun_root_ca.cert.pem", cert_dir_opt);
                    if (rn > 0 && (size_t)rn < sizeof(rca_p) &&
                        x509_load_cert_pem(rca_p, &rca) == 0) {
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
            free(app_der);
        }
    }

    if (out_info->has_valid_codesign) {
        out_info->kind = PKG_KIND_HMOS_COMMERCIAL_HAP;
    } else if (is_hsp) {
        out_info->kind = PKG_KIND_HMOS_SIDELOAD_HSP;
    } else {
        out_info->kind = PKG_KIND_HMOS_SIDELOAD_HAP;
    }
    return 0;
}

static int inspect_hmos_module_path(const char *path, const char *filename_hint,
                                    const char *cert_dir_opt,
                                    pkg_direct_info_t *out_info,
                                    char *err_buf, size_t err_cap) {
    uint64_t fsz = 0ULL;
    int fd = open_regular_pkg_fd(path, &fsz);
    if (fd < 0) {
        set_err(err_buf, err_cap, "cannot read extracted HAP/HSP archive");
        return -2;
    }
    hap_reader_t r;
    hap_fd_reader_ctx_t fctx;
    hap_reader_init_fd(&r, &fctx, fd, fsz);

    hap_layout_t lay;
    int lrc = hap_parse_layout_reader(&r, &lay);
    if (lrc != 0) {
        close(fd);
        if (lrc == -2) {
            set_err(err_buf, err_cap,
                    "SIGNATURE_TAMPERED: HAP signing block header is corrupted or exceeds limit");
            return -7;
        }
        set_err(err_buf, err_cap, "not a valid HAP/HSP archive");
        return -3;
    }

    zip_cd_list_t cd_list;
    if (parse_cd_items_reader(&r, &lay, &cd_list, err_buf, err_cap) != 0) {
        close(fd);
        return -4;
    }

    int irc = inspect_hmos_module_reader(&r, &lay, &cd_list, filename_hint, cert_dir_opt,
                                         out_info, err_buf, err_cap);
    free_cd_list(&cd_list);
    close(fd);
    return irc;
}

int pkg_direct_inspect_fd(int pkg_fd, const char *display_path, const char *cert_dir_opt,
                          pkg_direct_info_t *out_info,
                          char *err_buf, size_t err_cap) {
    if (err_buf && err_cap > 0U) err_buf[0] = '\0';
    if (pkg_fd < 0 || !out_info) return -1;
    memset(out_info, 0, sizeof(*out_info));

    struct stat st;
    if (fstat(pkg_fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 22 ||
        (uint64_t)st.st_size > PKG_MAX_STREAM_APK_BYTES) {
        set_err(err_buf, err_cap, "package size invalid or exceeds 4095 MiB (4,293,918,720 B) limit");
        return -2;
    }
    uint64_t fsz = (uint64_t)st.st_size;
    const char *hint = display_path ? display_path : "";

    /* Streaming 64-bit pre-inspection first: handles up to 4 GiB APKs with <16 MiB RAM! */
    int s_rc = stream_preinspect_apk_fd(pkg_fd, fsz, hint, out_info, err_buf, err_cap);
    if (s_rc < 0) return s_rc;
    if (s_rc == 1) return 0;

    hap_reader_t r;
    hap_fd_reader_ctx_t fctx;
    hap_reader_init_fd(&r, &fctx, pkg_fd, fsz);

    hap_layout_t lay;
    int lrc = hap_parse_layout_reader(&r, &lay);
    if (lrc != 0) {
        if (lrc == -2) {
            set_err(err_buf, err_cap,
                    "SIGNATURE_TAMPERED: HAP signing block header is corrupted or exceeds limit");
            return -7;
        }
        set_err(err_buf, err_cap, "not a valid ZIP/HAP/APP/APK archive");
        return -3;
    }

    zip_cd_list_t cd_list;
    if (parse_cd_items_reader(&r, &lay, &cd_list, err_buf, err_cap) != 0) {
        return -4;
    }
    out_info->entry_count = (uint32_t)cd_list.count;
    out_info->archive_size_bytes = fsz;

    int has_module_json = 0, has_pack_info = 0, has_android_manifest = 0, has_dex = 0;
    uint32_t cand_haps = 0U, cand_hsps = 0U;
    for (size_t i = 0U; i < cd_list.count; ++i) {
        const char *nm = cd_item_name(&cd_list, i);
        if (streq_icase(nm, "encrypt/metadata.info")) {
            out_info->has_code_protect_enc = 1U;
            free_cd_list(&cd_list);
            set_err(err_buf, err_cap,
                    "CODE_PROTECT_ENCRYPTED: Huawei codeProtect encrypted package (encrypt/metadata.info) "
                    "cannot be installed or re-signed without Huawei HiTEE hardware root-of-trust; "
                    "please obtain a plaintext signed package");
            return -6;
        }
        if (strcmp(nm, "module.json") == 0 || strcmp(nm, "config.json") == 0) {
            has_module_json = 1;
        } else if (strcmp(nm, "pack.info") == 0) {
            has_pack_info = 1;
        } else if (strcmp(nm, "AndroidManifest.xml") == 0) {
            has_android_manifest = 1;
        } else if (strcmp(nm, "classes.dex") == 0) {
            has_dex = 1;
        }
        if (has_suffix_icase(nm, ".hap")) {
            cand_haps++;
        } else if (has_suffix_icase(nm, ".hsp")) {
            cand_hsps++;
        }
    }

    /* Case A: Multi-module .app archive */
    if (!has_module_json && (cand_haps > 0U || cand_hsps > 0U)) {
        out_info->kind = PKG_KIND_HMOS_MULTI_APP;
        out_info->child_hap_count = cand_haps;
        out_info->child_hsp_count = cand_hsps;
        snprintf(out_info->module_type, sizeof(out_info->module_type), "multi");
        if (has_pack_info) {
            uint8_t *pinfo = NULL;
            size_t plen = 0U;
            if (hap_extract_entry_reader(&r, &lay, "pack.info", PKG_MAX_JSON_META_BYTES, &pinfo, &plen) != 0) {
                free_cd_list(&cd_list);
                set_err(err_buf, err_cap, "pack.info corrupted or exceeds 16 MiB limit");
                return -5;
            }
            extract_json_str_field((const char *)pinfo, plen, "bundleName",
                                   out_info->bundle_or_pkg, sizeof(out_info->bundle_or_pkg));
            extract_json_str_field((const char *)pinfo, plen, "bundleType",
                                   out_info->bundle_type, sizeof(out_info->bundle_type));
            free(pinfo);
        }
        if (!out_info->bundle_or_pkg[0]) {
            snprintf(out_info->bundle_or_pkg, sizeof(out_info->bundle_or_pkg), "com.ohos.app.bundle");
        }
        free_cd_list(&cd_list);
        return 0;
    }

    /* Case B: Android .apk archive */
    if (has_android_manifest && (has_dex || has_suffix_icase(hint, ".apk"))) {
        out_info->kind = PKG_KIND_ANDROID_APK;
        snprintf(out_info->module_type, sizeof(out_info->module_type), "apk");
        uint8_t *axml = NULL;
        size_t alen = 0U;
        if (hap_extract_entry_reader(&r, &lay, "AndroidManifest.xml", PKG_MAX_JSON_META_BYTES, &axml, &alen) == 0) {
            extract_apk_package_name(axml, alen, out_info->bundle_or_pkg, sizeof(out_info->bundle_or_pkg));
            free(axml);
        } else {
            snprintf(out_info->bundle_or_pkg, sizeof(out_info->bundle_or_pkg), "com.android.sideload.app");
        }
        free_cd_list(&cd_list);
        return 0;
    }

    /* Case C: Single .hap / .hsp module (including bundleType="atomicService") */
    if (has_module_json) {
        int mrc = inspect_hmos_module_reader(&r, &lay, &cd_list, hint, cert_dir_opt,
                                             out_info, err_buf, err_cap);
        free_cd_list(&cd_list);
        return mrc;
    }

    free_cd_list(&cd_list);
    set_err(err_buf, err_cap, "unrecognized archive content (no module.json or AndroidManifest.xml)");
    return -5;
}

int pkg_direct_inspect(const char *pkg_path, const char *cert_dir_opt,
                       pkg_direct_info_t *out_info,
                       char *err_buf, size_t err_cap) {
    if (err_buf && err_cap > 0U) err_buf[0] = '\0';
    if (!pkg_path || !out_info) return -1;
    uint64_t fsz = 0ULL;
    int fd = open_regular_pkg_fd(pkg_path, &fsz);
    if (fd < 0) {
        set_err(err_buf, err_cap,
                (fd == -2) ? "package size invalid or exceeds 4095 MiB (4,293,918,720 B) limit"
                           : "cannot open package file");
        return -2;
    }
    int rc = pkg_direct_inspect_fd(fd, pkg_path, cert_dir_opt, out_info, err_buf, err_cap);
    close(fd);
    return rc;
}

typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
} mem_sink_t;

static int sink_append(mem_sink_t *s, const void *src, size_t n) {
    if (n == 0U) return 0;
    if (n > HAP_MAX_CD_BYTES || s->len > HAP_MAX_CD_BYTES - n) return -1;
    if (s->len + n > s->cap) {
        size_t ncap = (s->cap == 0U) ? 65536U : (s->cap * 2U);
        while (ncap < s->len + n) ncap *= 2U;
        if (ncap > HAP_MAX_CD_BYTES) ncap = HAP_MAX_CD_BYTES;
        uint8_t *nb = (uint8_t *)realloc(s->buf, ncap);
        if (!nb) return -1;
        s->buf = nb;
        s->cap = ncap;
    }
    memcpy(s->buf + s->len, src, n);
    s->len += n;
    return 0;
}

typedef struct {
    int      out_fd;
    uint64_t bytes;
    uint64_t max_bytes;
    uint32_t crc;
    int      io_err;
} fd_crc_sink_ctx_t;

static int fd_crc_sink(void *ctx, const uint8_t *chunk, size_t len) {
    fd_crc_sink_ctx_t *s = (fd_crc_sink_ctx_t *)ctx;
    if (len == 0U) return 0;
    if ((uint64_t)len > s->max_bytes - s->bytes) {
        s->io_err = 1;
        return -1;
    }
    if (write_all_fd(s->out_fd, chunk, len) != 0) {
        s->io_err = 1;
        return -1;
    }
    s->crc = crc32_ieee_update(s->crc, chunk, len);
    s->bytes += (uint64_t)len;
    return 0;
}

static int stream_copy_range_crc(const hap_reader_t *r, uint64_t start_off, uint64_t len,
                                 int out_fd, uint8_t *io_buf, uint32_t *crc_io) {
    if (len > PKG_MAX_ARCHIVE_BYTES) return -EFBIG;
    uint64_t off = 0ULL;
    uint32_t c = crc_io ? *crc_io : 0xFFFFFFFFU;
    while (off < len) {
        uint64_t rem = len - off;
        size_t take = (rem > PKG_STREAM_CHUNK_BYTES) ? PKG_STREAM_CHUNK_BYTES : (size_t)rem;
        if (r->read_at(r->ctx, io_buf, take, start_off + off) != 0) return -1;
        if (write_all_fd(out_fd, io_buf, take) != 0) return -2;
        if (crc_io) c = crc32_ieee_update(c, io_buf, take);
        off += (uint64_t)take;
    }
    if (crc_io) *crc_io = c;
    return 0;
}

static int repack_align_4k_fd(int in_fd, uint64_t in_sz, const char *out_zip_path,
                              uint32_t *out_realigned_count,
                              char *err_buf, size_t err_cap) {
    if (in_fd < 0 || !out_zip_path) return -1;
    struct stat ist;
    if (fstat(in_fd, &ist) != 0 || !S_ISREG(ist.st_mode) || in_sz < 22ULL ||
        in_sz > PKG_MAX_ARCHIVE_BYTES) {
        set_err(err_buf, err_cap, "cannot open input HAP/HSP for 4K alignment");
        return -1;
    }

    hap_reader_t r;
    hap_fd_reader_ctx_t fctx;
    hap_reader_init_fd(&r, &fctx, in_fd, in_sz);

    hap_layout_t lay;
    if (hap_parse_layout_reader(&r, &lay) != 0) {
        set_err(err_buf, err_cap, "invalid ZIP layout in repack");
        return -2;
    }

    zip_cd_list_t cd_list;
    if (parse_cd_items_reader(&r, &lay, &cd_list, err_buf, err_cap) != 0) {
        return -3;
    }

    size_t tmp_cap = strlen(out_zip_path) + 64U;
    char *tmp_p = (char *)malloc(tmp_cap);
    uint8_t *io_buf = (uint8_t *)malloc(PKG_STREAM_CHUNK_BYTES);
    if (!tmp_p || !io_buf) {
        free(tmp_p);
        free(io_buf);
        free_cd_list(&cd_list);
        return -5;
    }
    uint32_t seq = __atomic_fetch_add(&g_pkg_tmp_seq, 1U, __ATOMIC_RELAXED);
    snprintf(tmp_p, tmp_cap, "%s.tmp_align.%ld.%u", out_zip_path, (long)getpid(), seq);

    int out_fd = open(tmp_p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (out_fd < 0) {
        free(tmp_p);
        free(io_buf);
        free_cd_list(&cd_list);
        set_err(err_buf, err_cap, "cannot create temp aligned ZIP");
        return -8;
    }

    mem_sink_t cd = {0};
    uint64_t out_off = 0ULL;
    uint32_t realigned = 0U;
    int rc = 0;

    for (size_t i = 0U; i < cd_list.count; ++i) {
        const zip_cd_item_t *it = &cd_list.items[i];
        const char *nm = cd_item_name(&cd_list, i);
        size_t fn_len = it->name_len;
        int need_4k_store = (has_suffix_icase_n(nm, fn_len, ".so") || strcmp(nm, "ets/modules.abc") == 0);
        int need_4b_store = (strcmp(nm, "resources.index") == 0);
        uint32_t align = need_4k_store ? 4096U : (need_4b_store ? 4U : 1U);

        uint8_t extra_buf[4112];
        uint16_t ex_len = 0U;
        if (out_off > 0xFFFFFFFFULL) {
            set_err(err_buf, err_cap, "aligned ZIP exceeds 4 GiB offset limit");
            rc = -5;
            break;
        }
        uint32_t lfh_off = (uint32_t)out_off;
        if (align > 1U) {
            uint64_t base_off = out_off + 30ULL + (uint64_t)fn_len;
            uint32_t rem = (uint32_t)(base_off % align);
            if (rem != 0U) {
                uint32_t pad = align - rem;
                if (pad < 4U) pad += align;
                wr_le16(extra_buf + 0, 0xD190U);
                wr_le16(extra_buf + 2, (uint16_t)(pad - 4U));
                memset(extra_buf + 4, 0, pad - 4U);
                ex_len = (uint16_t)pad;
                if ((it->data_off % align) != 0ULL) realigned++;
            }
        }

        int do_inflate = ((need_4k_store || need_4b_store) && it->method != 0U) ? 1 : 0;
        uint16_t out_method = do_inflate ? 0U : it->method;
        uint32_t out_crc = it->lfh_crc32 ? it->lfh_crc32 : it->crc32;
        uint32_t out_csz = it->comp_size;
        uint32_t out_usz = it->uncomp_size;

        uint64_t hdr_span = 30ULL + (uint64_t)fn_len + (uint64_t)ex_len;
        if (out_off + hdr_span > PKG_MAX_ARCHIVE_BYTES) {
            set_err(err_buf, err_cap, "aligned ZIP header exceeds 4 GiB limit");
            rc = -5;
            break;
        }

        uint8_t lfh[30];
        memset(lfh, 0, sizeof(lfh));
        wr_le32(lfh + 0, 0x04034B50U);
        wr_le16(lfh + 4, 20U);
        wr_le16(lfh + 6, 0U);
        wr_le16(lfh + 8, out_method);
        wr_le16(lfh + 10, 0U);
        wr_le16(lfh + 12, 0x577CU);
        wr_le32(lfh + 14, out_crc);
        wr_le32(lfh + 18, out_csz);
        wr_le32(lfh + 22, out_usz);
        wr_le16(lfh + 26, (uint16_t)fn_len);
        wr_le16(lfh + 28, ex_len);

        uint64_t lfh_pos = out_off;
        if (write_all_fd(out_fd, lfh, sizeof(lfh)) != 0 ||
            write_all_fd(out_fd, nm, fn_len) != 0 ||
            (ex_len > 0U && write_all_fd(out_fd, extra_buf, ex_len) != 0)) {
            rc = -5;
            break;
        }
        out_off += hdr_span;

        if (do_inflate) {
            if (it->method != 8U) {
                set_err(err_buf, err_cap, "unsupported compression method for native lib/.abc");
                rc = -4;
                break;
            }
            uint64_t max_left = PKG_MAX_ARCHIVE_BYTES - out_off;
            uint64_t entry_max = (PKG_MAX_SINGLE_ENTRY < max_left) ? PKG_MAX_SINGLE_ENTRY : max_left;
            fd_crc_sink_ctx_t sc = { out_fd, 0ULL, entry_max, 0xFFFFFFFFU, 0 };
            uint64_t written = 0ULL;
            if (rfc1951_inflate_reader_to_sink(&r, it->data_off, (uint64_t)it->comp_size,
                                               entry_max ? entry_max : 1ULL,
                                               fd_crc_sink, &sc, &written) != 0 ||
                sc.io_err != 0 ||
                (it->uncomp_size != 0U && written != (uint64_t)it->uncomp_size) ||
                written > PKG_MAX_SINGLE_ENTRY) {
                set_err(err_buf, err_cap, "failed to inflate compressed native lib/.abc");
                rc = -4;
                break;
            }
            out_csz = (uint32_t)written;
            out_usz = (uint32_t)written;
            out_crc = ~sc.crc;
            out_off += written;
            realigned++;

            wr_le32(lfh + 14, out_crc);
            wr_le32(lfh + 18, out_csz);
            wr_le32(lfh + 22, out_usz);
            if (pwrite_exact_u64(out_fd, lfh, sizeof(lfh), lfh_pos) != 0) {
                rc = -5;
                break;
            }
        } else {
            if ((uint64_t)it->comp_size > PKG_MAX_ARCHIVE_BYTES - out_off) {
                set_err(err_buf, err_cap, "aligned ZIP entry exceeds 4 GiB limit");
                rc = -5;
                break;
            }
            int need_crc = (out_method == 0U && out_crc == 0U && it->comp_size > 0U) ? 1 : 0;
            uint32_t crc_acc = 0xFFFFFFFFU;
            if (stream_copy_range_crc(&r, it->data_off, (uint64_t)it->comp_size,
                                      out_fd, io_buf, need_crc ? &crc_acc : NULL) != 0) {
                rc = -5;
                break;
            }
            out_off += (uint64_t)it->comp_size;
            if (need_crc) {
                out_crc = ~crc_acc;
                wr_le32(lfh + 14, out_crc);
                if (pwrite_exact_u64(out_fd, lfh, sizeof(lfh), lfh_pos) != 0) {
                    rc = -5;
                    break;
                }
            }
        }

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
        wr_le32(cdh + 20, out_csz);
        wr_le32(cdh + 24, out_usz);
        wr_le16(cdh + 28, (uint16_t)fn_len);
        wr_le16(cdh + 30, 0U);
        wr_le16(cdh + 32, 0U);
        wr_le32(cdh + 38, (uint32_t)0644 << 16);
        wr_le32(cdh + 42, lfh_off);

        if (sink_append(&cd, cdh, 46U) != 0 ||
            sink_append(&cd, nm, fn_len) != 0) {
            rc = -6;
            break;
        }
    }

    if (rc == 0) {
        /* Pad central directory offset to 4 bytes per HAP v3 requirement */
        uint32_t cd_pad = (uint32_t)((4ULL - (out_off & 3ULL)) & 3ULL);
        if (cd_pad > 0U) {
            uint8_t zeros[4] = {0, 0, 0, 0};
            if (write_all_fd(out_fd, zeros, cd_pad) != 0) rc = -7;
            out_off += (uint64_t)cd_pad;
        }
    }

    if (rc == 0) {
        if (out_off > 0xFFFFFFFFULL || cd.len > 0xFFFFFFFFULL ||
            out_off + (uint64_t)cd.len + 22ULL > PKG_MAX_ARCHIVE_BYTES) {
            set_err(err_buf, err_cap, "aligned ZIP final size exceeds 4 GiB limit");
            rc = -7;
        } else {
            uint32_t cd_off = (uint32_t)out_off;
            uint32_t cd_sz  = (uint32_t)cd.len;
            uint8_t eocd[22];
            memset(eocd, 0, sizeof(eocd));
            wr_le32(eocd + 0, 0x06054B50U);
            wr_le16(eocd + 8, (uint16_t)cd_list.count);
            wr_le16(eocd + 10, (uint16_t)cd_list.count);
            wr_le32(eocd + 12, cd_sz);
            wr_le32(eocd + 16, cd_off);
            if ((cd.len > 0U && write_all_fd(out_fd, cd.buf, cd.len) != 0) ||
                write_all_fd(out_fd, eocd, sizeof(eocd)) != 0) {
                rc = -7;
            }
        }
    }

    if (rc == 0 && fsync(out_fd) != 0) rc = -8;
    if (close(out_fd) != 0) rc = -8;
    if (rc == 0 && rename(tmp_p, out_zip_path) != 0) rc = -8;
    if (rc != 0) {
        (void)unlink(tmp_p);
        if (err_buf && !err_buf[0]) set_err(err_buf, err_cap, "failed writing aligned ZIP");
    } else if (out_realigned_count) {
        *out_realigned_count = realigned;
    }

    free(cd.buf);
    free(tmp_p);
    free(io_buf);
    free_cd_list(&cd_list);
    return rc;
}

int pkg_direct_repack_align_4k(const char *in_zip_path, const char *out_zip_path,
                               uint32_t *out_realigned_count,
                               char *err_buf, size_t err_cap) {
    if (!in_zip_path || !out_zip_path) return -1;
    uint64_t in_sz = 0ULL;
    int in_fd = open_regular_pkg_fd(in_zip_path, &in_sz);
    if (in_fd < 0) {
        set_err(err_buf, err_cap, "cannot open input HAP/HSP for 4K alignment");
        return -1;
    }
    int rc = repack_align_4k_fd(in_fd, in_sz, out_zip_path, out_realigned_count, err_buf, err_cap);
    close(in_fd);
    return rc;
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
    snprintf(out, 14U, "%02u%02u%02u%02u%02u%02uZ",
             (unsigned)((p->tm_year >= 0 ? p->tm_year : 0) % 100),
             (unsigned)((p->tm_mon + 1) & 0x1F) % 100U,
             (unsigned)(p->tm_mday & 0x3F) % 100U,
             (unsigned)(p->tm_hour & 0x1F) % 100U,
             (unsigned)(p->tm_min & 0x3F) % 100U,
             (unsigned)(p->tm_sec & 0x3F) % 100U);
}

int pkg_direct_sign_hmos_module(const char *aligned_in_path, const char *signed_out_path,
                                const char *cert_dir, const char *bundle_override,
                                const char *signing_time_utc,
                                char *err_buf, size_t err_cap) {
    uint64_t in_sz = 0ULL;
    int in_fd = open_regular_pkg_fd(aligned_in_path, &in_sz);
    if (in_fd < 0) {
        set_err(err_buf, err_cap, "cannot read aligned module for signing");
        return -1;
    }

    hap_reader_t r;
    hap_fd_reader_ctx_t fctx;
    hap_reader_init_fd(&r, &fctx, in_fd, in_sz);

    hap_layout_t lay;
    if (hap_parse_layout_reader(&r, &lay) != 0) {
        close(in_fd);
        set_err(err_buf, err_cap, "invalid HAP layout before signing");
        return -2;
    }

    uint8_t *mod_json = NULL;
    size_t mod_json_len = 0U;
    if (hap_extract_entry_reader(&r, &lay, "module.json", PKG_MAX_JSON_META_BYTES, &mod_json, &mod_json_len) != 0 &&
        hap_extract_entry_reader(&r, &lay, "config.json", PKG_MAX_JSON_META_BYTES, &mod_json, &mod_json_len) != 0) {
        close(in_fd);
        set_err(err_buf, err_cap, "missing module.json/config.json");
        return -3;
    }

    hap_module_meta_t meta;
    memset(&meta, 0, sizeof(meta));
    if (parse_module_json_meta((const char *)mod_json, mod_json_len, &meta) != 0 &&
        (!bundle_override || !bundle_override[0])) {
        free(mod_json);
        close(in_fd);
        set_err(err_buf, err_cap, "failed parsing bundleName from module.json");
        return -4;
    }
    if (bundle_override && bundle_override[0]) {
        snprintf(meta.bundle_name, sizeof(meta.bundle_name), "%s", bundle_override);
    }
    free(mod_json);

    if (check_sovereign_signing_certs(cert_dir, err_buf, err_cap) != 0) {
        close(in_fd);
        return -5;
    }

    char p_sub[512], p_app[512], p_akey[512], p_prof[512], p_pkey[512];
    const char *eff_cert_dir = (cert_dir && cert_dir[0])
                                   ? cert_dir
                                   : "/data/service/el1/public/dijun_hap_installd/certs";
    if (snprintf(p_sub,  sizeof(p_sub),  "%s/dijun_sub_ca.cert.pem", eff_cert_dir) >= (int)sizeof(p_sub) ||
        snprintf(p_app,  sizeof(p_app),  "%s/dijun_app_signing.cert.pem", eff_cert_dir) >= (int)sizeof(p_app) ||
        snprintf(p_akey, sizeof(p_akey), "%s/dijun_app_signing.key.pem", eff_cert_dir) >= (int)sizeof(p_akey) ||
        snprintf(p_prof, sizeof(p_prof), "%s/dijun_profile_signing.cert.pem", eff_cert_dir) >= (int)sizeof(p_prof) ||
        snprintf(p_pkey, sizeof(p_pkey), "%s/dijun_profile_signing.key.pem", eff_cert_dir) >= (int)sizeof(p_pkey)) {
        close(in_fd);
        set_err(err_buf, err_cap, "sovereign cert path too long");
        return -5;
    }

    x509_cert_info_t sub_cert = {0}, app_cert = {0}, prof_cert = {0};
    uint8_t app_priv[32], prof_priv[32];
    memset(app_priv, 0, sizeof(app_priv));
    memset(prof_priv, 0, sizeof(prof_priv));
    if (x509_load_cert_pem(p_sub, &sub_cert) != 0 ||
        x509_load_cert_pem(p_app, &app_cert) != 0 ||
        x509_load_cert_pem(p_prof, &prof_cert) != 0 ||
        ec_load_private_key_pem(p_akey, app_priv) != 0 ||
        ec_load_private_key_pem(p_pkey, prof_priv) != 0) {
        secure_zero_bytes(app_priv, sizeof(app_priv));
        secure_zero_bytes(prof_priv, sizeof(prof_priv));
        x509_cert_info_free(&sub_cert);
        x509_cert_info_free(&app_cert);
        x509_cert_info_free(&prof_cert);
        close(in_fd);
        if (err_buf && err_cap > 0U) {
            snprintf(err_buf, err_cap,
                     "CERT_LOAD_FAILED(dir=%s): failed parsing local sovereign signing certs/keys; "
                     "verify PEM integrity or sign unsigned package on host",
                     eff_cert_dir);
        }
        return -5;
    }

    char sig_time[14];
    resolve_signing_time(signing_time_utc, sig_time);

    char *p7b_json = NULL;
    size_t p7b_json_len = 0U;
    if (generate_provision_profile_json_ex(&meta, p_app, &app_cert, "normal",
                                           "app_gallery", "release",
                                           &p7b_json, &p7b_json_len) != 0) {
        secure_zero_bytes(app_priv, sizeof(app_priv));
        secure_zero_bytes(prof_priv, sizeof(prof_priv));
        x509_cert_info_free(&sub_cert); x509_cert_info_free(&app_cert); x509_cert_info_free(&prof_cert);
        close(in_fd);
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
    if (lay.sb_start > 0xFFFFFFFFULL - 48ULL) {
        rc = -8;
        goto cleanup;
    }
    if (codesign_build_block_reader(&r, &lay, (uint32_t)(lay.sb_start + 48ULL),
                                    &app_cert, &sub_cert, app_priv, sig_time,
                                    &cs_der, &cs_len, &cs_libs) != 0) {
        rc = -8;
        goto cleanup;
    }
    {
        uint8_t hap_digest[32], econtent[52];
        if (hap_compute_merkle_sha256_reader(&r, &lay, cs_der, 0ULL, cs_len,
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
        if (hap_write_signed_reader(signed_out_path, &r, &lay,
                                    cs_der, cs_len, p7b_der, p7b_len,
                                    appsig_der, appsig_len) != 0) {
            rc = -11;
            goto cleanup;
        }
    }

cleanup:
    secure_zero_bytes(app_priv, sizeof(app_priv));
    secure_zero_bytes(prof_priv, sizeof(prof_priv));
    free(p7b_json);
    free(p7b_der);
    free(cs_der);
    free(appsig_der);
    x509_cert_info_free(&sub_cert);
    x509_cert_info_free(&app_cert);
    x509_cert_info_free(&prof_cert);
    close(in_fd);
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
                        ? open(stdin_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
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

static void cleanup_dir_tree_safe(const char *dir_path, int depth) {
    if (!dir_path || !dir_path[0] || depth > 4) return;
    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return;
    DIR *d = fdopendir(dfd);
    if (!d) {
        close(dfd);
        return;
    }
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        struct stat st;
        if (fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            char sub[768];
            int n = snprintf(sub, sizeof(sub), "%s/%s", dir_path, de->d_name);
            if (n > 0 && (size_t)n < sizeof(sub)) {
                cleanup_dir_tree_safe(sub, depth + 1);
            }
        } else {
            (void)unlinkat(dirfd(d), de->d_name, 0);
        }
    }
    closedir(d);
    (void)rmdir(dir_path);
}

static int cleanup_sa_stage_dir(const char *stage_dir, char *err_out, size_t err_cap) {
    if (err_out && err_cap > 0U) err_out[0] = '\0';
    if (!stage_dir || !stage_dir[0]) return 0;
    int first_err = 0;
    int dfd = open(stage_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        if (errno == ENOENT) return 0;
        first_err = errno;
        if (err_out && err_cap > 0U) {
            snprintf(err_out, err_cap, "parent stage open failed (errno=%d)", first_err);
        }
        return -first_err;
    }
    DIR *d = fdopendir(dfd);
    if (!d) {
        first_err = errno;
        close(dfd);
        if (err_out && err_cap > 0U) {
            snprintf(err_out, err_cap, "parent stage fdopendir failed (errno=%d)", first_err);
        }
        return -first_err;
    }
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        struct stat st;
        int is_dir = (fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode));
        if (unlinkat(dirfd(d), de->d_name, is_dir ? AT_REMOVEDIR : 0) != 0 && errno != ENOENT) {
            int ue = errno;
            if (first_err == 0) {
                first_err = ue;
                if (err_out && err_cap > 0U) {
                    snprintf(err_out, err_cap, "parent stage unlink %.64s failed (errno=%d)",
                             de->d_name, ue);
                }
            }
        }
    }
    closedir(d);
    if (rmdir(stage_dir) != 0 && errno != ENOENT) {
        int re = errno;
        if (first_err == 0) {
            first_err = re;
            if (err_out && err_cap > 0U) {
                snprintf(err_out, err_cap, "parent stage rmdir failed (errno=%d)", re);
            }
        }
    }
    return first_err ? -first_err : 0;
}

/* Stream validated APK bytes over a pipe to /vendor/bin/dijun_anco_opt1_pkg_ctl
 * (u:r:dijun_anco_container:s0) with concurrent stdout/stderr capture and bounded timeout.
 * Zero extra user-storage SELinux rules on dijun_anco_container, zero double-copy on flash,
 * thread-safe SIGPIPE masking, guaranteed fd_delta == 0. */
static int run_opt1_pkg_ctl_stream_apk_fd(const char *const argv[], int sfd,
                                          uint32_t timeout_ms, char *child_msg, size_t child_cap,
                                          pid_t *child_pid) {
    if (child_msg && child_cap > 0U) child_msg[0] = '\0';
    if (!argv || !argv[0] || sfd < 0) return -EINVAL;

    struct stat sst;
    if (fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode) || sst.st_size < 64) {
        return -EBADMSG;
    }
    if ((uint64_t)sst.st_size > PKG_MAX_STREAM_APK_BYTES) {
        return -EFBIG;
    }

    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    if (pipe2(in_pipe, O_CLOEXEC) != 0) {
        return -errno;
    }
    if (pipe2(out_pipe, O_CLOEXEC) != 0) {
        int e = -errno;
        close(in_pipe[0]);
        close(in_pipe[1]);
        return e;
    }

    int fl_in = fcntl(in_pipe[1], F_GETFL, 0);
    if (fl_in >= 0) (void)fcntl(in_pipe[1], F_SETFL, fl_in | O_NONBLOCK);
    int fl_out = fcntl(out_pipe[0], F_GETFL, 0);
    if (fl_out >= 0) (void)fcntl(out_pipe[0], F_SETFL, fl_out | O_NONBLOCK);

    pid_t pid = fork();
    if (pid < 0) {
        int e = -errno;
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(out_pipe[1]);
        return e;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        close(sfd);
        close(in_pipe[1]);
        close(out_pipe[0]);
        (void)dup2(in_pipe[0], STDIN_FILENO);
        (void)dup2(out_pipe[1], STDOUT_FILENO);
        (void)dup2(out_pipe[1], STDERR_FILENO);
        if (in_pipe[0] > STDERR_FILENO) close(in_pipe[0]);
        if (out_pipe[1] > STDERR_FILENO) close(out_pipe[1]);
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }

    *child_pid = pid;
    (void)setpgid(pid, pid);
    close(in_pipe[0]);
    close(out_pipe[1]);

    sigset_t pipe_set, old_set;
    sigemptyset(&pipe_set);
    sigaddset(&pipe_set, SIGPIPE);
    int mask_ok = (pthread_sigmask(SIG_BLOCK, &pipe_set, &old_set) == 0);
    int pipe_broken = 0;

    uint8_t *buf = (uint8_t *)malloc(PKG_STREAM_CHUNK_BYTES);
    size_t buf_len = 0U, buf_off = 0U;
    int src_eof = (buf == NULL) ? 1 : 0;
    size_t msg_got = 0U;
    int invalid_output = 0;
    int too_big = 0;
    uint64_t read_off = 0ULL;
    uint64_t sent = 0;
    uint64_t deadline = pkg_mono_ms() + (timeout_ms ? timeout_ms : 110000U);
    int timed_out = 0;
    int in_open = 1;
    int out_open = 1;

    if (!buf) {
        close(in_pipe[1]);
        in_open = 0;
    }

    while (in_open || out_open) {
        uint64_t now = pkg_mono_ms();
        if (now >= deadline) {
            timed_out = 1;
            break;
        }
        int rem_ms = (int)((deadline - now > 1000ULL) ? 1000ULL : (deadline - now));

        if (in_open && buf_off == buf_len && !src_eof) {
            ssize_t r = pread(sfd, buf, PKG_STREAM_CHUNK_BYTES, (off_t)read_off);
            if (r > 0) {
                if ((uint64_t)r > PKG_MAX_STREAM_APK_BYTES - read_off) {
                    too_big = 1;
                    close(in_pipe[1]);
                    in_open = 0;
                } else {
                    read_off += (uint64_t)r;
                    buf_len = (size_t)r;
                    buf_off = 0U;
                }
            } else if (r == 0) {
                src_eof = 1;
                close(in_pipe[1]);
                in_open = 0;
            } else if (errno != EINTR) {
                src_eof = 1;
                close(in_pipe[1]);
                in_open = 0;
            }
        }

        struct pollfd pfds[2];
        nfds_t nf = 0U;
        int idx_in = -1, idx_out = -1;
        if (in_open && buf_off < buf_len) {
            idx_in = (int)nf;
            pfds[nf].fd = in_pipe[1];
            pfds[nf].events = POLLOUT;
            pfds[nf].revents = 0;
            nf++;
        }
        if (out_open) {
            idx_out = (int)nf;
            pfds[nf].fd = out_pipe[0];
            pfds[nf].events = POLLIN;
            pfds[nf].revents = 0;
            nf++;
        }
        if (nf == 0U) break;

        int pr = poll(pfds, nf, rem_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;

        if (idx_out >= 0 && (pfds[idx_out].revents & (POLLIN | POLLHUP | POLLERR))) {
            char tmp[256];
            for (;;) {
                ssize_t r = read(out_pipe[0], tmp, sizeof(tmp));
                if (r > 0) {
                    if (memchr(tmp, 0, (size_t)r) || msg_got + (size_t)r >= child_cap) invalid_output = 1;
                    if (pkg_mono_ms() >= deadline) { timed_out = 1; break; }
                    if (!invalid_output && child_msg && child_cap > 1U) {
                        size_t take = (size_t)r;
                        memcpy(child_msg + msg_got, tmp, take);
                        msg_got += take;
                        child_msg[msg_got] = '\0';
                    }
                } else if (r == 0) {
                    close(out_pipe[0]);
                    out_open = 0;
                    break;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                } else if (errno == EINTR) {
                    continue;
                } else {
                    invalid_output = 1;
                    close(out_pipe[0]);
                    out_open = 0;
                    break;
                }
            }
        }

        if (idx_in >= 0 && in_open && (pfds[idx_in].revents & (POLLOUT | POLLERR | POLLHUP))) {
            ssize_t w = write(in_pipe[1], buf + buf_off, buf_len - buf_off);
            if (w > 0) {
                buf_off += (size_t)w;
                sent += (uint64_t)w;
            } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                /* retry on next poll */
            } else {
                if (w < 0 && errno == EPIPE) pipe_broken = 1;
                close(in_pipe[1]);
                in_open = 0;
            }
        }
    }

    free(buf);
    if (in_open) close(in_pipe[1]);
    if (out_open) close(out_pipe[0]);

    int st = 0;
    pid_t wr = 0;
    /* A child can close both pipes and still hang. Keep the same deadline. */
    while (!timed_out) {
        wr = waitpid(pid, &st, WNOHANG);
        if (wr == pid || (wr < 0 && errno != EINTR)) break;
        if (pkg_mono_ms() >= deadline) { timed_out = 1; break; }
        struct timespec pause_ts = {0, 2000000L};
        (void)nanosleep(&pause_ts, NULL);
    }
    if (timed_out) {
        /* Give child a short SIGTERM grace window so opt1_pkg_ctl can unlink staged APK/output cleanly */
        (void)kill(-pid, SIGTERM);
        (void)kill(pid, SIGTERM);
        uint64_t grace_dl = pkg_mono_ms() + 300ULL;
        for (;;) {
            wr = waitpid(pid, &st, WNOHANG);
            if (wr == pid || (wr < 0 && errno != EINTR)) break;
            if (pkg_mono_ms() >= grace_dl) {
                (void)kill(-pid, SIGKILL);
                (void)kill(pid, SIGKILL);
                do {
                    wr = waitpid(pid, &st, 0);
                } while (wr < 0 && errno == EINTR);
                break;
            }
            struct timespec slp = {0, 10000000L}; /* 10ms */
            (void)nanosleep(&slp, NULL);
        }
    }

    if (mask_ok) {
        if (pipe_broken && sigismember(&old_set, SIGPIPE) == 0) {
            struct timespec zts = {0, 0};
            for (;;) {
                int sw = sigtimedwait(&pipe_set, NULL, &zts);
                if (sw > 0) continue;
                if (errno == EINTR) continue;
                break;
            }
        }
        (void)pthread_sigmask(SIG_SETMASK, &old_set, NULL);
    }

    if (too_big) return -EFBIG;
    if (invalid_output || out_open || timed_out || wr != pid || !WIFEXITED(st)) child_msg[0] = 0;
    if (timed_out) return -ETIMEDOUT;
    if (wr != pid) return -ECHILD;
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) return sent == (uint64_t)sst.st_size ? 0 : -EIO;
    if (WIFEXITED(st) && WEXITSTATUS(st) == PKG_DIRECT_EXIT_CONTAINER_STOPPED) return -ENODEV;
    return -EIO;
}

/* Reap first, then remove only this request's two names, even without a
 * receipt. Never follow a directory symlink or sweep a concurrent install. */
static int cleanup_child_stage(const char *dir, pid_t pid, const char *token) {
    if (pid <= 0) return 0;
    if (!dir || dir[0] != '/' || strlen(dir) >= 512U) return -EINVAL;
    char path[512], *save = NULL;
    memcpy(path, dir, strlen(dir)+1);
    int fd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -errno;
    for (char *part = strtok_r(path, "/", &save); part; part = strtok_r(NULL, "/", &save)) {
        if (!strcmp(part,"..") || !strcmp(part,".")) { close(fd); return -EINVAL; }
        int next = openat(fd, part, O_DIRECTORY | O_NOFOLLOW | O_PATH | O_CLOEXEC);
        int e = errno;
        close(fd);
        if (next < 0) return e == ENOENT ? 0 : -e;
        fd = next;
    }
    char names[2][96];
    snprintf(names[0], sizeof(names[0]), ANCO_STAGE_APK_FMT, (long)pid, token);
    snprintf(names[1], sizeof(names[1]), ANCO_STAGE_OUT_FMT, (long)pid, token);
    int rc = 0;
    for (int i=0; i<2; ++i) {
        if (unlinkat(fd, names[i], 0) != 0 && errno != ENOENT && !rc) rc = -errno;
    }
    close(fd);
    return rc;
}

static int run_subproc_cmd(const pkg_direct_cfg_t *cfg, const char *const argv[]) {
    return run_subproc_cmd_stdin(cfg, argv, NULL);
}

static int read_small_text_file(const char *path, char *out, size_t cap) {
    if (!path || !out || cap < 2U) return -1;
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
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

/* OpenHarmony BMS distinguishes two classes of .hsp shared modules:
 * 1. Inter-app shared library (explicit app.bundleType == "shared"):
 *    MUST be installed via `bm install -r -s <path>` (-p fails with FILE_IS_SHARED_LIBRARY).
 * 2. In-app HSP (app.bundleType == "app", "atomicService", or omitted which defaults to "app"
 *    in OpenHarmony BundleParser, with module.type == "shared", e.g. Taobao/Freebook *.hsp):
 *    MUST be installed via `bm install -r -p <bundle_dir_or_path>` alongside its sibling .hap. */
static int is_inter_app_shared_hsp(int is_hsp, const char *bundle_type) {
    if (!is_hsp) return 0;
    if (!bundle_type || !bundle_type[0]) return 0;
    return (strcmp(bundle_type, "shared") == 0) ? 1 : 0;
}

static int extract_zip_entry_streaming_to_file(const hap_reader_t *r, const zip_cd_item_t *it,
                                               const char *dst_path, uint8_t *io_buf) {
    if (!r || !it || !dst_path || !io_buf) return -1;
    int out_fd = open(dst_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (out_fd < 0) return -1;

    uint32_t expected_crc = it->lfh_crc32 ? it->lfh_crc32 : it->crc32;
    int rc = 0;
    if (it->method == 0U) {
        uint32_t crc_acc = 0xFFFFFFFFU;
        if (stream_copy_range_crc(r, it->data_off, (uint64_t)it->comp_size,
                                  out_fd, io_buf, &crc_acc) != 0) {
            rc = -1;
        } else if (expected_crc != 0U && (~crc_acc) != expected_crc) {
            rc = -2;
        }
    } else if (it->method == 8U) {
        uint64_t max_u = (uint64_t)it->uncomp_size ? (uint64_t)it->uncomp_size : PKG_MAX_APP_CHILD_BYTES;
        fd_crc_sink_ctx_t sc = { out_fd, 0ULL, max_u, 0xFFFFFFFFU, 0 };
        uint64_t written = 0ULL;
        if (rfc1951_inflate_reader_to_sink(r, it->data_off, (uint64_t)it->comp_size,
                                           max_u, fd_crc_sink, &sc, &written) != 0 ||
            sc.io_err != 0 ||
            (it->uncomp_size != 0U && written != (uint64_t)it->uncomp_size) ||
            (expected_crc != 0U && (~sc.crc) != expected_crc)) {
            rc = -1;
        }
    } else {
        rc = -1;
    }

    if (close(out_fd) != 0) rc = -1;
    if (rc != 0) (void)unlink(dst_path);
    return rc;
}

typedef struct {
    char    path[640];
    uint8_t is_hsp;
} hmos_staged_child_t;

typedef struct {
    char     bundle_name[192];
    char     bundle_type[32];
    char     dir_path[576];
    uint32_t module_cnt;
} hmos_bundle_bucket_t;

typedef struct {
    char                  app_work_dir[448];
    char                  bundle_dir[512];
    char                  hsp_dir[512];
    char                  tmp_dir[512];
    hmos_staged_child_t  *staged;
    hmos_bundle_bucket_t *buckets;
    uint32_t              staged_cnt;
    uint32_t              staged_hap_cnt;
    uint32_t              staged_hsp_cnt;
    uint32_t              bucket_cnt;
    int                   certs_checked;
    int                   needs_bundle_backfill;
} hmos_batch_ctx_t;

static int hmos_batch_init(hmos_batch_ctx_t *b, const char *work_root,
                           int needs_bundle_backfill,
                           char *err_buf, size_t err_cap) {
    memset(b, 0, sizeof(*b));
    b->needs_bundle_backfill = needs_bundle_backfill;
    uint32_t app_seq = __atomic_fetch_add(&g_pkg_tmp_seq, 1U, __ATOMIC_RELAXED);
    if (snprintf(b->app_work_dir, sizeof(b->app_work_dir), "%s/app_work_%ld_%u",
                 work_root, (long)getpid(), app_seq) >= (int)sizeof(b->app_work_dir) ||
        snprintf(b->bundle_dir, sizeof(b->bundle_dir), "%s/haps", b->app_work_dir) >= (int)sizeof(b->bundle_dir) ||
        snprintf(b->hsp_dir, sizeof(b->hsp_dir), "%s/hsps", b->app_work_dir) >= (int)sizeof(b->hsp_dir) ||
        snprintf(b->tmp_dir, sizeof(b->tmp_dir), "%s/tmp", b->app_work_dir) >= (int)sizeof(b->tmp_dir)) {
        set_err(err_buf, err_cap, "staging path too long");
        return -23;
    }
    if (mkdir_p_mode(b->bundle_dir, 0755) != 0 ||
        mkdir_p_mode(b->hsp_dir, 0755) != 0 ||
        mkdir_p_mode(b->tmp_dir, 0755) != 0) {
        cleanup_dir_tree_safe(b->app_work_dir, 0);
        set_err(err_buf, err_cap, "cannot create staging subdirectories");
        return -23;
    }
    b->staged = (hmos_staged_child_t *)calloc(PKG_MAX_APP_CHILDREN, sizeof(hmos_staged_child_t));
    b->buckets = (hmos_bundle_bucket_t *)calloc(PKG_MAX_APP_CHILDREN, sizeof(hmos_bundle_bucket_t));
    if (!b->staged || !b->buckets) {
        free(b->staged);
        free(b->buckets);
        b->staged = NULL;
        b->buckets = NULL;
        cleanup_dir_tree_safe(b->app_work_dir, 0);
        set_err(err_buf, err_cap, "out of memory preparing module batch");
        return -23;
    }
    return 0;
}

static void hmos_batch_cleanup(hmos_batch_ctx_t *b, pkg_direct_result_t *out_res) {
    free(b->buckets);
    free(b->staged);
    b->buckets = NULL;
    b->staged = NULL;
    if (b->app_work_dir[0]) {
        cleanup_dir_tree_safe(b->app_work_dir, 0);
        if (out_res) {
            struct stat st;
            if (lstat(b->app_work_dir, &st) != 0 && errno == ENOENT) {
                out_res->staging_cleaned = 1U;
            } else {
                out_res->staging_cleaned = 0U;
                out_res->has_warnings = 1U;
                if (!out_res->warning_detail[0]) {
                    snprintf(out_res->warning_detail, sizeof(out_res->warning_detail),
                             "staging_dir_cleanup_incomplete");
                }
            }
        }
    }
}

static int hmos_batch_add_raw_module(hmos_batch_ctx_t *b, const pkg_direct_cfg_t *cfg,
                                     const char *cert_dir, const char *raw_p,
                                     const char *orig_name, int ext_hsp,
                                     const char *fallback_bundle,
                                     pkg_direct_result_t *out_res,
                                     char *err_buf, size_t err_cap) {
    pkg_direct_info_t cinfo;
    int irc = inspect_hmos_module_path(raw_p, orig_name, cert_dir,
                                       &cinfo, err_buf, err_cap);
    if (irc != 0) {
        (void)unlink(raw_p);
        return (irc == -6) ? -28 : -23;
    }

    if (b->needs_bundle_backfill && cinfo.bundle_or_pkg[0]) {
        snprintf(out_res->bundle_or_pkg, sizeof(out_res->bundle_or_pkg), "%s", cinfo.bundle_or_pkg);
        b->needs_bundle_backfill = 0;
    }

    int is_hsp = (strcmp(cinfo.module_type, "shared") == 0 || ext_hsp);
    int use_shared_flag = is_inter_app_shared_hsp(is_hsp, cinfo.bundle_type);
    const char *ext = is_hsp ? "hsp" : "hap";
    const char *target_dir = b->hsp_dir;

    if (!use_shared_flag) {
        const char *bname = cinfo.bundle_or_pkg[0] ? cinfo.bundle_or_pkg : out_res->bundle_or_pkg;
        const char *btype = cinfo.bundle_type[0] ? cinfo.bundle_type : "app";
        uint32_t b_idx = b->bucket_cnt;
        for (uint32_t k = 0U; k < b->bucket_cnt; ++k) {
            if (strcmp(b->buckets[k].bundle_name, bname) == 0 &&
                strcmp(b->buckets[k].bundle_type, btype) == 0) {
                b_idx = k;
                break;
            }
        }
        if (b_idx == b->bucket_cnt) {
            if (b_idx >= PKG_MAX_APP_CHILDREN) {
                (void)unlink(raw_p);
                set_err(err_buf, err_cap, "bundle bucket limit exceeded");
                return -23;
            }
            snprintf(b->buckets[b_idx].bundle_name, sizeof(b->buckets[b_idx].bundle_name), "%s", bname);
            snprintf(b->buckets[b_idx].bundle_type, sizeof(b->buckets[b_idx].bundle_type), "%s", btype);
            if (snprintf(b->buckets[b_idx].dir_path, sizeof(b->buckets[b_idx].dir_path),
                         "%s/b_%02u", b->bundle_dir, b_idx) >= (int)sizeof(b->buckets[b_idx].dir_path) ||
                mkdir_p_mode(b->buckets[b_idx].dir_path, 0755) != 0) {
                (void)unlink(raw_p);
                set_err(err_buf, err_cap, "cannot create per-bundle staging directory");
                return -23;
            }
            b->bucket_cnt++;
        }
        b->buckets[b_idx].module_cnt++;
        target_dir = b->buckets[b_idx].dir_path;
    }

    char dst_p[640];
    if (snprintf(dst_p, sizeof(dst_p), "%s/mod_%02u.%s",
                 target_dir, b->staged_cnt, ext) >= (int)sizeof(dst_p)) {
        (void)unlink(raw_p);
        set_err(err_buf, err_cap, "child module staging path too long");
        return -23;
    }

    int can_passthrough = (cinfo.kind == PKG_KIND_HMOS_COMMERCIAL_HAP && cinfo.has_valid_codesign);
    if (can_passthrough) {
        if (rename(raw_p, dst_p) != 0) {
            if (errno != EXDEV || stream_copy_file_64k(raw_p, dst_p) != 0) {
                (void)unlink(raw_p);
                set_err(err_buf, err_cap, "failed staging pre-signed module");
                return -24;
            }
            (void)unlink(raw_p);
        }
        out_res->passthrough_modules++;
    } else {
        if (!b->certs_checked) {
            if (check_sovereign_signing_certs(cert_dir, err_buf, err_cap) != 0) {
                (void)unlink(raw_p);
                return -25;
            }
            b->certs_checked = 1;
        }
        char aln_p[640];
        if (snprintf(aln_p, sizeof(aln_p), "%s/aln_%02u.%s",
                     b->tmp_dir, b->staged_cnt, ext) >= (int)sizeof(aln_p)) {
            (void)unlink(raw_p);
            set_err(err_buf, err_cap, "child temp path too long");
            return -24;
        }

        uint32_t realn = 0U;
        int r1 = pkg_direct_repack_align_4k(raw_p, aln_p, &realn, err_buf, err_cap);
        (void)unlink(raw_p);
        if (r1 != 0) {
            (void)unlink(aln_p);
            return -24;
        }

        const char *child_bundle = cinfo.bundle_or_pkg[0] ? cinfo.bundle_or_pkg : fallback_bundle;
        int r2 = pkg_direct_sign_hmos_module(aln_p, dst_p, cert_dir, child_bundle,
                                             cfg->signing_time_utc, err_buf, err_cap);
        (void)unlink(aln_p);
        if (r2 != 0) {
            return -25;
        }
        out_res->realigned_entries += realn;
        out_res->signed_modules++;
    }

    snprintf(b->staged[b->staged_cnt].path, sizeof(b->staged[b->staged_cnt].path), "%s", dst_p);
    b->staged[b->staged_cnt].is_hsp = use_shared_flag ? 1U : 0U;
    if (use_shared_flag) b->staged_hsp_cnt++;
    else b->staged_hap_cnt++;
    b->staged_cnt++;
    return 0;
}

static int hmos_batch_commit(hmos_batch_ctx_t *b, const pkg_direct_cfg_t *cfg,
                             pkg_direct_result_t *out_res,
                             char *err_buf, size_t err_cap) {
    if (b->staged_cnt == 0U) {
        set_err(err_buf, err_cap, "no installable .hap/.hsp modules found");
        return -23;
    }

    for (uint32_t idx = 0U; idx < b->staged_cnt; ++idx) {
        if (!b->staged[idx].is_hsp) continue;
        const char *hsp_argv[] = { "/system/bin/bm", "install", "-r", "-s", b->staged[idx].path, "-u", "100", NULL };
        if (run_subproc_cmd(cfg, hsp_argv) != 0) {
            set_err(err_buf, err_cap, "bm install -s child HSP failed");
            return -26;
        }
        out_res->bm_invocations++;
    }

    for (uint32_t bi = 0U; bi < b->bucket_cnt; ++bi) {
        const char *hap_argv[] = { "/system/bin/bm", "install", "-r", "-p", b->buckets[bi].dir_path, "-u", "100", NULL };
        if (run_subproc_cmd(cfg, hap_argv) != 0) {
            set_err(err_buf, err_cap, "bm install multi-HAP directory failed");
            return -27;
        }
        out_res->bm_invocations++;
    }

    const char *reported_dir = (b->bucket_cnt > 0U) ? b->buckets[0].dir_path : b->hsp_dir;
    snprintf(out_res->staged_output_path, sizeof(out_res->staged_output_path), "%.*s",
             (int)(sizeof(out_res->staged_output_path) - 1U), reported_dir);
    return 0;
}

static int has_dotdot_path_segment(const char *p) {
    if (!p) return 0;
    const char *s = p;
    while (*s) {
        if (s[0] == '.' && s[1] == '.' && (s[2] == '/' || s[2] == '\0')) {
            if (s == p || s[-1] == '/') return 1;
        }
        s++;
    }
    return 0;
}

static int cmp_str_ptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

#ifdef DIJUN_PKG_DIRECT_UNIT_TEST
static int g_test_fail_root_open_errno = 0;
static const char *g_test_stage_anchor_root = NULL;

void pkg_direct_test_set_root_open_errno(int err_no) {
    g_test_fail_root_open_errno = err_no;
}

void pkg_direct_test_set_stage_anchor_root(const char *stage_root) {
    g_test_stage_anchor_root = stage_root;
}
#endif

static int open_walk_root(const char *path, int flags) {
#ifdef DIJUN_PKG_DIRECT_UNIT_TEST
    if (g_test_fail_root_open_errno != 0 && strcmp(path, "/") == 0) {
        errno = g_test_fail_root_open_errno;
        return -1;
    }
#endif
    return open(path, flags);
}

static int normalize_abs_no_dotdot(const char *path, char *out, size_t out_cap) {
    if (!path || path[0] != '/' || !out || out_cap < 2U) return -1;
    size_t len = strlen(path);
    if (len >= out_cap) return -1;
    size_t oi = 0U;
    out[oi++] = '/';
    const char *p = path + 1;
    while (*p != '\0') {
        while (*p == '/') p++;
        if (*p == '\0') break;
        const char *start = p;
        while (*p != '\0' && *p != '/') p++;
        size_t slen = (size_t)(p - start);
        if (slen == 0U || slen > 255U) return -1;
        if (slen == 1U && start[0] == '.') return -1;
        if (slen == 2U && start[0] == '.' && start[1] == '.') return -1;
        if (oi > 1U) {
            if (oi + 1U >= out_cap) return -1;
            out[oi++] = '/';
        }
        if (oi + slen >= out_cap) return -1;
        memcpy(out + oi, start, slen);
        oi += slen;
    }
    out[oi] = '\0';
    return 0;
}

static int has_accessible_symlink_prefix(const char *abs_norm) {
    char buf[PATH_MAX];
    size_t len = strlen(abs_norm);
    if (len < 2U || abs_norm[0] != '/' || len >= sizeof(buf)) return 0;
    memcpy(buf, abs_norm, len + 1U);
    for (size_t i = 1U; i < len; ++i) {
        if (buf[i] != '/') continue;
        buf[i] = '\0';
        struct stat st;
        if (lstat(buf, &st) == 0 && S_ISLNK(st.st_mode)) {
            return 1;
        }
        buf[i] = '/';
    }
    return 0;
}

static int open_anchor_dir_nofollow(const char *anchor_norm, int exact_match,
                                    char *err_buf, size_t err_cap) {
    if (has_accessible_symlink_prefix(anchor_norm)) {
        set_err(err_buf, err_cap, "install directory symlink (or parent symlink) rejected");
        return -2;
    }
    int flags = exact_match
                    ? (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
                    : (O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int afd = open(anchor_norm, flags);
    int ae = errno;
    if (afd < 0) {
        if (ae == ENOTDIR) {
            struct stat lst;
            if (lstat(anchor_norm, &lst) == 0 && S_ISLNK(lst.st_mode)) {
                ae = ELOOP;
            }
        }
        if (ae == ELOOP) {
            set_err(err_buf, err_cap, "install directory symlink (or parent symlink) rejected");
        } else if (ae == ENOTDIR) {
            set_err(err_buf, err_cap, "install directory must be a real directory (symlinks rejected)");
        } else {
            set_err(err_buf, err_cap, "cannot anchor install directory walk");
        }
        return -2;
    }
    struct stat ast;
    if (fstat(afd, &ast) != 0 || !S_ISDIR(ast.st_mode)) {
        close(afd);
        set_err(err_buf, err_cap,
                exact_match
                    ? "install directory must be a real directory (symlinks rejected)"
                    : "install directory symlink (or parent symlink) rejected");
        return -2;
    }
    return afd;
}

static int open_dir_nofollow_walk(const char *dir_path,
                                  const char *const *anchor_roots, size_t anchor_count,
                                  char *err_buf, size_t err_cap) {
    if (!dir_path || !dir_path[0]) {
        set_err(err_buf, err_cap, "install directory path is empty");
        return -2;
    }
    char clean_dir[PATH_MAX];
    size_t dlen = strlen(dir_path);
    if (dlen >= sizeof(clean_dir)) {
        set_err(err_buf, err_cap, "install directory path too long");
        return -2;
    }
    memcpy(clean_dir, dir_path, dlen + 1U);
    while (dlen > 1U && clean_dir[dlen - 1U] == '/') {
        clean_dir[--dlen] = '\0';
    }
    if (has_dotdot_path_segment(clean_dir)) {
        set_err(err_buf, err_cap, "install directory path traversal rejected");
        return -2;
    }

    int is_abs = (clean_dir[0] == '/');
    const char *p = is_abs ? (clean_dir + 1) : clean_dir;
    char clean_norm[PATH_MAX];
    int cur_fd = open_walk_root(is_abs ? "/" : ".",
                                O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int saved_root_e = errno;
    if (cur_fd < 0) {
        if (is_abs && (saved_root_e == EACCES || saved_root_e == EPERM) &&
            anchor_roots && anchor_count > 0U) {
            if (normalize_abs_no_dotdot(clean_dir, clean_norm, sizeof(clean_norm)) != 0) {
                set_err(err_buf, err_cap, "cannot anchor install directory walk");
                return -2;
            }
            for (size_t i = 0U; i < anchor_count; ++i) {
                const char *cand = anchor_roots[i];
                if (!cand || !cand[0]) {
                    continue;
                }
                char anchor_norm[PATH_MAX];
                if (normalize_abs_no_dotdot(cand, anchor_norm, sizeof(anchor_norm)) != 0) {
                    set_err(err_buf, err_cap, "cannot anchor install directory walk");
                    return -2;
                }
                size_t alen = strlen(anchor_norm);
                if (alen <= 1U) {
                    set_err(err_buf, err_cap, "cannot anchor install directory walk");
                    return -2;
                }
                if (strcmp(clean_norm, anchor_norm) == 0) {
                    return open_anchor_dir_nofollow(anchor_norm, 1, err_buf, err_cap);
                }
                if (strncmp(clean_norm, anchor_norm, alen) == 0 &&
                    clean_norm[alen] == '/') {
                    cur_fd = open_anchor_dir_nofollow(anchor_norm, 0, err_buf, err_cap);
                    if (cur_fd < 0) {
                        return -2;
                    }
                    p = clean_norm + alen + 1;
                    break;
                }
            }
        }
        if (cur_fd < 0) {
            set_err(err_buf, err_cap, "cannot anchor install directory walk");
            return -2;
        }
    }

    size_t seg_count = 0U;
    while (*p != '\0') {
        while (*p == '/') p++;
        if (*p == '\0') break;
        const char *start = p;
        while (*p != '\0' && *p != '/') p++;
        size_t slen = (size_t)(p - start);
        const char *rest = p;
        while (*rest == '/') rest++;
        int is_leaf = (*rest == '\0');
        if (slen == 0U || slen > 255U) {
            close(cur_fd);
            set_err(err_buf, err_cap, "invalid path component in install directory");
            return -2;
        }
        char seg[256];
        memcpy(seg, start, slen);
        seg[slen] = '\0';
        if (strcmp(seg, ".") == 0 || strcmp(seg, "..") == 0) {
            close(cur_fd);
            set_err(err_buf, err_cap, "install directory path traversal or dot segment rejected");
            return -2;
        }
        int seg_flags = is_leaf
                            ? (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
                            : (O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int next_fd = openat(cur_fd, seg, seg_flags);
        int saved_e = errno;
        if (next_fd < 0) {
            if (saved_e == ENOTDIR) {
                struct stat sst;
                if (fstatat(cur_fd, seg, &sst, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISLNK(sst.st_mode)) {
                    saved_e = ELOOP;
                }
            }
            close(cur_fd);
            if (saved_e == ELOOP) {
                set_err(err_buf, err_cap, "install directory symlink (or parent symlink) rejected");
            } else if (saved_e == ENOTDIR) {
                set_err(err_buf, err_cap, "install directory must be a real directory (symlinks rejected)");
            } else {
                set_err(err_buf, err_cap, "install directory does not exist or cannot be safely opened");
            }
            return -2;
        }
        close(cur_fd);
        cur_fd = next_fd;
        seg_count++;
    }

    if (is_abs && seg_count == 0U) {
        close(cur_fd);
        set_err(err_buf, err_cap, "root directory cannot be installed");
        return -2;
    }
    struct stat st;
    if (fstat(cur_fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        close(cur_fd);
        set_err(err_buf, err_cap, "install directory must be a real directory (symlinks rejected)");
        return -2;
    }
    return cur_fd;
}

static int indir_validate_filename(const char *name) {
    if (!name || !name[0] || name[0] == '.') return -1;
    size_t len = strlen(name);
    if (len < 5U || len > 180U) return -1;
    if (strstr(name, "..") != NULL) return -1;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
            return -1;
        }
    }
    if (!has_suffix_icase(name, ".hap") && !has_suffix_icase(name, ".hsp")) {
        return -1;
    }
    return 0;
}

static void indir_unlink_regular_files_only(const char *dir_path) {
    if (!dir_path || !dir_path[0]) return;
    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (dfd < 0) return;
    DIR *d = fdopendir(dfd);
    if (!d) {
        close(dfd);
        return;
    }
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        struct stat st;
        if (fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (!S_ISDIR(st.st_mode)) {
            (void)unlinkat(dirfd(d), de->d_name, 0);
        }
    }
    closedir(d);
}

int pkg_direct_install_dir_fd(const pkg_direct_cfg_t *cfg, int dir_fd, const char *display_path,
                              pkg_direct_result_t *out_res,
                              char *err_buf, size_t err_cap) {
    (void)display_path;
    if (err_buf && err_cap > 0U) err_buf[0] = '\0';
    if (!cfg || dir_fd < 0 || !out_res) {
        set_err(err_buf, err_cap, "invalid directory fd install arguments");
        return -1;
    }
    memset(out_res, 0, sizeof(*out_res));
    out_res->kind = PKG_KIND_HMOS_MULTI_APP;

    struct stat dst;
    if (fstat(dir_fd, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        set_err(err_buf, err_cap, "install directory fd must reference a real directory");
        return -2;
    }
    /* Duplicate via openat(".") so caller keeps ownership and dir offset stays untouched. */
    int scan_fd = openat(dir_fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (scan_fd < 0) {
        set_err(err_buf, err_cap, "cannot safely open install directory descriptor");
        return -2;
    }
    DIR *dp = fdopendir(scan_fd);
    if (!dp) {
        close(scan_fd);
        set_err(err_buf, err_cap, "cannot enumerate install directory");
        return -2;
    }

    char **mod_names = (char **)calloc(PKG_MAX_APP_CHILDREN, sizeof(char *));
    if (!mod_names) {
        closedir(dp);
        set_err(err_buf, err_cap, "out of memory scanning install directory");
        return -3;
    }
    size_t mod_cnt = 0U;
    int scan_rc = 0;
    struct dirent *de = NULL;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        size_t nlen = strlen(de->d_name);
        if (nlen == 0U || nlen > 255U || strchr(de->d_name, '/') != NULL ||
            strcmp(de->d_name, "..") == 0) {
            set_err(err_buf, err_cap, "unsafe entry name rejected in install directory");
            scan_rc = -2;
            break;
        }
        struct stat est;
        if (fstatat(dirfd(dp), de->d_name, &est, AT_SYMLINK_NOFOLLOW) != 0) {
            set_err(err_buf, err_cap, "failed stat on install directory entry");
            scan_rc = -2;
            break;
        }
        if (S_ISLNK(est.st_mode)) {
            set_err(err_buf, err_cap, "symlink rejected inside install directory");
            scan_rc = -2;
            break;
        }
        if (S_ISDIR(est.st_mode)) {
            set_err(err_buf, err_cap, "subdirectory rejected inside install directory");
            scan_rc = -2;
            break;
        }
        if (!S_ISREG(est.st_mode)) {
            set_err(err_buf, err_cap, "non-regular file (FIFO/device/socket) rejected inside install directory");
            scan_rc = -2;
            break;
        }
        if (indir_validate_filename(de->d_name) != 0) {
            set_err(err_buf, err_cap, "--in-dir allows only safe regular .hap/.hsp files");
            scan_rc = -4;
            break;
        }
        if (mod_cnt >= PKG_MAX_APP_CHILDREN) {
            set_err(err_buf, err_cap, "install directory exceeds maximum supported module count (64)");
            scan_rc = -23;
            break;
        }
        mod_names[mod_cnt] = (char *)malloc(nlen + 1U);
        if (!mod_names[mod_cnt]) {
            set_err(err_buf, err_cap, "out of memory recording module filename");
            scan_rc = -3;
            break;
        }
        memcpy(mod_names[mod_cnt], de->d_name, nlen + 1U);
        mod_cnt++;
    }

    if (scan_rc == 0 && mod_cnt == 0U) {
        set_err(err_buf, err_cap, "install directory contains no installable .hap/.hsp modules");
        scan_rc = -23;
    }
    if (scan_rc != 0) {
        for (size_t i = 0U; i < mod_cnt; ++i) free(mod_names[i]);
        free(mod_names);
        closedir(dp);
        return scan_rc;
    }

    qsort(mod_names, mod_cnt, sizeof(char *), cmp_str_ptr);
    for (size_t i = 0U; i < mod_cnt; ++i) {
        for (size_t j = i + 1U; j < mod_cnt; ++j) {
            if (streq_icase(mod_names[i], mod_names[j])) {
                for (size_t k = 0U; k < mod_cnt; ++k) free(mod_names[k]);
                free(mod_names);
                closedir(dp);
                set_err(err_buf, err_cap, "--in-dir contains case-insensitive duplicate filename");
                return -4;
            }
        }
    }

    const char *cert_dir = (cfg->cert_dir && cfg->cert_dir[0])
                               ? cfg->cert_dir
                               : "/data/service/el1/public/dijun_hap_installd/certs";
    const char *work_root = (cfg->work_root && cfg->work_root[0])
                                ? cfg->work_root
                                : "/data/service/el1/public/dijun_pkg_stage";
    if (mkdir_p_mode(work_root, 0755) != 0) {
        for (size_t i = 0U; i < mod_cnt; ++i) free(mod_names[i]);
        free(mod_names);
        closedir(dp);
        set_err(err_buf, err_cap, "cannot create staging directory");
        return -3;
    }

    /* Fixed reusable bucket dir (<work_root>/indir_b00) pre-created by init on device:
     * guarantees zero dir:rmdir SELinux AVC on Enforcing=1 while host tests clean up cleanly. */
    char bucket_dir[512];
    if (snprintf(bucket_dir, sizeof(bucket_dir), "%s/indir_b00", work_root) >= (int)sizeof(bucket_dir)) {
        for (size_t i = 0U; i < mod_cnt; ++i) free(mod_names[i]);
        free(mod_names);
        closedir(dp);
        set_err(err_buf, err_cap, "--in-dir work bucket path too long");
        return -3;
    }
    int created_bucket_dir = 0;
    if (mkdir(bucket_dir, 0755) == 0) {
        created_bucket_dir = 1;
    } else if (errno == EEXIST) {
        int bchk = open(bucket_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (bchk < 0) {
            for (size_t i = 0U; i < mod_cnt; ++i) free(mod_names[i]);
            free(mod_names);
            closedir(dp);
            set_err(err_buf, err_cap, "--in-dir bucket_dir is not a real directory");
            return -3;
        }
        close(bchk);
    } else {
        for (size_t i = 0U; i < mod_cnt; ++i) free(mod_names[i]);
        free(mod_names);
        closedir(dp);
        set_err(err_buf, err_cap, "cannot create --in-dir bucket directory");
        return -3;
    }
    indir_unlink_regular_files_only(bucket_dir);

    typedef struct {
        char    path[640];
        uint8_t is_inter_app_hsp;
    } indir_staged_t;

    indir_staged_t *staged = (indir_staged_t *)calloc(PKG_MAX_APP_CHILDREN, sizeof(*staged));
    if (!staged) {
        for (size_t i = 0U; i < mod_cnt; ++i) free(mod_names[i]);
        free(mod_names);
        closedir(dp);
#ifndef __OHOS__
        if (created_bucket_dir) (void)rmdir(bucket_dir);
#endif
        set_err(err_buf, err_cap, "out of memory staging --in-dir modules");
        return -23;
    }

    int rc = 0;
    uint32_t staged_cnt = 0U;
    uint32_t bucket_mod_cnt = 0U;
    uint32_t entry_mod_cnt = 0U;
    int certs_checked = 0;
    pkg_direct_kind_t first_kind = PKG_KIND_INVALID;
    char primary_bundle[192] = "";
    char first_shsp_bundle[192] = "";
    uint32_t seq = __atomic_fetch_add(&g_pkg_tmp_seq, 1U, __ATOMIC_RELAXED);

    /* Phase 1: Pinned openat + bounded stream copy + full pre-flight inspect + stage to work_root */
    for (size_t i = 0U; i < mod_cnt; ++i) {
        int ext_hsp = has_suffix_icase(mod_names[i], ".hsp");
        int mfd = openat(dirfd(dp), mod_names[i], O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (mfd < 0) {
            set_err(err_buf, err_cap, "failed safely opening module in install directory");
            rc = -23;
            goto indir_cleanup;
        }
        struct stat mst;
        if (fstat(mfd, &mst) != 0 || !S_ISREG(mst.st_mode) || mst.st_size < 22 ||
            (uint64_t)mst.st_size > PKG_MAX_ARCHIVE_BYTES) {
            close(mfd);
            set_err(err_buf, err_cap, "module file invalid or exceeds 4095 MiB limit");
            rc = -23;
            goto indir_cleanup;
        }
        char raw_p[640];
        if (snprintf(raw_p, sizeof(raw_p), "%s/indir_raw_%ld_%u_%02zu.%s",
                     work_root, (long)getpid(), seq, i, ext_hsp ? "hsp" : "hap") >= (int)sizeof(raw_p)) {
            close(mfd);
            set_err(err_buf, err_cap, "--in-dir raw temp path too long");
            rc = -24;
            goto indir_cleanup;
        }
        int cp_rc = stream_copy_fd_to_file_64k(mfd, raw_p);
        close(mfd);
        if (cp_rc != 0) {
            (void)unlink(raw_p);
            set_err(err_buf, err_cap, "failed staging module from install directory");
            rc = -23;
            goto indir_cleanup;
        }

        pkg_direct_info_t cinfo;
        int irc = inspect_hmos_module_path(raw_p, mod_names[i], cert_dir,
                                           &cinfo, err_buf, err_cap);
        if (irc != 0) {
            (void)unlink(raw_p);
            rc = (irc == -6) ? -28 : -23;
            goto indir_cleanup;
        }
        if (cinfo.has_code_protect_enc) {
            (void)unlink(raw_p);
            set_err(err_buf, err_cap, "CODE_PROTECT_ENCRYPTED module rejected in --in-dir");
            rc = -28;
            goto indir_cleanup;
        }
        if (cinfo.kind != PKG_KIND_HMOS_COMMERCIAL_HAP &&
            cinfo.kind != PKG_KIND_HMOS_SIDELOAD_HAP &&
            cinfo.kind != PKG_KIND_HMOS_SIDELOAD_HSP) {
            (void)unlink(raw_p);
            set_err(err_buf, err_cap, "--in-dir contains unsupported module kind");
            rc = -23;
            goto indir_cleanup;
        }
        if (!cinfo.bundle_or_pkg[0]) {
            (void)unlink(raw_p);
            set_err(err_buf, err_cap, "--in-dir module missing bundleName");
            rc = -23;
            goto indir_cleanup;
        }
        if (first_kind == PKG_KIND_INVALID) first_kind = cinfo.kind;

        int is_hsp = (strcmp(cinfo.module_type, "shared") == 0 || ext_hsp);
        int use_shared_flag = is_inter_app_shared_hsp(is_hsp, cinfo.bundle_type);
        const char *ext = is_hsp ? "hsp" : "hap";

        if (use_shared_flag) {
            if (!first_shsp_bundle[0]) {
                snprintf(first_shsp_bundle, sizeof(first_shsp_bundle), "%s", cinfo.bundle_or_pkg);
            }
        } else {
            if (!primary_bundle[0]) {
                snprintf(primary_bundle, sizeof(primary_bundle), "%s", cinfo.bundle_or_pkg);
            } else if (strcmp(primary_bundle, cinfo.bundle_or_pkg) != 0) {
                (void)unlink(raw_p);
                set_err(err_buf, err_cap,
                        "--in-dir contains mixed bundleName non-shared modules (Fail-Closed)");
                rc = -23;
                goto indir_cleanup;
            }
            if (strcmp(cinfo.module_type, "entry") == 0) {
                entry_mod_cnt++;
                if (entry_mod_cnt > 1U) {
                    (void)unlink(raw_p);
                    set_err(err_buf, err_cap, "--in-dir contains duplicate entry modules");
                    rc = -23;
                    goto indir_cleanup;
                }
            }
        }

        char dst_p[640];
        if (use_shared_flag) {
            if (snprintf(dst_p, sizeof(dst_p), "%s/indir_shsp_%ld_%u_%02zu.hsp",
                         work_root, (long)getpid(), seq, i) >= (int)sizeof(dst_p)) {
                (void)unlink(raw_p);
                set_err(err_buf, err_cap, "--in-dir shared HSP staging path too long");
                rc = -23;
                goto indir_cleanup;
            }
        } else {
            if (snprintf(dst_p, sizeof(dst_p), "%s/mod_%02zu.%s",
                         bucket_dir, i, ext) >= (int)sizeof(dst_p)) {
                (void)unlink(raw_p);
                set_err(err_buf, err_cap, "--in-dir module staging path too long");
                rc = -23;
                goto indir_cleanup;
            }
        }

        int can_passthrough = (cinfo.kind == PKG_KIND_HMOS_COMMERCIAL_HAP && cinfo.has_valid_codesign);
        if (can_passthrough) {
            if (rename(raw_p, dst_p) != 0) {
                if (errno != EXDEV || stream_copy_file_64k(raw_p, dst_p) != 0) {
                    (void)unlink(raw_p);
                    (void)unlink(dst_p);
                    set_err(err_buf, err_cap, "failed staging pre-signed module from --in-dir");
                    rc = -24;
                    goto indir_cleanup;
                }
                (void)unlink(raw_p);
            }
            out_res->passthrough_modules++;
        } else {
            if (!certs_checked) {
                if (check_sovereign_signing_certs(cert_dir, err_buf, err_cap) != 0) {
                    (void)unlink(raw_p);
                    rc = -25;
                    goto indir_cleanup;
                }
                certs_checked = 1;
            }
            char aln_p[640];
            if (snprintf(aln_p, sizeof(aln_p), "%s/indir_aln_%ld_%u_%02zu.%s",
                         work_root, (long)getpid(), seq, i, ext) >= (int)sizeof(aln_p)) {
                (void)unlink(raw_p);
                set_err(err_buf, err_cap, "--in-dir aligned temp path too long");
                rc = -24;
                goto indir_cleanup;
            }
            uint32_t realn = 0U;
            int r1 = pkg_direct_repack_align_4k(raw_p, aln_p, &realn, err_buf, err_cap);
            (void)unlink(raw_p);
            if (r1 != 0) {
                (void)unlink(aln_p);
                rc = -24;
                goto indir_cleanup;
            }
            int s2 = pkg_direct_sign_hmos_module(aln_p, dst_p, cert_dir, cinfo.bundle_or_pkg,
                                                 cfg->signing_time_utc, err_buf, err_cap);
            (void)unlink(aln_p);
            if (s2 != 0) {
                (void)unlink(dst_p);
                rc = -25;
                goto indir_cleanup;
            }
            out_res->realigned_entries += realn;
            out_res->signed_modules++;
        }

        snprintf(staged[staged_cnt].path, sizeof(staged[staged_cnt].path), "%s", dst_p);
        staged[staged_cnt].is_inter_app_hsp = use_shared_flag ? 1U : 0U;
        staged_cnt++;
        if (!use_shared_flag) bucket_mod_cnt++;
    }

    out_res->kind = (mod_cnt > 1U) ? PKG_KIND_HMOS_MULTI_APP : first_kind;
    snprintf(out_res->bundle_or_pkg, sizeof(out_res->bundle_or_pkg), "%s",
             primary_bundle[0] ? primary_bundle : first_shsp_bundle);

    /* Phase 2: Atomic installation: inter-app shared HSPs first (-s), then bundle bucket (-p) */
    for (uint32_t idx = 0U; idx < staged_cnt; ++idx) {
        if (!staged[idx].is_inter_app_hsp) continue;
        const char *hsp_argv[] = { "/system/bin/bm", "install", "-r", "-s", staged[idx].path, "-u", "100", NULL };
        if (run_subproc_cmd(cfg, hsp_argv) != 0) {
            set_err(err_buf, err_cap, "bm install -s inter-app HSP failed");
            rc = -26;
            goto indir_cleanup;
        }
        out_res->bm_invocations++;
    }

    if (bucket_mod_cnt > 0U) {
        const char *hap_argv[] = { "/system/bin/bm", "install", "-r", "-p", bucket_dir, "-u", "100", NULL };
        if (run_subproc_cmd(cfg, hap_argv) != 0) {
            set_err(err_buf, err_cap, "bm install -p multi-module directory failed");
            rc = -27;
            goto indir_cleanup;
        }
        out_res->bm_invocations++;
    }

    snprintf(out_res->staged_output_path, sizeof(out_res->staged_output_path), "%.*s",
             (int)(sizeof(out_res->staged_output_path) - 1U),
             (bucket_mod_cnt > 0U) ? bucket_dir : work_root);

indir_cleanup:
    for (size_t i = 0U; i < mod_cnt; ++i) free(mod_names[i]);
    free(mod_names);
    closedir(dp);
    for (uint32_t idx = 0U; idx < staged_cnt; ++idx) {
        if (staged[idx].path[0]) (void)unlink(staged[idx].path);
    }
    indir_unlink_regular_files_only(bucket_dir);
#ifndef __OHOS__
    if (created_bucket_dir) (void)rmdir(bucket_dir);
#else
    (void)created_bucket_dir;
#endif
    out_res->staging_cleaned = 1U;
    free(staged);
    return rc;
}

int pkg_direct_install_dir(const pkg_direct_cfg_t *cfg, const char *dir_path,
                           pkg_direct_result_t *out_res,
                           char *err_buf, size_t err_cap) {
    if (err_buf && err_cap > 0U) err_buf[0] = '\0';
    if (!cfg || !dir_path || !dir_path[0] || !out_res) {
        set_err(err_buf, err_cap, "invalid directory install arguments");
        return -1;
    }
    memset(out_res, 0, sizeof(*out_res));
    out_res->kind = PKG_KIND_HMOS_MULTI_APP;
    const char *stage_anchor = "/data/service/el1/public/dijun_pkg_stage";
#ifdef DIJUN_PKG_DIRECT_UNIT_TEST
    if (g_test_stage_anchor_root && g_test_stage_anchor_root[0]) {
        stage_anchor = g_test_stage_anchor_root;
    }
#endif
    const char *anchor_roots[2];
    size_t anchor_count = 0U;
    if (cfg->work_root && cfg->work_root[0]) {
        anchor_roots[anchor_count++] = cfg->work_root;
    }
    anchor_roots[anchor_count++] = stage_anchor;
    int dfd = open_dir_nofollow_walk(dir_path, anchor_roots, anchor_count, err_buf, err_cap);
    if (dfd < 0) {
        return dfd;
    }
    int rc = pkg_direct_install_dir_fd(cfg, dfd, dir_path, out_res, err_buf, err_cap);
    close(dfd);
    return rc;
}

static int pkg_direct_install_fd_impl(const pkg_direct_cfg_t *cfg, int pkg_fd,
                                      const char *display_path, const char *orig_path_opt,
                                      pkg_direct_result_t *out_res,
                                      char *err_buf, size_t err_cap) {
    if (err_buf && err_cap > 0U) err_buf[0] = '\0';
    if (!cfg || pkg_fd < 0 || !out_res) return -1;
    memset(out_res, 0, sizeof(*out_res));

    struct stat pkg_st;
    if (fstat(pkg_fd, &pkg_st) != 0 || !S_ISREG(pkg_st.st_mode)) {
        set_err(err_buf, err_cap, "package fd must reference a regular file");
        return -2;
    }
    if (pkg_st.st_size < 22 || (uint64_t)pkg_st.st_size > PKG_MAX_ARCHIVE_BYTES) {
        set_err(err_buf, err_cap, "package size invalid or exceeds 4095 MiB (4,293,918,720 B) limit");
        return -2;
    }
    uint64_t pkg_sz = (uint64_t)pkg_st.st_size;
    const char *hint = display_path ? display_path : "";

    const char *cert_dir = (cfg->cert_dir && cfg->cert_dir[0])
                               ? cfg->cert_dir
                               : "/data/service/el1/public/dijun_hap_installd/certs";
    const char *work_root = (cfg->work_root && cfg->work_root[0])
                                ? cfg->work_root
                                : "/data/service/el1/public/dijun_pkg_stage";

    pkg_direct_info_t info;
    if (pkg_direct_inspect_fd(pkg_fd, hint, cert_dir, &info, err_buf, err_cap) != 0) {
        return -2;
    }
    out_res->kind = info.kind;
    snprintf(out_res->bundle_or_pkg, sizeof(out_res->bundle_or_pkg), "%s", info.bundle_or_pkg);

    if (mkdir_p_mode(work_root, 0755) != 0) {
        set_err(err_buf, err_cap, "cannot create staging directory");
        return -3;
    }

    /* Route 1: Commercial / pre-signed .hap or .hsp (incl. atomicService) -> stage pinned fd -> bm install */
    if (info.kind == PKG_KIND_HMOS_COMMERCIAL_HAP) {
        int is_hsp = (strcmp(info.module_type, "shared") == 0 || has_suffix_icase(hint, ".hsp"));
        int use_shared_flag = is_inter_app_shared_hsp(is_hsp, info.bundle_type);
        const char *flag = use_shared_flag ? "-s" : "-p";
        const char *ext = is_hsp ? "hsp" : "hap";
        uint32_t seq = __atomic_fetch_add(&g_pkg_tmp_seq, 1U, __ATOMIC_RELAXED);
        char staged_p[640];
        if (snprintf(staged_p, sizeof(staged_p), "%s/pass_%ld_%u.%s",
                     work_root, (long)getpid(), seq, ext) >= (int)sizeof(staged_p)) {
            set_err(err_buf, err_cap, "staging path too long");
            return -10;
        }
        if (lseek(pkg_fd, 0, SEEK_SET) < 0 ||
            stream_copy_fd_to_file_64k_bounded(pkg_fd, staged_p, PKG_MAX_ARCHIVE_BYTES) != 0) {
            set_err(err_buf, err_cap, "failed staging pre-signed package from pinned fd");
            return -10;
        }
        const char *argv[] = { "/system/bin/bm", "install", "-r", flag, staged_p, "-u", "100", NULL };
        int bm_rc = run_subproc_cmd(cfg, argv);
        (void)unlink(staged_p);
        out_res->staging_cleaned = 1U;
        if (bm_rc != 0) {
            set_err(err_buf, err_cap, use_shared_flag ? "bm install -s commercial HSP failed"
                                                      : "bm install commercial HAP/in-app HSP failed");
            return -10;
        }
        out_res->bm_invocations = 1U;
        out_res->passthrough_modules = 1U;
        snprintf(out_res->staged_output_path, sizeof(out_res->staged_output_path), "%.*s",
                 (int)(sizeof(out_res->staged_output_path) - 1U), staged_p);
        return 0;
    }

    /* Route 2 & 3: Open-source / unsigned / unaligned .hap or .hsp (incl. unsigned atomicService) */
    if (info.kind == PKG_KIND_HMOS_SIDELOAD_HAP || info.kind == PKG_KIND_HMOS_SIDELOAD_HSP) {
        if (check_sovereign_signing_certs(cert_dir, err_buf, err_cap) != 0) {
            return -12;
        }
        const char *ext = (info.kind == PKG_KIND_HMOS_SIDELOAD_HSP) ? "hsp" : "hap";
        uint32_t seq = __atomic_fetch_add(&g_pkg_tmp_seq, 1U, __ATOMIC_RELAXED);
        char aligned_p[640], signed_p[640];
        if (snprintf(aligned_p, sizeof(aligned_p), "%s/aligned_%ld_%u.%s",
                     work_root, (long)getpid(), seq, ext) >= (int)sizeof(aligned_p) ||
            snprintf(signed_p, sizeof(signed_p), "%s/signed_%ld_%u.%s",
                     work_root, (long)getpid(), seq, ext) >= (int)sizeof(signed_p)) {
            set_err(err_buf, err_cap, "staging path too long");
            return -11;
        }

        uint32_t realigned = 0U;
        if (repack_align_4k_fd(pkg_fd, pkg_sz, aligned_p, &realigned, err_buf, err_cap) != 0) {
            (void)unlink(aligned_p);
            return -11;
        }
        if (pkg_direct_sign_hmos_module(aligned_p, signed_p, cert_dir, info.bundle_or_pkg,
                                        cfg->signing_time_utc, err_buf, err_cap) != 0) {
            (void)unlink(aligned_p);
            (void)unlink(signed_p);
            return -12;
        }
        (void)unlink(aligned_p);
        out_res->realigned_entries = realigned;
        out_res->signed_modules = 1U;
        snprintf(out_res->staged_output_path, sizeof(out_res->staged_output_path), "%.*s",
                 (int)(sizeof(out_res->staged_output_path) - 1U), signed_p);

        int bm_rc = 0;
        int use_shared_flag = is_inter_app_shared_hsp(info.kind == PKG_KIND_HMOS_SIDELOAD_HSP,
                                                      info.bundle_type);
        if (use_shared_flag) {
            const char *argv[] = { "/system/bin/bm", "install", "-r", "-s", signed_p, "-u", "100", NULL };
            if (run_subproc_cmd(cfg, argv) != 0) {
                set_err(err_buf, err_cap, "bm install -s HSP failed");
                bm_rc = -13;
            }
        } else {
            const char *argv[] = { "/system/bin/bm", "install", "-r", "-p", signed_p, "-u", "100", NULL };
            if (run_subproc_cmd(cfg, argv) != 0) {
                set_err(err_buf, err_cap, "bm install signed HAP failed");
                bm_rc = -14;
            }
        }
        (void)unlink(signed_p);
        out_res->staging_cleaned = 1U;
        if (bm_rc != 0) {
            return bm_rc;
        }
        out_res->bm_invocations = 1U;
        return 0;
    }

    /* Route 4: Streaming Multi-module .app archive (reads directly from pinned pkg_fd via pread) */
    if (info.kind == PKG_KIND_HMOS_MULTI_APP) {
        hap_reader_t app_r;
        hap_fd_reader_ctx_t app_fctx;
        hap_reader_init_fd(&app_r, &app_fctx, pkg_fd, pkg_sz);

        hap_layout_t lay;
        if (hap_parse_layout_reader(&app_r, &lay) != 0) {
            set_err(err_buf, err_cap, "invalid .app ZIP layout");
            return -21;
        }
        zip_cd_list_t cd_list;
        if (parse_cd_items_reader(&app_r, &lay, &cd_list, err_buf, err_cap) != 0) {
            return -22;
        }

        hmos_batch_ctx_t batch;
        int init_needs_backfill = (strcmp(out_res->bundle_or_pkg, "com.ohos.app.bundle") == 0 ||
                                   out_res->bundle_or_pkg[0] == '\0') ? 1 : 0;
        int r4_rc = hmos_batch_init(&batch, work_root, init_needs_backfill, err_buf, err_cap);
        if (r4_rc != 0) {
            free_cd_list(&cd_list);
            return r4_rc;
        }

        uint8_t *io_buf = (uint8_t *)malloc(PKG_STREAM_CHUNK_BYTES);
        if (!io_buf) {
            hmos_batch_cleanup(&batch, out_res);
            free_cd_list(&cd_list);
            set_err(err_buf, err_cap, "out of memory preparing .app children");
            return -23;
        }

        for (size_t i = 0U; i < cd_list.count; ++i) {
            const char *cname_entry = cd_item_name(&cd_list, i);
            size_t cname_len = cd_list.items[i].name_len;
            int ext_hap = has_suffix_icase_n(cname_entry, cname_len, ".hap");
            int ext_hsp = has_suffix_icase_n(cname_entry, cname_len, ".hsp");
            if (!ext_hap && !ext_hsp) continue;

            if (batch.staged_cnt >= PKG_MAX_APP_CHILDREN) {
                set_err(err_buf, err_cap, ".app exceeds maximum supported child module count");
                r4_rc = -23;
                goto route4_cleanup;
            }

            const char *ext_init = ext_hsp ? "hsp" : "hap";
            char raw_p[640];
            if (snprintf(raw_p, sizeof(raw_p), "%s/raw_%02u.%s",
                         batch.tmp_dir, batch.staged_cnt, ext_init) >= (int)sizeof(raw_p)) {
                set_err(err_buf, err_cap, "child temp path too long");
                r4_rc = -24;
                goto route4_cleanup;
            }
            if (extract_zip_entry_streaming_to_file(&app_r, &cd_list.items[i], raw_p, io_buf) != 0) {
                set_err(err_buf, err_cap, "failed extracting child module from .app");
                r4_rc = -23;
                goto route4_cleanup;
            }

            r4_rc = hmos_batch_add_raw_module(&batch, cfg, cert_dir, raw_p, cname_entry,
                                              ext_hsp, info.bundle_or_pkg,
                                              out_res, err_buf, err_cap);
            if (r4_rc != 0) {
                goto route4_cleanup;
            }
        }

        free(io_buf);
        io_buf = NULL;
        free_cd_list(&cd_list);

        if (batch.staged_cnt == 0U) {
            set_err(err_buf, err_cap, ".app archive contains no installable .hap/.hsp modules");
            r4_rc = -23;
            goto route4_cleanup;
        }

        r4_rc = hmos_batch_commit(&batch, cfg, out_res, err_buf, err_cap);

route4_cleanup:
        free(io_buf);
        free_cd_list(&cd_list);
        hmos_batch_cleanup(&batch, out_res);
        return r4_rc;
    }

    /* Route 5 (Option 1 Native Android Container rgm_hmos via isulad + bms_broker SA 66816) */
    if (info.kind == PKG_KIND_ANDROID_APK) {
        const char *opt1_ctl = (cfg->opt1_pkg_ctl_bin && cfg->opt1_pkg_ctl_bin[0])
                                   ? cfg->opt1_pkg_ctl_bin
                                   : "/vendor/bin/dijun_anco_opt1_pkg_ctl";
        const char *isulad_sock = (cfg->isulad_sock_path && cfg->isulad_sock_path[0])
                                      ? cfg->isulad_sock_path
                                      : "/data/service/el1/public/rgm_engine/isula/isulad.sock";
        const char *freezer_sock = (cfg->anco_freezer_sock && cfg->anco_freezer_sock[0])
                                       ? cfg->anco_freezer_sock
                                       : "/data/vendor/dijun/anco_freezer.sock";
        const char *host_stage_dir = (cfg->anco_stage_host_dir && cfg->anco_stage_host_dir[0])
                                         ? cfg->anco_stage_host_dir
                                         : "/data/virt_service/rgm_hmos/anco_hmos_data/local/tmp/dijun_pkg_stage";
        const char *cont_stage_dir = (cfg->anco_stage_cont_dir && cfg->anco_stage_cont_dir[0])
                                         ? cfg->anco_stage_cont_dir
                                         : "/data/local/tmp/dijun_pkg_stage";
        const char *cname = (cfg->anco_container_name && cfg->anco_container_name[0])
                                ? cfg->anco_container_name
                                : "rgm_hmos";
        const char *reg_dir = (cfg->installed_reg_dir && cfg->installed_reg_dir[0])
                                  ? cfg->installed_reg_dir
                                  : "/data/virt_service/installed";

        out_res->apk_sig_scheme = info.apk_sig_scheme;

        char sa_stage_dir[448];
        uint32_t seq = __atomic_fetch_add(&g_pkg_tmp_seq, 1U, __ATOMIC_RELAXED);
        if (snprintf(sa_stage_dir, sizeof(sa_stage_dir), "%s/apk_v3_%ld_%u",
                     work_root, (long)getpid(), seq) >= (int)sizeof(sa_stage_dir)) {
            set_err(err_buf, err_cap, "APK v3 staging path too long");
            return -30;
        }
        if (mkdir_p_mode(sa_stage_dir, 0755) != 0) {
            set_err(err_buf, err_cap, "cannot create streaming APK v3 staging dir");
            return -30;
        }

        char staged_apk[512];
        const char *v3_apk_path = orig_path_opt;
        if (!v3_apk_path) {
            if (snprintf(staged_apk, sizeof(staged_apk), "%s/input.apk", sa_stage_dir) >= (int)sizeof(staged_apk) ||
                lseek(pkg_fd, 0, SEEK_SET) < 0 ||
                stream_copy_fd_to_file_64k_bounded(pkg_fd, staged_apk, PKG_MAX_ARCHIVE_BYTES) != 0) {
                char cln_err[128] = "";
                int sa_cln_rc = cleanup_sa_stage_dir(sa_stage_dir, cln_err, sizeof(cln_err));
                out_res->staging_cleaned = (sa_cln_rc == 0) ? 1U : 0U;
                set_err(err_buf, err_cap, "failed staging APK from pinned fd");
                return -30;
            }
            v3_apk_path = staged_apk;
        }

        /* Step 1: Streaming 4 GiB APK v3 engine (AXML + ARSC + APK v2/v3 sig + HB-3 arm64 check) */
        int v3_rc = -1;
#ifdef DIJUN_PKG_DIRECT_WITH_ANCO_V3
        {
            char *v3_argv[] = {
                (char *)"dijun-anco-apk-install",
                (char *)"--apk", (char *)v3_apk_path,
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
                "--apk", v3_apk_path,
                "--stage-dir", sa_stage_dir,
                NULL
            };
            v3_rc = run_subproc_cmd(cfg, v3_argv);
        }
#endif
        if (v3_rc != 0) {
            char cln_err[128] = "";
            int sa_cln_rc = cleanup_sa_stage_dir(sa_stage_dir, cln_err, sizeof(cln_err));
            out_res->staging_cleaned = (sa_cln_rc == 0) ? 1U : 0U;
            if (sa_cln_rc != 0) {
                out_res->has_warnings = 1U;
                snprintf(out_res->warning_detail, sizeof(out_res->warning_detail), "%s", cln_err);
            }
            if (v3_rc == 3) {
                set_err(err_buf, err_cap, "pure 32-bit native APK rejected (HB-3 arm64-v8a required)");
            } else if (sa_cln_rc != 0) {
                char ebuf[256];
                snprintf(ebuf, sizeof(ebuf), "streaming 4 GiB APK v3 parse/validation failed (%s)", cln_err);
                set_err(err_buf, err_cap, ebuf);
            } else {
                set_err(err_buf, err_cap, "streaming 4 GiB APK v3 parse/validation failed");
            }
            return -30;
        }

        /* Read authoritative package name, SHA-256 and metadata from v3 output */
        char rec_src[512], rec_txt[4096];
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
            char cln_err[128] = "";
            int sa_cln_rc = cleanup_sa_stage_dir(sa_stage_dir, cln_err, sizeof(cln_err));
            out_res->staging_cleaned = (sa_cln_rc == 0) ? 1U : 0U;
            if (sa_cln_rc != 0) {
                out_res->has_warnings = 1U;
                snprintf(out_res->warning_detail, sizeof(out_res->warning_detail), "%s", cln_err);
            }
            set_err(err_buf, err_cap, "APK package identifier failed safety validation");
            return -30;
        }

        char p17_path[512], p18_path[512];
        snprintf(p17_path, sizeof(p17_path), "%s/sync_anco_new_data.parcel.bin", sa_stage_dir);
        snprintf(p18_path, sizeof(p18_path), "%s/sync_anco_ability_info.parcel.bin", sa_stage_dir);
        if (file_exists_nonempty(p17_path) && file_exists_nonempty(p18_path)) {
            out_res->sa66816_parcel_ready = 1U;
        }

        if (cfg->require_apk_v2v3_sig && out_res->apk_sig_scheme < 2U) {
            char cln_err[128] = "";
            int sa_cln_rc = cleanup_sa_stage_dir(sa_stage_dir, cln_err, sizeof(cln_err));
            out_res->staging_cleaned = (sa_cln_rc == 0) ? 1U : 0U;
            if (sa_cln_rc != 0) {
                out_res->has_warnings = 1U;
                snprintf(out_res->warning_detail, sizeof(out_res->warning_detail), "%s", cln_err);
            }
            set_err(err_buf, err_cap, "APK missing required v2/v3 signing block");
            return -34;
        }

        /* Step 2: Execute Option 1 native container install via dijun_anco_opt1_pkg_ctl */
        int ctl_rc = 0;
        char ctl_msg[4096] = "", stage_token[49];
        snprintf(stage_token, sizeof(stage_token), "%ld_%u_%llu", (long)getpid(), seq,
                 (unsigned long long)pkg_mono_ms());
        pid_t child_pid = 0;
        if (cfg->exec_hook) {
            const char *opt1_argv[] = {
                opt1_ctl, "install",
                "--pkg", out_res->bundle_or_pkg,
                "--apk-path", v3_apk_path,
                "--record-json", rec_src,
                "--isulad-sock", isulad_sock,
                "--freezer-sock", freezer_sock,
                "--stage-dir", host_stage_dir,
                "--cont-stage-dir", cont_stage_dir,
                "--container", cname,
                "--installed-dir", reg_dir,
                NULL
            };
            ctl_rc = cfg->exec_hook(opt1_argv, cfg->exec_user);
        } else {
            const char *opt1_argv[] = {
                opt1_ctl, "install",
                "--pkg", out_res->bundle_or_pkg,
                "--apk-stdin", "--stage-token", stage_token,
                "--record-json", rec_src,
                "--isulad-sock", isulad_sock,
                "--freezer-sock", freezer_sock,
                "--stage-dir", host_stage_dir,
                "--cont-stage-dir", cont_stage_dir,
                "--container", cname,
                "--installed-dir", reg_dir,
                "--timeout", "90",
                NULL
            };
            ctl_rc = run_opt1_pkg_ctl_stream_apk_fd(opt1_argv, pkg_fd, cfg->opt1_timeout_ms,
                                                    ctl_msg, sizeof(ctl_msg), &child_pid);
        }

        char sa_clean_err[128] = "";
        int sa_clean_rc = cleanup_sa_stage_dir(sa_stage_dir, sa_clean_err, sizeof(sa_clean_err));

        /* P1-22: Populate strictly honest sub-status fields from actual controller receipt
         * AND parent staging dir cleanup on BOTH success and failure paths!
         * NEVER infer lease_acquired from thaw, NEVER fabricate pms_installed without receipt. */
        out_res->anco_unfrozen = 0U;
        out_res->lease_acquired = 0U;
        out_res->lease_released = 0U;
        out_res->sa66816_synced = 0U;
        out_res->container_running = 0U;
        out_res->pms_installed = 0U;
        out_res->pm_invocations = 0U;
        out_res->installed_record_written = 0U;
        out_res->staging_cleaned = 0U;
        out_res->has_warnings = 0U;
        snprintf(out_res->bms_sync_state, sizeof(out_res->bms_sync_state), "not_started");
        out_res->warning_detail[0] = '\0';

        int reap_clean = cleanup_child_stage(host_stage_dir, child_pid, stage_token);
        size_t len = strlen(ctl_msg);
        int ok = 0, pms = 0, cleaned = 0, thaw = 0, lease = 0, running = 0, record = 0, warn = 0;
        long receipt_code = 0L;
        int code_rc = 0, action_rc = 0, pkg_rc = 0;
        char receipt_action[32] = "", receipt_pkg[192] = "";
        char child_err[128] = "", rec_err[128] = "", error_code[64] = "";
        char bms[32] = "", record_path[384] = "";
        int has_json_receipt = anco_is_valid_json_object_bounded(ctl_msg, len) &&
            anco_field_bool(ctl_msg,len,"ok",&ok) == 1 &&
            anco_field_bool(ctl_msg,len,"pmsInstalled",&pms) == 1 &&
            (code_rc = anco_field_long(ctl_msg,len,"code",&receipt_code)) >= 0 &&
            (action_rc = anco_field_text(ctl_msg,len,"action",receipt_action,sizeof(receipt_action))) >= 0 &&
            (pkg_rc = anco_field_text(ctl_msg,len,"package",receipt_pkg,sizeof(receipt_pkg))) >= 0 &&
            anco_field_bool(ctl_msg,len,"stagingCleaned",&cleaned) >= 0 &&
            anco_field_bool(ctl_msg,len,"freezerThawed",&thaw) >= 0 &&
            anco_field_bool(ctl_msg,len,"freezerLeaseAcquired",&lease) >= 0 &&
            anco_field_bool(ctl_msg,len,"containerRunning",&running) >= 0 &&
            anco_field_bool(ctl_msg,len,"installedRecordWritten",&record) >= 0 &&
            anco_field_bool(ctl_msg,len,"hasWarnings",&warn) >= 0 &&
            anco_field_text(ctl_msg,len,"errorCode",error_code,sizeof(error_code)) >= 0 &&
            anco_field_text(ctl_msg,len,"cleanupError",child_err,sizeof(child_err)) >= 0 &&
            anco_field_text(ctl_msg,len,"recordWriteError",rec_err,sizeof(rec_err)) >= 0 &&
            anco_field_text(ctl_msg,len,"bmsSyncState",bms,sizeof(bms)) >= 0 &&
            anco_field_text(ctl_msg,len,"record",record_path,sizeof(record_path)) >= 0;
        /* P1-22: Strict transaction semantic consistency checks:
         * - Reject any explicit non-zero code paired with ok=true / pmsInstalled=true
         * - Reject wrong action (must be "install" when present)
         * - Reject wrong or missing package when target package id is known */
        int action_ok = (action_rc == 0) || (action_rc == 1 && strcmp(receipt_action, "install") == 0);
        int pkg_mismatch = (pkg_rc == 1 && out_res->bundle_or_pkg[0] != '\0' &&
                            strcmp(receipt_pkg, out_res->bundle_or_pkg) != 0);
        int pkg_ok_for_success = (out_res->bundle_or_pkg[0] == '\0') ||
                                 (pkg_rc == 1 && strcmp(receipt_pkg, out_res->bundle_or_pkg) == 0);
        int code_ok_for_success = (code_rc == 0) || (code_rc == 1 && receipt_code == 0L);
        int receipt_consistent = has_json_receipt && action_ok && !pkg_mismatch &&
                                 (!(ok || pms) || (code_ok_for_success && pkg_ok_for_success));
        int success = !ctl_rc && receipt_consistent && ok && pms && !error_code[0];
        if (receipt_consistent) {
            out_res->anco_unfrozen = thaw;
            out_res->lease_acquired = lease;
            out_res->container_running = running;
            out_res->has_warnings = warn;
        }
        if (success) {
            out_res->pms_installed = 1;
            out_res->pm_invocations = 1;
            out_res->installed_record_written = record;
            if (record) snprintf(out_res->sa66816_record_path,sizeof(out_res->sa66816_record_path),"%s",record_path);
            if (bms[0]) snprintf(out_res->bms_sync_state,sizeof(out_res->bms_sync_state),"%s",bms);
            out_res->sa66816_synced = !strcmp(bms,"verified_synced");
        }
        /* Successful physical fallback cleanup does not prove a child acknowledgement. */
        out_res->staging_cleaned = receipt_consistent && cleaned && !child_err[0] && !sa_clean_rc && !reap_clean;
        if (!out_res->staging_cleaned) {
            out_res->has_warnings = 1;
            snprintf(out_res->warning_detail,sizeof(out_res->warning_detail),
                     "cleanupError parent_rc=%d child_unlink_rc=%d child=%.96s %.72s", sa_clean_rc, reap_clean,
                     !receipt_consistent ? "unconfirmed" : child_err[0] ? child_err : cleaned ? "clean" : "unconfirmed",
                     sa_clean_err);
        }
        if (receipt_consistent && (rec_err[0] || (success && !record))) {
            out_res->has_warnings = 1;
            size_t pos = strlen(out_res->warning_detail);
            snprintf(out_res->warning_detail+pos,sizeof(out_res->warning_detail)-pos,"%s%s",
                     pos ? " " : "",rec_err[0] ? rec_err : "record_not_written");
        }
        if (ctl_rc != 0) {
            int not_running = ctl_rc == -ENODEV || (receipt_consistent && !strcmp(error_code,"CONTAINER_NOT_RUNNING"));
            int no_space = ctl_rc == -ENOSPC || (receipt_consistent && !strcmp(error_code,"INSUFFICIENT_SPACE"));
            if (ctl_rc == -ETIMEDOUT || (receipt_consistent && !ok && !strcmp(error_code,"INSTALL_CANCELLED"))) {
                set_err(err_buf, err_cap, ctl_rc == -ETIMEDOUT ? "INSTALL_TIMEOUT" : "INSTALL_CANCELLED");
                return ctl_rc == -ETIMEDOUT ? -ETIMEDOUT : -ECANCELED;
            }
            if (not_running) {
                set_err(err_buf, err_cap,
                        "CONTAINER_NOT_RUNNING: 安卓方案容器未启动，请先在设备增强服务中开启容器后再安装 APK");
                return PKG_DIRECT_ERR_CONTAINER_NOT_RUNNING;
            }
            if (ctl_rc == -EFBIG) {
                set_err(err_buf, err_cap, "APK exceeds unified 4095 MiB (4,293,918,720 B) limit");
                return -EFBIG;
            }
            if (no_space) {
                char ebuf[512];
                snprintf(ebuf, sizeof(ebuf), "INSUFFICIENT_SPACE: %.200s%s%.240s",
                         ctl_msg[0] ? ctl_msg : "storage budget insufficient",
                         out_res->warning_detail[0] ? " [cleanup: " : "",
                         out_res->warning_detail[0] ? out_res->warning_detail : "");
                set_err(err_buf, err_cap, ebuf);
                return -ENOSPC;
            }
            if (ctl_msg[0] || out_res->warning_detail[0]) {
                char ebuf[512];
                snprintf(ebuf, sizeof(ebuf), "Option 1 APK sideload failed: %.300s%s%.140s",
                         ctl_msg[0] ? ctl_msg : "controller error",
                         out_res->warning_detail[0] ? " | cleanup=" : "",
                         out_res->warning_detail[0] ? out_res->warning_detail : "");
                set_err(err_buf, err_cap, ebuf);
            } else {
                set_err(err_buf, err_cap, "Option 1 native isulad/PMS APK install failed");
            }
            return -33;
        }

        /* P1-22 strict Fail-Closed: missing, inconsistent, or contradictory receipt MUST FAIL! */
        if (!receipt_consistent) {
            out_res->pms_installed = 0U;
            out_res->pm_invocations = 0U;
            out_res->staging_cleaned = 0U;
            out_res->has_warnings = 1U;
            if (!out_res->warning_detail[0]) {
                snprintf(out_res->warning_detail, sizeof(out_res->warning_detail),
                         has_json_receipt ? "controller_receipt_inconsistent" : "controller_receipt_missing");
            }
            set_err(err_buf, err_cap,
                    has_json_receipt
                        ? "Option 1 controller receipt failed semantic consistency check (code/action/package mismatch)"
                        : "Option 1 controller missing structured JSON receipt (Fail-Closed: pmsInstalled unconfirmed)");
            return -EBADMSG;
        }
        if (!success) {
            out_res->pms_installed = 0U;
            out_res->pm_invocations = 0U;
            out_res->has_warnings = 1U;
            set_err(err_buf, err_cap,
                    "Option 1 controller receipt did not confirm pmsInstalled=true (Fail-Closed)");
            return -EIO;
        }
        if (!out_res->bms_sync_state[0] || strcmp(out_res->bms_sync_state, "not_started") == 0) {
            snprintf(out_res->bms_sync_state, sizeof(out_res->bms_sync_state), "pending_bms_sync");
        }

        snprintf(out_res->staged_output_path, sizeof(out_res->staged_output_path), "%.*s",
                 (int)(sizeof(out_res->staged_output_path) - 1U), host_stage_dir);
        if (out_res->installed_record_written && !out_res->sa66816_record_path[0]) {
            snprintf(out_res->sa66816_record_path, sizeof(out_res->sa66816_record_path), "%.*s",
                     (int)(sizeof(out_res->sa66816_record_path) - 1U), reg_dir);
            size_t cur = strlen(out_res->sa66816_record_path);
            if (cur + 6U < sizeof(out_res->sa66816_record_path)) {
                snprintf(out_res->sa66816_record_path + cur,
                         sizeof(out_res->sa66816_record_path) - cur,
                         "/%s.json", out_res->bundle_or_pkg);
            }
        }
        return 0;
    }

    set_err(err_buf, err_cap, "unsupported package kind");
    return -40;
}

int pkg_direct_install_fd(const pkg_direct_cfg_t *cfg, int pkg_fd, const char *display_path,
                          pkg_direct_result_t *out_res,
                          char *err_buf, size_t err_cap) {
    return pkg_direct_install_fd_impl(cfg, pkg_fd, display_path, NULL, out_res, err_buf, err_cap);
}

int pkg_direct_install_file(const pkg_direct_cfg_t *cfg, const char *pkg_path,
                            pkg_direct_result_t *out_res,
                            char *err_buf, size_t err_cap) {
    if (err_buf && err_cap > 0U) err_buf[0] = '\0';
    if (!cfg || !pkg_path || !out_res) return -1;
    memset(out_res, 0, sizeof(*out_res));
    uint64_t fsz = 0ULL;
    int fd = open_regular_pkg_fd(pkg_path, &fsz);
    if (fd < 0) {
        set_err(err_buf, err_cap,
                (fd == -2) ? "package size invalid or exceeds 4095 MiB (4,293,918,720 B) limit"
                           : "cannot open package file");
        return -2;
    }
    int rc = pkg_direct_install_fd_impl(cfg, fd, pkg_path, pkg_path, out_res, err_buf, err_cap);
    close(fd);
    return rc;
}
