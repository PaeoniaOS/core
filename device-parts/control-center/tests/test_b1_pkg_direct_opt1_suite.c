/* SPDX-License-Identifier: Apache-2.0
 * test_b1_pkg_direct_opt1_suite.c - 5-mode anti-regression suite for Lane B-1
 * P1-20 (unified 4095 MiB limit & CONTAINER_NOT_RUNNING) and P1-22 (honest
 * sub-status reporting, zero fabricated freezer/lease/BMS sync, record/cleanup
 * warning propagation, and fd_delta == 0).
 */
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#define _GNU_SOURCE

#include "anco_opt1_pkg_ctl.h"
#include "pkg_direct_core.h"
#include "anco_planb_validate.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

_Static_assert(ANCO_OPT1_MAX_APK_BYTES == 4293918720ULL, "P1-20 opt1 max == 4095 MiB");
_Static_assert(PKG_DIRECT_MAX_APK_BYTES == 4293918720ULL, "P1-20 pkg_direct max == 4095 MiB");
_Static_assert(ANCO_PLANB_MAX_APK_BYTES == 4293918720ULL, "P1-20 planb max == 4095 MiB");
_Static_assert(ANCO_OPT1_EXIT_CONTAINER_STOPPED == PKG_DIRECT_EXIT_CONTAINER_STOPPED &&
               ANCO_OPT1_EXIT_CONTAINER_STOPPED == 4, "Unified exit code 4 for CONTAINER_NOT_RUNNING");

static int g_pass = 0;
static int g_fail = 0;

#define CHK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] line %d: %s\n", __LINE__, (msg)); } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        n++;
    }
    closedir(d);
    return n > 0 ? (n - 1) : 0;
}

static void rm_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            char sub[512];
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                if (snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name) < (int)sizeof(sub)) {
                    rm_tree(sub);
                }
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static int write_file_bytes(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr32(p + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

static uint32_t simple_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1U) ? ((crc >> 1) ^ 0xEDB88320U) : (crc >> 1);
        }
    }
    return ~crc;
}

static int count_dir_entries(const char *dir_path) {
    DIR *d = opendir(dir_path);
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static int pwrite_all(int fd, const void *buf, size_t len, off_t off) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0U;
    while (done < len) {
        ssize_t w = pwrite(fd, p + done, len - done, off + (off_t)done);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        done += (size_t)w;
    }
    return 0;
}

/* Apply the reflected CRC32 zero-byte transition by binary exponentiation. */
static uint32_t matrix_crc(const uint32_t *m, uint32_t v) {
    uint32_t r = 0;
    for (unsigned bit=0; v; ++bit, v >>= 1) if (v & 1U) r ^= m[bit];
    return r;
}

static uint32_t sparse_crc(uint32_t bytes) {
    uint32_t m[32], square[32], crc = UINT32_MAX;
    for (unsigned i=0; i<32; ++i) {
        uint32_t v = 1U << i;
        for (int j=0; j<8; ++j) v = (v >> 1) ^ ((v & 1U) ? 0xedb88320U : 0U);
        m[i] = v;
    }
    for (; bytes; bytes >>= 1) {
        if (bytes & 1U) crc = matrix_crc(m,crc);
        for (unsigned i=0; i<32; ++i) square[i] = matrix_crc(m,m[i]);
        memcpy(m,square,sizeof(m));
    }
    return ~crc;
}

/* Build a structurally valid sparse ZIP/APK of exact size target_total_bytes (1 GiB / 2 GiB / 4095 MiB)
 * using zero-filled sparse holes so it occupies <16 KiB on NVMe while passing full ZIP + AXML + v3 sig checks. */
static int build_sparse_valid_apk(const char *dst_path, const char *pkg_name, uint64_t target_total_bytes) {
    if (target_total_bytes < 4096ULL || target_total_bytes > 4294967296ULL) return -1;
    const char *strs[9] = {
        "manifest", "package", pkg_name,
        "application", "label", "B1SparseApp",
        "activity", "name", ".MainActivity"
    };
    uint8_t sp_data[512];
    uint32_t offs[9];
    size_t sp_len = 0U;
    for (int i = 0; i < 9; ++i) {
        offs[i] = (uint32_t)sp_len;
        size_t sl = strlen(strs[i]);
        sp_data[sp_len++] = (uint8_t)sl;
        sp_data[sp_len++] = (uint8_t)sl;
        memcpy(sp_data + sp_len, strs[i], sl);
        sp_len += sl;
        sp_data[sp_len++] = 0U;
    }
    while ((sp_len & 3U) != 0U) sp_data[sp_len++] = 0U;

    uint32_t sp_hdr = 28U;
    uint32_t sp_str_start = sp_hdr + 9U * 4U;
    uint32_t sp_size = sp_str_start + (uint32_t)sp_len;
    uint32_t axml_total = 8U + sp_size + 3U * 56U + 3U * 24U;
    uint8_t axml[1024];
    memset(axml, 0, axml_total);
    wr16(axml + 0, 0x0003U); wr16(axml + 2, 8U); wr32(axml + 4, axml_total);
    size_t p = 8U;
    wr16(axml + p + 0, 0x0001U); wr16(axml + p + 2, (uint16_t)sp_hdr);
    wr32(axml + p + 4, sp_size); wr32(axml + p + 8, 9U);
    wr32(axml + p + 12, 0U); wr32(axml + p + 16, 0x100U);
    wr32(axml + p + 20, sp_str_start); wr32(axml + p + 24, 0U);
    for (int i = 0; i < 9; ++i) wr32(axml + p + sp_hdr + (size_t)i * 4U, offs[i]);
    memcpy(axml + p + sp_str_start, sp_data, sp_len);
    p += sp_size;
    const uint32_t elems[3][3] = { {0, 1, 2}, {3, 4, 5}, {6, 7, 8} };
    for (int i = 0; i < 3; ++i) {
        wr16(axml + p + 0, 0x0102U); wr16(axml + p + 2, 16U); wr32(axml + p + 4, 56U);
        wr32(axml + p + 8, (uint32_t)(i + 1)); wr32(axml + p + 12, 0xFFFFFFFFU);
        wr32(axml + p + 16, 0xFFFFFFFFU); wr32(axml + p + 20, elems[i][0]);
        wr16(axml + p + 24, 20U); wr16(axml + p + 26, 20U); wr16(axml + p + 28, 1U);
        wr32(axml + p + 36, 0xFFFFFFFFU); wr32(axml + p + 40, elems[i][1]);
        wr32(axml + p + 44, elems[i][2]); wr16(axml + p + 48, 8U);
        axml[p + 50] = 0U; axml[p + 51] = 3U; wr32(axml + p + 52, elems[i][2]);
        p += 56U;
    }
    const uint32_t ends[3] = { 6, 3, 0 };
    for (int i = 0; i < 3; ++i) {
        wr16(axml + p + 0, 0x0103U); wr16(axml + p + 2, 16U); wr32(axml + p + 4, 24U);
        wr32(axml + p + 8, 0U); wr32(axml + p + 12, 0xFFFFFFFFU);
        wr32(axml + p + 16, 0xFFFFFFFFU); wr32(axml + p + 20, ends[i]);
        p += 24U;
    }

    uint8_t dex[64];
    memset(dex, 0, sizeof(dex));
    memcpy(dex, "dex\n035", 8U);

    uint8_t so_arm64[64];
    memset(so_arm64, 0, sizeof(so_arm64));
    so_arm64[0] = 0x7FU; so_arm64[1] = 'E'; so_arm64[2] = 'L'; so_arm64[3] = 'F';
    so_arm64[4] = 2U; so_arm64[5] = 1U; so_arm64[6] = 1U;
    wr16(so_arm64 + 18, 183U);

    const char *names[4] = {
        "AndroidManifest.xml", "classes.dex", "lib/arm64-v8a/libb1demo.so", "assets/sparse_pad.bin"
    };
    const uint8_t *datas[3] = { axml, dex, so_arm64 };
    const size_t lens[3] = { axml_total, sizeof(dex), sizeof(so_arm64) };

    uint8_t head[4096];
    size_t hlen = 0U;
    uint32_t lfh_offs[4], crcs[4];
    for (int i = 0; i < 3; ++i) {
        lfh_offs[i] = (uint32_t)hlen;
        crcs[i] = simple_crc32(datas[i], lens[i]);
        uint16_t nl = (uint16_t)strlen(names[i]);
        memset(head + hlen, 0, 30U);
        wr32(head + hlen + 0, 0x04034B50U);
        wr16(head + hlen + 4, 20U);
        wr32(head + hlen + 14, crcs[i]);
        wr32(head + hlen + 18, (uint32_t)lens[i]);
        wr32(head + hlen + 22, (uint32_t)lens[i]);
        wr16(head + hlen + 26, nl);
        hlen += 30U;
        memcpy(head + hlen, names[i], nl);
        hlen += nl;
        memcpy(head + hlen, datas[i], lens[i]);
        hlen += lens[i];
    }

    /* APK Sig Block v3 */
    static const uint8_t fake_der[16] = {
        0x30, 0x82, 0x00, 0x0C, 0xDE, 0xAD, 0xBE, 0xEF,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    };
    uint8_t val[24 + 16];
    wr32(val + 0, 28U + 16U); wr32(val + 4, 24U + 16U); wr32(val + 8, 20U + 16U);
    wr32(val + 12, 0U); wr32(val + 16, 4U + 16U); wr32(val + 20, 16U);
    memcpy(val + 24, fake_der, 16U);
    uint64_t pair_len = 4ULL + sizeof(val);
    uint64_t blk_sz = (8ULL + pair_len) + 24ULL;
    uint8_t sig_blk[128];
    size_t sig_len = 0U;
    wr64(sig_blk + sig_len, blk_sz); sig_len += 8U;
    wr64(sig_blk + sig_len, pair_len); sig_len += 8U;
    wr32(sig_blk + sig_len, 0xF05368C0U); sig_len += 4U;
    memcpy(sig_blk + sig_len, val, sizeof(val)); sig_len += sizeof(val);
    wr64(sig_blk + sig_len, blk_sz); sig_len += 8U;
    memcpy(sig_blk + sig_len, "APK Sig Block 42", 16U); sig_len += 16U;

    size_t cd_sz = 0U;
    for (int i = 0; i < 4; ++i) cd_sz += 46U + strlen(names[i]);
    uint64_t cd_off = target_total_bytes - 22ULL - (uint64_t)cd_sz;
    uint64_t sig_off = cd_off - (uint64_t)sig_len;

    /* Entry 4 LFH fills [hlen .. sig_off) with sparse zeros */
    lfh_offs[3] = (uint32_t)hlen;
    uint16_t pad_nl = (uint16_t)strlen(names[3]);
    uint64_t pad_data_off = (uint64_t)hlen + 30ULL + (uint64_t)pad_nl;
    if (sig_off <= pad_data_off) return -1;
    uint32_t pad_len = (uint32_t)(sig_off - pad_data_off);
    crcs[3] = sparse_crc(pad_len);
    memset(head + hlen, 0, 30U);
    wr32(head + hlen + 0, 0x04034B50U);
    wr16(head + hlen + 4, 20U);
    wr32(head + hlen + 14, crcs[3]);
    wr32(head + hlen + 18, pad_len);
    wr32(head + hlen + 22, pad_len);
    wr16(head + hlen + 26, pad_nl);
    hlen += 30U;
    memcpy(head + hlen, names[3], pad_nl);
    hlen += pad_nl;

    uint8_t tail[1024];
    size_t tlen = 0U;
    for (int i = 0; i < 4; ++i) {
        uint16_t nl = (uint16_t)strlen(names[i]);
        uint32_t sz_i = (i < 3) ? (uint32_t)lens[i] : pad_len;
        memset(tail + tlen, 0, 46U);
        wr32(tail + tlen + 0, 0x02014B50U);
        wr16(tail + tlen + 4, 20U); wr16(tail + tlen + 6, 20U);
        wr32(tail + tlen + 16, crcs[i]);
        wr32(tail + tlen + 20, sz_i);
        wr32(tail + tlen + 24, sz_i);
        wr16(tail + tlen + 28, nl);
        wr32(tail + tlen + 42, lfh_offs[i]);
        tlen += 46U;
        memcpy(tail + tlen, names[i], nl);
        tlen += nl;
    }
    memset(tail + tlen, 0, 22U);
    wr32(tail + tlen + 0, 0x06054B50U);
    wr16(tail + tlen + 8, 4U); wr16(tail + tlen + 10, 4U);
    wr32(tail + tlen + 12, (uint32_t)cd_sz);
    wr32(tail + tlen + 16, (uint32_t)cd_off);
    tlen += 22U;

    int fd = open(dst_path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)target_total_bytes) != 0 ||
        pwrite_all(fd, head, hlen, 0) != 0 ||
        pwrite_all(fd, sig_blk, sig_len, (off_t)sig_off) != 0 ||
        pwrite_all(fd, tail, tlen, (off_t)cd_off) != 0) {
        close(fd);
        (void)unlink(dst_path);
        return -1;
    }
    close(fd);
    return 0;
}

static int build_minimal_apk(const char *dst_path, const char *pkg_name) {
    const char *strs[9] = {
        "manifest", "package", pkg_name,
        "application", "label", "B1DemoApp",
        "activity", "name", ".MainActivity"
    };
    uint8_t sp_data[512];
    uint32_t offs[9];
    size_t sp_len = 0U;
    for (int i = 0; i < 9; ++i) {
        offs[i] = (uint32_t)sp_len;
        size_t sl = strlen(strs[i]);
        sp_data[sp_len++] = (uint8_t)sl;
        sp_data[sp_len++] = (uint8_t)sl;
        memcpy(sp_data + sp_len, strs[i], sl);
        sp_len += sl;
        sp_data[sp_len++] = 0U;
    }
    while ((sp_len & 3U) != 0U) sp_data[sp_len++] = 0U;

    uint32_t sp_hdr = 28U;
    uint32_t sp_str_start = sp_hdr + 9U * 4U;
    uint32_t sp_size = sp_str_start + (uint32_t)sp_len;
    uint32_t axml_total = 8U + sp_size + 3U * 56U + 3U * 24U;
    uint8_t axml[1024];
    memset(axml, 0, axml_total);
    wr16(axml + 0, 0x0003U); wr16(axml + 2, 8U); wr32(axml + 4, axml_total);
    size_t p = 8U;
    wr16(axml + p + 0, 0x0001U); wr16(axml + p + 2, (uint16_t)sp_hdr);
    wr32(axml + p + 4, sp_size); wr32(axml + p + 8, 9U);
    wr32(axml + p + 12, 0U); wr32(axml + p + 16, 0x100U);
    wr32(axml + p + 20, sp_str_start); wr32(axml + p + 24, 0U);
    for (int i = 0; i < 9; ++i) wr32(axml + p + sp_hdr + (size_t)i * 4U, offs[i]);
    memcpy(axml + p + sp_str_start, sp_data, sp_len);
    p += sp_size;
    const uint32_t elems[3][3] = { {0, 1, 2}, {3, 4, 5}, {6, 7, 8} };
    for (int i = 0; i < 3; ++i) {
        wr16(axml + p + 0, 0x0102U); wr16(axml + p + 2, 16U); wr32(axml + p + 4, 56U);
        wr32(axml + p + 8, (uint32_t)(i + 1)); wr32(axml + p + 12, 0xFFFFFFFFU);
        wr32(axml + p + 16, 0xFFFFFFFFU); wr32(axml + p + 20, elems[i][0]);
        wr16(axml + p + 24, 20U); wr16(axml + p + 26, 20U); wr16(axml + p + 28, 1U);
        wr32(axml + p + 36, 0xFFFFFFFFU); wr32(axml + p + 40, elems[i][1]);
        wr32(axml + p + 44, elems[i][2]); wr16(axml + p + 48, 8U);
        axml[p + 50] = 0U; axml[p + 51] = 3U; wr32(axml + p + 52, elems[i][2]);
        p += 56U;
    }
    const uint32_t ends[3] = { 6, 3, 0 };
    for (int i = 0; i < 3; ++i) {
        wr16(axml + p + 0, 0x0103U); wr16(axml + p + 2, 16U); wr32(axml + p + 4, 24U);
        wr32(axml + p + 8, 0U); wr32(axml + p + 12, 0xFFFFFFFFU);
        wr32(axml + p + 16, 0xFFFFFFFFU); wr32(axml + p + 20, ends[i]);
        p += 24U;
    }

    uint8_t dex[64];
    memset(dex, 0, sizeof(dex));
    memcpy(dex, "dex\n035", 8U);

    uint8_t so_arm64[64];
    memset(so_arm64, 0, sizeof(so_arm64));
    so_arm64[0] = 0x7FU; so_arm64[1] = 'E'; so_arm64[2] = 'L'; so_arm64[3] = 'F';
    so_arm64[4] = 2U; so_arm64[5] = 1U; so_arm64[6] = 1U;
    wr16(so_arm64 + 18, 183U);

    const char *names[3] = { "AndroidManifest.xml", "classes.dex", "lib/arm64-v8a/libb1demo.so" };
    const uint8_t *datas[3] = { axml, dex, so_arm64 };
    const size_t lens[3] = { axml_total, sizeof(dex), sizeof(so_arm64) };

    uint8_t zip[4096];
    size_t zlen = 0U;
    uint32_t lfh_offs[3], crcs[3];
    for (int i = 0; i < 3; ++i) {
        lfh_offs[i] = (uint32_t)zlen;
        crcs[i] = simple_crc32(datas[i], lens[i]);
        uint16_t nl = (uint16_t)strlen(names[i]);
        memset(zip + zlen, 0, 30U);
        wr32(zip + zlen + 0, 0x04034B50U);
        wr16(zip + zlen + 4, 20U);
        wr32(zip + zlen + 14, crcs[i]);
        wr32(zip + zlen + 18, (uint32_t)lens[i]);
        wr32(zip + zlen + 22, (uint32_t)lens[i]);
        wr16(zip + zlen + 26, nl);
        zlen += 30U;
        memcpy(zip + zlen, names[i], nl);
        zlen += nl;
        memcpy(zip + zlen, datas[i], lens[i]);
        zlen += lens[i];
    }

    /* APK Sig Block v3 (0xF05368C0) */
    static const uint8_t fake_der[16] = {
        0x30, 0x82, 0x00, 0x0C, 0xDE, 0xAD, 0xBE, 0xEF,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    };
    uint8_t val[24 + 16];
    wr32(val + 0, 28U + 16U); wr32(val + 4, 24U + 16U); wr32(val + 8, 20U + 16U);
    wr32(val + 12, 0U); wr32(val + 16, 4U + 16U); wr32(val + 20, 16U);
    memcpy(val + 24, fake_der, 16U);
    uint64_t pair_len = 4ULL + sizeof(val);
    uint64_t blk_sz = (8ULL + pair_len) + 24ULL;
    wr64(zip + zlen, blk_sz); zlen += 8U;
    wr64(zip + zlen, pair_len); zlen += 8U;
    wr32(zip + zlen, 0xF05368C0U); zlen += 4U;
    memcpy(zip + zlen, val, sizeof(val)); zlen += sizeof(val);
    wr64(zip + zlen, blk_sz); zlen += 8U;
    memcpy(zip + zlen, "APK Sig Block 42", 16U); zlen += 16U;

    uint32_t cd_off = (uint32_t)zlen;
    for (int i = 0; i < 3; ++i) {
        uint16_t nl = (uint16_t)strlen(names[i]);
        memset(zip + zlen, 0, 46U);
        wr32(zip + zlen + 0, 0x02014B50U);
        wr16(zip + zlen + 4, 20U); wr16(zip + zlen + 6, 20U);
        wr32(zip + zlen + 16, crcs[i]);
        wr32(zip + zlen + 20, (uint32_t)lens[i]);
        wr32(zip + zlen + 24, (uint32_t)lens[i]);
        wr16(zip + zlen + 28, nl);
        wr32(zip + zlen + 42, lfh_offs[i]);
        zlen += 46U;
        memcpy(zip + zlen, names[i], nl);
        zlen += nl;
    }
    uint32_t cd_sz = (uint32_t)zlen - cd_off;
    memset(zip + zlen, 0, 22U);
    wr32(zip + zlen + 0, 0x06054B50U);
    wr16(zip + zlen + 8, 3U); wr16(zip + zlen + 10, 3U);
    wr32(zip + zlen + 12, cd_sz); wr32(zip + zlen + 16, cd_off);
    zlen += 22U;
    return write_file_bytes(dst_path, zip, zlen);
}

/* ==================== Thread-Safe Mock Freezer & isulad Servers ==================== */

typedef struct {
    int             srv_fd;
    pthread_mutex_t mtx;
    int             stop;
    char            reply[64];
    int             hits;
    pthread_t       thr;
} mock_freezer_t;

static void *mock_freezer_run(void *arg) {
    mock_freezer_t *s = (mock_freezer_t *)arg;
    for (;;) {
        pthread_mutex_lock(&s->mtx);
        int do_stop = s->stop;
        pthread_mutex_unlock(&s->mtx);
        if (do_stop) break;

        struct pollfd pfd = { .fd = s->srv_fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 40);
        if (pr <= 0) continue;
        int cfd = accept(s->srv_fd, NULL, NULL);
        if (cfd < 0) continue;
        char req[256];
        ssize_t rlen = read(cfd, req, sizeof(req));
        (void)rlen;
        char rep[64];
        pthread_mutex_lock(&s->mtx);
        s->hits++;
        snprintf(rep, sizeof(rep), "%s", s->reply);
        pthread_mutex_unlock(&s->mtx);
        ssize_t wlen = write(cfd, rep, strlen(rep));
        (void)wlen;
        close(cfd);
    }
    return NULL;
}

static int mock_freezer_start(mock_freezer_t *s, const char *sock_path, const char *reply) {
    memset(s, 0, sizeof(*s));
    pthread_mutex_init(&s->mtx, NULL);
    snprintf(s->reply, sizeof(s->reply), "%s", reply);
    s->srv_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s->srv_fd < 0) return -1;
    (void)unlink(sock_path);
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
    if (bind(s->srv_fd, (struct sockaddr *)&sun, sizeof(sun)) != 0 || listen(s->srv_fd, 8) != 0) {
        close(s->srv_fd);
        s->srv_fd = -1;
        return -1;
    }
    if (pthread_create(&s->thr, NULL, mock_freezer_run, s) != 0) {
        close(s->srv_fd);
        s->srv_fd = -1;
        return -1;
    }
    return 0;
}

static void mock_freezer_stop(mock_freezer_t *s, const char *sock_path) {
    pthread_mutex_lock(&s->mtx);
    s->stop = 1;
    pthread_mutex_unlock(&s->mtx);
    (void)pthread_join(s->thr, NULL);
    if (s->srv_fd >= 0) close(s->srv_fd);
    (void)unlink(sock_path);
    pthread_mutex_destroy(&s->mtx);
}

typedef struct {
    int             srv_fd;
    pthread_mutex_t mtx;
    int             stop;
    int             container_status; /* 3=RUNNING, 1=STOPPED, 0=EMPTY */
    int             pm_fail;
    char            host_stage_dir[256];
    char            cont_stage_dir[128];
    char            installed_pkg[128];
    int             exec_count;
    pthread_t       thr;
} mock_isulad_t;

static void send_http_json(int fd, int status, const char *body) {
    char hdr[256];
    size_t bl = strlen(body);
    int hl = snprintf(hdr, sizeof(hdr),
                      "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n"
                      "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                      status, status == 200 ? "OK" : "Err", bl);
    if (hl > 0) {
        ssize_t w1 = write(fd, hdr, (size_t)hl);
        ssize_t w2 = write(fd, body, bl);
        (void)w1;
        (void)w2;
    }
}

static int find_last_stage_file(const char *body, const char *cont_prefix,
                                const char *name_prefix, char *out_name, size_t out_cap) {
    char needle[192];
    snprintf(needle, sizeof(needle), "%s/%s", cont_prefix, name_prefix);
    const char *p = strstr(body, needle);
    if (!p) return 0;
    p += strlen(cont_prefix) + 1U;
    size_t i = 0U;
    while (p[i] && p[i] != '"' && p[i] != '\\' && i + 1U < out_cap) {
        out_name[i] = p[i];
        i++;
    }
    out_name[i] = '\0';
    return i > 0U;
}

static void *mock_isulad_run(void *arg) {
    mock_isulad_t *s = (mock_isulad_t *)arg;
    for (;;) {
        pthread_mutex_lock(&s->mtx);
        int do_stop = s->stop;
        pthread_mutex_unlock(&s->mtx);
        if (do_stop) break;

        struct pollfd pfd = { .fd = s->srv_fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 40);
        if (pr <= 0) continue;
        int cfd = accept(s->srv_fd, NULL, NULL);
        if (cfd < 0) continue;

        char req[8192];
        size_t got = 0U;
        size_t hdr_end = 0U;
        size_t clen = 0U;
        for (int tries = 0; tries < 50 && got + 1U < sizeof(req); ++tries) {
            struct pollfd rp = { .fd = cfd, .events = POLLIN, .revents = 0 };
            if (poll(&rp, 1, 50) <= 0) break;
            ssize_t r = read(cfd, req + got, sizeof(req) - 1U - got);
            if (r <= 0) break;
            got += (size_t)r;
            req[got] = '\0';
            if (hdr_end == 0U) {
                char *sep = strstr(req, "\r\n\r\n");
                if (sep) {
                    hdr_end = (size_t)(sep - req) + 4U;
                    char *cl = strcasestr(req, "Content-Length:");
                    if (cl && cl < sep) clen = (size_t)strtoul(cl + 15, NULL, 10);
                }
            }
            if (hdr_end > 0U && got >= hdr_end + clen) break;
        }

        int cstat = 3, pm_fail = 0;
        char stage_dir[256], cont_dir[128], inst_pkg[128];
        pthread_mutex_lock(&s->mtx);
        cstat = s->container_status;
        pm_fail = s->pm_fail;
        snprintf(stage_dir, sizeof(stage_dir), "%s", s->host_stage_dir);
        snprintf(cont_dir, sizeof(cont_dir), "%s", s->cont_stage_dir);
        snprintf(inst_pkg, sizeof(inst_pkg), "%s", s->installed_pkg);
        pthread_mutex_unlock(&s->mtx);

        if (strstr(req, "POST /ContainerService/List ") != NULL) {
            if (cstat == 0) {
                send_http_json(cfd, 200, "{\"cc\":0,\"containers\":[]}");
            } else if (cstat == 1) {
                send_http_json(cfd, 200,
                               "{\"cc\":0,\"containers\":[{\"id\":\"rgm_hmos_cid\",\"name\":\"rgm_hmos\",\"status\":1,\"pid\":0}]}");
            } else {
                send_http_json(cfd, 200,
                               "{\"cc\":0,\"containers\":[{\"id\":\"rgm_hmos_cid\",\"name\":\"rgm_hmos\",\"status\":3,\"pid\":5120}]}");
            }
        } else if (strstr(req, "POST /ContainerService/Exec ") != NULL) {
            const char *body = hdr_end > 0U ? (req + hdr_end) : "";
            pthread_mutex_lock(&s->mtx);
            s->exec_count++;
            pthread_mutex_unlock(&s->mtx);
            char out_fname[96] = "";
            if (strstr(body, "package install -r -S") != NULL) {
                if (find_last_stage_file(body, cont_dir, "dijun_out_", out_fname, sizeof(out_fname))) {
                    char out_full[400];
                    snprintf(out_full, sizeof(out_full), "%s/%s", stage_dir, out_fname);
                    const char *msg = pm_fail ? "Failure [INSTALL_FAILED_INVALID_APK]\n" : "Success\n";
                    (void)write_file_bytes(out_full, msg, strlen(msg));
                }
                send_http_json(cfd, 200, "{\"cc\":0,\"exit_code\":0}");
            } else if (strstr(body, "package list packages -3") != NULL) {
                if (find_last_stage_file(body, cont_dir, "dijun_query_", out_fname, sizeof(out_fname))) {
                    char out_full[400], lst[256];
                    snprintf(out_full, sizeof(out_full), "%s/%s", stage_dir, out_fname);
                    if (inst_pkg[0]) snprintf(lst, sizeof(lst), "package:%s\n", inst_pkg);
                    else lst[0] = '\0';
                    (void)write_file_bytes(out_full, lst, strlen(lst));
                }
                send_http_json(cfd, 200, "{\"cc\":0,\"exit_code\":0}");
            } else if (strstr(body, "package uninstall") != NULL) {
                if (find_last_stage_file(body, cont_dir, "dijun_uninst_", out_fname, sizeof(out_fname))) {
                    char out_full[400];
                    snprintf(out_full, sizeof(out_full), "%s/%s", stage_dir, out_fname);
                    (void)write_file_bytes(out_full, "Success\n", 8U);
                }
                send_http_json(cfd, 200, "{\"cc\":0,\"exit_code\":0}");
            } else {
                send_http_json(cfd, 400, "{\"cc\":1}");
            }
        } else {
            send_http_json(cfd, 404, "{\"cc\":1}");
        }
        close(cfd);
    }
    return NULL;
}

static int mock_isulad_start(mock_isulad_t *s, const char *sock_path,
                             const char *host_stage_dir, const char *cont_stage_dir) {
    memset(s, 0, sizeof(*s));
    pthread_mutex_init(&s->mtx, NULL);
    s->container_status = 3;
    snprintf(s->host_stage_dir, sizeof(s->host_stage_dir), "%s", host_stage_dir);
    snprintf(s->cont_stage_dir, sizeof(s->cont_stage_dir), "%s", cont_stage_dir);
    s->srv_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s->srv_fd < 0) return -1;
    (void)unlink(sock_path);
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
    if (bind(s->srv_fd, (struct sockaddr *)&sun, sizeof(sun)) != 0 || listen(s->srv_fd, 16) != 0) {
        close(s->srv_fd);
        s->srv_fd = -1;
        return -1;
    }
    if (pthread_create(&s->thr, NULL, mock_isulad_run, s) != 0) {
        close(s->srv_fd);
        s->srv_fd = -1;
        return -1;
    }
    return 0;
}

static void mock_isulad_stop(mock_isulad_t *s, const char *sock_path) {
    pthread_mutex_lock(&s->mtx);
    s->stop = 1;
    pthread_mutex_unlock(&s->mtx);
    (void)pthread_join(s->thr, NULL);
    if (s->srv_fd >= 0) close(s->srv_fd);
    (void)unlink(sock_path);
    pthread_mutex_destroy(&s->mtx);
}

typedef struct {
    int rc_to_return;
    int calls;
} hook_ctx_t;

static int test_exec_hook(const char *const argv[], void *user_ctx) {
    (void)argv;
    hook_ctx_t *h = (hook_ctx_t *)user_ctx;
    h->calls++;
    return h->rc_to_return;
}

static void *tsan_warmup_fn(void *arg) {
    (void)arg;
    return NULL;
}

/* Only signal the actual controller after observing a nonempty partial file.
 * The PID is part of the shared staging contract. The directory is test-owned. */
typedef struct {
    const char *stage;
    int signo;
    off_t observed;
    int delivered;
} interrupt_t;

static void *interrupt_stream(void *arg) {
    interrupt_t *ctx = arg;
    for (int i=0; i<10000; ++i) {
        DIR *d = opendir(ctx->stage);
        if (!d) return NULL;
        struct dirent *e;
        while ((e = readdir(d))) {
            long pid = 0, parent = 0;
            struct stat st;
            if (sscanf(e->d_name,"dijun_direct_%ld_%ld_",&pid,&parent) != 2 ||
                parent != (long)getpid() || pid <= 1 || pid > 2147483647L ||
                fstatat(dirfd(d),e->d_name,&st,AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode) || st.st_size <= 0) continue;
            ctx->observed = st.st_size;
            ctx->delivered = kill((pid_t)pid,ctx->signo) == 0;
            closedir(d);
            return NULL;
        }
        closedir(d);
        usleep(500);
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1],"--fixture")) {
        return build_sparse_valid_apk(argv[2],"com.b1.e2estream",strtoull(argv[3],NULL,10)) != 0;
    }
    signal(SIGPIPE, SIG_IGN);
    {
        pthread_t wt;
        if (pthread_create(&wt, NULL, tsan_warmup_fn, NULL) == 0) {
            (void)pthread_join(wt, NULL);
        }
    }
    int fd_before = count_open_fds();

    const char *base_env = getenv("DIJUN_TEST_TMP");
    char root_tmpl[128];
    if (!base_env || !*base_env) base_env = getenv("TMPDIR");
    if (!base_env || base_env[0] != '/' || strlen(base_env) > 82U) return 2;
    snprintf(root_tmpl, sizeof(root_tmpl), "%s/b1_XXXXXX", base_env);
    char *root = mkdtemp(root_tmpl);
    CHK(root != NULL, "mkdtemp root");
    if (!root) return 1;

    char stage_dir[200], installed_dir[200], work_dir[200];
    char isock[104], fsock[104], missing_sock[104];
    char apk_path[220], rec_path[220], big_apk[220], bad_inst_file[220];
    snprintf(stage_dir, sizeof(stage_dir), "%s/st", root);
    snprintf(installed_dir, sizeof(installed_dir), "%s/in", root);
    snprintf(work_dir, sizeof(work_dir), "%s/wk", root);
    snprintf(isock, sizeof(isock), "%s/i.sock", root);
    snprintf(fsock, sizeof(fsock), "%s/f.sock", root);
    snprintf(missing_sock, sizeof(missing_sock), "%s/none.sock", root);
    snprintf(apk_path, sizeof(apk_path), "%s/demo.apk", root);
    snprintf(rec_path, sizeof(rec_path), "%s/rec.json", root);
    snprintf(big_apk, sizeof(big_apk), "%s/big.apk", root);
    snprintf(bad_inst_file, sizeof(bad_inst_file), "%s/not_a_dir", root);

    CHK(mkdir(stage_dir, 0755) == 0, "mkdir stage_dir");
    CHK(mkdir(installed_dir, 0755) == 0, "mkdir installed_dir");
    CHK(mkdir(work_dir, 0755) == 0, "mkdir work_dir");
    CHK(build_minimal_apk(apk_path, "com.b1.honestdemo") == 0, "build_minimal_apk");
    const char *rec_json = "{\"package\":\"com.b1.honestdemo\",\"label\":\"B1DemoApp\",\"main_activity\":\".MainActivity\",\"version_name\":\"1.0\"}";
    CHK(write_file_bytes(rec_path, rec_json, strlen(rec_json)) == 0, "write record json");
    CHK(write_file_bytes(bad_inst_file, "blocking-regular-file", 21U) == 0, "write regular file blocker");

    /* ===== Suite 1: P1-20 Unified 4095 MiB real boundary acceptance (1 GiB, 2 GiB, 4095 MiB) & +1 B reject ===== */
    {
        const uint64_t valid_sizes[3] = {
            1073741824ULL, /* 1 GiB */
            2147483648ULL, /* 2 GiB */
            4293918720ULL  /* exact 4095 MiB */
        };
        const char *size_labels[3] = { "1 GiB", "2 GiB", "exact 4095 MiB" };
        for (int si = 0; si < 3; ++si) {
            char sp_apk[256];
            snprintf(sp_apk, sizeof(sp_apk), "%s/sparse_%d.apk", root, si);
            CHK(build_sparse_valid_apk(sp_apk, "com.b1.largepkg", valid_sizes[si]) == 0,
                "P1-20 build valid sparse large APK");
            struct stat sst;
            CHK(stat(sp_apk, &sst) == 0 && (uint64_t)sst.st_size == valid_sizes[si],
                "P1-20 sparse APK exact st_size matches target");
            int sfd = open(sp_apk, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            char verr[256] = "";
            CHK(sfd >= 0 && anco_verify_zip_apk_magic_fd(sfd, 1, verr, sizeof(verr)) == 0,
                "P1-20 anco_verify_zip_apk_magic_fd ACCEPTS 1GiB/2GiB/4095MiB valid APK");
            if (sfd >= 0) close(sfd);
            pkg_direct_info_t sinfo;
            verr[0] = '\0';
            int sirc = pkg_direct_inspect(sp_apk, NULL, &sinfo, verr, sizeof(verr));
            CHK(sirc == 0 && sinfo.kind == PKG_KIND_ANDROID_APK &&
                strcmp(sinfo.bundle_or_pkg, "com.b1.largepkg") == 0,
                "P1-20 pkg_direct_inspect ACCEPTS 1GiB/2GiB/4095MiB valid APK");
            (void)size_labels[si];
            (void)unlink(sp_apk);
        }

        uint8_t zeros[65537] = {0};
        CHK(sparse_crc(sizeof(zeros)) == simple_crc32(zeros,sizeof(zeros)),"sparse CRC32 matches bytewise CRC");
        CHK(build_sparse_valid_apk(big_apk,"com.b1.largepkg",ANCO_OPT1_MAX_APK_BYTES+1ULL) == 0,
            "4095MiB+1 valid ZIP");
        anco_opt1_pkg_cfg_t cfg;
        anco_opt1_pkg_cfg_defaults(&cfg);
        cfg.isulad_sock = missing_sock;
        cfg.freezer_sock = missing_sock;
        cfg.stage_host_dir = stage_dir;
        cfg.installed_dir = installed_dir;
        anco_opt1_pkg_res_t res;
        char err[256] = "";
        int rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", big_apk, -1, rec_path, &res, err, sizeof(err));
        CHK(rc == -EFBIG, "P1-20 opt1_pkg_install rejects 4095MiB+1B with -EFBIG");
        CHK(strstr(err, "4095 MiB") != NULL, "P1-20 error mentions unified 4095 MiB bound");

        pkg_direct_info_t pinfo;
        err[0] = '\0';
        int irc = pkg_direct_inspect(big_apk, NULL, &pinfo, err, sizeof(err));
        CHK(irc < 0, "P1-20 pkg_direct_inspect rejects 4095MiB+1B sparse file");
        CHK(build_sparse_valid_apk(big_apk,"com.b1.largepkg",4294967296ULL) == 0,"4GiB valid ZIP");
        CHK(pkg_direct_inspect(big_apk,NULL,&pinfo,err,sizeof(err)) < 0,"4GiB inspect reject");
        CHK(anco_opt1_pkg_install(&cfg,"com.b1.largepkg",big_apk,-1,rec_path,&res,err,sizeof(err)) == -EFBIG,
            "4GiB controller reject");
        (void)unlink(big_apk);
    }

    /* ===== Suite 2: P1-20 CONTAINER_NOT_RUNNING when isulad absent or container stopped ===== */
    {
        anco_opt1_pkg_cfg_t cfg;
        anco_opt1_pkg_cfg_defaults(&cfg);
        cfg.isulad_sock = missing_sock;
        cfg.freezer_sock = missing_sock;
        cfg.stage_host_dir = stage_dir;
        cfg.installed_dir = installed_dir;
        anco_opt1_pkg_res_t res;
        char err[256] = "";
        int rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", apk_path, -1, rec_path, &res, err, sizeof(err));
        CHK(rc == -ENODEV, "P1-20 missing isulad.sock returns -ENODEV");
        CHK(res.container_running == 0U && res.pms_installed == 0U, "P1-20 missing isulad sets container_running=0");
        CHK(strstr(err, "CONTAINER_NOT_RUNNING") != NULL, "P1-20 missing isulad emits CONTAINER_NOT_RUNNING");
    }

    mock_isulad_t isulad;
    CHK(mock_isulad_start(&isulad, isock, stage_dir, "/data/local/tmp/dijun_pkg_stage") == 0, "start mock isulad");

    {
        pthread_mutex_lock(&isulad.mtx);
        isulad.container_status = 1; /* STOPPED */
        pthread_mutex_unlock(&isulad.mtx);

        anco_opt1_pkg_cfg_t cfg;
        anco_opt1_pkg_cfg_defaults(&cfg);
        cfg.isulad_sock = isock;
        cfg.freezer_sock = missing_sock;
        cfg.stage_host_dir = stage_dir;
        cfg.installed_dir = installed_dir;
        anco_opt1_pkg_res_t res;
        char err[256] = "";
        int rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", apk_path, -1, rec_path, &res, err, sizeof(err));
        CHK(rc == -ENODEV, "P1-20 stopped container returns -ENODEV");
        CHK(res.container_running == 0U && res.pms_installed == 0U, "P1-20 stopped container sets container_running=0");
        CHK(strstr(err, "CONTAINER_NOT_RUNNING") != NULL, "P1-20 stopped container emits CONTAINER_NOT_RUNNING");

        pthread_mutex_lock(&isulad.mtx);
        isulad.container_status = 0; /* EMPTY list */
        pthread_mutex_unlock(&isulad.mtx);
        err[0] = '\0';
        rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", apk_path, -1, rec_path, &res, err, sizeof(err));
        CHK(rc == -ENODEV && strstr(err, "CONTAINER_NOT_RUNNING") != NULL, "P1-20 empty container list returns -ENODEV + CONTAINER_NOT_RUNNING");

        pthread_mutex_lock(&isulad.mtx);
        isulad.container_status = 3; /* RUNNING */
        pthread_mutex_unlock(&isulad.mtx);
    }

    /* ===== Suite 3: P1-22 Honest sub-status reporting across Freezer / Record / PMS outcomes ===== */
    /* 3A: Freezer absent -> freezer_thawed=0, lease=0, pms=1, rec=1, clean=1, pending_bms_sync */
    {
        anco_opt1_pkg_cfg_t cfg;
        anco_opt1_pkg_cfg_defaults(&cfg);
        cfg.isulad_sock = isock;
        cfg.freezer_sock = missing_sock;
        cfg.stage_host_dir = stage_dir;
        cfg.installed_dir = installed_dir;
        anco_opt1_pkg_res_t res;
        char err[256] = "";
        int rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", apk_path, -1, rec_path, &res, err, sizeof(err));
        CHK(rc == 0, "3A install succeeds without freezer");
        CHK(res.freezer_thawed == 0U, "3A freezer_thawed MUST be 0 when freezer absent");
        CHK(res.freezer_lease_acquired == 0U, "3A freezer_lease_acquired MUST be 0 when freezer absent");
        CHK(res.container_running == 1U, "3A container_running == 1");
        CHK(res.pms_installed == 1U, "3A pms_installed == 1");
        CHK(res.installed_record_written == 1U, "3A installed_record_written == 1");
        CHK(res.staging_cleaned == 1U, "3A staging_cleaned == 1");
        CHK(res.has_warnings == 0U, "3A has_warnings == 0");
        CHK(strcmp(res.bms_sync_state, "pending_bms_sync") == 0, "3A honest bms_sync_state == pending_bms_sync");
    }

    /* 3B: Freezer active with OK THAWED (no explicit lease receipt) -> thawed=1, lease=0 (P1-22: NEVER infer lease!) */
    {
        mock_freezer_t frz;
        CHK(mock_freezer_start(&frz, fsock, "OK THAWED\n") == 0, "3B start mock freezer OK without lease field");
        anco_opt1_pkg_cfg_t cfg;
        anco_opt1_pkg_cfg_defaults(&cfg);
        cfg.isulad_sock = isock;
        cfg.freezer_sock = fsock;
        cfg.stage_host_dir = stage_dir;
        cfg.installed_dir = installed_dir;
        anco_opt1_pkg_res_t res;
        char err[256] = "";
        int rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", apk_path, -1, rec_path, &res, err, sizeof(err));
        CHK(rc == 0, "3B install succeeds with freezer OK");
        CHK(res.freezer_thawed == 1U && res.freezer_lease_acquired == 0U,
            "3B P1-22 thaw ACK without lease_acquired MUST keep lease=0 (never inferred)");
        CHK(res.pms_installed == 1U && res.installed_record_written == 1U && res.staging_cleaned == 1U, "3B full sub-status true");
        CHK(strcmp(res.bms_sync_state, "pending_bms_sync") == 0, "3B never fabricates BMS sync");
        mock_freezer_stop(&frz, fsock);
    }

    /* 3B2: Freezer JSON with explicit lease_acquired:false -> thawed=1, lease=0 (never overwritten!) */
    {
        mock_freezer_t frz;
        CHK(mock_freezer_start(&frz, fsock, "{\"ok\":true,\"cmd\":\"THAW\",\"lease_acquired\":false}\n") == 0,
            "3B2 start mock freezer explicit lease_acquired=false");
        anco_opt1_pkg_cfg_t cfg;
        anco_opt1_pkg_cfg_defaults(&cfg);
        cfg.isulad_sock = isock;
        cfg.freezer_sock = fsock;
        cfg.stage_host_dir = stage_dir;
        cfg.installed_dir = installed_dir;
        anco_opt1_pkg_res_t res;
        char err[256] = "";
        int rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", apk_path, -1, rec_path, &res, err, sizeof(err));
        CHK(rc == 0 && res.freezer_thawed == 1U && res.freezer_lease_acquired == 0U,
            "3B2 P1-22 explicit lease_acquired=false MUST stay 0");
        mock_freezer_stop(&frz, fsock);
    }

    /* 3B3: Freezer JSON with explicit lease_acquired:true -> thawed=1, lease=1 */
    {
        mock_freezer_t frz;
        CHK(mock_freezer_start(&frz, fsock, "{\"ok\":true,\"cmd\":\"THAW\",\"lease_acquired\":true}\n") == 0,
            "3B3 start mock freezer explicit lease_acquired=true");
        anco_opt1_pkg_cfg_t cfg;
        anco_opt1_pkg_cfg_defaults(&cfg);
        cfg.isulad_sock = isock;
        cfg.freezer_sock = fsock;
        cfg.stage_host_dir = stage_dir;
        cfg.installed_dir = installed_dir;
        anco_opt1_pkg_res_t res;
        char err[256] = "";
        int rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", apk_path, -1, rec_path, &res, err, sizeof(err));
        CHK(rc == 0 && res.freezer_thawed == 1U && res.freezer_lease_acquired == 1U,
            "3B3 P1-22 explicit lease_acquired=true sets lease=1");
        mock_freezer_stop(&frz, fsock);
    }

    /* 3C: Freezer replies ERR -> freezer_thawed=0, lease=0 */
    {
        mock_freezer_t frz;
        CHK(mock_freezer_start(&frz, fsock, "ERR BUSY\n") == 0, "3C start mock freezer ERR");
        anco_opt1_pkg_cfg_t cfg;
        anco_opt1_pkg_cfg_defaults(&cfg);
        cfg.isulad_sock = isock;
        cfg.freezer_sock = fsock;
        cfg.stage_host_dir = stage_dir;
        cfg.installed_dir = installed_dir;
        anco_opt1_pkg_res_t res;
        char err[256] = "";
        int rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", apk_path, -1, rec_path, &res, err, sizeof(err));
        CHK(rc == 0, "3C install proceeds best-effort when freezer replies ERR");
        CHK(res.freezer_thawed == 0U && res.freezer_lease_acquired == 0U, "3C freezer ERR MUST NOT fabricate thawed=1");
        mock_freezer_stop(&frz, fsock);
    }

    /* 3D: Record write fails (installed_dir points to regular file) -> honest warning propagated! */
    {
        anco_opt1_pkg_cfg_t cfg;
        anco_opt1_pkg_cfg_defaults(&cfg);
        cfg.isulad_sock = isock;
        cfg.freezer_sock = missing_sock;
        cfg.stage_host_dir = stage_dir;
        cfg.installed_dir = bad_inst_file;
        anco_opt1_pkg_res_t res;
        char err[256] = "";
        int rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", apk_path, -1, rec_path, &res, err, sizeof(err));
        CHK(rc == 0, "3D PMS install still returns 0 when only local inventory record write fails");
        CHK(res.pms_installed == 1U, "3D pms_installed == 1");
        CHK(res.installed_record_written == 0U, "3D installed_record_written MUST be 0 on write failure");
        CHK(res.has_warnings == 1U, "3D has_warnings MUST be 1 on record write failure");
        CHK(res.record_write_error[0] != '\0', "3D record_write_error must carry concrete error reason");
        CHK(res.staging_cleaned == 1U, "3D staging still cleaned");
    }

    /* 3E: PMS failure -> rc=-EIO, pms_installed=0, staging rolled back & cleaned */
    {
        pthread_mutex_lock(&isulad.mtx);
        isulad.pm_fail = 1;
        pthread_mutex_unlock(&isulad.mtx);
        anco_opt1_pkg_cfg_t cfg;
        anco_opt1_pkg_cfg_defaults(&cfg);
        cfg.isulad_sock = isock;
        cfg.freezer_sock = missing_sock;
        cfg.stage_host_dir = stage_dir;
        cfg.installed_dir = installed_dir;
        anco_opt1_pkg_res_t res;
        char err[256] = "";
        int rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", apk_path, -1, rec_path, &res, err, sizeof(err));
        CHK(rc == -EIO, "3E PMS failure returns -EIO");
        CHK(res.pms_installed == 0U && res.installed_record_written == 0U && res.staging_cleaned == 1U,
            "3E PMS failure reports pms=0, rec=0, staging_cleaned=1");
        pthread_mutex_lock(&isulad.mtx);
        isulad.pm_fail = 0;
        pthread_mutex_unlock(&isulad.mtx);
    }

    /* 3F: Live query + uninstall roundtrip */
    {
        pthread_mutex_lock(&isulad.mtx);
        snprintf(isulad.installed_pkg, sizeof(isulad.installed_pkg), "com.b1.honestdemo");
        pthread_mutex_unlock(&isulad.mtx);
        anco_opt1_pkg_cfg_t cfg;
        anco_opt1_pkg_cfg_defaults(&cfg);
        cfg.isulad_sock = isock;
        cfg.freezer_sock = missing_sock;
        cfg.stage_host_dir = stage_dir;
        cfg.installed_dir = installed_dir;
        char qbuf[2048] = "";
        char err[256] = "";
        int qrc = anco_opt1_pkg_query_json(&cfg, qbuf, sizeof(qbuf), err, sizeof(err));
        CHK(qrc == 0 && strstr(qbuf, "\"code\":0") != NULL &&
            strstr(qbuf, "com.b1.honestdemo") != NULL &&
            strstr(qbuf, "\"signSha256\"") != NULL &&
            strstr(qbuf, "\"signer\"") != NULL,
            "3F query returns code=0, installed APK and signature metadata fields");

        anco_opt1_pkg_res_t ures;
        int urc = anco_opt1_pkg_uninstall(&cfg, "com.b1.honestdemo", &ures, err, sizeof(err));
        CHK(urc == 0 && ures.staging_cleaned == 1U, "3F uninstall succeeds and cleans stage");
    }

    /* 3G: P1-20 Insufficient space budget (-ENOSPC) on file & stream paths -> 0 residual files */
    {
        anco_opt1_pkg_cfg_t cfg;
        anco_opt1_pkg_cfg_defaults(&cfg);
        cfg.isulad_sock = isock;
        cfg.freezer_sock = missing_sock;
        cfg.stage_host_dir = stage_dir;
        cfg.installed_dir = installed_dir;
        cfg.space_budget_override_bytes = 256ULL; /* Smaller than demo.apk */
        anco_opt1_pkg_res_t res;
        char err[256] = "";
        int rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", apk_path, -1, rec_path, &res, err, sizeof(err));
        CHK(rc == -ENOSPC && strstr(err, "INSUFFICIENT_SPACE") != NULL && res.staging_cleaned == 1U,
            "3G P1-20 file install rejects insufficient space with -ENOSPC");
        CHK(count_dir_entries(stage_dir) == 0, "3G P1-20 0 residual files in stage_dir after file -ENOSPC");

        int pfd[2];
        CHK(pipe(pfd) == 0, "3G create pipe for streaming -ENOSPC");
        int afd = open(apk_path, O_RDONLY | O_CLOEXEC);
        if (afd >= 0) {
            uint8_t buf[4096];
            ssize_t r = read(afd, buf, sizeof(buf));
            if (r > 0) {
                ssize_t w = write(pfd[1], buf, (size_t)r);
                (void)w;
            }
            close(afd);
        }
        close(pfd[1]);
        err[0] = '\0';
        rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", NULL, pfd[0], rec_path, &res, err, sizeof(err));
        close(pfd[0]);
        CHK(rc == -ENOSPC && strstr(err, "INSUFFICIENT_SPACE") != NULL && res.staging_cleaned == 1U,
            "3G P1-20 stream install rejects insufficient space with -ENOSPC");
        CHK(count_dir_entries(stage_dir) == 0, "3G P1-20 0 residual files in stage_dir after stream -ENOSPC");
    }

    /* 3H: P1-20 Mid-install cancellation (-ECANCELED) & truncated stream (-EBADMSG) -> 0 residuals */
    {
        anco_opt1_pkg_cfg_t cfg;
        anco_opt1_pkg_cfg_defaults(&cfg);
        cfg.isulad_sock = isock;
        cfg.freezer_sock = missing_sock;
        cfg.stage_host_dir = stage_dir;
        cfg.installed_dir = installed_dir;
        anco_opt1_pkg_res_t res;
        char err[256] = "";

        /* Truncated stream EOF */
        int pfd[2];
        CHK(pipe(pfd) == 0, "3H create truncated stream pipe");
        static const uint8_t partial_zip[16] = { 0x50, 0x4B, 0x03, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        ssize_t pw = write(pfd[1], partial_zip, sizeof(partial_zip));
        (void)pw;
        close(pfd[1]);
        int rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", NULL, pfd[0], rec_path, &res, err, sizeof(err));
        close(pfd[0]);
        CHK(rc == -EBADMSG && res.pms_installed == 0U && res.staging_cleaned == 1U,
            "3H P1-20 truncated stream rejected -EBADMSG with clean stage");
        CHK(count_dir_entries(stage_dir) == 0, "3H P1-20 0 residual files after truncated stream");

        /* A pending cancellation at entry is a separate boundary. */
        anco_opt1_pkg_request_cancel();
        rc = anco_opt1_pkg_install(&cfg, "com.b1.honestdemo", apk_path, -1, rec_path, &res, err, sizeof(err));
        anco_opt1_pkg_reset_cancel();
        CHK(rc == -ECANCELED && res.staging_cleaned == 1U, "3H pre-cancelled stream");
        CHK(count_dir_entries(stage_dir) == 0, "3H pre-cancelled cleanup");
    }

    const char *ctl = getenv("DIJUN_TEST_OPT1_CTL");
    CHK(ctl && ctl[0] == '/' && access(ctl,X_OK) == 0,"set DIJUN_TEST_OPT1_CTL to the host controller executable");
    if (ctl && ctl[0] == '/' && !access(ctl,X_OK)) {
        const uint64_t bytes = 32ULL*1024*1024;
        CHK(build_sparse_valid_apk(big_apk,"com.b1.largepkg",bytes) == 0,"interrupt fixture");
        pkg_direct_cfg_t cfg = { .work_root=work_dir, .opt1_pkg_ctl_bin=ctl, .isulad_sock_path=isock,
            .anco_freezer_sock=missing_sock, .anco_stage_host_dir=stage_dir, .installed_reg_dir=installed_dir };
        const int signals[] = {SIGKILL, SIGTERM, SIGSTOP};
        const char *names[] = {"SIGKILL", "SIGTERM", "timeout"};
        for (unsigned i=0; i<3; ++i) {
            interrupt_t interrupt = { .stage=stage_dir, .signo=signals[i] };
            pkg_direct_result_t result;
            char err[256] = "";
            pthread_t thread;
            cfg.opt1_timeout_ms = i == 2 ? 1500 : 8000;
            int started = pthread_create(&thread,NULL,interrupt_stream,&interrupt) == 0;
            CHK(started,"create staged file observer");
            if (!started) continue;
            int rc = pkg_direct_install_file(&cfg,big_apk,&result,err,sizeof(err));
            pthread_join(thread,NULL);
            CHK(interrupt.delivered && interrupt.observed > 0 && (uint64_t)interrupt.observed < bytes,"interrupt after partial write");
            CHK(rc < 0 && !result.pms_installed,"interrupted operation never reports PMS");
            if (i == 1) {
                CHK(rc == -ECANCELED && result.staging_cleaned,"mid-stream cancellation acknowledged");
            } else {
                CHK(i == 0 || rc == -ETIMEDOUT,"hung controller times out");
                CHK(!result.staging_cleaned && result.has_warnings && strstr(result.warning_detail,"cleanupError"),
                    "unconfirmed child cleanup requires warning");
            }
            int parent = count_dir_entries(work_dir), child = count_dir_entries(stage_dir);
            CHK(parent == 0 && child == 0,"no residual APK, output or parent staging");
            printf("interrupt=%s partial=%lld rc=%d cleaned=%u warnings=%u parent=%d child=%d\n",names[i],
                   (long long)interrupt.observed,rc,result.staging_cleaned,result.has_warnings,parent,child);
        }
        (void)unlink(big_apk);
    }

    mock_isulad_stop(&isulad, isock);

    /* ===== Suite 4: P1-22 & P1-20 pkg_direct_install_file Route 5 strict receipt, lease & cleanup checks ===== */
    {
        hook_ctx_t hctx = { .rc_to_return = 0, .calls = 0 };
        pkg_direct_cfg_t pcfg;
        memset(&pcfg, 0, sizeof(pcfg));
        pcfg.work_root = work_dir;
        pcfg.exec_hook = test_exec_hook;
        pcfg.exec_user = &hctx;
        pcfg.installed_reg_dir = installed_dir;
        pcfg.anco_stage_host_dir = stage_dir;

        pkg_direct_result_t pres;
        char err[256] = "";
        int rc = pkg_direct_install_file(&pcfg, apk_path, &pres, err, sizeof(err));
        CHK(rc == -EBADMSG && hctx.calls == 1,
            "4A P1-22 missing structured JSON receipt MUST Fail-Closed (-EBADMSG), never claim PMS ok");
        CHK(pres.kind == PKG_KIND_ANDROID_APK, "4A kind == PKG_KIND_ANDROID_APK");
        CHK(strcmp(pres.bundle_or_pkg, "com.b1.honestdemo") == 0, "4A parsed package id");
        CHK(pres.anco_unfrozen == 0U && pres.lease_acquired == 0U && pres.lease_released == 0U,
            "4A P1-22 MUST NOT fabricate unfrozen or lease without receipt");
        CHK(pres.pms_installed == 0U && pres.sa66816_synced == 0U,
            "4A P1-22 missing receipt leaves pms_installed=0 & sa66816_synced=0");
        CHK(pres.installed_record_written == 0U, "4A missing receipt leaves installed_record_written=0");
        CHK(count_dir_entries(work_dir) == 0, "4A 0 residual staging dirs in work_dir");

        /* 4B: Hook returns -ENODEV -> PKG_DIRECT_ERR_CONTAINER_NOT_RUNNING */
        hctx.rc_to_return = -ENODEV;
        err[0] = '\0';
        rc = pkg_direct_install_file(&pcfg, apk_path, &pres, err, sizeof(err));
        CHK(rc == PKG_DIRECT_ERR_CONTAINER_NOT_RUNNING, "4B P1-20 -ENODEV maps to PKG_DIRECT_ERR_CONTAINER_NOT_RUNNING");
        CHK(strstr(err, "CONTAINER_NOT_RUNNING") != NULL, "4B P1-20 error contains CONTAINER_NOT_RUNNING");

        /* Real child-process mock opt1_pkg_ctl tests (4C .. 4H) */
        char mock_opt1[256], opt1_mode_f[256];
        snprintf(mock_opt1, sizeof(mock_opt1), "%s/mock_opt1_ctl.sh", root);
        snprintf(opt1_mode_f, sizeof(opt1_mode_f), "%s/opt1_mode.txt", root);
        char oscript[3072];
        snprintf(oscript, sizeof(oscript),
                 "#!/bin/sh\n"
                 "cat >/dev/null\n"
                 "rec_path=''\n"
                 "prev=''\n"
                 "for a in \"$@\"; do\n"
                 "  if [ \"$prev\" = '--record-json' ]; then rec_path=\"$a\"; fi\n"
                 "  prev=\"$a\"\n"
                 "done\n"
                 "m=$(cat \"%s\" 2>/dev/null || echo ok_no_lease)\n"
                 "if [ \"$m\" = 'ok_no_lease' ]; then\n"
                 "  printf '{\"ok\":true,\"package\":\"com.b1.honestdemo\",\"freezerThawed\":true,\"freezerLeaseAcquired\":false,\"containerRunning\":true,\"pmsInstalled\":true,\"installedRecordWritten\":true,\"stagingCleaned\":true,\"bmsSyncState\":\"pending_bms_sync\",\"sa66816Synced\":false,\"hasWarnings\":false}\\n'\n"
                 "  exit 0\n"
                 "fi\n"
                 "if [ \"$m\" = 'pms_false' ]; then\n"
                 "  printf '{\"ok\":true,\"package\":\"com.b1.honestdemo\",\"freezerThawed\":false,\"freezerLeaseAcquired\":false,\"containerRunning\":true,\"pmsInstalled\":false,\"installedRecordWritten\":false,\"stagingCleaned\":true,\"bmsSyncState\":\"pending_bms_sync\",\"sa66816Synced\":false,\"hasWarnings\":false}\\n'\n"
                 "  exit 0\n"
                 "fi\n"
                 "if [ \"$m\" = 'empty_stdout' ]; then\n"
                 "  exit 0\n"
                 "fi\n"
                 "if [ \"$m\" = 'fail_clean_err' ]; then\n"
                 "  printf '{\"ok\":false,\"errorCode\":\"INSTALL_FAILED\",\"pmsInstalled\":false,\"stagingCleaned\":false,\"hasWarnings\":true,\"cleanupError\":\"stage_unlink_eacces\",\"error\":\"pm_failed\"}\\n' >&2\n"
                 "  exit 1\n"
                 "fi\n"
                 "if [ \"$m\" = 'parent_cleanup_fail' ]; then\n"
                 "  if [ -n \"$rec_path\" ]; then mkdir -p \"$(dirname \"$rec_path\")/nested_blocker\" && : > \"$(dirname \"$rec_path\")/nested_blocker/lock\"; fi\n"
                 "  printf '{\"ok\":true,\"package\":\"com.b1.honestdemo\",\"freezerThawed\":false,\"freezerLeaseAcquired\":false,\"containerRunning\":true,\"pmsInstalled\":true,\"installedRecordWritten\":true,\"stagingCleaned\":true,\"bmsSyncState\":\"pending_bms_sync\",\"sa66816Synced\":false,\"hasWarnings\":false}\\n'\n"
                 "  exit 0\n"
                 "fi\n"
                 "if [ \"$m\" = 'crash_sigkill' ]; then\n"
                 "  kill -9 $$\n"
                 "fi\n"
                 "cat '%s'\nexit 0\n",
                 opt1_mode_f,opt1_mode_f);
        CHK(write_file_bytes(mock_opt1, oscript, strlen(oscript)) == 0 && chmod(mock_opt1, 0755) == 0,
            "4C write mock opt1_pkg_ctl child script");

        pkg_direct_cfg_t child_cfg;
        memset(&child_cfg, 0, sizeof(child_cfg));
        child_cfg.work_root = work_dir;
        child_cfg.opt1_pkg_ctl_bin = mock_opt1;
        child_cfg.installed_reg_dir = installed_dir;
        child_cfg.anco_stage_host_dir = stage_dir;

        /* 4C: freezerThawed=true + freezerLeaseAcquired=false MUST NOT overwrite lease to 1! */
        CHK(write_file_bytes(opt1_mode_f, "ok_no_lease", 11U) == 0, "4C set mode ok_no_lease");
        err[0] = '\0';
        rc = pkg_direct_install_file(&child_cfg, apk_path, &pres, err, sizeof(err));
        CHK(rc == 0 && pres.pms_installed == 1U && pres.anco_unfrozen == 1U && pres.lease_acquired == 0U &&
            pres.installed_record_written == 1U && pres.staging_cleaned == 1U && pres.has_warnings == 0U,
            "4C P1-22 freezerThawed=true & freezerLeaseAcquired=false preserved (never overwritten to 1)");
        CHK(count_dir_entries(work_dir) == 0, "4C 0 residual staging dirs");

        /* 4D: pmsInstalled=false with exit 0 -> Fail-Closed -EIO */
        CHK(write_file_bytes(opt1_mode_f, "pms_false", 9U) == 0, "4D set mode pms_false");
        err[0] = '\0';
        rc = pkg_direct_install_file(&child_cfg, apk_path, &pres, err, sizeof(err));
        CHK(rc == -EIO && pres.pms_installed == 0U,
            "4D P1-22 pmsInstalled=false fails closed -EIO even if child exited 0");
        CHK(count_dir_entries(work_dir) == 0, "4D 0 residual staging dirs");

        /* 4E: Missing structured JSON on exit 0 -> Fail-Closed -EBADMSG */
        CHK(write_file_bytes(opt1_mode_f, "empty_stdout", 12U) == 0, "4E set mode empty_stdout");
        err[0] = '\0';
        rc = pkg_direct_install_file(&child_cfg, apk_path, &pres, err, sizeof(err));
        CHK(rc == -EBADMSG && pres.pms_installed == 0U,
            "4E P1-22 empty stdout without structured receipt fails closed -EBADMSG");
        CHK(count_dir_entries(work_dir) == 0, "4E 0 residual staging dirs");

        /* 4F: Failed child carries cleanupError & stagingCleaned=false */
        CHK(write_file_bytes(opt1_mode_f, "fail_clean_err", 14U) == 0, "4F set mode fail_clean_err");
        err[0] = '\0';
        rc = pkg_direct_install_file(&child_cfg, apk_path, &pres, err, sizeof(err));
        CHK(rc < 0 && pres.pms_installed == 0U && pres.staging_cleaned == 0U &&
            pres.has_warnings == 1U && strstr(pres.warning_detail, "stage_unlink_eacces") != NULL,
            "4F P1-22 failure response propagates stagingCleaned=false & cleanupError");
        CHK(count_dir_entries(work_dir) == 0, "4F 0 residual staging dirs");

        /* 4G: Parent sa_stage_dir cleanup failure MUST NOT be ignored! */
        CHK(write_file_bytes(opt1_mode_f, "parent_cleanup_fail", 19U) == 0, "4G set mode parent_cleanup_fail");
        err[0] = '\0';
        rc = pkg_direct_install_file(&child_cfg, apk_path, &pres, err, sizeof(err));
        CHK(rc == 0 && pres.pms_installed == 1U && pres.staging_cleaned == 0U &&
            pres.has_warnings == 1U && pres.warning_detail[0] != '\0',
            "4G P1-22 parent sa_stage_dir rmdir failure sets staging_cleaned=0, has_warnings=1 & warning_detail");
        rm_tree(work_dir);
        CHK(mkdir(work_dir, 0755) == 0, "4G restore clean work_dir");

        /* 4H: Child killed abnormally (SIGKILL) -> fails cleanly & leaves 0 residual files */
        CHK(write_file_bytes(opt1_mode_f, "crash_sigkill", 13U) == 0, "4H set mode crash_sigkill");
        err[0] = '\0';
        rc = pkg_direct_install_file(&child_cfg, apk_path, &pres, err, sizeof(err));
        CHK(rc < 0 && !pres.pms_installed && !pres.staging_cleaned && pres.has_warnings &&
            strstr(pres.warning_detail,"cleanupError"),"4H missing child cleanup receipt");
        const char *invalid[] = {
            "{\"ok\":true,\"pmsInstalled\":true", "{\"pmsInstalled\":true}",
            "{\"ok\":true,\"nested\":{\"pmsInstalled\":true},\"pmsInstalled\":false}",
            "{\"ok\":true,\"nested\":[{\"pmsInstalled\":true}]}",
            "{\"ok\":true,\"pmsInstalled\":true}tail", "{\"ok\":true,\"pmsInstalled\":true,}",
            "{\"ok\":true,\"pmsInstalled\":true,\"pmsInstalled\":false}",
            "{\"ok\":1,\"pmsInstalled\":true}", "{\"ok\":true,\"pmsInstalled\":\"true\"}",
            "{\"ok\":true,\"pmsInstalled\":true,\"x\":[1}}", "{\"ok\":false,\"pmsInstalled\":true}",
            "{\"ok\":true,\"x\":\"\\\"pmsInstalled\\\":true\"}",
            "{\"ok\":true,\"action\":\"install\",\"package\":\"com.b1.honestdemo\",\"pmsInstalled\":true,\"code\":-13,\"stagingCleaned\":true}",
            "{\"ok\":true,\"action\":\"install\",\"package\":\"com.b1.honestdemo\",\"pmsInstalled\":true,\"code\":\"0\",\"stagingCleaned\":true}",
            "{\"ok\":true,\"action\":\"install\",\"package\":\"com.other.app\",\"pmsInstalled\":true,\"stagingCleaned\":true}",
            "{\"ok\":true,\"action\":\"uninstall\",\"package\":\"com.b1.honestdemo\",\"pmsInstalled\":true,\"stagingCleaned\":true}",
            "{\"ok\":true,\"action\":\"install\",\"pmsInstalled\":true,\"stagingCleaned\":true}"
        };
        for (size_t i=0; i<sizeof(invalid)/sizeof(invalid[0]); ++i) {
            CHK(write_file_bytes(opt1_mode_f,invalid[i],strlen(invalid[i])) == 0,"write invalid receipt");
            rc = pkg_direct_install_file(&child_cfg,apk_path,&pres,err,sizeof(err));
            CHK(rc < 0 && !pres.pms_installed && !pres.staging_cleaned && pres.has_warnings &&
                strstr(pres.warning_detail,"cleanupError"),"reject invalid receipt and unconfirmed cleanup");
        }
        const char *valid = " {\"nested\":[{\"pmsInstalled\":false},\"}\\\"\"],\"ok\" : true,\"action\":\"install\",\"package\":\"com.b1.honestdemo\",\"code\":0,\"pmsInstalled\": true} \n";
        CHK(write_file_bytes(opt1_mode_f,valid,strlen(valid)) == 0,"write valid receipt");
        rc = pkg_direct_install_file(&child_cfg,apk_path,&pres,err,sizeof(err));
        CHK(!rc && pres.pms_installed && !pres.staging_cleaned && pres.has_warnings,"top level success, cleanup unconfirmed");
        CHK(count_dir_entries(work_dir) == 0 && count_dir_entries(stage_dir) == 0,
            "4H P1-20 0 residual staging dirs/files after abnormal child exit");
    }

    rm_tree(root);

    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -999;
    CHK(fd_delta == 0, "fd_delta == 0 after all P1-20/P1-22 tests");

    printf("B1_PKG_DIRECT_OPT1_SUITE PASS=%d FAIL=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           g_pass, g_fail, fd_before, fd_after, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
