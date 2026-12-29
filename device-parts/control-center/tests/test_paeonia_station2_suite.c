/* SPDX-License-Identifier: Apache-2.0
 * test_paeonia_station2_suite.c - Offline ASan/UBSan test suite for PaeoniaStore
 * Station 2:
 *   1. CSB_MAX_NATIVE_LIBS = 2048 (600 libs, 2048 boundary, 2049 reject)
 *   2. 2 GiB / 4 GiB offset truncation guards
 *   3. pkg_direct_install_dir (--in-dir) mixed multi-module atomic bucketing & passthrough
 *   4. Fail-closed negatives (symlink, subdir, FIFO, empty, >64, ZipSlip, codeProtect, CERT_MISSING)
 *   5. pkg_direct_probe_caps (certs ready/missing + PAEONIA_DEVICE_PROFILE override)
 *   6. fd_delta == 0 and complete staging cleanup verification
 */
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#define _GNU_SOURCE

#include "codesign_block.h"
#include "pkg_direct_core.h"

#ifdef DIJUN_PKG_DIRECT_UNIT_TEST
extern void pkg_direct_test_set_root_open_errno(int err_no);
#endif
#include "sha256_p256.h"
#include "zip_inflate_hap.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static uint64_t test_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static uint8_t *read_all_file(const char *path, size_t *out_len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0) { close(fd); return NULL; }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz ? sz : 1U);
    if (!buf) { close(fd); return NULL; }
    size_t got = 0U;
    while (got < sz) {
        ssize_t r = read(fd, buf + got, sz - got);
        if (r > 0) got += (size_t)r;
        else if (r < 0 && errno == EINTR) continue;
        else { free(buf); close(fd); return NULL; }
    }
    close(fd);
    *out_len = sz;
    return buf;
}

_Static_assert(CSB_MAX_NATIVE_LIBS == 2048U, "CSB_MAX_NATIVE_LIBS must be 2048");
_Static_assert(PKG_DIRECT_MAX_APP_CHILDREN == 64U, "PKG_DIRECT_MAX_APP_CHILDREN must be 64");

static int g_pass = 0;
static int g_fail = 0;

#define CHK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] line %d: %s\n", __LINE__, (msg)); } \
} while (0)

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

static uint32_t simple_crc32(const uint8_t *data, size_t len) {
    uint32_t c = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; ++i) {
        c ^= data[i];
        for (int b = 0; b < 8; ++b) {
            c = (c >> 1) ^ ((c & 1U) ? 0xEDB88320U : 0U);
        }
    }
    return ~c;
}

static int write_all(int fd, const void *buf, size_t len) {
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

static int write_file_bytes_tmp(const char *path, const uint8_t *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    int rc = write_all(fd, buf, len);
    if (close(fd) != 0) rc = -1;
    return rc;
}

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') n++;
    }
    closedir(d);
    return n > 0 ? (n - 1) : 0;
}

static int count_dir_entries(const char *dir_path) {
    DIR *d = opendir(dir_path);
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        n++;
    }
    closedir(d);
    return n;
}

static void clean_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISLNK(st.st_mode) && S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            char sub[1024];
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                if (snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name) < (int)sizeof(sub)) {
                    clean_tree(sub);
                }
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
} mbuf_t;

static int mbuf_add(mbuf_t *m, const void *src, size_t n) {
    if (n == 0U) return 0;
    if (m->len + n > m->cap) {
        size_t ncap = m->cap ? m->cap * 2U : 4096U;
        while (ncap < m->len + n) ncap *= 2U;
        uint8_t *nb = (uint8_t *)realloc(m->buf, ncap);
        if (!nb) return -1;
        m->buf = nb;
        m->cap = ncap;
    }
    memcpy(m->buf + m->len, src, n);
    m->len += n;
    return 0;
}

typedef struct {
    const char *name;
    const void *data;
    size_t      len;
    uint16_t    method; /* 0 = store, 8 = deflate-stored-block */
} zip_spec_t;

static int build_zip_from_specs(const char *dst_path, const zip_spec_t *specs, size_t count) {
    int fd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;

    mbuf_t cd = {0};
    uint64_t off = 0ULL;
    int rc = 0;

    for (size_t i = 0U; i < count; ++i) {
        size_t fn_len = strlen(specs[i].name);
        const uint8_t *raw = (const uint8_t *)specs[i].data;
        size_t raw_len = specs[i].len;
        uint32_t crc = simple_crc32(raw, raw_len);

        uint8_t *pay = NULL;
        size_t pay_len = raw_len;
        uint16_t method = specs[i].method;
        if (method == 8U) {
            /* Valid RFC 1951 BFINAL=1, BTYPE=0 uncompressed stored block */
            if (raw_len > 65535U) { rc = -1; break; }
            pay_len = 5U + raw_len;
            pay = (uint8_t *)malloc(pay_len);
            if (!pay) { rc = -1; break; }
            pay[0] = 0x01U;
            wr16(pay + 1, (uint16_t)raw_len);
            wr16(pay + 3, (uint16_t)(raw_len ^ 0xFFFFU));
            if (raw_len > 0U) memcpy(pay + 5, raw, raw_len);
        }

        uint8_t lfh[30];
        memset(lfh, 0, sizeof(lfh));
        wr32(lfh + 0, 0x04034B50U);
        wr16(lfh + 4, 20U);
        wr16(lfh + 8, method);
        wr32(lfh + 14, crc);
        wr32(lfh + 18, (uint32_t)pay_len);
        wr32(lfh + 22, (uint32_t)raw_len);
        wr16(lfh + 26, (uint16_t)fn_len);

        if (write_all(fd, lfh, sizeof(lfh)) != 0 ||
            write_all(fd, specs[i].name, fn_len) != 0 ||
            (pay_len > 0U && write_all(fd, pay ? pay : raw, pay_len) != 0)) {
            free(pay);
            rc = -1;
            break;
        }
        free(pay);

        uint8_t cdh[46];
        memset(cdh, 0, sizeof(cdh));
        wr32(cdh + 0, 0x02014B50U);
        wr16(cdh + 4, 20U);
        wr16(cdh + 6, 20U);
        wr16(cdh + 10, method);
        wr32(cdh + 16, crc);
        wr32(cdh + 20, (uint32_t)pay_len);
        wr32(cdh + 24, (uint32_t)raw_len);
        wr16(cdh + 28, (uint16_t)fn_len);
        wr32(cdh + 42, (uint32_t)off);
        if (mbuf_add(&cd, cdh, sizeof(cdh)) != 0 ||
            mbuf_add(&cd, specs[i].name, fn_len) != 0) {
            rc = -1;
            break;
        }
        off += 30ULL + (uint64_t)fn_len + (uint64_t)pay_len;
    }

    if (rc == 0) {
        uint8_t eocd[22];
        memset(eocd, 0, sizeof(eocd));
        wr32(eocd + 0, 0x06054B50U);
        wr16(eocd + 8, (uint16_t)count);
        wr16(eocd + 10, (uint16_t)count);
        wr32(eocd + 12, (uint32_t)cd.len);
        wr32(eocd + 16, (uint32_t)off);
        if ((cd.len > 0U && write_all(fd, cd.buf, cd.len) != 0) ||
            write_all(fd, eocd, sizeof(eocd)) != 0) {
            rc = -1;
        }
    }
    free(cd.buf);
    close(fd);
    return rc;
}

static int build_n_libs_hap(const char *dst_path, const char *bundle_name, size_t nlibs) {
    char mjson[512];
    int mlen = snprintf(mjson, sizeof(mjson),
                        "{\"app\":{\"bundleName\":\"%s\",\"bundleType\":\"app\"},"
                        "\"module\":{\"name\":\"entry\",\"type\":\"entry\"}}",
                        bundle_name);
    if (mlen <= 0) return -1;

    size_t total = 1U + nlibs;
    zip_spec_t *specs = (zip_spec_t *)calloc(total, sizeof(zip_spec_t));
    char **names = (char **)calloc(nlibs ? nlibs : 1U, sizeof(char *));
    if (!specs || !names) {
        free(specs);
        free(names);
        return -1;
    }
    static const uint8_t kElfStub[16] = { 0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    specs[0].name = "module.json";
    specs[0].data = mjson;
    specs[0].len = (size_t)mlen;
    specs[0].method = 0U;

    int rc = 0;
    for (size_t i = 0U; i < nlibs; ++i) {
        names[i] = (char *)malloc(48U);
        if (!names[i]) { rc = -1; break; }
        snprintf(names[i], 48U, "libs/arm64-v8a/libmod_%04zu.so", i);
        specs[1U + i].name = names[i];
        specs[1U + i].data = kElfStub;
        specs[1U + i].len = sizeof(kElfStub);
        specs[1U + i].method = 0U;
    }
    if (rc == 0) {
        rc = build_zip_from_specs(dst_path, specs, total);
    }
    for (size_t i = 0U; i < nlibs; ++i) free(names[i]);
    free(names);
    free(specs);
    return rc;
}

static int build_module_zip(const char *dst_path, const char *bundle_name,
                            const char *bundle_type_or_null, const char *mod_name,
                            const char *mod_type, int deflate_assets,
                            int include_encrypt, int include_zipslip) {
    char mjson[512];
    int mlen = 0;
    if (bundle_type_or_null && bundle_type_or_null[0]) {
        mlen = snprintf(mjson, sizeof(mjson),
                        "{\"app\":{\"bundleName\":\"%s\",\"bundleType\":\"%s\"},"
                        "\"module\":{\"name\":\"%s\",\"type\":\"%s\"}}",
                        bundle_name, bundle_type_or_null, mod_name, mod_type);
    } else {
        mlen = snprintf(mjson, sizeof(mjson),
                        "{\"app\":{\"bundleName\":\"%s\"},"
                        "\"module\":{\"name\":\"%s\",\"type\":\"%s\"}}",
                        bundle_name, mod_name, mod_type);
    }
    if (mlen <= 0) return -1;

    static const uint8_t kSo[] = { 0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 'T', 'E', 'S', 'T', 1, 2, 3, 4 };
    static const uint8_t kAbc[] = { 'P', 'A', 'N', 'D', 'A', 0, 0, 1, 0, 0, 0, 0 };
    static const uint8_t kEnc[] = "codeProtect=1";
    static const uint8_t kSlip[] = "evil";

    zip_spec_t specs[5];
    size_t n = 0U;
    specs[n++] = (zip_spec_t){ "module.json", mjson, (size_t)mlen, 0U };
    specs[n++] = (zip_spec_t){ "libs/arm64-v8a/libdemo.so", kSo, sizeof(kSo), deflate_assets ? 8U : 0U };
    specs[n++] = (zip_spec_t){ "ets/modules.abc", kAbc, sizeof(kAbc), deflate_assets ? 8U : 0U };
    if (include_encrypt) {
        specs[n++] = (zip_spec_t){ "encrypt/metadata.info", kEnc, sizeof(kEnc) - 1U, 0U };
    }
    if (include_zipslip) {
        specs[n++] = (zip_spec_t){ "../escape.txt", kSlip, sizeof(kSlip) - 1U, 0U };
    }
    return build_zip_from_specs(dst_path, specs, n);
}

typedef struct {
    char     mode[8]; /* "-s" or "-p" */
    char     target[640];
    int      file_count;
    int      hap_count;
    int      hsp_count;
    int      all_4k_aligned;
    int      all_codesign_valid;
} bm_call_t;

typedef struct {
    bm_call_t calls[16];
    size_t    count;
    char      cert_dir[512];
} mock_bm_ctx_t;

static int verify_staged_module_file(const char *path, const char *cert_dir,
                                     int *out_aligned, int *out_cs_ok) {
    *out_aligned = 0;
    *out_cs_ok = 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); return -1; }
    hap_reader_t r;
    hap_fd_reader_ctx_t fctx;
    hap_reader_init_fd(&r, &fctx, fd, (uint64_t)st.st_size);
    hap_layout_t lay;
    if (hap_parse_layout_reader(&r, &lay) != 0 || !lay.has_sb) { close(fd); return -1; }

    /* Check 4K alignment on .so and ets/modules.abc via CD */
    uint8_t *cd = (uint8_t *)malloc((size_t)lay.cd_size);
    if (!cd || r.read_at(r.ctx, cd, (size_t)lay.cd_size, lay.cd_off) != 0) {
        free(cd);
        close(fd);
        return -1;
    }
    int aligned = 1;
    size_t pos = 0U;
    while (pos + 46U <= (size_t)lay.cd_size) {
        uint16_t method = (uint16_t)cd[pos + 10] | ((uint16_t)cd[pos + 11] << 8);
        uint16_t fn_len = (uint16_t)cd[pos + 28] | ((uint16_t)cd[pos + 29] << 8);
        uint16_t ex_len = (uint16_t)cd[pos + 30] | ((uint16_t)cd[pos + 31] << 8);
        uint16_t cm_len = (uint16_t)cd[pos + 32] | ((uint16_t)cd[pos + 33] << 8);
        uint32_t lfh_off = (uint32_t)cd[pos + 42] | ((uint32_t)cd[pos + 43] << 8) |
                           ((uint32_t)cd[pos + 44] << 16) | ((uint32_t)cd[pos + 45] << 24);
        const char *fn = (const char *)(cd + pos + 46);
        int check_4k = ((fn_len >= 3U && memcmp(fn + fn_len - 3U, ".so", 3U) == 0) ||
                        (fn_len == 15U && memcmp(fn, "ets/modules.abc", 15U) == 0));
        if (check_4k) {
            uint8_t lfh[30];
            if (r.read_at(r.ctx, lfh, 30U, lfh_off) != 0) { aligned = 0; break; }
            uint16_t lfn = (uint16_t)lfh[26] | ((uint16_t)lfh[27] << 8);
            uint16_t lex = (uint16_t)lfh[28] | ((uint16_t)lfh[29] << 8);
            uint64_t data_off = (uint64_t)lfh_off + 30ULL + (uint64_t)lfn + (uint64_t)lex;
            if (method != 0U || (data_off % 4096ULL) != 0ULL) {
                aligned = 0;
                break;
            }
        }
        pos += 46U + fn_len + ex_len + cm_len;
    }
    free(cd);

    const hap_subblock_desc_t *cs = hap_find_subblock(&lay, HAP_SUBBLOCK_CODESIGN);
    int cs_ok = 0;
    if (cs) {
        char root_p[640];
        x509_cert_info_t rca = {0};
        snprintf(root_p, sizeof(root_p), "%s/dijun_root_ca.cert.pem", cert_dir);
        if (x509_load_cert_pem(root_p, &rca) == 0) {
            size_t libs = 0U;
            if (codesign_verify_block_reader(&r, &lay, lay.sb_start + (uint64_t)cs->offset,
                                             cs->length, 1, &rca, &libs) == 0) {
                cs_ok = 1;
            }
            x509_cert_info_free(&rca);
        }
    }
    close(fd);
    *out_aligned = aligned;
    *out_cs_ok = cs_ok;
    return 0;
}

static int mock_bm_hook(const char *const argv[], void *user_ctx) {
    mock_bm_ctx_t *m = (mock_bm_ctx_t *)user_ctx;
    if (!argv || !argv[0] || strcmp(argv[0], "/system/bin/bm") != 0) return -1;
    if (!argv[1] || strcmp(argv[1], "install") != 0 ||
        !argv[2] || strcmp(argv[2], "-r") != 0 ||
        !argv[3] || !argv[4]) return -1;
    if (m->count >= 16U) return -1;
    bm_call_t *c = &m->calls[m->count++];
    memset(c, 0, sizeof(*c));
    snprintf(c->mode, sizeof(c->mode), "%s", argv[3]);
    snprintf(c->target, sizeof(c->target), "%s", argv[4]);
    c->all_4k_aligned = 1;
    c->all_codesign_valid = 1;

    if (strcmp(c->mode, "-s") == 0) {
        int al = 0, cs = 0;
        if (verify_staged_module_file(c->target, m->cert_dir, &al, &cs) != 0) return -1;
        c->file_count = 1;
        c->hsp_count = 1;
        c->all_4k_aligned = al;
        c->all_codesign_valid = cs;
    } else if (strcmp(c->mode, "-p") == 0) {
        struct stat st;
        if (stat(c->target, &st) != 0) return -1;
        if (S_ISDIR(st.st_mode)) {
            DIR *d = opendir(c->target);
            if (!d) return -1;
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char fp[768];
                snprintf(fp, sizeof(fp), "%s/%s", c->target, de->d_name);
                int al = 0, cs = 0;
                if (verify_staged_module_file(fp, m->cert_dir, &al, &cs) != 0) {
                    closedir(d);
                    return -1;
                }
                if (!al) c->all_4k_aligned = 0;
                if (!cs) c->all_codesign_valid = 0;
                c->file_count++;
                size_t nl = strlen(de->d_name);
                if (nl >= 4U && strcmp(de->d_name + nl - 4U, ".hap") == 0) c->hap_count++;
                if (nl >= 4U && strcmp(de->d_name + nl - 4U, ".hsp") == 0) c->hsp_count++;
            }
            closedir(d);
        } else {
            int al = 0, cs = 0;
            if (verify_staged_module_file(c->target, m->cert_dir, &al, &cs) != 0) return -1;
            c->file_count = 1;
            c->all_4k_aligned = al;
            c->all_codesign_valid = cs;
        }
    }
    return 0;
}

static int dummy_zero_read(void *ctx, void *buf, size_t len, uint64_t off) {
    (void)ctx;
    (void)off;
    memset(buf, 0, len);
    return 0;
}

static int test_codesign_n_libs(const char *root, const char *cert_dir,
                                const x509_cert_info_t *root_ca,
                                const x509_cert_info_t *sub_ca,
                                const x509_cert_info_t *app_cert,
                                const uint8_t app_priv[32],
                                size_t nlibs, int verify_mode, int expect_ok) {
    char hp[512];
    snprintf(hp, sizeof(hp), "%s/nlibs_%zu.hap", root, nlibs);
    if (build_n_libs_hap(hp, "com.paeonia.biglib", nlibs) != 0) return -1;

    int fd = open(hp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) { (void)unlink(hp); return -1; }
    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); (void)unlink(hp); return -1; }

    hap_reader_t r;
    hap_fd_reader_ctx_t fctx;
    hap_reader_init_fd(&r, &fctx, fd, (uint64_t)st.st_size);
    hap_layout_t lay;
    int rc = -1;
    if (hap_parse_layout_reader(&r, &lay) == 0) {
        uint8_t *blk = NULL;
        size_t blk_len = 0U, out_nlibs = 0U;
        int brc = codesign_build_block_reader(&r, &lay, (uint32_t)(lay.sb_start + 48ULL),
                                              app_cert, sub_ca, app_priv,
                                              "261223000000Z",
                                              &blk, &blk_len, &out_nlibs);
        if (!expect_ok) {
            rc = (brc != 0 && blk == NULL) ? 0 : -1;
        } else if (brc == 0 && blk != NULL && out_nlibs == nlibs) {
            /* Write signed wrapper HAP via hap_write_signed_reader so verify reads full layout */
            uint8_t p7b_dummy[4] = { '{', '}', '\n', '\0' };
            uint8_t sig_dummy[4] = { 0x30, 0x02, 0x05, 0x00 };
            char sp[512];
            snprintf(sp, sizeof(sp), "%s/nlibs_%zu_signed.hap", root, nlibs);
            if (hap_write_signed_reader(sp, &r, &lay, blk, blk_len,
                                        p7b_dummy, sizeof(p7b_dummy),
                                        sig_dummy, sizeof(sig_dummy)) == 0) {
                int sfd = open(sp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                struct stat sst;
                if (sfd >= 0 && fstat(sfd, &sst) == 0) {
                    hap_reader_t sr;
                    hap_fd_reader_ctx_t sfctx;
                    hap_reader_init_fd(&sr, &sfctx, sfd, (uint64_t)sst.st_size);
                    hap_layout_t slay;
                    if (hap_parse_layout_reader(&sr, &slay) == 0) {
                        const hap_subblock_desc_t *cs = hap_find_subblock(&slay, HAP_SUBBLOCK_CODESIGN);
                        size_t vlibs = 0U;
                        if (cs && codesign_verify_block_reader(&sr, &slay,
                                                               slay.sb_start + (uint64_t)cs->offset,
                                                               cs->length, verify_mode,
                                                               root_ca, &vlibs) == 0 &&
                            vlibs == nlibs) {
                            rc = 0;
                        }
                    }
                    close(sfd);
                }
                (void)unlink(sp);
            }
            free(blk);
        } else {
            free(blk);
        }
    }
    close(fd);
    (void)unlink(hp);
    (void)cert_dir;
    return rc;
}

static int write_tiny_file(const char *path, const char *txt) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    int rc = write_all(fd, txt, strlen(txt));
    close(fd);
    return rc;
}

int main(void) {
    const char *cert_dir = getenv("PAEONIA_TEST_CERT_DIR");
    const char *base_tmp = getenv("DIJUN_TEST_TMP");
    if (!base_tmp || !base_tmp[0]) base_tmp = getenv("TMPDIR");
    if (!cert_dir || !cert_dir[0] || !base_tmp || base_tmp[0] != '/') {
        fprintf(stderr, "Set PAEONIA_TEST_CERT_DIR and DIJUN_TEST_TMP\n");
        return 2;
    }

    int fd_before = count_open_fds();
    char root_tmpl[256];
    snprintf(root_tmpl, sizeof(root_tmpl), "%s/st2_XXXXXX", base_tmp);
    char *root = mkdtemp(root_tmpl);
    CHK(root != NULL, "mkdtemp root");
    if (!root) return 1;

    char work_dir[320], empty_certs[320];
    snprintf(work_dir, sizeof(work_dir), "%s/work", root);
    snprintf(empty_certs, sizeof(empty_certs), "%s/no_certs", root);
    CHK(mkdir(work_dir, 0755) == 0 && mkdir(empty_certs, 0755) == 0, "mkdir work/empty_certs");

    /* Load throwaway P-256 test certs */
    x509_cert_info_t root_ca = {0}, sub_ca = {0}, app_cert = {0};
    uint8_t app_priv[32] = {0};
    char cp[640];
    snprintf(cp, sizeof(cp), "%s/dijun_root_ca.cert.pem", cert_dir);
    CHK(x509_load_cert_pem(cp, &root_ca) == 0, "load test root CA");
    snprintf(cp, sizeof(cp), "%s/dijun_sub_ca.cert.pem", cert_dir);
    CHK(x509_load_cert_pem(cp, &sub_ca) == 0, "load test sub CA");
    snprintf(cp, sizeof(cp), "%s/dijun_app_signing.cert.pem", cert_dir);
    CHK(x509_load_cert_pem(cp, &app_cert) == 0, "load test app cert");
    snprintf(cp, sizeof(cp), "%s/dijun_app_signing.key.pem", cert_dir);
    CHK(ec_load_private_key_pem(cp, app_priv) == 0, "load test app key");

    /* ===== Test 1: 600 .so (>512), 2048 boundary, 2049 reject ===== */
    CHK(test_codesign_n_libs(root, cert_dir, &root_ca, &sub_ca, &app_cert, app_priv, 600U, 2, 1) == 0,
        "T1a 600 .so (>512) CodeSign build + coverage verify OK");
    CHK(test_codesign_n_libs(root, cert_dir, &root_ca, &sub_ca, &app_cert, app_priv, 2048U, 2, 1) == 0,
        "T1b exact 2048 .so boundary CodeSign build + coverage verify OK");
    CHK(test_codesign_n_libs(root, cert_dir, &root_ca, &sub_ca, &app_cert, app_priv, 2049U, 2, 0) == 0,
        "T1c 2049 .so rejected fail-closed");

    /* Quick full crypto verify on 100 .so (>8) via pkg_direct_sign_hmos_module + codesign_verify_block_reader mode=1 */
    {
        char in_p[400], aln_p[400], sig_p[400], err[256] = "";
        uint32_t realn = 0U;
        snprintf(in_p, sizeof(in_p), "%s/crypto_600.hap", root);
        snprintf(aln_p, sizeof(aln_p), "%s/crypto_600_aln.hap", root);
        snprintf(sig_p, sizeof(sig_p), "%s/crypto_600_sig.hap", root);
        CHK(build_n_libs_hap(in_p, "com.paeonia.c600", 600U) == 0 &&
            pkg_direct_repack_align_4k(in_p, aln_p, &realn, err, sizeof(err)) == 0 &&
            pkg_direct_sign_hmos_module(aln_p, sig_p, cert_dir, NULL, "261223000000Z", err, sizeof(err)) == 0,
            "T1d end-to-end align + sign 600-.so HAP OK");
        int sfd = open(sig_p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        struct stat sst;
        if (sfd >= 0 && fstat(sfd, &sst) == 0) {
            hap_reader_t sr;
            hap_fd_reader_ctx_t sfctx;
            hap_reader_init_fd(&sr, &sfctx, sfd, (uint64_t)sst.st_size);
            hap_layout_t slay;
            CHK(hap_parse_layout_reader(&sr, &slay) == 0 && slay.has_sb, "T1d parse signed 600-.so layout");
            const hap_subblock_desc_t *cs = hap_find_subblock(&slay, HAP_SUBBLOCK_CODESIGN);
            size_t vlibs = 0U;
            CHK(cs && codesign_verify_block_reader(&sr, &slay, slay.sb_start + (uint64_t)cs->offset,
                                                   cs->length, 1, &root_ca, &vlibs) == 0 && vlibs == 600U,
                "T1d full cryptographic verify (mode=1) passes for all 600 .so");
            close(sfd);
        } else {
            CHK(0, "T1d open signed 600-.so HAP");
        }
        (void)unlink(in_p); (void)unlink(aln_p); (void)unlink(sig_p);
    }

    /* ===== Test 2: 2 GiB / 4 GiB offset truncation guards ===== */
    {
        hap_reader_t zr = { NULL, 0x100000050ULL, dummy_zero_read };
        hap_layout_t zlay;
        memset(&zlay, 0, sizeof(zlay));
        zlay.file_size = 0x100000050ULL;
        zlay.sb_start = 0xFFFFFFFFULL - 16ULL;
        zlay.cd_off = zlay.sb_start;
        zlay.eocd_off = zlay.cd_off;
        zlay.eocd_size = 22ULL;
        uint8_t dummy_buf[4] = { 1, 2, 3, 4 };
        uint8_t digest[32];
        char out_tmp[400];
        snprintf(out_tmp, sizeof(out_tmp), "%s/should_not_exist.hap", root);
        CHK(hap_write_signed_reader(out_tmp, &zr, &zlay, dummy_buf, 4U, dummy_buf, 4U, dummy_buf, 4U) != 0,
            "T2a hap_write_signed_reader rejects sb_start + total_sb > UINT32_MAX");
        zlay.sb_start = 0x100000001ULL;
        CHK(hap_compute_merkle_sha256_reader(&zr, &zlay, NULL, 0ULL, 0U, NULL, 0U, digest) != 0,
            "T2b hap_compute_merkle_sha256_reader rejects sb_start > UINT32_MAX");
    }

    /* ===== Test 3: --in-dir mixed multi-module install + passthrough ===== */
    {
        char mdir[384], f_entry[448], f_inapp[448], f_shared[448];
        snprintf(mdir, sizeof(mdir), "%s/mixed_dir", root);
        CHK(mkdir(mdir, 0755) == 0, "T3 mkdir mixed_dir");
        snprintf(f_entry, sizeof(f_entry), "%s/01_entry.hap", mdir);
        snprintf(f_inapp, sizeof(f_inapp), "%s/02_feature.hsp", mdir);
        snprintf(f_shared, sizeof(f_shared), "%s/03_shared.hsp", mdir);
        CHK(build_module_zip(f_entry, "com.paeonia.demo", "app", "entry", "entry", 1, 0, 0) == 0, "T3 build entry.hap");
        CHK(build_module_zip(f_inapp, "com.paeonia.demo", NULL, "feat_lib", "shared", 1, 0, 0) == 0, "T3 build in-app .hsp");
        CHK(build_module_zip(f_shared, "com.paeonia.sharedlib", "shared", "common", "shared", 1, 0, 0) == 0, "T3 build cross-app shared.hsp");

        mock_bm_ctx_t bm;
        memset(&bm, 0, sizeof(bm));
        snprintf(bm.cert_dir, sizeof(bm.cert_dir), "%s", cert_dir);
        pkg_direct_cfg_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.cert_dir = cert_dir;
        cfg.work_root = work_dir;
        cfg.signing_time_utc = "261223000000Z";
        cfg.exec_hook = mock_bm_hook;
        cfg.exec_user = &bm;

        pkg_direct_result_t res;
        char err[512] = "";
        int rc = pkg_direct_install_dir(&cfg, mdir, &res, err, sizeof(err));
        CHK(rc == 0, "T3 mixed --in-dir succeeds");
        CHK(res.kind == PKG_KIND_HMOS_MULTI_APP, "T3 kind == PKG_KIND_HMOS_MULTI_APP");
        CHK(strcmp(res.bundle_or_pkg, "com.paeonia.demo") == 0, "T3 bundle_or_pkg backfilled");
        CHK(res.signed_modules == 3U && res.passthrough_modules == 0U && res.realigned_entries >= 6U,
            "T3 all 3 unsigned modules aligned & signed");
        CHK(res.bm_invocations == 2U && bm.count == 2U, "T3 exactly 2 bm calls (-s then -p)");
        CHK(strcmp(bm.calls[0].mode, "-s") == 0 && bm.calls[0].file_count == 1 &&
            bm.calls[0].all_4k_aligned && bm.calls[0].all_codesign_valid,
            "T3 call 0 is -s cross-app shared.hsp aligned & validly signed");
        CHK(strcmp(bm.calls[1].mode, "-p") == 0 && bm.calls[1].file_count == 2 &&
            bm.calls[1].hap_count == 1 && bm.calls[1].hsp_count == 1 &&
            bm.calls[1].all_4k_aligned && bm.calls[1].all_codesign_valid,
            "T3 call 1 is -p bucket_dir containing 1 .hap + 1 in-app .hsp aligned & signed");
        CHK(res.staging_cleaned == 1U && count_dir_entries(work_dir) == 0,
            "T3 staging dir 100% cleaned");
        CHK(count_dir_entries(mdir) == 3, "T3 caller dir files remain untouched");

        /* Pre-signed passthrough test (using empty_certs to prove zero cert access needed!) */
        char pt_dir[384], pt_aln[448], pt_sig[448];
        snprintf(pt_dir, sizeof(pt_dir), "%s/pt_dir", root);
        CHK(mkdir(pt_dir, 0755) == 0, "T3p mkdir pt_dir");
        snprintf(pt_aln, sizeof(pt_aln), "%s/pt_aln.hap", root);
        snprintf(pt_sig, sizeof(pt_sig), "%s/signed_entry.hap", pt_dir);
        uint32_t realn = 0U;
        CHK(pkg_direct_repack_align_4k(f_entry, pt_aln, &realn, err, sizeof(err)) == 0 &&
            pkg_direct_sign_hmos_module(pt_aln, pt_sig, cert_dir, NULL, "261223000000Z", err, sizeof(err)) == 0,
            "T3p prepare pre-signed .hap fixture");
        (void)unlink(pt_aln);

        memset(&bm, 0, sizeof(bm));
        snprintf(bm.cert_dir, sizeof(bm.cert_dir), "%s", cert_dir);
        cfg.cert_dir = empty_certs;
        rc = pkg_direct_install_dir(&cfg, pt_dir, &res, err, sizeof(err));
        CHK(rc == 0 && res.passthrough_modules == 1U && res.signed_modules == 0U &&
            res.bm_invocations == 1U && strcmp(bm.calls[0].mode, "-p") == 0 &&
            res.staging_cleaned == 1U && count_dir_entries(work_dir) == 0 &&
            count_dir_entries(pt_dir) == 1,
            "T3p pre-signed module passthrough works without local certs and leaves caller dir intact");
    }

    /* ===== Test 4: Fail-closed negative cases ===== */
    {
        mock_bm_ctx_t bm;
        pkg_direct_cfg_t cfg;
        pkg_direct_result_t res;
        char err[512];
        memset(&cfg, 0, sizeof(cfg));
        cfg.cert_dir = cert_dir;
        cfg.work_root = work_dir;
        cfg.signing_time_utc = "261223000000Z";
        cfg.exec_hook = mock_bm_hook;
        cfg.exec_user = &bm;
        snprintf(bm.cert_dir, sizeof(bm.cert_dir), "%s", cert_dir);

        /* 4a: Empty directory */
        char d[448], f[512];
        snprintf(d, sizeof(d), "%s/neg_empty", root);
        CHK(mkdir(d, 0755) == 0, "T4a mkdir");
        bm.count = 0U; err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, d, &res, err, sizeof(err)) != 0 && bm.count == 0U,
            "T4a empty dir rejected");

        /* 4b: Only non-.hap/.hsp regular file */
        snprintf(d, sizeof(d), "%s/neg_txt", root);
        CHK(mkdir(d, 0755) == 0, "T4b mkdir");
        snprintf(f, sizeof(f), "%s/readme.txt", d);
        CHK(write_tiny_file(f, "hi") == 0, "T4b write txt");
        bm.count = 0U;
        CHK(pkg_direct_install_dir(&cfg, d, &res, err, sizeof(err)) != 0 && bm.count == 0U,
            "T4b dir with only .txt rejected as empty");

        /* 4c: Symlink inside directory (named .hap) */
        snprintf(d, sizeof(d), "%s/neg_sym", root);
        CHK(mkdir(d, 0755) == 0, "T4c mkdir");
        snprintf(f, sizeof(f), "%s/mixed_dir/01_entry.hap", root);
        char lnk[512];
        snprintf(lnk, sizeof(lnk), "%s/evil.hap", d);
        CHK(symlink(f, lnk) == 0, "T4c symlink");
        bm.count = 0U; err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, d, &res, err, sizeof(err)) != 0 &&
            strstr(err, "symlink") != NULL && bm.count == 0U,
            "T4c symlink inside dir rejected");

        /* 4d: Subdirectory inside directory */
        snprintf(d, sizeof(d), "%s/neg_sub", root);
        CHK(mkdir(d, 0755) == 0, "T4d mkdir");
        snprintf(lnk, sizeof(lnk), "%s/sub", d);
        CHK(mkdir(lnk, 0755) == 0, "T4d nested mkdir");
        bm.count = 0U; err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, d, &res, err, sizeof(err)) != 0 &&
            strstr(err, "subdirectory") != NULL && bm.count == 0U,
            "T4d subdirectory rejected");

        /* 4e: FIFO inside directory */
        snprintf(d, sizeof(d), "%s/neg_fifo", root);
        CHK(mkdir(d, 0755) == 0, "T4e mkdir");
        snprintf(lnk, sizeof(lnk), "%s/pipe.hap", d);
        CHK(mkfifo(lnk, 0644) == 0, "T4e mkfifo");
        bm.count = 0U; err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, d, &res, err, sizeof(err)) != 0 && bm.count == 0U,
            "T4e FIFO rejected");

        /* 4f: > PKG_DIRECT_MAX_APP_CHILDREN (65 .hap files) */
        snprintf(d, sizeof(d), "%s/neg_65", root);
        CHK(mkdir(d, 0755) == 0, "T4f mkdir");
        for (int i = 0; i < 65; ++i) {
            snprintf(lnk, sizeof(lnk), "%s/m_%02d.hap", d, i);
            CHK(write_tiny_file(lnk, "placeholder-not-even-opened") == 0, "T4f create file");
        }
        bm.count = 0U; err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, d, &res, err, sizeof(err)) != 0 &&
            strstr(err, "64") != NULL && bm.count == 0U,
            "T4f 65 modules (>64) rejected");

        /* 4g: encrypt/metadata.info (codeProtect) */
        snprintf(d, sizeof(d), "%s/neg_enc", root);
        CHK(mkdir(d, 0755) == 0, "T4g mkdir");
        snprintf(lnk, sizeof(lnk), "%s/enc.hap", d);
        CHK(build_module_zip(lnk, "com.paeonia.enc", "app", "entry", "entry", 0, 1, 0) == 0, "T4g build enc");
        bm.count = 0U; err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, d, &res, err, sizeof(err)) != 0 &&
            strstr(err, "CODE_PROTECT_ENCRYPTED") != NULL && bm.count == 0U &&
            count_dir_entries(work_dir) == 0,
            "T4g encrypt/metadata.info rejected & staging cleaned");

        /* 4h: ZipSlip entry inside .hap */
        snprintf(d, sizeof(d), "%s/neg_slip", root);
        CHK(mkdir(d, 0755) == 0, "T4h mkdir");
        snprintf(lnk, sizeof(lnk), "%s/slip.hap", d);
        CHK(build_module_zip(lnk, "com.paeonia.slip", "app", "entry", "entry", 0, 0, 1) == 0, "T4h build slip");
        bm.count = 0U; err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, d, &res, err, sizeof(err)) != 0 &&
            strstr(err, "ZipSlip") != NULL && bm.count == 0U &&
            count_dir_entries(work_dir) == 0,
            "T4h ZipSlip rejected & staging cleaned");

        /* 4i: Missing certs -> CERT_MISSING */
        snprintf(d, sizeof(d), "%s/mixed_dir", root);
        cfg.cert_dir = empty_certs;
        bm.count = 0U; err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, d, &res, err, sizeof(err)) != 0 &&
            strstr(err, "CERT_MISSING") != NULL && bm.count == 0U &&
            count_dir_entries(work_dir) == 0,
            "T4i missing certs reports CERT_MISSING & cleans staging");
        cfg.cert_dir = cert_dir;

        /* 4j: Symlinked dir_path & '..' traversal */
        snprintf(lnk, sizeof(lnk), "%s/dir_link", root);
        CHK(symlink(d, lnk) == 0, "T4j symlink dir");
        bm.count = 0U; err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, lnk, &res, err, sizeof(err)) != 0 && bm.count == 0U,
            "T4j symlinked dir_path rejected");
        snprintf(lnk, sizeof(lnk), "%s/mixed_dir/../mixed_dir", root);
        CHK(pkg_direct_install_dir(&cfg, lnk, &res, err, sizeof(err)) != 0 && bm.count == 0U,
            "T4j dotdot traversal dir_path rejected");
    }

    /* ===== Test 5: pkg_direct_probe_caps ===== */
    {
        pkg_direct_caps_t caps;
        unsetenv("PAEONIA_DEVICE_PROFILE");
        CHK(pkg_direct_probe_caps(cert_dir, &caps) == 0, "T5a probe caps with certs");
        CHK(strcmp(caps.engine, "paeonia-pkg-direct") == 0 &&
            strcmp(caps.compat_binary, "dijun_pkg_direct_install") == 0 &&
            strcmp(caps.device_profile, "dijun") == 0 &&
            caps.max_native_libs == 2048U &&
            caps.max_archive_bytes == 4293918720ULL &&
            caps.supports_in_dir == 1U &&
            caps.supports_on_device_resign == 1U &&
            caps.local_certs_ready == 1U &&
            caps.missing_cert_count == 0U,
            "T5a caps accurate with ready certs");

        setenv("PAEONIA_DEVICE_PROFILE", "xring_o1-next.2", 1);
        CHK(pkg_direct_probe_caps(empty_certs, &caps) == 0 &&
            strcmp(caps.device_profile, "xring_o1-next.2") == 0 &&
            caps.local_certs_ready == 0U &&
            caps.missing_cert_count == 5U,
            "T5b caps honors PAEONIA_DEVICE_PROFILE and reports missing=5");

        setenv("PAEONIA_DEVICE_PROFILE", "bad\";injected", 1);
        CHK(pkg_direct_probe_caps(empty_certs, &caps) == 0 &&
            strcmp(caps.device_profile, "dijun") == 0,
            "T5c invalid PAEONIA_DEVICE_PROFILE safely falls back to dijun");
        unsetenv("PAEONIA_DEVICE_PROFILE");
    }

    /* ===== Test 6: P0-1 parent symlink escape, type confusion, and pinned-fd routes ===== */
    {
        mock_bm_ctx_t bm;
        pkg_direct_cfg_t cfg;
        pkg_direct_result_t res;
        pkg_direct_info_t info;
        char err[512];
        memset(&cfg, 0, sizeof(cfg));
        cfg.cert_dir = cert_dir;
        cfg.work_root = work_dir;
        cfg.signing_time_utc = "261223000000Z";
        cfg.exec_hook = mock_bm_hook;
        cfg.exec_user = &bm;
        snprintf(bm.cert_dir, sizeof(bm.cert_dir), "%s", cert_dir);

        /* 6a: Intermediate parent symlink escape, dot segment, and non-dir parent */
        char out_parent[384], out_bundle[448], out_hap[512];
        char mid_out_lnk[384], mid_in_lnk[384], mid_out_target[448], mid_in_target[448], dot_dir[448];
        snprintf(out_parent, sizeof(out_parent), "%s/ext_parent", root);
        snprintf(out_bundle, sizeof(out_bundle), "%s/bundle", out_parent);
        snprintf(out_hap, sizeof(out_hap), "%s/entry.hap", out_bundle);
        CHK(mkdir(out_parent, 0755) == 0 && mkdir(out_bundle, 0755) == 0 &&
            build_module_zip(out_hap, "com.paeonia.ext", "app", "entry", "entry", 0, 0, 0) == 0,
            "T6a build external bundle");
        snprintf(mid_out_lnk, sizeof(mid_out_lnk), "%s/mid_out_parent", root);
        snprintf(mid_in_lnk, sizeof(mid_in_lnk), "%s/mid_in_parent", root);
        CHK(symlink(out_parent, mid_out_lnk) == 0 && symlink(root, mid_in_lnk) == 0,
            "T6a create intermediate parent symlinks");
        snprintf(mid_out_target, sizeof(mid_out_target), "%s/bundle", mid_out_lnk);
        snprintf(mid_in_target, sizeof(mid_in_target), "%s/mixed_dir", mid_in_lnk);
        snprintf(dot_dir, sizeof(dot_dir), "%s/./mixed_dir", root);

        bm.count = 0U; err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, mid_out_target, &res, err, sizeof(err)) != 0 &&
            strstr(err, "symlink") != NULL && bm.count == 0U,
            "T6a parent symlink escaping to external dir rejected");
        bm.count = 0U; err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, mid_in_target, &res, err, sizeof(err)) != 0 &&
            strstr(err, "symlink") != NULL && bm.count == 0U,
            "T6a parent symlink pointing inside root rejected");
        bm.count = 0U; err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, dot_dir, &res, err, sizeof(err)) != 0 && bm.count == 0U,
            "T6a dot segment rejected in open_dir_nofollow_walk");

        /* 6b: Type confusion (file fd as dir fd, dir fd as file fd) */
        char mixed_dir[384], single_uns[448], single_sig[448];
        snprintf(mixed_dir, sizeof(mixed_dir), "%s/mixed_dir", root);
        snprintf(single_uns, sizeof(single_uns), "%s/01_entry.hap", mixed_dir);
        snprintf(single_sig, sizeof(single_sig), "%s/pt_dir/signed_entry.hap", root);

        int rfd = open(single_uns, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        int dfd = open(mixed_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        CHK(rfd >= 0 && dfd >= 0, "T6b open test file and dir fds");
        if (rfd >= 0 && dfd >= 0) {
            bm.count = 0U; err[0] = '\0';
            CHK(pkg_direct_install_dir_fd(&cfg, rfd, "wrong", &res, err, sizeof(err)) != 0 && bm.count == 0U,
                "T6b regular file fd rejected by pkg_direct_install_dir_fd");
            bm.count = 0U; err[0] = '\0';
            CHK(pkg_direct_install_fd(&cfg, dfd, "wrong", &res, err, sizeof(err)) != 0 && bm.count == 0U,
                "T6b dir fd rejected by pkg_direct_install_fd");
            err[0] = '\0';
            CHK(pkg_direct_inspect_fd(dfd, "wrong", cert_dir, &info, err, sizeof(err)) != 0,
                "T6b dir fd rejected by pkg_direct_inspect_fd");
        }
        if (rfd >= 0) close(rfd);
        if (dfd >= 0) close(dfd);

        /* 6c: Positive pkg_direct_install_dir_fd even after path is swapped with symlink */
        char swap_dir[384], swap_moved[384], swap_mod[448];
        snprintf(swap_dir, sizeof(swap_dir), "%s/pin_dir", root);
        snprintf(swap_moved, sizeof(swap_moved), "%s/pin_dir_moved", root);
        snprintf(swap_mod, sizeof(swap_mod), "%s/entry.hap", swap_dir);
        CHK(mkdir(swap_dir, 0755) == 0 &&
            build_module_zip(swap_mod, "com.paeonia.pindir", "app", "entry", "entry", 1, 0, 0) == 0,
            "T6c build pin_dir");
        int pdir_fd = open(swap_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        CHK(pdir_fd >= 0, "T6c open pin_dir fd");
        if (pdir_fd >= 0) {
            CHK(rename(swap_dir, swap_moved) == 0 && symlink(out_bundle, swap_dir) == 0,
                "T6c swap dir path with symlink after pinning");
            memset(&bm, 0, sizeof(bm));
            snprintf(bm.cert_dir, sizeof(bm.cert_dir), "%s", cert_dir);
            err[0] = '\0';
            int rc = pkg_direct_install_dir_fd(&cfg, pdir_fd, "fd:3", &res, err, sizeof(err));
            CHK(rc == 0 && res.signed_modules == 1U && res.bm_invocations == 1U &&
                res.staging_cleaned == 1U && count_dir_entries(work_dir) == 0 &&
                strcmp(res.bundle_or_pkg, "com.paeonia.pindir") == 0,
                "T6c pinned dir fd installs original inode after path swap");
            struct stat check_st;
            CHK(fstat(pdir_fd, &check_st) == 0 && S_ISDIR(check_st.st_mode),
                "T6c caller retains ownership of dir_fd");
            close(pdir_fd);
            (void)unlink(swap_dir);
            clean_tree(swap_moved);
        }

        /* 6d: Positive pkg_direct_install_fd for Route 1 (passthrough), Route 2 (unsigned), and Route 4 (.app) */
        char pt_copy[448], uns_copy[448], app_copy[448];
        snprintf(pt_copy, sizeof(pt_copy), "%s/pin_pt.hap", root);
        snprintf(uns_copy, sizeof(uns_copy), "%s/pin_uns.hap", root);
        snprintf(app_copy, sizeof(app_copy), "%s/pin_multi.app", root);
        size_t s_len = 0U;
        uint8_t *s_bytes = read_all_file(single_sig, &s_len);
        CHK(s_bytes != NULL && write_file_bytes_tmp(pt_copy, s_bytes, s_len) == 0, "T6d copy signed hap");
        free(s_bytes);
        int pt_fd = open(pt_copy, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        CHK(pt_fd >= 0 && unlink(pt_copy) == 0, "T6d pin & unlink signed hap");
        if (pt_fd >= 0) {
            memset(&bm, 0, sizeof(bm));
            snprintf(bm.cert_dir, sizeof(bm.cert_dir), "%s", cert_dir);
            cfg.cert_dir = empty_certs;
            int rc = pkg_direct_install_fd(&cfg, pt_fd, "fd:3", &res, err, sizeof(err));
            CHK(rc == 0 && res.passthrough_modules == 1U && res.bm_invocations == 1U &&
                res.staging_cleaned == 1U && count_dir_entries(work_dir) == 0,
                "T6d Route 1 passthrough works via unlinked pinned fd");
            struct stat check_st;
            CHK(fstat(pt_fd, &check_st) == 0 && S_ISREG(check_st.st_mode),
                "T6d caller retains ownership of Route 1 pkg_fd");
            close(pt_fd);
            cfg.cert_dir = cert_dir;
        }

        CHK(build_module_zip(uns_copy, "com.paeonia.pinuns", "app", "entry", "entry", 1, 0, 0) == 0,
            "T6d build unsigned hap");
        int uns_fd = open(uns_copy, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        CHK(uns_fd >= 0 && unlink(uns_copy) == 0, "T6d pin & unlink unsigned hap");
        if (uns_fd >= 0) {
            memset(&bm, 0, sizeof(bm));
            snprintf(bm.cert_dir, sizeof(bm.cert_dir), "%s", cert_dir);
            int rc = pkg_direct_install_fd(&cfg, uns_fd, "fd:3", &res, err, sizeof(err));
            CHK(rc == 0 && res.signed_modules == 1U && res.bm_invocations == 1U &&
                res.staging_cleaned == 1U && count_dir_entries(work_dir) == 0 &&
                strcmp(res.bundle_or_pkg, "com.paeonia.pinuns") == 0,
                "T6d Route 2 align+sign works via unlinked pinned fd");
            close(uns_fd);
        }

        size_t c1_len = 0U;
        uint8_t *c1_bytes = read_all_file(single_uns, &c1_len);
        const char *pack_json = "{\"app\":{\"bundleName\":\"com.paeonia.pinapp\",\"bundleType\":\"app\"}}";
        zip_spec_t app_specs[2] = {
            { "pack.info", pack_json, strlen(pack_json), 0U },
            { "entry.hap", c1_bytes, c1_len, 0U },
        };
        CHK(c1_bytes != NULL && build_zip_from_specs(app_copy, app_specs, 2U) == 0,
            "T6d build .app fixture");
        free(c1_bytes);
        int app_fd = open(app_copy, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        CHK(app_fd >= 0 && unlink(app_copy) == 0, "T6d pin & unlink .app");
        if (app_fd >= 0) {
            memset(&bm, 0, sizeof(bm));
            snprintf(bm.cert_dir, sizeof(bm.cert_dir), "%s", cert_dir);
            int rc = pkg_direct_install_fd(&cfg, app_fd, "fd:3", &res, err, sizeof(err));
            CHK(rc == 0 && res.kind == PKG_KIND_HMOS_MULTI_APP && res.signed_modules == 1U &&
                res.bm_invocations == 1U && res.staging_cleaned == 1U &&
                count_dir_entries(work_dir) == 0,
                "T6d Route 4 .app works via unlinked pinned fd");
            close(app_fd);
        }
    }

    /* ===== Test 7: P1-1 O_NONBLOCK writerless FIFO fail-closed timing tests ===== */
    {
        char fifo_p[448], fifo_dir[448], fifo_in_dir[512], tmp_out[448], err[512];
        pkg_direct_info_t info;
        pkg_direct_result_t res;
        pkg_direct_cfg_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.cert_dir = cert_dir;
        cfg.work_root = work_dir;
        snprintf(fifo_p, sizeof(fifo_p), "%s/writerless.hap", root);
        snprintf(fifo_dir, sizeof(fifo_dir), "%s/fifo_dir", root);
        snprintf(fifo_in_dir, sizeof(fifo_in_dir), "%s/mod.hap", fifo_dir);
        snprintf(tmp_out, sizeof(tmp_out), "%s/fifo_copy_out.hap", root);
        CHK(mkfifo(fifo_p, 0644) == 0 && mkdir(fifo_dir, 0755) == 0 &&
            mkfifo(fifo_in_dir, 0644) == 0, "T7 create writerless FIFOs");

        uint64_t t0 = test_mono_ms();
        CHK(pkg_direct_inspect(fifo_p, cert_dir, &info, err, sizeof(err)) < 0,
            "T7 pkg_direct_inspect rejects writerless FIFO");
        CHK(pkg_direct_install_file(&cfg, fifo_p, &res, err, sizeof(err)) < 0,
            "T7 pkg_direct_install_file rejects writerless FIFO");
        CHK(pkg_direct_install_dir(&cfg, fifo_dir, &res, err, sizeof(err)) < 0,
            "T7 pkg_direct_install_dir rejects dir with writerless FIFO");
        int ffd = open(fifo_p, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        CHK(ffd >= 0, "T7 open FIFO with O_NONBLOCK");
        if (ffd >= 0) {
            CHK(pkg_direct_inspect_fd(ffd, "fifo.hap", cert_dir, &info, err, sizeof(err)) < 0,
                "T7 pkg_direct_inspect_fd rejects FIFO fd");
            CHK(pkg_direct_install_fd(&cfg, ffd, "fifo.hap", &res, err, sizeof(err)) < 0,
                "T7 pkg_direct_install_fd rejects FIFO fd");
            CHK(pkg_direct_install_dir_fd(&cfg, ffd, "fifo", &res, err, sizeof(err)) < 0,
                "T7 pkg_direct_install_dir_fd rejects FIFO fd");
            CHK(pkg_direct_stream_copy_fd_bounded(ffd, tmp_out, 1024ULL) < 0,
                "T7 stream_copy_fd_bounded rejects FIFO fd");
            close(ffd);
        }
        uint64_t elapsed = test_mono_ms() - t0;
        CHK(elapsed < 500ULL, "T7 all writerless FIFO checks finish in <500ms");
    }

    /* ===== Test 8: P1-2 stream_copy_fd_to_file_64k hard byte cap & zero .tmp residual ===== */
    {
        char cap_dir[384], src_128[448], dst_ok[448], dst_over[448], src_sparse[448];
        snprintf(cap_dir, sizeof(cap_dir), "%s/cap_out", root);
        snprintf(src_128, sizeof(src_128), "%s/src_128k.bin", root);
        snprintf(dst_ok, sizeof(dst_ok), "%s/ok.bin", cap_dir);
        snprintf(dst_over, sizeof(dst_over), "%s/over.bin", cap_dir);
        snprintf(src_sparse, sizeof(src_sparse), "%s/sparse_over.bin", root);
        CHK(mkdir(cap_dir, 0755) == 0, "T8 mkdir cap_out");

        const size_t sz128 = 131072U;
        uint8_t *pat = (uint8_t *)malloc(sz128);
        CHK(pat != NULL, "T8 alloc pattern");
        if (pat) {
            for (size_t i = 0U; i < sz128; ++i) pat[i] = (uint8_t)((i * 37U + 13U) & 0xFFU);
            CHK(write_file_bytes_tmp(src_128, pat, sz128) == 0, "T8 write 128 KiB file");
            int sfd = open(src_128, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            CHK(sfd >= 0, "T8 open 128 KiB file");
            if (sfd >= 0) {
                CHK(pkg_direct_stream_copy_fd_bounded(sfd, dst_ok, sz128) == 0,
                    "T8 exact boundary copy succeeds");
                struct stat ost;
                CHK(stat(dst_ok, &ost) == 0 && (size_t)ost.st_size == sz128,
                    "T8 copied file matches exact size");
                (void)unlink(dst_ok);

                (void)lseek(sfd, 0, SEEK_SET);
                CHK(pkg_direct_stream_copy_fd_bounded(sfd, dst_over, sz128 - 1U) == -EFBIG &&
                    count_dir_entries(cap_dir) == 0,
                    "T8 max_bytes-1 fails with -EFBIG and zero residual");

                (void)lseek(sfd, 0, SEEK_SET);
                CHK(pkg_direct_stream_copy_fd_bounded(sfd, dst_over, 70000ULL) == -EFBIG &&
                    count_dir_entries(cap_dir) == 0,
                    "T8 multi-chunk overflow fails with -EFBIG and zero residual");

                (void)lseek(sfd, 0, SEEK_SET);
                CHK(pkg_direct_stream_copy_fd_bounded(sfd, dst_over, 0ULL) == -EFBIG &&
                    count_dir_entries(cap_dir) == 0,
                    "T8 max_bytes=0 fails with -EFBIG and zero residual");
                close(sfd);
            }
            free(pat);
        }

        int sp_fd = open(src_sparse, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        CHK(sp_fd >= 0 && ftruncate(sp_fd, (off_t)(PKG_DIRECT_MAX_APK_BYTES + 1ULL)) == 0,
            "T8 create 4095 MiB + 1 B sparse file");
        if (sp_fd >= 0) {
            CHK(pkg_direct_stream_copy_fd_bounded(sp_fd, dst_over, PKG_DIRECT_MAX_APK_BYTES) == -EFBIG &&
                count_dir_entries(cap_dir) == 0,
                "T8 sparse 4095 MiB + 1 B fails with -EFBIG and zero residual");
            close(sp_fd);
            (void)unlink(src_sparse);
        }
    }

#ifdef DIJUN_PKG_DIRECT_UNIT_TEST
    /* ===== Test 9: P0-D1 open_dir_nofollow_walk anchor fallback when open("/") returns EACCES ===== */
    {
        mock_bm_ctx_t bm;
        pkg_direct_cfg_t cfg;
        pkg_direct_result_t res;
        char err[512];
        memset(&bm, 0, sizeof(bm));
        snprintf(bm.cert_dir, sizeof(bm.cert_dir), "%s", cert_dir);
        memset(&cfg, 0, sizeof(cfg));
        cfg.cert_dir = cert_dir;
        cfg.work_root = work_dir;
        cfg.signing_time_utc = "261223000000Z";
        cfg.exec_hook = mock_bm_hook;
        cfg.exec_user = &bm;

        char anc_sub[448], anc_hap[512], anc_evil[448], anc_evil_sub[512], anc_evil_hap[560];
        char anc_mid_lnk[448], anc_mid_target[512], anc_leaf_lnk[448], anc_work_lnk[448];
        char anc_exact[448], anc_exact_hap[512];
        snprintf(anc_sub, sizeof(anc_sub), "%s/anc_sub", work_dir);
        snprintf(anc_hap, sizeof(anc_hap), "%s/entry.hap", anc_sub);
        snprintf(anc_evil, sizeof(anc_evil), "%s_evil", work_dir);
        snprintf(anc_evil_sub, sizeof(anc_evil_sub), "%s/sub", anc_evil);
        snprintf(anc_evil_hap, sizeof(anc_evil_hap), "%s/entry.hap", anc_evil_sub);
        snprintf(anc_mid_lnk, sizeof(anc_mid_lnk), "%s/anc_mid_lnk", work_dir);
        snprintf(anc_mid_target, sizeof(anc_mid_target), "%s/anc_sub", anc_mid_lnk);
        snprintf(anc_leaf_lnk, sizeof(anc_leaf_lnk), "%s/anc_leaf_lnk", work_dir);
        snprintf(anc_work_lnk, sizeof(anc_work_lnk), "%s/work_lnk", root);
        snprintf(anc_exact, sizeof(anc_exact), "%s/exact_work", root);
        snprintf(anc_exact_hap, sizeof(anc_exact_hap), "%s/entry.hap", anc_exact);

        CHK(mkdir(anc_sub, 0755) == 0 &&
            build_module_zip(anc_hap, "com.paeonia.anchor", "app", "entry", "entry", 1, 0, 0) == 0,
            "T9a build subdir inside anchor root");
        CHK(mkdir(anc_evil, 0755) == 0 && mkdir(anc_evil_sub, 0755) == 0 &&
            build_module_zip(anc_evil_hap, "com.paeonia.evil", "app", "entry", "entry", 1, 0, 0) == 0,
            "T9b build prefix-collision sibling dir");
        CHK(symlink(work_dir, anc_mid_lnk) == 0 &&
            symlink(anc_sub, anc_leaf_lnk) == 0 &&
            symlink(work_dir, anc_work_lnk) == 0,
            "T9c create anchor symlink fixtures");
        CHK(mkdir(anc_exact, 0755) == 0 &&
            build_module_zip(anc_exact_hap, "com.paeonia.exact", "app", "entry", "entry", 1, 0, 0) == 0,
            "T9d build exact anchor dir");

        pkg_direct_test_set_root_open_errno(EACCES);

        /* 9a: Positive strict child under anchor root */
        memset(&bm, 0, sizeof(bm));
        snprintf(bm.cert_dir, sizeof(bm.cert_dir), "%s", cert_dir);
        err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, anc_sub, &res, err, sizeof(err)) == 0 &&
            res.signed_modules == 1U && res.bm_invocations == 1U,
            "T9a anchor fallback succeeds for strict child under work_root");

        /* 9b: Positive exact match clean_dir == anchor_root */
        pkg_direct_cfg_t exact_cfg = cfg;
        exact_cfg.work_root = anc_exact;
        memset(&bm, 0, sizeof(bm));
        snprintf(bm.cert_dir, sizeof(bm.cert_dir), "%s", cert_dir);
        err[0] = '\0';
        CHK(pkg_direct_install_dir(&exact_cfg, anc_exact, &res, err, sizeof(err)) == 0 &&
            res.signed_modules == 1U && res.bm_invocations == 1U,
            "T9b anchor fallback succeeds when clean_dir equals anchor_root");

        /* 9c: Negative prefix collision (<work_root>_evil/sub) */
        memset(&bm, 0, sizeof(bm));
        err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, anc_evil_sub, &res, err, sizeof(err)) != 0 &&
            bm.count == 0U && strstr(err, "cannot anchor install directory walk") != NULL,
            "T9c prefix collision <work_root>_evil rejected fail-closed");

        /* 9d: Negative intermediate symlink & leaf symlink inside anchor root */
        memset(&bm, 0, sizeof(bm));
        err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, anc_mid_target, &res, err, sizeof(err)) != 0 &&
            bm.count == 0U && strstr(err, "symlink") != NULL,
            "T9d intermediate symlink under anchor root rejected");
        memset(&bm, 0, sizeof(bm));
        err[0] = '\0';
        CHK(pkg_direct_install_dir(&cfg, anc_leaf_lnk, &res, err, sizeof(err)) != 0 &&
            bm.count == 0U && strstr(err, "symlink") != NULL,
            "T9d leaf symlink under anchor root rejected");

        /* 9e: Negative symlinked anchor root itself */
        pkg_direct_cfg_t sym_cfg = cfg;
        sym_cfg.work_root = anc_work_lnk;
        char anc_via_lnk[512];
        snprintf(anc_via_lnk, sizeof(anc_via_lnk), "%s/anc_sub", anc_work_lnk);
        memset(&bm, 0, sizeof(bm));
        err[0] = '\0';
        CHK(pkg_direct_install_dir(&sym_cfg, anc_via_lnk, &res, err, sizeof(err)) != 0 &&
            bm.count == 0U && strstr(err, "symlink") != NULL,
            "T9e symlinked anchor root rejected (strict child)");
        memset(&bm, 0, sizeof(bm));
        err[0] = '\0';
        CHK(pkg_direct_install_dir(&sym_cfg, anc_work_lnk, &res, err, sizeof(err)) != 0 &&
            bm.count == 0U && strstr(err, "symlink") != NULL,
            "T9e symlinked anchor root rejected (exact match)");

        /* 9f: Negative dot & dotdot segments and invalid anchor_root */
        char anc_dot[512], anc_dotdot[512];
        snprintf(anc_dot, sizeof(anc_dot), "%s/./anc_sub", work_dir);
        snprintf(anc_dotdot, sizeof(anc_dotdot), "%s/../work/anc_sub", work_dir);
        memset(&bm, 0, sizeof(bm));
        CHK(pkg_direct_install_dir(&cfg, anc_dot, &res, err, sizeof(err)) != 0 && bm.count == 0U,
            "T9f dot segment under anchor root rejected");
        CHK(pkg_direct_install_dir(&cfg, anc_dotdot, &res, err, sizeof(err)) != 0 && bm.count == 0U,
            "T9f dotdot segment under anchor root rejected");

        pkg_direct_cfg_t bad_cfg = cfg;
        bad_cfg.work_root = "/";
        CHK(pkg_direct_install_dir(&bad_cfg, anc_sub, &res, err, sizeof(err)) != 0 && bm.count == 0U,
            "T9f root '/' anchor rejected");
        bad_cfg.work_root = "relative/work";
        CHK(pkg_direct_install_dir(&bad_cfg, anc_sub, &res, err, sizeof(err)) != 0 && bm.count == 0U,
            "T9f relative anchor rejected");
        char bad_anc[512];
        snprintf(bad_anc, sizeof(bad_anc), "%s/../work", work_dir);
        bad_cfg.work_root = bad_anc;
        CHK(pkg_direct_install_dir(&bad_cfg, anc_sub, &res, err, sizeof(err)) != 0 && bm.count == 0U,
            "T9f dotdot anchor rejected");

        pkg_direct_test_set_root_open_errno(0);
        (void)unlink(anc_work_lnk);
        (void)unlink(anc_leaf_lnk);
        (void)unlink(anc_mid_lnk);
        clean_tree(anc_sub);
        clean_tree(anc_evil);
        clean_tree(anc_exact);
    }
#endif

    x509_cert_info_free(&app_cert);
    x509_cert_info_free(&sub_ca);
    x509_cert_info_free(&root_ca);
    clean_tree(root);

    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -999;
    CHK(fd_delta == 0, "fd_delta == 0");
    printf("PAEONIA_STATION2_SUITE PASS=%d FAIL=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           g_pass, g_fail, fd_before, fd_after, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
