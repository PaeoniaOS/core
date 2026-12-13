/* SPDX-License-Identifier: Apache-2.0
 * test_p0_5_apk_sig_block_bounds.c - Host Normal / ASan+UBSan+LSan / TSan
 * Regression Suite for P0-5: APK v2/v3 Signing Block 32-bit Integer Wraparound
 * & Underflow OOB Read Protection in dijun_anco_apk_install_v3_core.c.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_ANCO_V2_UNIT_TEST 1
#include "../src/host/dijun_anco_apk_install_v3_core.c"

#include <dirent.h>
#include <pthread.h>

static int count_open_fds_p05(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt - 1;
}

static void wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void wr64_le(uint8_t *p, uint64_t v) {
    wr32_le(p, (uint32_t)(v & 0xffffffffu));
    wr32_le(p + 4, (uint32_t)(v >> 32));
}

/* Write a minimal valid ZIP container with an embedded APK Signing Block 42
 * carrying a single (pair_id, pair_val) entry right before the Central Directory. */
static bool write_synthetic_signed_apk(const char *path, uint32_t pair_id,
                                       const uint8_t *pair_val, size_t pair_val_len) {
    /* Minimal 1-entry STORED ZIP: file "a" (1 byte 'x') */
    const uint8_t lfh[32] = {
        0x50, 0x4b, 0x03, 0x04, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x6e, 0x9c, 0x0b, 0x8d, /* crc32('x') */
        1, 0, 0, 0,             /* comp_size = 1 */
        1, 0, 0, 0,             /* uncomp_size = 1 */
        1, 0, 0, 0,             /* fname_len = 1, extra_len = 0 */
        'a', 'x'
    };
    const uint8_t cdh[47] = {
        0x50, 0x4b, 0x01, 0x02, 20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x6e, 0x9c, 0x0b, 0x8d,
        1, 0, 0, 0,
        1, 0, 0, 0,
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0,             /* local header offset = 0 */
        'a'
    };

    /* APK Sig Block 42 layout:
     *   [8B size_of_block] [8B pair_len] [4B pair_id] [pair_val] [8B size_of_block] [16B magic]
     * where size_of_block = 8 + 4 + pair_val_len + 24. */
    uint64_t pair_len = 4ull + (uint64_t)pair_val_len;
    uint64_t blk_sz = 8ull + pair_len + 24ull;
    uint32_t cd_off = (uint32_t)(sizeof(lfh) + 8ull + blk_sz);

    uint8_t eocd[22];
    memset(eocd, 0, sizeof(eocd));
    eocd[0] = 0x50; eocd[1] = 0x4b; eocd[2] = 0x05; eocd[3] = 0x06;
    eocd[8] = 1; eocd[10] = 1;
    wr32_le(eocd + 12, (uint32_t)sizeof(cdh));
    wr32_le(eocd + 16, cd_off);

    Buf out = {0};
    uint8_t hdr8[8], id4[4];
    bool ok = buf_append(&out, lfh, sizeof(lfh));
    wr64_le(hdr8, blk_sz);
    ok = ok && buf_append(&out, hdr8, 8u);
    wr64_le(hdr8, pair_len);
    ok = ok && buf_append(&out, hdr8, 8u);
    wr32_le(id4, pair_id);
    ok = ok && buf_append(&out, id4, 4u);
    ok = ok && buf_append(&out, pair_val, pair_val_len);
    wr64_le(hdr8, blk_sz);
    ok = ok && buf_append(&out, hdr8, 8u);
    ok = ok && buf_append(&out, "APK Sig Block 42", 16u);
    ok = ok && buf_append(&out, cdh, sizeof(cdh));
    ok = ok && buf_append(&out, eocd, sizeof(eocd));
    if (ok) ok = write_file_all_safe(path, out.data, out.len, 0644);
    buf_free(&out);
    return ok;
}

static size_t build_sig_value(uint8_t *buf, size_t cap,
                              uint32_t signers_len, uint32_t signer0_len,
                              uint32_t sdata_len, uint32_t digests_len,
                              const uint8_t *digests_data, size_t digests_actual,
                              uint32_t certs_len, uint32_t cert0_len,
                              const uint8_t *cert0_data, size_t cert0_actual) {
    size_t need = 16u + digests_actual + 8u + cert0_actual;
    if (need > cap) return 0;
    wr32_le(buf + 0u, signers_len);
    wr32_le(buf + 4u, signer0_len);
    wr32_le(buf + 8u, sdata_len);
    wr32_le(buf + 12u, digests_len);
    if (digests_actual > 0u) memcpy(buf + 16u, digests_data, digests_actual);
    size_t off = 16u + digests_actual;
    wr32_le(buf + off, certs_len);
    wr32_le(buf + off + 4u, cert0_len);
    if (cert0_actual > 0u) memcpy(buf + off + 8u, cert0_data, cert0_actual);
    return off + 8u + cert0_actual;
}

typedef struct {
    const char *work_dir;
    int tid;
    int rc;
} thr_arg_t;

static int run_single_open_check(const char *apk_path, uint32_t exp_scheme,
                                 const char *exp_cert_sha_or_empty) {
    ZipStreamArchive za;
    char apk_sha[65] = {0};
    if (!zsa_open(apk_path, &za, apk_sha)) return -1;
    int rc = 0;
    if (za.apk_sig_scheme != exp_scheme) rc = -2;
    else if (strcmp(za.signer_cert_sha256, exp_cert_sha_or_empty) != 0) rc = -3;
    zsa_close(&za);
    return rc;
}

static void *concurrent_sig_worker(void *arg) {
    thr_arg_t *ta = (thr_arg_t *)arg;
    char p_valid[512], p_bad1[512], p_bad2[512];
    snprintf(p_valid, sizeof(p_valid), "%s/valid_v3.apk", ta->work_dir);
    snprintf(p_bad1, sizeof(p_bad1), "%s/bad_digests_f8.apk", ta->work_dir);
    snprintf(p_bad2, sizeof(p_bad2), "%s/bad_signers_fc.apk", ta->work_dir);

    const uint8_t cert_der[] = { 0x30, 0x82, 0x01, 0x0a, 'D', 'I', 'J', 'U', 'N', '_', 'V', '3' };
    char exp_sha[65] = {0};
    Sha256Ctx sc;
    sha256_init_v2(&sc);
    sha256_update_v2(&sc, cert_der, sizeof(cert_der));
    sha256_final_hex_v2(&sc, exp_sha);

    ta->rc = 0;
    for (int iter = 0; iter < 16; ++iter) {
        if (run_single_open_check(p_valid, 3u, exp_sha) != 0 ||
            run_single_open_check(p_bad1, 3u, "") != 0 ||
            run_single_open_check(p_bad2, 2u, "") != 0) {
            ta->rc = 1;
            break;
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <work_dir>\n", argv[0]);
        return 2;
    }
    const char *work_dir = argv[1];
    if (!mkdir_p_safe(work_dir, 0755)) return 3;

    int fd_before = count_open_fds_p05();
    uint8_t val[256];
    char path[512];

    const uint8_t digest_stub[4] = { 0xaa, 0xbb, 0xcc, 0xdd };
    const uint8_t cert_v2[] = { 0x30, 0x82, 0x01, 0x0a, 'D', 'I', 'J', 'U', 'N', '_', 'V', '2' };
    const uint8_t cert_v3[] = { 0x30, 0x82, 0x01, 0x0a, 'D', 'I', 'J', 'U', 'N', '_', 'V', '3' };
    char exp_v2[65] = {0}, exp_v3[65] = {0};
    Sha256Ctx sc;
    sha256_init_v2(&sc); sha256_update_v2(&sc, cert_v2, sizeof(cert_v2)); sha256_final_hex_v2(&sc, exp_v2);
    sha256_init_v2(&sc); sha256_update_v2(&sc, cert_v3, sizeof(cert_v3)); sha256_final_hex_v2(&sc, exp_v3);

    /* Case 1: Valid APK v2 signature block */
    {
        uint32_t c0 = (uint32_t)sizeof(cert_v2);
        uint32_t cl = 4u + c0;
        uint32_t sdl = 4u + 4u + 4u + cl;
        uint32_t s0l = 4u + sdl;
        uint32_t ssl = 4u + s0l;
        size_t n = build_sig_value(val, sizeof(val), ssl, s0l, sdl, 4u, digest_stub, 4u, cl, c0, cert_v2, sizeof(cert_v2));
        snprintf(path, sizeof(path), "%s/valid_v2.apk", work_dir);
        if (!write_synthetic_signed_apk(path, 0x7109871au, val, n) ||
            run_single_open_check(path, 2u, exp_v2) != 0) {
            fprintf(stderr, "[FAIL] Case 1: valid_v2\n");
            return 11;
        }
        printf("[PASS] T1_valid_apk_v2_cert_sha256\n");
    }

    /* Case 2: Valid APK v3 signature block */
    {
        uint32_t c0 = (uint32_t)sizeof(cert_v3);
        uint32_t cl = 4u + c0;
        uint32_t sdl = 4u + 4u + 4u + cl;
        uint32_t s0l = 4u + sdl;
        uint32_t ssl = 4u + s0l;
        size_t n = build_sig_value(val, sizeof(val), ssl, s0l, sdl, 4u, digest_stub, 4u, cl, c0, cert_v3, sizeof(cert_v3));
        snprintf(path, sizeof(path), "%s/valid_v3.apk", work_dir);
        if (!write_synthetic_signed_apk(path, 0xf05368c0u, val, n) ||
            run_single_open_check(path, 3u, exp_v3) != 0) {
            fprintf(stderr, "[FAIL] Case 2: valid_v3\n");
            return 12;
        }
        printf("[PASS] T2_valid_apk_v3_cert_sha256\n");
    }

    /* Case 3-4: Malformed digests_len >= 0xFFFFFFF8U (32-bit wrap & underflow OOB read) */
    {
        const uint32_t bad_digests[] = { 0xFFFFFFF8u, 0xFFFFFFF9u, 0xFFFFFFFCu, 0xFFFFFFFFu };
        for (size_t i = 0; i < sizeof(bad_digests) / sizeof(bad_digests[0]); ++i) {
            uint32_t sdl = 24u, s0l = 28u, ssl = 32u;
            size_t n = build_sig_value(val, sizeof(val), ssl, s0l, sdl, bad_digests[i], digest_stub, 4u, 16u, 12u, cert_v3, sizeof(cert_v3));
            snprintf(path, sizeof(path), "%s/%s", work_dir,
                     i == 0 ? "bad_digests_f8.apk" : "bad_digests_x.apk");
            if (!write_synthetic_signed_apk(path, 0xf05368c0u, val, n) ||
                run_single_open_check(path, 3u, "") != 0) {
                fprintf(stderr, "[FAIL] Case 3: bad_digests=0x%08x\n", bad_digests[i]);
                return 13;
            }
        }
        printf("[PASS] T3_malformed_digests_len_wrap_rejected (4 vectors)\n");
    }

    /* Case 5: Malformed signers_len >= 0xFFFFFFFCU (32-bit 4u + signers_len wrap) */
    {
        const uint32_t bad_signers[] = { 0xFFFFFFFCu, 0xFFFFFFFDu, 0xFFFFFFFFu };
        for (size_t i = 0; i < sizeof(bad_signers) / sizeof(bad_signers[0]); ++i) {
            size_t n = build_sig_value(val, sizeof(val), bad_signers[i], 28u, 24u, 4u, digest_stub, 4u, 16u, 12u, cert_v2, sizeof(cert_v2));
            snprintf(path, sizeof(path), "%s/%s", work_dir,
                     i == 0 ? "bad_signers_fc.apk" : "bad_signers_x.apk");
            if (!write_synthetic_signed_apk(path, 0x7109871au, val, n) ||
                run_single_open_check(path, 2u, "") != 0) {
                fprintf(stderr, "[FAIL] Case 5: bad_signers=0x%08x\n", bad_signers[i]);
                return 14;
            }
        }
        printf("[PASS] T4_malformed_signers_len_wrap_rejected (3 vectors)\n");
    }

    /* Case 6: Malformed signer0_len (32-bit wrap & container escape > signers_len - 4) */
    {
        const struct { uint32_t ssl; uint32_t s0l; } vecs[] = {
            { 32u, 0xFFFFFFF8u },
            { 32u, 0xFFFFFFFFu },
            { 16u, 28u }, /* exceeds signers_len - 4 even if inside vlen */
        };
        for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); ++i) {
            size_t n = build_sig_value(val, sizeof(val), vecs[i].ssl, vecs[i].s0l, 24u, 4u, digest_stub, 4u, 16u, 12u, cert_v2, sizeof(cert_v2));
            snprintf(path, sizeof(path), "%s/bad_signer0_%zu.apk", work_dir, i);
            if (!write_synthetic_signed_apk(path, 0x7109871au, val, n) ||
                run_single_open_check(path, 2u, "") != 0) {
                fprintf(stderr, "[FAIL] Case 6: bad_signer0 idx=%zu\n", i);
                return 15;
            }
        }
        printf("[PASS] T5_malformed_signer0_len_wrap_and_escape_rejected (3 vectors)\n");
    }

    /* Case 7: Malformed sdata_len (32-bit wrap & container escape > signer0_len - 4) */
    {
        const struct { uint32_t ssl; uint32_t s0l; uint32_t sdl; } vecs[] = {
            { 36u, 32u, 0xFFFFFFF4u },
            { 36u, 32u, 0xFFFFFFFFu },
            { 36u, 20u, 24u }, /* exceeds signer0_len - 4 */
        };
        for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); ++i) {
            size_t n = build_sig_value(val, sizeof(val), vecs[i].ssl, vecs[i].s0l, vecs[i].sdl, 4u, digest_stub, 4u, 16u, 12u, cert_v2, sizeof(cert_v2));
            snprintf(path, sizeof(path), "%s/bad_sdata_%zu.apk", work_dir, i);
            if (!write_synthetic_signed_apk(path, 0x7109871au, val, n) ||
                run_single_open_check(path, 2u, "") != 0) {
                fprintf(stderr, "[FAIL] Case 7: bad_sdata idx=%zu\n", i);
                return 16;
            }
        }
        printf("[PASS] T6_malformed_sdata_len_wrap_and_escape_rejected (3 vectors)\n");
    }

    /* Case 8: Malformed certs_len (32-bit wrap & > certs_rem - 4) */
    {
        const uint32_t bad_certs[] = { 0xFFFFFFFCu, 0xFFFFFFFFu, 100u };
        for (size_t i = 0; i < sizeof(bad_certs) / sizeof(bad_certs[0]); ++i) {
            size_t n = build_sig_value(val, sizeof(val), 36u, 32u, 28u, 4u, digest_stub, 4u, bad_certs[i], 12u, cert_v2, sizeof(cert_v2));
            snprintf(path, sizeof(path), "%s/bad_certs_%zu.apk", work_dir, i);
            if (!write_synthetic_signed_apk(path, 0x7109871au, val, n) ||
                run_single_open_check(path, 2u, "") != 0) {
                fprintf(stderr, "[FAIL] Case 8: bad_certs idx=%zu\n", i);
                return 17;
            }
        }
        printf("[PASS] T7_malformed_certs_len_wrap_rejected (3 vectors)\n");
    }

    /* Case 9: Malformed cert0_len (32-bit wrap & > certs_len - 4 & zero) */
    {
        const struct { uint32_t cl; uint32_t c0; } vecs[] = {
            { 16u, 0xFFFFFFF8u },
            { 16u, 0xFFFFFFFFu },
            { 8u, 12u }, /* exceeds certs_len - 4 */
            { 16u, 0u }, /* zero length */
        };
        for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); ++i) {
            size_t n = build_sig_value(val, sizeof(val), 36u, 32u, 28u, 4u, digest_stub, 4u, vecs[i].cl, vecs[i].c0, cert_v2, sizeof(cert_v2));
            snprintf(path, sizeof(path), "%s/bad_cert0_%zu.apk", work_dir, i);
            if (!write_synthetic_signed_apk(path, 0x7109871au, val, n) ||
                run_single_open_check(path, 2u, "") != 0) {
                fprintf(stderr, "[FAIL] Case 9: bad_cert0 idx=%zu\n", i);
                return 18;
            }
        }
        printf("[PASS] T8_malformed_cert0_len_wrap_and_escape_rejected (4 vectors)\n");
    }

    /* Case 10: 4-thread concurrent stress under TSan (0 data races, 0 FD leaks) */
    {
        pthread_t thrs[4];
        thr_arg_t args[4];
        for (int i = 0; i < 4; ++i) {
            args[i].work_dir = work_dir;
            args[i].tid = i;
            args[i].rc = -1;
            if (pthread_create(&thrs[i], NULL, concurrent_sig_worker, &args[i]) != 0) return 19;
        }
        for (int i = 0; i < 4; ++i) {
            pthread_join(thrs[i], NULL);
            if (args[i].rc != 0) {
                fprintf(stderr, "[FAIL] Case 10: concurrent worker %d failed\n", i);
                return 20;
            }
        }
        printf("[PASS] T9_concurrent_4thread_tsan_stress\n");
    }

    int fd_after = count_open_fds_p05();
    int fd_delta = fd_after - fd_before;
    printf("P0_5_APK_SIG_BOUNDS_ALL_PASS cases=9 fd_delta=%d\n", fd_delta);
    return (fd_delta == 0) ? 0 : 21;
}
