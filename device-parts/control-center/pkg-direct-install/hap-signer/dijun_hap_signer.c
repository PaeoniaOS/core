/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "cms_pkcs7.h"
#include "codesign_block.h"
#include "profile_gen.h"
#include "sha256_p256.h"
#include "zip_inflate_hap.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

_Static_assert(sizeof(off_t) == 8, "64-bit off_t required");

static int open_hap_fd(const char *path, uint64_t *size_out) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 22 ||
        (uint64_t)st.st_size > HAP_MAX_ARCHIVE_BYTES) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    *size_out = (uint64_t)st.st_size;
    return fd;
}

static int read_subblock_bounded(const hap_reader_t *r, const hap_layout_t *lay,
                                 const hap_subblock_desc_t *sub, size_t max_len,
                                 uint8_t **out_buf) {
    if (!r || !lay || !sub || !out_buf) return -1;
    if ((size_t)sub->length > max_len) return -1;
    uint8_t *buf = (uint8_t *)malloc(sub->length ? (size_t)sub->length : 1U);
    if (!buf) return -1;
    if (sub->length > 0U &&
        r->read_at(r->ctx, buf, (size_t)sub->length, lay->sb_start + (uint64_t)sub->offset) != 0) {
        free(buf);
        return -1;
    }
    *out_buf = buf;
    return 0;
}

static void zeroize_priv_bytes(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0U) *p++ = 0U;
}

static void default_signing_time(char out[14]) {
    time_t now = time(NULL);
    if (now < 1735689600L) { /* Before 2025-01-01 (pre-NTP clock fallback) */
        snprintf(out, 14, "261121000000Z");
        return;
    }
    struct tm tmb;
    struct tm *p = gmtime_r(&now, &tmb);
    if (!p) {
        snprintf(out, 14, "261121000000Z");
        return;
    }
    unsigned yy = (unsigned)((p->tm_year >= 0 ? p->tm_year : 0) % 100);
    snprintf(out, 14U, "%02u%02u%02u%02u%02u%02uZ",
             yy,
             (unsigned)((p->tm_mon + 1) & 0x1F) % 100U,
             (unsigned)(p->tm_mday & 0x3F) % 100U,
             (unsigned)(p->tm_hour & 0x1F) % 100U,
             (unsigned)(p->tm_min & 0x3F) % 100U,
             (unsigned)(p->tm_sec & 0x3F) % 100U);
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s --in <hap> [--out <hap>] [--cert-dir <dir>] [--apl <normal|system_basic|system_core>]\n"
            "          [--profile-type <release|debug>] [--dist-type <str>] [--bundle-name <str>]\n"
            "          [--signing-time <YYMMDDHHMMSSZ>] [--no-codesign] [--verify-only]\n"
            "          [--verify-codesign-struct-only]\n",
            prog);
}

static int run_verify_only_fd(int fd, uint64_t fsz, const char *cert_dir, int struct_only) {
    hap_reader_t r;
    hap_fd_reader_ctx_t fctx;
    hap_reader_init_fd(&r, &fctx, fd, fsz);

    hap_layout_t lay;
    if (hap_parse_layout_reader(&r, &lay) != 0 || !lay.has_sb) {
        fprintf(stderr, "verify_err: missing or invalid HAP signing block\n");
        return 2;
    }
    const hap_subblock_desc_t *prof_sub = hap_find_subblock(&lay, HAP_SUBBLOCK_PROFILE);
    const hap_subblock_desc_t *sig_sub = hap_find_subblock(&lay, HAP_SUBBLOCK_APP_SIG);
    const hap_subblock_desc_t *cs_sub = hap_find_subblock(&lay, HAP_SUBBLOCK_CODESIGN);
    if (!prof_sub || !sig_sub) {
        fprintf(stderr, "verify_err: missing profile (0x20000002) or app sig (0x20000000)\n");
        return 3;
    }

    uint64_t cs_file_off = cs_sub ? (lay.sb_start + (uint64_t)cs_sub->offset) : 0ULL;
    uint32_t cs_len = cs_sub ? cs_sub->length : 0U;

    if (struct_only) {
        if (!cs_sub) {
            fprintf(stderr, "verify_err: missing code sign block (0x20000003)\n");
            return 10;
        }
        size_t cs_libs = 0;
        int crc = codesign_verify_block_reader(&r, &lay, cs_file_off, cs_len, 0, NULL, &cs_libs);
        if (crc != 0) {
            fprintf(stderr, "verify_err: code sign block structural check failed (%d)\n", crc);
            return 11;
        }
        printf("VERIFY_CS_STRUCT_OK ver=%u blocks=%u cs_bytes=%u cs_libs=%zu\n",
               lay.sb_version, lay.sub_count, cs_len, cs_libs);
        return 0;
    }

    x509_cert_info_t root_ca = {0};
    int has_root = 0;
    if (cert_dir && cert_dir[0]) {
        char root_path[PATH_MAX];
        snprintf(root_path, sizeof(root_path), "%s/dijun_root_ca.cert.pem", cert_dir);
        if (x509_load_cert_pem(root_path, &root_ca) == 0) {
            has_root = 1;
        } else {
            fprintf(stderr, "verify_err: failed to load root CA from %s\n", root_path);
            return 4;
        }
    }

    uint8_t *p7b_der = NULL, *app_der = NULL;
    if (read_subblock_bounded(&r, &lay, prof_sub, HAP_MAX_JSON_META_BYTES, &p7b_der) != 0) {
        fprintf(stderr, "verify_err: profile subblock exceeds limit or unreadable\n");
        if (has_root) x509_cert_info_free(&root_ca);
        return 5;
    }
    if (read_subblock_bounded(&r, &lay, sig_sub, HAP_MAX_SIGN_BLOCK_BYTES, &app_der) != 0) {
        fprintf(stderr, "verify_err: app sig subblock exceeds limit or unreadable\n");
        free(p7b_der);
        if (has_root) x509_cert_info_free(&root_ca);
        return 6;
    }

    uint8_t *p7b_json = NULL;
    size_t p7b_json_len = 0;
    if (cms_verify_signed_data(p7b_der, prof_sub->length, has_root ? &root_ca : NULL,
                               &p7b_json, &p7b_json_len) != 0) {
        fprintf(stderr, "verify_err: profile PKCS7 verification failed\n");
        free(app_der);
        free(p7b_der);
        if (has_root) x509_cert_info_free(&root_ca);
        return 5;
    }
    free(p7b_json);

    uint8_t *econtent = NULL;
    size_t econtent_len = 0;
    if (cms_verify_signed_data(app_der, sig_sub->length, has_root ? &root_ca : NULL,
                               &econtent, &econtent_len) != 0) {
        fprintf(stderr, "verify_err: app signature PKCS7 verification failed\n");
        free(app_der);
        free(p7b_der);
        if (has_root) x509_cert_info_free(&root_ca);
        return 6;
    }
    free(app_der);

    size_t cs_libs = 0;
    if (cs_sub) {
        int crc = codesign_verify_block_reader(&r, &lay, cs_file_off, cs_len, 1,
                                               has_root ? &root_ca : NULL, &cs_libs);
        if (crc != 0) {
            fprintf(stderr, "verify_err: code sign block (0x20000003) verification failed (%d)\n", crc);
            free(econtent);
            free(p7b_der);
            if (has_root) x509_cert_info_free(&root_ca);
            return 10;
        }
    }
    if (has_root) x509_cert_info_free(&root_ca);

    uint8_t signed_digest[32], calc_digest[32];
    if (hap_decode_econtent_52(econtent, econtent_len, signed_digest) != 0) {
        fprintf(stderr, "verify_err: invalid 52B eContent header\n");
        free(econtent);
        free(p7b_der);
        return 7;
    }
    free(econtent);

    if (hap_compute_merkle_sha256_reader(&r, &lay, NULL, cs_file_off, (size_t)cs_len,
                                         p7b_der, prof_sub->length, calc_digest) != 0) {
        fprintf(stderr, "verify_err: merkle digest computation failed\n");
        free(p7b_der);
        return 8;
    }
    free(p7b_der);

    if (memcmp(signed_digest, calc_digest, 32U) != 0) {
        fprintf(stderr, "verify_err: merkle digest mismatch\n");
        return 9;
    }

    char hex[65];
    for (int i = 0; i < 32; ++i) snprintf(hex + i * 2, 3, "%02x", calc_digest[i]);
    hex[64] = '\0';
    printf("VERIFY_OK ver=%u blocks=%u sb_bytes=%llu codesign=%d cs_bytes=%u cs_libs=%zu digest=%s\n",
           lay.sb_version, lay.sub_count, (unsigned long long)(lay.cd_off - lay.sb_start),
           cs_sub ? 1 : 0, cs_len, cs_libs, hex);
    return 0;
}

int main(int argc, char **argv) {
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *cert_dir = "/data/service/el1/public/dijun_hap_installd/certs";
    const char *apl = "normal";
    const char *dist_type = "app_gallery";
    const char *profile_type = "release";
    const char *bundle_override = NULL;
    char signing_time[14];
    int has_custom_time = 0;
    int verify_only = 0;
    int verify_cs_struct_only = 0;
    int emit_codesign = 1;
    int cert_dir_explicit = 0;
    int dist_type_explicit = 0;

    default_signing_time(signing_time);

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            in_path = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--cert-dir") == 0 && i + 1 < argc) {
            cert_dir = argv[++i];
            cert_dir_explicit = 1;
        } else if (strcmp(argv[i], "--apl") == 0 && i + 1 < argc) {
            apl = argv[++i];
        } else if (strcmp(argv[i], "--profile-type") == 0 && i + 1 < argc) {
            profile_type = argv[++i];
            if (strcmp(profile_type, "release") != 0 && strcmp(profile_type, "debug") != 0) {
                fprintf(stderr, "signer_err: --profile-type must be release or debug\n");
                return 1;
            }
        } else if (strcmp(argv[i], "--dist-type") == 0 && i + 1 < argc) {
            dist_type = argv[++i];
            dist_type_explicit = 1;
        } else if (strcmp(argv[i], "--bundle-name") == 0 && i + 1 < argc) {
            bundle_override = argv[++i];
        } else if (strcmp(argv[i], "--signing-time") == 0 && i + 1 < argc) {
            if (strlen(argv[i + 1]) != 13U || argv[i + 1][12] != 'Z') {
                fprintf(stderr, "signer_err: --signing-time must be YYMMDDHHMMSSZ (13 chars)\n");
                return 1;
            }
            snprintf(signing_time, sizeof(signing_time), "%s", argv[++i]);
            has_custom_time = 1;
        } else if (strcmp(argv[i], "--no-codesign") == 0) {
            emit_codesign = 0;
        } else if (strcmp(argv[i], "--verify-only") == 0) {
            verify_only = 1;
        } else if (strcmp(argv[i], "--verify-codesign-struct-only") == 0) {
            verify_only = 1;
            verify_cs_struct_only = 1;
        } else {
            usage(argv[0]);
            return 1;
        }
    }
    (void)has_custom_time;

    if (!in_path || (!verify_only && !out_path)) {
        usage(argv[0]);
        return 1;
    }

    uint64_t fsz = 0ULL;
    int in_fd = open_hap_fd(in_path, &fsz);
    if (in_fd < 0) {
        fprintf(stderr, "signer_err: cannot read input %s (%s)\n", in_path, strerror(errno));
        return 1;
    }

    if (verify_only) {
        int vrc = run_verify_only_fd(in_fd, fsz, cert_dir_explicit ? cert_dir : NULL,
                                     verify_cs_struct_only);
        close(in_fd);
        return vrc;
    }

    hap_reader_t r;
    hap_fd_reader_ctx_t fctx;
    hap_reader_init_fd(&r, &fctx, in_fd, fsz);

    hap_layout_t lay;
    if (hap_parse_layout_reader(&r, &lay) != 0) {
        fprintf(stderr, "signer_err: invalid ZIP/HAP container\n");
        close(in_fd);
        return 1;
    }

    uint8_t *mod_json = NULL;
    size_t mod_json_len = 0;
    if (hap_extract_entry_reader(&r, &lay, "module.json", HAP_MAX_JSON_META_BYTES, &mod_json, &mod_json_len) != 0 &&
        hap_extract_entry_reader(&r, &lay, "config.json", HAP_MAX_JSON_META_BYTES, &mod_json, &mod_json_len) != 0) {
        fprintf(stderr, "signer_err: cannot locate or inflate module.json/config.json\n");
        close(in_fd);
        return 1;
    }

    hap_module_meta_t meta;
    if (parse_module_json_meta((const char *)mod_json, mod_json_len, &meta) != 0) {
        if (bundle_override && bundle_override[0]) {
            memset(&meta, 0, sizeof(meta));
            snprintf(meta.bundle_name, sizeof(meta.bundle_name), "%s", bundle_override);
        } else {
            fprintf(stderr, "signer_err: failed to extract bundleName from module.json\n");
            free(mod_json);
            close(in_fd);
            return 1;
        }
    } else if (bundle_override && bundle_override[0]) {
        snprintf(meta.bundle_name, sizeof(meta.bundle_name), "%s", bundle_override);
    }
    free(mod_json);

    char p_sub_cert[PATH_MAX], p_app_cert[PATH_MAX], p_app_key[PATH_MAX];
    char p_prof_cert[PATH_MAX], p_prof_key[PATH_MAX];
    snprintf(p_sub_cert, sizeof(p_sub_cert), "%s/dijun_sub_ca.cert.pem", cert_dir);
    snprintf(p_app_cert, sizeof(p_app_cert), "%s/dijun_app_signing.cert.pem", cert_dir);
    snprintf(p_app_key, sizeof(p_app_key), "%s/dijun_app_signing.key.pem", cert_dir);
    snprintf(p_prof_cert, sizeof(p_prof_cert), "%s/dijun_profile_signing.cert.pem", cert_dir);
    snprintf(p_prof_key, sizeof(p_prof_key), "%s/dijun_profile_signing.key.pem", cert_dir);

    x509_cert_info_t sub_cert = {0}, app_cert = {0}, prof_cert = {0};
    uint8_t app_priv[32], prof_priv[32];
    memset(app_priv, 0, sizeof(app_priv));
    memset(prof_priv, 0, sizeof(prof_priv));
    if (x509_load_cert_pem(p_sub_cert, &sub_cert) != 0 ||
        x509_load_cert_pem(p_app_cert, &app_cert) != 0 ||
        x509_load_cert_pem(p_prof_cert, &prof_cert) != 0 ||
        ec_load_private_key_pem(p_app_key, app_priv) != 0 ||
        ec_load_private_key_pem(p_prof_key, prof_priv) != 0) {
        zeroize_priv_bytes(app_priv, sizeof(app_priv));
        zeroize_priv_bytes(prof_priv, sizeof(prof_priv));
        fprintf(stderr, "signer_err: failed loading signing keys/certs from %s\n", cert_dir);
        x509_cert_info_free(&sub_cert);
        x509_cert_info_free(&app_cert);
        x509_cert_info_free(&prof_cert);
        close(in_fd);
        return 1;
    }

    const char *eff_dist_type =
        (strcmp(profile_type, "debug") == 0 && !dist_type_explicit) ? "none" : dist_type;

    char *p7b_json = NULL;
    size_t p7b_json_len = 0;
    if (generate_provision_profile_json_ex(&meta, p_app_cert, &app_cert, apl, eff_dist_type,
                                           profile_type, &p7b_json, &p7b_json_len) != 0) {
        zeroize_priv_bytes(app_priv, sizeof(app_priv));
        zeroize_priv_bytes(prof_priv, sizeof(prof_priv));
        fprintf(stderr, "signer_err: profile JSON generation failed\n");
        x509_cert_info_free(&sub_cert); x509_cert_info_free(&app_cert); x509_cert_info_free(&prof_cert);
        close(in_fd);
        return 1;
    }

    uint8_t *p7b_der = NULL, *appsig_der = NULL;
    size_t p7b_der_len = 0, appsig_der_len = 0;
    if (cms_build_signed_data((const uint8_t *)p7b_json, p7b_json_len,
                              &prof_cert, &sub_cert, 1, prof_priv, signing_time,
                              &p7b_der, &p7b_der_len) != 0) {
        zeroize_priv_bytes(app_priv, sizeof(app_priv));
        zeroize_priv_bytes(prof_priv, sizeof(prof_priv));
        fprintf(stderr, "signer_err: profile CMS signing failed\n");
        free(p7b_json);
        x509_cert_info_free(&sub_cert); x509_cert_info_free(&app_cert); x509_cert_info_free(&prof_cert);
        close(in_fd);
        return 1;
    }
    free(p7b_json);

    uint8_t *cs_der = NULL;
    size_t cs_der_len = 0;
    size_t cs_libs = 0;
    if (emit_codesign) {
        if (lay.sb_start > 0xFFFFFFFFULL - 48ULL) {
            zeroize_priv_bytes(app_priv, sizeof(app_priv));
            zeroize_priv_bytes(prof_priv, sizeof(prof_priv));
            fprintf(stderr, "signer_err: archive offset exceeds 32-bit ZIP/HAP CodeSign bound\n");
            free(p7b_der);
            x509_cert_info_free(&sub_cert); x509_cert_info_free(&app_cert); x509_cert_info_free(&prof_cert);
            close(in_fd);
            return 1;
        }
        uint32_t csb_off_hint = (uint32_t)(lay.sb_start + 3U * 12U + 12U);
        if (codesign_build_block_reader(&r, &lay, csb_off_hint,
                                        &app_cert, &sub_cert, app_priv, signing_time,
                                        &cs_der, &cs_der_len, &cs_libs) != 0) {
            zeroize_priv_bytes(app_priv, sizeof(app_priv));
            zeroize_priv_bytes(prof_priv, sizeof(prof_priv));
            fprintf(stderr, "signer_err: code sign block (0x20000003) build failed\n");
            free(p7b_der);
            x509_cert_info_free(&sub_cert); x509_cert_info_free(&app_cert); x509_cert_info_free(&prof_cert);
            close(in_fd);
            return 1;
        }
    }

    uint8_t hap_digest[32];
    if (hap_compute_merkle_sha256_reader(&r, &lay, cs_der, 0ULL, cs_der_len,
                                         p7b_der, p7b_der_len, hap_digest) != 0) {
        zeroize_priv_bytes(app_priv, sizeof(app_priv));
        zeroize_priv_bytes(prof_priv, sizeof(prof_priv));
        fprintf(stderr, "signer_err: merkle digest failed\n");
        free(cs_der);
        free(p7b_der);
        x509_cert_info_free(&sub_cert); x509_cert_info_free(&app_cert); x509_cert_info_free(&prof_cert);
        close(in_fd);
        return 1;
    }

    uint8_t econtent[52];
    hap_encode_econtent_52(hap_digest, econtent);
    if (cms_build_signed_data(econtent, sizeof(econtent),
                              &app_cert, &sub_cert, 1, app_priv, signing_time,
                              &appsig_der, &appsig_der_len) != 0) {
        zeroize_priv_bytes(app_priv, sizeof(app_priv));
        zeroize_priv_bytes(prof_priv, sizeof(prof_priv));
        fprintf(stderr, "signer_err: app CMS signing failed\n");
        free(cs_der);
        free(p7b_der);
        x509_cert_info_free(&sub_cert); x509_cert_info_free(&app_cert); x509_cert_info_free(&prof_cert);
        close(in_fd);
        return 1;
    }

    zeroize_priv_bytes(app_priv, sizeof(app_priv));
    zeroize_priv_bytes(prof_priv, sizeof(prof_priv));
    int wrc = hap_write_signed_reader(out_path, &r, &lay, cs_der, cs_der_len,
                                      p7b_der, p7b_der_len, appsig_der, appsig_der_len);
    free(cs_der);
    free(p7b_der);
    free(appsig_der);
    x509_cert_info_free(&sub_cert);
    x509_cert_info_free(&app_cert);
    x509_cert_info_free(&prof_cert);
    close(in_fd);

    if (wrc != 0) {
        fprintf(stderr, "signer_err: write failed for %s\n", out_path);
        return 1;
    }

    printf("SIGN_OK bundle=%s perms=%zu apl=%s profile=%s dist=%s codesign=%d cs_bytes=%zu cs_libs=%zu out=%s\n",
           meta.bundle_name, meta.num_perms, apl, profile_type,
           eff_dist_type,
           emit_codesign, cs_der_len, cs_libs, out_path);
    return 0;
}
