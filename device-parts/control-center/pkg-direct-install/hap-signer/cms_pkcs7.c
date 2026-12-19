/* SPDX-License-Identifier: Apache-2.0 */
#include "cms_pkcs7.h"

#include <stdlib.h>
#include <string.h>

/* OIDs (tag 0x06 value payloads) */
static const uint8_t OID_PKCS7_DATA[]       = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01 };
static const uint8_t OID_PKCS7_SIGNEDDATA[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02 };
static const uint8_t OID_SHA256[]           = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
static const uint8_t OID_ECDSA_SHA256[]     = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
static const uint8_t OID_CONTENT_TYPE[]     = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03 };
static const uint8_t OID_MESSAGE_DIGEST[]   = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04 };
static const uint8_t OID_SIGNING_TIME[]     = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05 };
static const uint8_t OID_EC_PUBLIC_KEY[]    = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
static const uint8_t OID_SECP384R1[]        = { 0x2b, 0x81, 0x04, 0x00, 0x22 };

void der_buf_free(der_buf_t *b) {
    if (!b) return;
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static int der_buf_ensure(der_buf_t *b, size_t add) {
    if (add > SIZE_MAX - b->len) return -1;
    size_t need = b->len + add;
    if (need <= b->cap) return 0;
    size_t ncap = b->cap ? b->cap : 256U;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2U) return -1;
        ncap *= 2U;
    }
    uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
    if (!nd) return -1;
    b->data = nd;
    b->cap = ncap;
    return 0;
}

static int der_buf_append(der_buf_t *b, const void *src, size_t len) {
    if (der_buf_ensure(b, len) != 0) return -1;
    if (len > 0) memcpy(b->data + b->len, src, len);
    b->len += len;
    return 0;
}

static int der_buf_append_tlv(der_buf_t *b, uint8_t tag, const void *val, size_t vlen) {
    uint8_t hdr[6];
    size_t hlen = 0;
    hdr[hlen++] = tag;
    if (vlen < 128U) {
        hdr[hlen++] = (uint8_t)vlen;
    } else if (vlen <= 0xffU) {
        hdr[hlen++] = 0x81U;
        hdr[hlen++] = (uint8_t)vlen;
    } else if (vlen <= 0xffffU) {
        hdr[hlen++] = 0x82U;
        hdr[hlen++] = (uint8_t)((vlen >> 8) & 0xffU);
        hdr[hlen++] = (uint8_t)(vlen & 0xffU);
    } else if (vlen <= 0xffffffU) {
        hdr[hlen++] = 0x83U;
        hdr[hlen++] = (uint8_t)((vlen >> 16) & 0xffU);
        hdr[hlen++] = (uint8_t)((vlen >> 8) & 0xffU);
        hdr[hlen++] = (uint8_t)(vlen & 0xffU);
    } else {
        hdr[hlen++] = 0x84U;
        hdr[hlen++] = (uint8_t)((vlen >> 24) & 0xffU);
        hdr[hlen++] = (uint8_t)((vlen >> 16) & 0xffU);
        hdr[hlen++] = (uint8_t)((vlen >> 8) & 0xffU);
        hdr[hlen++] = (uint8_t)(vlen & 0xffU);
    }
    if (der_buf_append(b, hdr, hlen) != 0) return -1;
    return der_buf_append(b, val, vlen);
}

static int cmp_der_attr(const void *pa, const void *pb) {
    const der_buf_t *a = (const der_buf_t *)pa;
    const der_buf_t *b = (const der_buf_t *)pb;
    size_t minl = a->len < b->len ? a->len : b->len;
    int c = memcmp(a->data, b->data, minl);
    if (c != 0) return c;
    if (a->len < b->len) return -1;
    if (a->len > b->len) return 1;
    return 0;
}

static int build_attr_oid(der_buf_t *out, const uint8_t *attr_oid, size_t attr_oid_len,
                          uint8_t val_tag, const uint8_t *val, size_t vlen) {
    der_buf_t item = {0}, setb = {0}, inner = {0};
    if (der_buf_append_tlv(&item, val_tag, val, vlen) != 0 ||
        der_buf_append_tlv(&setb, 0x31U, item.data, item.len) != 0 ||
        der_buf_append_tlv(&inner, 0x06U, attr_oid, attr_oid_len) != 0 ||
        der_buf_append(&inner, setb.data, setb.len) != 0 ||
        der_buf_append_tlv(out, 0x30U, inner.data, inner.len) != 0) {
        der_buf_free(&item); der_buf_free(&setb); der_buf_free(&inner);
        return -1;
    }
    der_buf_free(&item); der_buf_free(&setb); der_buf_free(&inner);
    return 0;
}

static int cms_build_signed_data_internal(const uint8_t *content, size_t content_len,
                                          int detached,
                                          const x509_cert_info_t *signing_cert,
                                          const x509_cert_info_t *chain_certs, size_t num_chain,
                                          const uint8_t priv_key[32],
                                          const char *signing_time_utc13,
                                          uint8_t **der_out, size_t *der_len_out) {
    if (!content || !signing_cert || !signing_time_utc13 || strlen(signing_time_utc13) != 13U) {
        return -1;
    }

    uint8_t msg_digest[32];
    sha256_oneshot(content, content_len, msg_digest);

    /* 1. Build & DER-sort signedAttrs */
    der_buf_t attrs[3] = {{0}, {0}, {0}};
    der_buf_t sorted_raw = {0}, attrs_set = {0}, attrs_ctx = {0};
    der_buf_t alg_sha256 = {0}, digest_algs = {0}, encap_oct = {0}, encap_ctx = {0}, encap_seq = {0};
    der_buf_t certs_inner = {0}, certs_ctx = {0};
    der_buf_t sid_seq = {0}, alg_ecdsa = {0}, signer_info_inner = {0}, signer_info = {0}, signer_infos = {0};
    der_buf_t signed_data_inner = {0}, signed_data = {0}, signed_data_ctx = {0}, content_info = {0};

    int rc = -1;
    if (build_attr_oid(&attrs[0], OID_CONTENT_TYPE, sizeof(OID_CONTENT_TYPE),
                       0x06U, OID_PKCS7_DATA, sizeof(OID_PKCS7_DATA)) != 0 ||
        build_attr_oid(&attrs[1], OID_SIGNING_TIME, sizeof(OID_SIGNING_TIME),
                       0x17U, (const uint8_t *)signing_time_utc13, 13U) != 0 ||
        build_attr_oid(&attrs[2], OID_MESSAGE_DIGEST, sizeof(OID_MESSAGE_DIGEST),
                       0x04U, msg_digest, 32U) != 0) {
        goto cleanup;
    }
    qsort(attrs, 3, sizeof(der_buf_t), cmp_der_attr);
    for (int i = 0; i < 3; ++i) {
        if (der_buf_append(&sorted_raw, attrs[i].data, attrs[i].len) != 0) goto cleanup;
    }

    /* Digest for SignerInfo is SHA256 over SET tag 0x31 wrapping sorted signedAttrs */
    if (der_buf_append_tlv(&attrs_set, 0x31U, sorted_raw.data, sorted_raw.len) != 0) goto cleanup;
    uint8_t attrs_digest[32];
    sha256_oneshot(attrs_set.data, attrs_set.len, attrs_digest);

    uint8_t sig_der[80];
    size_t sig_len = 0;
    if (p256_ecdsa_sign_rfc6979(priv_key, attrs_digest, sig_der, &sig_len) != 0) goto cleanup;

    /* 2. Build SignedData sub-structures */
    uint8_t v1 = 1U;
    if (der_buf_append_tlv(&alg_sha256, 0x06U, OID_SHA256, sizeof(OID_SHA256)) != 0) goto cleanup;
    {
        der_buf_t alg_seq = {0};
        if (der_buf_append_tlv(&alg_seq, 0x30U, alg_sha256.data, alg_sha256.len) != 0 ||
            der_buf_append_tlv(&digest_algs, 0x31U, alg_seq.data, alg_seq.len) != 0) {
            der_buf_free(&alg_seq);
            goto cleanup;
        }
        der_buf_free(&alg_seq);
    }

    if (der_buf_append_tlv(&encap_seq, 0x06U, OID_PKCS7_DATA, sizeof(OID_PKCS7_DATA)) != 0) {
        goto cleanup;
    }
    if (!detached) {
        if (der_buf_append_tlv(&encap_oct, 0x04U, content, content_len) != 0 ||
            der_buf_append_tlv(&encap_ctx, 0xa0U, encap_oct.data, encap_oct.len) != 0 ||
            der_buf_append(&encap_seq, encap_ctx.data, encap_ctx.len) != 0) {
            goto cleanup;
        }
    }

    if (der_buf_append(&certs_inner, signing_cert->der, signing_cert->der_len) != 0) goto cleanup;
    for (size_t i = 0; i < num_chain; ++i) {
        if (der_buf_append(&certs_inner, chain_certs[i].der, chain_certs[i].der_len) != 0) goto cleanup;
    }
    if (der_buf_append_tlv(&certs_ctx, 0xa0U, certs_inner.data, certs_inner.len) != 0) goto cleanup;

    /* SignerInfo */
    {
        der_buf_t sid_inner = {0}, sha_seq = {0}, ec_oid = {0}, ec_seq = {0}, sig_oct = {0};
        if (der_buf_append(&sid_inner, signing_cert->der + signing_cert->issuer_off, signing_cert->issuer_len) != 0 ||
            der_buf_append(&sid_inner, signing_cert->der + signing_cert->serial_off, signing_cert->serial_len) != 0 ||
            der_buf_append_tlv(&sid_seq, 0x30U, sid_inner.data, sid_inner.len) != 0 ||
            der_buf_append_tlv(&sha_seq, 0x30U, alg_sha256.data, alg_sha256.len) != 0 ||
            der_buf_append_tlv(&attrs_ctx, 0xa0U, sorted_raw.data, sorted_raw.len) != 0 ||
            der_buf_append_tlv(&ec_oid, 0x06U, OID_ECDSA_SHA256, sizeof(OID_ECDSA_SHA256)) != 0 ||
            der_buf_append_tlv(&ec_seq, 0x30U, ec_oid.data, ec_oid.len) != 0 ||
            der_buf_append_tlv(&sig_oct, 0x04U, sig_der, sig_len) != 0 ||
            der_buf_append_tlv(&signer_info_inner, 0x02U, &v1, 1) != 0 ||
            der_buf_append(&signer_info_inner, sid_seq.data, sid_seq.len) != 0 ||
            der_buf_append(&signer_info_inner, sha_seq.data, sha_seq.len) != 0 ||
            der_buf_append(&signer_info_inner, attrs_ctx.data, attrs_ctx.len) != 0 ||
            der_buf_append(&signer_info_inner, ec_seq.data, ec_seq.len) != 0 ||
            der_buf_append(&signer_info_inner, sig_oct.data, sig_oct.len) != 0 ||
            der_buf_append_tlv(&signer_info, 0x30U, signer_info_inner.data, signer_info_inner.len) != 0 ||
            der_buf_append_tlv(&signer_infos, 0x31U, signer_info.data, signer_info.len) != 0) {
            der_buf_free(&sid_inner); der_buf_free(&sha_seq);
            der_buf_free(&ec_oid); der_buf_free(&ec_seq); der_buf_free(&sig_oct);
            goto cleanup;
        }
        der_buf_free(&sid_inner); der_buf_free(&sha_seq);
        der_buf_free(&ec_oid); der_buf_free(&ec_seq); der_buf_free(&sig_oct);
    }

    /* Assemble SignedData + ContentInfo */
    {
        der_buf_t eci_tlv = {0};
        if (der_buf_append_tlv(&eci_tlv, 0x30U, encap_seq.data, encap_seq.len) != 0 ||
            der_buf_append_tlv(&signed_data_inner, 0x02U, &v1, 1) != 0 ||
            der_buf_append(&signed_data_inner, digest_algs.data, digest_algs.len) != 0 ||
            der_buf_append(&signed_data_inner, eci_tlv.data, eci_tlv.len) != 0 ||
            der_buf_append(&signed_data_inner, certs_ctx.data, certs_ctx.len) != 0 ||
            der_buf_append(&signed_data_inner, signer_infos.data, signer_infos.len) != 0 ||
            der_buf_append_tlv(&signed_data, 0x30U, signed_data_inner.data, signed_data_inner.len) != 0 ||
            der_buf_append_tlv(&signed_data_ctx, 0xa0U, signed_data.data, signed_data.len) != 0) {
            der_buf_free(&eci_tlv);
            goto cleanup;
        }
        der_buf_free(&eci_tlv);
    }

    {
        der_buf_t ci_inner = {0};
        if (der_buf_append_tlv(&ci_inner, 0x06U, OID_PKCS7_SIGNEDDATA, sizeof(OID_PKCS7_SIGNEDDATA)) != 0 ||
            der_buf_append(&ci_inner, signed_data_ctx.data, signed_data_ctx.len) != 0 ||
            der_buf_append_tlv(&content_info, 0x30U, ci_inner.data, ci_inner.len) != 0) {
            der_buf_free(&ci_inner);
            goto cleanup;
        }
        der_buf_free(&ci_inner);
    }

    *der_out = content_info.data;
    *der_len_out = content_info.len;
    content_info.data = NULL;
    rc = 0;

cleanup:
    for (int i = 0; i < 3; ++i) der_buf_free(&attrs[i]);
    der_buf_free(&sorted_raw); der_buf_free(&attrs_set); der_buf_free(&attrs_ctx);
    der_buf_free(&alg_sha256); der_buf_free(&digest_algs);
    der_buf_free(&encap_oct); der_buf_free(&encap_ctx); der_buf_free(&encap_seq);
    der_buf_free(&certs_inner); der_buf_free(&certs_ctx);
    der_buf_free(&sid_seq); der_buf_free(&alg_ecdsa);
    der_buf_free(&signer_info_inner); der_buf_free(&signer_info); der_buf_free(&signer_infos);
    der_buf_free(&signed_data_inner); der_buf_free(&signed_data);
    der_buf_free(&signed_data_ctx); der_buf_free(&content_info);
    return rc;
}

int cms_build_signed_data(const uint8_t *content, size_t content_len,
                          const x509_cert_info_t *signing_cert,
                          const x509_cert_info_t *chain_certs, size_t num_chain,
                          const uint8_t priv_key[32],
                          const char *signing_time_utc13,
                          uint8_t **der_out, size_t *der_len_out) {
    return cms_build_signed_data_internal(content, content_len, 0,
                                          signing_cert, chain_certs, num_chain,
                                          priv_key, signing_time_utc13,
                                          der_out, der_len_out);
}

int cms_build_detached_signed_data(const uint8_t *content, size_t content_len,
                                   const x509_cert_info_t *signing_cert,
                                   const x509_cert_info_t *chain_certs, size_t num_chain,
                                   const uint8_t priv_key[32],
                                   const char *signing_time_utc13,
                                   uint8_t **der_out, size_t *der_len_out) {
    return cms_build_signed_data_internal(content, content_len, 1,
                                          signing_cert, chain_certs, num_chain,
                                          priv_key, signing_time_utc13,
                                          der_out, der_len_out);
}

/* Parse X.509 cert slices from raw DER buffer for CMS verification */
typedef struct {
    const uint8_t *der;
    size_t der_len;
    const uint8_t *tbs_raw;
    size_t tbs_raw_len;
    const uint8_t *issuer_raw;
    size_t issuer_raw_len;
    const uint8_t *subject_raw;
    size_t subject_raw_len;
    const uint8_t *serial_raw;
    size_t serial_raw_len;
    uint8_t pub_xy[64];
    int is_p384;
    const uint8_t *sig_der;
    size_t sig_der_len;
} parsed_cert_slice_t;

static int parse_x509_der_slice_ex(const uint8_t *der, size_t len, int allow_p384,
                                   parsed_cert_slice_t *out) {
    memset(out, 0, sizeof(*out));
    out->der = der;
    out->der_len = len;
    size_t pos = 0;
    uint8_t tag = 0;
    const uint8_t *cert = NULL, *tbs = NULL, *alg = NULL, *sigbits = NULL;
    size_t cert_len = 0, tbs_len = 0, alg_len = 0, sigbits_len = 0;
    if (der_read_tlv(der, len, &pos, &tag, NULL, &cert, &cert_len) != 0 || tag != 0x30U || pos != len) return -1;

    size_t cpos = 0, tbs_start = 0;
    if (der_read_tlv(cert, cert_len, &cpos, &tag, &tbs_start, &tbs, &tbs_len) != 0 || tag != 0x30U) return -1;
    out->tbs_raw = cert + tbs_start;
    out->tbs_raw_len = (size_t)((tbs + tbs_len) - out->tbs_raw);

    if (der_read_tlv(cert, cert_len, &cpos, &tag, NULL, &alg, &alg_len) != 0 || tag != 0x30U) return -1;
    if (der_read_tlv(cert, cert_len, &cpos, &tag, NULL, &sigbits, &sigbits_len) != 0 || tag != 0x03U) return -1;
    if (sigbits_len < 10 || sigbits[0] != 0x00U) return -1;
    out->sig_der = sigbits + 1;
    out->sig_der_len = sigbits_len - 1;
    (void)alg; (void)alg_len;

    size_t tpos = 0, tstart = 0;
    const uint8_t *val = NULL;
    size_t vlen = 0;
    if (der_read_tlv(tbs, tbs_len, &tpos, &tag, &tstart, &val, &vlen) != 0) return -1;
    if (tag == 0xa0U) {
        if (der_read_tlv(tbs, tbs_len, &tpos, &tag, &tstart, &val, &vlen) != 0) return -1;
    }
    if (tag != 0x02U) return -1;
    out->serial_raw = tbs + tstart;
    out->serial_raw_len = (size_t)((val + vlen) - out->serial_raw);

    if (der_read_tlv(tbs, tbs_len, &tpos, &tag, NULL, &val, &vlen) != 0 || tag != 0x30U) return -1;
    if (der_read_tlv(tbs, tbs_len, &tpos, &tag, &tstart, &val, &vlen) != 0 || tag != 0x30U) return -1;
    out->issuer_raw = tbs + tstart;
    out->issuer_raw_len = (size_t)((val + vlen) - out->issuer_raw);

    if (der_read_tlv(tbs, tbs_len, &tpos, &tag, NULL, &val, &vlen) != 0 || tag != 0x30U) return -1; /* validity */
    if (der_read_tlv(tbs, tbs_len, &tpos, &tag, &tstart, &val, &vlen) != 0 || tag != 0x30U) return -1; /* subject */
    out->subject_raw = tbs + tstart;
    out->subject_raw_len = (size_t)((val + vlen) - out->subject_raw);

    if (der_read_tlv(tbs, tbs_len, &tpos, &tag, NULL, &val, &vlen) != 0 || tag != 0x30U) return -1; /* SPKI */
    size_t sp = 0;
    const uint8_t *sa = NULL, *sb = NULL;
    size_t sal = 0, sbl = 0;
    if (der_read_tlv(val, vlen, &sp, &tag, NULL, &sa, &sal) != 0 || tag != 0x30U ||
        der_read_tlv(val, vlen, &sp, &tag, NULL, &sb, &sbl) != 0 || tag != 0x03U) return -1;
    if (sbl == 66 && sb[0] == 0x00U && sb[1] == 0x04U) {
        memcpy(out->pub_xy, sb + 2, 64);
        out->is_p384 = 0;
        return 0;
    }
    if (allow_p384 && sbl == 98 && sb[0] == 0x00U && sb[1] == 0x04U) {
        /* Strictly require id-ecPublicKey + secp384r1 OIDs in SPKI algorithm identifier */
        size_t ap = 0;
        const uint8_t *o1 = NULL, *o2 = NULL;
        size_t o1l = 0, o2l = 0;
        uint8_t ot = 0;
        if (der_read_tlv(sa, sal, &ap, &ot, NULL, &o1, &o1l) != 0 || ot != 0x06U ||
            o1l != sizeof(OID_EC_PUBLIC_KEY) || memcmp(o1, OID_EC_PUBLIC_KEY, o1l) != 0 ||
            der_read_tlv(sa, sal, &ap, &ot, NULL, &o2, &o2l) != 0 || ot != 0x06U ||
            o2l != sizeof(OID_SECP384R1) || memcmp(o2, OID_SECP384R1, o2l) != 0) {
            return -1;
        }
        out->is_p384 = 1;
        return 0;
    }
    return -1;
}

static int parse_x509_der_slice(const uint8_t *der, size_t len, parsed_cert_slice_t *out) {
    return parse_x509_der_slice_ex(der, len, 0, out);
}

static int verify_der_ecdsa_sig_syntax(const uint8_t *sig, size_t sig_len, size_t max_int_len) {
    size_t pos = 0;
    uint8_t tag = 0;
    const uint8_t *seq = NULL, *rv = NULL, *sv = NULL;
    size_t seq_len = 0, rlen = 0, slen = 0;
    if (der_read_tlv(sig, sig_len, &pos, &tag, NULL, &seq, &seq_len) != 0 ||
        tag != 0x30U || pos != sig_len) {
        return -1;
    }
    size_t sp = 0;
    if (der_read_tlv(seq, seq_len, &sp, &tag, NULL, &rv, &rlen) != 0 || tag != 0x02U ||
        der_read_tlv(seq, seq_len, &sp, &tag, NULL, &sv, &slen) != 0 || tag != 0x02U ||
        sp != seq_len) {
        return -1;
    }
    if (rlen == 0 || slen == 0 || rlen > max_int_len + 1U || slen > max_int_len + 1U) return -1;
    if ((rv[0] & 0x80U) != 0 || (sv[0] & 0x80U) != 0) return -1;
    return 0;
}

static int verify_chain_to_root(const parsed_cert_slice_t *leaf,
                                const parsed_cert_slice_t *pool, size_t pool_n,
                                const x509_cert_info_t *root) {
    parsed_cert_slice_t root_slice;
    if (parse_x509_der_slice(root->der, root->der_len, &root_slice) != 0) return -1;

    const parsed_cert_slice_t *cur = leaf;
    for (int depth = 0; depth < 6; ++depth) {
        if (cur->issuer_raw_len == root_slice.subject_raw_len &&
            memcmp(cur->issuer_raw, root_slice.subject_raw, cur->issuer_raw_len) == 0) {
            uint8_t tbs_h[32];
            sha256_oneshot(cur->tbs_raw, cur->tbs_raw_len, tbs_h);
            return p256_ecdsa_verify(root_slice.pub_xy, tbs_h, cur->sig_der, cur->sig_der_len);
        }
        const parsed_cert_slice_t *parent = NULL;
        for (size_t i = 0; i < pool_n; ++i) {
            if (cur->issuer_raw_len == pool[i].subject_raw_len &&
                memcmp(cur->issuer_raw, pool[i].subject_raw, cur->issuer_raw_len) == 0) {
                parent = &pool[i];
                break;
            }
        }
        if (!parent || parent == cur) return -1;
        uint8_t tbs_h[32];
        sha256_oneshot(cur->tbs_raw, cur->tbs_raw_len, tbs_h);
        if (p256_ecdsa_verify(parent->pub_xy, tbs_h, cur->sig_der, cur->sig_der_len) != 0) return -1;
        cur = parent;
    }
    return -1;
}

static int cms_verify_signed_data_internal(const uint8_t *cms_der, size_t cms_len,
                                           int detached,
                                           const uint8_t *detached_content, size_t detached_len,
                                           const x509_cert_info_t *trusted_root,
                                           int allow_p384_struct,
                                           int *out_crypto_verified,
                                           uint8_t **content_out, size_t *content_len_out) {
    if (out_crypto_verified) *out_crypto_verified = 0;
    if (!cms_der || cms_len == 0) return -1;
    if (detached && !detached_content && detached_len > 0) return -1;
    if (allow_p384_struct && trusted_root != NULL) return -1;
    size_t pos = 0;
    uint8_t tag = 0;
    const uint8_t *ci = NULL, *oid = NULL, *ctx0 = NULL, *sd = NULL;
    size_t ci_len = 0, oid_len = 0, ctx0_len = 0, sd_len = 0;
    if (der_read_tlv(cms_der, cms_len, &pos, &tag, NULL, &ci, &ci_len) != 0 || tag != 0x30U || pos != cms_len) {
        return -1;
    }
    size_t cpos = 0;
    if (der_read_tlv(ci, ci_len, &cpos, &tag, NULL, &oid, &oid_len) != 0 || tag != 0x06U ||
        oid_len != sizeof(OID_PKCS7_SIGNEDDATA) || memcmp(oid, OID_PKCS7_SIGNEDDATA, oid_len) != 0 ||
        der_read_tlv(ci, ci_len, &cpos, &tag, NULL, &ctx0, &ctx0_len) != 0 || tag != 0xa0U) {
        return -1;
    }
    size_t x0 = 0;
    if (der_read_tlv(ctx0, ctx0_len, &x0, &tag, NULL, &sd, &sd_len) != 0 || tag != 0x30U) return -1;

    size_t spos = 0;
    const uint8_t *ver = NULL, *dalgs = NULL, *eci = NULL;
    size_t ver_len = 0, dalgs_len = 0, eci_len = 0;
    if (der_read_tlv(sd, sd_len, &spos, &tag, NULL, &ver, &ver_len) != 0 || tag != 0x02U ||
        der_read_tlv(sd, sd_len, &spos, &tag, NULL, &dalgs, &dalgs_len) != 0 || tag != 0x31U ||
        der_read_tlv(sd, sd_len, &spos, &tag, NULL, &eci, &eci_len) != 0 || tag != 0x30U) {
        return -1;
    }
    (void)ver; (void)ver_len; (void)dalgs; (void)dalgs_len;

    /* Extract encapsulated octet string (or verify absent if detached) */
    size_t epos = 0;
    const uint8_t *eoid = NULL, *ec0 = NULL, *eoct = NULL;
    size_t eoid_len = 0, ec0_len = 0, eoct_len = 0;
    if (der_read_tlv(eci, eci_len, &epos, &tag, NULL, &eoid, &eoid_len) != 0 || tag != 0x06U) {
        return -1;
    }
    (void)eoid; (void)eoid_len;
    if (detached) {
        if (epos != eci_len) return -1;
        eoct = detached_content;
        eoct_len = detached_len;
    } else {
        if (der_read_tlv(eci, eci_len, &epos, &tag, NULL, &ec0, &ec0_len) != 0 || tag != 0xa0U) {
            return -1;
        }
        size_t ec0pos = 0;
        if (der_read_tlv(ec0, ec0_len, &ec0pos, &tag, NULL, &eoct, &eoct_len) != 0 || tag != 0x04U) return -1;
    }

    parsed_cert_slice_t certs[16];
    size_t ncerts = 0;
    const uint8_t *sinfos = NULL;
    size_t sinfos_len = 0;

    while (spos < sd_len) {
        const uint8_t *fld = NULL;
        size_t flen = 0;
        if (der_read_tlv(sd, sd_len, &spos, &tag, NULL, &fld, &flen) != 0) return -1;
        if (tag == 0xa0U) {
            size_t cp = 0;
            while (cp < flen && ncerts < 16U) {
                size_t cstart = 0;
                const uint8_t *cv = NULL;
                size_t cvl = 0;
                uint8_t ctag = 0;
                if (der_read_tlv(fld, flen, &cp, &ctag, &cstart, &cv, &cvl) != 0) return -1;
                if (ctag == 0x30U) {
                    if (parse_x509_der_slice_ex(fld + cstart, (size_t)((cv + cvl) - (fld + cstart)),
                                                allow_p384_struct, &certs[ncerts]) == 0) {
                        ncerts++;
                    }
                }
            }
        } else if (tag == 0x31U) {
            sinfos = fld;
            sinfos_len = flen;
        }
    }
    if (!sinfos || ncerts == 0) return -1;

    /* Parse first SignerInfo */
    size_t sipos = 0;
    const uint8_t *si = NULL;
    size_t silen = 0;
    if (der_read_tlv(sinfos, sinfos_len, &sipos, &tag, NULL, &si, &silen) != 0 || tag != 0x30U) return -1;

    size_t ipos = 0;
    const uint8_t *sver = NULL, *sid = NULL, *dalg = NULL;
    size_t sver_len = 0, sid_len = 0, dalg_len = 0;
    if (der_read_tlv(si, silen, &ipos, &tag, NULL, &sver, &sver_len) != 0 || tag != 0x02U ||
        der_read_tlv(si, silen, &ipos, &tag, NULL, &sid, &sid_len) != 0 || tag != 0x30U ||
        der_read_tlv(si, silen, &ipos, &tag, NULL, &dalg, &dalg_len) != 0 || tag != 0x30U) {
        return -1;
    }
    (void)sver; (void)sver_len; (void)dalg; (void)dalg_len;

    /* Parse IssuerAndSerialNumber from sid */
    size_t idp = 0, is_start = 0, sn_start = 0;
    const uint8_t *is_v = NULL, *sn_v = NULL;
    size_t is_vl = 0, sn_vl = 0;
    if (der_read_tlv(sid, sid_len, &idp, &tag, &is_start, &is_v, &is_vl) != 0 || tag != 0x30U ||
        der_read_tlv(sid, sid_len, &idp, &tag, &sn_start, &sn_v, &sn_vl) != 0 || tag != 0x02U) {
        return -1;
    }
    const uint8_t *sid_issuer_raw = sid + is_start;
    size_t sid_issuer_len = (size_t)((is_v + is_vl) - sid_issuer_raw);
    const uint8_t *sid_serial_raw = sid + sn_start;
    size_t sid_serial_len = (size_t)((sn_v + sn_vl) - sid_serial_raw);

    const parsed_cert_slice_t *signer_cert = NULL;
    for (size_t i = 0; i < ncerts; ++i) {
        if (certs[i].issuer_raw_len == sid_issuer_len &&
            certs[i].serial_raw_len == sid_serial_len &&
            memcmp(certs[i].issuer_raw, sid_issuer_raw, sid_issuer_len) == 0 &&
            memcmp(certs[i].serial_raw, sid_serial_raw, sid_serial_len) == 0) {
            signer_cert = &certs[i];
            break;
        }
    }
    if (!signer_cert) return -1;

    const uint8_t *sattrs = NULL, *salg = NULL, *sigoct = NULL;
    size_t sattrs_len = 0, salg_len = 0, sigoct_len = 0;
    if (der_read_tlv(si, silen, &ipos, &tag, NULL, &sattrs, &sattrs_len) != 0) return -1;
    if (tag == 0xa0U) {
        if (der_read_tlv(si, silen, &ipos, &tag, NULL, &salg, &salg_len) != 0 || tag != 0x30U) return -1;
    } else if (tag == 0x30U) {
        salg = sattrs; salg_len = sattrs_len;
        sattrs = NULL; sattrs_len = 0;
    } else {
        return -1;
    }
    (void)salg; (void)salg_len;
    if (der_read_tlv(si, silen, &ipos, &tag, NULL, &sigoct, &sigoct_len) != 0 || tag != 0x04U) return -1;

    uint8_t verify_digest[32];
    if (sattrs) {
        /* Verify messageDigest attribute equals sha256(encapContent) */
        uint8_t content_hash[32];
        sha256_oneshot(eoct, eoct_len, content_hash);
        int found_md = 0;
        size_t ap = 0;
        while (ap < sattrs_len) {
            const uint8_t *attr = NULL, *aoid = NULL, *aset = NULL;
            size_t al = 0, aoidl = 0, asetl = 0;
            if (der_read_tlv(sattrs, sattrs_len, &ap, &tag, NULL, &attr, &al) != 0 || tag != 0x30U) return -1;
            size_t aap = 0;
            if (der_read_tlv(attr, al, &aap, &tag, NULL, &aoid, &aoidl) != 0 || tag != 0x06U ||
                der_read_tlv(attr, al, &aap, &tag, NULL, &aset, &asetl) != 0 || tag != 0x31U) return -1;
            if (aoidl == sizeof(OID_MESSAGE_DIGEST) && memcmp(aoid, OID_MESSAGE_DIGEST, aoidl) == 0) {
                size_t sp = 0;
                const uint8_t *mdv = NULL;
                size_t mdvl = 0;
                if (der_read_tlv(aset, asetl, &sp, &tag, NULL, &mdv, &mdvl) != 0 || tag != 0x04U || mdvl != 32U) return -1;
                if (memcmp(mdv, content_hash, 32U) != 0) return -1;
                found_md = 1;
            }
        }
        if (!found_md) return -1;

        der_buf_t set_wrap = {0};
        if (der_buf_append_tlv(&set_wrap, 0x31U, sattrs, sattrs_len) != 0) {
            der_buf_free(&set_wrap);
            return -1;
        }
        sha256_oneshot(set_wrap.data, set_wrap.len, verify_digest);
        der_buf_free(&set_wrap);
    } else {
        sha256_oneshot(eoct, eoct_len, verify_digest);
    }

    if (signer_cert->is_p384) {
        if (!allow_p384_struct || !sattrs) return -1;
        if (verify_der_ecdsa_sig_syntax(sigoct, sigoct_len, 48U) != 0) return -1;
        if (out_crypto_verified) *out_crypto_verified = 0;
    } else {
        if (p256_ecdsa_verify(signer_cert->pub_xy, verify_digest, sigoct, sigoct_len) != 0) return -1;
        if (trusted_root && verify_chain_to_root(signer_cert, certs, ncerts, trusted_root) != 0) return -1;
        if (out_crypto_verified) *out_crypto_verified = 1;
    }

    if (!detached && content_out && content_len_out) {
        uint8_t *copy = (uint8_t *)malloc(eoct_len ? eoct_len : 1U);
        if (!copy) return -1;
        if (eoct_len > 0) memcpy(copy, eoct, eoct_len);
        *content_out = copy;
        *content_len_out = eoct_len;
    }
    return 0;
}

int cms_verify_signed_data(const uint8_t *cms_der, size_t cms_len,
                           const x509_cert_info_t *trusted_root,
                           uint8_t **content_out, size_t *content_len_out) {
    return cms_verify_signed_data_internal(cms_der, cms_len, 0, NULL, 0,
                                           trusted_root, 0, NULL, content_out, content_len_out);
}

int cms_verify_detached_signed_data(const uint8_t *cms_der, size_t cms_len,
                                    const uint8_t *detached_content, size_t detached_len,
                                    const x509_cert_info_t *trusted_root) {
    return cms_verify_signed_data_internal(cms_der, cms_len, 1,
                                           detached_content, detached_len,
                                           trusted_root, 0, NULL, NULL, NULL);
}

int cms_verify_commercial_signed_data(const uint8_t *cms_der, size_t cms_len,
                                      int *out_crypto_verified,
                                      uint8_t **content_out, size_t *content_len_out) {
    return cms_verify_signed_data_internal(cms_der, cms_len, 0, NULL, 0,
                                           NULL, 1, out_crypto_verified,
                                           content_out, content_len_out);
}
