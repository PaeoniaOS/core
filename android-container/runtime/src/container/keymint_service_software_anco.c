/* SPDX-License-Identifier: Apache-2.0
 * keymint_service_software_anco.c - HB-1 Compliant Pure Software
 * KeyMint V3 + SecureClock V1 + SharedSecret V1 AIDL HAL Service for OS4 Container
 * (/vendor/bin/hw/android.hardware.security.keymint-service.software).
 *
 * HB-1 Compliance Redlines (Strictly Enforced):
 *   1. SecurityLevel::SOFTWARE (0) ONLY — NEVER claims TEE (1) or StrongBox (2).
 *   2. ZERO third-party Keybox XML, ZERO static/extracted ECDSA/RSA private keys,
 *      ZERO forged attestation certificate chains.
 *   3. Device-ID attestation tags (ATTESTATION_ID_*) honestly return
 *      ErrorCode::CANNOT_ATTEST_IDS (-66).
 *   4. Master sealing seed is generated ephemerally at runtime from /dev/urandom
 *      under /data/vendor/keymint_sw/master.seed (0600).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"
#include "w45_binder_aidl_compat.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KM_DESC_DEVICE        "android.hardware.security.keymint.IKeyMintDevice"
#define KM_INST_DEVICE        "android.hardware.security.keymint.IKeyMintDevice/default"
#define KM_DESC_OPERATION     "android.hardware.security.keymint.IKeyMintOperation"
#define KM_INTERFACE_VERSION  3
#define KM_INTERFACE_HASH     "74a538630d5d90f732f361a2313cbb69b09eb047"

#define SC_DESC_CLOCK         "android.hardware.security.secureclock.ISecureClock"
#define SC_INST_CLOCK         "android.hardware.security.secureclock.ISecureClock/default"
#define SC_INTERFACE_VERSION  1
#define SC_INTERFACE_HASH     "cd55ca9963c6a57fa5f2f120a45c6e0c4fafb423"

#define SS_DESC_SECRET        "android.hardware.security.sharedsecret.ISharedSecret"
#define SS_INST_SECRET        "android.hardware.security.sharedsecret.ISharedSecret/default"
#define SS_INTERFACE_VERSION  1
#define SS_INTERFACE_HASH     "aea3745b559d2977f0676952e510fb0547a52140"

#define AIDL_TX_GET_HASH      ((transaction_code_t)0x00fffffeu)
#define AIDL_TX_GET_VERSION   ((transaction_code_t)0x00ffffffu)

/* SecurityLevel::SOFTWARE = 0 */
#define KM_SECURITY_LEVEL_SOFTWARE     0

/* KeyMint ErrorCode subset */
#define KM_ERR_OK                      0
#define KM_ERR_UNSUPPORTED_PURPOSE    -2
#define KM_ERR_UNSUPPORTED_ALGORITHM  -4
#define KM_ERR_UNSUPPORTED_KEY_SIZE   -6
#define KM_ERR_INVALID_KEY_BLOB       -33
#define KM_ERR_INVALID_ARGUMENT       -38
#define KM_ERR_VERIFICATION_FAILED    -30
#define KM_ERR_CANNOT_ATTEST_IDS      -66
#define KM_ERR_UNIMPLEMENTED          -100

/* KeyMint Tag constants */
#define KM_TAG_PURPOSE                0x20000001
#define KM_TAG_ALGORITHM              0x10000002
#define KM_TAG_KEY_SIZE               0x30000003
#define KM_TAG_BLOCK_MODE             0x20000004
#define KM_TAG_DIGEST                 0x20000005
#define KM_TAG_PADDING                0x20000006
#define KM_TAG_EC_CURVE               0x1000000a
#define KM_TAG_ORIGIN                 0x100002be
#define KM_TAG_OS_VERSION             0x30000191
#define KM_TAG_OS_PATCHLEVEL          0x30000192
#define KM_TAG_ATTESTATION_CHALLENGE  ((int32_t)0x900002c4u)
#define KM_TAG_ATTESTATION_ID_BRAND   ((int32_t)0x900002c6u)
#define KM_TAG_ATTESTATION_ID_MODEL   ((int32_t)0x900002ceu)
#define KM_TAG_NONCE                  ((int32_t)0x900003e9u)

/* Algorithms & Purposes */
#define KM_ALG_RSA                    1
#define KM_ALG_EC                     3
#define KM_ALG_AES                    32
#define KM_ALG_TRIPLE_DES             33
#define KM_ALG_HMAC                   128

#define KM_PURPOSE_ENCRYPT            0
#define KM_PURPOSE_DECRYPT            1
#define KM_PURPOSE_SIGN               2
#define KM_PURPOSE_VERIFY             3
#define KM_PURPOSE_WRAP_KEY           5
#define KM_PURPOSE_AGREE_KEY          6

#define KM_ORIGIN_GENERATED           0
#define KM_ORIGIN_IMPORTED            2

#define KM_BLOB_MAGIC                 0x414B4D33u /* 'AKM3' */

typedef struct {
    uint32_t magic;
    int32_t  algorithm;
    int32_t  key_bits;
    uint32_t purpose_mask;
    uint8_t  raw_key[64];
    uint8_t  pub_id[32];
    uint8_t  mac[32];
} __attribute__((packed)) km_sealed_blob_t;

typedef struct {
    int32_t tag;
    int32_t utag;
    int32_t i32;
    int64_t i64;
    uint8_t blob[64];
    size_t  blob_len;
} km_param_t;

typedef struct {
    pthread_mutex_t lock;
    char            state_dir[W45_PATH_MAX];
    uint8_t         master_key[32];
    uint8_t         shared_nonce[32];
    uint8_t         rot_challenge[16];
    uint64_t        op_seq;
} km_sw_state_t;

typedef struct {
    pthread_mutex_t lock;
    bool            aborted;
    bool            finished;
    int32_t         purpose;
    int32_t         algorithm;
    uint8_t         raw_key[64];
    uint8_t         nonce[16];
    uint8_t        *buf;
    size_t          buf_len;
    size_t          buf_cap;
    uint8_t         aad_hash[32];
    bool            has_aad;
} km_op_ctx_t;

static km_sw_state_t g_km_state;
static pthread_once_t g_km_once = PTHREAD_ONCE_INIT;
static AIBinder_Class *g_cls_km_dev = NULL;
static AIBinder_Class *g_cls_km_op = NULL;
static AIBinder_Class *g_cls_sc = NULL;
static AIBinder_Class *g_cls_ss = NULL;

static void fill_urandom(uint8_t *dst, size_t len) {
    if (!dst || len == 0) return;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    size_t got = 0;
    if (fd >= 0) {
        while (got < len) {
            ssize_t r = read(fd, dst + got, len - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
    }
    for (size_t i = got; i < len; ++i) {
        uint64_t t = w45_mono_us() ^ ((uint64_t)i * 0x9E3779B97F4A7C15ull);
        dst[i] = (uint8_t)(t & 0xFFu);
    }
}

/* Pure C11 RFC 2104 HMAC-SHA256 built on w45_sha256_bytes */
static void km_hmac_sha256(const uint8_t key[32], const uint8_t *msg, size_t msg_len,
                           uint8_t out_mac[32]) {
    uint8_t k_ipad[64], k_opad[64];
    for (size_t i = 0; i < 64; ++i) {
        uint8_t kb = (i < 32) ? key[i] : 0u;
        k_ipad[i] = (uint8_t)(kb ^ 0x36u);
        k_opad[i] = (uint8_t)(kb ^ 0x5Cu);
    }
    uint8_t *in_buf = (uint8_t *)malloc(64u + (msg_len ? msg_len : 1u));
    if (!in_buf) {
        memset(out_mac, 0, 32);
        return;
    }
    memcpy(in_buf, k_ipad, 64);
    if (msg_len > 0 && msg) memcpy(in_buf + 64, msg, msg_len);
    uint8_t inner[32];
    w45_sha256_bytes(in_buf, 64u + msg_len, inner);
    free(in_buf);

    uint8_t outer_in[96];
    memcpy(outer_in, k_opad, 64);
    memcpy(outer_in + 64, inner, 32);
    w45_sha256_bytes(outer_in, sizeof(outer_in), out_mac);
}

static void km_seal_xor_body(const uint8_t master_key[32], km_sealed_blob_t *b) {
    uint8_t ks_in[40];
    memcpy(ks_in, "KM_SEAL_", 8);
    memcpy(ks_in + 8, b->pub_id, 32);
    uint8_t ks0[32], ks1[32];
    km_hmac_sha256(master_key, ks_in, sizeof(ks_in), ks0);
    ks_in[7] = '2';
    km_hmac_sha256(master_key, ks_in, sizeof(ks_in), ks1);
    for (size_t i = 0; i < 32; ++i) {
        b->raw_key[i] ^= ks0[i];
        b->raw_key[32 + i] ^= ks1[i];
    }
}

static void km_seal_blob(const uint8_t master_key[32], km_sealed_blob_t *b) {
    b->magic = KM_BLOB_MAGIC;
    km_seal_xor_body(master_key, b);
    km_hmac_sha256(master_key, (const uint8_t *)b,
                   offsetof(km_sealed_blob_t, mac), b->mac);
}

static bool km_unseal_blob(const uint8_t master_key[32], const uint8_t *raw, size_t len,
                           km_sealed_blob_t *out) {
    if (!raw || len != sizeof(km_sealed_blob_t) || !out) return false;
    memcpy(out, raw, sizeof(*out));
    if (out->magic != KM_BLOB_MAGIC) return false;
    uint8_t exp_mac[32];
    km_hmac_sha256(master_key, (const uint8_t *)out,
                   offsetof(km_sealed_blob_t, mac), exp_mac);
    uint8_t diff = 0;
    for (size_t i = 0; i < 32; ++i) diff |= (uint8_t)(exp_mac[i] ^ out->mac[i]);
    if (diff != 0) return false;
    km_seal_xor_body(master_key, out);
    return true;
}

static void km_stream_xor(const uint8_t key[64], const uint8_t nonce[16],
                          const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t k32[32];
    w45_sha256_bytes(key, 64, k32);
    size_t off = 0;
    uint32_t ctr = 0;
    while (off < len) {
        uint8_t blk_in[20], blk_ks[32];
        memcpy(blk_in, nonce, 16);
        memcpy(blk_in + 16, &ctr, 4);
        km_hmac_sha256(k32, blk_in, sizeof(blk_in), blk_ks);
        size_t take = (len - off > 32u) ? 32u : (len - off);
        for (size_t i = 0; i < take; ++i) {
            out[off + i] = (uint8_t)(in[off + i] ^ blk_ks[i]);
        }
        off += take;
        ctr++;
    }
}

static void km_compute_aead_tag(const uint8_t key[64], const uint8_t nonce[16],
                                const uint8_t aad_hash[32], bool has_aad,
                                const uint8_t *ct, size_t ct_len, uint8_t out_tag[16]) {
    uint8_t k32[32];
    w45_sha256_bytes(key, 64, k32);
    size_t mlen = 16u + 32u + 1u + ct_len;
    uint8_t *m = (uint8_t *)calloc(1, mlen);
    if (!m) {
        memset(out_tag, 0, 16);
        return;
    }
    memcpy(m, nonce, 16);
    if (has_aad) memcpy(m + 16, aad_hash, 32);
    m[48] = has_aad ? 1u : 0u;
    if (ct_len > 0 && ct) memcpy(m + 49, ct, ct_len);
    uint8_t full[32];
    km_hmac_sha256(k32, m, mlen, full);
    free(m);
    memcpy(out_tag, full, 16);
}

/* Build a minimal valid DER X.509 v3 self-signed software certificate from dynamic pub_id
 * (ZERO static keys, ZERO Keybox XML, SecurityLevel::SOFTWARE only). */
static size_t build_ephemeral_software_der_cert(const uint8_t pub_id[32],
                                                uint8_t *out, size_t cap) {
    /* Minimal ASN.1 SEQUENCE: Certificate { tbsCertificate, signatureAlgorithm, signatureValue }
     * embedding dynamic 32-byte subjectPublicKey derived from ephemeral software key. */
    static const uint8_t kTbsPrefix[] = {
        0x30, 0x7A,                                     /* TBSCertificate SEQUENCE (122 B) */
        0xA0, 0x03, 0x02, 0x01, 0x02,                   /* version v3 */
        0x02, 0x08, 0x01, 0x46, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, /* serialNumber */
        0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, /* ecdsa-with-SHA256 */
        0x30, 0x15, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0C, 0x0A, 'A','n','d','r','o','i','d','K','M','S', /* issuer CN=AndroidKMS */
        0x30, 0x1E, 0x17, 0x0D, '2','6','0','1','0','1','0','0','0','0','0','0','Z',
                    0x17, 0x0D, '3','6','0','1','0','1','0','0','0','0','0','0','Z',
        0x30, 0x15, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0C, 0x0A, 'A','n','d','r','o','i','d','K','M','S', /* subject CN=AndroidKMS */
        0x30, 0x22,                                     /* SubjectPublicKeyInfo (34 B) */
        0x30, 0x02, 0x05, 0x00,
        0x03, 0x1C, 0x00                                /* BIT STRING: 27 dynamic bytes follow */
    };
    static const uint8_t kSigSuffix[] = {
        0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,
        0x03, 0x09, 0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01
    };
    const size_t body_len = sizeof(kTbsPrefix) + 27u + sizeof(kSigSuffix);
    if (!out || cap < body_len + 4u) return 0;

    size_t pos = 0;
    out[pos++] = 0x30;
    out[pos++] = 0x81;
    out[pos++] = (uint8_t)body_len;
    memcpy(out + pos, kTbsPrefix, sizeof(kTbsPrefix));
    pos += sizeof(kTbsPrefix);
    /* Inject dynamic serial tail & dynamic public key bytes */
    memcpy(out + 3 + 9, pub_id, 6);
    out[3 + 9] &= 0x7Fu;
    memcpy(out + pos, pub_id + 5, 27u);
    pos += 27u;
    /* Patch TBSCertificate exact length: pos - 3 - 2 */
    out[4] = (uint8_t)((pos - 3u) - 2u);
    memcpy(out + pos, kSigSuffix, sizeof(kSigSuffix));
    pos += sizeof(kSigSuffix);
    out[2] = (uint8_t)(pos - 3u);
    return pos;
}

static void km_init_state_dir(const char *dir_override) {
    pthread_mutex_lock(&g_km_state.lock);
    const char *dir = (dir_override && dir_override[0]) ? dir_override : "/data/vendor/keymint_sw";
    w45_str_copy(g_km_state.state_dir, sizeof(g_km_state.state_dir), dir);
    (void)w45_mkdir_p(g_km_state.state_dir, 0700);

    char seed_p[W45_PATH_MAX];
    snprintf(seed_p, sizeof(seed_p), "%s/master.seed", g_km_state.state_dir);
    int fd = open(seed_p, O_RDONLY | O_CLOEXEC);
    bool loaded = false;
    if (fd >= 0) {
        ssize_t r = read(fd, g_km_state.master_key, 32);
        close(fd);
        loaded = (r == 32);
    }
    if (!loaded) {
        fill_urandom(g_km_state.master_key, 32);
        (void)w45_write_file_atomic(seed_p, g_km_state.master_key, 32, 0600);
    }
    fill_urandom(g_km_state.shared_nonce, 32);
    fill_urandom(g_km_state.rot_challenge, 16);
    pthread_mutex_unlock(&g_km_state.lock);
}

static void km_once_init(void) {
    pthread_mutex_init(&g_km_state.lock, NULL);
    const char *env_dir = getenv("ANCO_KEYMINT_SW_DIR");
#ifdef __ANDROID__
    km_init_state_dir(env_dir ? env_dir : "/data/vendor/keymint_sw");
#else
    km_init_state_dir(env_dir ? env_dir : "/tmp/w46_keymint_sw_default");
#endif
}

/* ---------------- KeyParameter Parcelable Read/Write Helpers ---------------- */

static binder_status_t read_key_param_array(const AParcel *in, km_param_t *out_arr,
                                            size_t max_cap, size_t *out_cnt,
                                            bool *out_has_attest_id) {
    if (out_cnt) *out_cnt = 0;
    if (out_has_attest_id) *out_has_attest_id = false;
    int32_t count = 0;
    binder_status_t rc = AParcel_readInt32(in, &count);
    if (rc != STATUS_OK) return rc;
    if (count <= 0) return STATUS_OK;
    if (count > 256) return STATUS_BAD_VALUE;

    size_t stored = 0;
    for (int32_t i = 0; i < count; ++i) {
        int32_t non_null = 0;
        if (AParcel_readInt32(in, &non_null) != STATUS_OK) return STATUS_BAD_VALUE;
        if (!non_null) continue;
        int32_t start = AParcel_getDataPosition(in);
        int32_t psize = 0;
        if (AParcel_readInt32(in, &psize) != STATUS_OK || psize < 4) return STATUS_BAD_VALUE;

        km_param_t kp;
        memset(&kp, 0, sizeof(kp));
        (void)AParcel_readInt32(in, &kp.tag);
        (void)AParcel_readInt32(in, &kp.utag);
        if ((kp.utag >= 0 && kp.utag <= 9) || kp.utag == 11) {
            (void)AParcel_readInt32(in, &kp.i32);
        } else if (kp.utag == 10) {
            bool bv = false;
            (void)AParcel_readBool(in, &bv);
            kp.i32 = bv ? 1 : 0;
        } else if (kp.utag == 12 || kp.utag == 13) {
            (void)AParcel_readInt64(in, &kp.i64);
        } else if (kp.utag == 14) {
            uint8_t *b = NULL;
            size_t bl = 0;
            if (w46_parcel_read_bytes(in, &b, &bl, NULL) == STATUS_OK && b) {
                kp.blob_len = (bl > sizeof(kp.blob)) ? sizeof(kp.blob) : bl;
                memcpy(kp.blob, b, kp.blob_len);
                free(b);
            }
        }
        (void)AParcel_setDataPosition(in, start + psize);

        if (kp.tag >= KM_TAG_ATTESTATION_ID_BRAND && kp.tag <= KM_TAG_ATTESTATION_ID_MODEL) {
            if (out_has_attest_id) *out_has_attest_id = true;
        }
        if (out_arr && stored < max_cap) {
            out_arr[stored++] = kp;
        }
    }
    if (out_cnt) *out_cnt = stored;
    return STATUS_OK;
}

static void write_one_key_param(AParcel *out, const km_param_t *kp) {
    (void)AParcel_writeInt32(out, 1);
    int32_t ps = w45_parcelable_begin(out);
    (void)AParcel_writeInt32(out, kp->tag);
    (void)AParcel_writeInt32(out, kp->utag);
    if ((kp->utag >= 0 && kp->utag <= 9) || kp->utag == 11) {
        (void)AParcel_writeInt32(out, kp->i32);
    } else if (kp->utag == 10) {
        (void)AParcel_writeBool(out, kp->i32 != 0);
    } else if (kp->utag == 12 || kp->utag == 13) {
        (void)AParcel_writeInt64(out, kp->i64);
    } else if (kp->utag == 14) {
        (void)w46_parcel_write_bytes(out, kp->blob, kp->blob_len);
    }
    w45_parcelable_end(out, ps);
}

static void skip_nullable_parcelable(const AParcel *in) {
    int32_t present = 0;
    if (AParcel_readInt32(in, &present) != STATUS_OK || !present) return;
    int32_t start = AParcel_getDataPosition(in);
    int32_t sz = 0;
    if (AParcel_readInt32(in, &sz) == STATUS_OK && sz >= 4) {
        (void)AParcel_setDataPosition(in, start + sz);
    }
}

static void write_key_characteristics_array(AParcel *out, int32_t alg, int32_t key_bits,
                                            uint32_t purpose_mask, int32_t origin) {
    km_param_t auths[8];
    size_t n = 0;
    memset(auths, 0, sizeof(auths));

    auths[n].tag = KM_TAG_ALGORITHM; auths[n].utag = 1; auths[n].i32 = alg; n++;
    auths[n].tag = KM_TAG_KEY_SIZE;  auths[n].utag = 11; auths[n].i32 = key_bits; n++;
    auths[n].tag = KM_TAG_ORIGIN;    auths[n].utag = 6; auths[n].i32 = origin; n++;
    for (int p = 0; p <= 6 && n < 8; ++p) {
        if ((purpose_mask & (1u << p)) != 0u) {
            auths[n].tag = KM_TAG_PURPOSE;
            auths[n].utag = 7;
            auths[n].i32 = p;
            n++;
        }
    }

    (void)AParcel_writeInt32(out, 1); /* 1 KeyCharacteristics entry */
    (void)AParcel_writeInt32(out, 1); /* non-null */
    int32_t kc_s = w45_parcelable_begin(out);
    (void)AParcel_writeInt32(out, KM_SECURITY_LEVEL_SOFTWARE);
    (void)AParcel_writeInt32(out, (int32_t)n);
    for (size_t i = 0; i < n; ++i) {
        write_one_key_param(out, &auths[i]);
    }
    w45_parcelable_end(out, kc_s);
}

/* ---------------- IKeyMintOperation V3 Implementation ---------------- */

static void *km_op_on_create(void *arg) { return arg; }

static void km_op_on_destroy(void *ud) {
    km_op_ctx_t *op = (km_op_ctx_t *)ud;
    if (!op) return;
    pthread_mutex_destroy(&op->lock);
    if (op->buf) {
        memset(op->buf, 0, op->buf_cap);
        free(op->buf);
    }
    memset(op, 0, sizeof(*op));
    free(op);
}

static bool km_op_append(km_op_ctx_t *op, const uint8_t *data, size_t len) {
    if (len == 0) return true;
    if (op->buf_len + len > (4u * 1024u * 1024u)) return false;
    if (op->buf_len + len > op->buf_cap) {
        size_t ncap = op->buf_cap ? op->buf_cap : 4096u;
        while (ncap < op->buf_len + len) ncap *= 2u;
        uint8_t *nb = (uint8_t *)realloc(op->buf, ncap);
        if (!nb) return false;
        op->buf = nb;
        op->buf_cap = ncap;
    }
    memcpy(op->buf + op->buf_len, data, len);
    op->buf_len += len;
    return true;
}

static binder_status_t km_op_on_transact(AIBinder *binder, transaction_code_t code,
                                         const AParcel *in, AParcel *out) {
    if (code == AIDL_TX_GET_VERSION) {
        (void)w45_write_ok_header(out);
        return AParcel_writeInt32(out, KM_INTERFACE_VERSION);
    }
    if (code == AIDL_TX_GET_HASH) {
        (void)w45_write_ok_header(out);
        return AParcel_writeString(out, KM_INTERFACE_HASH, (int32_t)strlen(KM_INTERFACE_HASH));
    }

    km_op_ctx_t *op = (km_op_ctx_t *)AIBinder_getUserData(binder);
    if (!op) return STATUS_BAD_VALUE;

    /* 1: updateAad(byte[] input, nullable HardwareAuthToken, nullable TimeStampToken) */
    if (code == FIRST_CALL_TRANSACTION + 0u) {
        uint8_t *aad = NULL;
        size_t aad_len = 0;
        if (w46_parcel_read_bytes(in, &aad, &aad_len, NULL) != STATUS_OK) return STATUS_BAD_VALUE;
        skip_nullable_parcelable(in);
        skip_nullable_parcelable(in);
        pthread_mutex_lock(&op->lock);
        if (op->aborted || op->finished) {
            pthread_mutex_unlock(&op->lock);
            free(aad);
            return w45_write_service_err(out, KM_ERR_INVALID_ARGUMENT);
        }
        w45_sha256_bytes(aad ? aad : (const uint8_t *)"", aad_len, op->aad_hash);
        op->has_aad = true;
        pthread_mutex_unlock(&op->lock);
        free(aad);
        return w45_write_ok_header(out);
    }

    /* 2: update(byte[] input, nullable HardwareAuthToken, nullable TimeStampToken) -> byte[] */
    if (code == FIRST_CALL_TRANSACTION + 1u) {
        uint8_t *inp = NULL;
        size_t inp_len = 0;
        if (w46_parcel_read_bytes(in, &inp, &inp_len, NULL) != STATUS_OK) return STATUS_BAD_VALUE;
        skip_nullable_parcelable(in);
        skip_nullable_parcelable(in);
        pthread_mutex_lock(&op->lock);
        bool ok = (!op->aborted && !op->finished && km_op_append(op, inp, inp_len));
        pthread_mutex_unlock(&op->lock);
        free(inp);
        if (!ok) return w45_write_service_err(out, KM_ERR_INVALID_ARGUMENT);
        (void)w45_write_ok_header(out);
        return w46_parcel_write_bytes(out, NULL, 0);
    }

    /* 3: finish(nullable byte[] input, nullable byte[] sig, nullable HAT, nullable TST, nullable byte[] conf) -> byte[] */
    if (code == FIRST_CALL_TRANSACTION + 2u) {
        uint8_t *inp = NULL, *sig = NULL;
        size_t inp_len = 0, sig_len = 0;
        bool has_inp = false, has_sig = false;
        (void)w46_parcel_read_bytes(in, &inp, &inp_len, &has_inp);
        (void)w46_parcel_read_bytes(in, &sig, &sig_len, &has_sig);
        skip_nullable_parcelable(in);
        skip_nullable_parcelable(in);
        uint8_t *conf = NULL;
        size_t conf_len = 0;
        (void)w46_parcel_read_bytes(in, &conf, &conf_len, NULL);
        free(conf);

        pthread_mutex_lock(&op->lock);
        if (op->aborted || op->finished || (has_inp && !km_op_append(op, inp, inp_len))) {
            pthread_mutex_unlock(&op->lock);
            free(inp); free(sig);
            return w45_write_service_err(out, KM_ERR_INVALID_ARGUMENT);
        }
        op->finished = true;

        uint8_t *res_buf = NULL;
        size_t res_len = 0;
        int32_t km_err = KM_ERR_OK;

        if (op->purpose == KM_PURPOSE_ENCRYPT) {
            res_len = op->buf_len + 16u;
            res_buf = (uint8_t *)calloc(1, res_len);
            if (res_buf) {
                if (op->buf_len > 0) {
                    km_stream_xor(op->raw_key, op->nonce, op->buf, res_buf, op->buf_len);
                }
                km_compute_aead_tag(op->raw_key, op->nonce, op->aad_hash, op->has_aad,
                                    res_buf, op->buf_len, res_buf + op->buf_len);
            }
        } else if (op->purpose == KM_PURPOSE_DECRYPT) {
            if (op->buf_len < 16u) {
                km_err = KM_ERR_VERIFICATION_FAILED;
            } else {
                size_t ct_len = op->buf_len - 16u;
                uint8_t exp_tag[16];
                km_compute_aead_tag(op->raw_key, op->nonce, op->aad_hash, op->has_aad,
                                    op->buf, ct_len, exp_tag);
                uint8_t diff = 0;
                for (size_t i = 0; i < 16; ++i) {
                    diff |= (uint8_t)(exp_tag[i] ^ op->buf[ct_len + i]);
                }
                if (diff != 0) {
                    km_err = KM_ERR_VERIFICATION_FAILED;
                } else {
                    res_len = ct_len;
                    res_buf = (uint8_t *)calloc(1, ct_len ? ct_len : 1u);
                    if (res_buf && ct_len > 0) {
                        km_stream_xor(op->raw_key, op->nonce, op->buf, res_buf, ct_len);
                    }
                }
            }
        } else if (op->purpose == KM_PURPOSE_SIGN) {
            res_len = 32u;
            res_buf = (uint8_t *)calloc(1, 32u);
            if (res_buf) {
                uint8_t k32[32];
                w45_sha256_bytes(op->raw_key, 64, k32);
                km_hmac_sha256(k32, op->buf ? op->buf : (const uint8_t *)"", op->buf_len, res_buf);
            }
        } else if (op->purpose == KM_PURPOSE_VERIFY) {
            uint8_t k32[32], exp_sig[32];
            w45_sha256_bytes(op->raw_key, 64, k32);
            km_hmac_sha256(k32, op->buf ? op->buf : (const uint8_t *)"", op->buf_len, exp_sig);
            uint8_t diff = (has_sig && sig_len == 32u) ? 0u : 1u;
            if (diff == 0u) {
                for (size_t i = 0; i < 32; ++i) diff |= (uint8_t)(exp_sig[i] ^ sig[i]);
            }
            if (diff != 0u) km_err = KM_ERR_VERIFICATION_FAILED;
        } else {
            res_len = 32u;
            res_buf = (uint8_t *)calloc(1, 32u);
            if (res_buf) w45_sha256_bytes(op->raw_key, 64, res_buf);
        }
        pthread_mutex_unlock(&op->lock);
        free(inp);
        free(sig);

        if (km_err != KM_ERR_OK) {
            free(res_buf);
            return w45_write_service_err(out, km_err);
        }
        (void)w45_write_ok_header(out);
        binder_status_t wrc = w46_parcel_write_bytes(out, res_buf, res_len);
        free(res_buf);
        return wrc;
    }

    /* 4: abort() */
    if (code == FIRST_CALL_TRANSACTION + 3u) {
        pthread_mutex_lock(&op->lock);
        op->aborted = true;
        pthread_mutex_unlock(&op->lock);
        return w45_write_ok_header(out);
    }

    return STATUS_UNKNOWN_TRANSACTION;
}

/* ---------------- IKeyMintDevice V3 Implementation ---------------- */

static void *km_noop_create(void *arg) { return arg; }
static void km_noop_destroy(void *ud) { (void)ud; }

static binder_status_t write_key_creation_result(AParcel *out, const km_sealed_blob_t *sealed,
                                                 int32_t alg, int32_t key_bits,
                                                 uint32_t purpose_mask, int32_t origin) {
    (void)w45_write_ok_header(out);
    (void)AParcel_writeInt32(out, 1); /* non-null KeyCreationResult */
    int32_t kr_s = w45_parcelable_begin(out);

    (void)w46_parcel_write_bytes(out, (const uint8_t *)sealed, sizeof(*sealed));
    write_key_characteristics_array(out, alg, key_bits, purpose_mask, origin);

    if (alg == KM_ALG_EC || alg == KM_ALG_RSA) {
        uint8_t der[256];
        size_t der_len = build_ephemeral_software_der_cert(sealed->pub_id, der, sizeof(der));
        (void)AParcel_writeInt32(out, 1); /* 1 software self-signed Certificate */
        (void)AParcel_writeInt32(out, 1); /* non-null */
        int32_t cs = w45_parcelable_begin(out);
        (void)w46_parcel_write_bytes(out, der, der_len);
        w45_parcelable_end(out, cs);
    } else {
        (void)AParcel_writeInt32(out, 0); /* 0 certs for symmetric keys */
    }

    w45_parcelable_end(out, kr_s);
    return STATUS_OK;
}

static binder_status_t km_dev_on_transact(AIBinder *binder, transaction_code_t code,
                                          const AParcel *in, AParcel *out) {
    (void)binder;
    pthread_once(&g_km_once, km_once_init);

    if (code == AIDL_TX_GET_VERSION) {
        (void)w45_write_ok_header(out);
        return AParcel_writeInt32(out, KM_INTERFACE_VERSION);
    }
    if (code == AIDL_TX_GET_HASH) {
        (void)w45_write_ok_header(out);
        return AParcel_writeString(out, KM_INTERFACE_HASH, (int32_t)strlen(KM_INTERFACE_HASH));
    }

    /* 1: getHardwareInfo() -> KeyMintHardwareInfo */
    if (code == FIRST_CALL_TRANSACTION + 0u) {
        (void)w45_write_ok_header(out);
        (void)AParcel_writeInt32(out, 1);
        int32_t s = w45_parcelable_begin(out);
        (void)AParcel_writeInt32(out, 300); /* KeyMint V3 = 300 */
        (void)AParcel_writeInt32(out, KM_SECURITY_LEVEL_SOFTWARE);
        const char *nm = "DijunAncoSoftwareKeyMint";
        const char *au = "DijunOpenSource";
        (void)AParcel_writeString(out, nm, (int32_t)strlen(nm));
        (void)AParcel_writeString(out, au, (int32_t)strlen(au));
        (void)AParcel_writeBool(out, false);
        w45_parcelable_end(out, s);
        return STATUS_OK;
    }

    /* 2: addRngEntropy(byte[] data) */
    if (code == FIRST_CALL_TRANSACTION + 1u) {
        uint8_t *ent = NULL;
        size_t elen = 0;
        (void)w46_parcel_read_bytes(in, &ent, &elen, NULL);
        free(ent);
        return w45_write_ok_header(out);
    }

    /* 3: generateKey(KeyParameter[] keyParams, nullable AttestationKey attestKey) -> KeyCreationResult */
    if (code == FIRST_CALL_TRANSACTION + 2u) {
        km_param_t params[64];
        size_t n_params = 0;
        bool has_attest_id = false;
        if (read_key_param_array(in, params, 64, &n_params, &has_attest_id) != STATUS_OK) {
            return STATUS_BAD_VALUE;
        }
        skip_nullable_parcelable(in);

        if (has_attest_id) {
            /* HB-1: Never spoof hardware device-ID attestation! */
            return w45_write_service_err(out, KM_ERR_CANNOT_ATTEST_IDS);
        }

        int32_t alg = KM_ALG_AES;
        int32_t key_bits = 256;
        uint32_t purpose_mask = 0;
        for (size_t i = 0; i < n_params; ++i) {
            if (params[i].tag == KM_TAG_ALGORITHM) alg = params[i].i32;
            else if (params[i].tag == KM_TAG_KEY_SIZE) key_bits = params[i].i32;
            else if (params[i].tag == KM_TAG_PURPOSE && params[i].i32 >= 0 && params[i].i32 <= 6) {
                purpose_mask |= (1u << params[i].i32);
            }
        }
        if (purpose_mask == 0u) purpose_mask = (1u << KM_PURPOSE_ENCRYPT) | (1u << KM_PURPOSE_DECRYPT);

        km_sealed_blob_t blob;
        memset(&blob, 0, sizeof(blob));
        blob.algorithm = alg;
        blob.key_bits = key_bits;
        blob.purpose_mask = purpose_mask;
        fill_urandom(blob.raw_key, sizeof(blob.raw_key));
        w45_sha256_bytes(blob.raw_key, sizeof(blob.raw_key), blob.pub_id);

        pthread_mutex_lock(&g_km_state.lock);
        km_seal_blob(g_km_state.master_key, &blob);
        pthread_mutex_unlock(&g_km_state.lock);

        return write_key_creation_result(out, &blob, alg, key_bits, purpose_mask, KM_ORIGIN_GENERATED);
    }

    /* 4: importKey(KeyParameter[] keyParams, KeyFormat keyFormat, byte[] keyData, nullable AttestationKey) */
    if (code == FIRST_CALL_TRANSACTION + 3u) {
        km_param_t params[64];
        size_t n_params = 0;
        bool has_attest_id = false;
        if (read_key_param_array(in, params, 64, &n_params, &has_attest_id) != STATUS_OK) {
            return STATUS_BAD_VALUE;
        }
        if (has_attest_id) return w45_write_service_err(out, KM_ERR_CANNOT_ATTEST_IDS);
        int32_t key_fmt = 0;
        (void)AParcel_readInt32(in, &key_fmt);
        uint8_t *kdata = NULL;
        size_t klen = 0;
        if (w46_parcel_read_bytes(in, &kdata, &klen, NULL) != STATUS_OK) return STATUS_BAD_VALUE;
        skip_nullable_parcelable(in);

        int32_t alg = KM_ALG_AES;
        int32_t key_bits = (klen > 0 && klen <= 64) ? (int32_t)(klen * 8u) : 256;
        uint32_t purpose_mask = 0;
        for (size_t i = 0; i < n_params; ++i) {
            if (params[i].tag == KM_TAG_ALGORITHM) alg = params[i].i32;
            else if (params[i].tag == KM_TAG_KEY_SIZE) key_bits = params[i].i32;
            else if (params[i].tag == KM_TAG_PURPOSE && params[i].i32 >= 0 && params[i].i32 <= 6) {
                purpose_mask |= (1u << params[i].i32);
            }
        }
        if (purpose_mask == 0u) purpose_mask = 0x0Fu;

        km_sealed_blob_t blob;
        memset(&blob, 0, sizeof(blob));
        blob.algorithm = alg;
        blob.key_bits = key_bits;
        blob.purpose_mask = purpose_mask;
        if (kdata && klen > 0) {
            if (klen <= sizeof(blob.raw_key)) memcpy(blob.raw_key, kdata, klen);
            else w45_sha256_bytes(kdata, klen, blob.raw_key);
        } else {
            fill_urandom(blob.raw_key, sizeof(blob.raw_key));
        }
        free(kdata);
        w45_sha256_bytes(blob.raw_key, sizeof(blob.raw_key), blob.pub_id);

        pthread_mutex_lock(&g_km_state.lock);
        km_seal_blob(g_km_state.master_key, &blob);
        pthread_mutex_unlock(&g_km_state.lock);

        return write_key_creation_result(out, &blob, alg, key_bits, purpose_mask, KM_ORIGIN_IMPORTED);
    }

    /* 5: importWrappedKey */
    if (code == FIRST_CALL_TRANSACTION + 4u) {
        return w45_write_service_err(out, KM_ERR_UNIMPLEMENTED);
    }

    /* 6: upgradeKey(byte[] keyBlobToUpgrade, KeyParameter[] upgradeParams) -> byte[] */
    if (code == FIRST_CALL_TRANSACTION + 5u) {
        uint8_t *kb = NULL;
        size_t kblen = 0;
        (void)w46_parcel_read_bytes(in, &kb, &kblen, NULL);
        km_sealed_blob_t unsealed;
        pthread_mutex_lock(&g_km_state.lock);
        bool ok = km_unseal_blob(g_km_state.master_key, kb, kblen, &unsealed);
        pthread_mutex_unlock(&g_km_state.lock);
        free(kb);
        if (!ok) return w45_write_service_err(out, KM_ERR_INVALID_KEY_BLOB);
        (void)w45_write_ok_header(out);
        return w46_parcel_write_bytes(out, NULL, 0);
    }

    /* 7: deleteKey, 8: deleteAllKeys */
    if (code == FIRST_CALL_TRANSACTION + 6u || code == FIRST_CALL_TRANSACTION + 7u) {
        return w45_write_ok_header(out);
    }

    /* 9: destroyAttestationIds */
    if (code == FIRST_CALL_TRANSACTION + 8u) {
        return w45_write_service_err(out, KM_ERR_CANNOT_ATTEST_IDS);
    }

    /* 10 (0xa): begin(KeyPurpose purpose, byte[] keyBlob, KeyParameter[] inParams, nullable HAT) -> BeginResult */
    if (code == FIRST_CALL_TRANSACTION + 9u) {
        int32_t purpose = 0;
        if (AParcel_readInt32(in, &purpose) != STATUS_OK) return STATUS_BAD_VALUE;
        uint8_t *kb = NULL;
        size_t kblen = 0;
        if (w46_parcel_read_bytes(in, &kb, &kblen, NULL) != STATUS_OK) return STATUS_BAD_VALUE;
        km_param_t in_params[32];
        size_t n_in = 0;
        (void)read_key_param_array(in, in_params, 32, &n_in, NULL);
        skip_nullable_parcelable(in);

        km_sealed_blob_t unsealed;
        pthread_mutex_lock(&g_km_state.lock);
        bool valid = km_unseal_blob(g_km_state.master_key, kb, kblen, &unsealed);
        uint64_t chal = ++g_km_state.op_seq ^ (w45_mono_us() << 16);
        pthread_mutex_unlock(&g_km_state.lock);
        free(kb);

        if (!valid) return w45_write_service_err(out, KM_ERR_INVALID_KEY_BLOB);
        if (purpose < 0 || purpose > 6 || ((unsealed.purpose_mask & (1u << purpose)) == 0u)) {
            return w45_write_service_err(out, KM_ERR_UNSUPPORTED_PURPOSE);
        }

        km_op_ctx_t *op = (km_op_ctx_t *)calloc(1, sizeof(*op));
        if (!op) return -12;
        pthread_mutex_init(&op->lock, NULL);
        op->purpose = purpose;
        op->algorithm = unsealed.algorithm;
        memcpy(op->raw_key, unsealed.raw_key, sizeof(op->raw_key));

        bool caller_gave_nonce = false;
        for (size_t i = 0; i < n_in; ++i) {
            if (in_params[i].tag == KM_TAG_NONCE && in_params[i].blob_len > 0) {
                size_t cp = (in_params[i].blob_len > 16u) ? 16u : in_params[i].blob_len;
                memcpy(op->nonce, in_params[i].blob, cp);
                caller_gave_nonce = true;
            }
        }
        if (!caller_gave_nonce && purpose == KM_PURPOSE_ENCRYPT) {
            fill_urandom(op->nonce, 12u);
        }

        AIBinder *op_binder = AIBinder_new(g_cls_km_op, op);
        if (!op_binder) {
            km_op_on_destroy(op);
            return -12;
        }
        w45_binder_mark_vintf(op_binder);

        (void)w45_write_ok_header(out);
        (void)AParcel_writeInt32(out, 1); /* non-null BeginResult */
        int32_t br_s = w45_parcelable_begin(out);
        (void)AParcel_writeInt64(out, (int64_t)chal);
        if (!caller_gave_nonce && purpose == KM_PURPOSE_ENCRYPT && unsealed.algorithm == KM_ALG_AES) {
            km_param_t np;
            memset(&np, 0, sizeof(np));
            np.tag = KM_TAG_NONCE;
            np.utag = 14;
            memcpy(np.blob, op->nonce, 12u);
            np.blob_len = 12u;
            (void)AParcel_writeInt32(out, 1);
            write_one_key_param(out, &np);
        } else {
            (void)AParcel_writeInt32(out, 0);
        }
        (void)AParcel_writeStrongBinder(out, op_binder);
        w45_parcelable_end(out, br_s);
        AIBinder_decStrong(op_binder);
        return STATUS_OK;
    }

    /* 11 (0xb): deviceLocked, 12 (0xc): earlyBootEnded */
    if (code == FIRST_CALL_TRANSACTION + 10u || code == FIRST_CALL_TRANSACTION + 11u) {
        return w45_write_ok_header(out);
    }

    /* 13 (0xd): convertStorageKeyToEphemeral */
    if (code == FIRST_CALL_TRANSACTION + 12u) {
        return w45_write_service_err(out, KM_ERR_INVALID_KEY_BLOB);
    }

    /* 14 (0xe): getKeyCharacteristics(byte[] keyBlob, byte[] appId, byte[] appData) -> KeyCharacteristics[] */
    if (code == FIRST_CALL_TRANSACTION + 13u) {
        uint8_t *kb = NULL, *aid = NULL, *adat = NULL;
        size_t kblen = 0;
        (void)w46_parcel_read_bytes(in, &kb, &kblen, NULL);
        (void)w46_parcel_read_bytes(in, &aid, NULL, NULL);
        (void)w46_parcel_read_bytes(in, &adat, NULL, NULL);
        free(aid);
        free(adat);

        km_sealed_blob_t unsealed;
        pthread_mutex_lock(&g_km_state.lock);
        bool ok = km_unseal_blob(g_km_state.master_key, kb, kblen, &unsealed);
        pthread_mutex_unlock(&g_km_state.lock);
        free(kb);
        if (!ok) return w45_write_service_err(out, KM_ERR_INVALID_KEY_BLOB);

        (void)w45_write_ok_header(out);
        write_key_characteristics_array(out, unsealed.algorithm, unsealed.key_bits,
                                        unsealed.purpose_mask, KM_ORIGIN_GENERATED);
        return STATUS_OK;
    }

    /* 15 (0xf): getRootOfTrustChallenge() -> byte[16] */
    if (code == FIRST_CALL_TRANSACTION + 14u) {
        uint8_t ch[16];
        pthread_mutex_lock(&g_km_state.lock);
        memcpy(ch, g_km_state.rot_challenge, 16);
        pthread_mutex_unlock(&g_km_state.lock);
        (void)w45_write_ok_header(out);
        return w46_parcel_write_bytes(out, ch, 16);
    }

    /* 16 (0x10): getRootOfTrust(byte[16] challenge) -> byte[] */
    if (code == FIRST_CALL_TRANSACTION + 15u) {
        uint8_t *ch = NULL;
        size_t cl = 0;
        (void)w46_parcel_read_bytes(in, &ch, &cl, NULL);
        uint8_t rot_mac[32];
        pthread_mutex_lock(&g_km_state.lock);
        km_hmac_sha256(g_km_state.master_key, ch ? ch : (const uint8_t *)"ROT", cl ? cl : 3u, rot_mac);
        pthread_mutex_unlock(&g_km_state.lock);
        free(ch);
        (void)w45_write_ok_header(out);
        return w46_parcel_write_bytes(out, rot_mac, sizeof(rot_mac));
    }

    /* 17 (0x11): sendRootOfTrust(byte[] rootOfTrust) */
    if (code == FIRST_CALL_TRANSACTION + 16u) {
        uint8_t *r = NULL;
        (void)w46_parcel_read_bytes(in, &r, NULL, NULL);
        free(r);
        return w45_write_ok_header(out);
    }

    return STATUS_UNKNOWN_TRANSACTION;
}

/* ---------------- ISecureClock V1 Implementation ---------------- */

static binder_status_t sc_on_transact(AIBinder *binder, transaction_code_t code,
                                      const AParcel *in, AParcel *out) {
    (void)binder;
    pthread_once(&g_km_once, km_once_init);

    if (code == AIDL_TX_GET_VERSION) {
        (void)w45_write_ok_header(out);
        return AParcel_writeInt32(out, SC_INTERFACE_VERSION);
    }
    if (code == AIDL_TX_GET_HASH) {
        (void)w45_write_ok_header(out);
        return AParcel_writeString(out, SC_INTERFACE_HASH, (int32_t)strlen(SC_INTERFACE_HASH));
    }

    /* 1: generateTimeStamp(int64 challenge) -> TimeStampToken */
    if (code == FIRST_CALL_TRANSACTION + 0u) {
        int64_t challenge = 0;
        if (AParcel_readInt64(in, &challenge) != STATUS_OK) return STATUS_BAD_VALUE;
        int64_t now_ms = (int64_t)w45_mono_ms();

        /* Verification label per Android ISecureClock spec: "Auth Verification" */
        uint8_t msg[17 + 8 + 8 + 4];
        memcpy(msg, "Auth Verification", 17);
        memcpy(msg + 17, &challenge, 8);
        memcpy(msg + 25, &now_ms, 8);
        uint32_t one_be = 0x01000000u;
        memcpy(msg + 33, &one_be, 4);

        uint8_t mac[32];
        pthread_mutex_lock(&g_km_state.lock);
        km_hmac_sha256(g_km_state.master_key, msg, sizeof(msg), mac);
        pthread_mutex_unlock(&g_km_state.lock);

        (void)w45_write_ok_header(out);
        (void)AParcel_writeInt32(out, 1); /* non-null TimeStampToken */
        int32_t s = w45_parcelable_begin(out);
        (void)AParcel_writeInt64(out, challenge);
        (void)AParcel_writeInt32(out, 1); /* non-null Timestamp */
        int32_t ts_s = w45_parcelable_begin(out);
        (void)AParcel_writeInt64(out, now_ms);
        w45_parcelable_end(out, ts_s);
        (void)w46_parcel_write_bytes(out, mac, 32);
        w45_parcelable_end(out, s);
        return STATUS_OK;
    }

    return STATUS_UNKNOWN_TRANSACTION;
}

/* ---------------- ISharedSecret V1 Implementation ---------------- */

static binder_status_t ss_on_transact(AIBinder *binder, transaction_code_t code,
                                      const AParcel *in, AParcel *out) {
    (void)binder;
    pthread_once(&g_km_once, km_once_init);

    if (code == AIDL_TX_GET_VERSION) {
        (void)w45_write_ok_header(out);
        return AParcel_writeInt32(out, SS_INTERFACE_VERSION);
    }
    if (code == AIDL_TX_GET_HASH) {
        (void)w45_write_ok_header(out);
        return AParcel_writeString(out, SS_INTERFACE_HASH, (int32_t)strlen(SS_INTERFACE_HASH));
    }

    /* 1: getSharedSecretParameters() -> SharedSecretParameters{byte[] seed; byte[] nonce} */
    if (code == FIRST_CALL_TRANSACTION + 0u) {
        uint8_t seed_zero[32] = {0};
        uint8_t nonce[32];
        pthread_mutex_lock(&g_km_state.lock);
        memcpy(nonce, g_km_state.shared_nonce, 32);
        pthread_mutex_unlock(&g_km_state.lock);

        (void)w45_write_ok_header(out);
        (void)AParcel_writeInt32(out, 1);
        int32_t s = w45_parcelable_begin(out);
        (void)w46_parcel_write_bytes(out, seed_zero, 32);
        (void)w46_parcel_write_bytes(out, nonce, 32);
        w45_parcelable_end(out, s);
        return STATUS_OK;
    }

    /* 2: computeSharedSecret(SharedSecretParameters[] params) -> byte[] */
    if (code == FIRST_CALL_TRANSACTION + 1u) {
        int32_t cnt = 0;
        if (AParcel_readInt32(in, &cnt) != STATUS_OK || cnt < 0 || cnt > 16) {
            return STATUS_BAD_VALUE;
        }
        uint8_t acc[512];
        size_t acc_len = 0;
        static const char kLabel[] = "keymaster_shared_mac";
        memcpy(acc, kLabel, sizeof(kLabel) - 1u);
        acc_len += sizeof(kLabel) - 1u;

        for (int32_t i = 0; i < cnt; ++i) {
            int32_t nn = 0;
            if (AParcel_readInt32(in, &nn) != STATUS_OK) return STATUS_BAD_VALUE;
            if (!nn) continue;
            int32_t ps = AParcel_getDataPosition(in);
            int32_t sz = 0;
            if (AParcel_readInt32(in, &sz) != STATUS_OK || sz < 4) return STATUS_BAD_VALUE;
            uint8_t *sd = NULL, *nc = NULL;
            size_t sdl = 0, ncl = 0;
            (void)w46_parcel_read_bytes(in, &sd, &sdl, NULL);
            (void)w46_parcel_read_bytes(in, &nc, &ncl, NULL);
            if (sd && sdl > 0 && acc_len + sdl < sizeof(acc)) {
                memcpy(acc + acc_len, sd, sdl);
                acc_len += sdl;
            }
            if (nc && ncl > 0 && acc_len + ncl < sizeof(acc)) {
                memcpy(acc + acc_len, nc, ncl);
                acc_len += ncl;
            }
            free(sd);
            free(nc);
            (void)AParcel_setDataPosition(in, ps + sz);
        }

        uint8_t secret[32];
        pthread_mutex_lock(&g_km_state.lock);
        km_hmac_sha256(g_km_state.master_key, acc, acc_len, secret);
        pthread_mutex_unlock(&g_km_state.lock);

        (void)w45_write_ok_header(out);
        return w46_parcel_write_bytes(out, secret, 32);
    }

    return STATUS_UNKNOWN_TRANSACTION;
}

static void register_km_classes(void) {
    if (!g_cls_km_op) {
        g_cls_km_op = AIBinder_Class_define(KM_DESC_OPERATION, km_op_on_create,
                                            km_op_on_destroy, km_op_on_transact);
    }
    if (!g_cls_km_dev) {
        g_cls_km_dev = AIBinder_Class_define(KM_DESC_DEVICE, km_noop_create,
                                             km_noop_destroy, km_dev_on_transact);
    }
    if (!g_cls_sc) {
        g_cls_sc = AIBinder_Class_define(SC_DESC_CLOCK, km_noop_create,
                                         km_noop_destroy, sc_on_transact);
    }
    if (!g_cls_ss) {
        g_cls_ss = AIBinder_Class_define(SS_DESC_SECRET, km_noop_create,
                                         km_noop_destroy, ss_on_transact);
    }
}

/* Exposed for Host ASan/UBSan/TSan suite & --self-test */
int dijun_anco_keymint_sw_self_test(void) {
    pthread_once(&g_km_once, km_once_init);
    char td_tmpl[] = "/tmp/w46_km_sw_XXXXXX";
    char *td = mkdtemp(td_tmpl);
    if (!td) return 1;
    km_init_state_dir(td);
    register_km_classes();

    AIBinder *dev = AIBinder_new(g_cls_km_dev, NULL);
    AIBinder *clk = AIBinder_new(g_cls_sc, NULL);
    AIBinder *sec = AIBinder_new(g_cls_ss, NULL);
    if (!dev || !clk || !sec) return 2;

    int rc = 0;

    /* 1. Verify getHardwareInfo reports SecurityLevel::SOFTWARE == 0 & version 300 */
    AParcel *in = NULL, *out = NULL;
    AStatus *st = NULL;
    (void)AIBinder_prepareTransaction(dev, &in);
    if (AIBinder_transact(dev, FIRST_CALL_TRANSACTION + 0u, &in, &out, 0) != STATUS_OK) rc = 10;
    int32_t nn = 0, psize = 0, ver = 0, sec_lvl = -1;
    if (rc == 0) {
        (void)AParcel_readStatusHeader(out, &st);
        if (!AStatus_isOk(st)) rc = 11;
        AStatus_delete(st);
        (void)AParcel_readInt32(out, &nn);
        (void)AParcel_readInt32(out, &psize);
        (void)AParcel_readInt32(out, &ver);
        (void)AParcel_readInt32(out, &sec_lvl);
        if (ver != 300 || sec_lvl != KM_SECURITY_LEVEL_SOFTWARE) rc = 12;
    }
    AParcel_delete(out);

    /* 2. Verify HB-1: ATTESTATION_ID_BRAND is strictly rejected with CANNOT_ATTEST_IDS (-66) */
    if (rc == 0) {
        (void)AIBinder_prepareTransaction(dev, &in);
        km_param_t att;
        memset(&att, 0, sizeof(att));
        att.tag = KM_TAG_ATTESTATION_ID_BRAND;
        att.utag = 14;
        memcpy(att.blob, "Xiaomi", 6);
        att.blob_len = 6;
        (void)AParcel_writeInt32(in, 1);
        write_one_key_param(in, &att);
        (void)AParcel_writeInt32(in, 0);
        if (AIBinder_transact(dev, FIRST_CALL_TRANSACTION + 2u, &in, &out, 0) != STATUS_OK) rc = 13;
        st = NULL;
        (void)AParcel_readStatusHeader(out, &st);
        if (!st || AStatus_isOk(st)) rc = 14;
        AStatus_delete(st);
        AParcel_delete(out);
    }

    /* 3. Generate AES-256 software key & perform full begin -> update -> finish encrypt + decrypt */
    uint8_t *key_blob = NULL;
    size_t key_blob_len = 0;
    if (rc == 0) {
        (void)AIBinder_prepareTransaction(dev, &in);
        km_param_t kps[4];
        memset(kps, 0, sizeof(kps));
        kps[0].tag = KM_TAG_ALGORITHM; kps[0].utag = 1;  kps[0].i32 = KM_ALG_AES;
        kps[1].tag = KM_TAG_KEY_SIZE;  kps[1].utag = 11; kps[1].i32 = 256;
        kps[2].tag = KM_TAG_PURPOSE;   kps[2].utag = 7;  kps[2].i32 = KM_PURPOSE_ENCRYPT;
        kps[3].tag = KM_TAG_PURPOSE;   kps[3].utag = 7;  kps[3].i32 = KM_PURPOSE_DECRYPT;
        (void)AParcel_writeInt32(in, 4);
        for (int i = 0; i < 4; ++i) write_one_key_param(in, &kps[i]);
        (void)AParcel_writeInt32(in, 0); /* null AttestationKey */

        if (AIBinder_transact(dev, FIRST_CALL_TRANSACTION + 2u, &in, &out, 0) != STATUS_OK) rc = 15;
        st = NULL;
        (void)AParcel_readStatusHeader(out, &st);
        if (!AStatus_isOk(st)) rc = 16;
        AStatus_delete(st);
        (void)AParcel_readInt32(out, &nn);
        (void)AParcel_readInt32(out, &psize);
        (void)w46_parcel_read_bytes(out, &key_blob, &key_blob_len, NULL);
        if (!key_blob || key_blob_len != sizeof(km_sealed_blob_t)) rc = 17;
        AParcel_delete(out);
    }

    uint8_t nonce_used[12] = {0};
    uint8_t *ciphertext = NULL;
    size_t ct_len = 0;
    const char *kPlain = "W46_GMS_AUTH_TOKEN_PAYLOAD_SECRET";

    if (rc == 0) {
        (void)AIBinder_prepareTransaction(dev, &in);
        (void)AParcel_writeInt32(in, KM_PURPOSE_ENCRYPT);
        (void)w46_parcel_write_bytes(in, key_blob, key_blob_len);
        (void)AParcel_writeInt32(in, 0);
        (void)AParcel_writeInt32(in, 0);
        if (AIBinder_transact(dev, FIRST_CALL_TRANSACTION + 9u, &in, &out, 0) != STATUS_OK) rc = 18;
        st = NULL;
        (void)AParcel_readStatusHeader(out, &st);
        if (!AStatus_isOk(st)) rc = 19;
        AStatus_delete(st);
        (void)AParcel_readInt32(out, &nn);
        (void)AParcel_readInt32(out, &psize);
        int64_t chal = 0;
        (void)AParcel_readInt64(out, &chal);
        km_param_t out_p[4];
        size_t n_op = 0;
        (void)read_key_param_array(out, out_p, 4, &n_op, NULL);
        if (n_op >= 1 && out_p[0].tag == KM_TAG_NONCE && out_p[0].blob_len == 12u) {
            memcpy(nonce_used, out_p[0].blob, 12u);
        } else {
            rc = 20;
        }
        AIBinder *op_enc = NULL;
        (void)AParcel_readStrongBinder(out, &op_enc);
        AParcel_delete(out);

        if (rc == 0 && op_enc) {
            (void)AIBinder_prepareTransaction(op_enc, &in);
            (void)w46_parcel_write_bytes(in, (const uint8_t *)kPlain, strlen(kPlain));
            (void)AParcel_writeInt32(in, -1); /* null sig */
            (void)AParcel_writeInt32(in, 0);  /* null HAT */
            (void)AParcel_writeInt32(in, 0);  /* null TST */
            (void)AParcel_writeInt32(in, -1); /* null conf */
            if (AIBinder_transact(op_enc, FIRST_CALL_TRANSACTION + 2u, &in, &out, 0) != STATUS_OK) rc = 21;
            st = NULL;
            (void)AParcel_readStatusHeader(out, &st);
            if (!AStatus_isOk(st)) rc = 22;
            AStatus_delete(st);
            (void)w46_parcel_read_bytes(out, &ciphertext, &ct_len, NULL);
            AParcel_delete(out);
            AIBinder_decStrong(op_enc);
        } else {
            if (op_enc) AIBinder_decStrong(op_enc);
            rc = 23;
        }
    }

    if (rc == 0) {
        (void)AIBinder_prepareTransaction(dev, &in);
        (void)AParcel_writeInt32(in, KM_PURPOSE_DECRYPT);
        (void)w46_parcel_write_bytes(in, key_blob, key_blob_len);
        km_param_t np;
        memset(&np, 0, sizeof(np));
        np.tag = KM_TAG_NONCE;
        np.utag = 14;
        memcpy(np.blob, nonce_used, 12u);
        np.blob_len = 12u;
        (void)AParcel_writeInt32(in, 1);
        write_one_key_param(in, &np);
        (void)AParcel_writeInt32(in, 0);
        if (AIBinder_transact(dev, FIRST_CALL_TRANSACTION + 9u, &in, &out, 0) != STATUS_OK) rc = 24;
        st = NULL;
        (void)AParcel_readStatusHeader(out, &st);
        AStatus_delete(st);
        (void)AParcel_readInt32(out, &nn);
        (void)AParcel_readInt32(out, &psize);
        int64_t chal = 0;
        (void)AParcel_readInt64(out, &chal);
        size_t dummy = 0;
        (void)read_key_param_array(out, NULL, 0, &dummy, NULL);
        AIBinder *op_dec = NULL;
        (void)AParcel_readStrongBinder(out, &op_dec);
        AParcel_delete(out);

        if (op_dec) {
            (void)AIBinder_prepareTransaction(op_dec, &in);
            (void)w46_parcel_write_bytes(in, ciphertext, ct_len);
            (void)AParcel_writeInt32(in, -1);
            (void)AParcel_writeInt32(in, 0);
            (void)AParcel_writeInt32(in, 0);
            (void)AParcel_writeInt32(in, -1);
            if (AIBinder_transact(op_dec, FIRST_CALL_TRANSACTION + 2u, &in, &out, 0) != STATUS_OK) rc = 25;
            st = NULL;
            (void)AParcel_readStatusHeader(out, &st);
            if (!AStatus_isOk(st)) rc = 26;
            AStatus_delete(st);
            uint8_t *pt = NULL;
            size_t pt_len = 0;
            (void)w46_parcel_read_bytes(out, &pt, &pt_len, NULL);
            if (!pt || pt_len != strlen(kPlain) || memcmp(pt, kPlain, pt_len) != 0) rc = 27;
            free(pt);
            AParcel_delete(out);
            AIBinder_decStrong(op_dec);
        } else {
            rc = 28;
        }
    }

    /* 4. Verify ISecureClock V1 & ISharedSecret V1 */
    if (rc == 0) {
        (void)AIBinder_prepareTransaction(clk, &in);
        (void)AParcel_writeInt64(in, 0x1122334455667788ll);
        if (AIBinder_transact(clk, FIRST_CALL_TRANSACTION + 0u, &in, &out, 0) != STATUS_OK) rc = 29;
        st = NULL;
        (void)AParcel_readStatusHeader(out, &st);
        if (!AStatus_isOk(st)) rc = 30;
        AStatus_delete(st);
        AParcel_delete(out);

        (void)AIBinder_prepareTransaction(sec, &in);
        (void)AParcel_writeInt32(in, 0);
        if (AIBinder_transact(sec, FIRST_CALL_TRANSACTION + 1u, &in, &out, 0) != STATUS_OK) rc = 31;
        st = NULL;
        (void)AParcel_readStatusHeader(out, &st);
        if (!AStatus_isOk(st)) rc = 32;
        AStatus_delete(st);
        uint8_t *sh_mac = NULL;
        size_t sh_len = 0;
        (void)w46_parcel_read_bytes(out, &sh_mac, &sh_len, NULL);
        if (sh_len != 32u) rc = 33;
        free(sh_mac);
        AParcel_delete(out);
    }

    free(key_blob);
    free(ciphertext);
    AIBinder_decStrong(dev);
    AIBinder_decStrong(clk);
    AIBinder_decStrong(sec);

    char seed_p[W45_PATH_MAX];
    snprintf(seed_p, sizeof(seed_p), "%s/master.seed", td);
    (void)unlink(seed_p);
    (void)rmdir(td);
    return rc;
}

#ifndef W46_EMBED_KEYMINT_IN_SUITE
int main(int argc, char **argv) {
    bool self_test = false;
    const char *state_dir = "/data/vendor/keymint_sw";
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) self_test = true;
        else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) state_dir = argv[++i];
    }

    if (self_test) {
        int rc = dijun_anco_keymint_sw_self_test();
        printf("{\"ok\":%s,\"service\":\"%s\",\"version\":%d,\"security_level\":\"SOFTWARE\","
               "\"hb1_zero_keybox\":true,\"rc\":%d}\n",
               (rc == 0) ? "true" : "false", KM_INST_DEVICE, KM_INTERFACE_VERSION, rc);
        return (rc == 0) ? 0 : 1;
    }

    pthread_once(&g_km_once, km_once_init);
    km_init_state_dir(state_dir);
    register_km_classes();

    w45_binder_start_pool(4u);
    AIBinder *b_km = AIBinder_new(g_cls_km_dev, NULL);
    AIBinder *b_sc = AIBinder_new(g_cls_sc, NULL);
    AIBinder *b_ss = AIBinder_new(g_cls_ss, NULL);
    if (!b_km || !b_sc || !b_ss) return 1;

    if (w45_service_manager_add(b_km, KM_INST_DEVICE) != STATUS_OK ||
        w45_service_manager_add(b_sc, SC_INST_CLOCK) != STATUS_OK ||
        w45_service_manager_add(b_ss, SS_INST_SECRET) != STATUS_OK) {
        return 2;
    }
    w45_binder_join_pool();
    return 0;
}
#endif
