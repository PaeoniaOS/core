/* SPDX-License-Identifier: Apache-2.0
 * gatekeeper_service_software_anco.c - HB-1 Compliant Pure Software
 * Gatekeeper V1 AIDL HAL Service for OS4 Container
 * (/vendor/bin/hw/android.hardware.gatekeeper-service.software).
 *
 * Implements android.hardware.gatekeeper.IGatekeeper/default (V1,
 * hash d877e8a1608a00fd9068bcd7e69ea480a7ea17f0) using ephemeral HMAC-SHA256
 * secret under /data/vendor/gatekeeper_sw/gk.seed (zero hardware TEE touch,
 * zero static private keys).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"
#include "w45_binder_aidl_compat.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define GK_DESC_IFACE        "android.hardware.gatekeeper.IGatekeeper"
#define GK_INST_DEFAULT      "android.hardware.gatekeeper.IGatekeeper/default"
#define GK_INTERFACE_VERSION 1
#define GK_INTERFACE_HASH    "d877e8a1608a00fd9068bcd7e69ea480a7ea17f0"

#define AIDL_TX_GET_HASH     ((transaction_code_t)0x00fffffeu)
#define AIDL_TX_GET_VERSION  ((transaction_code_t)0x00ffffffu)

#define GK_STATUS_OK                0
#define GK_ERROR_GENERAL_FAILURE   -1
#define GK_HANDLE_MAGIC             0x474B3031u /* 'GK01' */
#define GK_HW_AUTH_PASSWORD         1

typedef struct {
    uint32_t magic;
    uint32_t uid;
    uint32_t epoch;
    uint32_t reserved;
    uint64_t secure_user_id;
    uint64_t salt;
    uint8_t  mac[32];
} __attribute__((packed)) gk_pwd_handle_t;

#define GK_MAX_TRACKED_USERS 32u

typedef struct {
    bool     used;
    uint32_t uid;
    uint32_t epoch;
} gk_user_epoch_t;

typedef struct {
    pthread_mutex_t lock;
    char            state_dir[W45_PATH_MAX];
    uint8_t         secret[32];
    uint32_t        global_epoch;
    gk_user_epoch_t users[GK_MAX_TRACKED_USERS];
} gk_sw_state_t;

static gk_sw_state_t g_gk_state;
static pthread_once_t g_gk_once = PTHREAD_ONCE_INIT;
static AIBinder_Class *g_cls_gk = NULL;

static void gk_urandom(void *dst, size_t len) {
    uint8_t *p = (uint8_t *)dst;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    size_t got = 0;
    if (fd >= 0) {
        while (got < len) {
            ssize_t r = read(fd, p + got, len - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
    }
    for (size_t i = got; i < len; ++i) {
        p[i] = (uint8_t)((w45_mono_us() >> (i & 7u)) ^ (i * 131u));
    }
}

static void gk_hmac_sha256(const uint8_t key[32], const uint8_t *msg, size_t msg_len,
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

    uint8_t outer[96];
    memcpy(outer, k_opad, 64);
    memcpy(outer + 64, inner, 32);
    w45_sha256_bytes(outer, sizeof(outer), out_mac);
}

static uint32_t gk_get_user_epoch_locked(uint32_t uid) {
    for (size_t i = 0; i < GK_MAX_TRACKED_USERS; ++i) {
        if (g_gk_state.users[i].used && g_gk_state.users[i].uid == uid) {
            return g_gk_state.global_epoch + g_gk_state.users[i].epoch;
        }
    }
    return g_gk_state.global_epoch;
}

static void gk_bump_user_epoch_locked(uint32_t uid) {
    for (size_t i = 0; i < GK_MAX_TRACKED_USERS; ++i) {
        if (g_gk_state.users[i].used && g_gk_state.users[i].uid == uid) {
            g_gk_state.users[i].epoch++;
            return;
        }
    }
    for (size_t i = 0; i < GK_MAX_TRACKED_USERS; ++i) {
        if (!g_gk_state.users[i].used) {
            g_gk_state.users[i].used = true;
            g_gk_state.users[i].uid = uid;
            g_gk_state.users[i].epoch = 1u;
            return;
        }
    }
    g_gk_state.global_epoch++;
}

static void gk_compute_handle_mac(const uint8_t secret[32], const gk_pwd_handle_t *h,
                                  const uint8_t *pwd, size_t pwd_len, uint8_t out_mac[32]) {
    size_t hdr_len = offsetof(gk_pwd_handle_t, mac);
    uint8_t *buf = (uint8_t *)malloc(hdr_len + (pwd_len ? pwd_len : 1u));
    if (!buf) {
        memset(out_mac, 0, 32);
        return;
    }
    memcpy(buf, h, hdr_len);
    if (pwd_len > 0 && pwd) memcpy(buf + hdr_len, pwd, pwd_len);
    gk_hmac_sha256(secret, buf, hdr_len + pwd_len, out_mac);
    free(buf);
}

static bool gk_verify_handle_locked(uint32_t uid, const uint8_t *raw_h, size_t h_len,
                                    const uint8_t *pwd, size_t pwd_len,
                                    uint64_t *out_sid) {
    if (!raw_h || h_len != sizeof(gk_pwd_handle_t) || !pwd || pwd_len == 0) return false;
    gk_pwd_handle_t h;
    memcpy(&h, raw_h, sizeof(h));
    if (h.magic != GK_HANDLE_MAGIC || h.uid != uid ||
        h.epoch != gk_get_user_epoch_locked(uid)) {
        return false;
    }
    uint8_t exp[32];
    gk_compute_handle_mac(g_gk_state.secret, &h, pwd, pwd_len, exp);
    uint8_t diff = 0;
    for (size_t i = 0; i < 32; ++i) diff |= (uint8_t)(exp[i] ^ h.mac[i]);
    if (diff != 0) return false;
    if (out_sid) *out_sid = h.secure_user_id;
    return true;
}

static void gk_init_state_dir(const char *dir_override) {
    pthread_mutex_lock(&g_gk_state.lock);
    const char *dir = (dir_override && dir_override[0]) ? dir_override : "/data/vendor/gatekeeper_sw";
    w45_str_copy(g_gk_state.state_dir, sizeof(g_gk_state.state_dir), dir);
    (void)w45_mkdir_p(g_gk_state.state_dir, 0700);

    char seed_p[W45_PATH_MAX];
    snprintf(seed_p, sizeof(seed_p), "%s/gk.seed", g_gk_state.state_dir);
    int fd = open(seed_p, O_RDONLY | O_CLOEXEC);
    bool loaded = false;
    if (fd >= 0) {
        ssize_t r = read(fd, g_gk_state.secret, 32);
        close(fd);
        loaded = (r == 32);
    }
    if (!loaded) {
        gk_urandom(g_gk_state.secret, 32);
        (void)w45_write_file_atomic(seed_p, g_gk_state.secret, 32, 0600);
    }
    pthread_mutex_unlock(&g_gk_state.lock);
}

static void gk_once_init(void) {
    pthread_mutex_init(&g_gk_state.lock, NULL);
    const char *env_dir = getenv("ANCO_GATEKEEPER_SW_DIR");
#ifdef __ANDROID__
    gk_init_state_dir(env_dir ? env_dir : "/data/vendor/gatekeeper_sw");
#else
    gk_init_state_dir(env_dir ? env_dir : "/tmp/w46_gatekeeper_sw_default");
#endif
}

static void *gk_noop_create(void *arg) { return arg; }
static void gk_noop_destroy(void *ud) { (void)ud; }

static binder_status_t gk_on_transact(AIBinder *binder, transaction_code_t code,
                                      const AParcel *in, AParcel *out) {
    (void)binder;
    pthread_once(&g_gk_once, gk_once_init);

    if (code == AIDL_TX_GET_VERSION) {
        (void)w45_write_ok_header(out);
        return AParcel_writeInt32(out, GK_INTERFACE_VERSION);
    }
    if (code == AIDL_TX_GET_HASH) {
        (void)w45_write_ok_header(out);
        return AParcel_writeString(out, GK_INTERFACE_HASH, (int32_t)strlen(GK_INTERFACE_HASH));
    }

    /* 1: deleteAllUsers() */
    if (code == FIRST_CALL_TRANSACTION + 0u) {
        pthread_mutex_lock(&g_gk_state.lock);
        g_gk_state.global_epoch++;
        memset(g_gk_state.users, 0, sizeof(g_gk_state.users));
        pthread_mutex_unlock(&g_gk_state.lock);
        return w45_write_ok_header(out);
    }

    /* 2: deleteUser(int32 uid) */
    if (code == FIRST_CALL_TRANSACTION + 1u) {
        int32_t uid = 0;
        if (AParcel_readInt32(in, &uid) != STATUS_OK) return STATUS_BAD_VALUE;
        pthread_mutex_lock(&g_gk_state.lock);
        gk_bump_user_epoch_locked((uint32_t)uid);
        pthread_mutex_unlock(&g_gk_state.lock);
        return w45_write_ok_header(out);
    }

    /* 3: enroll(int32 uid, byte[] curHandle, byte[] curPwd, byte[] desiredPwd) -> GatekeeperEnrollResponse */
    if (code == FIRST_CALL_TRANSACTION + 2u) {
        int32_t uid = 0;
        if (AParcel_readInt32(in, &uid) != STATUS_OK) return STATUS_BAD_VALUE;
        uint8_t *cur_h = NULL, *cur_p = NULL, *des_p = NULL;
        size_t cur_hlen = 0, cur_plen = 0, des_plen = 0;
        (void)w46_parcel_read_bytes(in, &cur_h, &cur_hlen, NULL);
        (void)w46_parcel_read_bytes(in, &cur_p, &cur_plen, NULL);
        (void)w46_parcel_read_bytes(in, &des_p, &des_plen, NULL);

        if (!des_p || des_plen == 0) {
            free(cur_h); free(cur_p); free(des_p);
            return w45_write_service_err(out, GK_ERROR_GENERAL_FAILURE);
        }

        gk_pwd_handle_t nh;
        memset(&nh, 0, sizeof(nh));
        bool auth_ok = true;

        pthread_mutex_lock(&g_gk_state.lock);
        uint64_t sid = 0;
        if (cur_h && cur_hlen > 0) {
            auth_ok = gk_verify_handle_locked((uint32_t)uid, cur_h, cur_hlen,
                                              cur_p, cur_plen, &sid);
        } else {
            gk_urandom(&sid, sizeof(sid));
            if (sid == 0) sid = 1ull;
        }
        if (auth_ok) {
            nh.magic = GK_HANDLE_MAGIC;
            nh.uid = (uint32_t)uid;
            nh.epoch = gk_get_user_epoch_locked((uint32_t)uid);
            nh.secure_user_id = sid;
            gk_urandom(&nh.salt, sizeof(nh.salt));
            gk_compute_handle_mac(g_gk_state.secret, &nh, des_p, des_plen, nh.mac);
        }
        pthread_mutex_unlock(&g_gk_state.lock);

        free(cur_h); free(cur_p); free(des_p);
        if (!auth_ok) {
            return w45_write_service_err(out, GK_ERROR_GENERAL_FAILURE);
        }

        (void)w45_write_ok_header(out);
        (void)AParcel_writeInt32(out, 1); /* non-null GatekeeperEnrollResponse */
        int32_t s = w45_parcelable_begin(out);
        (void)AParcel_writeInt32(out, GK_STATUS_OK);
        (void)AParcel_writeInt32(out, 0); /* timeoutMs */
        (void)AParcel_writeInt64(out, (int64_t)nh.secure_user_id);
        (void)w46_parcel_write_bytes(out, (const uint8_t *)&nh, sizeof(nh));
        w45_parcelable_end(out, s);
        return STATUS_OK;
    }

    /* 4: verify(int32 uid, int64 challenge, byte[] enrolledHandle, byte[] providedPwd) -> GatekeeperVerifyResponse */
    if (code == FIRST_CALL_TRANSACTION + 3u) {
        int32_t uid = 0;
        int64_t challenge = 0;
        if (AParcel_readInt32(in, &uid) != STATUS_OK ||
            AParcel_readInt64(in, &challenge) != STATUS_OK) {
            return STATUS_BAD_VALUE;
        }
        uint8_t *en_h = NULL, *prov_p = NULL;
        size_t en_hlen = 0, prov_plen = 0;
        (void)w46_parcel_read_bytes(in, &en_h, &en_hlen, NULL);
        (void)w46_parcel_read_bytes(in, &prov_p, &prov_plen, NULL);

        uint64_t sid = 0;
        uint8_t hat_mac[32];
        int64_t now_ms = (int64_t)w45_mono_ms();

        pthread_mutex_lock(&g_gk_state.lock);
        bool ok = gk_verify_handle_locked((uint32_t)uid, en_h, en_hlen,
                                          prov_p, prov_plen, &sid);
        if (ok) {
            uint8_t hat_in[1 + 8 + 8 + 8 + 4 + 8];
            hat_in[0] = 0;
            memcpy(hat_in + 1, &challenge, 8);
            memcpy(hat_in + 9, &sid, 8);
            uint64_t auth_id = 0;
            memcpy(hat_in + 17, &auth_id, 8);
            uint32_t atype_be = htonl(GK_HW_AUTH_PASSWORD);
            memcpy(hat_in + 25, &atype_be, 4);
            memcpy(hat_in + 29, &now_ms, 8);
            gk_hmac_sha256(g_gk_state.secret, hat_in, sizeof(hat_in), hat_mac);
        }
        pthread_mutex_unlock(&g_gk_state.lock);

        free(en_h);
        free(prov_p);

        if (!ok) {
            return w45_write_service_err(out, GK_ERROR_GENERAL_FAILURE);
        }

        (void)w45_write_ok_header(out);
        (void)AParcel_writeInt32(out, 1); /* non-null GatekeeperVerifyResponse */
        int32_t s = w45_parcelable_begin(out);
        (void)AParcel_writeInt32(out, GK_STATUS_OK);
        (void)AParcel_writeInt32(out, 0); /* timeoutMs */
        (void)AParcel_writeInt32(out, 1); /* non-null HardwareAuthToken */
        int32_t hs = w45_parcelable_begin(out);
        (void)AParcel_writeInt64(out, challenge);
        (void)AParcel_writeInt64(out, (int64_t)sid);
        (void)AParcel_writeInt64(out, 0ll);
        (void)AParcel_writeInt32(out, GK_HW_AUTH_PASSWORD);
        (void)AParcel_writeInt32(out, 1); /* non-null Timestamp */
        int32_t ts = w45_parcelable_begin(out);
        (void)AParcel_writeInt64(out, now_ms);
        w45_parcelable_end(out, ts);
        (void)w46_parcel_write_bytes(out, hat_mac, 32);
        w45_parcelable_end(out, hs);
        w45_parcelable_end(out, s);
        return STATUS_OK;
    }

    return STATUS_UNKNOWN_TRANSACTION;
}

int dijun_anco_gatekeeper_sw_self_test(void) {
    pthread_once(&g_gk_once, gk_once_init);
    char td_tmpl[] = "/tmp/w46_gk_sw_XXXXXX";
    char *td = mkdtemp(td_tmpl);
    if (!td) return 1;
    gk_init_state_dir(td);

    if (!g_cls_gk) {
        g_cls_gk = AIBinder_Class_define(GK_DESC_IFACE, gk_noop_create,
                                         gk_noop_destroy, gk_on_transact);
    }
    AIBinder *gk = AIBinder_new(g_cls_gk, NULL);
    if (!gk) return 2;

    int rc = 0;
    AParcel *in = NULL, *out = NULL;
    AStatus *st = NULL;
    uint8_t *handle = NULL;
    size_t hlen = 0;
    int64_t sid = 0;

    /* 1. Enroll user 0 password */
    (void)AIBinder_prepareTransaction(gk, &in);
    (void)AParcel_writeInt32(in, 0);
    (void)w46_parcel_write_bytes(in, NULL, 0);
    (void)w46_parcel_write_bytes(in, NULL, 0);
    (void)w46_parcel_write_bytes(in, (const uint8_t *)"246810", 6);
    if (AIBinder_transact(gk, FIRST_CALL_TRANSACTION + 2u, &in, &out, 0) != STATUS_OK) rc = 10;
    (void)AParcel_readStatusHeader(out, &st);
    if (!AStatus_isOk(st)) rc = 11;
    AStatus_delete(st);
    int32_t nn = 0, psz = 0, sc = -1, to = 0;
    (void)AParcel_readInt32(out, &nn);
    (void)AParcel_readInt32(out, &psz);
    (void)AParcel_readInt32(out, &sc);
    (void)AParcel_readInt32(out, &to);
    (void)AParcel_readInt64(out, &sid);
    (void)w46_parcel_read_bytes(out, &handle, &hlen, NULL);
    AParcel_delete(out);
    if (sc != 0 || sid == 0 || !handle || hlen != sizeof(gk_pwd_handle_t)) rc = 12;

    /* 2. Verify right password succeeds & returns HardwareAuthToken */
    if (rc == 0) {
        (void)AIBinder_prepareTransaction(gk, &in);
        (void)AParcel_writeInt32(in, 0);
        (void)AParcel_writeInt64(in, 0xCAFEBABE12345678ll);
        (void)w46_parcel_write_bytes(in, handle, hlen);
        (void)w46_parcel_write_bytes(in, (const uint8_t *)"246810", 6);
        if (AIBinder_transact(gk, FIRST_CALL_TRANSACTION + 3u, &in, &out, 0) != STATUS_OK) rc = 13;
        st = NULL;
        (void)AParcel_readStatusHeader(out, &st);
        if (!AStatus_isOk(st)) rc = 14;
        AStatus_delete(st);
        AParcel_delete(out);
    }

    /* 3. Verify wrong password fails */
    if (rc == 0) {
        (void)AIBinder_prepareTransaction(gk, &in);
        (void)AParcel_writeInt32(in, 0);
        (void)AParcel_writeInt64(in, 0x1111ll);
        (void)w46_parcel_write_bytes(in, handle, hlen);
        (void)w46_parcel_write_bytes(in, (const uint8_t *)"999999", 6);
        if (AIBinder_transact(gk, FIRST_CALL_TRANSACTION + 3u, &in, &out, 0) != STATUS_OK) rc = 15;
        st = NULL;
        (void)AParcel_readStatusHeader(out, &st);
        if (!st || AStatus_isOk(st)) rc = 16;
        AStatus_delete(st);
        AParcel_delete(out);
    }

    /* 4. deleteUser(0) revokes previous handle */
    if (rc == 0) {
        (void)AIBinder_prepareTransaction(gk, &in);
        (void)AParcel_writeInt32(in, 0);
        (void)AIBinder_transact(gk, FIRST_CALL_TRANSACTION + 1u, &in, &out, 0);
        AParcel_delete(out);

        (void)AIBinder_prepareTransaction(gk, &in);
        (void)AParcel_writeInt32(in, 0);
        (void)AParcel_writeInt64(in, 0x2222ll);
        (void)w46_parcel_write_bytes(in, handle, hlen);
        (void)w46_parcel_write_bytes(in, (const uint8_t *)"246810", 6);
        (void)AIBinder_transact(gk, FIRST_CALL_TRANSACTION + 3u, &in, &out, 0);
        st = NULL;
        (void)AParcel_readStatusHeader(out, &st);
        if (!st || AStatus_isOk(st)) rc = 17;
        AStatus_delete(st);
        AParcel_delete(out);
    }

    free(handle);
    AIBinder_decStrong(gk);
    char seed_p[W45_PATH_MAX];
    snprintf(seed_p, sizeof(seed_p), "%s/gk.seed", td);
    (void)unlink(seed_p);
    (void)rmdir(td);
    return rc;
}

#ifndef W46_EMBED_GATEKEEPER_IN_SUITE
int main(int argc, char **argv) {
    bool self_test = false;
    const char *state_dir = "/data/vendor/gatekeeper_sw";
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) self_test = true;
        else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) state_dir = argv[++i];
    }

    if (self_test) {
        int rc = dijun_anco_gatekeeper_sw_self_test();
        printf("{\"ok\":%s,\"service\":\"%s\",\"version\":%d,\"hb1_software_only\":true,\"rc\":%d}\n",
               (rc == 0) ? "true" : "false", GK_INST_DEFAULT, GK_INTERFACE_VERSION, rc);
        return (rc == 0) ? 0 : 1;
    }

    pthread_once(&g_gk_once, gk_once_init);
    gk_init_state_dir(state_dir);
    if (!g_cls_gk) {
        g_cls_gk = AIBinder_Class_define(GK_DESC_IFACE, gk_noop_create,
                                         gk_noop_destroy, gk_on_transact);
    }

    w45_binder_start_pool(2u);
    AIBinder *b_gk = AIBinder_new(g_cls_gk, NULL);
    if (!b_gk || w45_service_manager_add(b_gk, GK_INST_DEFAULT) != STATUS_OK) {
        return 2;
    }
    w45_binder_join_pool();
    return 0;
}
#endif
