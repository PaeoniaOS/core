/* SPDX-License-Identifier: Apache-2.0
 * dijun_log_sanitizer.c - Mandatory linear-time local privacy sanitizer.
 *
 * Covers 22 structured & unstructured PII categories:
 *   IMEI, IMSI, ICCID, SN, UDID, phone, email, Wi-Fi SSID, Wi-Fi BSSID,
 *   Wi-Fi PSK, password KV, MAC address, public IPv4, IPv6, precise GPS
 *   coordinates, Bearer/Basic/API/Geo/Cloud tokens, Cookie/Set-Cookie headers,
 *   multi-line PEM private key blocks, factory SNO, CTA license code,
 *   fingerprint UID, and camera module FuseID.
 *
 * Zero regex backtracking, zero network access, zero bypass switches.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_log_sanitizer.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const kCatKeys[SAN_CAT_COUNT] = {
    "imei",
    "imsi",
    "iccid",
    "sn",
    "udid",
    "phone",
    "email",
    "wifiSsid",
    "wifiBssid",
    "wifiPsk",
    "password",
    "mac",
    "publicIp",
    "ipv6",
    "gpsCoord",
    "token",
    "cookie",
    "privateKey",
    "sno",
    "cta",
    "fpUid",
    "camFuseId"
};

static const char *const kCatLabelsZh[SAN_CAT_COUNT] = {
    "IMEI",
    "IMSI",
    "ICCID",
    "设备序列号 SN",
    "设备标识 UDID",
    "手机号",
    "邮箱地址",
    "Wi-Fi 名称 SSID",
    "Wi-Fi BSSID",
    "Wi-Fi 密码 PSK",
    "密码键值",
    "MAC 地址",
    "公网 IPv4",
    "IPv6 地址",
    "精确经纬度",
    "认证令牌 Token",
    "Cookie 会话",
    "私钥块",
    "出厂号 SNO",
    "CTA 入网码",
    "指纹标识 UID",
    "相机模组 FuseID"
};

static const char *const kRedactedTag[SAN_CAT_COUNT] = {
    "[REDACTED:IMEI]",
    "[REDACTED:IMSI]",
    "[REDACTED:ICCID]",
    "[REDACTED:SN]",
    "[REDACTED:UDID]",
    "[REDACTED:PHONE]",
    "[REDACTED:EMAIL]",
    "[REDACTED:SSID]",
    "[REDACTED:BSSID]",
    "[REDACTED:WIFI_PSK]",
    "[REDACTED:PASSWORD]",
    "[REDACTED:MAC]",
    "[REDACTED:IPV4]",
    "[REDACTED:IPV6]",
    "[REDACTED:GEO]",
    "[REDACTED:TOKEN]",
    "[REDACTED:COOKIE]",
    "[REDACTED:PRIVATE_KEY]",
    "[REDACTED:SNO]",
    "[REDACTED:CTA]",
    "[REDACTED:FP_UID]",
    "[REDACTED:CAM_FUSE_ID]"
};

const char *dijun_san_cat_key(dijun_san_cat_t cat) {
    if ((unsigned)cat >= (unsigned)SAN_CAT_COUNT) return "unknown";
    return kCatKeys[cat];
}

const char *dijun_san_cat_label_zh(dijun_san_cat_t cat) {
    if ((unsigned)cat >= (unsigned)SAN_CAT_COUNT) return "未知";
    return kCatLabelsZh[cat];
}

void dijun_san_stats_init(dijun_san_stats_t *stats) {
    if (!stats) return;
    memset(stats, 0, sizeof(*stats));
}

void dijun_san_stream_init(dijun_san_stream_t *st, dijun_san_stats_t *stats,
                           const char *source_name) {
    if (!st) return;
    memset(st, 0, sizeof(*st));
    st->stats = stats;
    st->in_hdr_cat = -1;
    if (source_name && source_name[0]) {
        snprintf(st->cur_source, sizeof(st->cur_source), "%s", source_name);
    } else {
        snprintf(st->cur_source, sizeof(st->cur_source), "stream");
    }
}

/* Dynamic byte buffer with hard growth ceiling to prevent OOM */
typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} dyn_buf_t;

static int db_reserve(dyn_buf_t *b, size_t extra) {
    if (extra > (64U * 1024U * 1024U)) return -ENOMEM;
    size_t need = b->len + extra;
    if (need <= b->cap) return 0;
    size_t ncap = b->cap ? b->cap : 512U;
    while (ncap < need) {
        if (ncap > (32U * 1024U * 1024U)) return -ENOMEM;
        ncap *= 2U;
    }
    uint8_t *np = (uint8_t *)realloc(b->data, ncap);
    if (!np) return -ENOMEM;
    b->data = np;
    b->cap = ncap;
    return 0;
}

static int db_append(dyn_buf_t *b, const void *src, size_t n) {
    if (n == 0U) return 0;
    if (db_reserve(b, n) != 0) return -ENOMEM;
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return 0;
}

static int db_append_str(dyn_buf_t *b, const char *s) {
    return db_append(b, s, strlen(s));
}

static int db_append_byte(dyn_buf_t *b, uint8_t c) {
    if (db_reserve(b, 1U) != 0) return -ENOMEM;
    b->data[b->len++] = c;
    return 0;
}

static void db_free(dyn_buf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0U;
    b->cap = 0U;
}

static inline int is_ascii_digit(uint8_t c) { return c >= '0' && c <= '9'; }
static inline int is_ascii_hex(uint8_t c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
static inline int is_ascii_alpha(uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
static inline int is_ascii_alnum(uint8_t c) {
    return is_ascii_alpha(c) || is_ascii_digit(c);
}
static inline int is_ident_char(uint8_t c) {
    return is_ascii_alnum(c) || c == '_';
}
static inline uint8_t ascii_lower(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

static int match_ci(const uint8_t *buf, size_t len, size_t pos, const char *lit) {
    size_t llen = strlen(lit);
    if (pos + llen > len) return 0;
    for (size_t i = 0U; i < llen; ++i) {
        if (ascii_lower(buf[pos + i]) != ascii_lower((uint8_t)lit[i])) return 0;
    }
    return 1;
}

static int find_ci(const uint8_t *buf, size_t len, const char *lit, size_t *out_pos) {
    size_t llen = strlen(lit);
    if (llen == 0U || llen > len) return 0;
    for (size_t i = 0U; i + llen <= len; ++i) {
        if (match_ci(buf, len, i, lit)) {
            if (out_pos) *out_pos = i;
            return 1;
        }
    }
    return 0;
}

static int is_redacted_marker(const uint8_t *buf, size_t len, size_t pos, size_t *end_out) {
    static const char kPref[] = "[REDACTED:";
    const size_t plen = sizeof(kPref) - 1U;
    if (pos + plen + 2U > len) return 0;
    if (memcmp(buf + pos, kPref, plen) != 0) return 0;
    size_t j = pos + plen;
    while (j < len && j - pos < 32U) {
        uint8_t c = buf[j];
        if (c == ']') {
            if (end_out) *end_out = j + 1U;
            return 1;
        }
        if (!(is_ascii_alnum(c) || c == '_')) return 0;
        j++;
    }
    return 0;
}

static void record_hit(dijun_san_stats_t *stats, uint32_t *line_mask, dijun_san_cat_t cat) {
    if (stats) {
        stats->counts[cat]++;
        stats->total_redactions++;
    }
    if (line_mask && (unsigned)cat < 31U) {
        *line_mask |= (1U << (unsigned)cat);
    }
}

/* Luhn checksum for standalone 15-digit IMEI validation */
static int luhn_valid_15(const uint8_t *p) {
    int sum = 0;
    for (int i = 0; i < 15; ++i) {
        if (!is_ascii_digit(p[i])) return 0;
        int d = p[i] - '0';
        if ((i & 1) == 1) {
            d *= 2;
            if (d > 9) d -= 9;
        }
        sum += d;
    }
    return (sum % 10) == 0;
}

/* PEM header / footer detection: scan ALL occurrences of BEGIN/END on the line
 * so "-----BEGIN CERTIFICATE----- ... <PEM-PRIV-KEY-BEGIN>" is caught cleanly. */
static int line_has_pem_begin(const uint8_t *buf, size_t len, size_t *pos_out) {
    size_t off = 0U;
    while (off + 27U <= len) {
        size_t rel = 0U;
        if (!find_ci(buf + off, len - off, "-----BEGIN ", &rel)) return 0;
        size_t p = off + rel;
        size_t after = p + 11U;
        size_t rem = len - after;
        size_t search_len = (rem > 56U) ? 56U : rem;
        size_t q = 0U;
        if (find_ci(buf + after, search_len, "PRIVATE KEY-----", &q) && q <= 40U) {
            if (!find_ci(buf + after, q, "-----", NULL)) {
                if (pos_out) *pos_out = p;
                return 1;
            }
        }
        off = after;
    }
    return 0;
}

static int line_has_pem_end(const uint8_t *buf, size_t len, size_t *end_after_out) {
    size_t off = 0U;
    while (off + 25U <= len) {
        size_t rel = 0U;
        if (!find_ci(buf + off, len - off, "-----END ", &rel)) return 0;
        size_t p = off + rel;
        size_t after = p + 9U;
        size_t rem = len - after;
        size_t search_len = (rem > 56U) ? 56U : rem;
        size_t q = 0U;
        if (find_ci(buf + after, search_len, "PRIVATE KEY-----", &q) && q <= 40U) {
            if (!find_ci(buf + after, q, "-----", NULL)) {
                if (end_after_out) *end_after_out = after + q + 16U;
                return 1;
            }
        }
        off = after;
    }
    return 0;
}

/* Structured Key-Value rules ordered longest/most-specific first */
typedef struct {
    const char      *key;
    dijun_san_cat_t  cat;
    uint8_t          min_val_len;
    uint8_t          allow_spaces_unquoted;
    uint8_t          digits_or_hex_only;
    uint8_t          require_coord;
    uint8_t          exact_word_left; /* prevent insn=/dsn= matching sn= */
} kv_rule_t;

static const kv_rule_t kKvRules[] = {
    /* Tokens & auth headers */
    { "authorization",          SAN_CAT_TOKEN,      4, 1, 0, 0, 0 },
    { "proxy-authorization",    SAN_CAT_TOKEN,      4, 1, 0, 0, 0 },
    { "x-auth-token",           SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "x-access-token",         SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "x-api-key",              SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "refresh_token",          SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "access_token",           SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "session_token",          SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "oauth_token",            SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "auth_token",             SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "id_token",               SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "client_secret",          SAN_CAT_PASSWORD,   4, 0, 0, 0, 0 },
    { "secret_access_key",      SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "x-tencent-key",          SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "cloud_api_key",          SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "x-amap-key",             SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "x-baidu-ak",             SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "location_key",           SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "location_ak",            SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "tencent_key",            SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "tencentkey",             SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "tencent_sk",             SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "access_key",             SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "secret_key",             SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "api_secret",             SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "apisecret",              SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "app_secret",             SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "gaode_key",              SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "amap_key",               SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "amapkey",                SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "baidu_ak",               SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "baidu_sk",               SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "lbs_key",                SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "geo_key",                SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "map_key",                SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "api_key",                SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "apikey",                 SAN_CAT_TOKEN,      4, 0, 0, 0, 0 },
    { "token",                  SAN_CAT_TOKEN,      8, 0, 0, 0, 0 },

    /* Cookies */
    { "set-cookie",             SAN_CAT_COOKIE,     3, 1, 0, 0, 0 },
    { "cookie",                 SAN_CAT_COOKIE,     3, 1, 0, 0, 0 },

    /* Wi-Fi credentials & identifiers (BSSID before SSID!) */
    { "pre_shared_key",         SAN_CAT_WIFI_PSK,   1, 0, 0, 0, 0 },
    { "wifi_password",          SAN_CAT_WIFI_PSK,   1, 0, 0, 0, 0 },
    { "passphrase",             SAN_CAT_WIFI_PSK,   1, 0, 0, 0, 0 },
    { "wpa_psk",                SAN_CAT_WIFI_PSK,   1, 0, 0, 0, 0 },
    { "wep_key0",               SAN_CAT_WIFI_PSK,   1, 0, 0, 0, 0 },
    { "wep_key1",               SAN_CAT_WIFI_PSK,   1, 0, 0, 0, 0 },
    { "wep_key2",               SAN_CAT_WIFI_PSK,   1, 0, 0, 0, 0 },
    { "wep_key3",               SAN_CAT_WIFI_PSK,   1, 0, 0, 0, 0 },
    { "psk",                    SAN_CAT_WIFI_PSK,   3, 0, 0, 0, 0 },
    { "wifi_bssid",             SAN_CAT_WIFI_BSSID, 6, 0, 0, 0, 0 },
    { "ap_bssid",               SAN_CAT_WIFI_BSSID, 6, 0, 0, 0, 0 },
    { "bssid",                  SAN_CAT_WIFI_BSSID, 6, 0, 0, 0, 0 },
    { "wifi_ssid",              SAN_CAT_WIFI_SSID,  1, 0, 0, 0, 0 },
    { "ap_ssid",                SAN_CAT_WIFI_SSID,  1, 0, 0, 0, 0 },
    { "essid",                  SAN_CAT_WIFI_SSID,  1, 0, 0, 0, 0 },
    { "ssid",                   SAN_CAT_WIFI_SSID,  1, 0, 0, 0, 0 },

    /* Passwords */
    { "password",               SAN_CAT_PASSWORD,   1, 0, 0, 0, 0 },
    { "passwd",                 SAN_CAT_PASSWORD,   1, 0, 0, 0, 0 },
    { "secret",                 SAN_CAT_PASSWORD,   4, 0, 0, 0, 0 },
    { "pin_code",               SAN_CAT_PASSWORD,   3, 0, 0, 0, 0 },
    { "lock_pin",               SAN_CAT_PASSWORD,   3, 0, 0, 0, 0 },
    { "pwd",                    SAN_CAT_PASSWORD,   3, 0, 0, 0, 1 },

    /* Telephony & SIM IDs */
    { "imei1",                  SAN_CAT_IMEI,      12, 0, 1, 0, 0 },
    { "imei2",                  SAN_CAT_IMEI,      12, 0, 1, 0, 0 },
    { "imei0",                  SAN_CAT_IMEI,      12, 0, 1, 0, 0 },
    { "imei",                   SAN_CAT_IMEI,      12, 0, 1, 0, 0 },
    { "meid",                   SAN_CAT_IMEI,      12, 0, 1, 0, 0 },
    { "imsi1",                  SAN_CAT_IMSI,      12, 0, 1, 0, 0 },
    { "imsi2",                  SAN_CAT_IMSI,      12, 0, 1, 0, 0 },
    { "imsi0",                  SAN_CAT_IMSI,      12, 0, 1, 0, 0 },
    { "imsi",                   SAN_CAT_IMSI,      12, 0, 1, 0, 0 },
    { "iccid1",                 SAN_CAT_ICCID,     15, 0, 1, 0, 0 },
    { "iccid2",                 SAN_CAT_ICCID,     15, 0, 1, 0, 0 },
    { "iccid0",                 SAN_CAT_ICCID,     15, 0, 1, 0, 0 },
    { "iccid",                  SAN_CAT_ICCID,     15, 0, 1, 0, 0 },

    /* Hardware Serial & UDID */
    { "ro.boot.serialno",       SAN_CAT_SN,         4, 0, 0, 0, 1 },
    { "ro.serialno",            SAN_CAT_SN,         4, 0, 0, 0, 1 },
    { "ohos.boot.sn",           SAN_CAT_SN,         4, 0, 0, 0, 1 },
    { "const.product.serial",   SAN_CAT_SN,         4, 0, 0, 0, 1 },
    { "serialnumber",           SAN_CAT_SN,         4, 0, 0, 0, 0 },
    { "serial_number",          SAN_CAT_SN,         4, 0, 0, 0, 0 },
    { "serial_no",              SAN_CAT_SN,         4, 0, 0, 0, 0 },
    { "serialno",               SAN_CAT_SN,         4, 0, 0, 0, 0 },
    { "device_sn",              SAN_CAT_SN,         4, 0, 0, 0, 0 },
    { "hwid_sn",                SAN_CAT_SN,         4, 0, 0, 0, 0 },
    { "chip_sn",                SAN_CAT_SN,         4, 0, 0, 0, 0 },
    { "sn",                     SAN_CAT_SN,         6, 0, 0, 0, 1 },

    /* Factory SNO & CTA license code */
    { "ro.boot.sno",            SAN_CAT_SNO,        4, 0, 0, 0, 1 },
    { "ro.xiaomi.sno",          SAN_CAT_SNO,        4, 0, 0, 0, 1 },
    { "persist.sys.sno",        SAN_CAT_SNO,        4, 0, 0, 0, 1 },
    { "factory_sno",            SAN_CAT_SNO,        4, 0, 0, 0, 0 },
    { "device_sno",             SAN_CAT_SNO,        4, 0, 0, 0, 0 },
    { "mi_sno",                 SAN_CAT_SNO,        4, 0, 0, 0, 0 },
    { "sno",                    SAN_CAT_SNO,        6, 0, 0, 0, 1 },

    { "ro.boot.cta",            SAN_CAT_CTA,        4, 0, 0, 0, 1 },
    { "cta_license",            SAN_CAT_CTA,        4, 0, 0, 0, 0 },
    { "cta_number",             SAN_CAT_CTA,        4, 0, 0, 0, 0 },
    { "cta_code",               SAN_CAT_CTA,        4, 0, 0, 0, 0 },
    { "cta_id",                 SAN_CAT_CTA,        4, 0, 0, 0, 0 },
    { "cta_no",                 SAN_CAT_CTA,        4, 0, 0, 0, 0 },
    { "cta",                    SAN_CAT_CTA,        6, 0, 0, 0, 1 },

    /* Fingerprint UID & Camera module FuseID */
    { "fingerprint_uid",        SAN_CAT_FP_UID,     4, 0, 0, 0, 0 },
    { "finger_uid",             SAN_CAT_FP_UID,     4, 0, 0, 0, 0 },
    { "fp_template_id",         SAN_CAT_FP_UID,     4, 0, 0, 0, 0 },
    { "fp_enroll_id",           SAN_CAT_FP_UID,     4, 0, 0, 0, 0 },
    { "goodix_uid",             SAN_CAT_FP_UID,     4, 0, 0, 0, 0 },
    { "biometric_uid",          SAN_CAT_FP_UID,     4, 0, 0, 0, 0 },
    { "fp_uid",                 SAN_CAT_FP_UID,     4, 0, 0, 0, 0 },
    { "fpuid",                  SAN_CAT_FP_UID,     4, 0, 0, 0, 0 },
    { "fpid",                   SAN_CAT_FP_UID,     4, 0, 0, 0, 1 },

    { "sensor_fuse_id",         SAN_CAT_CAM_FUSE_ID, 4, 0, 0, 0, 0 },
    { "camera_fuse_id",         SAN_CAT_CAM_FUSE_ID, 4, 0, 0, 0, 0 },
    { "module_fuse_id",         SAN_CAT_CAM_FUSE_ID, 4, 0, 0, 0, 0 },
    { "camerafuseid",           SAN_CAT_CAM_FUSE_ID, 4, 0, 0, 0, 0 },
    { "modulefuseid",           SAN_CAT_CAM_FUSE_ID, 4, 0, 0, 0, 0 },
    { "sensorfuseid",           SAN_CAT_CAM_FUSE_ID, 4, 0, 0, 0, 0 },
    { "cam_fuse_id",            SAN_CAT_CAM_FUSE_ID, 4, 0, 0, 0, 0 },
    { "cam_fuseid",             SAN_CAT_CAM_FUSE_ID, 4, 0, 0, 0, 0 },
    { "camfuseid",              SAN_CAT_CAM_FUSE_ID, 4, 0, 0, 0, 0 },
    { "fuse_id",                SAN_CAT_CAM_FUSE_ID, 4, 0, 0, 0, 0 },
    { "fuseid",                 SAN_CAT_CAM_FUSE_ID, 4, 0, 0, 0, 0 },

    { "device_udid",            SAN_CAT_UDID,       8, 0, 0, 0, 0 },
    { "ohos_udid",              SAN_CAT_UDID,       8, 0, 0, 0, 0 },
    { "udid",                   SAN_CAT_UDID,       8, 0, 0, 0, 0 },
    { "android_id",             SAN_CAT_UDID,       8, 0, 0, 0, 0 },
    { "oaid",                   SAN_CAT_UDID,       8, 0, 0, 0, 0 },
    { "gaid",                   SAN_CAT_UDID,       8, 0, 0, 0, 0 },

    /* Phone keyed */
    { "phone_number",           SAN_CAT_PHONE,      7, 0, 0, 0, 0 },
    { "phonenumber",            SAN_CAT_PHONE,      7, 0, 0, 0, 0 },
    { "msisdn",                 SAN_CAT_PHONE,      7, 0, 0, 0, 0 },
    { "mobile",                 SAN_CAT_PHONE,      7, 0, 0, 0, 0 },
    { "phone",                  SAN_CAT_PHONE,      7, 0, 0, 0, 0 },
    { "tel",                    SAN_CAT_PHONE,      7, 0, 0, 0, 1 },

    /* GPS keyed */
    { "latitude",               SAN_CAT_GPS_COORD,  5, 0, 0, 1, 0 },
    { "longitude",              SAN_CAT_GPS_COORD,  5, 0, 0, 1, 0 },
    { "lat",                    SAN_CAT_GPS_COORD,  5, 0, 0, 1, 1 },
    { "lon",                    SAN_CAT_GPS_COORD,  5, 0, 0, 1, 1 },
    { "lng",                    SAN_CAT_GPS_COORD,  5, 0, 0, 1, 1 },
};

static int looks_like_decimal_coord(const uint8_t *v, size_t vlen, int max_abs) {
    if (vlen < 6U || vlen > 20U) return 0;
    size_t i = 0U;
    if (v[i] == '+' || v[i] == '-') i++;
    size_t int_start = i;
    int int_val = 0;
    while (i < vlen && is_ascii_digit(v[i])) {
        int_val = int_val * 10 + (v[i] - '0');
        if (int_val > max_abs) return 0;
        i++;
    }
    if (i == int_start || i - int_start > 3U) return 0;
    if (i >= vlen || v[i] != '.') return 0;
    i++;
    size_t frac_start = i;
    while (i < vlen && is_ascii_digit(v[i])) i++;
    if (i != vlen) return 0;
    /* Require >= 4 decimal digits (~11m precision) so temps/voltages are untouched */
    return (i - frac_start) >= 4U;
}

/* Strictly matches ONLY a single whole-value "[REDACTED:<UPPER_TAG>]" token.
 * Rejects bypass concatenations such as "[REDACTED:A][REDACTED:B]real" or "[REDACTED:A]; sid=real". */
static int is_strict_single_redacted_tag(const uint8_t *v, size_t vlen) {
    static const char kPref[] = "[REDACTED:";
    const size_t plen = sizeof(kPref) - 1U;
    if (vlen < plen + 2U || vlen > plen + 24U) return 0;
    if (memcmp(v, kPref, plen) != 0 || v[vlen - 1U] != ']') return 0;
    for (size_t k = plen; k + 1U < vlen; ++k) {
        uint8_t c = v[k];
        if (!((c >= 'A' && c <= 'Z') || is_ascii_digit(c) || c == '_')) {
            return 0;
        }
    }
    return 1;
}

static int value_is_placeholder(const uint8_t *v, size_t vlen) {
    if (vlen == 0U) return 1;
    if (is_strict_single_redacted_tag(v, vlen)) return 1;
    if ((vlen == 4U && match_ci(v, vlen, 0U, "null")) ||
        (vlen == 4U && match_ci(v, vlen, 0U, "none")) ||
        (vlen == 5U && match_ci(v, vlen, 0U, "false")) ||
        (vlen == 4U && match_ci(v, vlen, 0U, "true")) ||
        (vlen == 7U && match_ci(v, vlen, 0U, "unknown")) ||
        (vlen == 1U && (v[0] == '*' || v[0] == '-' || v[0] == '0'))) {
        return 1;
    }
    /* All stars / X placeholders */
    size_t mask_chars = 0U;
    for (size_t i = 0U; i < vlen; ++i) {
        if (v[i] == '*' || v[i] == 'x' || v[i] == 'X') mask_chars++;
    }
    if (vlen >= 3U && mask_chars == vlen) return 1;
    return 0;
}

static int header_value_already_redacted(const kv_rule_t *kr, const uint8_t *v, size_t vlen) {
    if (is_strict_single_redacted_tag(v, vlen)) return 1;
    if (kr->cat == SAN_CAT_TOKEN && kr->allow_spaces_unquoted) {
        static const char *const kSchemes[] = { "Bearer ", "Basic ", "Token ", "OAuth " };
        for (size_t s = 0U; s < sizeof(kSchemes) / sizeof(kSchemes[0]); ++s) {
            size_t sl = strlen(kSchemes[s]);
            if (vlen > sl && match_ci(v, vlen, 0U, kSchemes[s])) {
                size_t p = sl;
                while (p < vlen && (v[p] == ' ' || v[p] == '\t')) p++;
                if (is_strict_single_redacted_tag(v + p, vlen - p)) return 1;
            }
        }
    }
    return 0;
}

static int value_is_phone_like(const uint8_t *v, size_t vlen) {
    size_t digits = 0U;
    for (size_t i = 0U; i < vlen; ++i) {
        uint8_t c = v[i];
        if (is_ascii_digit(c)) digits++;
        else if (c == '+' || c == '-' || c == ' ') continue;
        else return 0;
    }
    return digits >= 7U && digits <= 15U;
}

static int is_ipv4_private_or_reserved(unsigned a, unsigned b) {
    if (a == 0U) return 1;                             /* 0.0.0.0/8 */
    if (a == 10U) return 1;                            /* RFC1918 */
    if (a == 100U && b >= 64U && b <= 127U) return 1;  /* CGNAT */
    if (a == 127U) return 1;                           /* Loopback */
    if (a == 169U && b == 254U) return 1;              /* Link-local */
    if (a == 172U && b >= 16U && b <= 31U) return 1;   /* RFC1918 */
    if (a == 192U && b == 168U) return 1;              /* RFC1918 */
    if (a == 198U && (b == 18U || b == 19U)) return 1; /* Benchmark */
    if (a >= 224U) return 1;                           /* Multicast/reserved */
    return 0;
}

static int find_ci_word(const uint8_t *buf, size_t len, const char *lit, size_t *out_pos) {
    size_t llen = strlen(lit);
    if (llen == 0U || llen > len) return 0;
    for (size_t i = 0U; i + llen <= len; ++i) {
        if (!match_ci(buf, len, i, lit)) continue;
        if (i > 0U && is_ascii_alpha(buf[i - 1U])) continue;
        if (i + llen < len && is_ascii_alpha(buf[i + llen])) continue;
        if (out_pos) *out_pos = i;
        return 1;
    }
    return 0;
}

/* Protect ROM/software version strings like "HarmonyOS 7.0.0.107" or "cmm-al00-207.0.0.115"
 * WITHOUT false-matching "from <IP>", "chrome <IP>", "ArkWeb <IP>", or "dark <IP>". */
static int preceded_by_version_ctx(const uint8_t *buf, size_t pos) {
    size_t back = (pos > 36U) ? (pos - 36U) : 0U;
    const uint8_t *ctx = buf + back;
    size_t clen = pos - back;
    static const char *const kVerWords[] = {
        "version", "ver=", "ver:", "rom_version", "rom=", "rom:",
        "harmonyos", "hyperos", "cmm-al00", "os4.", "firmware", "software"
    };
    for (size_t i = 0U; i < sizeof(kVerWords) / sizeof(kVerWords[0]); ++i) {
        size_t hp = 0U;
        size_t wlen = strlen(kVerWords[i]);
        int last_alnum = is_ascii_alnum((uint8_t)kVerWords[i][wlen - 1U]);
        int hit = last_alnum ? find_ci_word(ctx, clen, kVerWords[i], &hp)
                             : find_ci(ctx, clen, kVerWords[i], &hp);
        if (hit && !last_alnum && hp > 0U && is_ascii_alpha(ctx[hp - 1U])) {
            hit = 0;
        }
        if (hit) {
            /* Ensure no IP-hint word like ip=/addr=/src=/dst=/host=/from appears closer */
            const uint8_t *after = ctx + hp + wlen;
            size_t alen = clen - (hp + wlen);
            if (find_ci(after, alen, "ip=", NULL) ||
                find_ci(after, alen, "ip:", NULL) ||
                find_ci(after, alen, "addr", NULL) ||
                find_ci(after, alen, "src=", NULL) ||
                find_ci(after, alen, "dst=", NULL) ||
                find_ci(after, alen, "host=", NULL) ||
                find_ci_word(after, alen, "from", NULL) ||
                find_ci(after, alen, "http", NULL)) {
                return 0;
            }
            return 1;
        }
    }
    return 0;
}

static int is_code_file_tld(const uint8_t *tld, size_t tlen) {
    static const char *const kBad[] = {
        "so", "ko", "c", "h", "o", "a", "ts", "js", "py", "sh",
        "hap", "hsp", "apk", "cfg", "bin", "img", "txt", "log", "gz", "tar", "cil"
    };
    for (size_t i = 0U; i < sizeof(kBad) / sizeof(kBad[0]); ++i) {
        if (strlen(kBad[i]) == tlen && match_ci(tld, tlen, 0U, kBad[i])) return 1;
    }
    return 0;
}

/* Pass 2: structured header & key=value sanitization */
static int pass_kv_and_headers(const uint8_t *in, size_t len, int is_partial_chunk,
                               dyn_buf_t *out, dijun_san_stats_t *stats,
                               uint32_t *line_mask, int *out_cont_hdr_cat) {
    if (out_cont_hdr_cat) *out_cont_hdr_cat = -1;
    size_t i = 0U;
    while (i < len) {
        size_t red_end = 0U;
        if (is_redacted_marker(in, len, i, &red_end)) {
            if (db_append(out, in + i, red_end - i) != 0) return -ENOMEM;
            i = red_end;
            continue;
        }

        /* Standalone "Bearer <token>" or "Basic <b64>" */
        if ((i == 0U || !is_ident_char(in[i - 1U])) &&
            (match_ci(in, len, i, "Bearer ") || match_ci(in, len, i, "Basic "))) {
            size_t pref = match_ci(in, len, i, "Bearer ") ? 7U : 6U;
            size_t vstart = i + pref;
            while (vstart < len && (in[vstart] == ' ' || in[vstart] == '\0')) vstart++;
            size_t vend = vstart;
            while (vend < len) {
                uint8_t c = in[vend];
                if (is_ascii_alnum(c) || c == '.' || c == '-' || c == '_' ||
                    c == '~' || c == '+' || c == '/' || c == '=') {
                    vend++;
                } else {
                    break;
                }
            }
            size_t vlen = vend - vstart;
            if (vlen >= 6U && !value_is_placeholder(in + vstart, vlen)) {
                if (db_append(out, in + i, vstart - i) != 0) return -ENOMEM;
                if (db_append_str(out, kRedactedTag[SAN_CAT_TOKEN]) != 0) return -ENOMEM;
                record_hit(stats, line_mask, SAN_CAT_TOKEN);
                i = vend;
                continue;
            }
        }

        /* Check structured KV rules (allow '_', '.', '-' prefixes for dotted props
         * like androidboot.serialno=, persist.sys.wifi.ssid=, x-custom-token=) */
        int matched = 0;
        if (is_ascii_alpha(in[i]) &&
            (i == 0U || !is_ascii_alnum(in[i - 1U]))) {
            int preceded_by_us_or_dash = (i > 0U && (in[i - 1U] == '_' || in[i - 1U] == '-'));
            for (size_t r = 0U; r < sizeof(kKvRules) / sizeof(kKvRules[0]); ++r) {
                const kv_rule_t *kr = &kKvRules[r];
                if (preceded_by_us_or_dash && kr->exact_word_left) continue;
                size_t klen = strlen(kr->key);
                if (!match_ci(in, len, i, kr->key)) continue;
                size_t after_k = i + klen;
                if (after_k >= len) continue;

                /* Optional closing quote for JSON key: "password": "secret".
                 * Set json_quoted_key=1 ONLY when BOTH leading and trailing quotes match
                 * (prevents x="1"Set-Cookie: "s=1"; auth=LEAK from misclassifying as JSON). */
                size_t sep = after_k;
                int json_quoted_key = 0;
                if (i > 0U && (in[i - 1U] == '"' || in[i - 1U] == '\'') && in[sep] == in[i - 1U]) {
                    json_quoted_key = 1;
                    sep++;
                } else if (is_ident_char(in[sep]) || in[sep] == '-') {
                    continue;
                }
                while (sep < len && (in[sep] == ' ' || in[sep] == '\t')) sep++;
                if (sep >= len || (in[sep] != '=' && in[sep] != ':')) continue;
                /* Skip C++ scope "::" */
                if (in[sep] == ':' && sep + 1U < len && in[sep + 1U] == ':') continue;
                size_t vpos = sep + 1U;
                /* Skip spaces, tabs, and embedded NUL between separator and value (defeats api_key=\0SECRET) */
                while (vpos < len && (in[vpos] == ' ' || in[vpos] == '\t' || in[vpos] == '\0')) vpos++;
                int is_http_hdr_line = (kr->allow_spaces_unquoted && !json_quoted_key);
                if (vpos >= len) {
                    if (is_partial_chunk && is_http_hdr_line) {
                        if (db_append(out, in + i, vpos - i) != 0) return -ENOMEM;
                        if (db_append_str(out, kRedactedTag[kr->cat]) != 0) return -ENOMEM;
                        if (out_cont_hdr_cat) *out_cont_hdr_cat = (int)kr->cat;
                        record_hit(stats, line_mask, kr->cat);
                        i = len;
                        matched = 1;
                        break;
                    }
                    continue;
                }
                if (in[vpos] == '\r' || in[vpos] == '\n') continue;

                /* Raw HTTP headers (Cookie/Set-Cookie/Authorization/Proxy-Authorization, non-JSON)
                 * MUST redact the entire line through EOL regardless of quotes, ']', '}', or '\0'. */
                uint8_t quote = 0U;
                if (!is_http_hdr_line && (in[vpos] == '"' || in[vpos] == '\'')) {
                    quote = in[vpos];
                    vpos++;
                }
                size_t vend = vpos;
                if (is_http_hdr_line) {
                    while (vend < len && in[vend] != '\r' && in[vend] != '\n') {
                        vend++;
                    }
                    if (!is_partial_chunk || vend < len) {
                        while (vend > vpos && (in[vend - 1U] == ' ' || in[vend - 1U] == '\t')) {
                            vend--;
                        }
                    }
                } else if (quote) {
                    /* Strictly stop before CR/LF so single-line unclosed quotes never swallow '\n' */
                    while (vend < len && in[vend] != quote && in[vend] != '\r' && in[vend] != '\n') {
                        if (in[vend] == '\\' && vend + 1U < len &&
                            in[vend + 1U] != '\r' && in[vend + 1U] != '\n') {
                            vend += 2U;
                        } else {
                            vend++;
                        }
                    }
                } else if (kr->allow_spaces_unquoted) {
                    /* JSON-quoted header key with unquoted value: track balanced [...]
                     * so {"Cookie": a[0]; sid=REAL} and {"Cookie": [REDACTED:COOKIE]} never truncate at ']'. */
                    int bdepth = 0;
                    while (vend < len) {
                        uint8_t c = in[vend];
                        if (c == '[') {
                            bdepth++;
                            vend++;
                            continue;
                        }
                        if (c == ']' && bdepth > 0) {
                            bdepth--;
                            vend++;
                            continue;
                        }
                        if (c == '\r' || c == '\n' || c == '\0' ||
                            c == '}' || c == ']' || c == ',') {
                            break;
                        }
                        vend++;
                    }
                    while (vend > vpos && (in[vend - 1U] == ' ' || in[vend - 1U] == '\t')) {
                        vend--;
                    }
                } else {
                    /* Track balanced [...] so "[REDACTED:A][REDACTED:B]real" is scanned in full,
                     * while unmatched closing ']' still terminates bracketed wrappers like "[pwd=sec]". */
                    int bdepth = 0;
                    while (vend < len) {
                        uint8_t c = in[vend];
                        if (c == '[') {
                            bdepth++;
                            vend++;
                            continue;
                        }
                        if (c == ']' && bdepth > 0) {
                            bdepth--;
                            vend++;
                            continue;
                        }
                        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
                            c == ',' || c == ';' || c == '&' || c == '|' || c == ')' ||
                            c == ']' || c == '}' || c == '>' || c == '"' ||
                            c == '\'' || c == '\0') {
                            break;
                        }
                        vend++;
                    }
                }

                size_t vlen = vend - vpos;
                int partial_open_hdr = (is_partial_chunk && is_http_hdr_line && vend == len);
                if (partial_open_hdr) {
                    /* Chunk 1 ends while raw HTTP header is still open before CR/LF:
                     * NEVER drop continuation! If prefix is already a strict redacted tag,
                     * keep prefix verbatim AND arm continuation so Chunk 2 suppresses any trailing
                     * "; sid=REAL" (while a benign immediate "\n" in Chunk 2 stays 0-hit intact).
                     * Otherwise fall through to redact & arm continuation regardless of short vlen. */
                    if (header_value_already_redacted(kr, in + vpos, vlen)) {
                        if (db_append(out, in + i, vend - i) != 0) return -ENOMEM;
                        if (out_cont_hdr_cat) *out_cont_hdr_cat = (int)kr->cat;
                        i = vend;
                        matched = 1;
                        break;
                    }
                } else if (vlen < kr->min_val_len || value_is_placeholder(in + vpos, vlen) ||
                           header_value_already_redacted(kr, in + vpos, vlen)) {
                    if (is_http_hdr_line) {
                        /* Already scanned to EOL: emit verbatim and jump past vend to keep strict O(N) */
                        if (db_append(out, in + i, vend - i) != 0) return -ENOMEM;
                        i = vend;
                        matched = 1;
                        break;
                    }
                    continue;
                }

                /* Do not falsely redact Unix shell paths such as pwd=/data/local/tmp */
                if (kr->cat == SAN_CAT_PASSWORD && strcmp(kr->key, "pwd") == 0 &&
                    vlen >= 1U && in[vpos] == '/') {
                    continue;
                }

                if (kr->digits_or_hex_only) {
                    int ok = 1;
                    for (size_t k = 0U; k < vlen; ++k) {
                        if (!is_ascii_hex(in[vpos + k])) { ok = 0; break; }
                    }
                    if (!ok) continue;
                }
                if (kr->require_coord) {
                    int max_abs = (kr->key[1] == 'a') ? 90 : 180;
                    if (!looks_like_decimal_coord(in + vpos, vlen, max_abs)) continue;
                }
                if (kr->cat == SAN_CAT_PHONE && !value_is_phone_like(in + vpos, vlen)) {
                    continue;
                }
                if (kr->cat == SAN_CAT_SN || kr->cat == SAN_CAT_SNO || kr->cat == SAN_CAT_CTA) {
                    int has_digit = 0;
                    for (size_t k = 0U; k < vlen; ++k) {
                        if (is_ascii_digit(in[vpos + k])) { has_digit = 1; break; }
                    }
                    if (!has_digit) continue;
                }
                if (kr->cat == SAN_CAT_FP_UID || kr->cat == SAN_CAT_CAM_FUSE_ID) {
                    int has_hex = 0;
                    for (size_t k = 0U; k < vlen; ++k) {
                        if (is_ascii_hex(in[vpos + k])) { has_hex = 1; break; }
                    }
                    if (!has_hex) continue;
                }
                if (kr->cat == SAN_CAT_WIFI_BSSID) {
                    int hex_cnt = 0;
                    for (size_t k = 0U; k < vlen; ++k) {
                        if (is_ascii_hex(in[vpos + k])) hex_cnt++;
                    }
                    if (hex_cnt < 12) continue;
                }

                /* Keep key + separator + opening quote, replace value only */
                if (db_append(out, in + i, vpos - i) != 0) return -ENOMEM;
                if (db_append_str(out, kRedactedTag[kr->cat]) != 0) return -ENOMEM;
                if (quote && vend < len && in[vend] == quote) {
                    if (db_append_byte(out, quote) != 0) return -ENOMEM;
                    i = vend + 1U;
                } else {
                    if (is_partial_chunk && is_http_hdr_line &&
                        vend == len && out_cont_hdr_cat) {
                        *out_cont_hdr_cat = (int)kr->cat;
                    }
                    i = vend;
                }
                record_hit(stats, line_mask, kr->cat);
                matched = 1;
                break;
            }
        }
        if (matched) continue;

        if (db_append_byte(out, in[i]) != 0) return -ENOMEM;
        i++;
    }
    return 0;
}

static int try_match_mac(const uint8_t *in, size_t len, size_t pos, size_t *end_out) {
    if (pos + 17U > len) return 0;
    if (pos > 0U && (is_ascii_hex(in[pos - 1U]) || in[pos - 1U] == ':' || in[pos - 1U] == '-')) {
        return 0;
    }
    uint8_t sep = in[pos + 2U];
    if (sep != ':' && sep != '-') return 0;
    int all_zero = 1, all_ff = 1;
    for (size_t g = 0U; g < 6U; ++g) {
        size_t o = pos + g * 3U;
        if (!is_ascii_hex(in[o]) || !is_ascii_hex(in[o + 1U])) return 0;
        if (in[o] != '0' || in[o + 1U] != '0') all_zero = 0;
        if (ascii_lower(in[o]) != 'f' || ascii_lower(in[o + 1U]) != 'f') all_ff = 0;
        if (g < 5U && in[o + 2U] != sep) return 0;
    }
    if (pos + 17U < len && (is_ascii_hex(in[pos + 17U]) || in[pos + 17U] == sep)) {
        return 0;
    }
    /* Skip placeholder zero/broadcast MAC */
    if (all_zero || all_ff) return 0;
    *end_out = pos + 17U;
    return 1;
}

static int try_match_ipv6(const uint8_t *in, size_t len, size_t pos, size_t *end_out) {
    if (pos > 0U && (is_ascii_hex(in[pos - 1U]) || in[pos - 1U] == ':' || is_ascii_alpha(in[pos - 1U]))) {
        return 0;
    }
    /* Quick scan of IPv6 candidate chars (hex + ':' + optional '%iface') */
    size_t i = pos;
    int colons = 0;
    int double_colons = 0;
    int groups = 0;
    int cur_hex = 0;
    while (i < len && (i - pos) < 48U) {
        uint8_t c = in[i];
        if (is_ascii_hex(c)) {
            cur_hex++;
            if (cur_hex > 4) return 0;
            i++;
        } else if (c == ':') {
            if (cur_hex > 0) {
                groups++;
                cur_hex = 0;
            }
            colons++;
            if (i + 1U < len && in[i + 1U] == ':') {
                double_colons++;
                if (double_colons > 1) return 0;
                colons++;
                i += 2U;
            } else {
                i++;
            }
        } else {
            break;
        }
    }
    if (cur_hex > 0) groups++;
    size_t slen = i - pos;
    if (slen < 3U) return 0;
    /* Reject trailing single colon unless "::" */
    if (in[i - 1U] == ':' && !(slen >= 2U && in[i - 2U] == ':')) return 0;
    /* Reject if followed by alphanumeric/underscore or fractional ".digits" (e.g. 12:34:56.789),
     * but ALLOW trailing sentence period (e.g. "addr 2001:db8::1.") */
    if (i < len && (is_ascii_alnum(in[i]) || in[i] == '_')) return 0;
    if (i + 1U < len && in[i] == '.' && is_ascii_alnum(in[i + 1U])) return 0;

    /* Validate RFC 4291 group counts */
    if (double_colons == 0) {
        /* Must have exactly 8 groups (7 colons) so HH:MM:SS (3 groups) & MAC (6 groups) never match */
        if (groups != 8 || colons != 7) return 0;
    } else {
        /* Compressed form: must have <= 7 groups and >= 2 groups OR well-known prefix (fe80::, fc00::, fd00::, 2xxx::) */
        if (groups > 7) return 0;
        /* Ignore unspecified "::" and loopback "::1" */
        if ((slen == 2U && memcmp(in + pos, "::", 2U) == 0) ||
            (slen == 3U && memcmp(in + pos, "::1", 3U) == 0)) {
            return 0;
        }
        /* Reject C++ style "::foo" or "ab::cd" without real IPv6 structure */
        if (groups < 3) {
            /* Allow 2-group only when starting with fe80:: / fc..:: / fd..:: / 2...:: / ::ffff: */
            int valid_prefix = 0;
            if (slen >= 6U && match_ci(in, len, pos, "fe80::")) valid_prefix = 1;
            else if (slen >= 5U && (in[pos] == '2' || in[pos] == '3') &&
                     is_ascii_hex(in[pos + 1U]) && is_ascii_hex(in[pos + 2U]) &&
                     is_ascii_hex(in[pos + 3U]) && in[pos + 4U] == ':') valid_prefix = 1;
            else if (slen >= 5U && (match_ci(in, len, pos, "fd") || match_ci(in, len, pos, "fc")) &&
                     is_ascii_hex(in[pos + 2U]) && is_ascii_hex(in[pos + 3U]) &&
                     in[pos + 4U] == ':') valid_prefix = 1;
            if (!valid_prefix) return 0;
        }
        /* Also ensure leading single colon isn't allowed unless "::" */
        if (in[pos] == ':' && !(slen >= 2U && in[pos + 1U] == ':')) return 0;
    }
    /* Optional zone id %wlan0 */
    if (i < len && in[i] == '%') {
        size_t z = i + 1U;
        while (z < len && (is_ascii_alnum(in[z]) || in[z] == '_' || in[z] == '-')) z++;
        if (z > i + 1U) i = z;
    }
    *end_out = i;
    return 1;
}

static int try_match_public_ipv4(const uint8_t *in, size_t len, size_t pos, size_t *end_out) {
    if (!is_ascii_digit(in[pos])) return 0;
    if (pos > 0U && (is_ascii_alnum(in[pos - 1U]) || in[pos - 1U] == '.' || in[pos - 1U] == '_')) {
        return 0;
    }
    unsigned oct[4] = {0, 0, 0, 0};
    size_t i = pos;
    for (int g = 0; g < 4; ++g) {
        size_t gs = i;
        unsigned val = 0U;
        while (i < len && is_ascii_digit(in[i]) && (i - gs) < 4U) {
            val = val * 10U + (unsigned)(in[i] - '0');
            i++;
        }
        if (i == gs || (i - gs) > 3U || val > 255U) return 0;
        /* Reject leading zero like 01.02.03.04 */
        if ((i - gs) > 1U && in[gs] == '0') return 0;
        oct[g] = val;
        if (g < 3) {
            if (i >= len || in[i] != '.') return 0;
            i++;
        }
    }
    if (i < len && (is_ascii_alnum(in[i]) || in[i] == '_')) return 0;
    if (i + 1U < len && in[i] == '.' && is_ascii_alnum(in[i + 1U])) return 0;
    if (is_ipv4_private_or_reserved(oct[0], oct[1])) return 0;
    if (preceded_by_version_ctx(in, pos)) return 0;
    *end_out = i;
    return 1;
}

static int try_match_email(const uint8_t *in, size_t len, size_t pos, size_t *end_out) {
    uint8_t c0 = in[pos];
    if (!is_ascii_alnum(c0)) return 0;
    if (pos > 0U) {
        uint8_t prev = in[pos - 1U];
        if (is_ascii_alnum(prev) || prev == '.' || prev == '_' || prev == '%' || prev == '+' || prev == '-' || prev == '@') {
            return 0;
        }
    }
    size_t i = pos;
    while (i < len && (i - pos) < 64U) {
        uint8_t c = in[i];
        if (is_ascii_alnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-') i++;
        else break;
    }
    if (i == pos || i >= len || in[i] != '@') return 0;
    if (in[i - 1U] == '.') return 0;
    size_t dom_start = i + 1U;
    i = dom_start;
    int dots = 0;
    size_t last_dot = 0U;
    while (i < len && (i - dom_start) < 128U) {
        uint8_t c = in[i];
        if (is_ascii_alnum(c) || c == '-') {
            i++;
        } else if (c == '.') {
            if (i == dom_start || in[i - 1U] == '.') return 0;
            /* Do not consume a trailing sentence period not followed by domain label char */
            if (i + 1U >= len || !is_ascii_alnum(in[i + 1U])) break;
            dots++;
            last_dot = i;
            i++;
        } else {
            break;
        }
    }
    if (dots < 1 || last_dot + 2U >= i) return 0;
    size_t tlen = i - (last_dot + 1U);
    if (tlen < 2U || tlen > 12U) return 0;
    for (size_t k = last_dot + 1U; k < i; ++k) {
        if (!is_ascii_alpha(in[k])) return 0;
    }
    if (is_code_file_tld(in + last_dot + 1U, tlen)) return 0;
    if (i < len && (is_ascii_alnum(in[i]) || in[i] == '_')) return 0;
    *end_out = i;
    return 1;
}

static int try_match_gps_pair(const uint8_t *in, size_t len, size_t pos, size_t *end_out) {
    uint8_t c0 = in[pos];
    if (!(is_ascii_digit(c0) || c0 == '-' || c0 == '+')) return 0;
    if (pos > 0U && (is_ascii_alnum(in[pos - 1U]) || in[pos - 1U] == '.' || in[pos - 1U] == '_')) {
        return 0;
    }
    size_t i = pos;
    if (in[i] == '-' || in[i] == '+') i++;
    while (i < len && (is_ascii_digit(in[i]) || in[i] == '.')) i++;
    size_t lat_len = i - pos;
    if (!looks_like_decimal_coord(in + pos, lat_len, 90)) return 0;
    size_t sep = i;
    while (sep < len && in[sep] == ' ') sep++;
    if (sep >= len || in[sep] != ',') return 0;
    sep++;
    while (sep < len && in[sep] == ' ') sep++;
    size_t lon_start = sep;
    if (sep < len && (in[sep] == '-' || in[sep] == '+')) sep++;
    while (sep < len && (is_ascii_digit(in[sep]) || in[sep] == '.')) sep++;
    size_t lon_len = sep - lon_start;
    if (!looks_like_decimal_coord(in + lon_start, lon_len, 180)) return 0;
    if (sep < len && (is_ascii_alnum(in[sep]) || in[sep] == '.')) return 0;
    *end_out = sep;
    return 1;
}

static int is_b64url_char(uint8_t c) {
    return is_ascii_alnum(c) || c == '-' || c == '_';
}

/* Match standalone 3-segment JWT tokens (eyJ...eyJ...sig) even without Bearer/token= */
static int try_match_jwt(const uint8_t *in, size_t len, size_t pos, size_t *end_out) {
    if (pos + 32U > len) return 0;
    if (in[pos] != 'e' || in[pos + 1U] != 'y' || in[pos + 2U] != 'J') return 0;
    if (pos > 0U && is_b64url_char(in[pos - 1U])) return 0;
    size_t i = pos;
    while (i < len && is_b64url_char(in[i])) i++;
    if (i - pos < 10U || i >= len || in[i] != '.') return 0;
    i++;
    size_t p2 = i;
    if (p2 + 3U > len || in[p2] != 'e' || in[p2 + 1U] != 'y' || in[p2 + 2U] != 'J') return 0;
    while (i < len && is_b64url_char(in[i])) i++;
    if (i - p2 < 10U || i >= len || in[i] != '.') return 0;
    i++;
    size_t p3 = i;
    while (i < len && is_b64url_char(in[i])) i++;
    if (i - p3 < 8U) return 0;
    if (i < len && is_b64url_char(in[i])) return 0;
    *end_out = i;
    return 1;
}

static int try_match_cn_phone(const uint8_t *in, size_t len, size_t pos, size_t *end_out) {
    if (pos > 0U && (is_ascii_hex(in[pos - 1U]) || in[pos - 1U] == '.' || in[pos - 1U] == '_')) {
        return 0;
    }
    size_t i = pos;
    if (in[i] == '+' && i + 3U < len && in[i + 1U] == '8' && in[i + 2U] == '6') {
        i += 3U;
        if (i < len && (in[i] == '-' || in[i] == ' ')) i++;
    } else if (i + 13U <= len && in[i] == '8' && in[i + 1U] == '6' &&
               (in[i + 2U] == '-' || in[i + 2U] == ' ')) {
        i += 3U;
    }
    if (i + 11U > len) return 0;
    if (in[i] != '1' || in[i + 1U] < '3' || in[i + 1U] > '9' || !is_ascii_digit(in[i + 2U])) return 0;

    size_t end = 0U;
    /* Support both contiguous 11-digit (13812345678) and 3-4-4 grouped (138-1234-5678 / 138 1234 5678) */
    if (i + 13U <= len && (in[i + 3U] == '-' || in[i + 3U] == ' ') && in[i + 8U] == in[i + 3U]) {
        int ok = 1;
        for (size_t k = 4U; k < 8U; ++k) if (!is_ascii_digit(in[i + k])) ok = 0;
        for (size_t k = 9U; k < 13U; ++k) if (!is_ascii_digit(in[i + k])) ok = 0;
        if (ok) end = i + 13U;
    }
    if (end == 0U) {
        for (size_t k = 2U; k < 11U; ++k) {
            if (!is_ascii_digit(in[i + k])) return 0;
        }
        end = i + 11U;
    }
    if (end < len && (is_ascii_hex(in[end]) || in[end] == '.' || in[end] == '_')) return 0;
    /* Guard against 11-digit decimal counters following 0x or inside "-13..." negative error codes */
    if (pos > 0U && in[pos - 1U] == '-' && (pos >= 2U && is_ascii_digit(in[pos - 2U]))) return 0;
    *end_out = end;
    return 1;
}

static int try_match_digit_id(const uint8_t *in, size_t len, size_t pos,
                              size_t *end_out, dijun_san_cat_t *cat_out) {
    if (!is_ascii_digit(in[pos])) return 0;
    if (pos > 0U && (is_ascii_hex(in[pos - 1U]) || in[pos - 1U] == '_' || in[pos - 1U] == '.')) {
        return 0;
    }
    size_t i = pos;
    while (i < len && is_ascii_digit(in[i])) i++;
    size_t dlen = i - pos;

    /* Optional trailing hex check digit on 19-20 char ICCID */
    size_t hex_end = i;
    if (dlen >= 18U && dlen <= 20U && hex_end < len &&
        ((in[hex_end] >= 'A' && in[hex_end] <= 'F') || (in[hex_end] >= 'a' && in[hex_end] <= 'f'))) {
        hex_end++;
    }
    if (hex_end < len && (is_ascii_alnum(in[hex_end]) || in[hex_end] == '_')) return 0;

    /* ICCID: ITU E.118 starts with "89", 19-21 chars */
    if ((hex_end - pos) >= 19U && (hex_end - pos) <= 21U &&
        in[pos] == '8' && in[pos + 1U] == '9') {
        *end_out = hex_end;
        *cat_out = SAN_CAT_ICCID;
        return 1;
    }
    if (hex_end != i) return 0;

    if (dlen == 15U) {
        /* Exclude date/epoch prefixes (199x, 202x, 16xx, 17xx) */
        if ((in[pos] == '2' && in[pos + 1U] == '0' && (in[pos + 2U] == '1' || in[pos + 2U] == '2' || in[pos + 2U] == '3')) ||
            (in[pos] == '1' && in[pos + 1U] == '9' && in[pos + 2U] == '9')) {
            return 0;
        }
        /* Standalone IMSI (MCC 460 China / 310-311 US / 454 HK / 466 TW) */
        if ((memcmp(in + pos, "460", 3U) == 0) ||
            (memcmp(in + pos, "310", 3U) == 0) ||
            (memcmp(in + pos, "311", 3U) == 0) ||
            (memcmp(in + pos, "454", 3U) == 0) ||
            (memcmp(in + pos, "466", 3U) == 0)) {
            *end_out = i;
            *cat_out = SAN_CAT_IMSI;
            return 1;
        }
        /* Standalone IMEI: strict Luhn checksum & realistic TAC prefix (not 00/17/16) */
        if (!(in[pos] == '0' && in[pos + 1U] == '0') &&
            !(in[pos] == '1' && (in[pos + 1U] == '6' || in[pos + 1U] == '7')) &&
            luhn_valid_15(in + pos)) {
            *end_out = i;
            *cat_out = SAN_CAT_IMEI;
            return 1;
        }
    }
    return 0;
}

/* Match Xiaomi camera EEPROM dump hex FuseID suffix: EEPROM.backup_<10+ hex> */
static int try_match_eeprom_fuse_suffix(const uint8_t *in, size_t len, size_t pos,
                                        size_t *prefix_end_out, size_t *end_out) {
    static const char kLit[] = "EEPROM.backup_";
    const size_t llen = sizeof(kLit) - 1U;
    if (pos + llen + 10U > len) return 0;
    if (!match_ci(in, len, pos, kLit)) return 0;
    size_t i = pos + llen;
    while (i < len && is_ascii_hex(in[i])) i++;
    if (i - (pos + llen) < 10U) return 0;
    *prefix_end_out = pos + llen;
    *end_out = i;
    return 1;
}

/* Pass 3: unkeyed PII patterns */
static int pass_unkeyed(const uint8_t *in, size_t len, dyn_buf_t *out,
                        dijun_san_stats_t *stats, uint32_t *line_mask) {
    size_t i = 0U;
    while (i < len) {
        size_t end = 0U;
        size_t pfx_end = 0U;
        if (is_redacted_marker(in, len, i, &end)) {
            if (db_append(out, in + i, end - i) != 0) return -ENOMEM;
            i = end;
            continue;
        }
        if (try_match_eeprom_fuse_suffix(in, len, i, &pfx_end, &end)) {
            if (db_append(out, in + i, pfx_end - i) != 0) return -ENOMEM;
            if (db_append_str(out, kRedactedTag[SAN_CAT_CAM_FUSE_ID]) != 0) return -ENOMEM;
            record_hit(stats, line_mask, SAN_CAT_CAM_FUSE_ID);
            i = end;
            continue;
        }
        if (try_match_jwt(in, len, i, &end)) {
            if (db_append_str(out, kRedactedTag[SAN_CAT_TOKEN]) != 0) return -ENOMEM;
            record_hit(stats, line_mask, SAN_CAT_TOKEN);
            i = end;
            continue;
        }
        if (try_match_email(in, len, i, &end)) {
            if (db_append_str(out, kRedactedTag[SAN_CAT_EMAIL]) != 0) return -ENOMEM;
            record_hit(stats, line_mask, SAN_CAT_EMAIL);
            i = end;
            continue;
        }
        if (try_match_mac(in, len, i, &end)) {
            if (db_append_str(out, kRedactedTag[SAN_CAT_MAC]) != 0) return -ENOMEM;
            record_hit(stats, line_mask, SAN_CAT_MAC);
            i = end;
            continue;
        }
        if (try_match_ipv6(in, len, i, &end)) {
            if (db_append_str(out, kRedactedTag[SAN_CAT_IPV6]) != 0) return -ENOMEM;
            record_hit(stats, line_mask, SAN_CAT_IPV6);
            i = end;
            continue;
        }
        if (try_match_gps_pair(in, len, i, &end)) {
            if (db_append_str(out, kRedactedTag[SAN_CAT_GPS_COORD]) != 0) return -ENOMEM;
            record_hit(stats, line_mask, SAN_CAT_GPS_COORD);
            i = end;
            continue;
        }
        if (try_match_public_ipv4(in, len, i, &end)) {
            if (db_append_str(out, kRedactedTag[SAN_CAT_PUBLIC_IP]) != 0) return -ENOMEM;
            record_hit(stats, line_mask, SAN_CAT_PUBLIC_IP);
            i = end;
            continue;
        }
        dijun_san_cat_t dcat = SAN_CAT_IMEI;
        if (try_match_digit_id(in, len, i, &end, &dcat)) {
            if (db_append_str(out, kRedactedTag[dcat]) != 0) return -ENOMEM;
            record_hit(stats, line_mask, dcat);
            i = end;
            continue;
        }
        if (try_match_cn_phone(in, len, i, &end)) {
            if (db_append_str(out, kRedactedTag[SAN_CAT_PHONE]) != 0) return -ENOMEM;
            record_hit(stats, line_mask, SAN_CAT_PHONE);
            i = end;
            continue;
        }
        if (db_append_byte(out, in[i]) != 0) return -ENOMEM;
        i++;
    }
    return 0;
}

static void maybe_save_preview(dijun_san_stream_t *st, const uint8_t *san_line,
                               size_t san_len, uint32_t line_mask) {
    dijun_san_stats_t *stats = st->stats;
    if (!stats || line_mask == 0U || stats->preview_count >= DIJUN_SAN_MAX_PREVIEWS) {
        return;
    }
    /* Prefer diverse coverage across unseen categories once we already have 8 samples */
    int has_new_cat = 0;
    for (unsigned c = 0U; c < (unsigned)SAN_CAT_COUNT; ++c) {
        if ((line_mask & (1U << c)) && !stats->preview_cat_seen[c]) {
            has_new_cat = 1;
            break;
        }
    }
    if (stats->preview_count >= 8U && !has_new_cat) return;

    dijun_san_preview_t *pv = &stats->previews[stats->preview_count++];
    memset(pv, 0, sizeof(*pv));
    snprintf(pv->source, sizeof(pv->source), "%s", st->cur_source);

    size_t cpos = 0U;
    for (unsigned c = 0U; c < (unsigned)SAN_CAT_COUNT; ++c) {
        if (line_mask & (1U << c)) {
            stats->preview_cat_seen[c] = 1U;
            int w = snprintf(pv->categories + cpos, sizeof(pv->categories) - cpos,
                             "%s%s", cpos ? "," : "", kCatKeys[c]);
            if (w > 0 && cpos + (size_t)w < sizeof(pv->categories)) {
                cpos += (size_t)w;
            }
        }
    }

    /* Copy ONLY post-redaction printable characters (replace control/NUL with space) */
    size_t max_copy = sizeof(pv->sanitized_line) - 4U;
    size_t out_i = 0U;
    size_t k = 0U;
    for (; k < san_len && out_i < max_copy; ++k) {
        uint8_t ch = san_line[k];
        if (ch == '\r' || ch == '\n') break;
        if (ch < 0x20U || ch == 0x7FU) ch = ' ';
        pv->sanitized_line[out_i++] = (char)ch;
    }
    int truncated = (k < san_len && san_line[k] != '\r' && san_line[k] != '\n');
    if (truncated && out_i > 0U) {
        /* Trim ONLY an incomplete trailing multi-byte UTF-8 sequence when truncated */
        size_t back = out_i;
        while (back > 0U && ((uint8_t)pv->sanitized_line[back - 1U] & 0xC0U) == 0x80U) {
            back--;
        }
        if (back > 0U && ((uint8_t)pv->sanitized_line[back - 1U] & 0x80U) != 0U) {
            uint8_t lead = (uint8_t)pv->sanitized_line[back - 1U];
            size_t need = 1U;
            if ((lead & 0xE0U) == 0xC0U) need = 2U;
            else if ((lead & 0xF0U) == 0xE0U) need = 3U;
            else if ((lead & 0xF8U) == 0xF0U) need = 4U;
            if (out_i - (back - 1U) < need) {
                out_i = back - 1U;
            }
        }
        memcpy(pv->sanitized_line + out_i, "...", 3U);
        out_i += 3U;
    }
    pv->sanitized_line[out_i] = '\0';
}

/* Sanitize a single segment (line or NUL-free printable run) */
static int sanitize_segment(dijun_san_stream_t *st, const uint8_t *seg, size_t len,
                            int is_partial_chunk, dijun_san_emit_fn emit, void *emit_ctx) {
    uint32_t line_mask = 0U;
    if (len == 0U) return 0;

    /* Pass 0: continuation of an oversized (>16KiB) raw HTTP Cookie/Authorization header.
     * Consume straight through CR/LF (never break early on '}', ']', quotes, or '\0'). */
    if (st->in_hdr_cat >= 0) {
        size_t end_i = 0U;
        while (end_i < len && seg[end_i] != '\r' && seg[end_i] != '\n') {
            end_i++;
        }
        if (end_i < len) {
            st->in_hdr_cat = -1;
            return sanitize_segment(st, seg + end_i, len - end_i, is_partial_chunk, emit, emit_ctx);
        }
        if (!is_partial_chunk) st->in_hdr_cat = -1;
        return 0;
    }

    /* Pass 1: multi-line PEM private key state machine */
    if (st->in_private_key) {
        size_t end_after = 0U;
        if (line_has_pem_end(seg, len, &end_after)) {
            st->in_private_key = 0;
            /* Preserve trailing newline / post-footer text (sanitized) */
            if (end_after < len) {
                return sanitize_segment(st, seg + end_after, len - end_after, is_partial_chunk, emit, emit_ctx);
            }
            return 0;
        }
        /* Suppress interior private key material completely */
        return 0;
    }

    size_t pem_pos = 0U;
    if (line_has_pem_begin(seg, len, &pem_pos)) {
        dyn_buf_t out = {0};
        if (pem_pos > 0U) {
            dyn_buf_t pre1 = {0};
            if (pass_kv_and_headers(seg, pem_pos, 0, &pre1, st->stats, &line_mask, NULL) != 0 ||
                pass_unkeyed(pre1.data, pre1.len, &out, st->stats, &line_mask) != 0) {
                db_free(&pre1);
                db_free(&out);
                return -ENOMEM;
            }
            db_free(&pre1);
        }
        if (db_append_str(&out, kRedactedTag[SAN_CAT_PRIVATE_KEY]) != 0) {
            db_free(&out);
            return -ENOMEM;
        }
        record_hit(st->stats, &line_mask, SAN_CAT_PRIVATE_KEY);

        size_t end_after = 0U;
        if (line_has_pem_end(seg + pem_pos, len - pem_pos, &end_after)) {
            /* Single-line PEM key block */
            size_t tail_off = pem_pos + end_after;
            if (tail_off < len) {
                dyn_buf_t t1 = {0};
                if (pass_kv_and_headers(seg + tail_off, len - tail_off, 0, &t1, st->stats, &line_mask, NULL) != 0 ||
                    pass_unkeyed(t1.data, t1.len, &out, st->stats, &line_mask) != 0) {
                    db_free(&t1);
                    db_free(&out);
                    return -ENOMEM;
                }
                db_free(&t1);
            }
        } else {
            st->in_private_key = 1;
            if (len > 0U && seg[len - 1U] == '\n') {
                if (db_append_byte(&out, '\n') != 0) {
                    db_free(&out);
                    return -ENOMEM;
                }
            }
        }
        maybe_save_preview(st, out.data, out.len, line_mask);
        if (st->stats) st->stats->bytes_out += out.len;
        int rc = emit(out.data, out.len, emit_ctx);
        db_free(&out);
        return rc;
    }

    /* Binary-safe direct scan across embedded NUL bytes (no premature split that would
     * break api_key=\0SECRET or Set-Cookie: a\0sid=SECRET; non-header values still stop at '\0'). */
    dyn_buf_t mid = {0};
    dyn_buf_t fin = {0};
    int cont_hdr = -1;
    if (pass_kv_and_headers(seg, len, is_partial_chunk, &mid, st->stats, &line_mask, &cont_hdr) != 0 ||
        pass_unkeyed(mid.data, mid.len, &fin, st->stats, &line_mask) != 0) {
        db_free(&mid);
        db_free(&fin);
        return -ENOMEM;
    }
    db_free(&mid);
    if (is_partial_chunk && cont_hdr >= 0) {
        st->in_hdr_cat = cont_hdr;
    }

    maybe_save_preview(st, fin.data, fin.len, line_mask);
    if (st->stats) st->stats->bytes_out += fin.len;
    int rc = emit(fin.data, fin.len, emit_ctx);
    db_free(&fin);
    return rc;
}

static int split_near_sensitive_prefix(const uint8_t *buf, size_t cut) {
    size_t p = cut;
    while (p > 0U && (buf[p - 1U] == ' ' || buf[p - 1U] == '\t' || buf[p - 1U] == '\0')) {
        p--;
    }
    if (p > 0U && (buf[p - 1U] == '=' || buf[p - 1U] == ':')) return 1;
    size_t back = (cut > 48U) ? (cut - 48U) : 0U;
    const uint8_t *w = buf + back;
    size_t wlen = cut - back;
    if (find_ci(w, wlen, "bearer", NULL) ||
        find_ci(w, wlen, "basic", NULL) ||
        find_ci(w, wlen, "authorization", NULL) ||
        find_ci(w, wlen, "cookie", NULL) ||
        find_ci(w, wlen, "-----begin", NULL) ||
        find_ci(w, wlen, "-----end", NULL)) {
        return 1;
    }
    return 0;
}

static size_t choose_safe_split(const uint8_t *buf, size_t len) {
    if (len <= DIJUN_SAN_OVERLAP_BYTES) return len;
    size_t lo = len - DIJUN_SAN_OVERLAP_BYTES;
    size_t hi = (len > 128U) ? (len - 128U) : lo;

    /* Pass A: prefer hard structural boundaries ('}', ']', '>', ')', '\0')
     * ONLY when NOT right after a sensitive header/keyword prefix. */
    for (size_t i = hi; i > lo; --i) {
        uint8_t c = buf[i];
        if (c == '}' || c == ']' || c == '>' || c == ')' || c == '\0') {
            size_t cand = i + 1U;
            if (!split_near_sensitive_prefix(buf, cand)) {
                return cand;
            }
        }
    }
    /* Pass B: whitespace/comma/semicolon/ampersand NOT right after Bearer/Auth/Cookie/PEM/=/:/ */
    for (size_t i = hi; i > lo; --i) {
        uint8_t c = buf[i];
        if (c == ' ' || c == '\t' || c == ',' || c == ';' || c == '&') {
            size_t cand = i + 1U;
            if (!split_near_sensitive_prefix(buf, cand)) {
                return cand;
            }
        }
    }
    /* Pass C: unspaced blob — back up before any '=' / ':' / '@' / digit-run near lo */
    size_t cut = lo;
    if (cut > 0U) {
        while (cut > 64U && (len - cut) < (DIJUN_SAN_OVERLAP_BYTES + 128U)) {
            uint8_t prev = buf[cut - 1U];
            uint8_t cur  = buf[cut];
            if (is_ascii_alnum(prev) && is_ascii_alnum(cur)) {
                cut--;
            } else if (prev == '=' || prev == ':' || prev == '@' || prev == '.' ||
                       prev == '-' || prev == '_' || prev == '+' || prev == '/') {
                cut--;
            } else {
                break;
            }
        }
    }
    return cut;
}

int dijun_san_stream_feed(dijun_san_stream_t *st, const uint8_t *data, size_t len,
                          dijun_san_emit_fn emit, void *emit_ctx) {
    if (!st || !emit || (!data && len > 0U)) return -EINVAL;
    if (st->stats) st->stats->bytes_in += len;

    size_t pos = 0U;
    while (pos < len) {
        const uint8_t *nl = (const uint8_t *)memchr(data + pos, '\n', len - pos);
        if (nl) {
            size_t piece = (size_t)(nl - (data + pos)) + 1U;
            if (st->pending_len == 0U && piece <= DIJUN_SAN_LINE_FLUSH_CAP) {
                int rc = sanitize_segment(st, data + pos, piece, 0, emit, emit_ctx);
                if (rc != 0) return rc;
                pos += piece;
                continue;
            }
            size_t avail = sizeof(st->pending) - st->pending_len;
            size_t take = (piece < avail) ? piece : avail;
            memcpy(st->pending + st->pending_len, data + pos, take);
            st->pending_len += take;
            pos += take;

            if (take == piece) {
                int rc = sanitize_segment(st, st->pending, st->pending_len, 0, emit, emit_ctx);
                st->pending_len = 0U;
                if (rc != 0) return rc;
            } else {
                size_t cut = choose_safe_split(st->pending, st->pending_len);
                int rc = sanitize_segment(st, st->pending, cut, 1, emit, emit_ctx);
                if (rc != 0) return rc;
                size_t rem = st->pending_len - cut;
                memmove(st->pending, st->pending + cut, rem);
                st->pending_len = rem;
            }
        } else {
            size_t rem_in = len - pos;
            size_t avail = sizeof(st->pending) - st->pending_len;
            size_t take = (rem_in < avail) ? rem_in : avail;
            memcpy(st->pending + st->pending_len, data + pos, take);
            st->pending_len += take;
            pos += take;

            if (st->pending_len >= DIJUN_SAN_LINE_FLUSH_CAP) {
                size_t cut = choose_safe_split(st->pending, st->pending_len);
                int rc = sanitize_segment(st, st->pending, cut, 1, emit, emit_ctx);
                if (rc != 0) return rc;
                size_t rem = st->pending_len - cut;
                memmove(st->pending, st->pending + cut, rem);
                st->pending_len = rem;
            }
        }
    }
    return 0;
}

int dijun_san_stream_finish(dijun_san_stream_t *st,
                            dijun_san_emit_fn emit, void *emit_ctx) {
    if (!st || !emit) return -EINVAL;
    int rc = 0;
    if (st->pending_len > 0U) {
        rc = sanitize_segment(st, st->pending, st->pending_len, 0, emit, emit_ctx);
        st->pending_len = 0U;
    }
    st->in_private_key = 0;
    st->in_hdr_cat = -1;
    return rc;
}

typedef struct {
    uint8_t *out;
    size_t   cap;
    size_t   len;
} mem_emit_ctx_t;

static int mem_emit_cb(const uint8_t *data, size_t len, void *ctx) {
    mem_emit_ctx_t *mc = (mem_emit_ctx_t *)ctx;
    if (mc->len + len > mc->cap) return -ENOSPC;
    memcpy(mc->out + mc->len, data, len);
    mc->len += len;
    return 0;
}

int dijun_san_buffer(const char *source_name, const uint8_t *in, size_t in_len,
                     uint8_t *out, size_t out_cap, size_t *out_len,
                     dijun_san_stats_t *stats) {
    if (!out || out_cap == 0U || (!in && in_len > 0U)) return -EINVAL;
    dijun_san_stream_t st;
    dijun_san_stream_init(&st, stats, source_name);
    mem_emit_ctx_t mc = { out, out_cap - 1U, 0U };
    int rc = dijun_san_stream_feed(&st, in, in_len, mem_emit_cb, &mc);
    if (rc == 0) rc = dijun_san_stream_finish(&st, mem_emit_cb, &mc);
    out[mc.len] = '\0';
    if (out_len) *out_len = mc.len;
    return rc;
}

size_t dijun_json_escape(const char *src, char *out, size_t out_cap) {
    if (!out || out_cap == 0U) return 0U;
    if (!src) {
        out[0] = '\0';
        return 0U;
    }
    size_t oi = 0U;
    for (size_t i = 0U; src[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)src[i];
        const char *esc = NULL;
        char ubuf[8];
        if (c == '"') esc = "\\\"";
        else if (c == '\\') esc = "\\\\";
        else if (c == '\b') esc = "\\b";
        else if (c == '\f') esc = "\\f";
        else if (c == '\n') esc = "\\n";
        else if (c == '\r') esc = "\\r";
        else if (c == '\t') esc = "\\t";
        else if (c < 0x20U) {
            snprintf(ubuf, sizeof(ubuf), "\\u%04x", (unsigned)c);
            esc = ubuf;
        }
        if (esc) {
            size_t el = strlen(esc);
            if (oi + el >= out_cap) break;
            memcpy(out + oi, esc, el);
            oi += el;
        } else {
            if (oi + 1U >= out_cap) break;
            out[oi++] = (char)c;
        }
    }
    out[oi] = '\0';
    return oi;
}

int dijun_san_counts_to_json(const dijun_san_stats_t *stats, char *out, size_t cap) {
    if (!stats || !out || cap < 32U) return -EINVAL;
    size_t pos = 0U;
    out[pos++] = '{';
    for (unsigned c = 0U; c < (unsigned)SAN_CAT_COUNT; ++c) {
        int w = snprintf(out + pos, cap - pos, "%s\"%s\":%llu",
                         c ? "," : "", kCatKeys[c],
                         (unsigned long long)stats->counts[c]);
        if (w < 0 || pos + (size_t)w >= cap - 1U) return -ENOSPC;
        pos += (size_t)w;
    }
    out[pos++] = '}';
    out[pos] = '\0';
    return 0;
}

int dijun_san_format_preview_txt(const dijun_san_stats_t *stats, char *out, size_t cap) {
    if (!stats || !out || cap < 128U) return -EINVAL;
    size_t pos = 0U;
    int w = snprintf(
        out + pos, cap - pos,
        "# 设备增强服务 本地脱敏预览摘要 (100%% 纯本地强制脱敏，绝不含原始明文隐私)\n"
        "# 总脱敏命中条数: %llu\n"
        "# 说明: 以下样例均为脱敏处理后的安全文本片段，同时标注命中的规则类别。\n\n",
        (unsigned long long)stats->total_redactions);
    if (w < 0 || pos + (size_t)w >= cap) return -ENOSPC;
    pos += (size_t)w;

    if (stats->preview_count == 0U) {
        w = snprintf(out + pos, cap - pos,
                     "(本次采集日志未检出需脱敏的敏感条目，全部排除目录均已跳过)\n");
        if (w < 0 || pos + (size_t)w >= cap) return -ENOSPC;
        return 0;
    }

    for (uint32_t i = 0U; i < stats->preview_count; ++i) {
        const dijun_san_preview_t *pv = &stats->previews[i];
        w = snprintf(out + pos, cap - pos,
                     "[%02u] 文件=%s | 命中规则=[%s]\n     脱敏后: %s\n",
                     (unsigned)(i + 1U), pv->source, pv->categories, pv->sanitized_line);
        if (w < 0 || pos + (size_t)w >= cap) {
            /* Graceful truncation inside caller cap */
            out[cap - 1U] = '\0';
            break;
        }
        pos += (size_t)w;
    }
    return 0;
}
