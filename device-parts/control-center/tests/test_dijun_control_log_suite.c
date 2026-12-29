/* SPDX-License-Identifier: Apache-2.0
 * test_dijun_control_log_suite.c - Comprehensive 3-Mode Host Test Suite
 * (Normal -O2 / ASan+UBSan+LSan / TSan) for:
 *   1. Mandatory 18-category offline privacy sanitizer (boundary/chunk/NUL/preview)
 *   2. 3-tier read-only log collector (minimal / record + 10min cap / full + estimate)
 *   3. Security boundaries (symlink escape, traversal, forbidden dirs, corrupt .gz, ENOSPC)
 *   4. SO_PEERCRED + /proc/<pid> anti-spoof & anti-PID-reuse verification
 *   5. control_bridge.c Fail-Closed IPC (zero fork/execv, zero direct writes, no fake-0)
 *   6. Multi-threaded concurrent client stress test (fd_delta=0, race=0, zero 4Hz polling)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "control_bridge.h"
#include "dijun_log_agent_server.h"
#include "dijun_log_collector.h"
#include "dijun_log_ipc.h"
#include "dijun_log_sanitizer.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void) {
    DIR *dp = opendir("/proc/self/fd");
    if (!dp) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(dp);
    return cnt;
}

static int mkdir_p_test(const char *path) {
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0U || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1U);
    for (size_t i = 1U; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int write_file_str(const char *path, const char *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static int append_file_str(const char *path, const char *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static int write_gz_file(const char *path, const char *text, size_t len) {
    gzFile gf = gzopen(path, "wb6");
    if (!gf) return -1;
    int w = gzwrite(gf, text, (unsigned)len);
    int crc = gzclose(gf);
    return (w == (int)len && crc == Z_OK) ? 0 : -1;
}

/* Decompress a .tar.gz into a single heap buffer for exact content inspection */
static uint8_t *inflate_targz_all(const char *path, size_t *out_len) {
    *out_len = 0U;
    gzFile gf = gzopen(path, "rb");
    if (!gf) return NULL;
    size_t cap = 65536U, used = 0U;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) { gzclose(gf); return NULL; }
    for (;;) {
        if (used + 16384U > cap) {
            cap *= 2U;
            uint8_t *nb = (uint8_t *)realloc(buf, cap);
            if (!nb) { free(buf); gzclose(gf); return NULL; }
            buf = nb;
        }
        int r = gzread(gf, buf + used, 16384U);
        if (r > 0) used += (size_t)r;
        else if (r == 0) break;
        else { free(buf); gzclose(gf); return NULL; }
    }
    gzclose(gf);
    *out_len = used;
    return buf;
}

static int tar_has_entry(const uint8_t *tar, size_t tlen, const char *want_name,
                         const uint8_t **data_out, size_t *size_out) {
    size_t off = 0U;
    while (off + 512U <= tlen) {
        const uint8_t *hdr = tar + off;
        int all_zero = 1;
        for (size_t i = 0U; i < 512U; ++i) {
            if (hdr[i] != 0U) { all_zero = 0; break; }
        }
        if (all_zero) break;
        char full[260];
        if (hdr[345] != '\0') {
            snprintf(full, sizeof(full), "%.155s/%.100s", (const char *)(hdr + 345), (const char *)hdr);
        } else {
            snprintf(full, sizeof(full), "%.100s", (const char *)hdr);
        }
        unsigned long long sz = strtoull((const char *)(hdr + 124), NULL, 8);
        size_t data_off = off + 512U;
        if (data_off + sz > tlen) break;
        if (strcmp(full, want_name) == 0) {
            if (data_out) *data_out = tar + data_off;
            if (size_out) *size_out = (size_t)sz;
            return 1;
        }
        size_t padded = (size_t)((sz + 511ULL) & ~511ULL);
        off = data_off + padded;
    }
    return 0;
}

static uint32_t tar_count_entries(const uint8_t *tar, size_t tlen) {
    uint32_t cnt = 0U;
    size_t off = 0U;
    while (off + 512U <= tlen) {
        const uint8_t *hdr = tar + off;
        int all_zero = 1;
        for (size_t i = 0U; i < 512U; ++i) {
            if (hdr[i] != 0U) { all_zero = 0; break; }
        }
        if (all_zero) break;
        unsigned long long sz = strtoull((const char *)(hdr + 124), NULL, 8);
        size_t data_off = off + 512U;
        if (data_off + sz > tlen) break;
        cnt++;
        size_t padded = (size_t)((sz + 511ULL) & ~511ULL);
        off = data_off + padded;
    }
    return cnt;
}

static int buf_contains_bytes(const uint8_t *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0U || nlen > hlen) return 0;
    for (size_t i = 0U; i + nlen <= hlen; ++i) {
        if (memcmp(hay + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

/* ==================== SUITE A: Mandatory Privacy Sanitizer ==================== */
typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
} test_sink_t;

static int test_emit(const uint8_t *d, size_t l, void *ctx) {
    test_sink_t *s = (test_sink_t *)ctx;
    if (s->len + l + 1U > s->cap) {
        size_t ncap = (s->cap ? s->cap * 2U : 4096U);
        while (ncap < s->len + l + 1U) ncap *= 2U;
        uint8_t *nb = (uint8_t *)realloc(s->buf, ncap);
        if (!nb) return -ENOMEM;
        s->buf = nb;
        s->cap = ncap;
    }
    memcpy(s->buf + s->len, d, l);
    s->len += l;
    s->buf[s->len] = '\0';
    return 0;
}

static void test_suite_a_sanitizer(void) {
    /* A1: All 18 PII categories positive cases */
    const char *sample =
        "2026-12-05 15:22:06.123 1234 5678 I/Radio: imei1=861234567890123 raw_imei=865432109876548 bare=865432109876549\n"
        "2026-12-05 15:22:06.124 I/SIM: imsi=460001234567890 standalone=460009876543210\n"
        "2026-12-05 15:22:06.125 I/SIM: iccid=89860012345678901234 raw=8986019876543210987F\n"
        "2026-12-05 15:22:06.126 I/Sys: ro.boot.serialno=DIJUN25042SN9988 sn=25042PN24C778899\n"
        "2026-12-05 15:22:06.127 I/ID: udid=A1B2C3D4E5F60718293A4B5C6D7E8F9011223344556677889900AABBCCDDEEFF oaid=99887766-5544-3322-1100-AABBCCDDEEFF\n"
        "2026-12-05 15:22:06.128 I/Call: phone=+86-13812345678 dial 13900112233 +86 18699887766\n"
        "2026-12-05 15:22:06.129 I/Mail: user=alice.tester+hmos@example.org contact bob@corp.net\n"
        "2026-12-05 15:22:06.130 I/Wifi: ssid=\"MyHome_6G_Secret\" wifi_ssid=CafeGuest bssid=aa:bb:cc:dd:ee:11\n"
        "2026-12-05 15:22:06.131 I/Wifi: psk=\"SuperWifiPass2026!\" wpa_psk=my_wpa_secret_key\n"
        "2026-12-05 15:22:06.132 I/Auth: password=Hunter2Secret! {\"passwd\": \"JsonPass99\"} pin_code=884812\n"
        "2026-12-05 15:22:06.133 I/Net: peer_mac=aa:bb:cc:dd:ee:34 alt=11-22-33-44-55-66\n"
        "2026-12-05 15:22:06.134 I/Net: src=183.240.12.34 dns=8.8.8.8 ipv6=240e:3b4:1234:5678::abcd ll=fe80::1234:56ff:fe78:9abc%wlan0\n"
        "2026-12-05 15:22:06.135 I/GPS: lat=39.908722 lon=116.397499 pair=31.230416, 121.473701\n"
        "2026-12-05 15:22:06.136 I/HTTP: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.signature99\n"
        "2026-12-05 15:22:06.137 I/HTTP: access_token=tok_live_9876543210abcdef Bearer rawbearertok123456\n"
        "2026-12-05 15:22:06.137 I/Geo: amap_key=AMAP_KEY_11223344 baidu_ak=BAIDU_AK_55667788 tencent_key=TENCENT_KEY_99001122 location_key=LOC_KEY_33445566\n"
        "2026-12-05 15:22:06.138 I/HTTP: Cookie: session_id=supersecretcookie123; theme=dark\n"
        "2026-12-05 15:22:06.139 I/HTTP: Set-Cookie: auth_sid=anothersecretcookie; HttpOnly\n"
        "2026-12-05 15:22:06.139 I/Fact: ro.boot.sno=SNO998877665544ABC cta_code=02-C999-250421\n"
        "2026-12-05 15:22:06.139 I/FP: fp_uid=FP_UID_9988776655 goodix_uid=GDX_UID_443322\n"
        "2026-12-05 15:22:06.139 I/Cam: sensor_fuse_id=0123456789abcdef0123 file=OVX9100_EEPROM.backup_00112233445566778899aabb\n"
        "-----BEGIN RSA " "PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEASECRETKEYMATERIAL1234567890ABCDEF\n"
        "SECRETKEYLINE2XYZ9876543210\n"
        "-----END RSA " "PRIVATE KEY-----\n"
        "2026-12-05 15:22:06.140 I/Safe: HarmonyOS 7.0.0.107 cmm-al00-207.0.0.115 OS4.0.5.0\n"
        "2026-12-05 15:22:06.141 I/Safe: err=-110 KVStore 15100003 ts=1732838400123456 date=20261205151000\n"
        "2026-12-05 15:22:06.142 I/Safe: lan=192.168.1.10 corp=10.0.0.1 lo=127.0.0.1 lo6=::1 zero_mac=00:00:00:00:00:00\n"
        "2026-12-05 15:22:06.143 I/Safe: insn=0x12345678 dsn=88776655 sym=foo@libc.so std::vector temp=36.5\n";

    uint8_t out[16384];
    size_t out_len = 0U;
    dijun_san_stats_t stats;
    dijun_san_stats_init(&stats);
    CHECK(dijun_san_buffer("hilog/test.log", (const uint8_t *)sample, strlen(sample),
                           out, sizeof(out), &out_len, &stats) == 0,
          "A1 sanitize buffer succeeds");

    /* Verify EVERY single raw secret is 100% gone */
    static const char *const kMustBeGone[] = {
        "861234567890123", "865432109876548", "865432109876549",
        "460001234567890", "460009876543210",
        "89860012345678901234", "8986019876543210987F",
        "DIJUN25042SN9988", "25042PN24C778899",
        "A1B2C3D4E5F60718293A4B5C6D7E8F9011223344556677889900AABBCCDDEEFF",
        "99887766-5544-3322-1100-AABBCCDDEEFF",
        "13812345678", "13900112233", "18699887766",
        "alice.tester+hmos@example.org", "bob@corp.net",
        "MyHome_6G_Secret", "CafeGuest", "aa:bb:cc:dd:ee:11",
        "SuperWifiPass2026!", "my_wpa_secret_key",
        "Hunter2Secret!", "JsonPass99", "884812",
        "aa:bb:cc:dd:ee:34", "11-22-33-44-55-66",
        "183.240.12.34", "8.8.8.8",
        "240e:3b4:1234:5678::abcd", "fe80::1234:56ff:fe78:9abc",
        "39.908722", "116.397499", "31.230416", "121.473701",
        "eyJhbGciOiJIUzI1NiJ9", "tok_live_9876543210abcdef", "rawbearertok123456",
        "AMAP_KEY_11223344", "BAIDU_AK_55667788", "TENCENT_KEY_99001122", "LOC_KEY_33445566",
        "supersecretcookie123", "anothersecretcookie",
        "SNO998877665544ABC", "02-C999-250421",
        "FP_UID_9988776655", "GDX_UID_443322",
        "0123456789abcdef0123", "00112233445566778899aabb",
        "SECRETKEYMATERIAL1234567890ABCDEF", "SECRETKEYLINE2XYZ9876543210"
    };
    for (size_t i = 0U; i < sizeof(kMustBeGone) / sizeof(kMustBeGone[0]); ++i) {
        CHECK(!buf_contains_bytes(out, out_len, kMustBeGone[i]), kMustBeGone[i]);
    }

    /* Verify ALL 18 categories registered >= 1 hit */
    for (unsigned c = 0U; c < (unsigned)SAN_CAT_COUNT; ++c) {
        CHECK(stats.counts[c] >= 1ULL, dijun_san_cat_key((dijun_san_cat_t)c));
    }

    /* Verify normal timestamps, error codes, ROM versions, private IPs, symbols preserved */
    static const char *const kMustStay[] = {
        "2026-12-05 15:22:06.123",
        "HarmonyOS 7.0.0.107",
        "cmm-al00-207.0.0.115",
        "OS4.0.5.0",
        "err=-110",
        "KVStore 15100003",
        "1732838400123456",
        "20261205151000",
        "192.168.1.10",
        "10.0.0.1",
        "127.0.0.1",
        "::1",
        "00:00:00:00:00:00",
        "insn=0x12345678",
        "dsn=88776655",
        "foo@libc.so",
        "std::vector",
        "temp=36.5"
    };
    for (size_t i = 0U; i < sizeof(kMustStay) / sizeof(kMustStay[0]); ++i) {
        CHECK(buf_contains_bytes(out, out_len, kMustStay[i]), kMustStay[i]);
    }

    /* Verify PREVIEW-EXCERPT.txt contains ONLY sanitized text and ZERO raw PII */
    char preview[8192];
    CHECK(dijun_san_format_preview_txt(&stats, preview, sizeof(preview)) == 0,
          "A1 preview format ok");
    CHECK(strstr(preview, "[REDACTED:") != NULL, "A1 preview contains redacted marker");
    for (size_t i = 0U; i < sizeof(kMustBeGone) / sizeof(kMustBeGone[0]); ++i) {
        CHECK(strstr(preview, kMustBeGone[i]) == NULL, "A1 preview has zero raw PII");
    }

    /* A2: Cross-chunk streaming boundary test (feed 3 bytes at a time!) */
    dijun_san_stats_t s_chunk;
    dijun_san_stats_init(&s_chunk);
    dijun_san_stream_t strm;
    dijun_san_stream_init(&strm, &s_chunk, "chunk_test.log");
    test_sink_t sink = {0};
    size_t slen = strlen(sample);
    for (size_t off = 0U; off < slen; off += 3U) {
        size_t step = (slen - off > 3U) ? 3U : (slen - off);
        CHECK(dijun_san_stream_feed(&strm, (const uint8_t *)sample + off, step, test_emit, &sink) == 0,
              "A2 feed 3B chunk");
    }
    CHECK(dijun_san_stream_finish(&strm, test_emit, &sink) == 0, "A2 finish 3B chunk");
    CHECK(sink.len == out_len && memcmp(sink.buf, out, out_len) == 0,
          "A2 3-byte chunked output equals single-shot output byte-for-byte");
    free(sink.buf);

    /* A3: Oversized single line (> 16 KiB without newline) with secrets crossing boundary */
    size_t big_len = 16500U;
    char *big = (char *)malloc(big_len + 256U);
    memset(big, 'A', big_len);
    big[16360] = ' ';
    memcpy(big + 16361, "Bearer secret_across_16k_boundary_token_999999 ", 47U);
    memcpy(big + 16408, "email=cross.chunk@example.com ", 30U);
    memcpy(big + 16438, "ip=183.240.99.88\n", 17U);
    size_t real_big_len = 16455U;
    test_sink_t big_sink = {0};
    dijun_san_stats_t s_big;
    dijun_san_stats_init(&s_big);
    dijun_san_stream_init(&strm, &s_big, "longline.log");
    CHECK(dijun_san_stream_feed(&strm, (const uint8_t *)big, real_big_len, test_emit, &big_sink) == 0 &&
          dijun_san_stream_finish(&strm, test_emit, &big_sink) == 0,
          "A3 oversized line sanitize succeeds");
    CHECK(!buf_contains_bytes(big_sink.buf, big_sink.len, "secret_across_16k_boundary_token_999999"),
          "A3 token across 16KiB boundary redacted");
    CHECK(!buf_contains_bytes(big_sink.buf, big_sink.len, "cross.chunk@example.com"),
          "A3 email across 16KiB boundary redacted");
    CHECK(!buf_contains_bytes(big_sink.buf, big_sink.len, "183.240.99.88"),
          "A3 IP across 16KiB boundary redacted");
    free(big);
    free(big_sink.buf);

    /* A4: Binary safety with embedded NUL bytes before secrets */
    const uint8_t bin_in[] =
        "HDR\x00\x01\x02" "imei=861234567890123\x00" "password=BinSecret99\x00" "Bearer bintoken99887766\n";
    uint8_t bin_out[512];
    size_t bin_out_len = 0U;
    dijun_san_stats_t s_bin;
    dijun_san_stats_init(&s_bin);
    CHECK(dijun_san_buffer("bin.log", bin_in, sizeof(bin_in) - 1U,
                           bin_out, sizeof(bin_out), &bin_out_len, &s_bin) == 0,
          "A4 binary NUL buffer sanitize ok");
    CHECK(!buf_contains_bytes(bin_out, bin_out_len, "861234567890123"), "A4 post-NUL IMEI redacted");
    CHECK(!buf_contains_bytes(bin_out, bin_out_len, "BinSecret99"), "A4 post-NUL password redacted");
    CHECK(!buf_contains_bytes(bin_out, bin_out_len, "bintoken99887766"), "A4 post-NUL token redacted");
    CHECK(s_bin.counts[SAN_CAT_IMEI] == 1ULL && s_bin.counts[SAN_CAT_PASSWORD] == 1ULL &&
          s_bin.counts[SAN_CAT_TOKEN] == 1ULL, "A4 binary category counts exact");

    /* A5: Adversarial sanitizer regressions (version-ctx substring, dotted KV,
     * Cookie comma dead-code, trailing period, standalone JWT, grouped CN phone) */
    const char *adv_sample =
        "2026-12-05 I/Net: connection from 203.0.113.42 failed\n"
        "2026-12-05 I/ArkWeb: [ArkWeb] dns query 114.114.114.114 ok\n"
        "2026-12-05 I/Theme: dark mode server 8.8.4.4.\n"
        "2026-12-05 I/Prop: androidboot.serialno=DIJUN99887766A persist.radio.imei=861234567890123 sys.wifi.ssid=DotHomeWifi x-custom-token=tok_dash_99887766\n"
        "Set-Cookie: sid=S1_SECRET; Expires=Wed, 21 Oct 2026 07:28:00 GMT; auth=S2_AFTER_COMMA\n"
        "Cookie: prefs=1,2; sid=COOKIE_AFTER_COMMA\n"
        "2026-12-05 I/Punct: contact alice@example.com. ipv6=2001:db8:1234::5678.\n"
        "2026-12-05 I/JWT: raw eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWxpY2UifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c done\n"
        "2026-12-05 I/Tel: grouped 138-1234-5678 and 139 8765 4321 ok\n"
        "2026-12-05 I/Pipe: pipe|imei=861234567890124|sn=DIJUNPIPE9988|ssid=PipeHomeWifi|end\n"
        "2026-12-05 I/Safe: HarmonyOS 7.0.0.107 version 12.3.4.5 rom 4.0.5.0 build 207.0.0.115\n";
    uint8_t adv_out[8192];
    size_t adv_out_len = 0U;
    dijun_san_stats_t s_adv;
    dijun_san_stats_init(&s_adv);
    CHECK(dijun_san_buffer("adv.log", (const uint8_t *)adv_sample, strlen(adv_sample),
                           adv_out, sizeof(adv_out), &adv_out_len, &s_adv) == 0,
          "A5 adversarial buffer sanitize ok");
    static const char *const kAdvGone[] = {
        "203.0.113.42", "114.114.114.114", "8.8.4.4",
        "DIJUN99887766A", "861234567890123", "DotHomeWifi", "tok_dash_99887766",
        "S1_SECRET", "S2_AFTER_COMMA", "COOKIE_AFTER_COMMA",
        "alice@example.com", "2001:db8:1234::5678",
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "138-1234-5678", "139 8765 4321",
        "861234567890124", "DIJUNPIPE9988", "PipeHomeWifi"
    };
    for (size_t i = 0U; i < sizeof(kAdvGone) / sizeof(kAdvGone[0]); ++i) {
        CHECK(!buf_contains_bytes(adv_out, adv_out_len, kAdvGone[i]), kAdvGone[i]);
    }
    CHECK(buf_contains_bytes(adv_out, adv_out_len, "HarmonyOS 7.0.0.107") &&
          buf_contains_bytes(adv_out, adv_out_len, "version 12.3.4.5") &&
          buf_contains_bytes(adv_out, adv_out_len, "rom 4.0.5.0") &&
          buf_contains_bytes(adv_out, adv_out_len, "build 207.0.0.115"),
          "A5 genuine version strings preserved");

    /* A6: Oversized >16896B sticky Cookie header, Bearer in [lo..hi], unspaced IMEI across lo=16384 */
    {
        size_t clen = 18000U;
        char *cbuf = (char *)malloc(clen + 256U);
        size_t pos = 0U;
        memcpy(cbuf, "Cookie: ", 8U); pos = 8U;
        while (pos < 17500U) { memcpy(cbuf + pos, "k=v; ", 5U); pos += 5U; }
        const char *ctail = "tail_secret=OVERSIZE_COOKIE_LEAK_99999\n";
        memcpy(cbuf + pos, ctail, strlen(ctail)); pos += strlen(ctail);

        test_sink_t csink = {0};
        dijun_san_stats_t sck;
        dijun_san_stats_init(&sck);
        dijun_san_stream_init(&strm, &sck, "oversize_cookie.log");
        CHECK(dijun_san_stream_feed(&strm, (const uint8_t *)cbuf, pos, test_emit, &csink) == 0 &&
              dijun_san_stream_finish(&strm, test_emit, &csink) == 0,
              "A6 oversized Cookie header sanitize ok");
        CHECK(!buf_contains_bytes(csink.buf, csink.len, "OVERSIZE_COOKIE_LEAK_99999"),
              "A6 oversized Cookie tail redacted past 17KiB flush");
        free(cbuf);
        free(csink.buf);

        /* Put " Bearer SPLIT_BEARER_SECRET_88888 " right inside [16384..16768] of a >17KiB line */
        char *bbuf = (char *)malloc(18000U);
        memset(bbuf, 'X', 16740U);
        const char *bmid = " Bearer SPLIT_BEARER_SECRET_88888 ";
        size_t bmid_len = strlen(bmid);
        memcpy(bbuf + 16740U, bmid, bmid_len);
        memset(bbuf + 16740U + bmid_len, 'Y', 400U);
        bbuf[16740U + bmid_len + 400U] = '\n';
        size_t btot = 16740U + bmid_len + 401U;
        test_sink_t bsink = {0};
        dijun_san_stats_init(&sck);
        dijun_san_stream_init(&strm, &sck, "split_bearer.log");
        CHECK(dijun_san_stream_feed(&strm, (const uint8_t *)bbuf, btot, test_emit, &bsink) == 0 &&
              dijun_san_stream_finish(&strm, test_emit, &bsink) == 0,
              "A6 split Bearer sanitize ok");
        CHECK(!buf_contains_bytes(bsink.buf, bsink.len, "SPLIT_BEARER_SECRET_88888"),
              "A6 Bearer inside [lo..hi] split window redacted");
        free(bbuf);
        free(bsink.buf);

        /* Put "_imei=861234567890123|" straddling lo=16384 in a completely unspaced >17KiB line */
        char *ubuf = (char *)malloc(18000U);
        memset(ubuf, 'Z', 16380U);
        const char *umid = "_imei=861234567890123|";
        size_t umid_len = strlen(umid);
        memcpy(ubuf + 16380U, umid, umid_len);
        memset(ubuf + 16380U + umid_len, 'Z', 700U);
        ubuf[16380U + umid_len + 700U] = '\n';
        size_t utot = 16380U + umid_len + 701U;
        test_sink_t usink = {0};
        dijun_san_stats_init(&sck);
        dijun_san_stream_init(&strm, &sck, "unspaced_imei.log");
        CHECK(dijun_san_stream_feed(&strm, (const uint8_t *)ubuf, utot, test_emit, &usink) == 0 &&
              dijun_san_stream_finish(&strm, test_emit, &usink) == 0,
              "A6 unspaced IMEI sanitize ok");
        CHECK(!buf_contains_bytes(usink.buf, usink.len, "861234567890123"),
              "A6 unspaced IMEI straddling lo=16384 flush boundary redacted");
        free(ubuf);
        free(usink.buf);
    }

    /* A7: UTF-8 Chinese preview preservation (no unconditional stripping of last char) */
    {
        const char *zh = "中文日志条目 imei=861234567890123 结尾汉字\n";
        uint8_t zh_out[512];
        size_t zh_len = 0U;
        dijun_san_stats_t s_zh;
        dijun_san_stats_init(&s_zh);
        CHECK(dijun_san_buffer("zh.log", (const uint8_t *)zh, strlen(zh),
                               zh_out, sizeof(zh_out), &zh_len, &s_zh) == 0,
              "A7 UTF-8 Chinese buffer sanitize ok");
        char zh_prev[2048];
        CHECK(dijun_san_format_preview_txt(&s_zh, zh_prev, sizeof(zh_prev)) == 0,
              "A7 UTF-8 preview format ok");
        CHECK(strstr(zh_prev, "结尾汉字") != NULL && strstr(zh_prev, "861234567890123") == NULL,
              "A7 UTF-8 trailing Chinese characters intact and IMEI redacted");
    }

    /* A8 (A-P0-1): Strict single [REDACTED:TAG] placeholder check, no ']' truncation,
     * Pass 2 == 0 strict idempotency, and 32 KiB O(N) linear stress */
    {
        const char *p01 =
            "password=[REDACTED:A][REDACTED:B]real_secret_bypass\n"
            "Set-Cookie: a[0]; sid=real_cookie_bypass\n"
            "Cookie: [REDACTED:A]; sid=real_cookie_bypass2\n"
            "Authorization: Bearer [REDACTED:A] real_bearer_bypass\n";
        uint8_t o1[4096], o2[4096];
        size_t l1 = 0U, l2 = 0U;
        dijun_san_stats_t s1, s2;
        dijun_san_stats_init(&s1);
        dijun_san_stats_init(&s2);
        CHECK(dijun_san_buffer("p01.log", (const uint8_t *)p01, strlen(p01), o1, sizeof(o1), &l1, &s1) == 0,
              "A8 P0-1 sanitize pass 1 ok");
        CHECK(!buf_contains_bytes(o1, l1, "real_secret_bypass") &&
              !buf_contains_bytes(o1, l1, "real_cookie_bypass") &&
              !buf_contains_bytes(o1, l1, "real_cookie_bypass2") &&
              !buf_contains_bytes(o1, l1, "real_bearer_bypass"),
              "A8 P0-1 zero raw leak on bracket/placeholder bypass payloads");
        CHECK(dijun_san_buffer("p01_p2.log", o1, l1, o2, sizeof(o2), &l2, &s2) == 0,
              "A8 P0-1 sanitize pass 2 ok");
        CHECK(s2.total_redactions == 0ULL && l2 == l1 && memcmp(o1, o2, l1) == 0,
              "A8 P0-1 strict Pass 2 == 0 idempotency");

        /* Also verify Pass 2 == 0 on entire A1 output */
        uint8_t a1_p2[16384];
        size_t a1_p2_len = 0U;
        dijun_san_stats_t s_a1_p2;
        dijun_san_stats_init(&s_a1_p2);
        CHECK(dijun_san_buffer("a1_p2.log", out, out_len, a1_p2, sizeof(a1_p2), &a1_p2_len, &s_a1_p2) == 0 &&
              s_a1_p2.total_redactions == 0ULL && a1_p2_len == out_len && memcmp(out, a1_p2, out_len) == 0,
              "A8 A1 full Pass 2 == 0 strict idempotency");

        /* 32 KiB O(N) stress: repeated "Cookie: [REDACTED:" on a single line */
        const char *rep = "Cookie: [REDACTED:";
        size_t rlen = strlen(rep);
        size_t reps = 1800U;
        size_t slen32 = reps * rlen + 1U;
        char *stress32 = (char *)malloc(slen32 + 1U);
        for (size_t k = 0U; k < reps; ++k) memcpy(stress32 + k * rlen, rep, rlen);
        stress32[reps * rlen] = '\n';
        test_sink_t sink32 = {0};
        dijun_san_stats_t s32;
        dijun_san_stats_init(&s32);
        dijun_san_stream_init(&strm, &s32, "stress32k.log");
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        CHECK(dijun_san_stream_feed(&strm, (const uint8_t *)stress32, slen32, test_emit, &sink32) == 0 &&
              dijun_san_stream_finish(&strm, test_emit, &sink32) == 0,
              "A8 32KiB repeated Cookie:[REDACTED: stress completes cleanly");
        clock_gettime(CLOCK_MONOTONIC, &t1);
        long long elapsed_ms = (long long)(t1.tv_sec - t0.tv_sec) * 1000LL +
                               (long long)(t1.tv_nsec - t0.tv_nsec) / 1000000LL;
        CHECK(elapsed_ms < 1000LL && s32.counts[SAN_CAT_COOKIE] >= 1ULL,
              "A8 32KiB stress runs in linear time (<1000ms)");
        free(stress32);
        free(sink32.buf);
    }

    /* A9 (A-P0-2): Header quote truncation, cross-16KiB unclosed quote header,
     * and single-line unclosed quote NOT swallowing '\n' */
    {
        const char *p02 =
            "Set-Cookie: \"s=1\"; auth=quote_trunc_leak_99\n"
            "password=\"unclosed_single_line_secret\n"
            "NEXT_LINE_PRESERVED_OK\n";
        uint8_t o02[2048];
        size_t l02 = 0U;
        dijun_san_stats_t s02;
        dijun_san_stats_init(&s02);
        CHECK(dijun_san_buffer("p02.log", (const uint8_t *)p02, strlen(p02), o02, sizeof(o02), &l02, &s02) == 0,
              "A9 P0-2 sanitize ok");
        CHECK(!buf_contains_bytes(o02, l02, "quote_trunc_leak_99") &&
              !buf_contains_bytes(o02, l02, "unclosed_single_line_secret"),
              "A9 P0-2 header quote & unclosed quote secrets redacted");
        CHECK(buf_contains_bytes(o02, l02, "\nNEXT_LINE_PRESERVED_OK\n"),
              "A9 P0-2 unclosed single-line quote preserves newline before next line");

        /* Cross-16KiB unclosed quote Set-Cookie header */
        size_t qlen = 18000U;
        char *qbuf = (char *)malloc(qlen + 256U);
        memcpy(qbuf, "Set-Cookie: \"", 13U);
        memset(qbuf + 13U, 'x', 17600U);
        const char *qtail = "; secret=CROSS_16K_QUOTED_HDR_LEAK\nAFTER_HDR_LINE_OK\n";
        memcpy(qbuf + 17613U, qtail, strlen(qtail));
        size_t qtot = 17613U + strlen(qtail);
        test_sink_t qsink = {0};
        dijun_san_stats_t sq;
        dijun_san_stats_init(&sq);
        dijun_san_stream_init(&strm, &sq, "p02_16k.log");
        CHECK(dijun_san_stream_feed(&strm, (const uint8_t *)qbuf, qtot, test_emit, &qsink) == 0 &&
              dijun_san_stream_finish(&strm, test_emit, &qsink) == 0,
              "A9 P0-2 cross-16KiB quoted header ok");
        CHECK(!buf_contains_bytes(qsink.buf, qsink.len, "CROSS_16K_QUOTED_HDR_LEAK") &&
              buf_contains_bytes(qsink.buf, qsink.len, "\nAFTER_HDR_LINE_OK\n"),
              "A9 P0-2 cross-16KiB quoted header redacts tail and preserves next line");
        free(qbuf);
        free(qsink.buf);
    }

    /* A10 (A-P0-3): Embedded NUL leak bypasses + trailing NUL preservation + same-line dual BEGIN PEM */
    {
        const uint8_t p03[] =
            "api_key=\0NUL_API_SECRET_77\n"
            "Set-Cookie: a\0sid=NUL_COOKIE_SECRET_88\n"
            "sno=SNO2026000999\0tail_preserved\n"
            "-----BEGIN CERTIFICATE----- MIIBIjAN -----BEGIN " "PRIVATE KEY-----\n"
            "SAME_LINE_DUAL_BEGIN_PRIV_LEAK_99\n"
            "-----END " "PRIVATE KEY-----\n"
            "AFTER_DUAL_PEM_OK\n";
        uint8_t o03[4096];
        size_t l03 = 0U;
        dijun_san_stats_t s03;
        dijun_san_stats_init(&s03);
        CHECK(dijun_san_buffer("p03.log", p03, sizeof(p03) - 1U, o03, sizeof(o03), &l03, &s03) == 0,
              "A10 P0-3 sanitize ok");
        CHECK(!buf_contains_bytes(o03, l03, "NUL_API_SECRET_77") &&
              !buf_contains_bytes(o03, l03, "NUL_COOKIE_SECRET_88") &&
              !buf_contains_bytes(o03, l03, "SNO2026000999") &&
              !buf_contains_bytes(o03, l03, "SAME_LINE_DUAL_BEGIN_PRIV_LEAK_99"),
              "A10 P0-3 embedded NUL & dual-BEGIN PEM secrets 100% gone");
        CHECK(buf_contains_bytes(o03, l03, "tail_preserved") &&
              buf_contains_bytes(o03, l03, "-----BEGIN CERTIFICATE-----") &&
              buf_contains_bytes(o03, l03, "AFTER_DUAL_PEM_OK"),
              "A10 P0-3 trailing NUL tail & cert prefix & post-PEM text preserved");
    }

    /* A11 (A-P0-4): CamelCase camFuseId/cameraFuseId/moduleFuseId & pwd=/... Unix path exemption */
    {
        const char *p04 =
            "camFuseId=0123456789abcdef12 cameraFuseId=fedcba9876543210aa moduleFuseId=aabbccddeeff001122\n"
            "pwd=/data/local/tmp PWD=/vendor/etc/param pwd=RealPassSecret99\n";
        uint8_t o04[2048];
        size_t l04 = 0U;
        dijun_san_stats_t s04;
        dijun_san_stats_init(&s04);
        CHECK(dijun_san_buffer("p04.log", (const uint8_t *)p04, strlen(p04), o04, sizeof(o04), &l04, &s04) == 0,
              "A11 P0-4 sanitize ok");
        CHECK(!buf_contains_bytes(o04, l04, "0123456789abcdef12") &&
              !buf_contains_bytes(o04, l04, "fedcba9876543210aa") &&
              !buf_contains_bytes(o04, l04, "aabbccddeeff001122") &&
              !buf_contains_bytes(o04, l04, "RealPassSecret99") &&
              s04.counts[SAN_CAT_CAM_FUSE_ID] == 3ULL &&
              s04.counts[SAN_CAT_PASSWORD] == 1ULL,
              "A11 P0-4 camelCase FuseIDs & real pwd redacted");
        CHECK(buf_contains_bytes(o04, l04, "pwd=/data/local/tmp") &&
              buf_contains_bytes(o04, l04, "PWD=/vendor/etc/param"),
              "A11 P0-4 pwd=/... Unix absolute paths NOT falsely redacted");
    }

    /* A12 (R2-A-P0-1 & R2-A-P0-2): Paired-quote json_quoted_key, JSON unquoted header
     * bracket-balanced scanning + Pass 2 idempotency, and cross-16KiB ']' boundary continuation */
    {
        const char *r2_p01 =
            "{\"Cookie\": a[0]; sid=REAL_JSON_HDR_1}\n"
            "{\"Cookie\": [REDACTED:A]; sid=REAL_JSON_HDR_2}\n"
            "{\"Cookie\": secret_json_hdr_3}\n"
            "x=\"1\"Set-Cookie: \"s=1\"; auth=REAL_ADJ_QUOTE_LEAK\n";
        uint8_t o1[4096], o2[4096];
        size_t l1 = 0U, l2 = 0U;
        dijun_san_stats_t s1, s2;
        dijun_san_stats_init(&s1);
        dijun_san_stats_init(&s2);
        CHECK(dijun_san_buffer("r2_p01.log", (const uint8_t *)r2_p01, strlen(r2_p01), o1, sizeof(o1), &l1, &s1) == 0,
              "A12 R2-A-P0-1 pass 1 ok");
        CHECK(!buf_contains_bytes(o1, l1, "REAL_JSON_HDR_1") &&
              !buf_contains_bytes(o1, l1, "REAL_JSON_HDR_2") &&
              !buf_contains_bytes(o1, l1, "secret_json_hdr_3") &&
              !buf_contains_bytes(o1, l1, "REAL_ADJ_QUOTE_LEAK"),
              "A12 R2-A-P0-1 zero raw leak across JSON unquoted Cookie & adjacent quote Set-Cookie");
        CHECK(buf_contains_bytes(o1, l1, "{\"Cookie\": [REDACTED:COOKIE]}\n"),
              "A12 R2-A-P0-1 JSON Cookie redacted cleanly without trailing ]] corruption");
        CHECK(dijun_san_buffer("r2_p01_p2.log", o1, l1, o2, sizeof(o2), &l2, &s2) == 0 &&
              s2.total_redactions == 0ULL && l2 == l1 && memcmp(o1, o2, l1) == 0,
              "A12 R2-A-P0-1 strict Pass 2 == 0 byte-for-byte idempotency");

        /* R2-A-P0-2 case 1: <16500B> Cookie: [REDACTED:COOKIE]; sid=REAL <500B>\n */
        {
            size_t pref = 16500U;
            const char *mid = " Cookie: [REDACTED:COOKIE]; sid=REAL_CROSS16K_PLACEHOLDER ";
            size_t mlen = strlen(mid);
            size_t tot = pref + mlen + 501U;
            char *buf = (char *)malloc(tot + 1U);
            memset(buf, 'A', pref);
            memcpy(buf + pref, mid, mlen);
            memset(buf + pref + mlen, 'B', 500U);
            buf[pref + mlen + 500U] = '\n';
            test_sink_t sk = {0};
            dijun_san_stats_t st2;
            dijun_san_stats_init(&st2);
            dijun_san_stream_init(&strm, &st2, "r2_p02_c1.log");
            CHECK(dijun_san_stream_feed(&strm, (const uint8_t *)buf, tot, test_emit, &sk) == 0 &&
                  dijun_san_stream_finish(&strm, test_emit, &sk) == 0,
                  "A12 R2-A-P0-2 case 1 stream ok");
            CHECK(!buf_contains_bytes(sk.buf, sk.len, "REAL_CROSS16K_PLACEHOLDER"),
                  "A12 R2-A-P0-2 case 1 zero leak across 16KiB ] boundary");
            free(buf);
            free(sk.buf);
        }

        /* R2-A-P0-2 case 2: <16500B> Set-Cookie: a]; sid=REAL <500B>\n */
        {
            size_t pref = 16500U;
            const char *mid = " Set-Cookie: a]; sid=REAL_CROSS16K_SHORTVAL ";
            size_t mlen = strlen(mid);
            size_t tot = pref + mlen + 501U;
            char *buf = (char *)malloc(tot + 1U);
            memset(buf, 'A', pref);
            memcpy(buf + pref, mid, mlen);
            memset(buf + pref + mlen, 'B', 500U);
            buf[pref + mlen + 500U] = '\n';
            test_sink_t sk = {0};
            dijun_san_stats_t st2;
            dijun_san_stats_init(&st2);
            dijun_san_stream_init(&strm, &st2, "r2_p02_c2.log");
            CHECK(dijun_san_stream_feed(&strm, (const uint8_t *)buf, tot, test_emit, &sk) == 0 &&
                  dijun_san_stream_finish(&strm, test_emit, &sk) == 0,
                  "A12 R2-A-P0-2 case 2 stream ok");
            CHECK(!buf_contains_bytes(sk.buf, sk.len, "REAL_CROSS16K_SHORTVAL"),
                  "A12 R2-A-P0-2 case 2 short Set-Cookie a] zero leak across 16KiB boundary");
            free(buf);
            free(sk.buf);
        }

        /* R2-A-P0-2 case 3: Forced exact cut right after Cookie: [REDACTED:COOKIE] (unspaced Pass C)
         * followed by ; sid=REAL_FORCED_CUT in Chunk 2 */
        {
            const char *hdr = "Cookie: [REDACTED:COOKIE]";
            size_t hlen = strlen(hdr);
            size_t pref = 16384U - hlen; /* puts end of [REDACTED:COOKIE] right at lo=16384 */
            const char *tail = "; sid=REAL_FORCED_CUT_16384";
            size_t tlen = strlen(tail);
            size_t tot = pref + hlen + tlen + 601U;
            char *buf = (char *)malloc(tot + 1U);
            memset(buf, 'X', pref);
            buf[pref - 1U] = ' ';
            memcpy(buf + pref, hdr, hlen);
            memcpy(buf + pref + hlen, tail, tlen);
            memset(buf + pref + hlen + tlen, 'Y', 600U);
            buf[pref + hlen + tlen + 600U] = '\n';
            test_sink_t sk = {0};
            dijun_san_stats_t st2;
            dijun_san_stats_init(&st2);
            dijun_san_stream_init(&strm, &st2, "r2_p02_c3.log");
            CHECK(dijun_san_stream_feed(&strm, (const uint8_t *)buf, tot, test_emit, &sk) == 0 &&
                  dijun_san_stream_finish(&strm, test_emit, &sk) == 0,
                  "A12 R2-A-P0-2 case 3 forced-cut stream ok");
            CHECK(!buf_contains_bytes(sk.buf, sk.len, "REAL_FORCED_CUT_16384"),
                  "A12 R2-A-P0-2 case 3 forced cut at ] still arms continuation with zero leak");
            free(buf);
            free(sk.buf);
        }

        /* R2-A-P0-2 case 4: Benign already-redacted >16KiB line stays intact with 0 extra hits */
        {
            size_t pref = 16500U;
            const char *tail = " Cookie: [REDACTED:COOKIE]\n";
            size_t tlen = strlen(tail);
            size_t tot = pref + tlen;
            char *buf = (char *)malloc(tot + 1U);
            memset(buf, 'A', pref);
            memcpy(buf + pref, tail, tlen);
            test_sink_t sk = {0};
            dijun_san_stats_t st2;
            dijun_san_stats_init(&st2);
            dijun_san_stream_init(&strm, &st2, "r2_p02_benign.log");
            CHECK(dijun_san_stream_feed(&strm, (const uint8_t *)buf, tot, test_emit, &sk) == 0 &&
                  dijun_san_stream_finish(&strm, test_emit, &sk) == 0,
                  "A12 R2-A-P0-2 benign >16KiB already-redacted line ok");
            CHECK(st2.total_redactions == 0ULL && sk.len == tot && memcmp(sk.buf, buf, tot) == 0,
                  "A12 R2-A-P0-2 benign >16KiB already-redacted line preserves exact bytes & 0 hits");
            free(buf);
            free(sk.buf);
        }
    }
}

/* ==================== SUITE B: 3-Tier Collector & Security Boundaries ==================== */
typedef struct {
    int64_t mono_sec;
    int64_t wall_sec;
} fake_clock_t;

static int64_t fake_mono(void *ctx) { return ((fake_clock_t *)ctx)->mono_sec; }
static int64_t fake_wall(void *ctx) { return ((fake_clock_t *)ctx)->wall_sec; }

static void populate_mock_fs(const char *root) {
    char p[512];
    const char *dirs[] = {
        "data/log/hilog",
        "data/log/faultlog/faultlogger",
        "sys/fs/pstore",
        "data/log/selinux_audit",
        "data/vendor/dijun/selinux_audit",
        "data/vendor/dijun/huks",
        "data/vendor/dijun/nvdata",
        "data/vendor/dijun/sms",
        "data/vendor/dijun/contacts",
        "data/vendor/dijun/DCIM",
        "data/vendor/dijun/el2",
        "data/dijun-sidecar/data_vendor",
        "sys_prod/etc/param",
        "proc/sys/kernel/random",
        "sys/class/power_supply/battery",
        "data/media/0/Download",
        "outside_secret"
    };
    for (size_t i = 0U; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
        snprintf(p, sizeof(p), "%s/%s", root, dirs[i]);
        (void)mkdir_p_test(p);
    }

    snprintf(p, sizeof(p), "%s/sys_prod/etc/param/zz_about_device_dijun.para", root);
    const char *para = "const.product.software.version=HarmonyOS-7.0.0.115-dijun-alpha1\n";
    (void)write_file_str(p, para, strlen(para));

    snprintf(p, sizeof(p), "%s/proc/sys/kernel/random/boot_id", root);
    (void)write_file_str(p, "11111111-2222-3333-4444-555555555555\n", 37U);
    snprintf(p, sizeof(p), "%s/proc/uptime", root);
    (void)write_file_str(p, "1234.56 5678.90\n", 16U);
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/capacity", root);
    (void)write_file_str(p, "82\n", 3U);
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/temp", root);
    (void)write_file_str(p, "295\n", 4U);
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/status", root);
    (void)write_file_str(p, "Discharging\n", 12U);

    /* hilog plain + valid .gz + corrupt .gz + symlink + FIFO */
    snprintf(p, sizeof(p), "%s/data/log/hilog/hilog.001.log", root);
    const char *hi1 = "12-05 15:00:01.000 I/App: baseline line imei=861234567890123 ip=183.240.55.66\n";
    (void)write_file_str(p, hi1, strlen(hi1));

    snprintf(p, sizeof(p), "%s/data/log/hilog/hilog.002.gz", root);
    const char *hi_gz = "12-05 15:00:02.000 I/Wifi: ssid=\"GzHomeWifi\" psk=\"GzSecretPass99\" phone=13811112222\n";
    (void)write_gz_file(p, hi_gz, strlen(hi_gz));

    /* Corrupt .gz containing raw secret — must be Fail-Closed skipped, NEVER copied raw! */
    snprintf(p, sizeof(p), "%s/data/log/hilog/hilog.corrupt.gz", root);
    const char *bad_gz = "\x1f\x8b\x08\x00CORRUPT_GZ_RAW_SECRET_CANARY_99999";
    (void)write_file_str(p, bad_gz, strlen(bad_gz));

    /* Symlink escape target outside allowlist */
    snprintf(p, sizeof(p), "%s/outside_secret/passwd.txt", root);
    const char *sec = "OUTSIDE_SYMLINK_ESCAPE_SECRET_CANARY\n";
    (void)write_file_str(p, sec, strlen(sec));
    char sym_p[512];
    snprintf(sym_p, sizeof(sym_p), "%s/data/log/hilog/escape_link.log", root);
    (void)symlink(p, sym_p);

    /* FIFO inside hilog (must be skipped non-blocking!) */
    snprintf(p, sizeof(p), "%s/data/log/hilog/hang_trap.log", root);
    (void)mkfifo(p, 0644);

    /* faultlogger */
    snprintf(p, sizeof(p), "%s/data/log/faultlog/faultlogger/cppcrash-1001-20261205", root);
    const char *fl1 = "FaultLog base: email=crash.user@example.com mac=aa:bb:cc:dd:ee:55\n";
    (void)write_file_str(p, fl1, strlen(fl1));

    /* pstore */
    snprintf(p, sizeof(p), "%s/sys/fs/pstore/console-ramoops-0", root);
    const char *ps1 = "[   10.123456] ramoops ok sn=25042PN24C112233\n";
    (void)write_file_str(p, ps1, strlen(ps1));

    /* selinux_audit */
    snprintf(p, sizeof(p), "%s/data/log/selinux_audit/audit.log", root);
    const char *au1 = "avc: denied { read } scontext=u:r:test:s0 Cookie: avc_secret_cookie=12345\n";
    (void)write_file_str(p, au1, strlen(au1));
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/selinux_audit/vendor_avc.log", root);
    const char *au2 = "vendor avc sample\n";
    (void)write_file_str(p, au2, strlen(au2));

    /* vendor_dijun & sidecar diagnostic logs */
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/charge_policy.state", root);
    (void)write_file_str(p, "capacity_pct=82\nbatt_temp_dc=295\n", 33U);
    snprintf(p, sizeof(p), "%s/data/dijun-sidecar/data_vendor/sidecar.log", root);
    const char *sc1 = "sidecar diag Authorization: Bearer sidecar_secret_token_9999\n";
    (void)write_file_str(p, sc1, strlen(sc1));

    /* Forbidden privacy directories with canary secrets (MUST NEVER BE COLLECTED!) */
    const char *forb[] = {
        "data/vendor/dijun/huks/key.log",
        "data/vendor/dijun/nvdata/calib.log",
        "data/vendor/dijun/sms/msg.log",
        "data/vendor/dijun/contacts/addr.log",
        "data/vendor/dijun/DCIM/photo.log",
        "data/vendor/dijun/el2/private.log"
    };
    for (size_t i = 0U; i < sizeof(forb) / sizeof(forb[0]); ++i) {
        snprintf(p, sizeof(p), "%s/%s", root, forb[i]);
        const char *can = "FORBIDDEN_PRIVACY_CANARY_MUST_NOT_APPEAR\n";
        (void)write_file_str(p, can, strlen(can));
    }

    /* Mock dmesg */
    snprintf(p, sizeof(p), "%s/dmesg_mock.txt", root);
    const char *dm = "[    1.000000] boot ok lat=39.908722 lon=116.397499\n";
    (void)write_file_str(p, dm, strlen(dm));
}

static void test_suite_b_collector(const char *base_tmp) {
    char fs_root[320], out_dir[320], state_dir[320];
    snprintf(fs_root, sizeof(fs_root), "%s/mock_fs", base_tmp);
    snprintf(out_dir, sizeof(out_dir), "%s/mock_fs/data/media/0/Download/DijunLogs", base_tmp);
    snprintf(state_dir, sizeof(state_dir), "%s/agent_state", base_tmp);
    populate_mock_fs(fs_root);
    (void)mkdir_p_test(state_dir);

    fake_clock_t clk = { 1000, 1764920000 };
    dijun_collector_cfg_t cfg;
    dijun_collector_cfg_defaults(&cfg);
    snprintf(cfg.fs_root, sizeof(cfg.fs_root), "%.255s", fs_root);
    snprintf(cfg.out_dir, sizeof(cfg.out_dir), "%.255s", out_dir);
    snprintf(cfg.state_dir, sizeof(cfg.state_dir), "%.255s", state_dir);
    snprintf(cfg.dmesg_override, sizeof(cfg.dmesg_override), "dmesg_mock.txt");
    cfg.min_free_bytes = 1024ULL * 1024ULL; /* 1 MiB floor for normal tests */
    cfg.mono_sec_fn = fake_mono;
    cfg.wall_sec_fn = fake_wall;
    cfg.clock_ctx = &clk;

    /* B1: Minimal tier export */
    dijun_export_res_t res;
    CHECK(dijun_collector_export(&cfg, DIJUN_TIER_MINIMAL, &res) == 0, "B1 minimal export succeeds");
    CHECK(res.archive_bytes > 0U && res.file_count >= 5U, "B1 minimal archive non-empty");
    CHECK(res.symlink_rejected >= 1U, "B1 symlink rejected counter > 0");
    CHECK(res.san.total_redactions >= 5ULL, "B1 mandatory redactions triggered");
    CHECK(strcmp(res.rom_version, "HarmonyOS-7.0.0.115-dijun-alpha1") == 0, "B1 ROM version parsed");

    size_t tlen = 0U;
    uint8_t *tar = inflate_targz_all(res.archive_path, &tlen);
    CHECK(tar != NULL && tlen > 1024U, "B1 minimal .tar.gz decompresses cleanly");
    if (tar) {
        CHECK(tar_has_entry(tar, tlen, "SANITIZE-SUMMARY.json", NULL, NULL), "B1 has SANITIZE-SUMMARY.json");
        CHECK(tar_has_entry(tar, tlen, "PREVIEW-EXCERPT.txt", NULL, NULL), "B1 has PREVIEW-EXCERPT.txt");
        CHECK(tar_has_entry(tar, tlen, "CORE-STATUS.txt", NULL, NULL), "B1 has CORE-STATUS.txt");
        CHECK(tar_has_entry(tar, tlen, "dmesg.txt", NULL, NULL), "B1 has dmesg.txt");
        CHECK(tar_has_entry(tar, tlen, "hilog/hilog.002", NULL, NULL), "B1 inflated .gz hilog present");
        CHECK(!tar_has_entry(tar, tlen, "hilog/hilog.corrupt", NULL, NULL), "B1 corrupt .gz skipped fail-closed");
        CHECK(!buf_contains_bytes(tar, tlen, "CORRUPT_GZ_RAW_SECRET_CANARY_99999"), "B1 corrupt .gz raw bytes absent");
        CHECK(!buf_contains_bytes(tar, tlen, "OUTSIDE_SYMLINK_ESCAPE_SECRET_CANARY"), "B1 symlink target absent");
        CHECK(!buf_contains_bytes(tar, tlen, "GzHomeWifi"), "B1 .gz SSID redacted");
        CHECK(!buf_contains_bytes(tar, tlen, "GzSecretPass99"), "B1 .gz PSK redacted");
        CHECK(!buf_contains_bytes(tar, tlen, "13811112222"), "B1 .gz phone redacted");
        CHECK(!buf_contains_bytes(tar, tlen, "861234567890123"), "B1 plain IMEI redacted");
        CHECK(!buf_contains_bytes(tar, tlen, "183.240.55.66"), "B1 plain IP redacted");
        CHECK(!buf_contains_bytes(tar, tlen, "39.908722"), "B1 dmesg GPS redacted");
        CHECK(!buf_contains_bytes(tar, tlen, "FORBIDDEN_PRIVACY_CANARY_MUST_NOT_APPEAR"), "B1 forbidden canary absent");
        free(tar);
    }

    /* B2: Full tier + ESTIMATE_SIZE */
    dijun_estimate_res_t est;
    CHECK(dijun_collector_estimate(&cfg, DIJUN_TIER_FULL, &est) == 0, "B2 full estimate succeeds");
    CHECK(est.raw_bytes > 0U && est.est_archive_bytes > 0U && est.file_count >= 9U, "B2 full estimate counts valid");
    CHECK(est.enough_space == 1, "B2 enough space true");
    CHECK(est.denied_rejected >= 6U, "B2 forbidden dirs rejected during walk");

    clk.wall_sec += 2;
    CHECK(dijun_collector_export(&cfg, DIJUN_TIER_FULL, &res) == 0, "B2 full export succeeds");
    CHECK(res.denied_rejected >= 6U && res.symlink_rejected >= 1U, "B2 full security rejection counters");
    tar = inflate_targz_all(res.archive_path, &tlen);
    CHECK(tar != NULL, "B2 full .tar.gz decompresses cleanly");
    if (tar) {
        CHECK(tar_has_entry(tar, tlen, "selinux_audit/system/audit.log", NULL, NULL), "B2 has system selinux_audit");
        CHECK(tar_has_entry(tar, tlen, "selinux_audit/vendor/vendor_avc.log", NULL, NULL), "B2 has vendor selinux_audit");
        CHECK(!tar_has_entry(tar, tlen, "vendor_dijun/selinux_audit/vendor_avc.log", NULL, NULL), "B2 selinux_audit not duplicated");
        CHECK(tar_has_entry(tar, tlen, "vendor_dijun/charge_policy.state", NULL, NULL), "B2 has vendor_dijun state");
        CHECK(tar_has_entry(tar, tlen, "sidecar_vendor/sidecar.log", NULL, NULL), "B2 has sidecar_vendor log");
        CHECK(!buf_contains_bytes(tar, tlen, "sidecar_secret_token_9999"), "B2 sidecar token redacted");
        CHECK(!buf_contains_bytes(tar, tlen, "avc_secret_cookie=12345"), "B2 audit cookie redacted");
        CHECK(!buf_contains_bytes(tar, tlen, "FORBIDDEN_PRIVACY_CANARY_MUST_NOT_APPEAR"), "B2 zero forbidden dir data");
        free(tar);
    }

    /* B3: Record tier (start -> delta mutations -> stop_and_pack + 10-min hard timeout) */
    dijun_record_status_t rst;
    char emsg[128] = "";
    CHECK(dijun_collector_stop_and_pack(&cfg, &res) == -ENOENT, "B3 stop without start fails closed -ENOENT");
    CHECK(dijun_collector_start_record(&cfg, &rst, emsg, sizeof(emsg)) == 0 && rst.active == 1,
          "B3 start record succeeds");

    /* Mutate logs during reproduction window */
    char p[512];
    snprintf(p, sizeof(p), "%s/data/log/hilog/hilog.001.log", fs_root);
    const char *delta_hi = "12-05 15:02:00.000 E/Repro: REPRO_DELTA_MARKER email=repro@example.org\n";
    (void)append_file_str(p, delta_hi, strlen(delta_hi));

    snprintf(p, sizeof(p), "%s/data/log/faultlog/faultlogger/cppcrash-2002-new", fs_root);
    const char *new_fl = "NEW_CRASH_DURING_RECORD imsi=460001234567890\n";
    (void)write_file_str(p, new_fl, strlen(new_fl));

    snprintf(p, sizeof(p), "%s/dmesg_mock.txt", fs_root);
    const char *delta_dm = "[   99.000000] DMESG_REPRO_DELTA_LINE\n";
    (void)append_file_str(p, delta_dm, strlen(delta_dm));

    snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/capacity", fs_root);
    (void)write_file_str(p, "79\n", 3U);

    clk.mono_sec += 120;
    clk.wall_sec += 120;
    CHECK(dijun_collector_record_status(&cfg, &rst) == 0 && rst.active == 1 &&
          rst.elapsed_sec == 120U && rst.remaining_sec == 480U && rst.auto_stopped == 0,
          "B3 record status elapsed/remaining exact");

    CHECK(dijun_collector_stop_and_pack(&cfg, &res) == 0, "B3 stop_and_pack succeeds");
    CHECK(res.record_auto_stopped == 0 && res.record_elapsed_sec == 120U, "B3 record elapsed recorded");
    tar = inflate_targz_all(res.archive_path, &tlen);
    CHECK(tar != NULL, "B3 record .tar.gz valid");
    if (tar) {
        const uint8_t *hd = NULL; size_t hsz = 0U;
        CHECK(tar_has_entry(tar, tlen, "hilog/hilog.001.log", &hd, &hsz), "B3 has incremental hilog");
        if (hd) {
            CHECK(buf_contains_bytes(hd, hsz, "REPRO_DELTA_MARKER"), "B3 hilog contains delta line");
            CHECK(!buf_contains_bytes(hd, hsz, "baseline line"), "B3 hilog excludes pre-start baseline");
            CHECK(!buf_contains_bytes(hd, hsz, "repro@example.org"), "B3 hilog delta sanitized");
        }
        CHECK(tar_has_entry(tar, tlen, "faultlogger/cppcrash-2002-new", NULL, NULL), "B3 has new faultlogger");
        CHECK(!tar_has_entry(tar, tlen, "faultlogger/cppcrash-1001-20261205", NULL, NULL), "B3 excludes old faultlogger");
        const uint8_t *dd = NULL; size_t dsz = 0U;
        CHECK(tar_has_entry(tar, tlen, "dmesg.txt", &dd, &dsz) &&
              buf_contains_bytes(dd, dsz, "DMESG_REPRO_DELTA_LINE") &&
              !buf_contains_bytes(dd, dsz, "boot ok"), "B3 dmesg is strictly incremental");
        const uint8_t *sd = NULL; size_t ssz = 0U;
        CHECK(tar_has_entry(tar, tlen, "STATE-DIFF.txt", &sd, &ssz) &&
              buf_contains_bytes(sd, ssz, "battery_capacity_pct: 82 -> 79"), "B3 STATE-DIFF detects change");
        CHECK(tar_has_entry(tar, tlen, "RECORD-META.json", NULL, NULL), "B3 has RECORD-META.json");
        CHECK(!buf_contains_bytes(tar, tlen, "460001234567890"), "B3 new faultlogger IMSI redacted");
        free(tar);
    }

    /* B4: 10-minute (600s) hard timeout auto-stop */
    CHECK(dijun_collector_start_record(&cfg, &rst, emsg, sizeof(emsg)) == 0, "B4 start record #2");
    clk.mono_sec += 750;
    clk.wall_sec += 750;
    CHECK(dijun_collector_record_status(&cfg, &rst) == 0 && rst.active == 1 &&
          rst.auto_stopped == 1 && rst.elapsed_sec == 600U && rst.remaining_sec == 0U,
          "B4 10-min hard timeout auto_stopped=1");
    CHECK(dijun_collector_stop_and_pack(&cfg, &res) == 0 && res.record_auto_stopped == 1 &&
          res.record_elapsed_sec == 600U, "B4 stop_and_pack marks autoStopped=true");

    /* B5: Disk free-space protection (-ENOSPC) */
    dijun_collector_cfg_t low_cfg = cfg;
    low_cfg.min_free_bytes = 256ULL * 1024ULL * 1024ULL;
    low_cfg.force_fake_free_valid = 1;
    low_cfg.force_fake_free_bytes = 64ULL * 1024ULL * 1024ULL;
    CHECK(dijun_collector_estimate(&low_cfg, DIJUN_TIER_FULL, &est) == 0 && est.enough_space == 0,
          "B5 estimate flags enough_space=0 on low disk");
    CHECK(dijun_collector_export(&low_cfg, DIJUN_TIER_FULL, &res) == -ENOSPC,
          "B5 export rejects -ENOSPC on low disk");

    /* B6: Symlink & traversal output directory rejection */
    dijun_collector_cfg_t bad_out = cfg;
    snprintf(bad_out.out_dir, sizeof(bad_out.out_dir), "%s/mock_fs/../outside_secret", base_tmp);
    CHECK(dijun_collector_export(&bad_out, DIJUN_TIER_MINIMAL, &res) == -EACCES,
          "B6 traversal out_dir rejected -EACCES");

    char sym_out[320];
    snprintf(sym_out, sizeof(sym_out), "%s/sym_out_dir", base_tmp);
    (void)symlink(out_dir, sym_out);
    snprintf(bad_out.out_dir, sizeof(bad_out.out_dir), "%.255s", sym_out);
    CHECK(dijun_collector_export(&bad_out, DIJUN_TIER_MINIMAL, &res) == -ELOOP,
          "B6 symlink out_dir rejected -ELOOP");

    /* B7: Real Linux sysfs battery symlink allowed (within sys/devices/), outside symlink rejected */
    {
        char fs_b7[320], b_real[384], b_link[384], b_attr[448], b_out[320];
        snprintf(fs_b7, sizeof(fs_b7), "%s/mock_fs_b7", base_tmp);
        snprintf(b_out, sizeof(b_out), "%s/mock_fs_b7/storage/Users/currentUser/Download/DijunLogs", base_tmp);
        snprintf(b_real, sizeof(b_real), "%s/sys/devices/platform/batt/power_supply/battery", fs_b7);
        (void)mkdir_p_test(b_real);
        snprintf(b_attr, sizeof(b_attr), "%s/sys/class/power_supply", fs_b7);
        (void)mkdir_p_test(b_attr);
        snprintf(b_attr, sizeof(b_attr), "%s/storage/Users/currentUser/Download", fs_b7);
        (void)mkdir_p_test(b_attr);
        snprintf(b_attr, sizeof(b_attr), "%s/outside_batt", fs_b7);
        (void)mkdir_p_test(b_attr);
        snprintf(b_attr, sizeof(b_attr), "%s/outside_batt/capacity", fs_b7);
        (void)write_file_str(b_attr, "OUTSIDE_BATT_SECRET\n", 20U);

        snprintf(b_attr, sizeof(b_attr), "%s/capacity", b_real);
        (void)write_file_str(b_attr, "88\n", 3U);
        snprintf(b_attr, sizeof(b_attr), "%s/temp", b_real);
        (void)write_file_str(b_attr, "310\n", 4U);
        snprintf(b_attr, sizeof(b_attr), "%s/status", b_real);
        (void)write_file_str(b_attr, "Charging\n", 9U);

        snprintf(b_link, sizeof(b_link), "%s/sys/class/power_supply/battery", fs_b7);
        (void)symlink("../../devices/platform/batt/power_supply/battery", b_link);

        dijun_collector_cfg_t cfg7 = cfg;
        snprintf(cfg7.fs_root, sizeof(cfg7.fs_root), "%.255s", fs_b7);
        cfg7.out_dir[0] = '\0'; /* Test HarmonyOS Download auto-probe! */
        cfg7.dmesg_override[0] = '\0';
        clk.wall_sec += 10;
        CHECK(dijun_collector_export(&cfg7, DIJUN_TIER_MINIMAL, &res) == 0,
              "B7 sysfs battery symlink + HarmonyOS Download auto-probe succeeds");
        CHECK(strstr(res.archive_path, "/storage/Users/currentUser/Download/DijunLogs/") != NULL,
              "B7 auto-probe prefers HarmonyOS user-visible Download path");
        struct stat st_arc, st_dir;
        CHECK(stat(res.archive_path, &st_arc) == 0 && (st_arc.st_mode & 0777) == 0644,
              "B7 archive mode is 0644 (readable by FileManager/share)");
        CHECK(stat(b_out, &st_dir) == 0 && (st_dir.st_mode & 0777) == 0755,
              "B7 Download/DijunLogs dir mode is 0755");
        tar = inflate_targz_all(res.archive_path, &tlen);
        CHECK(tar != NULL, "B7 tar valid");
        if (tar) {
            const uint8_t *cs = NULL; size_t csz = 0U;
            CHECK(tar_has_entry(tar, tlen, "CORE-STATUS.txt", &cs, &csz) &&
                  buf_contains_bytes(cs, csz, "battery_capacity_pct=88") &&
                  buf_contains_bytes(cs, csz, "battery_temp_deci_c=310") &&
                  buf_contains_bytes(cs, csz, "battery_status=Charging"),
                  "B7 sysfs symlink battery attributes read cleanly");
            free(tar);
        }

        /* Replace battery symlink with escape outside sys/devices/ */
        (void)unlink(b_link);
        (void)symlink("../../../outside_batt", b_link);
        clk.wall_sec += 2;
        CHECK(dijun_collector_export(&cfg7, DIJUN_TIER_MINIMAL, &res) == 0,
              "B7 malicious battery symlink safely ignored");
        tar = inflate_targz_all(res.archive_path, &tlen);
        if (tar) {
            CHECK(!buf_contains_bytes(tar, tlen, "OUTSIDE_BATT_SECRET") &&
                  buf_contains_bytes(tar, tlen, "battery_capacity_pct=unavailable"),
                  "B7 malicious outside battery symlink blocked");
            free(tar);
        }

        /* B8: Intermediate symlink component in out_dir rejected with -ELOOP */
        char sym_mid[320], mid_out[384];
        snprintf(sym_mid, sizeof(sym_mid), "%s/sym_mid_parent", base_tmp);
        (void)symlink(out_dir, sym_mid);
        snprintf(mid_out, sizeof(mid_out), "%s/nested/DijunLogs", sym_mid);
        dijun_collector_cfg_t cfg8 = cfg;
        snprintf(cfg8.out_dir, sizeof(cfg8.out_dir), "%.255s", mid_out);
        CHECK(dijun_collector_export(&cfg8, DIJUN_TIER_MINIMAL, &res) == -ELOOP,
              "B8 intermediate symlink in out_dir rejected -ELOOP");
    }

    /* B9: Gzip bomb atomic failure (no stats/budget poisoning) + concatenated 2-member .gz at 32KiB boundary */
    {
        char fs_b9[220], hi_dir[384], p9[448], out9[320];
        snprintf(fs_b9, sizeof(fs_b9), "%.200s/mock_fs_b9", base_tmp);
        snprintf(hi_dir, sizeof(hi_dir), "%s/data/log/hilog", fs_b9);
        snprintf(out9, sizeof(out9), "%s/data/media/0/Download/DijunLogs", fs_b9);
        (void)mkdir_p_test(hi_dir);
        snprintf(p9, sizeof(p9), "%s/data/media/0/Download", fs_b9);
        (void)mkdir_p_test(p9);

        /* Bomb: 650 KiB with secret at start, limit set to 512 KiB */
        size_t bomb_sz = 650U * 1024U;
        char *bomb = (char *)malloc(bomb_sz);
        memset(bomb, 'B', bomb_sz);
        memcpy(bomb, "imei=861234567890123\n", 21U);
        snprintf(p9, sizeof(p9), "%s/hilog.001_bomb.gz", hi_dir);
        CHECK(write_gz_file(p9, bomb, bomb_sz) == 0, "B9 bomb gz created");
        free(bomb);

        /* Concatenated 2-member gz: member 1 = exact 32768 B, member 2 = secret + marker */
        char *m1 = (char *)malloc(32768U);
        memset(m1, 'M', 32767U);
        m1[32767] = '\n';
        char p9_m1[448], p9_m2[448];
        snprintf(p9_m1, sizeof(p9_m1), "%s/m1.gz", base_tmp);
        snprintf(p9_m2, sizeof(p9_m2), "%s/m2.gz", base_tmp);
        CHECK(write_gz_file(p9_m1, m1, 32768U) == 0, "B9 member1 gz created");
        const char *m2_txt = "CONCAT_MEMBER2_OK phone=13855556666\n";
        CHECK(write_gz_file(p9_m2, m2_txt, strlen(m2_txt)) == 0, "B9 member2 gz created");
        free(m1);

        snprintf(p9, sizeof(p9), "%s/hilog.002_concat.gz", hi_dir);
        int cfd = open(p9, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        CHECK(cfd >= 0, "B9 concat gz fd ok");
        if (cfd >= 0) {
            const char *parts[2] = { p9_m1, p9_m2 };
            for (int k = 0; k < 2; ++k) {
                int rfd = open(parts[k], O_RDONLY | O_CLOEXEC);
                uint8_t tmpb[4096];
                ssize_t nr;
                while (rfd >= 0 && (nr = read(rfd, tmpb, sizeof(tmpb))) > 0) {
                    (void)write(cfd, tmpb, (size_t)nr);
                }
                if (rfd >= 0) close(rfd);
            }
            close(cfd);
        }

        dijun_collector_cfg_t cfg9 = cfg;
        snprintf(cfg9.fs_root, sizeof(cfg9.fs_root), "%.255s", fs_b9);
        snprintf(cfg9.out_dir, sizeof(cfg9.out_dir), "%.255s", out9);
        cfg9.dmesg_override[0] = '\0';
        cfg9.max_gz_inflate_file = 512U * 1024U;
        cfg9.max_gz_inflate_total = 600U * 1024U; /* If bomb poisoned budget, concat would fail! */
        clk.wall_sec += 10;
        CHECK(dijun_collector_export(&cfg9, DIJUN_TIER_FULL, &res) == 0, "B9 export succeeds");
        /* Only the 1 phone from concat should be counted, NOT the IMEI from rejected bomb! */
        CHECK(res.san.counts[SAN_CAT_IMEI] == 0ULL && res.san.counts[SAN_CAT_PHONE] == 1ULL,
              "B9 rejected bomb did NOT poison redaction stats");
        tar = inflate_targz_all(res.archive_path, &tlen);
        CHECK(tar != NULL, "B9 tar valid");
        if (tar) {
            CHECK(!tar_has_entry(tar, tlen, "hilog/hilog.001_bomb", NULL, NULL),
                  "B9 bomb excluded fail-closed");
            const uint8_t *cd = NULL; size_t csz = 0U;
            CHECK(tar_has_entry(tar, tlen, "hilog/hilog.002_concat", &cd, &csz) &&
                  buf_contains_bytes(cd, csz, "CONCAT_MEMBER2_OK") &&
                  !buf_contains_bytes(cd, csz, "13855556666"),
                  "B9 2-member concat gz past 32KiB boundary decoded and sanitized");
            free(tar);
        }
    }

    /* B10: b000031 const.dijun.build.version priority, category-targeted diagnostics,
     * hard denylist (location_keys*, secret, keystore, .key/.pem, eeprom), & top-level SUMMARY.txt */
    {
        char fs10[320], out10[320], st10[320], p10[512];
        snprintf(fs10, sizeof(fs10), "%s/mock_fs_b10", base_tmp);
        snprintf(out10, sizeof(out10), "%s/mock_fs_b10/data/media/0/Download/DijunLogs", base_tmp);
        snprintf(st10, sizeof(st10), "%s/agent_state_b10", base_tmp);
        populate_mock_fs(fs10);
        (void)mkdir_p_test(st10);

        const char *extra_dirs[] = {
            "vendor/etc/param",
            "sys/fs/selinux",
            "data/vendor/display",
            "data/vendor/audio",
            "data/vendor/gnss",
            "data/dijun-sidecar/data_vendor/camera/offlinelog",
            "data/vendor/dijun/camera"
        };
        for (size_t i = 0U; i < sizeof(extra_dirs) / sizeof(extra_dirs[0]); ++i) {
            snprintf(p10, sizeof(p10), "%s/%s", fs10, extra_dirs[i]);
            (void)mkdir_p_test(p10);
        }
        snprintf(p10, sizeof(p10), "%s/vendor/etc/param/dijun_core.para", fs10);
        const char *core_para = "const.dijun.build.version=dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031\n";
        (void)write_file_str(p10, core_para, strlen(core_para));

        snprintf(p10, sizeof(p10), "%s/sys/fs/selinux/enforce", fs10);
        (void)write_file_str(p10, "1\n", 2U);

        snprintf(p10, sizeof(p10), "%s/data/vendor/display/display_color_runtime.state", fs10);
        (void)write_file_str(p10, "cie2015_active=1\nambient_cct_k=5400\n", 36U);
        snprintf(p10, sizeof(p10), "%s/data/vendor/display/ambient_cct.state", fs10);
        (void)write_file_str(p10, "cct_k=5400\n", 11U);
        snprintf(p10, sizeof(p10), "%s/data/vendor/display/mi_disp_policy.conf", fs10);
        (void)write_file_str(p10, "cie2015_enable=1\n", 17U);

        snprintf(p10, sizeof(p10), "%s/data/vendor/audio_vdi_diag.log", fs10);
        (void)write_file_str(p10, "audio_vdi_ok=1 spk_db=0.0\n", 26U);
        snprintf(p10, sizeof(p10), "%s/data/vendor/audio/audio_runtime.state", fs10);
        (void)write_file_str(p10, "spatial_dap_dax3=2\n", 13U);

        snprintf(p10, sizeof(p10), "%s/data/vendor/sensor_bridge_diag.log", fs10);
        (void)write_file_str(p10, "sensor_bridge=ok amap_key=SECRET_AMAP_B10\n", 42U);

        snprintf(p10, sizeof(p10), "%s/data/dijun-sidecar/data_vendor/camera/offlinelog/MiCam_Debug_MiviErrorInfoDump.txt", fs10);
        (void)write_file_str(p10, "mivi_diag=ok sensor_fuse_id=0123456789abcdef9988\n", 49U);

        /* Hard-denied sensitive files inside collected subtrees (MUST NEVER appear in output) */
        const char *hard_deny_files[] = {
            "data/vendor/gnss/location_keys.json",
            "data/vendor/gnss/location_keys.json.default",
            "data/vendor/gnss/loc_ap_cache.json",
            "data/vendor/gnss/loc_anon_ids.json",
            "data/vendor/gnss/wifi_scan.txt",
            "data/vendor/gnss/cell_info.txt",
            "data/vendor/dijun/location_keys.json",
            "data/vendor/dijun/loc_ap_cache.json",
            "data/vendor/dijun/my_secret.txt",
            "data/vendor/dijun/app_keystore.conf",
            "data/vendor/dijun/priv.key",
            "data/vendor/dijun/cert.pem",
            "data/vendor/dijun/local_nlp_cache.json",
            "data/dijun-sidecar/data_vendor/camera/offlinelog/OVX9100_EEPROM.backup_aabbccdd1122.data"
        };
        for (size_t i = 0U; i < sizeof(hard_deny_files) / sizeof(hard_deny_files[0]); ++i) {
            snprintf(p10, sizeof(p10), "%s/%s", fs10, hard_deny_files[i]);
            const char *can = "HARD_DENY_LOCATION_KEYS_SECRET_CANARY\n";
            (void)write_file_str(p10, can, strlen(can));
        }

        dijun_collector_cfg_t cfg10 = cfg;
        snprintf(cfg10.fs_root, sizeof(cfg10.fs_root), "%.255s", fs10);
        snprintf(cfg10.out_dir, sizeof(cfg10.out_dir), "%.255s", out10);
        snprintf(cfg10.state_dir, sizeof(cfg10.state_dir), "%.255s", st10);

        char rv10[128] = "";
        dijun_collector_read_rom_version(&cfg10, rv10, sizeof(rv10));
        CHECK(strcmp(rv10, "dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031") == 0,
              "B10 const.dijun.build.version takes priority over zz_about_device_dijun.para");

        /* Display category minimal export includes display runtime state & SUMMARY.txt */
        clk.wall_sec += 10;
        CHECK(dijun_collector_export_ex(&cfg10, DIJUN_TIER_MINIMAL, DIJUN_CAT_DISPLAY, &res) == 0,
              "B10 minimal+display export succeeds");
        CHECK(res.category == DIJUN_CAT_DISPLAY, "B10 result category is display");
        tar = inflate_targz_all(res.archive_path, &tlen);
        CHECK(tar != NULL, "B10 display tar valid");
        if (tar) {
            const uint8_t *sd = NULL; size_t ssz = 0U;
            CHECK(tar_has_entry(tar, tlen, "SUMMARY.txt", &sd, &ssz), "B10 has top-level SUMMARY.txt");
            if (sd) {
                CHECK(buf_contains_bytes(sd, ssz, "dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031"),
                      "B10 SUMMARY.txt contains exact Build ID");
                CHECK(buf_contains_bytes(sd, ssz, "problem_category=display"),
                      "B10 SUMMARY.txt records problem_category=display");
                CHECK(buf_contains_bytes(sd, ssz, "selinux_mode=enforcing"),
                      "B10 SUMMARY.txt records selinux_mode=enforcing");
                CHECK(buf_contains_bytes(sd, ssz, "pstore_ramoops_files="),
                      "B10 SUMMARY.txt records pstore status");
                CHECK(buf_contains_bytes(sd, ssz, "faultlogger_recent_count="),
                      "B10 SUMMARY.txt records faultlogger count");
                char want_pf[64];
                uint32_t actual_tar_cnt = tar_count_entries(tar, tlen);
                snprintf(want_pf, sizeof(want_pf), "packed_files=%u\n", actual_tar_cnt);
                CHECK(buf_contains_bytes(sd, ssz, want_pf),
                      "B10 (A-P1-2) SUMMARY.txt packed_files matches exact tar member count");
            }
            CHECK(tar_has_entry(tar, tlen, "vendor_display/display_color_runtime.state", NULL, NULL),
                  "B10 display category collects display_color_runtime.state");
            CHECK(tar_has_entry(tar, tlen, "vendor_display/ambient_cct.state", NULL, NULL),
                  "B10 display category collects ambient_cct.state");
            CHECK(tar_has_entry(tar, tlen, "vendor_display/mi_disp_policy.conf", NULL, NULL),
                  "B10 display category collects mi_disp_policy.conf");
            CHECK(!buf_contains_bytes(tar, tlen, "HARD_DENY_LOCATION_KEYS_SECRET_CANARY"),
                  "B10 zero hard-denied secret bytes in display archive");
            free(tar);
        }

        /* Camera category collects MiCam_Debug_MiviErrorInfoDump.txt & redacts FuseID, blocks EEPROM .data */
        clk.wall_sec += 2;
        CHECK(dijun_collector_export_ex(&cfg10, DIJUN_TIER_MINIMAL, DIJUN_CAT_CAMERA, &res) == 0,
              "B10 minimal+camera export succeeds");
        tar = inflate_targz_all(res.archive_path, &tlen);
        CHECK(tar != NULL, "B10 camera tar valid");
        if (tar) {
            CHECK(tar_has_entry(tar, tlen, "sidecar_camera/offlinelog/MiCam_Debug_MiviErrorInfoDump.txt", NULL, NULL),
                  "B10 camera category collects MiCam_Debug_MiviErrorInfoDump.txt");
            CHECK(!buf_contains_bytes(tar, tlen, "0123456789abcdef9988"),
                  "B10 camera FuseID redacted");
            CHECK(!buf_contains_bytes(tar, tlen, "HARD_DENY_LOCATION_KEYS_SECRET_CANARY"),
                  "B10 camera archive blocks EEPROM/location_keys secrets");
            free(tar);
        }

        /* Audio & GNSS categories collect audio_vdi_diag.log & sensor_bridge_diag.log while blocking location_keys* */
        clk.wall_sec += 2;
        CHECK(dijun_collector_export_ex(&cfg10, DIJUN_TIER_MINIMAL, DIJUN_CAT_AUDIO, &res) == 0,
              "B10 minimal+audio export succeeds");
        tar = inflate_targz_all(res.archive_path, &tlen);
        CHECK(tar != NULL && tar_has_entry(tar, tlen, "vendor_audio/audio_vdi_diag.log", NULL, NULL),
              "B10 audio category collects audio_vdi_diag.log");
        free(tar);

        clk.wall_sec += 2;
        CHECK(dijun_collector_export_ex(&cfg10, DIJUN_TIER_FULL, DIJUN_CAT_GNSS, &res) == 0,
              "B10 full+gnss export succeeds");
        tar = inflate_targz_all(res.archive_path, &tlen);
        CHECK(tar != NULL, "B10 full+gnss tar valid");
        if (tar) {
            CHECK(tar_has_entry(tar, tlen, "vendor_gnss/sensor_bridge_diag.log", NULL, NULL),
                  "B10 gnss category collects sensor_bridge_diag.log");
            CHECK(!buf_contains_bytes(tar, tlen, "SECRET_AMAP_B10"),
                  "B10 amap_key redacted inside sensor_bridge_diag.log");
            CHECK(!buf_contains_bytes(tar, tlen, "HARD_DENY_LOCATION_KEYS_SECRET_CANARY"),
                  "B10 full+gnss archive strictly excludes location_keys* and secrets");
            free(tar);
        }

        /* B11: HEALTH_SUMMARY, LIST_EXPORTS & DELETE_EXPORT (including traversal/symlink rejection) */
        dijun_health_summary_t hs;
        CHECK(dijun_collector_health_summary(&cfg10, &hs) == 0, "B11 health summary succeeds");
        CHECK(strcmp(hs.rom_version, "dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031") == 0,
              "B11 health summary returns exact Build ID");
        CHECK(strcmp(hs.selinux_mode, "enforcing") == 0, "B11 health summary selinux=enforcing");
        CHECK(hs.pstore_count >= 1U && hs.faultlogger_count >= 1U, "B11 health summary detects pstore & faultlogger");
        CHECK(hs.free_bytes > 0ULL && strlen(hs.kernel_version) > 0U, "B11 health summary has kernel & freeBytes");

        dijun_export_list_t elist;
        CHECK(dijun_collector_list_exports(&cfg10, &elist) == 0 && elist.count >= 4U,
              "B11 list_exports enumerates generated dijun-logs-*.tar.gz archives");

        /* Security rejections on delete_export */
        dijun_delete_export_res_t dres;
        CHECK(dijun_collector_delete_export(&cfg10, "../outside_secret/passwd.txt", &dres) == -EINVAL,
              "B11 delete_export rejects ../ traversal -EINVAL");
        CHECK(dijun_collector_delete_export(&cfg10, "sub/dijun-logs-minimal-20261221.tar.gz", &dres) == -EINVAL,
              "B11 delete_export rejects slash in name -EINVAL");
        CHECK(dijun_collector_delete_export(&cfg10, "not-a-log-archive.tar.gz", &dres) == -EINVAL,
              "B11 delete_export rejects non-allowlisted archive prefix -EINVAL");
        /* A-P1-2: Reject dirty tails / embedded CR/LF / oversized plain-text names */
        {
            char dirty1[192], dirty2[192], dirty3[192], over_nm[180];
            snprintf(dirty1, sizeof(dirty1), "%s\nextra_garbage", elist.items[0].name);
            snprintf(dirty2, sizeof(dirty2), "%s\r\n", elist.items[0].name);
            snprintf(dirty3, sizeof(dirty3), "\n%s", elist.items[0].name);
            memset(over_nm, 'a', sizeof(over_nm) - 1U);
            over_nm[sizeof(over_nm) - 1U] = '\0';
            CHECK(dijun_collector_delete_export(&cfg10, dirty1, &dres) == -EINVAL,
                  "B11 (A-P1-2) delete_export rejects newline dirty tail -EINVAL");
            CHECK(dijun_collector_delete_export(&cfg10, dirty2, &dres) == -EINVAL,
                  "B11 (A-P1-2) delete_export rejects trailing CRLF -EINVAL");
            CHECK(dijun_collector_delete_export(&cfg10, dirty3, &dres) == -EINVAL,
                  "B11 (A-P1-2) delete_export rejects leading LF -EINVAL");
            CHECK(dijun_collector_delete_export(&cfg10, over_nm, &dres) == -EINVAL,
                  "B11 (A-P1-2) delete_export rejects oversized filename -EINVAL");
        }
        snprintf(p10, sizeof(p10), "%s/outside_secret/passwd.txt", fs10);
        CHECK(access(p10, F_OK) == 0, "B11 outside_secret/passwd.txt remains completely untouched");

        char sym_arc[512];
        snprintf(sym_arc, sizeof(sym_arc), "%s/dijun-logs-minimal-symlink.tar.gz", out10);
        snprintf(p10, sizeof(p10), "%s/outside_secret/passwd.txt", fs10);
        (void)symlink(p10, sym_arc);
        CHECK(dijun_collector_delete_export(&cfg10, "dijun-logs-minimal-symlink.tar.gz", &dres) == -ELOOP,
              "B11 delete_export rejects symlink with -ELOOP");
        (void)unlink(sym_arc);

        /* Valid delete of first listed archive */
        char target_name[128];
        snprintf(target_name, sizeof(target_name), "%s", elist.items[0].name);
        uint32_t before_cnt = elist.count;
        CHECK(dijun_collector_delete_export(&cfg10, target_name, &dres) == 0 &&
              dres.freed_bytes > 0ULL && strcmp(dres.deleted_name, target_name) == 0,
              "B11 delete_export deletes valid archive and reports freed_bytes");
        CHECK(dijun_collector_list_exports(&cfg10, &elist) == 0 && elist.count == before_cnt - 1U,
              "B11 list_exports reflects deleted archive immediately");
    }
}

/* ==================== SUITE C: SO_PEERCRED & control_bridge Fail-Closed IPC ==================== */
typedef struct {
    dijun_peer_cred_t cred;
    int               fail_cred;
    char              peer_sec[128];
    int               fail_sec;
} mock_peer_ctx_t;

static int mock_peer_cred_cb(int fd, dijun_peer_cred_t *out, void *ctx) {
    (void)fd;
    mock_peer_ctx_t *mc = (mock_peer_ctx_t *)ctx;
    if (mc->fail_cred) return -EACCES;
    *out = mc->cred;
    return 0;
}

static int mock_peer_sec_cb(int fd, char *sec_out, size_t sec_cap, void *ctx) {
    (void)fd;
    mock_peer_ctx_t *mc = (mock_peer_ctx_t *)ctx;
    if (mc->fail_sec || mc->peer_sec[0] == '\0') return -EACCES;
    snprintf(sec_out, sec_cap, "%s", mc->peer_sec);
    return 0;
}

static void create_mock_proc_pid(const char *proc_root, pid_t pid, uid_t uid,
                                 const char *cmdline, uint64_t starttime) {
    char d[320], p[384], buf[512];
    snprintf(d, sizeof(d), "%s/%ld", proc_root, (long)pid);
    (void)mkdir_p_test(d);

    snprintf(p, sizeof(p), "%s/status", d);
    int n = snprintf(buf, sizeof(buf), "Name:\tapp\nUid:\t%u\t%u\t%u\t%u\n",
                     (unsigned)uid, (unsigned)uid, (unsigned)uid, (unsigned)uid);
    (void)write_file_str(p, buf, (size_t)n);

    snprintf(p, sizeof(p), "%s/cmdline", d);
    (void)write_file_str(p, cmdline, strlen(cmdline) + 1U);

    snprintf(p, sizeof(p), "%s/stat", d);
    n = snprintf(buf, sizeof(buf),
                 "%ld (app) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 %llu 0 0\n",
                 (long)pid, (unsigned long long)starttime);
    (void)write_file_str(p, buf, (size_t)n);
}

static void *server_thread_fn(void *arg) {
    (void)dijun_agent_server_run((dijun_agent_server_t *)arg);
    return NULL;
}

static void test_suite_c_peercred_and_bridge(const char *base_tmp) {
    /* C1: SO_PEERCRED policy unit tests via socketpair + mock /proc */
    char mproc[320];
    snprintf(mproc, sizeof(mproc), "%s/mock_proc", base_tmp);
    (void)mkdir_p_test(mproc);

    create_mock_proc_pid(mproc, 4201, 20010042U, "org.paeoniaos.device.services", 998877ULL);
    create_mock_proc_pid(mproc, 4202, 20010043U, "org.paeoniaos.device.services.evil", 998878ULL);
    create_mock_proc_pid(mproc, 4203, 20010099U, "org.paeoniaos.device.services", 998879ULL); /* PID reuse: status uid != cred uid */
    create_mock_proc_pid(mproc, 4204, 12345U, "org.paeoniaos.device.services", 998880ULL);     /* Non-OHOS rogue uid */
    create_mock_proc_pid(mproc, 4205, 20017U, "org.paeoniaos.device.services", 998881ULL);     /* Real OHOS user-0 singleton system app UID */
    create_mock_proc_pid(mproc, 4206, 20020042U, "org.paeoniaos.device.services:SettingsMenuExtAbility", 998882ULL); /* Stage-model ext process */
    create_mock_proc_pid(mproc, 4207, 20020042U, "org.paeoniaos.device.services:", 998883ULL); /* Empty ext suffix */
    create_mock_proc_pid(mproc, 4208, 20020042U, "org.paeoniaos.device.services:bad/path", 998884ULL); /* Invalid ext chars */
    create_mock_proc_pid(mproc, 4209, 2000U, "org.paeoniaos.device.services", 998885ULL);      /* shell UID */
    create_mock_proc_pid(mproc, 4210, 1000U, "org.paeoniaos.device.services", 998886ULL);      /* system UID */
    create_mock_proc_pid(mproc, 4211, 20010044U, "com.dijun.control", 998887ULL);            /* Retired legacy bundle MUST be rejected */

    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0, "C1 socketpair created");
    mock_peer_ctx_t mctx = {{0, 0, 0}, 0, "u:r:system_basic_hap:s0", 0};
    dijun_peer_policy_t pol;
    dijun_peer_policy_defaults(&pol);
    snprintf(pol.proc_root, sizeof(pol.proc_root), "%.255s", mproc);
    pol.peer_cred_fn = mock_peer_cred_cb;
    pol.peer_cred_ctx = &mctx;
    pol.peer_sec_fn = mock_peer_sec_cb;
    pol.peer_sec_ctx = &mctx;

    dijun_peer_cred_t outc;
    char reason[128];

    /* Valid org.paeoniaos.device.services */
    mctx.cred = (dijun_peer_cred_t){ 4201, 20010042U, 20010042U };
    CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
          "C1 valid org.paeoniaos.device.services authorized");

    /* Spoofed suffix cmdline */
    mctx.cred = (dijun_peer_cred_t){ 4202, 20010043U, 20010043U };
    CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "C1 spoofed cmdline rejected -EACCES");

    /* PID reuse UID mismatch */
    mctx.cred = (dijun_peer_cred_t){ 4203, 20010042U, 20010042U };
    CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "C1 PID reuse status UID mismatch rejected -EACCES");

    /* Rogue UID outside OHOS app range */
    mctx.cred = (dijun_peer_cred_t){ 4204, 12345U, 12345U };
    CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "C1 rogue UID rejected -EACCES");

    /* Invalid PID <= 0 */
    mctx.cred = (dijun_peer_cred_t){ 0, 20010042U, 20010042U };
    CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "C1 PID=0 rejected -EACCES");

    /* Real OHOS user-0 singleton system app UID (20000..65535) */
    mctx.cred = (dijun_peer_cred_t){ 4205, 20017U, 20017U };
    CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
          "C1 user-0 singleton system app UID 20017 authorized");

    /* Stage-model extension process <bundle>:<ext> */
    mctx.cred = (dijun_peer_cred_t){ 4206, 20020042U, 20020042U };
    CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
          "C1 Stage-model extension process org.paeoniaos.device.services:SettingsMenuExtAbility authorized");

    /* Malformed extension suffixes & shell/system UIDs rejected */
    mctx.cred = (dijun_peer_cred_t){ 4207, 20020042U, 20020042U };
    CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "C1 empty ext suffix rejected -EACCES");
    mctx.cred = (dijun_peer_cred_t){ 4208, 20020042U, 20020042U };
    CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "C1 invalid ext suffix char rejected -EACCES");
    mctx.cred = (dijun_peer_cred_t){ 4209, 2000U, 2000U };
    CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "C1 shell UID 2000 rejected -EACCES");
    mctx.cred = (dijun_peer_cred_t){ 4210, 1000U, 1000U };
    CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "C1 system UID 1000 rejected -EACCES");
    mctx.cred = (dijun_peer_cred_t){ 4211, 20010044U, 20010044U };
    CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
          "C1 retired legacy com.dijun.control rejected -EACCES");

    /* C1b: All 13 allowlisted org.paeoniaos.device.services extension processes + instance suffixes */
    {
        static const char *const kAllowedExts[] = {
            "org.paeoniaos.device.services:sys/commonUI",
            "org.paeoniaos.device.services:SettingsMenuExtAbility",
            "org.paeoniaos.device.services:SettingsUIExtAbility",
            "org.paeoniaos.device.services:SystemToolsExtAbility",
            "org.paeoniaos.device.services:SystemToolsExtAbility:12",
            "org.paeoniaos.device.services:QuickControlTileExtAbility",
            "org.paeoniaos.device.services:DisplayColorExtAbility",
            "org.paeoniaos.device.services:BatteryExtAbility",
            "org.paeoniaos.device.services:AudioHapticsExtAbility",
            "org.paeoniaos.device.services:PrivacyPurifyExtAbility",
            "org.paeoniaos.device.services:AndroidCompatExtAbility",
            "org.paeoniaos.device.services:PowerDialogExtAbility",
            "org.paeoniaos.device.services:GameBridgeExtAbility",
            "org.paeoniaos.device.services:TouchAssistExtAbility"
        };
        for (size_t i = 0U; i < sizeof(kAllowedExts) / sizeof(kAllowedExts[0]); ++i) {
            pid_t ep = (pid_t)(4300 + (int)i);
            create_mock_proc_pid(mproc, ep, 20020055U, kAllowedExts[i], 999100ULL + i);
            mctx.cred = (dijun_peer_cred_t){ ep, 20020055U, 20020055U };
            CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
                  kAllowedExts[i]);
        }

        /* Unauthorized extension suffix & extra argv MUST be rejected */
        create_mock_proc_pid(mproc, 4350, 20020055U, "org.paeoniaos.device.services:EvilExtAbility", 999200ULL);
        mctx.cred = (dijun_peer_cred_t){ 4350, 20020055U, 20020055U };
        CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
              "C1b unknown extension EvilExtAbility rejected -EACCES");

        /* C1c: Fail-Closed SO_PEERSEC enforcement */
        pol.require_peersec = 1;
        pol.require_peersec_for_root = 1;

        mctx.cred = (dijun_peer_cred_t){ 4303, 20020055U, 20020055U }; /* SystemToolsExtAbility */
        snprintf(mctx.peer_sec, sizeof(mctx.peer_sec), "u:r:system_basic_hap:s0");
        mctx.fail_sec = 0;
        CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
              "C1c SO_PEERSEC u:r:system_basic_hap:s0 authorized");

        snprintf(mctx.peer_sec, sizeof(mctx.peer_sec), "o:r:system_basic_hap:s0:c100.c105");
        CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
              "C1c SO_PEERSEC o:r:system_basic_hap:s0:c100.c105 authorized");

        snprintf(mctx.peer_sec, sizeof(mctx.peer_sec), "u:r:dijun_control_hap:s0");
        CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
              "C1c SO_PEERSEC u:r:dijun_control_hap:s0 authorized");

        snprintf(mctx.peer_sec, sizeof(mctx.peer_sec), "u:r:normal_hap:s0");
        CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
              "C1c SO_PEERSEC u:r:normal_hap:s0 rejected -EACCES");

        snprintf(mctx.peer_sec, sizeof(mctx.peer_sec), "u:r:system_basic_hap:s0:c105.c100");
        CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
              "C1c SO_PEERSEC reversed MLS range rejected -EACCES");

        mctx.fail_sec = 1;
        CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
              "C1c SO_PEERSEC read failure fails closed -EACCES");

        /* Root caller SO_PEERSEC allow vs reject */
        create_mock_proc_pid(mproc, 4360, 0U, "/system/bin/sh", 999300ULL);
        mctx.cred = (dijun_peer_cred_t){ 4360, 0U, 0U };
        mctx.fail_sec = 0;
        snprintf(mctx.peer_sec, sizeof(mctx.peer_sec), "u:r:omnisu_root:s0");
        CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == 0,
              "C1c root SO_PEERSEC u:r:omnisu_root:s0 authorized");

        snprintf(mctx.peer_sec, sizeof(mctx.peer_sec), "u:r:untrusted_root_dom:s0");
        CHECK(dijun_verify_peer_socket(sv[0], &pol, &outc, reason, sizeof(reason)) == -EACCES,
              "C1c root SO_PEERSEC unknown domain rejected -EACCES");
    }

    close(sv[0]);
    close(sv[1]);

    /* C2: control_bridge Fail-Closed when socket is missing (ZERO fake-0 success!) */
    char missing_sock[100];
    snprintf(missing_sock, sizeof(missing_sock), "%s/nonexistent.sock", base_tmp);
    ctrl_bridge_set_socket_path(missing_sock);

    char msg[256] = "";
    int rc = ctrl_bridge_dispatch_package_install("/storage/media/100/local/files/test.hap", msg, sizeof(msg));
    CHECK(rc < 0, "C2 missing socket installPackage returns negative Fail-Closed rc (NOT 0!)");
    CHECK(strstr(msg, "已登记安装包分发请求") == NULL && strlen(msg) > 0U,
          "C2 fake-success message completely removed");

    /* Bad URI / traversal / injection / non-package extension rejected before socket */
    CHECK(ctrl_bridge_dispatch_package_install("/data/../etc/passwd.hap", msg, sizeof(msg)) < 0,
          "C2 traversal install URI rejected");
    CHECK(ctrl_bridge_dispatch_package_install("/data/app;id.hap", msg, sizeof(msg)) < 0,
          "C2 shell injection install URI rejected");
    CHECK(ctrl_bridge_dispatch_package_install("/data/not_a_pkg.sh", msg, sizeof(msg)) < 0,
          "C2 non-package extension rejected");

    CHECK(ctrl_bridge_set_battery(80, 1, 1, 90, 1, 0) < 0,
          "C2 set_battery fails closed when socket absent (zero direct .conf write)");
    CHECK(ctrl_bridge_arm_reboot_target(1, "", msg, sizeof(msg)) < 0,
          "C2 arm_reboot fails closed when socket absent (zero direct misc write)");

    /* C3: Live AF_UNIX server + control_bridge end-to-end + idle auto-exit (zero 4Hz polling) */
    char sock_p[100];
    snprintf(sock_p, sizeof(sock_p), "%s/agent_c3.sock", base_tmp);
    int lfd = dijun_agent_bind_unix_socket(sock_p, 0660);
    CHECK(lfd >= 0, "C3 bind unix socket ok");

    dijun_agent_cfg_t acfg;
    dijun_agent_cfg_defaults(&acfg);
    snprintf(acfg.collector.fs_root, sizeof(acfg.collector.fs_root), "%s/mock_fs", base_tmp);
    snprintf(acfg.collector.out_dir, sizeof(acfg.collector.out_dir), "%s/mock_fs/data/media/0/Download/DijunLogs", base_tmp);
    snprintf(acfg.collector.state_dir, sizeof(acfg.collector.state_dir), "%s/agent_state_c3", base_tmp);
    snprintf(acfg.collector.dmesg_override, sizeof(acfg.collector.dmesg_override), "dmesg_mock.txt");
    acfg.collector.min_free_bytes = 1024ULL * 1024ULL;
    acfg.policy.has_explicit_uid = 1;
    acfg.policy.explicit_uid = geteuid();
    acfg.policy.require_cmdline_for_explicit = 0; /* host test binary argv[0] is test executable */
    acfg.idle_timeout_ms = 5000U;

    dijun_agent_server_t *srv = dijun_agent_server_create(&acfg, lfd, 1);
    CHECK(srv != NULL, "C3 server created");
    pthread_t sth;
    CHECK(pthread_create(&sth, NULL, server_thread_fn, srv) == 0, "C3 server thread started");

    /* B-P0-1: Use SEPARATE log vs ctrl socket paths!
     * ctrl_sock deliberately points to a nonexistent path so ANY misrouted
     * log opcode (especially HEALTH_SUMMARY=20, LIST_EXPORTS=21, DELETE_EXPORT=22)
     * would immediately fail instead of being masked by a shared socket path. */
    char absent_ctrl_sock[128];
    snprintf(absent_ctrl_sock, sizeof(absent_ctrl_sock), "%s/ctrl_absent_b_p0_1.sock", base_tmp);
    ctrl_bridge_set_log_socket_path(sock_p);
    ctrl_bridge_set_ctrl_socket_path(absent_ctrl_sock);

    char jbuf[24576];
    /* B-P1-2: Empty/oversized args MUST populate valid error JSON (NEVER empty -> -125!) */
    jbuf[0] = '\0';
    CHECK(ctrl_bridge_log_estimate_ex("", NULL, jbuf, sizeof(jbuf)) == -EINVAL &&
          strstr(jbuf, "\"ok\":false") != NULL && strstr(jbuf, "\"code\":-22") != NULL,
          "C3 (B-P1-2) empty tier estimate fills -22 error JSON");
    jbuf[0] = '\0';
    CHECK(ctrl_bridge_log_export_ex("", NULL, jbuf, sizeof(jbuf)) == -EINVAL &&
          strstr(jbuf, "\"ok\":false") != NULL && strstr(jbuf, "\"code\":-22") != NULL,
          "C3 (B-P1-2) empty tier export fills -22 error JSON");
    jbuf[0] = '\0';
    CHECK(ctrl_bridge_log_delete_export("", jbuf, sizeof(jbuf)) == -EINVAL &&
          strstr(jbuf, "\"ok\":false") != NULL && strstr(jbuf, "\"code\":-22") != NULL,
          "C3 (B-P1-2) empty name delete fills -22 error JSON");
    {
        char big_nm[160];
        memset(big_nm, 'a', sizeof(big_nm) - 1U);
        big_nm[sizeof(big_nm) - 1U] = '\0';
        jbuf[0] = '\0';
        CHECK(ctrl_bridge_log_delete_export(big_nm, jbuf, sizeof(jbuf)) == -EMSGSIZE &&
              strstr(jbuf, "\"ok\":false") != NULL,
              "C3 (B-P1-2) oversized delete name returns -EMSGSIZE with error JSON");
    }

    CHECK(ctrl_bridge_log_ping(jbuf, sizeof(jbuf)) == 0 && strstr(jbuf, "\"readOnly\":true") != NULL,
          "C3 bridge log_ping ok on split sockets");
    CHECK(ctrl_bridge_log_estimate("full", jbuf, sizeof(jbuf)) == 0 && strstr(jbuf, "\"estMb\":") != NULL,
          "C3 bridge log_estimate(full) ok on split sockets");
    CHECK(ctrl_bridge_log_export("minimal", jbuf, sizeof(jbuf)) == 0 && strstr(jbuf, "\"archiveName\":\"dijun-logs-minimal-") != NULL,
          "C3 bridge log_export(minimal) ok on split sockets");
    CHECK(ctrl_bridge_log_start_record(jbuf, sizeof(jbuf)) == 0 && strstr(jbuf, "\"active\":true") != NULL,
          "C3 bridge log_start_record ok on split sockets");
    CHECK(ctrl_bridge_log_record_status(jbuf, sizeof(jbuf)) == 0 && strstr(jbuf, "\"active\":true") != NULL,
          "C3 bridge log_record_status ok on split sockets");
    CHECK(ctrl_bridge_log_stop_and_pack(jbuf, sizeof(jbuf)) == 0 && strstr(jbuf, "\"archiveName\":\"dijun-logs-record-") != NULL,
          "C3 bridge log_stop_and_pack ok on split sockets");
    CHECK(ctrl_bridge_log_export("full", jbuf, sizeof(jbuf)) == 0 && strstr(jbuf, "\"archiveName\":\"dijun-logs-full-") != NULL,
          "C3 bridge log_export(full) ok on split sockets");

    /* C3b (B-P0-1): New opcodes 20/21/22 MUST route to log_sock (NOT absent ctrl_sock!) */
    CHECK(ctrl_bridge_log_health_summary(jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"ok\":true") != NULL && strstr(jbuf, "\"romVersion\":") != NULL &&
          strstr(jbuf, "\"faultloggerCount\":") != NULL,
          "C3b (B-P0-1) log_health_summary(op=20) routes to log socket with ctrl socket absent");
    CHECK(ctrl_bridge_log_estimate_ex("full", "display", jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"category\":\"display\"") != NULL,
          "C3b bridge log_estimate_ex(full, display) ok");
    CHECK(ctrl_bridge_log_export_ex("minimal", "camera", jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"category\":\"camera\"") != NULL,
          "C3b bridge log_export_ex(minimal, camera) ok");
    CHECK(ctrl_bridge_log_start_record_ex("audio", jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"category\":\"audio\"") != NULL,
          "C3b bridge log_start_record_ex(audio) ok");
    CHECK(ctrl_bridge_log_cancel_record(jbuf, sizeof(jbuf)) == 0,
          "C3b bridge cancel audio record ok");
    CHECK(ctrl_bridge_log_list_exports(jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"items\":[") != NULL && strstr(jbuf, "dijun-logs-") != NULL,
          "C3b (B-P0-1) log_list_exports(op=21) routes to log socket with ctrl socket absent");
    CHECK(ctrl_bridge_log_delete_export("../evil.tar.gz", jbuf, sizeof(jbuf)) == -EINVAL,
          "C3b bridge log_delete_export rejects traversal -EINVAL");
    {
        CHECK(ctrl_bridge_log_list_exports(jbuf, sizeof(jbuf)) == 0, "C3b re-list exports ok");
        const char *nm = strstr(jbuf, "\"name\":\"");
        CHECK(nm != NULL, "C3b found archive name in list JSON");
        if (nm) {
            nm += 8;
            const char *ne = strchr(nm, '"');
            char del_name[128] = "";
            if (ne && (size_t)(ne - nm) < sizeof(del_name)) {
                memcpy(del_name, nm, (size_t)(ne - nm));
                del_name[ne - nm] = '\0';
            }
            CHECK(del_name[0] != '\0' &&
                  ctrl_bridge_log_delete_export(del_name, jbuf, sizeof(jbuf)) == 0 &&
                  strstr(jbuf, "\"ok\":true") != NULL,
                  "C3b (B-P0-1) log_delete_export(op=22) routes to log socket with ctrl socket absent");
        }
    }

    /* Verify privileged ctrl opcodes fail closed when ctrl socket is absent,
     * AND return -ENOTSUP if explicitly pointed at the read-only log agent. */
    CHECK(ctrl_bridge_set_battery(80, 1, 1, 90, 1, 0) < 0,
          "C3 (B-P0-1) privileged ctrl op fails closed when ctrl socket is absent");
    ctrl_bridge_set_ctrl_socket_path(sock_p);
    CHECK(ctrl_bridge_set_battery(80, 1, 1, 90, 1, 0) == -ENOTSUP,
          "C3 read-only agent rejects WRITE_CONF with -ENOTSUP");
    CHECK(ctrl_bridge_arm_reboot_target(1, "", msg, sizeof(msg)) == -ENOTSUP,
          "C3 read-only agent rejects ARM_REBOOT with -ENOTSUP");
    CHECK(ctrl_bridge_dispatch_package_install("/data/test.hap", msg, sizeof(msg)) == -ENOTSUP,
          "C3 read-only agent rejects INSTALL_PKG with -ENOTSUP");
    CHECK(ctrl_bridge_set_wave_h2_feature(1U, 1, jbuf, sizeof(jbuf)) == -ENOTSUP,
          "C3b read-only agent rejects WAVE_H2_DISPLAY with -ENOTSUP");
    ctrl_bridge_set_ctrl_socket_path(absent_ctrl_sock);

    dijun_agent_server_stop(srv);
    pthread_join(sth, NULL);
    dijun_agent_server_destroy(srv);
    (void)unlink(sock_p);

    /* C4: Zero 4Hz polling verification (idle auto-exit after 120ms in exactly 1 poll wakeup) */
    snprintf(sock_p, sizeof(sock_p), "%s/agent_idle.sock", base_tmp);
    lfd = dijun_agent_bind_unix_socket(sock_p, 0660);
    acfg.idle_timeout_ms = 120U;
    srv = dijun_agent_server_create(&acfg, lfd, 1);
    CHECK(dijun_agent_server_run(srv) == 0, "C4 idle server exits cleanly");
    uint64_t acc = 0, rej = 0, okc = 0, wake = 0;
    dijun_agent_server_get_stats(srv, &acc, &rej, &okc, &wake);
    CHECK(wake == 1ULL, "C4 zero 4Hz idle polling (exact 1 poll wakeup until auto-exit)");
    dijun_agent_server_destroy(srv);
    (void)unlink(sock_p);
}

/* ==================== SUITE D: Concurrent Stress & FD Leak Check ==================== */
typedef struct {
    int tid;
    int ok_cnt;
    int fail_cnt;
} stress_arg_t;

static void *stress_client_fn(void *arg) {
    stress_arg_t *sa = (stress_arg_t *)arg;
    char *jbuf = (char *)malloc(24576U);
    if (!jbuf) { sa->fail_cnt++; return NULL; }
    for (int i = 0; i < 6; ++i) {
        int rc = 0;
        switch ((sa->tid + i) % 7) {
        case 0:
            rc = ctrl_bridge_log_ping(jbuf, 24576U);
            if (rc == 0 && strstr(jbuf, "\"ok\":true")) sa->ok_cnt++; else sa->fail_cnt++;
            break;
        case 1:
            rc = ctrl_bridge_log_estimate("full", jbuf, 24576U);
            if (rc == 0 && strstr(jbuf, "\"ok\":true")) sa->ok_cnt++; else sa->fail_cnt++;
            break;
        case 2:
            rc = ctrl_bridge_log_record_status(jbuf, 24576U);
            if (rc == 0 && strstr(jbuf, "\"ok\":true")) sa->ok_cnt++; else sa->fail_cnt++;
            break;
        case 3:
            rc = ctrl_bridge_log_export("minimal", jbuf, 24576U);
            if (rc == 0 && strstr(jbuf, "\"ok\":true")) sa->ok_cnt++; else sa->fail_cnt++;
            break;
        case 4: {
            char msg[192] = "";
            rc = ctrl_bridge_dispatch_package_install("/data/app.hap", msg, sizeof(msg));
            if (rc == -ENOTSUP) sa->ok_cnt++; else sa->fail_cnt++;
            break;
        }
        case 5:
            rc = ctrl_bridge_log_start_record(jbuf, 24576U);
            if (rc == 0 && strstr(jbuf, "\"ok\":true")) sa->ok_cnt++; else sa->fail_cnt++;
            break;
        case 6:
            rc = ctrl_bridge_log_cancel_record(jbuf, 24576U);
            if (rc == 0 && strstr(jbuf, "\"ok\":true")) sa->ok_cnt++; else sa->fail_cnt++;
            break;
        default:
            break;
        }
    }
    free(jbuf);
    return NULL;
}

static void test_suite_d_concurrent_stress(const char *base_tmp) {
    int fd_before = count_open_fds();

    char sock_p[100];
    snprintf(sock_p, sizeof(sock_p), "%s/agent_stress.sock", base_tmp);
    int lfd = dijun_agent_bind_unix_socket(sock_p, 0660);
    CHECK(lfd >= 0, "D1 bind stress socket ok");

    dijun_agent_cfg_t acfg;
    dijun_agent_cfg_defaults(&acfg);
    snprintf(acfg.collector.fs_root, sizeof(acfg.collector.fs_root), "%s/mock_fs", base_tmp);
    snprintf(acfg.collector.out_dir, sizeof(acfg.collector.out_dir), "%s/mock_fs/data/media/0/Download/DijunLogs", base_tmp);
    snprintf(acfg.collector.state_dir, sizeof(acfg.collector.state_dir), "%s/agent_state_d", base_tmp);
    snprintf(acfg.collector.dmesg_override, sizeof(acfg.collector.dmesg_override), "dmesg_mock.txt");
    acfg.collector.min_free_bytes = 1024ULL * 1024ULL;
    acfg.policy.has_explicit_uid = 1;
    acfg.policy.explicit_uid = geteuid();
    acfg.policy.require_cmdline_for_explicit = 0;
    acfg.idle_timeout_ms = 10000U;
    acfg.max_workers = 8U;

    dijun_agent_server_t *srv = dijun_agent_server_create(&acfg, lfd, 1);
    pthread_t sth;
    CHECK(pthread_create(&sth, NULL, server_thread_fn, srv) == 0, "D1 stress server started");

    ctrl_bridge_set_socket_path(sock_p);
    pthread_t cths[8];
    stress_arg_t sargs[8];
    for (int i = 0; i < 8; ++i) {
        sargs[i].tid = i;
        sargs[i].ok_cnt = 0;
        sargs[i].fail_cnt = 0;
        CHECK(pthread_create(&cths[i], NULL, stress_client_fn, &sargs[i]) == 0, "D1 spawn client");
    }
    int tot_ok = 0, tot_fail = 0;
    for (int i = 0; i < 8; ++i) {
        pthread_join(cths[i], NULL);
        tot_ok += sargs[i].ok_cnt;
        tot_fail += sargs[i].fail_cnt;
    }
    CHECK(tot_ok == 48 && tot_fail == 0, "D1 all 48 concurrent client ops passed with 0 failures");

    dijun_agent_server_stop(srv);
    pthread_join(sth, NULL);
    dijun_agent_server_destroy(srv);
    (void)unlink(sock_p);

    int fd_after = count_open_fds();
    CHECK(fd_before >= 0 && fd_after == fd_before, "D1 fd_delta == 0 (zero file descriptor leaks)");
}

/* ==================== SUITE E: b000046-r5 Track 3A HMDFS Local Priority & Sanitized Diag ==================== */
static void test_suite_e_b000046_r5_hmdfs_priority_and_diag(const char *base_tmp) {
    int fd_before = count_open_fds();
    int non_root = (geteuid() != 0U);

    char fs_e1[256], fs_e2[256], p[384];
    snprintf(fs_e1, sizeof(fs_e1), "%s/mock_fs_e1_hmdfs", base_tmp);
    snprintf(fs_e2, sizeof(fs_e2), "%s/mock_fs_e2_fc", base_tmp);

    /* E1: HMDFS local view (/storage/media/100/local/files/Docs/Download) takes priority over
     * unwritable raw f2fs (/data/service/el2/100/hmdfs/account/files/Docs/Download) & cloud,
     * end-to-end through dijun_log_agent_server IPC + control_bridge. */
    char e1_m[384], e1_f2fs[384], e1_cld[384];
    snprintf(e1_m, sizeof(e1_m), "%s/storage/media/100/local/files/Docs/Download", fs_e1);
    snprintf(e1_f2fs, sizeof(e1_f2fs), "%s/data/service/el2/100/hmdfs/account/files/Docs/Download", fs_e1);
    snprintf(e1_cld, sizeof(e1_cld), "%s/storage/cloud/100/files/Docs/Download", fs_e1);
    CHECK(mkdir_p_test(e1_m) == 0 && mkdir_p_test(e1_f2fs) == 0 && mkdir_p_test(e1_cld) == 0,
          "E1 mkdir HMDFS local, raw f2fs, cloud Download");
    snprintf(p, sizeof(p), "%s/data/log/hilog", fs_e1);
    CHECK(mkdir_p_test(p) == 0, "E1 mkdir hilog");
    snprintf(p, sizeof(p), "%s/data/log/hilog/hilog.001.txt", fs_e1);
    CHECK(write_file_str(p, "2026-12-27 16:10:00.000 I/Test: r5 suite E line\n", 48U) == 0,
          "E1 write hilog");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/log_agent_state", fs_e1);
    CHECK(mkdir_p_test(p) == 0, "E1 mkdir state");
    if (non_root) CHECK(chmod(e1_f2fs, 0555) == 0, "E1 chmod 0555 raw f2fs Download");

    char sock_e1[128];
    snprintf(sock_e1, sizeof(sock_e1), "%s/agent_e1.sock", base_tmp);
    (void)unlink(sock_e1);
    int lfd1 = dijun_agent_bind_unix_socket(sock_e1, 0660);
    CHECK(lfd1 >= 0, "E1 bind agent socket");

    dijun_agent_cfg_t acfg1;
    dijun_agent_cfg_defaults(&acfg1);
    snprintf(acfg1.collector.fs_root, sizeof(acfg1.collector.fs_root), "%s", fs_e1);
    acfg1.collector.out_dir[0] = '\0';
    snprintf(acfg1.collector.state_dir, sizeof(acfg1.collector.state_dir), "%s/data/vendor/dijun/log_agent_state", fs_e1);
    acfg1.collector.force_fake_free_valid = 1;
    acfg1.collector.force_fake_free_bytes = 2ULL * 1024ULL * 1024ULL * 1024ULL;
    acfg1.policy.has_explicit_uid = 1;
    acfg1.policy.explicit_uid = geteuid();
    acfg1.policy.require_cmdline_for_explicit = 0;
    acfg1.idle_timeout_ms = 5000U;

    dijun_agent_server_t *srv1 = dijun_agent_server_create(&acfg1, lfd1, 1);
    CHECK(srv1 != NULL, "E1 create agent server");
    pthread_t sth1;
    int started1 = (srv1 != NULL && pthread_create(&sth1, NULL, server_thread_fn, srv1) == 0);
    CHECK(started1, "E1 start agent server");

    ctrl_bridge_set_socket_path(sock_e1);
    char jbuf[16384];
    memset(jbuf, 0, sizeof(jbuf));
    CHECK(ctrl_bridge_log_estimate("minimal", jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"ok\":true") != NULL &&
          strstr(jbuf, "\"enoughSpace\":true") != NULL &&
          strstr(jbuf, "/storage/media/100/local/files/Docs/Download/DijunLogs") != NULL,
          "E1 IPC estimate resolves HMDFS local view with enoughSpace=true");
    memset(jbuf, 0, sizeof(jbuf));
    CHECK(ctrl_bridge_log_export("minimal", jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"ok\":true") != NULL &&
          strstr(jbuf, "/storage/media/100/local/files/Docs/Download/DijunLogs/") != NULL,
          "E1 IPC export succeeds on HMDFS local view without raw f2fs -13");

    if (started1) {
        dijun_agent_server_stop(srv1);
        pthread_join(sth1, NULL);
    }
    if (srv1) dijun_agent_server_destroy(srv1);
    (void)unlink(sock_e1);
    if (non_root) (void)chmod(e1_f2fs, 0755);

    /* E2: Unwritable HMDFS local view fails closed over IPC with sanitized diag and zero path leakage */
    if (non_root) {
        char e2_m[384], e2_cld[384], e2_cld_leaf[384];
        snprintf(e2_m, sizeof(e2_m), "%s/storage/media/100/local/files/Docs/Download", fs_e2);
        snprintf(e2_cld, sizeof(e2_cld), "%s/storage/cloud/100/files/Docs/Download", fs_e2);
        snprintf(e2_cld_leaf, sizeof(e2_cld_leaf), "%s/DijunLogs", e2_cld);
        CHECK(mkdir_p_test(e2_m) == 0 && mkdir_p_test(e2_cld) == 0, "E2 mkdir FC fixtures");
        snprintf(p, sizeof(p), "%s/data/log/hilog", fs_e2);
        CHECK(mkdir_p_test(p) == 0, "E2 mkdir hilog");
        snprintf(p, sizeof(p), "%s/data/log/hilog/hilog.001.txt", fs_e2);
        CHECK(write_file_str(p, "2026-12-27 16:12:00.000 I/Test: r5 suite E2 line\n", 49U) == 0,
              "E2 write hilog");
        snprintf(p, sizeof(p), "%s/data/vendor/dijun/log_agent_state", fs_e2);
        CHECK(mkdir_p_test(p) == 0, "E2 mkdir state");
        CHECK(chmod(e2_m, 0555) == 0, "E2 chmod 0555 HMDFS local Download");

        char sock_e2[128];
        snprintf(sock_e2, sizeof(sock_e2), "%s/agent_e2.sock", base_tmp);
        (void)unlink(sock_e2);
        int lfd2 = dijun_agent_bind_unix_socket(sock_e2, 0660);
        CHECK(lfd2 >= 0, "E2 bind agent socket");

        dijun_agent_cfg_t acfg2 = acfg1;
        snprintf(acfg2.collector.fs_root, sizeof(acfg2.collector.fs_root), "%s", fs_e2);
        snprintf(acfg2.collector.state_dir, sizeof(acfg2.collector.state_dir), "%s/data/vendor/dijun/log_agent_state", fs_e2);
        dijun_agent_server_t *srv2 = dijun_agent_server_create(&acfg2, lfd2, 1);
        CHECK(srv2 != NULL, "E2 create agent server");
        pthread_t sth2;
        int started2 = (srv2 != NULL && pthread_create(&sth2, NULL, server_thread_fn, srv2) == 0);
        CHECK(started2, "E2 start agent server");

        ctrl_bridge_set_socket_path(sock_e2);
        memset(jbuf, 0, sizeof(jbuf));
        int erc = ctrl_bridge_log_export("minimal", jbuf, sizeof(jbuf));
        CHECK(erc == -EACCES &&
              strstr(jbuf, "\"ok\":false") != NULL &&
              strstr(jbuf, "cand=1") != NULL &&
              strstr(jbuf, "errno=13") != NULL &&
              strstr(jbuf, "mode=0555") != NULL &&
              strstr(jbuf, fs_e2) == NULL &&
              strstr(jbuf, "/storage/media/") == NULL,
              "E2 IPC export fails closed -EACCES with sanitized diag and zero absolute paths");

        struct stat st_c;
        CHECK(lstat(e2_cld_leaf, &st_c) != 0 && errno == ENOENT,
              "E2 /storage/cloud DijunLogs untouched on Fail-Closed");

        if (started2) {
            dijun_agent_server_stop(srv2);
            pthread_join(sth2, NULL);
        }
        if (srv2) dijun_agent_server_destroy(srv2);
        (void)unlink(sock_e2);
        (void)chmod(e2_m, 0755);
    }

    int fd_after = count_open_fds();
    CHECK(fd_before >= 0 && fd_after == fd_before, "E1/E2 fd_delta == 0");
}

static void *log_tsan_warmup_fn(void *arg) {
    (void)arg;
    return NULL;
}

int main(int argc, char **argv) {
    const char *base_tmp = (argc > 1 && argv[1][0]) ? argv[1] : NULL;
    if (!base_tmp) {
        fprintf(stderr, "Usage: %s <nvme_temp_dir>\n", argv[0]);
        return 2;
    }
    (void)mkdir_p_test(base_tmp);

    {
        pthread_t wt;
        if (pthread_create(&wt, NULL, log_tsan_warmup_fn, NULL) == 0) {
            (void)pthread_join(wt, NULL);
        }
    }
    int fd_before = count_open_fds();

    test_suite_a_sanitizer();
    test_suite_b_collector(base_tmp);
    test_suite_c_peercred_and_bridge(base_tmp);
    test_suite_d_concurrent_stress(base_tmp);
    test_suite_e_b000046_r5_hmdfs_priority_and_diag(base_tmp);

    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -1;
    CHECK(fd_delta == 0, "Final whole-process fd_delta == 0");

    printf("ALPHA_DIJUN_CONTROL_TESTS PASS=%d FAIL=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           g_pass, g_fail, fd_before, fd_after, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
