/* SPDX-License-Identifier: Apache-2.0
 * test_post_r3_nlp_privacy_linkage.c - Host multi-mode (normal / ASan+UBSan+LSan /
 * TSan / FORTIFY=3 clang+gcc) regression & adversarial suite for Post-R3
 * DijunControl <-> dijun_ctrl_agent <-> nlp_privacy.conf linkage (#290 closure).
 *
 * Covers:
 *   T1: Strict streaming parser matrix + differential parity vs #265 dijun_nlp_resolver.c
 *   T2: Server-side dijun_ctrl_validate_conf allowlist, key/value 0|1, traversal & NUL rejection
 *   T3: Clean /data safe default 0, legacy orphan gnss_nlp.conf=1 zero-migration & safe cleanup
 *   T4: Symlink, FIFO (non-blocking), and directory escape rejection (-ELOOP)
 *   T5: Non-destructive Group4 masked writes + legacy 8-arg compat + privacy_state.conf isolation
 *   T6: EACCES silent GET_STATE fallback preserving g_last_err + rejected_invalid safety
 *   T7: #278 R3-F OHOS 7.0 peersec (o:r: + :x<num>) & 275B+ appspawn cmdline interop
 *       (pass -DWITHOUT_R3F_PEER_AUTH_CHECK on pre-#278 b1ce339 to test u:r:/c<num>)
 *   T8: 8-thread concurrent read/write race stress (0 partial writes, 0 stray .tmp)
 *   (N-API js_set_group4 stub checks live in test_post_r3_napi_group4_stub.c.)
 *   Global fd_delta == 0 check.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "control_bridge.h"
#include "dijun_ctrl_agent.h"
#include "dijun_log_ipc.h"
#include "dijun_nlp_privacy_conf.h"

#ifdef WITH_R3K_CROSS_CHECK
#include "dijun_nlp_resolver.h"
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;
static pthread_mutex_t g_chk_mtx = PTHREAD_MUTEX_INITIALIZER;

#define CHECK(cond, msg) do {                                                \
    pthread_mutex_lock(&g_chk_mtx);                                          \
    if (cond) {                                                              \
        g_pass++;                                                            \
    } else {                                                                 \
        g_fail++;                                                            \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));    \
    }                                                                        \
    pthread_mutex_unlock(&g_chk_mtx);                                        \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt - 1;
}

static int mkdir_p(const char *path) {
    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return -1;
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    return (mkdir(tmp, 0755) == 0 || errno == EEXIST) ? 0 : -1;
}

static int write_bytes(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else { int e = -errno; close(fd); return e; }
    }
    close(fd);
    return 0;
}

static int write_str(const char *path, const char *s) {
    return write_bytes(path, s, strlen(s));
}

static int read_str(const char *path, char *out, size_t cap) {
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, out, cap - 1U);
    int e = (n < 0) ? -errno : 0;
    close(fd);
    if (n >= 0) out[n] = '\0';
    return e;
}

static int file_exists_nofollow(const char *path) {
    struct stat st;
    return (lstat(path, &st) == 0) ? 1 : 0;
}

static int count_tmp_files(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strstr(de->d_name, ".tmp.") != NULL) cnt++;
    }
    closedir(d);
    return cnt;
}

static int raw_ipc_send_len(const char *sock_path, uint16_t opcode,
                            const void *payload, uint32_t plen,
                            int32_t *out_status, char *resp_out, size_t resp_cap) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) { close(fd); return -ENAMETOOLONG; }
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1U);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    dijun_ipc_hdr_t h = { DIJUN_IPC_MAGIC, DIJUN_IPC_VERSION, opcode, 0U, plen, 0, 0U };
    uint8_t rh[DIJUN_IPC_HDR_BYTES];
    dijun_ipc_encode_hdr(rh, &h);
    if (write(fd, rh, sizeof(rh)) != (ssize_t)sizeof(rh)) { close(fd); return -EIO; }
    if (plen > 0U && write(fd, payload, plen) != (ssize_t)plen) { close(fd); return -EIO; }

    size_t got = 0;
    while (got < sizeof(rh)) {
        ssize_t r = read(fd, rh + got, sizeof(rh) - got);
        if (r <= 0) { close(fd); return -EIO; }
        got += (size_t)r;
    }
    dijun_ipc_hdr_t resp_h;
    if (dijun_ipc_decode_hdr(rh, &resp_h) != 0) { close(fd); return -EBADMSG; }
    if (out_status) *out_status = resp_h.status;
    if (resp_out && resp_cap > 0U) resp_out[0] = '\0';
    size_t rem = resp_h.payload_len;
    size_t pos = 0;
    while (rem > 0U) {
        char tmp[256];
        size_t chunk = (rem > sizeof(tmp)) ? sizeof(tmp) : rem;
        ssize_t r = read(fd, tmp, chunk);
        if (r <= 0) { close(fd); return -EIO; }
        if (resp_out && pos + (size_t)r < resp_cap) {
            memcpy(resp_out + pos, tmp, (size_t)r);
            pos += (size_t)r;
            resp_out[pos] = '\0';
        }
        rem -= (size_t)r;
    }
    close(fd);
    return 0;
}

static int raw_ipc_send(const char *sock_path, uint16_t opcode, const char *payload,
                        int32_t *out_status, char *resp_out, size_t resp_cap) {
    uint32_t plen = payload ? (uint32_t)strlen(payload) : 0U;
    return raw_ipc_send_len(sock_path, opcode, payload, plen, out_status, resp_out, resp_cap);
}

static void *srv_thread_fn(void *arg) {
    (void)dijun_ctrl_server_run((dijun_ctrl_server_t *)arg);
    return NULL;
}

static void check_parse_parity(const char *data, size_t len,
                               int exp_rc, int exp_mode, const char *label) {
    int m_ctrl = 99, m_br = 99;
    int rc_ctrl = dijun_ctrl_parse_nlp_privacy_text(data, len, &m_ctrl);
    int rc_br   = ctrl_bridge_parse_nlp_privacy_text(data, len, &m_br);
    CHECK(rc_ctrl == exp_rc && rc_br == exp_rc, label);
    if (exp_rc >= 0) {
        CHECK(m_ctrl == exp_mode && m_br == exp_mode, label);
    }
#ifdef WITH_R3K_CROSS_CHECK
    int m_r3k = 0;
    int rc_r3k = dijun_nlp_parse_privacy_conf_text(data, len, &m_r3k);
    CHECK(rc_r3k == rc_ctrl, label);
    if (rc_r3k == 1) {
        CHECK(m_r3k == m_ctrl, label);
    }
#endif
}

static const char kR2StockPrivacyConf[] =
    "# Pure Offline Location Privacy Mode Master Switch\n"
    "# Target: /data/vendor/dijun/nlp_privacy.conf (toggled by DijunControl.hap)\n"
    "# When offline_privacy_mode=1:\n"
    "#   - Tier 1 (4096-point local FNV-1a hashed LRU cache + spl07 barometer ISA) remains active (<10ms)\n"
    "#   - Tier 2 (OS4 container nlp_assist.v1) and Tier 3 (BeaconDB/HTTP) are HARD-BLOCKED (0 B outbound)\n"
    "offline_privacy_mode=0\n"
    "pure_offline_mode=0\n";

static const char kR3CleanPrivacyConf[] =
    "# Pure Offline Location Privacy Mode Master Switch\n"
    "# Set offline_privacy_mode to 1 (or true) to enable pure offline mode:\n"
    "offline_privacy_mode=0\n"
    "pure_offline_mode=0\n";

static void test_t1_parser_matrix(void) {
    int dummy = 77;
    CHECK(dijun_ctrl_parse_nlp_privacy_text(NULL, 1U, &dummy) == -EINVAL, "T1 NULL+len>0 -> -EINVAL");
    CHECK(dijun_ctrl_parse_nlp_privacy_text("a=1", 3U, NULL) == -EINVAL, "T1 NULL out -> -EINVAL");
    CHECK(ctrl_bridge_parse_nlp_privacy_text(NULL, 5U, &dummy) == -EINVAL, "T1 bridge NULL+len>0");
    check_parse_parity(NULL, 0U, 0, 0, "T1 NULL+0 safe default 0");
    check_parse_parity("", 0U, 0, 0, "T1 empty safe default 0");
    check_parse_parity("\n\r\n  \t  \n", 9U, 0, 0, "T1 whitespace-only -> 0");

    /* Real R2 poisoned comment & R3 clean templates */
    CHECK(strstr(kR2StockPrivacyConf, "offline_privacy_mode=1") != NULL, "T1 R2 fixture contains comment literal");
    check_parse_parity(kR2StockPrivacyConf, strlen(kR2StockPrivacyConf), 1, 0, "T1 R2 stock conf -> 0");
    check_parse_parity(kR3CleanPrivacyConf, strlen(kR3CleanPrivacyConf), 1, 0, "T1 R3 clean conf -> 0");
    const char *cmt_only = "# When offline_privacy_mode=1:\n; pure_offline_mode=1\n";
    check_parse_parity(cmt_only, strlen(cmt_only), 0, 0, "T1 comments only -> found=0 mode=0");

    /* Valid values, case, CRLF, whitespace, inline comments, UTF-8 BOM */
    const char *c1 = "offline_privacy_mode=1\n";
    check_parse_parity(c1, strlen(c1), 1, 1, "T1 simple =1");
    const char *c2 = "  \toffline_privacy_mode \t = \t TRUE  # note\r\n";
    check_parse_parity(c2, strlen(c2), 1, 1, "T1 hws + TRUE + inline # + CRLF");
    const char *c3 = "pure_offline_mode=TrUe;semi comment\r\r\n";
    check_parse_parity(c3, strlen(c3), 1, 1, "T1 pure_offline_mode=TrUe + ; + double CR");
    const char *c4 = "offline_privacy_mode=FALSE#tight\n";
    check_parse_parity(c4, strlen(c4), 1, 0, "T1 FALSE tight inline #");
    const char *c5 = "\xEF\xBB\xBFoffline_privacy_mode=1\n";
    check_parse_parity(c5, strlen(c5), 1, 1, "T1 line-1 UTF-8 BOM stripped");
    const char *c6 = "# header\n\xEF\xBB\xBFoffline_privacy_mode=1\n";
    check_parse_parity(c6, strlen(c6), 0, 0, "T1 line-2 BOM NOT stripped");
    const char *c7 = "\xEF\xBB\xBF\noffline_privacy_mode=1";
    check_parse_parity(c7, strlen(c7), 1, 1, "T1 BOM-only line1 + no trailing LF");
    const char *c8 = "offline_privacy_mode=1#inline";
    check_parse_parity(c8, strlen(c8), 1, 1, "T1 tight inline # at EOF");

    /* Per-key last-wins + cross-alias Fail-Closed OR */
    const char *lw1 = "offline_privacy_mode=1\noffline_privacy_mode=0\n";
    check_parse_parity(lw1, strlen(lw1), 1, 0, "T1 same-key last-wins 1->0");
    const char *lw2 = "offline_privacy_mode=0\noffline_privacy_mode=true\n";
    check_parse_parity(lw2, strlen(lw2), 1, 1, "T1 same-key last-wins 0->true");
    const char *lw3 = "offline_privacy_mode=1\noffline_privacy_mode=garbage\n";
    check_parse_parity(lw3, strlen(lw3), 1, 1, "T1 invalid later line ignored");
    const char *or1 = "offline_privacy_mode=1\npure_offline_mode=0\n";
    check_parse_parity(or1, strlen(or1), 1, 1, "T1 alias OR 1|0 -> 1");
    const char *or2 = "offline_privacy_mode=0\npure_offline_mode=1\n";
    check_parse_parity(or2, strlen(or2), 1, 1, "T1 alias OR 0|1 -> 1");
    const char *or3 = "offline_privacy_mode=0\npure_offline_mode=0\n";
    check_parse_parity(or3, strlen(or3), 1, 0, "T1 alias OR 0|0 -> 0");
    const char *or4 = "pure_offline_mode=1\noffline_privacy_mode=0\npure_offline_mode=false\n";
    check_parse_parity(or4, strlen(or4), 1, 0, "T1 alias both cleared -> 0");

    /* Malformed / trailing garbage / legacy orphan key ignored */
    static const char *const kBadLines[] = {
        "offline_nlp_on=1\n",
        "OFFLINE_PRIVACY_MODE=1\n",
        "offline_privacy_mode=2\n",
        "offline_privacy_mode=-1\n",
        "offline_privacy_mode=10\n",
        "offline_privacy_mode=01\n",
        "offline_privacy_mode=00\n",
        "offline_privacy_mode=+1\n",
        "offline_privacy_mode=-0\n",
        "offline_privacy_mode=yes\n",
        "offline_privacy_mode=on\n",
        "offline_privacy_mode=1x\n",
        "offline_privacy_mode=true1\n",
        "offline_privacy_mode=\"1\"\n",
        "offline_privacy_mode='1'\n",
        "offline_privacy_mode=1 0\n",
        "offline_privacy_mode=\n",
        "=1\n",
        "offline_privacy_mode\n",
        "offline_privacy_mode==1\n",
        "my_offline_privacy_mode=1\n",
        "offline_privacy_mode_extra=1\n",
        "offline_privacy_mode=1\roffline_privacy_mode=0\n",
    };
    for (size_t i = 0; i < sizeof(kBadLines) / sizeof(kBadLines[0]); ++i) {
        check_parse_parity(kBadLines[i], strlen(kBadLines[i]), 0, 0, "T1 reject malformed/unknown line");
    }

    /* Embedded NUL */
    const char nul1[] = "offline_privacy_mode=1\0#trail\n";
    check_parse_parity(nul1, sizeof(nul1) - 1U, 0, 0, "T1 embedded NUL after value discarded");
    const char nul2[] = "#cmt\0\noffline_privacy_mode=1\n";
    check_parse_parity(nul2, sizeof(nul2) - 1U, 1, 1, "T1 embedded NUL only drops its own line");
    const char nul3[] = "#cmt\0offline_privacy_mode=1\n";
    check_parse_parity(nul3, sizeof(nul3) - 1U, 0, 0, "T1 embedded NUL comment split dropped");

    /* Exact line length boundaries: 255 accepted, 256 discarded */
    char l255[300], l256[300];
    const char *pfx = "offline_privacy_mode=1 #";
    size_t plen = strlen(pfx);
    memcpy(l255, pfx, plen);
    memset(l255 + plen, 'x', 255U - plen);
    l255[255] = '\n';
    l255[256] = '\0';
    check_parse_parity(l255, 256U, 1, 1, "T1 exact 255B payload line accepted");

    memcpy(l256, pfx, plen);
    memset(l256 + plen, 'x', 256U - plen);
    l256[256] = '\n';
    l256[257] = '\0';
    check_parse_parity(l256, 257U, 0, 0, "T1 exact 256B payload line discarded");

    /* UTF-8 multi-byte inline comment crossing 255B */
    char lutf[320];
    memcpy(lutf, pfx, plen);
    size_t uoff = plen;
    for (int k = 0; k < 80; ++k) {
        lutf[uoff++] = (char)0xE4; lutf[uoff++] = (char)0xB8; lutf[uoff++] = (char)0xAD; /* "中" */
    }
    lutf[uoff++] = '\n';
    check_parse_parity(lutf, uoff, 0, 0, "T1 UTF-8 264B line discarded");

    /* Exact 64 KiB boundary */
    size_t cap64 = DIJUN_NLP_PRIVACY_MAX_BYTES + 64U;
    char *big = (char *)malloc(cap64);
    CHECK(big != NULL, "T1 malloc 64K+");
    if (big) {
        const char *kv = "offline_privacy_mode=1"; /* 22 B */
        size_t kvlen = strlen(kv);
        size_t pad = DIJUN_NLP_PRIVACY_MAX_BYTES - kvlen;
        /* Fill pad with 64-byte comment lines ending in '\n' */
        size_t off = 0;
        while (pad - off > 64U) {
            big[off] = '#';
            memset(big + off + 1U, 'a', 62U);
            big[off + 63U] = '\n';
            off += 64U;
        }
        if (pad - off > 0U) {
            big[off] = '#';
            if (pad - off > 2U) memset(big + off + 1U, 'b', (pad - off) - 2U);
            big[pad - 1U] = '\n';
        }
        memcpy(big + pad, kv, kvlen);
        check_parse_parity(big, DIJUN_NLP_PRIVACY_MAX_BYTES, 1, 1, "T1 exact 65536B EOF line kept");
        big[DIJUN_NLP_PRIVACY_MAX_BYTES] = '0'; /* truncated partial "offline_privacy_mode=10" */
        check_parse_parity(big, DIJUN_NLP_PRIVACY_MAX_BYTES + 1U, 0, 0, "T1 >65536B trailing partial dropped");

        /* Trailing '\n' right at byte 65535 preserves line even with extra bytes after */
        size_t pad2 = DIJUN_NLP_PRIVACY_MAX_BYTES - (kvlen + 1U);
        off = 0;
        while (pad2 - off > 64U) {
            big[off] = '#';
            memset(big + off + 1U, 'c', 62U);
            big[off + 63U] = '\n';
            off += 64U;
        }
        if (pad2 - off > 0U) {
            big[off] = '#';
            if (pad2 - off > 2U) memset(big + off + 1U, 'd', (pad2 - off) - 2U);
            big[pad2 - 1U] = '\n';
        }
        memcpy(big + pad2, kv, kvlen);
        big[DIJUN_NLP_PRIVACY_MAX_BYTES - 1U] = '\n';
        memcpy(big + DIJUN_NLP_PRIVACY_MAX_BYTES, "offline_privacy_mode=0\n", 23U);
        check_parse_parity(big, DIJUN_NLP_PRIVACY_MAX_BYTES + 23U, 1, 1, "T1 LF at 65535 keeps line");
        free(big);
    }

    /* Canonical formatter check */
    char f0[160], f1[160], ftiny[10], verr[160];
    CHECK(dijun_nlp_privacy_format_body(0U, f0, sizeof(f0)) > 0, "T1 format 0 ok");
    CHECK(dijun_nlp_privacy_format_body(1U, f1, sizeof(f1)) > 0, "T1 format 1 ok");
    CHECK(dijun_nlp_privacy_format_body(0U, ftiny, sizeof(ftiny)) == -ENOSPC && ftiny[0] == '\0',
          "T1 format tiny cap -> -ENOSPC and NUL-clears buffer");
    CHECK(strstr(f0, "offline_privacy_mode=1") == NULL && strstr(f0, "pure_offline_mode=1") == NULL,
          "T1 format 0 has zero legacy strstr=1 hazard");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", f0, verr, sizeof(verr)) == 0, "T1 format 0 passes validate");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", f1, verr, sizeof(verr)) == 0, "T1 format 1 passes validate");
    check_parse_parity(f0, strlen(f0), 1, 0, "T1 format 0 roundtrip");
    check_parse_parity(f1, strlen(f1), 1, 1, "T1 format 1 roundtrip");
}

static void test_t2_validate_conf(void) {
    char err[160];
    /* Allowlist & traversal */
    CHECK(dijun_ctrl_validate_conf("gnss_nlp.conf", "offline_nlp_on=0\n", err, sizeof(err)) == -EACCES,
          "T2 legacy orphan gnss_nlp.conf rejected -EACCES");
    CHECK(dijun_ctrl_validate_conf("../nlp_privacy.conf", "offline_privacy_mode=0\n", err, sizeof(err)) == -EACCES,
          "T2 traversal ../nlp_privacy.conf rejected -EACCES");
    CHECK(dijun_ctrl_validate_conf("/data/vendor/dijun/nlp_privacy.conf", "offline_privacy_mode=0\n", err, sizeof(err)) == -EACCES,
          "T2 absolute path rejected -EACCES");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf/x", "offline_privacy_mode=0\n", err, sizeof(err)) == -EACCES,
          "T2 subpath rejected -EACCES");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf\r", "offline_privacy_mode=0\n", err, sizeof(err)) == -EACCES,
          "T2 trailing CR in filename rejected -EACCES");

    /* Valid payloads */
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=0\n", err, sizeof(err)) == 0,
          "T2 single key 0 ok");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=1", err, sizeof(err)) == 0,
          "T2 single key 1 no trailing LF ok");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf",
          "# Clean comment without equals\noffline_privacy_mode=0\npure_offline_mode=0\n",
          err, sizeof(err)) == 0, "T2 dual key 0/0 + safe comment ok");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf",
          "pure_offline_mode=1\noffline_privacy_mode=1\n",
          err, sizeof(err)) == 0, "T2 reversed dual key 1/1 ok");

    /* Invalid key/value/format/comment/range */
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "", err, sizeof(err)) == -EINVAL, "T2 empty rejected");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "\n\n", err, sizeof(err)) == -EINVAL, "T2 blanks only rejected");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "# only comment\n", err, sizeof(err)) == -EINVAL, "T2 comment only rejected");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "pure_offline_mode=0\n", err, sizeof(err)) == -EINVAL, "T2 missing primary key rejected");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=0\npure_offline_mode=1\n", err, sizeof(err)) == -EINVAL, "T2 mismatch 0/1 rejected");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=1\npure_offline_mode=0\n", err, sizeof(err)) == -EINVAL, "T2 mismatch 1/0 rejected");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=0\noffline_privacy_mode=1\n", err, sizeof(err)) == -EINVAL, "T2 dup key rejected");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=0\noffline_nlp_on=1\n", err, sizeof(err)) == -EINVAL, "T2 unknown key offline_nlp_on rejected");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=0\nbaro_altitude_assist=1\n", err, sizeof(err)) == -EINVAL, "T2 unknown key baro rejected");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "# When offline_privacy_mode=1:\noffline_privacy_mode=0\n", err, sizeof(err)) == -EINVAL, "T2 comment with '=' rejected");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=2\n", err, sizeof(err)) == -ERANGE, "T2 val=2 -> -ERANGE");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=-1\n", err, sizeof(err)) == -ERANGE, "T2 val=-1 -> -ERANGE");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=10\n", err, sizeof(err)) == -ERANGE, "T2 val=10 -> -ERANGE");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=999999999999999999999\n", err, sizeof(err)) == -ERANGE, "T2 huge int -> -ERANGE");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=01\n", err, sizeof(err)) == -EINVAL, "T2 val=01 -> -EINVAL");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=00\n", err, sizeof(err)) == -EINVAL, "T2 val=00 -> -EINVAL");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=+1\n", err, sizeof(err)) == -EINVAL, "T2 val=+1 -> -EINVAL");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=-0\n", err, sizeof(err)) == -EINVAL, "T2 val=-0 -> -EINVAL");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=true\n", err, sizeof(err)) == -EINVAL, "T2 write val=true -> -EINVAL");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=1 \n", err, sizeof(err)) == -EINVAL, "T2 trailing space -> -EINVAL");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode= 1\n", err, sizeof(err)) == -EINVAL, "T2 leading space -> -EINVAL");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=1#c\n", err, sizeof(err)) == -EINVAL, "T2 inline comment -> -EINVAL");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=1\r\n", err, sizeof(err)) == -EINVAL, "T2 CRLF rejected");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "\xEF\xBB\xBFoffline_privacy_mode=0\n", err, sizeof(err)) == -EINVAL, "T2 BOM rejected");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "# 中文注释\noffline_privacy_mode=0\n", err, sizeof(err)) == -EINVAL, "T2 non-ASCII comment rejected");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", "offline_privacy_mode=0;id\n", err, sizeof(err)) == -EINVAL, "T2 shell metachar rejected");

    char long_cmt[320];
    long_cmt[0] = '#';
    memset(long_cmt + 1, 'z', 255);
    snprintf(long_cmt + 256, sizeof(long_cmt) - 256U, "\noffline_privacy_mode=0\n");
    CHECK(dijun_ctrl_validate_conf("nlp_privacy.conf", long_cmt, err, sizeof(err)) == -EINVAL,
          "T2 256B comment line rejected");

    /* R2 adversarial: reject >1024B comment-bloated nlp_privacy.conf body */
    char bloat[1100];
    size_t boff = 0;
    while (boff + 64U <= 1024U) {
        bloat[boff] = '#';
        memset(bloat + boff + 1U, 'k', 62U);
        bloat[boff + 63U] = '\n';
        boff += 64U;
    }
    snprintf(bloat + boff, sizeof(bloat) - boff, "offline_privacy_mode=0\n");
    CHECK(strlen(bloat) > 1024U &&
          dijun_ctrl_validate_conf("nlp_privacy.conf", bloat, err, sizeof(err)) == -EINVAL,
          "T2 >1024B bloated nlp_privacy.conf rejected");

    /* R2 adversarial: UTF-8 encoded "ï»¿" (C3 AF C2 BB C2 BF) is NOT a BOM */
    const char fake_bom[] = "\xC3\xAF\xC2\xBB\xC2\xBFoffline_privacy_mode=1\n";
    check_parse_parity(fake_bom, sizeof(fake_bom) - 1U, 0, 0, "T2 R2 mojibake not treated as BOM");

    /* privacy_state.conf remains completely valid & untouched */
    CHECK(dijun_ctrl_validate_conf("privacy_state.conf",
          "hiview_telemetry=1\noaid_zero_lock=0\nsecurity_guard_cloud=1\n"
          "install_cloud_scan=0\nbrowser_url_check=1\nad_bidding_sink=0\n",
          err, sizeof(err)) == 0, "T2 privacy_state.conf still valid");
}

typedef struct {
    int tid;
    int role; /* 0 = toggle nlp, 1 = toggle purity, 2 = read state + GET_STATE */
    const char *sock;
    const char *vdir;
    int fail_cnt;
    int ok_cnt;
} race_arg_t;

static void *race_worker_fn(void *p) {
    race_arg_t *a = (race_arg_t *)p;
    for (int i = 0; i < 30; ++i) {
        if (a->role == 0) {
            uint32_t v = (uint32_t)((i + a->tid) & 1);
            int rc = ctrl_bridge_set_group4_masked(1, 1, 0x00U, 2, 0, 1, v, 0,
                                                   CTRL_G4_FIELD_NLP_PRIVACY);
            if (rc == 0) a->ok_cnt++; else a->fail_cnt++;
        } else if (a->role == 1) {
            uint32_t pm = ((i + a->tid) & 1) ? 0x2AU : 0x15U;
            int rc = ctrl_bridge_set_group4_masked(0, 0, pm, 1, 0, 1, 1U, 0,
                                                   CTRL_G4_FIELD_PURITY);
            if (rc == 0) a->ok_cnt++; else a->fail_cnt++;
        } else {
            dijun_control_state_t st;
            if (ctrl_bridge_load_state(&st) == 0 &&
                (st.offline_nlp_on == 0U || st.offline_nlp_on == 1U)) {
                a->ok_cnt++;
            } else {
                a->fail_cnt++;
            }
            char jbuf[1536];
            if (ctrl_bridge_fetch_state_via_ipc(jbuf, sizeof(jbuf)) == 0 &&
                (strstr(jbuf, "\"nlpPrivacyMode\":0") != NULL ||
                 strstr(jbuf, "\"nlpPrivacyMode\":1") != NULL) &&
                (strstr(jbuf, "\"purityMask\":42") != NULL ||
                 strstr(jbuf, "\"purityMask\":21") != NULL)) {
                a->ok_cnt++;
            } else {
                a->fail_cnt++;
            }
        }
    }
    return NULL;
}

typedef struct {
    pid_t pid;
    uid_t uid;
    gid_t gid;
    const char *sec;
} mock_peer_t;

static int mock_cred_cb(int fd, dijun_ctrl_peer_cred_t *out, void *ctx) {
    (void)fd;
    mock_peer_t *m = (mock_peer_t *)ctx;
    out->pid = m->pid;
    out->uid = m->uid;
    out->gid = m->gid;
    return 0;
}

static int mock_sec_cb(int fd, char *out, size_t cap, void *ctx) {
    (void)fd;
    mock_peer_t *m = (mock_peer_t *)ctx;
    snprintf(out, cap, "%s", m->sec ? m->sec : "");
    return (m->sec && m->sec[0]) ? 0 : -ENODATA;
}

static void create_mock_proc(const char *proc_root, pid_t pid, uid_t uid, gid_t gid,
                             const void *cmdline, size_t clen) {
    char pdir[384], fp[448], buf[512];
    snprintf(pdir, sizeof(pdir), "%s/%ld", proc_root, (long)pid);
    (void)mkdir_p(pdir);
    snprintf(fp, sizeof(fp), "%s/stat", pdir);
    snprintf(buf, sizeof(buf), "%ld (com.dijun.ctrl) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 123456 0 0\n",
             (long)pid);
    (void)write_str(fp, buf);
    snprintf(fp, sizeof(fp), "%s/status", pdir);
    snprintf(buf, sizeof(buf),
             "Name:\tcom.dijun.ctrl\nUid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n",
             (unsigned)uid, (unsigned)uid, (unsigned)uid, (unsigned)uid,
             (unsigned)gid, (unsigned)gid, (unsigned)gid, (unsigned)gid);
    (void)write_str(fp, buf);
    snprintf(fp, sizeof(fp), "%s/cmdline", pdir);
    (void)write_bytes(fp, cmdline, clen);
}

static void test_t3_to_t8_e2e(const char *base_dir) {
    char vdir[256], ddir[256], odir[256], sock[108];
    snprintf(vdir, sizeof(vdir), "%s/v", base_dir);
    snprintf(ddir, sizeof(ddir), "%s/d", base_dir);
    snprintf(odir, sizeof(odir), "%s/out", base_dir);
    snprintf(sock, sizeof(sock), "%s/c.sock", base_dir);
    CHECK(mkdir_p(vdir) == 0 && mkdir_p(ddir) == 0 && mkdir_p(odir) == 0, "E2E mkdir");

    int lfd = dijun_ctrl_bind_unix_socket(sock, 0660);
    CHECK(lfd >= 0, "E2E bind ctrl socket");
    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", ddir);
    cfg.policy.has_explicit_uid = 1;
    cfg.policy.explicit_uid = geteuid();
    cfg.policy.require_cmdline_for_explicit = 0;
    cfg.policy.require_peersec = 0;
    cfg.idle_timeout_ms = 20000U;
    cfg.max_workers = 8U;

    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    CHECK(srv != NULL, "E2E server create");
    pthread_t th;
    CHECK(pthread_create(&th, NULL, srv_thread_fn, srv) == 0, "E2E server thread");

    ctrl_bridge_set_paths(vdir, "/nonexistent_misc", "/nonexistent_sys");
    ctrl_bridge_set_ctrl_socket_path(sock);

    char nlp_p[320], legacy_p[320], priv_p[320], fp_p[320], def_p[320], ext_p[320];
    snprintf(nlp_p, sizeof(nlp_p), "%s/nlp_privacy.conf", vdir);
    snprintf(legacy_p, sizeof(legacy_p), "%s/gnss_nlp.conf", vdir);
    snprintf(priv_p, sizeof(priv_p), "%s/privacy_state.conf", vdir);
    snprintf(fp_p, sizeof(fp_p), "%s/fp_mode.conf", vdir);
    snprintf(def_p, sizeof(def_p), "%s/nlp_privacy.conf.default", ddir);
    snprintf(ext_p, sizeof(ext_p), "%s/secret.conf", odir);

    /* T3a: Clean /data -> safe default 0 */
    dijun_control_state_t st;
    char jbuf[2048];
    CHECK(ctrl_bridge_load_state(&st) == 0, "T3a load_state clean");
    CHECK(st.offline_nlp_on == 0U && st.legacy_gnss_nlp_orphan == 0U,
          "T3a clean /data defaults offline_nlp_on=0 orphan=0");
    CHECK(ctrl_bridge_state_to_json(jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"offlineNlp\":false") != NULL &&
          strstr(jbuf, "\"legacyGnssNlpOrphan\":false") != NULL,
          "T3a state_to_json reports offlineNlp=false orphan=false");
    CHECK(ctrl_bridge_fetch_state_via_ipc(jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"nlpPrivacyMode\":0") != NULL &&
          strstr(jbuf, "\"nlpPrivacySource\":\"fallback_default\"") != NULL &&
          strstr(jbuf, "\"legacyGnssNlpOrphan\":false") != NULL,
          "T3a GET_STATE fallback_default mode=0");

    /* T3b: Seed R2 poisoned-comment default template -> still parses as 0! */
    CHECK(write_str(def_p, kR2StockPrivacyConf) == 0, "T3b seed R2 default template");
    CHECK(ctrl_bridge_fetch_state_via_ipc(jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"nlpPrivacyMode\":0") != NULL &&
          strstr(jbuf, "\"nlpPrivacySource\":\"default\"") != NULL,
          "T3b GET_STATE default template with '# When offline_privacy_mode=1:' -> 0");

    /* T3c: Legacy orphan gnss_nlp.conf with offline_nlp_on=1 MUST NOT be migrated */
    CHECK(write_str(legacy_p, "offline_nlp_on=1\nbaro_altitude_assist=1\n") == 0, "T3c plant orphan=1");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.offline_nlp_on == 0U && st.legacy_gnss_nlp_orphan == 1U,
          "T3c orphan gnss_nlp.conf=1 ignored -> offline_nlp_on=0, orphan=1");
    CHECK(ctrl_bridge_fetch_state_via_ipc(jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"offlineNlp\":false") != NULL &&
          strstr(jbuf, "\"legacyGnssNlpOrphan\":true") != NULL,
          "T3c GET_STATE ignores orphan=1 and flags legacyGnssNlpOrphan=true");
    CHECK(!file_exists_nofollow(nlp_p) && file_exists_nofollow(legacy_p),
          "T3c read paths are strictly read-only");

    /* T3d: Legacy 8-arg call with offline_nlp=0 when nlp_privacy.conf absent must NOT create it or migrate orphan */
    CHECK(ctrl_bridge_set_group4_sec_purity_comms(0, 1, 0x3FU, 0, 1, 0, 0, 0) == 0,
          "T3d legacy 8-arg save with offline_nlp=0");
    CHECK(!file_exists_nofollow(nlp_p), "T3d nlp_privacy.conf NOT auto-created for default 0");
    CHECK(file_exists_nofollow(legacy_p), "T3d orphan still untouched when nlp_privacy not written");

    /* T3e: Direct raw write to gnss_nlp.conf rejected -EACCES */
    int32_t sc = 0;
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF, "gnss_nlp.conf\noffline_nlp_on=0\n",
                       &sc, jbuf, sizeof(jbuf)) == 0 && sc == -EACCES,
          "T3e raw WRITE_CONF gnss_nlp.conf rejected -EACCES");
    /* Embedded NUL in WRITE_CONF payload rejected -EINVAL */
    const char nul_req[] = "nlp_privacy.conf\noffline_privacy_mode=0\0\n";
    CHECK(raw_ipc_send_len(sock, DIJUN_OP_WRITE_CONF, nul_req, (uint32_t)(sizeof(nul_req) - 1U),
                           &sc, jbuf, sizeof(jbuf)) == 0 && sc == -EINVAL,
          "T3e embedded NUL in WRITE_CONF rejected -EINVAL");

    /* T3f: Explicit NLP_PRIVACY write=0 writes canonical 0/0 AND cleans regular orphan gnss_nlp.conf */
    CHECK(ctrl_bridge_set_group4_masked(1, 1, 0x00U, 2, 0, 1, 0, 0, CTRL_G4_FIELD_NLP_PRIVACY) == 0,
          "T3f explicit NLP write=0 ok");
    CHECK(file_exists_nofollow(nlp_p) && !file_exists_nofollow(legacy_p),
          "T3f nlp_privacy.conf written & regular orphan gnss_nlp.conf removed");
    char txt[512];
    CHECK(read_str(nlp_p, txt, sizeof(txt)) == 0 &&
          strstr(txt, "offline_privacy_mode=0\n") != NULL &&
          strstr(txt, "pure_offline_mode=0\n") != NULL &&
          strstr(txt, "offline_privacy_mode=1") == NULL,
          "T3f canonical 0/0 content verified");
    struct stat nst;
    CHECK(lstat(nlp_p, &nst) == 0 && (nst.st_mode & 0777) == 0644, "T3f file mode 0644");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.offline_nlp_on == 0U && st.legacy_gnss_nlp_orphan == 0U,
          "T3f state now offline_nlp_on=0 orphan=0");

    /* T3g: Symlink/directory orphan gnss_nlp.conf is NEVER flagged removable, followed, or unlinked */
    CHECK(write_str(ext_p, "DO_NOT_TOUCH_OUTSIDE\n") == 0, "T3g create outside file");
    CHECK(symlink(ext_p, legacy_p) == 0, "T3g plant symlink orphan");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.legacy_gnss_nlp_orphan == 0U,
          "T3g symlink gnss_nlp.conf NOT flagged as removable legacy orphan");
    CHECK(ctrl_bridge_fetch_state_via_ipc(jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"legacyGnssNlpOrphan\":false") != NULL,
          "T3g GET_STATE does NOT flag symlink gnss_nlp.conf as removable orphan");
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF,
                       "nlp_privacy.conf\noffline_privacy_mode=1\npure_offline_mode=1\n",
                       &sc, jbuf, sizeof(jbuf)) == 0 && sc == 0 &&
          strstr(jbuf, "\"orphanCleared\":false") != NULL,
          "T3g write=1 succeeds and skips symlink orphan");
    CHECK(file_exists_nofollow(legacy_p) && read_str(ext_p, txt, sizeof(txt)) == 0 &&
          strcmp(txt, "DO_NOT_TOUCH_OUTSIDE\n") == 0,
          "T3g symlink orphan and outside target untouched");
    (void)unlink(legacy_p);

    CHECK(mkdir(legacy_p, 0755) == 0, "T3g plant dir at gnss_nlp.conf");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.legacy_gnss_nlp_orphan == 0U,
          "T3g dir gnss_nlp.conf NOT flagged as removable legacy orphan");
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF,
                       "nlp_privacy.conf\noffline_privacy_mode=0\npure_offline_mode=0\n",
                       &sc, jbuf, sizeof(jbuf)) == 0 && sc == 0 &&
          strstr(jbuf, "\"orphanCleared\":false") != NULL,
          "T3g write=0 succeeds and skips dir orphan");
    CHECK(file_exists_nofollow(legacy_p), "T3g dir orphan untouched");
    (void)rmdir(legacy_p);

    /* T4: Symlink, FIFO, and directory escape on nlp_privacy.conf */
    char eu_p[320];
    snprintf(eu_p, sizeof(eu_p), "%s/euicc_trigger.conf", vdir);
    (void)unlink(nlp_p);
    (void)unlink(eu_p);
    CHECK(write_str(ext_p, "offline_privacy_mode=1\n") == 0, "T4 outside target=1");
    CHECK(symlink(ext_p, nlp_p) == 0, "T4 plant nlp_privacy symlink");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.offline_nlp_on == 0U, "T4 symlink read ignored -> 0");
    CHECK(ctrl_bridge_fetch_state_via_ipc(jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"nlpPrivacyMode\":0") != NULL &&
          strstr(jbuf, "\"nlpPrivacySource\":\"rejected_invalid\"") != NULL,
          "T4 GET_STATE rejects symlink");
    CHECK(ctrl_bridge_set_group4_masked(1, 1, 63, 0, 1, 0, 0, 0, CTRL_G4_FIELD_NLP_PRIVACY) == -ELOOP,
          "T4 masked write to symlink rejected -ELOOP");
    CHECK(ctrl_bridge_set_group4_sec_purity_comms(0, 1, 0x2AU, 1, 1, 0, 1U, 1U) == 0 &&
          file_exists_nofollow(eu_p),
          "T4 legacy 8-arg skips symlink nlp_privacy (state_known=0) & still writes euicc_trigger");
    CHECK(read_str(ext_p, txt, sizeof(txt)) == 0 && strcmp(txt, "offline_privacy_mode=1\n") == 0,
          "T4 symlink outside target unchanged");
    (void)unlink(nlp_p);

    (void)unlink(eu_p);
    CHECK(mkfifo(nlp_p, 0644) == 0, "T4 create FIFO");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.offline_nlp_on == 0U, "T4 FIFO read non-blocking -> 0");
    CHECK(ctrl_bridge_fetch_state_via_ipc(jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"nlpPrivacySource\":\"rejected_invalid\"") != NULL,
          "T4 GET_STATE rejects FIFO non-blocking");
    CHECK(ctrl_bridge_set_group4_masked(1, 1, 63, 0, 1, 0, 1, 0, CTRL_G4_FIELD_NLP_PRIVACY) == -ELOOP,
          "T4 write to FIFO rejected -ELOOP");
    CHECK(ctrl_bridge_set_group4_sec_purity_comms(0, 1, 0x2AU, 1, 1, 0, 1U, 1U) == 0 &&
          file_exists_nofollow(eu_p),
          "T4 legacy 8-arg skips FIFO nlp_privacy (state_known=0) & still writes euicc_trigger");
    (void)unlink(nlp_p);

    (void)unlink(eu_p);
    CHECK(mkdir(nlp_p, 0755) == 0, "T4 create dir at nlp_privacy.conf");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.offline_nlp_on == 0U, "T4 dir read -> 0");
    CHECK(ctrl_bridge_set_group4_masked(1, 1, 63, 0, 1, 0, 1, 0, CTRL_G4_FIELD_NLP_PRIVACY) == -ELOOP,
          "T4 write to dir rejected -ELOOP");
    CHECK(ctrl_bridge_set_group4_sec_purity_comms(0, 1, 0x2AU, 1, 1, 0, 1U, 1U) == 0 &&
          file_exists_nofollow(eu_p),
          "T4 legacy 8-arg skips dir nlp_privacy (state_known=0) & still writes euicc_trigger");
    (void)rmdir(nlp_p);

    /* Symlink vendor_dir fails open(O_NOFOLLOW) with ELOOP -> state_known=0, no blind nlp overwrite */
    char vlink[256];
    snprintf(vlink, sizeof(vlink), "%s/vlink", base_dir);
    (void)unlink(vlink);
    CHECK(write_str(nlp_p, "offline_privacy_mode=0\npure_offline_mode=0\n") == 0, "T4 seed nlp=0 for vlink");
    struct stat vlink_nlp0;
    CHECK(lstat(nlp_p, &vlink_nlp0) == 0, "T4 stat nlp before vlink");
    CHECK(symlink(vdir, vlink) == 0, "T4 create symlink vendor_dir");
    ctrl_bridge_set_paths(vlink, "/nonexistent_misc", "/nonexistent_sys");
    CHECK(ctrl_bridge_set_group4_sec_purity_comms(0, 1, 0x2AU, 1, 1, 0, 1U, 0U) == 0,
          "T4 legacy 8-arg with symlink client vendor_dir succeeds on non-NLP files");
    struct stat vlink_nlp1;
    CHECK(lstat(nlp_p, &vlink_nlp1) == 0 && vlink_nlp1.st_ino == vlink_nlp0.st_ino,
          "T4 legacy 8-arg with symlink client vendor_dir did NOT overwrite nlp_privacy.conf");
    ctrl_bridge_set_paths(vdir, "/nonexistent_misc", "/nonexistent_sys");
    (void)unlink(vlink);

    /* T5: Non-destructive Group 4 saves & strict privacy_state.conf isolation */
    const char *custom_nlp = "# User custom header\noffline_privacy_mode=1\npure_offline_mode=1\n";
    const char *init_priv =
        "hiview_telemetry=1\noaid_zero_lock=0\nsecurity_guard_cloud=1\n"
        "install_cloud_scan=0\nbrowser_url_check=1\nad_bidding_sink=0\n";
    CHECK(write_str(nlp_p, custom_nlp) == 0 && write_str(priv_p, init_priv) == 0, "T5 seed custom nlp=1 & priv=0x15");
    struct stat nlp_st0, priv_st0;
    CHECK(lstat(nlp_p, &nlp_st0) == 0 && lstat(priv_p, &priv_st0) == 0, "T5 stat before");

    /* Invalid dirty masks */
    CHECK(ctrl_bridge_set_group4_masked(1, 1, 63, 0, 1, 0, 0, 0, 0x80U) == -EINVAL, "T5 unknown mask bit 0x80 -> -EINVAL");
    CHECK(ctrl_bridge_set_group4_masked(1, 1, 63, 0, 1, 0, 0, 0, 0xFFFFFFFFU) == -EINVAL, "T5 all-ones mask -> -EINVAL");
    CHECK(ctrl_bridge_set_group4_masked(1, 1, 63, 0, 1, 0, 0, 1, CTRL_G4_FIELD_FP_BLIND) == -EINVAL,
          "T5 wake_esim without ESIM_WAKE bit -> -EINVAL");

    /* dirty_mask == 0 sends ZERO IPC requests */
    uint64_t a0, r0, ok0, w0, a1, r1, ok1, w1;
    dijun_ctrl_server_get_stats(srv, &a0, &r0, &ok0, &w0);
    CHECK(ctrl_bridge_set_group4_masked(0, 0, 0, 2, 0, 1, 0, 0, 0U) == 0, "T5 mask=0 noop returns 0");
    dijun_ctrl_server_get_stats(srv, &a1, &r1, &ok1, &w1);
    CHECK(ok1 == ok0, "T5 mask=0 executed 0 IPC requests");

    /* Toggle every non-NLP, non-PURITY field while deliberately passing stale offline_nlp=0 & purity=0x3F */
    uint32_t single_masks[] = {
        CTRL_G4_FIELD_FP_BLIND,
        CTRL_G4_FIELD_STEALTH,
        CTRL_G4_FIELD_HOTSPOT,
        CTRL_G4_FIELD_CALL_ASSIST,
        CTRL_G4_FIELD_ESIM_WAKE
    };
    for (size_t i = 0; i < 5U; ++i) {
        uint32_t wk = (single_masks[i] == CTRL_G4_FIELD_ESIM_WAKE) ? 1U : 0U;
        CHECK(ctrl_bridge_set_group4_masked(1, 0, 0x3FU, 2, 0, 1, 0U, wk, single_masks[i]) == 0,
              "T5 unrelated single-field save ok");
    }
    struct stat nlp_st1, priv_st1;
    CHECK(lstat(nlp_p, &nlp_st1) == 0 && nlp_st1.st_ino == nlp_st0.st_ino,
          "T5 nlp_privacy.conf inode untouched after 5 unrelated saves");
    CHECK(lstat(priv_p, &priv_st1) == 0 && priv_st1.st_ino == priv_st0.st_ino,
          "T5 privacy_state.conf inode untouched after 5 unrelated saves");
    CHECK(read_str(nlp_p, txt, sizeof(txt)) == 0 && strcmp(txt, custom_nlp) == 0,
          "T5 nlp_privacy.conf custom content preserved byte-for-byte");

    /* Toggle PURITY only with stale offline_nlp=0 -> nlp_privacy untouched */
    CHECK(ctrl_bridge_set_group4_masked(1, 0, 0x2AU, 0, 1, 0, 0U, 0U, CTRL_G4_FIELD_PURITY) == 0,
          "T5 PURITY-only save ok");
    CHECK(lstat(nlp_p, &nlp_st1) == 0 && nlp_st1.st_ino == nlp_st0.st_ino,
          "T5 PURITY save did NOT touch nlp_privacy.conf");
    CHECK(lstat(priv_p, &priv_st1) == 0, "T5 privacy_state.conf updated");
    char priv_after[320];
    CHECK(read_str(priv_p, priv_after, sizeof(priv_after)) == 0 &&
          strstr(priv_after, "hiview_telemetry=0\noaid_zero_lock=1\n") != NULL,
          "T5 privacy_state.conf updated to 0x2A");

    /* Legacy 8-arg call with matching offline_nlp=1 preserves custom_nlp inode! */
    CHECK(ctrl_bridge_set_group4_sec_purity_comms(0, 1, 0x2AU, 1, 1, 0, 1U, 0U) == 0,
          "T5 legacy 8-arg with unchanged offline_nlp=1");
    CHECK(lstat(nlp_p, &nlp_st1) == 0 && nlp_st1.st_ino == nlp_st0.st_ino,
          "T5 legacy 8-arg skipped rewrite of unchanged nlp_privacy.conf");
    CHECK(lstat(priv_p, &priv_st1) == 0, "T5 re-stat priv before NLP toggle");

    /* Toggle NLP_PRIVACY only to 0 with stale purity=0x00 -> privacy_state.conf 0x2A untouched! */
    CHECK(ctrl_bridge_set_group4_masked(0, 0, 0x00U, 0, 0, 0, 0U, 0U, CTRL_G4_FIELD_NLP_PRIVACY) == 0,
          "T5 NLP_PRIVACY-only save=0 ok");
    struct stat priv_st2;
    CHECK(lstat(priv_p, &priv_st2) == 0 && priv_st2.st_ino == priv_st1.st_ino,
          "T5 NLP_PRIVACY save did NOT touch privacy_state.conf");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.offline_nlp_on == 0U &&
          st.purity_flags[0] == 0U && st.purity_flags[1] == 1U &&
          st.purity_flags[2] == 0U && st.purity_flags[3] == 1U &&
          st.purity_flags[4] == 0U && st.purity_flags[5] == 1U,
          "T5 load_state confirms offline_nlp_on=0 and purity 0x2A intact");
    CHECK(!file_exists_nofollow(legacy_p), "T5 gnss_nlp.conf never recreated");

    /* Mixed alias file off=0, pure=1 -> Fail-Closed OR reads 1 -> legacy 8-arg with 0 normalizes to 0/0 */
    CHECK(write_str(nlp_p, "offline_privacy_mode=0\npure_offline_mode=1\n") == 0, "T5 plant mixed 0/1");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.offline_nlp_on == 1U, "T5 mixed 0/1 reads as 1 (OR)");
    CHECK(ctrl_bridge_set_group4_sec_purity_comms(1, 1, 0x2AU, 0, 1, 0, 0U, 0U) == 0,
          "T5 legacy 8-arg 0 clears mixed 0/1");
    CHECK(read_str(nlp_p, txt, sizeof(txt)) == 0 &&
          strstr(txt, "offline_privacy_mode=0\npure_offline_mode=0\n") != NULL,
          "T5 mixed 0/1 normalized to 0/0");
    /* R2 adversarial: single-key atomic write=0 replaces prior pure_offline_mode=1 completely */
    CHECK(write_str(nlp_p, "offline_privacy_mode=0\npure_offline_mode=1\n") == 0, "T5 R2 re-plant pure=1");
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF, "nlp_privacy.conf\noffline_privacy_mode=0\n",
                       &sc, jbuf, sizeof(jbuf)) == 0 && sc == 0,
          "T5 R2 single-key write=0 atomic replace ok");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.offline_nlp_on == 0U,
          "T5 R2 single-key write=0 leaves no stale pure_offline_mode=1");
    CHECK(file_exists_nofollow(fp_p), "T5 fp_mode.conf written");

    /* T6: EACCES silent IPC fallback without clobbering g_last_err (non-root host test) */
    if (geteuid() != 0) {
        char noacc_dir[256];
        snprintf(noacc_dir, sizeof(noacc_dir), "%s/noacc", base_dir);
        CHECK(mkdir_p(noacc_dir) == 0, "T6 mkdir noacc");
        CHECK(write_str(nlp_p, "offline_privacy_mode=1\npure_offline_mode=1\n") == 0, "T6 srv nlp=1");
        CHECK(write_str(legacy_p, "offline_nlp_on=1\n") == 0, "T6 srv orphan");
        CHECK(chmod(noacc_dir, 0000) == 0, "T6 chmod 000 noacc_dir");
        ctrl_bridge_set_paths(noacc_dir, "/nonexistent_misc", "/nonexistent_sys");

        /* Seed known g_last_err */
        CHECK(ctrl_bridge_set_group4_masked(1, 1, 63, 0, 1, 0, 0, 0, 0x80U) == -EINVAL, "T6 set sentinel err");
        char err_before[256], err_after[256];
        ctrl_bridge_get_last_error(err_before, sizeof(err_before));
        CHECK(err_before[0] != '\0', "T6 sentinel error non-empty");

        CHECK(ctrl_bridge_load_state(&st) == 0 &&
              st.offline_nlp_on == 1U && st.legacy_gnss_nlp_orphan == 1U,
              "T6 EACCES triggers silent GET_STATE fallback -> mode=1 orphan=1");
        ctrl_bridge_get_last_error(err_after, sizeof(err_after));
        CHECK(strcmp(err_before, err_after) == 0, "T6 silent fallback preserves g_last_err");

        /* When server also reports rejected_invalid (chmod 000 on srv nlp_privacy.conf), legacy 8-arg must NOT overwrite */
        CHECK(chmod(nlp_p, 0000) == 0, "T6 chmod 000 srv nlp");
        struct stat st_locked;
        CHECK(lstat(nlp_p, &st_locked) == 0, "T6 stat locked nlp");
        CHECK(ctrl_bridge_load_state(&st) == 0 && st.offline_nlp_on == 0U,
              "T6 rejected_invalid falls back to safe default 0");
        CHECK(ctrl_bridge_set_group4_sec_purity_comms(1, 1, 0x2AU, 0, 1, 0, 1U, 0U) == 0,
              "T6 legacy 8-arg succeeds on other confs");
        struct stat st_locked2;
        CHECK(lstat(nlp_p, &st_locked2) == 0 && st_locked2.st_ino == st_locked.st_ino,
              "T6 legacy 8-arg did NOT blindly overwrite unreadable nlp_privacy.conf");
        ctrl_bridge_get_last_error(err_after, sizeof(err_after));
        CHECK(err_after[0] == '\0', "T6 successful non-NLP legacy 8-arg save clears g_last_err");
        (void)chmod(nlp_p, 0644);
        (void)chmod(noacc_dir, 0755);
        (void)unlink(legacy_p);
        ctrl_bridge_set_paths(vdir, "/nonexistent_misc", "/nonexistent_sys");
    }

    /* T8: 8-thread concurrent read/write stress */
    CHECK(write_str(nlp_p, "offline_privacy_mode=0\npure_offline_mode=0\n") == 0, "T8 reset nlp");
    CHECK(ctrl_bridge_set_group4_masked(1, 1, 0x2AU, 0, 1, 0, 0, 0, CTRL_G4_FIELD_PURITY) == 0, "T8 init priv 0x2A");
    pthread_t rths[8];
    race_arg_t rargs[8];
    for (int i = 0; i < 8; ++i) {
        rargs[i].tid = i;
        rargs[i].role = (i < 4) ? 0 : ((i < 6) ? 1 : 2);
        rargs[i].sock = sock;
        rargs[i].vdir = vdir;
        rargs[i].fail_cnt = 0;
        rargs[i].ok_cnt = 0;
        CHECK(pthread_create(&rths[i], NULL, race_worker_fn, &rargs[i]) == 0, "T8 spawn");
    }
    int tot_ok = 0, tot_fail = 0;
    for (int i = 0; i < 8; ++i) {
        pthread_join(rths[i], NULL);
        tot_ok += rargs[i].ok_cnt;
        tot_fail += rargs[i].fail_cnt;
    }
    CHECK(tot_fail == 0 && tot_ok == (4 * 30 + 2 * 30 + 2 * 60), "T8 8-thread 300 concurrent ops all green");
    CHECK(count_tmp_files(vdir) == 0, "T8 zero stray .tmp files after stress");
    CHECK(read_str(nlp_p, txt, sizeof(txt)) == 0, "T8 nlp readable after stress");
    int fm = -1;
    CHECK(dijun_ctrl_parse_nlp_privacy_text(txt, strlen(txt), &fm) == 1 && (fm == 0 || fm == 1),
          "T8 nlp_privacy.conf valid non-torn after stress");

    dijun_ctrl_server_stop(srv);
    pthread_join(th, NULL);
    dijun_ctrl_server_destroy(srv);
    (void)unlink(sock);
}

static void test_t7_r3f_peer_auth_interop(const char *base_dir) {
    char proc_r[256], vdir[256], sock[108];
    snprintf(proc_r, sizeof(proc_r), "%s/proc7", base_dir);
    snprintf(vdir, sizeof(vdir), "%s/v7", base_dir);
    snprintf(sock, sizeof(sock), "%s/c7.sock", base_dir);
    CHECK(mkdir_p(proc_r) == 0 && mkdir_p(vdir) == 0, "T7 mkdir");

#ifndef WITHOUT_R3F_PEER_AUTH_CHECK
    /* 320B NUL-padded OHOS 7.0 appspawn cmdline with multi-instance sys UIExtension */
    char cmd_good[320];
    memset(cmd_good, 0, sizeof(cmd_good));
    memcpy(cmd_good, "com.dijun.control:sys/commonUI:1", 32U);
    create_mock_proc(proc_r, 42001, 20020100U, 20020100U, cmd_good, sizeof(cmd_good));

    /* Spoofed extra argv byte after NUL (#278 BUG9) */
    char cmd_bad[64];
    memset(cmd_bad, 0, sizeof(cmd_bad));
    memcpy(cmd_bad, "com.dijun.control\0\n\0", 20U);
    create_mock_proc(proc_r, 42002, 20020100U, 20020100U, cmd_bad, 20U);

    mock_peer_t peer = { 42001, 20020100U, 20020100U, "o:r:system_basic_hap:s0:x10,x20.x30" };
#else
    /* Pre-#278 b1ce339 baseline uses u:r: + :c<num> and <255B cmdline */
    const char cmd_good[] = "com.dijun.control";
    create_mock_proc(proc_r, 42001, 20020100U, 20020100U, cmd_good, sizeof(cmd_good));

    const char cmd_bad[] = "com.dijun.control\0evil";
    create_mock_proc(proc_r, 42002, 20020100U, 20020100U, cmd_bad, sizeof(cmd_bad));

    mock_peer_t peer = { 42001, 20020100U, 20020100U, "u:r:system_basic_hap:s0:c10,c20" };
#endif
    int lfd = dijun_ctrl_bind_unix_socket(sock, 0660);
    CHECK(lfd >= 0, "T7 bind sock");
    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.policy.proc_root, sizeof(cfg.policy.proc_root), "%s", proc_r);
    cfg.policy.allow_root_uid = 0;
    cfg.policy.allow_ohos_app_uid_range = 1;
    cfg.policy.require_peersec = 1;
    cfg.policy.peer_cred_fn = mock_cred_cb;
    cfg.policy.peer_cred_ctx = &peer;
    cfg.policy.peer_sec_fn = mock_sec_cb;
    cfg.policy.peer_sec_ctx = &peer;
    cfg.idle_timeout_ms = 10000U;
    cfg.max_workers = 1U;

    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    pthread_t th = (pthread_t)0;
    int th_ok = (srv != NULL && pthread_create(&th, NULL, srv_thread_fn, srv) == 0);
    CHECK(th_ok, "T7 start srv");
    if (!th_ok) {
        if (srv) dijun_ctrl_server_destroy(srv);
        else close(lfd);
        (void)unlink(sock);
        return;
    }

    int32_t sc = 0;
    char jbuf[1536];
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF,
                       "nlp_privacy.conf\noffline_privacy_mode=1\npure_offline_mode=1\n",
                       &sc, jbuf, sizeof(jbuf)) == 0 && sc == 0,
          "T7 OHOS7 o:r: + :x + 320B padded :sys/commonUI:1 allowed to write nlp_privacy.conf");
    CHECK(raw_ipc_send(sock, DIJUN_OP_GET_STATE, NULL, &sc, jbuf, sizeof(jbuf)) == 0 &&
          sc == 0 && strstr(jbuf, "\"nlpPrivacyMode\":1") != NULL,
          "T7 GET_STATE returns nlpPrivacyMode=1 under OHOS7 peersec");

#ifndef WITHOUT_R3F_PEER_AUTH_CHECK
    /* Reversed MLS range x50.x10 rejected (#278 BUG11) */
    peer.sec = "o:r:system_basic_hap:s0:x50.x10";
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF,
                       "nlp_privacy.conf\noffline_privacy_mode=0\npure_offline_mode=0\n",
                       &sc, jbuf, sizeof(jbuf)) == 0 && sc == -EACCES,
          "T7 reversed MLS range x50.x10 rejected -EACCES");

    /* Extra argv after NUL rejected (#278 BUG9) */
    peer.sec = "o:r:system_basic_hap:s0:x10";
#else
    /* Untrusted normal_hap rejected on pre-#278 baseline */
    peer.sec = "u:r:normal_hap:s0:c10";
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF,
                       "nlp_privacy.conf\noffline_privacy_mode=0\npure_offline_mode=0\n",
                       &sc, jbuf, sizeof(jbuf)) == 0 && sc == -EACCES,
          "T7 normal_hap rejected -EACCES");

    peer.sec = "u:r:system_basic_hap:s0:c10";
#endif
    peer.pid = 42002;
    CHECK(raw_ipc_send(sock, DIJUN_OP_WRITE_CONF,
                       "nlp_privacy.conf\noffline_privacy_mode=0\npure_offline_mode=0\n",
                       &sc, jbuf, sizeof(jbuf)) == 0 && sc == -EACCES,
          "T7 extra argv after NUL rejected -EACCES");

    dijun_ctrl_server_stop(srv);
    pthread_join(th, NULL);
    dijun_ctrl_server_destroy(srv);
    (void)unlink(sock);
}

int main(int argc, char **argv) {
    char base_dir[256];
    if (argc >= 2 && argv[1][0] != '\0') {
        snprintf(base_dir, sizeof(base_dir), "%s", argv[1]);
    } else {
        char cwd[200];
        if (!getcwd(cwd, sizeof(cwd))) {
            fprintf(stderr, "getcwd failed\n");
            return 2;
        }
        snprintf(base_dir, sizeof(base_dir), "%s/t_nlp_run", cwd);
    }
    if (mkdir_p(base_dir) != 0) {
        fprintf(stderr, "mkdir_p(%s) failed: %s\n", base_dir, strerror(errno));
        return 2;
    }

    int fd_start = count_open_fds();
    test_t1_parser_matrix();
    test_t2_validate_conf();
    test_t3_to_t8_e2e(base_dir);
    test_t7_r3f_peer_auth_interop(base_dir);
    int fd_end = count_open_fds();
    int fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : -999;
    CHECK(fd_delta == 0, "Global fd_delta == 0");

    printf("POST_R3_NLP_PRIVACY_SUITE PASS=%d FAIL=%d fd_start=%d fd_end=%d fd_delta=%d\n",
           g_pass, g_fail, fd_start, fd_end, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
