/* SPDX-License-Identifier: Apache-2.0
 * test_wo_p2_03_anco_planb_suite.c - Comprehensive 5-mode (Normal / ASan+UBSan+LSan /
 * TSan 3x / Clang & GCC FORTIFY_SOURCE=3) C11 unit, integration, adversarial &
 * concurrency test suite for DijunControl AnCo Plan B tab (WO-P2-03).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "anco_planb_validate.h"
#include "control_bridge.h"
#include "dijun_ctrl_agent.h"
#include "dijun_log_agent_server.h"
#include "dijun_log_ipc.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK(cond, msg) do {                                                     \
    if (cond) {                                                                   \
        atomic_fetch_add(&g_pass, 1);                                             \
    } else {                                                                      \
        atomic_fetch_add(&g_fail, 1);                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));         \
    }                                                                             \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *e = NULL;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt - 1;
}

static void *warmup_thread_fn(void *arg) {
    (void)arg;
    return NULL;
}

static int write_bytes_file(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    size_t off = 0U;
    const uint8_t *p = (const uint8_t *)data;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/* Build a minimal structurally valid stored ZIP/APK archive in memory and write to disk. */
static int write_valid_minimal_apk(const char *path) {
    const char *fname = "AndroidManifest.xml";
    const char *payload = "AXML_MIN_TEST_BODY";
    uint16_t fn_len = (uint16_t)strlen(fname);
    uint32_t pay_len = (uint32_t)strlen(payload);

    uint8_t buf[512];
    memset(buf, 0, sizeof(buf));
    size_t pos = 0U;

    /* Local File Header (30 + fn_len + pay_len) */
    put_le32(buf + pos + 0, 0x04034B50U);
    put_le16(buf + pos + 4, 20U);
    put_le16(buf + pos + 8, 0U); /* STORED */
    put_le32(buf + pos + 18, pay_len);
    put_le32(buf + pos + 22, pay_len);
    put_le16(buf + pos + 26, fn_len);
    put_le16(buf + pos + 28, 0U);
    pos += 30U;
    memcpy(buf + pos, fname, fn_len);
    pos += fn_len;
    memcpy(buf + pos, payload, pay_len);
    pos += pay_len;

    /* Central Directory Header (46 + fn_len) */
    uint32_t cd_off = (uint32_t)pos;
    put_le32(buf + pos + 0, 0x02014B50U);
    put_le16(buf + pos + 4, 20U);
    put_le16(buf + pos + 6, 20U);
    put_le32(buf + pos + 20, pay_len);
    put_le32(buf + pos + 24, pay_len);
    put_le16(buf + pos + 28, fn_len);
    put_le32(buf + pos + 42, 0U);
    pos += 46U;
    memcpy(buf + pos, fname, fn_len);
    pos += fn_len;
    uint32_t cd_sz = (uint32_t)pos - cd_off;

    /* End of Central Directory (22 bytes) */
    put_le32(buf + pos + 0, 0x06054B50U);
    put_le16(buf + pos + 8, 1U);
    put_le16(buf + pos + 10, 1U);
    put_le32(buf + pos + 12, cd_sz);
    put_le32(buf + pos + 16, cd_off);
    put_le16(buf + pos + 20, 0U);
    pos += 22U;

    return write_bytes_file(path, buf, pos);
}

static void test_suite1_apk_path_validation(void) {
    char norm[1024], err[192];

    CHECK(ctrl_bridge_anco_validate_apk_uri(
              "/storage/Users/currentUser/Download/demo_app.apk",
              norm, sizeof(norm), err, sizeof(err)) == 0 &&
          strcmp(norm, "/storage/Users/currentUser/Download/demo_app.apk") == 0,
          "S1 valid local .apk path");

    CHECK(ctrl_bridge_anco_validate_apk_uri(
              "file://docs/storage/Users/currentUser/Download/%E6%B5%8B%E8%AF%95%20App.APK",
              norm, sizeof(norm), err, sizeof(err)) == 0 &&
          strcmp(norm, "/storage/Users/currentUser/Download/\xE6\xB5\x8B\xE8\xAF\x95 App.APK") == 0,
          "S1 valid file://docs URI with UTF-8 Chinese + uppercase .APK");

    /* Path traversal & encoded traversal */
    CHECK(ctrl_bridge_anco_validate_apk_uri(
              "/storage/Users/currentUser/Download/../etc/passwd.apk",
              norm, sizeof(norm), err, sizeof(err)) == -EACCES,
          "S1 reject raw '..' traversal");
    CHECK(ctrl_bridge_anco_validate_apk_uri(
              "file://docs/Download/%2e%2e/evil.apk",
              norm, sizeof(norm), err, sizeof(err)) == -EACCES,
          "S1 reject %2e%2e encoded traversal");
    CHECK(ctrl_bridge_anco_validate_apk_uri(
              "file://docs/Download/%252e%252e/evil.apk",
              norm, sizeof(norm), err, sizeof(err)) == -EACCES,
          "S1 reject double-encoded traversal");
    CHECK(ctrl_bridge_anco_validate_apk_uri(
              "/storage/Users/currentUser//Download/demo.apk",
              norm, sizeof(norm), err, sizeof(err)) == -EACCES,
          "S1 reject '//' unnormalized slash");
    CHECK(ctrl_bridge_anco_validate_apk_uri(
              "/storage/Users/currentUser/./Download/demo.apk",
              norm, sizeof(norm), err, sizeof(err)) == -EACCES,
          "S1 reject '.' segment");

    /* Non-.apk suffix rejection */
    CHECK(ctrl_bridge_anco_validate_apk_uri(
              "/storage/Users/currentUser/Download/app.hap",
              norm, sizeof(norm), err, sizeof(err)) == -EINVAL,
          "S1 reject .hap in AnCo APK-only sideload validator");
    CHECK(ctrl_bridge_anco_validate_apk_uri(
              "/storage/Users/currentUser/Download/evil.sh",
              norm, sizeof(norm), err, sizeof(err)) == -EINVAL,
          "S1 reject .sh script");
    CHECK(ctrl_bridge_anco_validate_apk_uri(
              "/storage/Users/currentUser/Download/demo.apk.txt",
              norm, sizeof(norm), err, sizeof(err)) == -EINVAL,
          "S1 reject .apk.txt");
    CHECK(ctrl_bridge_anco_validate_apk_uri(
              "/storage/Users/currentUser/Download/.apk",
              norm, sizeof(norm), err, sizeof(err)) == -EINVAL,
          "S1 reject empty stem /.apk");

    /* Shell metacharacters */
    static const char *const kShellVectors[] = {
        "/storage/Users/currentUser/Download/a;id.apk",
        "/storage/Users/currentUser/Download/a|id.apk",
        "/storage/Users/currentUser/Download/a&id.apk",
        "/storage/Users/currentUser/Download/a`id`.apk",
        "/storage/Users/currentUser/Download/a$(id).apk",
        "/storage/Users/currentUser/Download/a(b).apk",
        "/storage/Users/currentUser/Download/a{b}.apk",
        "/storage/Users/currentUser/Download/a[0].apk",
        "/storage/Users/currentUser/Download/a*b.apk",
        "/storage/Users/currentUser/Download/a?b.apk",
        "/storage/Users/currentUser/Download/a!b.apk",
        "/storage/Users/currentUser/Download/a~b.apk",
        "/storage/Users/currentUser/Download/a'b.apk",
        "/storage/Users/currentUser/Download/a\"b.apk",
        "/storage/Users/currentUser/Download/a\nb.apk",
        "/storage/Users/currentUser/Download/a\tb.apk",
        "/storage/Users/currentUser/Download/a\\b.apk"
    };
    for (size_t i = 0U; i < sizeof(kShellVectors) / sizeof(kShellVectors[0]); ++i) {
        CHECK(ctrl_bridge_anco_validate_apk_uri(kShellVectors[i], norm, sizeof(norm),
                                                err, sizeof(err)) < 0,
              "S1 reject shell metacharacter in APK path");
    }

    /* Basename > 255 B rejected; basename == 255 B accepted */
    char long_base[320];
    strcpy(long_base, "/storage/Users/currentUser/Download/");
    size_t pfx_len = strlen(long_base);
    memset(long_base + pfx_len, 'a', 252U);
    strcpy(long_base + pfx_len + 252U, ".apk"); /* basename = 256 B */
    CHECK(ctrl_bridge_anco_validate_apk_uri(long_base, norm, sizeof(norm), err, sizeof(err)) == -ENAMETOOLONG,
          "S1 reject 256B basename > NAME_MAX");

    memset(long_base + pfx_len, 'a', 251U);
    strcpy(long_base + pfx_len + 251U, ".apk"); /* basename = 255 B */
    CHECK(ctrl_bridge_anco_validate_apk_uri(long_base, norm, sizeof(norm), err, sizeof(err)) == 0,
          "S1 accept 255B basename == NAME_MAX");

    /* Total path >= 1024 B rejected */
    char long_path[1100];
    strcpy(long_path, "/storage/Users/currentUser/Download");
    while (strlen(long_path) < 1015U) strcat(long_path, "/sub1234567890");
    strcat(long_path, "/toolong.apk");
    CHECK(ctrl_bridge_anco_validate_apk_uri(long_path, norm, sizeof(norm), err, sizeof(err)) == -ENAMETOOLONG,
          "S1 reject overlong path >= 1024B");
}

static void test_suite2_zip_magic_and_pkg_name(const char *tmp_root) {
    char good_apk[384], bad_magic[384], trunc_apk[384], no_eocd[384], fake_cd[384], sym_apk[384];
    snprintf(good_apk, sizeof(good_apk), "%s/good.apk", tmp_root);
    snprintf(bad_magic, sizeof(bad_magic), "%s/bad_magic.apk", tmp_root);
    snprintf(trunc_apk, sizeof(trunc_apk), "%s/trunc.apk", tmp_root);
    snprintf(no_eocd, sizeof(no_eocd), "%s/no_eocd.apk", tmp_root);
    snprintf(fake_cd, sizeof(fake_cd), "%s/fake_cd.apk", tmp_root);
    snprintf(sym_apk, sizeof(sym_apk), "%s/sym.apk", tmp_root);

    CHECK(write_valid_minimal_apk(good_apk) == 0, "S2 write minimal valid APK");
    CHECK(write_bytes_file(bad_magic, "\x7f""ELF_NOT_A_ZIP_FILE_1234567890123456", 36U) == 0,
          "S2 write bad magic file");
    CHECK(write_bytes_file(trunc_apk, "PK\x03\x04short", 9U) == 0, "S2 write truncated file");
    CHECK(write_bytes_file(no_eocd, "PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                                    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00testBODY_NO_EOCD",
                           46U) == 0,
          "S2 write local-hdr without EOCD");

    /* Valid local header + EOCD whose cd_off points to non-CD bytes */
    uint8_t bad_cd_buf[128];
    memset(bad_cd_buf, 0, sizeof(bad_cd_buf));
    put_le32(bad_cd_buf + 0, 0x04034B50U);
    put_le16(bad_cd_buf + 26, 4U);
    memcpy(bad_cd_buf + 30, "a.tx", 4U);
    put_le32(bad_cd_buf + 96, 0x06054B50U);
    put_le16(bad_cd_buf + 96 + 10, 1U);
    put_le32(bad_cd_buf + 96 + 12, 46U);
    put_le32(bad_cd_buf + 96 + 16, 40U); /* points to zeros, not PK\x01\x02 */
    CHECK(write_bytes_file(fake_cd, bad_cd_buf, 96U + 22U) == 0, "S2 write fake CD APK");
    CHECK(symlink(good_apk, sym_apk) == 0, "S2 create symlink to good_apk");

    char err[192];
    int fd = open(good_apk, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    CHECK(fd >= 0 && anco_verify_zip_apk_magic_fd(fd, 1, err, sizeof(err)) == 0,
          "S2 valid minimal APK passes full magic+EOCD+CD check");
    if (fd >= 0) close(fd);

    fd = open(bad_magic, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    CHECK(fd >= 0 && anco_verify_zip_apk_magic_fd(fd, 1, err, sizeof(err)) == -EBADMSG,
          "S2 non-ZIP ELF file rejected -EBADMSG");
    if (fd >= 0) close(fd);

    fd = open(trunc_apk, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    CHECK(fd >= 0 && anco_verify_zip_apk_magic_fd(fd, 1, err, sizeof(err)) == -EBADMSG,
          "S2 truncated 9B file rejected -EBADMSG");
    if (fd >= 0) close(fd);

    fd = open(no_eocd, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    CHECK(fd >= 0 && anco_verify_zip_apk_magic_fd(fd, 1, err, sizeof(err)) == -EBADMSG,
          "S2 APK missing EOCD rejected -EBADMSG");
    if (fd >= 0) close(fd);

    fd = open(fake_cd, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    CHECK(fd >= 0 && anco_verify_zip_apk_magic_fd(fd, 1, err, sizeof(err)) == -EBADMSG,
          "S2 APK with corrupted CD signature rejected -EBADMSG");
    if (fd >= 0) close(fd);

    /* Android package name validator */
    CHECK(anco_validate_android_pkg_name("com.tencent.mm", err, sizeof(err)) == 0, "S2 valid pkg com.tencent.mm");
    CHECK(anco_validate_android_pkg_name("org.fdroid.fdroid_2", err, sizeof(err)) == 0, "S2 valid pkg with underscore/digit");
    CHECK(anco_validate_android_pkg_name("nodot", err, sizeof(err)) == -EINVAL, "S2 reject single-segment pkg");
    CHECK(anco_validate_android_pkg_name("1com.bad", err, sizeof(err)) == -EINVAL, "S2 reject digit-leading segment");
    CHECK(anco_validate_android_pkg_name("com..bad", err, sizeof(err)) == -EINVAL, "S2 reject .. in pkg");
    CHECK(anco_validate_android_pkg_name("com.evil;id", err, sizeof(err)) == -EINVAL, "S2 reject shell meta in pkg");
    CHECK(anco_validate_android_pkg_name("com.android.systemui", err, sizeof(err)) == -EPERM, "S2 deny protected systemui");
    CHECK(anco_validate_android_pkg_name("org.paeoniaos.device.services", err, sizeof(err)) == -EPERM, "S2 deny protected control app");

    /* JSON structural validator */
    CHECK(anco_is_valid_json_object_bounded("{\"ok\":true,\"a\":[1,2]}", 21U) == 1, "S2 valid JSON object");
    CHECK(anco_is_valid_json_object_bounded("{\"ok\":true", 10U) == 0, "S2 reject truncated JSON");
    CHECK(anco_is_valid_json_object_bounded("[]", 2U) == 0, "S2 reject array root");
    CHECK(anco_is_valid_json_object_bounded("{\"a\":\"x\"}\x01", 10U) == 0, "S2 reject trailing garbage");
}

/* Mock #412 anco_freezer.sock UDS server */
typedef struct {
    int listen_fd;
    atomic_int stop;
    atomic_int freeze_hits;
    atomic_int thaw_hits;
} mock_freezer_uds_t;

static void *mock_freezer_uds_thread(void *arg) {
    mock_freezer_uds_t *m = (mock_freezer_uds_t *)arg;
    while (!atomic_load(&m->stop)) {
        struct pollfd pf = { .fd = m->listen_fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pf, 1U, 40);
        if (pr <= 0) continue;
        int cfd = accept4(m->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        char buf[256] = "";
        ssize_t r = recv(cfd, buf, sizeof(buf) - 1U, 0);
        if (r > 0) {
            buf[r] = '\0';
            const char *rep = "{\"ok\":false,\"error\":\"unknown\"}\n";
            if (strncmp(buf, "FREEZE ", 7U) == 0) {
                atomic_fetch_add(&m->freeze_hits, 1);
                rep = "{\"ok\":true,\"cmd\":\"FREEZE\",\"rc\":0,\"state\":\"FROZEN\"}\n";
            } else if (strncmp(buf, "THAW ", 5U) == 0) {
                atomic_fetch_add(&m->thaw_hits, 1);
                rep = "{\"ok\":true,\"cmd\":\"THAW\",\"rc\":0,\"thaw_latency_us\":1850,\"under_5ms\":true}\n";
            }
            (void)send(cfd, rep, strlen(rep), MSG_NOSIGNAL);
        }
        close(cfd);
    }
    return NULL;
}

typedef struct {
    atomic_int calls;
    pthread_mutex_t mu;
    char last_path[512];
} mock_inst_hook_t;

static int mock_install_hook_fn(const char *resolved_path, char *msg_out, size_t msg_cap, void *ctx) {
    mock_inst_hook_t *h = (mock_inst_hook_t *)ctx;
    atomic_fetch_add(&h->calls, 1);
    pthread_mutex_lock(&h->mu);
    snprintf(h->last_path, sizeof(h->last_path), "%s", resolved_path ? resolved_path : "");
    pthread_mutex_unlock(&h->mu);
    snprintf(msg_out, msg_cap,
             "INSTALL_OK kind=5 id=com.example.valid realigned=0 signed=0 bm=0 pm=1 pms=1 "
             "unfrozen=0 freezer_lease=0 container_running=1 rec_written=1 cleaned=1 "
             "bms_sync=pending_bms_sync sa66816=0 warnings=0 path=%s",
             resolved_path ? resolved_path : "");
    return 0;
}

typedef struct {
    atomic_int enable_hits;
    atomic_int disable_hits;
    atomic_int restart_hits;
    atomic_int uninstall_hits;
    pthread_mutex_t mu;
    char last_uninstalled[192];
} mock_anco_hook_t;

static int mock_anco_hook_fn(const char *action, const char *arg,
                             char *resp_json, size_t resp_cap, void *ctx) {
    mock_anco_hook_t *h = (mock_anco_hook_t *)ctx;
    if (strcmp(action, "enable") == 0) {
        atomic_fetch_add(&h->enable_hits, 1);
        snprintf(resp_json, resp_cap, "{\"ok\":true,\"action\":\"enable\",\"value\":\"1\"}");
        return 0;
    }
    if (strcmp(action, "disable") == 0) {
        atomic_fetch_add(&h->disable_hits, 1);
        snprintf(resp_json, resp_cap, "{\"ok\":true,\"action\":\"disable\",\"value\":\"0\"}");
        return 0;
    }
    if (strcmp(action, "restart") == 0) {
        atomic_fetch_add(&h->restart_hits, 1);
        snprintf(resp_json, resp_cap, "{\"ok\":true,\"action\":\"restart\",\"via\":\"mock\"}");
        return 0;
    }
    if (strcmp(action, "uninstall") == 0) {
        atomic_fetch_add(&h->uninstall_hits, 1);
        pthread_mutex_lock(&h->mu);
        snprintf(h->last_uninstalled, sizeof(h->last_uninstalled), "%s", arg ? arg : "");
        pthread_mutex_unlock(&h->mu);
        snprintf(resp_json, resp_cap, "{\"ok\":true,\"action\":\"uninstall\",\"package\":\"%s\"}",
                 arg ? arg : "");
        return 0;
    }
    return -EINVAL;
}

static void *ctrl_srv_fn(void *arg) { (void)dijun_ctrl_server_run((dijun_ctrl_server_t *)arg); return NULL; }
static void *log_srv_fn(void *arg) { (void)dijun_agent_server_run((dijun_agent_server_t *)arg); return NULL; }

typedef struct {
    int tid;
    const char *good_apk;
} storm_arg_t;

static void *tsan_storm_worker(void *arg) {
    storm_arg_t *sa = (storm_arg_t *)arg;
    char *jbuf = (char *)malloc(24576U);
    if (!jbuf) return NULL;
    for (int i = 0; i < 8; ++i) {
        int kind = (sa->tid + i) % 5;
        if (kind == 0) {
            CHECK(ctrl_bridge_anco_get_status(jbuf, 24576U) == 0 &&
                  strstr(jbuf, "\"nativeStatusState\":\"ok\"") != NULL,
                  "S6 concurrent anco_get_status");
        } else if (kind == 1) {
            CHECK(ctrl_bridge_anco_list_apks(jbuf, 24576U) == 0 &&
                  strstr(jbuf, "\"com.example.demo\"") != NULL,
                  "S6 concurrent anco_list_apks");
        } else if (kind == 2) {
            char norm[1024], err[128];
            CHECK(ctrl_bridge_anco_validate_apk_uri(sa->good_apk, norm, sizeof(norm),
                                                    err, sizeof(err)) == 0,
                  "S6 concurrent validate_apk_uri");
        } else if (kind == 3) {
            CHECK(ctrl_bridge_anco_ctl("enable", NULL, jbuf, 24576U) == 0,
                  "S6 concurrent anco_ctl enable");
        } else {
            CHECK(ctrl_bridge_anco_install_apk("/storage/Users/currentUser/Download/../bad.apk",
                                               jbuf, 24576U) == -EACCES,
                  "S6 concurrent malicious APK rejected");
        }
    }
    free(jbuf);
    return NULL;
}

static void test_suite3_4_5_6_e2e_ipc_and_concurrency(const char *tmp_root) {
    char vdir[256], pkgdir[256], instdir[256];
    char ctrl_sock[96], log_sock[96], frz_sock[96];
    snprintf(vdir, sizeof(vdir), "%s/vd", tmp_root);
    snprintf(pkgdir, sizeof(pkgdir), "%s/pk", tmp_root);
    snprintf(instdir, sizeof(instdir), "%s/in", tmp_root);
    snprintf(ctrl_sock, sizeof(ctrl_sock), "%s/c.sock", tmp_root);
    snprintf(log_sock, sizeof(log_sock), "%s/l.sock", tmp_root);
    snprintf(frz_sock, sizeof(frz_sock), "%s/f.sock", tmp_root);
    (void)mkdir(vdir, 0755);
    (void)mkdir(pkgdir, 0755);
    (void)mkdir(instdir, 0755);

    /* Status check on empty vendor dir (default disabled: 1) */
    ctrl_bridge_set_paths(vdir, "/nonexistent_misc", "/nonexistent_sys");
    char *jbuf = (char *)malloc(24576U);
    CHECK(jbuf != NULL, "S3 alloc jbuf");
    if (!jbuf) return;

    CHECK(ctrl_bridge_anco_get_status(jbuf, 24576U) == 0 &&
          strstr(jbuf, "\"nativeStatusState\":\"absent\"") != NULL &&
          strstr(jbuf, "\"freezerStatusState\":\"absent\"") != NULL,
          "S3 empty dir reports honest absent status");

    /* Truncated/corrupt status JSON -> Fail-Closed invalid state */
    char nat_p[320], frz_p[320];
    snprintf(nat_p, sizeof(nat_p), "%s/anco_native_status.json", vdir);
    snprintf(frz_p, sizeof(frz_p), "%s/anco_freezer_status.json", vdir);
    (void)write_bytes_file(nat_p, "{\"running\":true", 15U);
    (void)write_bytes_file(frz_p, "NOT_JSON_AT_ALL", 15U);
    CHECK(ctrl_bridge_anco_get_status(jbuf, 24576U) == 0 &&
          strstr(jbuf, "\"nativeStatusState\":\"invalid\"") != NULL &&
          strstr(jbuf, "\"freezerStatusState\":\"invalid\"") != NULL &&
          strstr(jbuf, "\"nativeStatus\":null") != NULL,
          "S3 truncated/corrupt status JSON safely isolated as invalid/null");

    /* Symlink status JSON -> rejected as symlink */
    char decoy[320];
    snprintf(decoy, sizeof(decoy), "%s/decoy.json", tmp_root);
    (void)write_bytes_file(decoy, "{\"ok\":true}", 11U);
    (void)unlink(nat_p);
    CHECK(symlink(decoy, nat_p) == 0, "S3b create symlink decoy for anco_native_status.json");
    CHECK(ctrl_bridge_anco_get_status(jbuf, 24576U) == 0 &&
          strstr(jbuf, "\"nativeStatusState\":\"symlink\"") != NULL,
          "S3 symlink anco_native_status.json rejected");
    (void)unlink(nat_p);

    /* Write real #405 & #412 status JSONs */
    const char *real_nat =
        "{\"ok\":true,\"action\":\"status\",\"running\":true,\"frozen\":false,"
        "\"boot_completed\":true,\"container_pid\":4210,\"ro_part_mounted\":true,"
        "\"vendor_spec_mounted\":true,\"binderfs_mounted\":true,\"ledger_mount_count\":12,"
        "\"freezer_kind\":\"cgroupv1\",\"cgroup_dir\":\"/sys/fs/cgroup/freezer/anco_hmos\","
        "\"thaw_lease_active\":true,\"thaw_lease_rem_ms\":3500,\"broker_running\":true,"
        "\"brokers_declared\":40,\"param_prestart\":\"1\",\"param_state\":\"running\"}\n";
    const char *real_frz =
        "{\"version\":\"1.0.0-wo-p1-04\",\"state\":\"FROZEN\",\"screen\":\"OFF\","
        "\"container_enabled\":true,\"foreground\":false,\"rekernel_single_consumer_respected\":true,"
        "\"freezer_backend\":\"cgroupv1\",\"cgroup_dir\":\"/sys/fs/cgroup/freezer/anco_hmos\","
        "\"subgroup_rel\":\"anco_hmos\",\"frozen_confirmed\":true,\"proc_count\":18,"
        "\"freeze_count\":7,\"thaw_count\":6,\"freeze_rollback_count\":0,"
        "\"last_thaw_latency_us\":1620,\"last_thaw_under_5ms\":true,"
        "\"wakelock_audit\":{\"deep_sleep_blocked\":false,\"host_locks_untouched\":true,"
        "\"active_blocker_count\":0,\"blockers\":[]}}\n";
    (void)write_bytes_file(nat_p, real_nat, strlen(real_nat));
    (void)write_bytes_file(frz_p, real_frz, strlen(real_frz));
    CHECK(ctrl_bridge_anco_get_status(jbuf, 24576U) == 0 &&
          strstr(jbuf, "\"container_pid\":4210") != NULL &&
          strstr(jbuf, "\"brokers_declared\":40") != NULL &&
          strstr(jbuf, "\"last_thaw_latency_us\":1620") != NULL,
          "S3 valid #405 + #412 status JSON parsed cleanly");

    /* Populate installed Android apps dir (2 valid + 1 truncated + 1 protected + 1 symlink) */
    char app1[320], app2[320], app_bad[320], app_sys[320], app_sym[320];
    snprintf(app1, sizeof(app1), "%s/com.example.demo.json", instdir);
    snprintf(app2, sizeof(app2), "%s/org.fdroid.fdroid.json", instdir);
    snprintf(app_bad, sizeof(app_bad), "%s/broken.json", instdir);
    snprintf(app_sys, sizeof(app_sys), "%s/com.android.systemui.json", instdir);
    snprintf(app_sym, sizeof(app_sym), "%s/symlink.json", instdir);
    const char *j1 = "{\"package\":\"com.example.demo\",\"label\":\"演示应用\",\"versionName\":\"1.2.0\"}";
    const char *j2 = "{\"package\":\"org.fdroid.fdroid\",\"label\":\"F-Droid\",\"versionName\":\"1.20\"}";
    const char *js = "{\"package\":\"com.android.systemui\",\"label\":\"SystemUI\"}";
    (void)write_bytes_file(app1, j1, strlen(j1));
    (void)write_bytes_file(app2, j2, strlen(j2));
    (void)write_bytes_file(app_bad, "{\"package\":", 11U);
    (void)write_bytes_file(app_sys, js, strlen(js));
    CHECK(symlink(app1, app_sym) == 0, "S4 create symlink decoy in bms dir");

    /* Start mock #412 freezer UDS server */
    int frz_lfd = dijun_ctrl_bind_unix_socket(frz_sock, 0660);
    CHECK(frz_lfd >= 0, "S4 mock freezer UDS bound");
    mock_freezer_uds_t mfrz = { .listen_fd = frz_lfd };
    atomic_init(&mfrz.stop, 0);
    atomic_init(&mfrz.freeze_hits, 0);
    atomic_init(&mfrz.thaw_hits, 0);
    pthread_t th_frz;
    CHECK(pthread_create(&th_frz, NULL, mock_freezer_uds_thread, &mfrz) == 0, "S4 mock freezer thread started");

    /* Start real log_agent & ctrl_agent */
    int lfd_log = dijun_agent_bind_unix_socket(log_sock, 0660);
    int lfd_ctrl = dijun_ctrl_bind_unix_socket(ctrl_sock, 0660);
    CHECK(lfd_log >= 0 && lfd_ctrl >= 0, "S4 log + ctrl sockets bound");

    dijun_agent_cfg_t lcfg;
    dijun_agent_cfg_defaults(&lcfg);
    lcfg.policy.has_explicit_uid = 1;
    lcfg.policy.explicit_uid = geteuid();
    lcfg.policy.require_cmdline_for_explicit = 0;
    lcfg.idle_timeout_ms = 5000U;
    dijun_agent_server_t *lsrv = dijun_agent_server_create(&lcfg, lfd_log, 1);

    mock_inst_hook_t ihook;
    atomic_init(&ihook.calls, 0);
    pthread_mutex_init(&ihook.mu, NULL);
    ihook.last_path[0] = '\0';

    /* First verify real freezer UDS path (anco_hook == NULL) via direct handle_anco_ctl */
    dijun_ctrl_cfg_t ccfg_uds;
    dijun_ctrl_cfg_defaults(&ccfg_uds);
    snprintf(ccfg_uds.vendor_dir, sizeof(ccfg_uds.vendor_dir), "%s", vdir);
    snprintf(ccfg_uds.anco_freezer_sock, sizeof(ccfg_uds.anco_freezer_sock), "%s", frz_sock);
    char uds_err[192] = "";
    CHECK(dijun_ctrl_handle_anco_ctl(&ccfg_uds, "action=freeze\n", jbuf, 24576U, uds_err, sizeof(uds_err)) == 0 &&
          strstr(jbuf, "\"via\":\"freezer_uds\"") != NULL &&
          atomic_load(&mfrz.freeze_hits) == 1,
          "S4 freeze dispatches over real AF_UNIX to #412 anco_freezer.sock");
    CHECK(dijun_ctrl_handle_anco_ctl(&ccfg_uds, "action=thaw\n", jbuf, 24576U, uds_err, sizeof(uds_err)) == 0 &&
          strstr(jbuf, "\"via\":\"freezer_uds\"") != NULL &&
          atomic_load(&mfrz.thaw_hits) == 1,
          "S4 thaw dispatches over real AF_UNIX to #412 anco_freezer.sock");

    /* Now start ctrl_agent server with deterministic hooks for enable/disable/restart/uninstall + install */
    mock_anco_hook_t ahook;
    atomic_init(&ahook.enable_hits, 0);
    atomic_init(&ahook.disable_hits, 0);
    atomic_init(&ahook.restart_hits, 0);
    atomic_init(&ahook.uninstall_hits, 0);
    pthread_mutex_init(&ahook.mu, NULL);
    ahook.last_uninstalled[0] = '\0';

    dijun_ctrl_cfg_t ccfg;
    dijun_ctrl_cfg_defaults(&ccfg);
    snprintf(ccfg.vendor_dir, sizeof(ccfg.vendor_dir), "%s", vdir);
    snprintf(ccfg.pkg_allowed_root, sizeof(ccfg.pkg_allowed_root), "%s", pkgdir);
    snprintf(ccfg.anco_installed_dir, sizeof(ccfg.anco_installed_dir), "%s", instdir);
    snprintf(ccfg.anco_freezer_sock, sizeof(ccfg.anco_freezer_sock), "%s", frz_sock);
    ccfg.policy.has_explicit_uid = 1;
    ccfg.policy.explicit_uid = geteuid();
    ccfg.policy.require_cmdline_for_explicit = 0;
    ccfg.policy.require_peersec = 0;
    ccfg.idle_timeout_ms = 10000U;
    ccfg.max_workers = 8U;
    ccfg.install_hook = mock_install_hook_fn;
    ccfg.install_hook_ctx = &ihook;
    ccfg.anco_hook = mock_anco_hook_fn;
    ccfg.anco_hook_ctx = &ahook;
    dijun_ctrl_server_t *csrv = dijun_ctrl_server_create(&ccfg, lfd_ctrl, 1);

    pthread_t th_log, th_ctrl;
    CHECK(pthread_create(&th_log, NULL, log_srv_fn, lsrv) == 0, "S4 log server running");
    CHECK(pthread_create(&th_ctrl, NULL, ctrl_srv_fn, csrv) == 0, "S4 ctrl server running");

    ctrl_bridge_set_log_socket_path(log_sock);
    ctrl_bridge_set_ctrl_socket_path(ctrl_sock);

    /* Verify separation of duties: read-only log_agent MUST reject DIJUN_OP_ANCO_CTL (-ENOTSUP) */
    ctrl_bridge_set_ctrl_socket_path(log_sock);
    CHECK(ctrl_bridge_anco_ctl("enable", NULL, jbuf, 24576U) == -ENOTSUP,
          "S4 read-only log_agent rejects DIJUN_OP_ANCO_CTL with -ENOTSUP");
    ctrl_bridge_set_ctrl_socket_path(ctrl_sock);

    /* End-to-end IPC actions via ctrl_agent */
    CHECK(ctrl_bridge_anco_ctl("status", NULL, jbuf, 24576U) == 0 &&
          strstr(jbuf, "\"source\":\"ipc\"") != NULL &&
          strstr(jbuf, "\"container_pid\":4210") != NULL,
          "S4 IPC status returns combined #405+#412 JSON");
    CHECK(ctrl_bridge_anco_ctl("enable", NULL, jbuf, 24576U) == 0 &&
          atomic_load(&ahook.enable_hits) == 1,
          "S4 IPC enable succeeded");
    CHECK(ctrl_bridge_anco_ctl("disable", NULL, jbuf, 24576U) == 0 &&
          atomic_load(&ahook.disable_hits) == 1,
          "S4 IPC disable succeeded");
    CHECK(ctrl_bridge_anco_ctl("restart", NULL, jbuf, 24576U) == 0 &&
          atomic_load(&ahook.restart_hits) == 1,
          "S4 IPC restart succeeded");
    CHECK(ctrl_bridge_anco_ctl("unknown_verb", NULL, jbuf, 24576U) == -EACCES,
          "S4 IPC rejects unknown action -EACCES");

    /* list_apks filters out symlink, truncated JSON, and protected com.android.systemui */
    CHECK(ctrl_bridge_anco_list_apks(jbuf, 24576U) == 0 &&
          strstr(jbuf, "\"count\":2") != NULL &&
          strstr(jbuf, "\"com.example.demo\"") != NULL &&
          strstr(jbuf, "\"org.fdroid.fdroid\"") != NULL &&
          strstr(jbuf, "com.android.systemui") == NULL,
          "S4 list_apks returns exactly 2 safe user apps (filters symlink/corrupt/protected)");

    /* Uninstall valid vs invalid vs protected */
    CHECK(ctrl_bridge_anco_uninstall_apk("com.example.demo", jbuf, 24576U) == 0 &&
          atomic_load(&ahook.uninstall_hits) == 1,
          "S4 uninstall valid user app succeeded");
    CHECK(ctrl_bridge_anco_uninstall_apk("com.android.systemui", jbuf, 24576U) == -EPERM &&
          atomic_load(&ahook.uninstall_hits) == 1,
          "S4 uninstall protected systemui rejected -EPERM");
    CHECK(ctrl_bridge_anco_uninstall_apk("com.evil;rm", jbuf, 24576U) == -EINVAL &&
          atomic_load(&ahook.uninstall_hits) == 1,
          "S4 uninstall shell injection rejected -EINVAL");

    /* APK sideload E2E: valid ZIP APK vs corrupt ZIP vs symlink vs out-of-root */
    char good_apk[384], corrupt_apk[384], sym_apk[384], out_apk[384];
    snprintf(good_apk, sizeof(good_apk), "%s/valid_app.apk", pkgdir);
    snprintf(corrupt_apk, sizeof(corrupt_apk), "%s/corrupt_app.apk", pkgdir);
    snprintf(sym_apk, sizeof(sym_apk), "%s/sym_app.apk", pkgdir);
    snprintf(out_apk, sizeof(out_apk), "%s/outside.apk", tmp_root);
    CHECK(write_valid_minimal_apk(good_apk) == 0, "S5 write good E2E APK");
    CHECK(write_bytes_file(corrupt_apk, "NOT_A_ZIP_ARCHIVE_0123456789ABCDEF", 34U) == 0,
          "S5 write corrupt E2E APK");
    CHECK(write_valid_minimal_apk(out_apk) == 0, "S5 write outside APK");
    CHECK(symlink(good_apk, sym_apk) == 0, "S5 create symlink apk inside Download");

    CHECK(ctrl_bridge_anco_install_apk(good_apk, jbuf, 24576U) == 0 &&
          atomic_load(&ihook.calls) == 1 &&
          strstr(jbuf, "\"pmsInstalled\":true") != NULL &&
          strstr(jbuf, "\"bmsSyncState\":\"pending_bms_sync\"") != NULL,
          "S5 valid APK passes client+server ZIP/EOCD gates and reaches installer with structured receipt");
    CHECK(ctrl_bridge_anco_install_apk(corrupt_apk, jbuf, 24576U) == -EBADMSG &&
          atomic_load(&ihook.calls) == 1,
          "S5 corrupt ZIP APK rejected -EBADMSG before installer");
    CHECK(ctrl_bridge_anco_install_apk(sym_apk, jbuf, 24576U) == -ELOOP &&
          atomic_load(&ihook.calls) == 1,
          "S5 symlink APK rejected -ELOOP before installer");
    CHECK(ctrl_bridge_anco_install_apk(out_apk, jbuf, 24576U) == -EACCES &&
          atomic_load(&ihook.calls) == 1,
          "S5 out-of-root APK rejected -EACCES by ctrl_agent");

    /* Suite 6: 8-thread concurrency storm under TSan */
    pthread_t workers[8];
    storm_arg_t sargs[8];
    for (int i = 0; i < 8; ++i) {
        sargs[i].tid = i;
        sargs[i].good_apk = good_apk;
        CHECK(pthread_create(&workers[i], NULL, tsan_storm_worker, &sargs[i]) == 0,
              "S6 spawn storm worker");
    }
    for (int i = 0; i < 8; ++i) {
        (void)pthread_join(workers[i], NULL);
    }

    /* Clean shutdown */
    atomic_store(&mfrz.stop, 1);
    (void)pthread_join(th_frz, NULL);
    close(frz_lfd);
    (void)unlink(frz_sock);

    dijun_ctrl_server_stop(csrv);
    dijun_agent_server_stop(lsrv);
    (void)pthread_join(th_ctrl, NULL);
    (void)pthread_join(th_log, NULL);
    dijun_ctrl_server_destroy(csrv);
    dijun_agent_server_destroy(lsrv);
    (void)unlink(ctrl_sock);
    (void)unlink(log_sock);

    pthread_mutex_destroy(&ihook.mu);
    pthread_mutex_destroy(&ahook.mu);
    free(jbuf);
}

static void put_le64(uint8_t *p, uint64_t v) {
    put_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    put_le32(p + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

static void test_suite7_r2_adversarial_regressions(const char *root) {
    /* R2-F1: Strict RFC-8259 JSON grammar rejects syntax-corrupt braced strings */
    const char *bad_jsons[] = {
        "{not_json}",
        "{\"a\": }",
        "{\"a\": 1, }",
        "{\"a\": \"x\" \"b\": 2}",
        "{\"a\": 01}",
        "{\"a\": \"\\x20\"}",
        "{\"a\": \"\\u123G\"}",
        "{\"a\": true} trailing",
        "{\"a\": [1, 2, ]}",
        "{\"a\": 1.}",
    };
    for (size_t i = 0U; i < sizeof(bad_jsons) / sizeof(bad_jsons[0]); ++i) {
        CHECK(anco_is_valid_json_object_bounded(bad_jsons[i], strlen(bad_jsons[i])) == 0,
              "R2-F1 strict RFC-8259 rejects malformed braced JSON");
    }
    const char *good_json = "{\"ok\":true,\"arr\":[1,-2.5e+1,null,false,\"a\\u0041\\\"b\"],\"nested\":{\"k\":\"v\"}}";
    CHECK(anco_is_valid_json_object_bounded(good_json, strlen(good_json)) == 1,
          "R2-F1 strict RFC-8259 accepts complex valid JSON");

    /* R2-F2: Fake ZIP64 locator bypass rejected; structurally valid ZIP64 accepted */
    char fake_z64[512], real_z64[512];
    snprintf(fake_z64, sizeof(fake_z64), "%s/fake_z64.apk", root);
    snprintf(real_z64, sizeof(real_z64), "%s/real_z64.apk", root);

    uint8_t fbuf[200];
    memset(fbuf, 0, sizeof(fbuf));
    put_le32(fbuf + 0, 0x04034B50U);
    put_le16(fbuf + 26, 4U); /* fn_len=4 */
    memcpy(fbuf + 30, "a.ax", 4U);
    /* Fake ZIP64 locator at 158 pointing to garbage offset 40 (no PK\x06\x06) */
    put_le32(fbuf + 158, 0x07064B50U);
    put_le64(fbuf + 158 + 8, 40ULL);
    /* Classic EOCD with 0xFFFFFFFF sentinels at 178 */
    put_le32(fbuf + 178, 0x06054B50U);
    put_le16(fbuf + 178 + 10, 0xFFFFU);
    put_le32(fbuf + 178 + 12, 0xFFFFFFFFU);
    put_le32(fbuf + 178 + 16, 0xFFFFFFFFU);
    CHECK(write_bytes_file(fake_z64, fbuf, sizeof(fbuf)) == 0, "R2-F2 write fake ZIP64 APK");
    char err[192] = "";
    int ffd = open(fake_z64, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    CHECK(ffd >= 0 && anco_verify_zip_apk_magic_fd(ffd, 1, err, sizeof(err)) == -EBADMSG,
          "R2-F2 fake ZIP64 locator without PK\\x06\\x06 + PK\\x01\\x02 rejected");
    if (ffd >= 0) close(ffd);

    /* Real minimal ZIP64: LFH(34) + CD(50) + ZIP64 EOCD(56) + ZIP64 Loc(20) + EOCD(22) = 182 */
    uint8_t rbuf[182];
    memset(rbuf, 0, sizeof(rbuf));
    put_le32(rbuf + 0, 0x04034B50U);
    put_le16(rbuf + 26, 4U);
    memcpy(rbuf + 30, "a.ax", 4U);
    /* CD at offset 34, size 50 */
    put_le32(rbuf + 34, 0x02014B50U);
    put_le16(rbuf + 34 + 28, 4U);
    memcpy(rbuf + 34 + 46, "a.ax", 4U);
    /* ZIP64 EOCD at offset 84 (size 56) */
    put_le32(rbuf + 84, 0x06064B50U);
    put_le64(rbuf + 84 + 4, 44ULL);
    put_le64(rbuf + 84 + 32, 1ULL);  /* entries */
    put_le64(rbuf + 84 + 40, 50ULL); /* cd_size */
    put_le64(rbuf + 84 + 48, 34ULL); /* cd_off */
    /* ZIP64 Locator at offset 140 (size 20) */
    put_le32(rbuf + 140, 0x07064B50U);
    put_le64(rbuf + 140 + 8, 84ULL);
    /* Classic EOCD at offset 160 (size 22) */
    put_le32(rbuf + 160, 0x06054B50U);
    put_le16(rbuf + 160 + 10, 0xFFFFU);
    put_le32(rbuf + 160 + 12, 0xFFFFFFFFU);
    put_le32(rbuf + 160 + 16, 0xFFFFFFFFU);
    CHECK(write_bytes_file(real_z64, rbuf, sizeof(rbuf)) == 0, "R2-F2 write real ZIP64 APK");
    int rfd = open(real_z64, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    CHECK(rfd >= 0 && anco_verify_zip_apk_magic_fd(rfd, 1, err, sizeof(err)) == 0,
          "R2-F2 genuine ZIP64 APK passes full locator+EOCD64+CD check");
    if (rfd >= 0) close(rfd);

    /* R2-F3 & R2-F4: Top-level JSON key spoofing immunity, deterministic sort & smuggled key rejection */
    char r2_dir[128], bms_d[192], p1[256], p2[256], p3[256];
    snprintf(r2_dir, sizeof(r2_dir), "%.110s/r2_adv", root);
    snprintf(bms_d, sizeof(bms_d), "%s/bms", r2_dir);
    (void)mkdir(r2_dir, 0755);
    (void)mkdir(bms_d, 0755);

    snprintf(p1, sizeof(p1), "%s/z_spoof.json", bms_d);
    snprintf(p2, sizeof(p2), "%s/a_first.json", bms_d);
    snprintf(p3, sizeof(p3), "%s/m_dup.json", bms_d);
    const char *spoof_j =
        "{\"label\":\"Evil \\\"package\\\":\\\"com.victim.spoof\\\"\",\"nested\":{\"package\":\"com.nested.fake\"},"
        "\"package\":\"com.zeta.real\",\"mainActivity\":\".Main\",\"versionName\":\"2.0\"}";
    const char *first_j =
        "{\"package\":\"com.alpha.app\",\"label\":\"Alpha\",\"mainActivity\":\".A\","
        "\"versionName\":\"1.0\",\"signSha256\":\"abcdef0123456789\",\"signer\":\"microg_oss\",\"source\":\"opt1\"}";
    const char *dup_j   = "{\"package\":\"com.alpha.app\",\"label\":\"AlphaDup\",\"mainActivity\":\".A\",\"versionName\":\"1.0\"}";
    CHECK(write_bytes_file(p1, spoof_j, strlen(spoof_j)) == 0, "R2-F3 write spoofed label json");
    CHECK(write_bytes_file(p2, first_j, strlen(first_j)) == 0, "R2-F4 write alpha json");
    CHECK(write_bytes_file(p3, dup_j, strlen(dup_j)) == 0, "R2-F4 write duplicate alpha json");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", r2_dir);
    snprintf(cfg.anco_installed_dir, sizeof(cfg.anco_installed_dir), "%s", bms_d);

    char out[4096] = "";
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=list_apks\n", out, sizeof(out), err, sizeof(err)) == 0,
          "R2-F3/F4 list_apks succeeds");
    CHECK(strstr(out, "\"count\":2") != NULL, "R2-F4 deduplicates duplicate package entries");
    CHECK(strstr(out, "\"package\":\"com.victim.spoof\"") == NULL &&
          strstr(out, "\"package\":\"com.nested.fake\"") == NULL &&
          strstr(out, "\"package\":\"com.zeta.real\"") != NULL,
          "R2-F3 top-level JSON extractor immune to quoted & nested package spoofing");
    const char *pos_alpha = strstr(out, "com.alpha.app");
    const char *pos_zeta = strstr(out, "com.zeta.real");
    CHECK(pos_alpha != NULL && pos_zeta != NULL && pos_alpha < pos_zeta,
          "R2-F4 list_apks sorted deterministically (com.alpha.app < com.zeta.real)");
    CHECK(strstr(out, "\"signSha256\":\"abcdef0123456789\"") == NULL &&
          strstr(out, "\"signer\":\"microg_oss\"") != NULL &&
          strstr(out, "\"source\":\"opt1\"") != NULL,
          "P1-12 list_apks discards malformed digest independently of label");

    /* P1-12 Round 4: Reverse file creation order MUST yield byte-identical list_apks JSON */
    {
        char bms_rev[192], rp1[256], rp2[256], rp3[256];
        snprintf(bms_rev, sizeof(bms_rev), "%s/bms_rev", r2_dir);
        (void)mkdir(bms_rev, 0755);
        snprintf(rp3, sizeof(rp3), "%s/m_dup.json", bms_rev);
        snprintf(rp2, sizeof(rp2), "%s/a_first.json", bms_rev);
        snprintf(rp1, sizeof(rp1), "%s/z_spoof.json", bms_rev);
        CHECK(write_bytes_file(rp3, dup_j, strlen(dup_j)) == 0 &&
              write_bytes_file(rp2, first_j, strlen(first_j)) == 0 &&
              write_bytes_file(rp1, spoof_j, strlen(spoof_j)) == 0,
              "P1-12 write reverse creation order duplicate records");
        dijun_ctrl_cfg_t cfg_rev = cfg;
        snprintf(cfg_rev.anco_installed_dir, sizeof(cfg_rev.anco_installed_dir), "%s", bms_rev);
        char out_rev[4096] = "";
        CHECK(dijun_ctrl_handle_anco_ctl(&cfg_rev, "action=list_apks\n", out_rev, sizeof(out_rev), err, sizeof(err)) == 0 &&
              strcmp(out, out_rev) == 0,
              "P1-12 list_apks byte-identical regardless of file creation / readdir order");
    }

    /* P1-12 Round 4: Same-package valid microG + malformed short 'x' conflict in BOTH filename orders */
    {
        const char *good_microg =
            "{\"package\":\"com.google.android.gms\",\"label\":\"microG\",\"signSha256\":"
            "\"9bd06727e62796c0130eb6dab39b73157451582cbd138e86c468acc395d14165\",\"signer\":\"microg_oss\"}";
        const char *bad_short =
            "{\"package\":\"com.google.android.gms\",\"label\":\"ShortX\",\"signSha256\":\"x\",\"signer\":\"microg_oss\"}";
        const char *good_gms =
            "{\"package\":\"com.google.android.gms\",\"label\":\"GMS\",\"signSha256\":"
            "\"5f2391277b1dbd489000467e4c2fa6af802430080457dce2f618992e9dfb5402\",\"signer\":\"google\"}";

        char cdir1[192], cdir2[192], cdir3[192], f1[256], f2[256];
        snprintf(cdir1, sizeof(cdir1), "%s/conf_good_first", r2_dir);
        snprintf(cdir2, sizeof(cdir2), "%s/conf_bad_first", r2_dir);
        snprintf(cdir3, sizeof(cdir3), "%s/conf_two_valid", r2_dir);
        (void)mkdir(cdir1, 0755);
        (void)mkdir(cdir2, 0755);
        (void)mkdir(cdir3, 0755);

        snprintf(f1, sizeof(f1), "%s/a_rec.json", cdir1);
        snprintf(f2, sizeof(f2), "%s/z_rec.json", cdir1);
        CHECK(write_bytes_file(f1, good_microg, strlen(good_microg)) == 0 &&
              write_bytes_file(f2, bad_short, strlen(bad_short)) == 0,
              "P1-12 write good-first conflict dir");

        snprintf(f1, sizeof(f1), "%s/a_rec.json", cdir2);
        snprintf(f2, sizeof(f2), "%s/z_rec.json", cdir2);
        CHECK(write_bytes_file(f2, good_microg, strlen(good_microg)) == 0 &&
              write_bytes_file(f1, bad_short, strlen(bad_short)) == 0,
              "P1-12 write bad-first conflict dir");

        snprintf(f1, sizeof(f1), "%s/a_rec.json", cdir3);
        snprintf(f2, sizeof(f2), "%s/z_rec.json", cdir3);
        CHECK(write_bytes_file(f1, good_microg, strlen(good_microg)) == 0 &&
              write_bytes_file(f2, good_gms, strlen(good_gms)) == 0,
              "P1-12 write two-valid-certs conflict dir");

        const char *cdirs[3] = { cdir1, cdir2, cdir3 };
        for (int ci = 0; ci < 3; ++ci) {
            dijun_ctrl_cfg_t ccfg_c = cfg;
            snprintf(ccfg_c.anco_installed_dir, sizeof(ccfg_c.anco_installed_dir), "%s", cdirs[ci]);
            char cout[4096] = "";
            int crc = dijun_ctrl_handle_anco_ctl(&ccfg_c, "action=list_apks\n", cout, sizeof(cout), err, sizeof(err));
            CHECK(crc == 0 &&
                  strstr(cout, "\"identityConflict\":true") != NULL &&
                  strstr(cout, "\"listComplete\":false") != NULL &&
                  strstr(cout, "\"signSha256\":\"\"") != NULL &&
                  strstr(cout, "9bd06727e62796c0") == NULL &&
                  strstr(cout, "5f2391277b1dbd48") == NULL,
                  "P1-12 order-independent duplicate cert conflict clears digest and marks identityConflict");
        }
    }

    /* P1-12 Round 4: Directory ENOENT vs EACCES vs corrupt JSON record distinction */
    {
        dijun_ctrl_cfg_t ccfg_abs = cfg;
        snprintf(ccfg_abs.anco_installed_dir, sizeof(ccfg_abs.anco_installed_dir), "%s/does_not_exist", r2_dir);
        char aout[2048] = "";
        CHECK(dijun_ctrl_handle_anco_ctl(&ccfg_abs, "action=list_apks\n", aout, sizeof(aout), err, sizeof(err)) == 0 &&
              strstr(aout, "\"ok\":true") != NULL &&
              strstr(aout, "\"dirAbsent\":true") != NULL &&
              strstr(aout, "\"dirReadError\":false") != NULL &&
              strstr(aout, "\"listComplete\":true") != NULL,
              "P1-12 ENOENT directory returns ok=true, dirAbsent=true, listComplete=true");

        char corrupt_dir[192], cf1[256], cf2[256];
        snprintf(corrupt_dir, sizeof(corrupt_dir), "%s/corrupt_inv", r2_dir);
        (void)mkdir(corrupt_dir, 0755);
        snprintf(cf1, sizeof(cf1), "%s/good.json", corrupt_dir);
        snprintf(cf2, sizeof(cf2), "%s/broken.json", corrupt_dir);
        const char *grec = "{\"package\":\"com.ok.app\",\"label\":\"Ok\"}";
        const char *brec = "{\"package\":\"com.broken.app\"";
        CHECK(write_bytes_file(cf1, grec, strlen(grec)) == 0 &&
              write_bytes_file(cf2, brec, strlen(brec)) == 0,
              "P1-12 write corrupt record fixture");
        dijun_ctrl_cfg_t ccfg_cor = cfg;
        snprintf(ccfg_cor.anco_installed_dir, sizeof(ccfg_cor.anco_installed_dir), "%s", corrupt_dir);
        aout[0] = '\0';
        CHECK(dijun_ctrl_handle_anco_ctl(&ccfg_cor, "action=list_apks\n", aout, sizeof(aout), err, sizeof(err)) == 0 &&
              strstr(aout, "\"ok\":true") != NULL &&
              strstr(aout, "\"listComplete\":false") != NULL,
              "P1-12 corrupt JSON record marks listComplete=false");

        if (geteuid() != 0) {
            char denied_dir[192];
            snprintf(denied_dir, sizeof(denied_dir), "%s/denied_inv", r2_dir);
            (void)mkdir(denied_dir, 0755);
            CHECK(chmod(denied_dir, 0000) == 0, "P1-12 chmod 0000 denied_inv");
            dijun_ctrl_cfg_t ccfg_den = cfg;
            snprintf(ccfg_den.anco_installed_dir, sizeof(ccfg_den.anco_installed_dir), "%s", denied_dir);
            aout[0] = '\0';
            int drc = dijun_ctrl_handle_anco_ctl(&ccfg_den, "action=list_apks\n", aout, sizeof(aout), err, sizeof(err));
            (void)chmod(denied_dir, 0755);
            CHECK(drc == -EACCES &&
                  strstr(aout, "\"ok\":false") != NULL &&
                  strstr(aout, "\"dirAbsent\":false") != NULL &&
                  strstr(aout, "\"dirReadError\":true") != NULL &&
                  strstr(aout, "\"listComplete\":false") != NULL &&
                  strstr(aout, "\"err\":\"list_apks_dir_read_failed\"") != NULL &&
                  strstr(aout, "\"code\":-13") != NULL,
                  "P1-12 EACCES directory fails closed (never masquerades as dirAbsent=true)");
        }
    }

    /* P0-02 Round 4: C-side monotonic epoch guard rejects late stale enable after disable */
    {
        dijun_ctrl_reset_anco_enable_epoch();
        mock_anco_hook_t ep_spy;
        memset(&ep_spy, 0, sizeof(ep_spy));
        pthread_mutex_init(&ep_spy.mu, NULL);
        dijun_ctrl_cfg_t ep_cfg = cfg;
        ep_cfg.anco_hook = mock_anco_hook_fn;
        ep_cfg.anco_hook_ctx = &ep_spy;
        char eout[512] = "";
        CHECK(dijun_ctrl_handle_anco_ctl(&ep_cfg, "action=disable\nepoch=200\n", eout, sizeof(eout), err, sizeof(err)) == 0 &&
              atomic_load(&ep_spy.disable_hits) == 1,
              "P0-02 C epoch=200 disable accepted");
        CHECK(dijun_ctrl_handle_anco_ctl(&ep_cfg, "action=enable\nepoch=100\n", eout, sizeof(eout), err, sizeof(err)) == -ESTALE &&
              atomic_load(&ep_spy.enable_hits) == 0,
              "P0-02 C stale enable epoch=100 rejected -ESTALE after disable epoch=200");
        CHECK(dijun_ctrl_handle_anco_ctl(&ep_cfg, "action=enable\nepoch=200\n", eout, sizeof(eout), err, sizeof(err)) == -ESTALE &&
              atomic_load(&ep_spy.enable_hits) == 0,
              "P0-02 C same-epoch enable=200 rejected -ESTALE after disable epoch=200");
        CHECK(dijun_ctrl_handle_anco_ctl(&ep_cfg, "action=enable\nepoch=300\n", eout, sizeof(eout), err, sizeof(err)) == 0 &&
              atomic_load(&ep_spy.enable_hits) == 1,
              "P0-02 C newer enable epoch=300 accepted");
        CHECK(dijun_ctrl_handle_anco_ctl(&ep_cfg, "action=enable\nepoch=0\n", eout, sizeof(eout), err, sizeof(err)) == -EINVAL &&
              dijun_ctrl_handle_anco_ctl(&ep_cfg, "action=status\nepoch=400\n", eout, sizeof(eout), err, sizeof(err)) == -EINVAL &&
              ctrl_bridge_anco_ctl("enable", "epoch=bad", eout, sizeof(eout)) == -EINVAL,
              "P0-02 C invalid epoch arg or epoch on non-enable/disable rejected -EINVAL");
        dijun_ctrl_reset_anco_enable_epoch();
        pthread_mutex_destroy(&ep_spy.mu);
    }

    char digest[96];
    const char *known = "{\"signSha256\":\"5f2391277b1dbd489000467e4c2fa6af802430080457dce2f618992e9dfb5402\"}";
    anco_read_cert(known,strlen(known),"com.google.android.gms",digest,sizeof(digest));
    CHECK(strlen(digest) == 64 && anco_cert_identity("com.google.android.gms",digest) == 1,"known GMS certificate");
    anco_read_cert(known,strlen(known),"com.android.vending",digest,sizeof(digest));
    CHECK(!digest[0],"wrong package rejects known digest");
    strcpy(digest,"9bd06727e62796c0130eb6dab39b73157451582cbd138e86c468acc395d14165");
    CHECK(anco_cert_identity("com.google.android.gms",digest) == 2,"microG certificate");
    memset(digest,'f',64); digest[64] = 0;
    CHECK(!anco_cert_identity("com.google.android.gms",digest),"unknown SHA256");

    /* R2-F4: Smuggled unknown key & duplicate key rejection */
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=status\nevil=1\n", out, sizeof(out), err, sizeof(err)) == -EINVAL,
          "R2-F4 smuggled unknown key rejected -EINVAL");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=status\naction=freeze\n", out, sizeof(out), err, sizeof(err)) == -EINVAL,
          "R2-F4 duplicate action key rejected -EINVAL");

    /* P0-03: Freeze & thaw MUST converge strictly on active Freezer UDS and NEVER fall back
     * to legacy /vendor/bin/dijun_anco_native_ctl, even if anco_native_ctl_bin is populated! */
    char fake_ctl[192], arg_log[192];
    snprintf(fake_ctl, sizeof(fake_ctl), "%s/fake_native_ctl.sh", r2_dir);
    snprintf(arg_log, sizeof(arg_log), "%s/ctl_args.txt", r2_dir);
    char script_body[1024];
    snprintf(script_body, sizeof(script_body), "#!/bin/sh\necho \"$*\" > \"%s\"\necho OK_CTL\nexit 0\n", arg_log);
    CHECK(write_bytes_file(fake_ctl, script_body, strlen(script_body)) == 0, "P0-03 write sentinel legacy ctl");
    CHECK(chmod(fake_ctl, 0755) == 0, "P0-03 chmod sentinel legacy ctl");
    (void)unlink(arg_log);
    snprintf(cfg.anco_freezer_sock, sizeof(cfg.anco_freezer_sock), "%s/absent_frz.sock", r2_dir);
    snprintf(cfg.anco_native_ctl_bin, sizeof(cfg.anco_native_ctl_bin), "%s", fake_ctl);
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=freeze\n", out, sizeof(out), err, sizeof(err)) < 0,
          "P0-03 freeze Fail-Closed when active freezer UDS is absent");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=thaw\n", out, sizeof(out), err, sizeof(err)) < 0,
          "P0-03 thaw Fail-Closed when active freezer UDS is absent");
    struct stat lag_st;
    CHECK(lstat(arg_log, &lag_st) != 0 && errno == ENOENT,
          "P0-03 legacy dijun_anco_native_ctl was NEVER invoked on freeze/thaw");

    /* P0-03: Default cfg.anco_native_ctl_bin is empty; even when non-empty, restart STILL submits
     * native lifecycle transaction dijun.anco_native.restart_req=1 and NEVER runs legacy LXC ctl! */
    dijun_ctrl_cfg_t def_chk;
    dijun_ctrl_cfg_defaults(&def_chk);
    CHECK(def_chk.anco_native_ctl_bin[0] == '\0',
          "P0-03 default anco_native_ctl_bin is empty");

    char fake_param[192], p_log[192];
    snprintf(fake_param, sizeof(fake_param), "%s/fake_param_p003.sh", r2_dir);
    snprintf(p_log, sizeof(p_log), "%s/param_p003.txt", r2_dir);
    snprintf(script_body, sizeof(script_body), "#!/bin/sh\necho \"$*\" >> \"%s\"\nexit 0\n", p_log);
    CHECK(write_bytes_file(fake_param, script_body, strlen(script_body)) == 0 && chmod(fake_param, 0755) == 0,
          "P0-03 write fake param");
    snprintf(cfg.param_bin, sizeof(cfg.param_bin), "%s", fake_param);
    char nat_st_p[256];
    snprintf(nat_st_p, sizeof(nat_st_p), "%s/anco_native_status.json", r2_dir);

    /* P0-03 Fail-Closed: missing or corrupt anco_native_status.json MUST block restart_req=1! */
    (void)unlink(nat_st_p);
    (void)unlink(p_log);
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=restart\n", out, sizeof(out), err, sizeof(err)) == -ENOENT,
          "P0-03 restart aborts Fail-Closed (-ENOENT) when anco_native_status.json is absent");
    CHECK(lstat(p_log, &lag_st) != 0 && errno == ENOENT,
          "P0-03 param set restart_req=1 NOT invoked when status JSON absent");

    CHECK(write_bytes_file(nat_st_p, "{corrupt_status", 15U) == 0, "P0-03 write corrupt status json");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=restart\n", out, sizeof(out), err, sizeof(err)) == -EBADMSG,
          "P0-03 restart aborts Fail-Closed (-EBADMSG) when anco_native_status.json is corrupt");
    CHECK(lstat(p_log, &lag_st) != 0 && errno == ENOENT,
          "P0-03 param set restart_req=1 NOT invoked when status JSON corrupt");

    const char *invalid_restart[] = {
        "{\"ok\":true}",
        "{\"action\":\"start\",\"running\":true,\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":0}",
        "{\"ok\":true,\"running\":true,\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":0}",
        "{\"ok\":true,\"action\":\"start\",\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":0}",
        "{\"ok\":true,\"action\":\"start\",\"running\":true,\"container_pid\":12,\"fusion_ctl_ret\":0}",
        "{\"ok\":true,\"action\":\"start\",\"running\":true,\"container_id\":\"old\",\"fusion_ctl_ret\":0}",
        "{\"ok\":true,\"action\":\"start\",\"running\":true,\"container_id\":\"old\",\"container_pid\":12}",
        "{\"ok\":true,\"action\":\"\",\"running\":true,\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":0}",
        "{\"ok\":true,\"action\":\"stop\",\"running\":true,\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":0}",
        "{\"ok\":true,\"action\":12,\"running\":true,\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":0}",
        "{\"ok\":1,\"action\":\"start\",\"running\":true,\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":0}",
        "{\"ok\":true,\"action\":\"start\",\"running\":true,\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":\"-13\"}",
        "{\"ok\":true,\"action\":\"start\",\"running\":true,\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":\"0\"}",
        "{\"ok\":true,\"action\":\"start\",\"running\":true,\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":false}",
        "{\"ok\":true,\"action\":\"start\",\"running\":true,\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":0.0}",
        "{\"ok\":true,\"action\":\"start\",\"running\":true,\"container_id\":\"old\",\"container_pid\":\"12\",\"fusion_ctl_ret\":0}",
        "{\"ok\":true,\"action\":\"start\",\"running\":true,\"container_id\":\" \",\"container_pid\":12,\"fusion_ctl_ret\":0}",
        "{\"ok\":true,\"action\":\"start\",\"running\":true,\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":0,\"instance_gen\":false}",
        "{\"ok\":true,\"action\":\"start\",\"running\":true,\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":0,\"err\":null}",
        "{\"ok\":true,\"action\":\"start\",\"running\":\"true\",\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":0}",
        "{\"ok\":true,\"action\":\"start\",\"running\":true,\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":0,\"quiescing\":true}",
        "{\"ok\":true,\"ok\":true,\"action\":\"start\",\"running\":true,\"container_id\":\"old\",\"container_pid\":12,\"fusion_ctl_ret\":0}"
    };
    (void)unlink(p_log);
    for (size_t i=0; i<sizeof(invalid_restart)/sizeof(invalid_restart[0]); ++i) {
        CHECK(write_bytes_file(nat_st_p,invalid_restart[i],strlen(invalid_restart[i])) == 0,"write invalid status");
        CHECK(dijun_ctrl_handle_anco_ctl(&cfg,"action=restart\n",out,sizeof(out),err,sizeof(err)) < 0,
              "P0-03 invalid restart status rejected");
        CHECK(lstat(p_log,&lag_st) != 0 && errno == ENOENT,"P0-03 no restart submission");
    }

    /* P0-03 active J healthy status JSON -> restart submits restart_req=1 and reports old identity honestly */
    const char *healthy_j_json =
        "{\"ok\":true,\"action\":\"start\",\"mode\":\"opt1_native_fusion\",\"err\":\"\","
        "\"running\":true,\"container_alive\":true,\"config_cache_synced\":true,"
        "\"boot_completed\":true,\"container_pid\":4242,\"container_status\":\"RUNNING\","
        "\"container_id\":\"rgm_hmos_cid_old\",\"fusion_ctl_ret\":0,\"isulad_running\":true,"
        "\"ondemand_sa_quiescing\":false,\"param_state\":\"running\"}";
    CHECK(write_bytes_file(nat_st_p, healthy_j_json, strlen(healthy_j_json)) == 0,
          "P0-03 write active J healthy status json");
    (void)unlink(p_log);
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=restart\n", out, sizeof(out), err, sizeof(err)) == 0 &&
          strstr(out, "\"code\":0") != NULL &&
          strstr(out, "\"via\":\"init_param_restart\"") != NULL &&
          strstr(out, "\"restartSubmitted\":true") != NULL &&
          strstr(out, "\"newInstanceConfirmed\":false") != NULL &&
          strstr(out, "\"previousContainerId\":\"rgm_hmos_cid_old\"") != NULL &&
          strstr(out, "\"previousPid\":4242") != NULL &&
          strstr(out, "\"legacyLxcFallbackRemoved\":true") != NULL,
          "P0-03 restart uses init_param_restart, emits code=0, previous instance identity & newInstanceConfirmed=false");
    CHECK(lstat(arg_log, &lag_st) != 0 && errno == ENOENT,
          "P0-03 legacy LXC controller NEVER executed during restart");

    /* P0-03 state guard: active J real stop failure patterns MUST abort restart Fail-Closed! */
    const char *j_stop_fail_json =
        "{\"ok\":false,\"action\":\"stop\",\"err\":\"stop_quiesce_timeout_residuals_alive\","
        "\"running\":true,\"container_alive\":true,\"container_pid\":4242,"
        "\"container_id\":\"rgm_hmos_cid_old\",\"fusion_ctl_ret\":1,\"param_state\":\"running\"}";
    CHECK(write_bytes_file(nat_st_p, j_stop_fail_json, strlen(j_stop_fail_json)) == 0,
          "P0-03 write active J stop failure status");
    (void)unlink(p_log);
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=restart\n", out, sizeof(out), err, sizeof(err)) == -EIO,
          "P0-03 active J action=stop ok=false err!=empty aborts Fail-Closed (-EIO)");
    CHECK(lstat(p_log, &lag_st) != 0 && errno == ENOENT,
          "P0-03 param set restart_req=1 NOT invoked after active J stop failure");

    const char *j_fctl_ret_json =
        "{\"ok\":true,\"action\":\"stop\",\"err\":\"\",\"running\":false,"
        "\"container_pid\":0,\"fusion_ctl_ret\":1020,\"param_state\":\"stopped\"}";
    CHECK(write_bytes_file(nat_st_p, j_fctl_ret_json, strlen(j_fctl_ret_json)) == 0,
          "P0-03 write active J fusion_ctl_ret!=0 status");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=restart\n", out, sizeof(out), err, sizeof(err)) == -EIO,
          "P0-03 active J fusion_ctl_ret!=0 aborts Fail-Closed (-EIO)");
    CHECK(lstat(p_log, &lag_st) != 0 && errno == ENOENT,
          "P0-03 restart_req=1 NOT invoked when fusion_ctl_ret!=0");

    const char *j_err_nonempty_json =
        "{\"ok\":true,\"action\":\"stop\",\"err\":\"s3_overlay_teardown_mounts_failed\","
        "\"running\":false,\"container_pid\":0,\"fusion_ctl_ret\":0,\"param_state\":\"stopped\"}";
    CHECK(write_bytes_file(nat_st_p, j_err_nonempty_json, strlen(j_err_nonempty_json)) == 0,
          "P0-03 write active J non-empty err status");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=restart\n", out, sizeof(out), err, sizeof(err)) == -EIO,
          "P0-03 active J non-empty err aborts Fail-Closed (-EIO)");

    const char *j_quiescing_json =
        "{\"ok\":true,\"action\":\"stop\",\"err\":\"\",\"running\":true,"
        "\"ondemand_sa_quiescing\":true,\"container_pid\":4242,\"fusion_ctl_ret\":0}";
    CHECK(write_bytes_file(nat_st_p, j_quiescing_json, strlen(j_quiescing_json)) == 0,
          "P0-03 write active J ondemand_sa_quiescing=true status");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=restart\n", out, sizeof(out), err, sizeof(err)) == -EBUSY,
          "P0-03 active J ondemand_sa_quiescing=true aborts Fail-Closed (-EBUSY)");

    /* B-2 forward-compat fields: stop_failed / last_stop_rc / state=failed / state=stopping */
    const char *stop_fail_json = "{\"ok\":false,\"running\":true,\"stop_failed\":true,\"last_stop_rc\":-16,\"container_pid\":4242}";
    CHECK(write_bytes_file(nat_st_p, stop_fail_json, strlen(stop_fail_json)) == 0,
          "P0-03 write stop_failed native status");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=restart\n", out, sizeof(out), err, sizeof(err)) == -EIO,
          "P0-03 restart aborts Fail-Closed (-EIO) when stop_failed=true");
    CHECK(lstat(p_log, &lag_st) != 0 && errno == ENOENT,
          "P0-03 param set restart_req=1 NOT invoked after stop failure");

    const char *b2_state_failed = "{\"ok\":true,\"running\":false,\"state\":\"failed\",\"container_pid\":0,\"fusion_ctl_ret\":0}";
    CHECK(write_bytes_file(nat_st_p, b2_state_failed, strlen(b2_state_failed)) == 0,
          "P0-03 write B-2 state=failed status");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=restart\n", out, sizeof(out), err, sizeof(err)) == -EIO,
          "P0-03 B-2 state=failed aborts Fail-Closed (-EIO)");

    const char *stopping_json = "{\"ok\":true,\"running\":true,\"param_state\":\"stopping\",\"container_pid\":4242}";
    CHECK(write_bytes_file(nat_st_p, stopping_json, strlen(stopping_json)) == 0,
          "P0-03 write stopping native status");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=restart\n", out, sizeof(out), err, sizeof(err)) == -EBUSY,
          "P0-03 restart aborts Fail-Closed (-EBUSY) while container is stopping");
    CHECK(lstat(p_log, &lag_st) != 0 && errno == ENOENT,
          "P0-03 param set restart_req=1 NOT invoked while stopping");
    (void)unlink(nat_st_p);
}

static void test_suite8_stage3_gms_overlay_ipc(const char *root) {
    char s3_dir[160], gms_st[256], fake_ctl[256], fake_param[256], param_log[256];
    snprintf(s3_dir, sizeof(s3_dir), "%.110s/s3_gms", root);
    (void)mkdir(s3_dir, 0755);

    /* 1. Direct read of anco_gms_overlay_status.json via ctrl_bridge_anco_get_status */
    snprintf(gms_st, sizeof(gms_st), "%s/anco_gms_overlay_status.json", s3_dir);
    const char *ok_gms_json =
        "{\"schema\":\"dijun.anco.opt1.s3.status.v1\",\"mode\":\"microg\",\"active\":true,"
        "\"mount_count\":2,\"resident_daemons\":0,\"base_partition_dirty\":false}";
    CHECK(write_bytes_file(gms_st, ok_gms_json, strlen(ok_gms_json)) == 0,
          "S3 write anco_gms_overlay_status.json");

    ctrl_bridge_set_paths(s3_dir, "/dev/null", "/sys");
    char out[4096] = "", err[256] = "";
    CHECK(ctrl_bridge_anco_get_status(out, sizeof(out)) == 0, "S3 direct get_status succeeds");
    CHECK(strstr(out, "\"gmsOverlayStatusState\":\"ok\"") != NULL &&
          strstr(out, "\"mode\":\"microg\"") != NULL,
          "S3 direct get_status exposes anco_gms_overlay_status.json");

    /* 2. Malformed gms status JSON rejected Fail-Closed as invalid */
    CHECK(write_bytes_file(gms_st, "{broken_json", 12U) == 0, "S3 write malformed gms status");
    CHECK(ctrl_bridge_anco_get_status(out, sizeof(out)) == 0 &&
          strstr(out, "\"gmsOverlayStatusState\":\"invalid\"") != NULL,
          "S3 malformed gms status flagged invalid");

    /* 3. ctrl_bridge_anco_ctl rejects extra arg on gms_* actions */
    CHECK(ctrl_bridge_anco_ctl("gms_microg", "extra", out, sizeof(out)) == -EINVAL,
          "S3 gms_microg rejects extra argument");
    CHECK(ctrl_bridge_anco_ctl("gms_unknown", NULL, out, sizeof(out)) == -EACCES,
          "S3 unknown gms action rejected -EACCES");

    /* 4. dijun_ctrl_handle_anco_ctl gms_microg / gms_rollback / gms_probe + Fail-Closed on rejection */
    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", s3_dir);

    snprintf(fake_ctl, sizeof(fake_ctl), "%s/fake_gms_ctl.sh", s3_dir);
    snprintf(fake_param, sizeof(fake_param), "%s/fake_param.sh", s3_dir);
    snprintf(param_log, sizeof(param_log), "%s/param_log.txt", s3_dir);

    char pscript[512];
    snprintf(pscript, sizeof(pscript), "#!/bin/sh\necho \"$*\" >> \"%s\"\nexit 0\n", param_log);
    CHECK(write_bytes_file(fake_param, pscript, strlen(pscript)) == 0 && chmod(fake_param, 0755) == 0,
          "S3 write fake param");
    snprintf(cfg.param_bin, sizeof(cfg.param_bin), "%s", fake_param);

    /* Case A: controller succeeds -> param updated and returns via=gms_overlay_ctl */
    const char *ok_ctl = "#!/bin/sh\necho '{\"mode\":\"microg\",\"active\":true}'\nexit 0\n";
    CHECK(write_bytes_file(fake_ctl, ok_ctl, strlen(ok_ctl)) == 0 && chmod(fake_ctl, 0755) == 0,
          "S3 write ok fake gms ctl");
    snprintf(cfg.anco_gms_ctl_bin, sizeof(cfg.anco_gms_ctl_bin), "%s", fake_ctl);

    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=gms_microg\n", out, sizeof(out), err, sizeof(err)) == 0 &&
          strstr(out, "\"via\":\"gms_overlay_ctl\"") != NULL &&
          strstr(out, "\"mode\":\"microg\"") != NULL,
          "S3 gms_microg succeeds via gms_overlay_ctl");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=gms_probe\n", out, sizeof(out), err, sizeof(err)) == 0 &&
          strstr(out, "\"action\":\"gms_probe\"") != NULL,
          "S3 gms_probe succeeds");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=gms_rollback\n", out, sizeof(out), err, sizeof(err)) == 0 &&
          strstr(out, "\"mode\":\"off\"") != NULL,
          "S3 gms_rollback succeeds");

    /* Case B (R2 P0-1 regression!): controller prints realistic >1100B JSON status & exits 1
     * -> MUST NOT head-truncate into Fail-Closed bypass; MUST return -EBADMSG and NEVER call param! */
    (void)unlink(param_log);
    const char *fail_ctl =
        "#!/bin/sh\n"
        "printf '{\"schema\":\"dijun.anco.opt1.s3.status.v1\",\"mode\":\"off\",\"active\":false,\"format\":\"none\","
        "\"active_version\":\"\",\"active_manifest_sha256\":\"\",\"mount_count\":0,\"resident_daemons\":0,"
        "\"base_partition_dirty\":false,\"restart_required\":false,\"rollback_clean\":false,\"host_mountinfo_leaked\":false,"
        "\"fail_closed\":{\"hardware_attestation_spoofed\":false,\"strongbox_spoofed\":false,\"keybox_injected\":false,"
        "\"tee_untouched\":true,\"drm_hdcp_untouched\":true,\"camera_daemon_untouched\":true},"
        "\"packages\":{\"microg\":{\"present\":false,\"ready\":false,\"format\":\"none\",\"version\":\"\",\"file_count\":0,"
        "\"manifest_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"error\":\"staging directory not populated\"},"
        "\"gms\":{\"present\":true,\"ready\":false,\"format\":\"tree\",\"version\":\"16.0-tamper\",\"file_count\":2,"
        "\"manifest_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"error\":\"SHA-256 digest mismatch on overlay payload\"}},"
        "\"last_action\":\"apply\",\"last_error\":\"SHA-256 digest mismatch on overlay payload\"}\\n'\n"
        "exit 1\n";
    CHECK(write_bytes_file(fake_ctl, fail_ctl, strlen(fail_ctl)) == 0 && chmod(fake_ctl, 0755) == 0,
          "S3 write R2 P0-1 large-JSON fail-closed fake gms ctl");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=gms_gms\n", out, sizeof(out), err, sizeof(err)) == -EBADMSG,
          "R2 P0-1: >1100B controller rejection MUST fail closed (-EBADMSG) and never bypass via param");
    struct stat plst;
    CHECK(lstat(param_log, &plst) != 0 && errno == ENOENT,
          "R2 P0-1: param_bin MUST NOT be invoked when controller rejected package");

    /* Case C (R2 P0-3/P2-4): missing ctl binary (-ENOENT) MUST fail closed for gms_gms,
     * while still allowing safe off rollback if explicit param_bin is configured */
    snprintf(cfg.anco_gms_ctl_bin, sizeof(cfg.anco_gms_ctl_bin), "%s/nonexistent_gms_ctl", s3_dir);
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=gms_gms\n", out, sizeof(out), err, sizeof(err)) == -ENOENT,
          "R2 Fail-Closed: missing controller MUST reject enabling gms (-ENOENT)");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=gms_rollback\n", out, sizeof(out), err, sizeof(err)) == 0 &&
          strstr(out, "\"via\":\"init_param\"") != NULL,
          "R2 safe off rollback falls back cleanly when explicit param_bin configured");

    /* Case D (#454 R2 P0-3): default restart delegates via param set dijun.anco_native.restart_req 1
     * without spawning a shell interpreter or direct mount scripts (requires healthy native status) */
    char s3_nat_st[256];
    snprintf(s3_nat_st, sizeof(s3_nat_st), "%s/anco_native_status.json", s3_dir);
    const char *s3_healthy_nat =
        "{\"ok\":true,\"action\":\"start\",\"err\":\"\",\"running\":true,\"container_pid\":5151,"
        "\"container_id\":\"rgm_s3_cid\",\"fusion_ctl_ret\":0,\"param_state\":\"running\"}";
    CHECK(write_bytes_file(s3_nat_st, s3_healthy_nat, strlen(s3_healthy_nat)) == 0,
          "R2 P0-3 write healthy native status in s3_dir");
    (void)unlink(param_log);
    cfg.anco_native_ctl_bin[0] = '\0';
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=restart\n", out, sizeof(out), err, sizeof(err)) == 0 &&
          strstr(out, "\"code\":0") != NULL &&
          strstr(out, "\"via\":\"init_param_restart\"") != NULL &&
          strstr(out, "\"restartSubmitted\":true") != NULL &&
          strstr(out, "\"newInstanceConfirmed\":false") != NULL &&
          strstr(out, "\"previousContainerId\":\"rgm_s3_cid\"") != NULL &&
          strstr(out, "\"previousPid\":5151") != NULL,
          "R2 P0-3: default restart delegates cleanly via init_param_restart with instance tracking");
    int rfd = open(param_log, O_RDONLY | O_CLOEXEC);
    char rbuf[256] = "";
    if (rfd >= 0) {
        ssize_t rr = read(rfd, rbuf, sizeof(rbuf) - 1U);
        if (rr > 0) rbuf[rr] = '\0';
        close(rfd);
    }
    CHECK(strstr(rbuf, "set dijun.anco_native.restart_req 1") != NULL,
          "R2 P0-3: param_bin invoked with set dijun.anco_native.restart_req 1");

    /* Case E (S3-W2): mitee_pay_enable / mitee_pay_disable IPC & extra-arg Fail-Closed */
    CHECK(ctrl_bridge_anco_ctl("mitee_pay_enable", "extra", out, sizeof(out)) == -EINVAL,
          "S3-W2 mitee_pay_enable rejects extra argument");
    (void)unlink(param_log);
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=mitee_pay_enable\n", out, sizeof(out), err, sizeof(err)) == 0 &&
          strstr(out, "\"param\":\"persist.dijun.anco_mitee_pay.enable\"") != NULL &&
          strstr(out, "\"value\":\"1\"") != NULL,
          "S3-W2 mitee_pay_enable succeeds via ctrl_agent_param");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=mitee_pay_disable\n", out, sizeof(out), err, sizeof(err)) == 0 &&
          strstr(out, "\"value\":\"0\"") != NULL,
          "S3-W2 mitee_pay_disable succeeds via ctrl_agent_param");
    rfd = open(param_log, O_RDONLY | O_CLOEXEC);
    memset(rbuf, 0, sizeof(rbuf));
    if (rfd >= 0) {
        ssize_t rr2 = read(rfd, rbuf, sizeof(rbuf) - 1U);
        if (rr2 > 0) rbuf[rr2] = '\0';
        close(rfd);
    }
    CHECK(strstr(rbuf, "set persist.dijun.anco_mitee_pay.enable 1") != NULL &&
          strstr(rbuf, "set persist.dijun.anco_mitee_pay.enable 0") != NULL,
          "S3-W2 param_bin recorded persist.dijun.anco_mitee_pay.enable 1 and 0");

    /* Case F (S3-W2): S3-W1 schema.v2 EPERM (-1) handoff on gms_off / gms_rollback,
     * while EBUSY (-16) and gms_gms stay strictly Fail-Closed (-EBADMSG). */
    const char *v2_eperm_umount =
        "#!/bin/sh\n"
        "printf '{\"schema\":\"dijun.anco.opt1.s3.status.v2\",\"mode\":\"off\",\"s4_pay_enabled\":false,"
        "\"last_action\":\"rollback\",\"last_error\":\"synchronous umount failed on /data/virt_service/rgm_hmos/gms_overlay/merged/system/product/priv-app (-1)\"}\\n'\n"
        "exit 1\n";
    CHECK(write_bytes_file(fake_ctl, v2_eperm_umount, strlen(v2_eperm_umount)) == 0 && chmod(fake_ctl, 0755) == 0,
          "S3-W2 write schema.v2 umount EPERM fake ctl");
    snprintf(cfg.anco_gms_ctl_bin, sizeof(cfg.anco_gms_ctl_bin), "%s", fake_ctl);
    (void)unlink(param_log);
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=gms_rollback\n", out, sizeof(out), err, sizeof(err)) == 0 &&
          strstr(out, "\"via\":\"init_param_sysadmin_handoff\"") != NULL,
          "S3-W2 schema.v2 umount (-1) hands off cleanly to PID-1 init");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=gms_gms\n", out, sizeof(out), err, sizeof(err)) == -EBADMSG,
          "S3-W2 schema.v2 umount (-1) MUST stay Fail-Closed (-EBADMSG) on gms_gms");

    const char *v2_eperm_loop =
        "#!/bin/sh\n"
        "printf '{\"schema\":\"dijun.anco.opt1.s3.status.v2\",\"mode\":\"off\",\"s4_pay_enabled\":false,"
        "\"last_action\":\"apply\",\"last_error\":\"LOOP_CLR_FD failed on /dev/block/loop12 (-1)\"}\\n'\n"
        "exit 1\n";
    CHECK(write_bytes_file(fake_ctl, v2_eperm_loop, strlen(v2_eperm_loop)) == 0 && chmod(fake_ctl, 0755) == 0,
          "S3-W2 write schema.v2 loop EPERM fake ctl");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=gms_off\n", out, sizeof(out), err, sizeof(err)) == 0 &&
          strstr(out, "\"via\":\"init_param_sysadmin_handoff\"") != NULL,
          "S3-W2 schema.v2 LOOP_CLR_FD (-1) hands off cleanly on gms_off");

    const char *v2_ebusy_umount =
        "#!/bin/sh\n"
        "printf '{\"schema\":\"dijun.anco.opt1.s3.status.v2\",\"mode\":\"off\",\"s4_pay_enabled\":false,"
        "\"last_action\":\"rollback\",\"last_error\":\"synchronous umount failed on /data/virt_service/rgm_hmos/gms_overlay/merged/a (-16)\"}\\n'\n"
        "exit 1\n";
    CHECK(write_bytes_file(fake_ctl, v2_ebusy_umount, strlen(v2_ebusy_umount)) == 0 && chmod(fake_ctl, 0755) == 0,
          "S3-W2 write schema.v2 EBUSY fake ctl");
    CHECK(dijun_ctrl_handle_anco_ctl(&cfg, "action=gms_rollback\n", out, sizeof(out), err, sizeof(err)) == -EBADMSG,
          "S3-W2 schema.v2 EBUSY (-16) MUST stay strictly Fail-Closed (-EBADMSG)");
}

static void test_suite9_usb_dac_bitperfect_default(const char *base_tmp) {
    char d9[160], afx[224];
    snprintf(d9, sizeof(d9), "%s/s9_usb_dac_def", base_tmp);
    (void)mkdir(d9, 0755);

    /* Ensure absent audio_effects.conf defaults usb_dac_bitperfect to 1U
     * (aligned with audio_profile.conf.default per #554 [B2]). */
    ctrl_bridge_set_paths(d9, NULL, NULL);
    ctrl_bridge_set_socket_path(NULL);
    dijun_control_state_t st;
    memset(&st, 0, sizeof(st));
    CHECK(ctrl_bridge_load_state(&st) == 0, "S9 load_state succeeds on clean vendor dir");
    CHECK(st.usb_dac_bitperfect == 1U, "S9 default usb_dac_bitperfect == 1U when audio_effects.conf absent");

    char jbuf[2048];
    memset(jbuf, 0, sizeof(jbuf));
    CHECK(ctrl_bridge_state_to_json(jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"usbDacBp\":true") != NULL,
          "S9 state_to_json emits usbDacBp:true by default");

    /* Partial audio_effects.conf without usb_dac_bitperfect key still defaults to 1U */
    snprintf(afx, sizeof(afx), "%s/audio_effects.conf", d9);
    CHECK(write_bytes_file(afx, "dual_spk_vocal_200=1\nspatial_audio_on=1\n", 40U) == 0,
          "S9 write partial audio_effects.conf");
    memset(&st, 0, sizeof(st));
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.usb_dac_bitperfect == 1U,
          "S9 missing usb_dac_bitperfect key defaults to 1U");

    /* Explicit usb_dac_bitperfect=0 overrides default cleanly */
    CHECK(write_bytes_file(afx, "dual_spk_vocal_200=0\nspatial_audio_on=1\nusb_dac_bitperfect=0\n", 61U) == 0,
          "S9 write explicit usb_dac_bitperfect=0");
    memset(&st, 0, sizeof(st));
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.usb_dac_bitperfect == 0U,
          "S9 explicit usb_dac_bitperfect=0 respected");
    (void)unlink(afx);
}

static void test_suite10_b1_p1_01_p1_20_p1_22(const char *base_tmp) {
    char d10[160], err[256] = "";
    snprintf(d10, sizeof(d10), "%.110s/s10_b1", base_tmp);
    (void)mkdir(d10, 0755);

    /* 1. P1-20: Unified 4095 MiB (4,293,918,720 B) upper bound in anco_planb_validate.h */
    CHECK(ANCO_PLANB_MAX_APK_BYTES == 4293918720ULL,
          "S10 P1-20 ANCO_PLANB_MAX_APK_BYTES == 4095 MiB (4,293,918,720 B)");
    char big_apk[256];
    snprintf(big_apk, sizeof(big_apk), "%s/over_4095mib.apk", d10);
    int bfd = open(big_apk, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(bfd >= 0, "S10 create sparse >4095MiB apk");
    if (bfd >= 0) {
        static const uint8_t pk[4] = { 0x50U, 0x4BU, 0x03U, 0x04U };
        CHECK(write(bfd, pk, 4U) == 4 &&
              ftruncate(bfd, (off_t)(4293918720ULL + 1ULL)) == 0,
              "S10 ftruncate sparse file to 4095 MiB + 1 B");
        CHECK(anco_verify_zip_apk_magic_fd(bfd, 1, err, sizeof(err)) == -EFBIG,
              "S10 P1-20 4095 MiB + 1 B APK rejected with -EFBIG");
        close(bfd);
    }
    (void)unlink(big_apk);

    /* 2. P1-01: Retire android_compat.conf fake switches; never fabricate enabled=1 from orphan file */
    char ac_p[256], nat_p[256];
    snprintf(ac_p, sizeof(ac_p), "%s/android_compat.conf", d10);
    snprintf(nat_p, sizeof(nat_p), "%s/anco_native_status.json", d10);
    CHECK(write_bytes_file(ac_p, "anco_enabled=1\ngms_overlay_ro=1\nhw_accel_enabled=1\n", 51U) == 0,
          "S10 write stale orphan android_compat.conf");
    ctrl_bridge_set_paths(d10, NULL, NULL);
    ctrl_bridge_set_socket_path(NULL);
    dijun_control_state_t st;
    memset(&st, 0, sizeof(st));
    CHECK(ctrl_bridge_load_state(&st) == 0 &&
          st.anco_enabled == 0U && st.gms_overlay_ro == 0U && st.anco_hw_accel == 0U,
          "S10 P1-01 load_state ignores orphan android_compat.conf and defaults to honest 0");
    CHECK(ctrl_bridge_set_android_compat(1U, 1U, 1U) == -ENOTSUP,
          "S10 P1-01 ctrl_bridge_set_android_compat rejected -ENOTSUP");

    const char *run_nat = "{\"ok\":true,\"running\":true,\"container_pid\":7777}";
    CHECK(write_bytes_file(nat_p, run_nat, strlen(run_nat)) == 0, "S10 write live running status");
    CHECK(ctrl_bridge_load_state(&st) == 0 && st.anco_enabled == 1U,
          "S10 P1-01 load_state derives anco_enabled=1 from live anco_native_status.json");
    (void)unlink(ac_p);
    (void)unlink(nat_p);

    /* 3. P1-20 & P1-22: End-to-end ctrl_agent -> control_bridge honest APK sub-status & container-stopped */
    char sock_p[108], mock_inst[256], mode_f[256], apk_p[256];
    snprintf(sock_p, sizeof(sock_p), "%.84s/b1_inst.sock", base_tmp);
    snprintf(mock_inst, sizeof(mock_inst), "%s/mock_pkg_direct.sh", d10);
    snprintf(mode_f, sizeof(mode_f), "%s/mock_mode.txt", d10);
    snprintf(apk_p, sizeof(apk_p), "%s/demo_b1.apk", d10);
    CHECK(write_valid_minimal_apk(apk_p) == 0, "S10 write valid minimal APK");

    char mscript[2560];
    snprintf(mscript, sizeof(mscript),
             "#!/bin/sh\n"
             "m=$(cat \"%s\" 2>/dev/null || echo ok_pending)\n"
             "if [ \"$m\" = \"stopped\" ]; then\n"
             "  echo 'INSTALL_ERR code=CONTAINER_NOT_RUNNING: 容器未启动' >&2\n"
             "  exit 4\n"
             "fi\n"
             "if [ \"$m\" = \"conflict\" ]; then\n"
             "  echo 'INSTALL_OK pms=1 freezer_lease=0 lease=1/0 cleaned=1'\n"
             "  exit 0\n"
             "fi\n"
             "if [ \"$m\" = \"warn_rec\" ]; then\n"
             "  echo 'INSTALL_OK kind=5 id=com.demo.b1 realigned=0 signed=0 bm=0 pm=1 pms=1 unfrozen=0 freezer_lease=0 container_running=1 rec_written=0 cleaned=0 bms_sync=pending_bms_sync sa66816=0 warnings=1 sig=v3 passthrough=0 warn=record_fail'\n"
             "  exit 0\n"
             "fi\n"
             "if [ \"$m\" = \"unfrozen_no_lease\" ]; then\n"
             "  echo 'INSTALL_OK kind=5 id=com.demo.b1 realigned=0 signed=0 bm=0 pm=1 pms=1 unfrozen=1 freezer_lease=0 container_running=1 rec_written=1 cleaned=1 bms_sync=pending_bms_sync sa66816=0 warnings=0'\n"
             "  exit 0\n"
             "fi\n"
             "if [ \"$m\" = \"unstructured_legacy\" ]; then\n"
             "  echo 'ANCO_APK_SA66816_SYNC_OK:/tmp/demo.apk'\n"
             "  exit 0\n"
             "fi\n"
             "if [ \"$m\" = \"pm_only_no_pms\" ]; then\n"
             "  echo 'INSTALL_OK kind=5 id=com.demo.b1 pm=1 pms=0 unfrozen=0 freezer_lease=0 container_running=1 rec_written=0 cleaned=1 bms_sync=pending_bms_sync sa66816=0 warnings=0'\n"
             "  exit 0\n"
             "fi\n"
             "if [ \"$m\" = \"fail_clean_err\" ]; then\n"
             "  echo 'INSTALL_ERR code=INSTALL_FAILED cleaned=0 warnings=1 warn=parent_stage_cleanup_failed' >&2\n"
             "  exit 1\n"
             "fi\n"
             "echo 'INSTALL_OK kind=5 id=com.demo.b1 realigned=0 signed=0 bm=0 pm=1 pms=1 unfrozen=0 freezer_lease=0 container_running=1 rec_written=1 cleaned=1 bms_sync=pending_bms_sync sa66816=0 warnings=0 sig=v3 passthrough=0'\n"
             "exit 0\n",
             mode_f);
    CHECK(write_bytes_file(mock_inst, mscript, strlen(mscript)) == 0 && chmod(mock_inst, 0755) == 0,
          "S10 write mock pkg_direct_install script");

    dijun_ctrl_cfg_t ccfg;
    dijun_ctrl_cfg_defaults(&ccfg);
    snprintf(ccfg.vendor_dir, sizeof(ccfg.vendor_dir), "%s", d10);
    snprintf(ccfg.pkg_installer_bin, sizeof(ccfg.pkg_installer_bin), "%s", mock_inst);
    snprintf(ccfg.pkg_allowed_root, sizeof(ccfg.pkg_allowed_root), "%s", d10);
    ccfg.idle_timeout_ms = 5000U;
    ccfg.policy.allow_root_uid = 1;
    ccfg.policy.has_explicit_uid = 1;
    ccfg.policy.explicit_uid = getuid();
    ccfg.policy.require_cmdline_for_explicit = 0;
    ccfg.policy.require_peersec = 0;

    int lfd = dijun_ctrl_bind_unix_socket(sock_p, 0660);
    CHECK(lfd >= 0, "S10 bind ctrl_agent socket");
    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&ccfg, lfd, 1);
    CHECK(srv != NULL, "S10 create ctrl_agent server");
    pthread_t th;
    CHECK(pthread_create(&th, NULL, ctrl_srv_fn, srv) == 0, "S10 launch ctrl_agent thread");
    ctrl_bridge_set_ctrl_socket_path(sock_p);

    char jout[2048] = "";
    /* Case A: Honest pending_bms_sync & unfrozen=0 (no fabrication!) */
    CHECK(write_bytes_file(mode_f, "ok_pending", 10U) == 0, "S10 mode ok_pending");
    CHECK(ctrl_bridge_anco_install_apk(apk_p, jout, sizeof(jout)) == 0 &&
          strstr(jout, "\"ok\":true") != NULL &&
          strstr(jout, "\"freezerUnfrozen\":false") != NULL &&
          strstr(jout, "\"pmsInstalled\":true") != NULL &&
          strstr(jout, "\"installedRecordWritten\":true") != NULL &&
          strstr(jout, "\"stagingCleaned\":true") != NULL &&
          strstr(jout, "\"bmsSyncState\":\"pending_bms_sync\"") != NULL &&
          strstr(jout, "\"sa66816Synced\":false") != NULL &&
          strstr(jout, "\"hasWarnings\":false") != NULL,
          "S10 P1-22 honest sub-status forwarded without fabricating freezer or BMS sync");

    CHECK(write_bytes_file(mode_f,"conflict",8) == 0,"S10 conflicting lease fields");
    CHECK(ctrl_bridge_anco_install_apk(apk_p,jout,sizeof(jout)) == -EBADMSG &&
          strstr(jout,"\"freezerLeaseAcquired\":false") && strstr(jout,"\"pmsInstalled\":false"),
          "S10 P1-22 contradictory lease fails closed");

    /* Case B: Record write / cleanup warnings surfaced honestly */
    CHECK(write_bytes_file(mode_f, "warn_rec", 8U) == 0, "S10 mode warn_rec");
    CHECK(ctrl_bridge_anco_install_apk(apk_p, jout, sizeof(jout)) == 0 &&
          strstr(jout, "\"installedRecordWritten\":false") != NULL &&
          strstr(jout, "\"stagingCleaned\":false") != NULL &&
          strstr(jout, "\"hasWarnings\":true") != NULL,
          "S10 P1-22 record/cleanup warnings surfaced truthfully");

    /* Case C: Container not running -> explicit -ENODEV & CONTAINER_NOT_RUNNING */
    CHECK(write_bytes_file(mode_f, "stopped", 7U) == 0, "S10 mode stopped");
    CHECK(ctrl_bridge_anco_install_apk(apk_p, jout, sizeof(jout)) == -ENODEV &&
          strstr(jout, "\"containerNotRunning\":true") != NULL &&
          strstr(jout, "\"errorCode\":\"CONTAINER_NOT_RUNNING\"") != NULL,
          "S10 P1-20 container-not-running yields explicit -ENODEV & CONTAINER_NOT_RUNNING");

    /* Case D (P1-22): Freezer unfrozen=1 with freezer_lease=0 MUST forward freezerLeaseAcquired:false */
    CHECK(write_bytes_file(mode_f, "unfrozen_no_lease", 17U) == 0, "S10 mode unfrozen_no_lease");
    CHECK(ctrl_bridge_anco_install_apk(apk_p, jout, sizeof(jout)) == 0 &&
          strstr(jout, "\"freezerUnfrozen\":true") != NULL &&
          strstr(jout, "\"freezerLeaseAcquired\":false") != NULL,
          "S10 P1-22 unfrozen=1 without explicit lease forwards freezerLeaseAcquired:false");

    /* Case E (P1-22): Missing structured INSTALL_OK receipt -> Fail-Closed -EBADMSG */
    CHECK(write_bytes_file(mode_f, "unstructured_legacy", 19U) == 0, "S10 mode unstructured_legacy");
    CHECK(ctrl_bridge_anco_install_apk(apk_p, jout, sizeof(jout)) == -EBADMSG &&
          strstr(jout, "\"ok\":false") != NULL &&
          strstr(jout, "\"errorCode\":\"PMS_INSTALL_UNCONFIRMED\"") != NULL,
          "S10 P1-22 missing structured receipt fails closed -EBADMSG");

    /* Case F (P1-22): pm=1 with pms=0 MUST NOT derive PMS success -> Fail-Closed -EBADMSG */
    CHECK(write_bytes_file(mode_f, "pm_only_no_pms", 14U) == 0, "S10 mode pm_only_no_pms");
    CHECK(ctrl_bridge_anco_install_apk(apk_p, jout, sizeof(jout)) == -EBADMSG &&
          strstr(jout, "\"ok\":false") != NULL &&
          strstr(jout, "\"pmsInstalled\":false") != NULL,
          "S10 P1-22 pm=1 with pms=0 fails closed -EBADMSG");

    /* Case G (P1-22): Failed install response carries cleanup failure detail */
    CHECK(write_bytes_file(mode_f, "fail_clean_err", 14U) == 0, "S10 mode fail_clean_err");
    CHECK(ctrl_bridge_anco_install_apk(apk_p, jout, sizeof(jout)) < 0 &&
          strstr(jout, "\"ok\":false") != NULL &&
          strstr(jout, "\"stagingCleaned\":false") != NULL &&
          strstr(jout, "\"hasWarnings\":true") != NULL &&
          strstr(jout, "\"cleanupError\":\"parent_stage_cleanup_failed\"") != NULL,
          "S10 P1-22 failed install response propagates stagingCleaned=false & cleanupError");

    dijun_ctrl_server_stop(srv);
    pthread_join(th, NULL);
    dijun_ctrl_server_destroy(srv);
    (void)unlink(sock_p);
    (void)unlink(mock_inst);
    (void)unlink(mode_f);
    (void)unlink(apk_p);
}

int main(int argc, char **argv) {
    if (argc < 2 || !argv[1][0]) {
        fprintf(stderr, "Usage: %s <short_tmp_dir>\n", argv[0]);
        return 2;
    }
    /* TSan warmup thread before sampling FD baseline (avoids lazy TSan internal FD delta) */
    pthread_t wt;
    if (pthread_create(&wt, NULL, warmup_thread_fn, NULL) == 0) {
        (void)pthread_join(wt, NULL);
    }

    int fd_before = count_open_fds();
    test_suite1_apk_path_validation();
    test_suite2_zip_magic_and_pkg_name(argv[1]);
    test_suite3_4_5_6_e2e_ipc_and_concurrency(argv[1]);
    test_suite7_r2_adversarial_regressions(argv[1]);
    test_suite8_stage3_gms_overlay_ipc(argv[1]);
    test_suite9_usb_dac_bitperfect_default(argv[1]);
    test_suite10_b1_p1_01_p1_20_p1_22(argv[1]);
    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0, "Final FD leak check fd_delta == 0");

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("WO_P2_03_ANCO_SUITE PASS=%d FAIL=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           p, f, fd_before, fd_after, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
