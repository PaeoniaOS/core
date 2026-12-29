/* SPDX-License-Identifier: Apache-2.0
 * test_installer_l3_uri_asan.c - Host ASan/UBSan security unit tests for L3
 * sanitize_uri_to_local_path_at() & symlink-escape defense in control_bridge.c.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../app/native/control_bridge.c"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, msg) do {                                   \
    g_checks++;                                                 \
    if (!(cond)) {                                              \
        g_fails++;                                              \
        fprintf(stderr, "[FAIL] %s (line %d)\n", msg, __LINE__);\
    } else {                                                    \
        printf("[PASS] %s\n", msg);                             \
    }                                                           \
} while (0)

static void join_path_checked(char *dst, size_t cap, const char *dir, const char *name) {
    size_t dl = strlen(dir);
    size_t nl = strlen(name);
    if (dl + 1U + nl >= cap) {
        fprintf(stderr, "[FAIL] test path overflow\n");
        exit(2);
    }
    memcpy(dst, dir, dl);
    dst[dl] = '/';
    memcpy(dst + dl + 1U, name, nl + 1U);
}

static int write_tiny_file(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    ssize_t w = write(fd, "PK\x03\x04test", 8);
    close(fd);
    return (w == 8) ? 0 : -1;
}

int main(void) {
    char out[1024];

    /* 1. Exact production mapping for org.paeoniaos.store single .hap / .hsp */
    const char *hsa_uri =
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/"
        "paeonia_downloads/cn.hsa.app.hos/188/cn.hsa.app.hos_1.3.50.3100.hap";
    const char *hsa_exp =
        "/data/app/el2/100/base/org.paeoniaos.store/haps/entry/files/"
        "paeonia_downloads/cn.hsa.app.hos/188/cn.hsa.app.hos_1.3.50.3100.hap";
    CHECK(ctrl_bridge_sanitize_uri(hsa_uri, out, sizeof(out)) == 0 &&
          strcmp(out, hsa_exp) == 0,
          "L3 valid org.paeoniaos.store .hap maps to real host sandbox path");

    const char *hsp_uri =
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/"
        "paeonia_downloads/com.demo.multi/10/shared%20lib.HSP";
    const char *hsp_exp =
        "/data/app/el2/100/base/org.paeoniaos.store/haps/entry/files/"
        "paeonia_downloads/com.demo.multi/10/shared lib.HSP";
    CHECK(ctrl_bridge_sanitize_uri(hsp_uri, out, sizeof(out)) == 0 &&
          strcmp(out, hsp_exp) == 0,
          "L3 valid org.paeoniaos.store .HSP with %20 space maps properly");

    /* 2. Multi-module directory inDir support (allow_dir=1 vs allow_dir=0) */
    const char *dir_uri =
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/"
        "paeonia_downloads/com.demo.multi/10";
    const char *dir_uri_slash =
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/"
        "paeonia_downloads/com.demo.multi/10/";
    const char *dir_exp =
        "/data/app/el2/100/base/org.paeoniaos.store/haps/entry/files/"
        "paeonia_downloads/com.demo.multi/10";
    CHECK(sanitize_uri_to_local_path_at(dir_uri, TRUSTED_STORE_HOST_DL_ROOT_DEFAULT, 0,
                                        out, sizeof(out)) == -EINVAL,
          "L3 single-file mode rejects directory URI without package suffix");
    CHECK(sanitize_uri_to_local_path_at(dir_uri, TRUSTED_STORE_HOST_DL_ROOT_DEFAULT, 1,
                                        out, sizeof(out)) == 0 &&
          strcmp(out, dir_exp) == 0,
          "L3 allow_dir=1 accepts trusted multi-module inDir");
    CHECK(sanitize_uri_to_local_path_at(dir_uri_slash, TRUSTED_STORE_HOST_DL_ROOT_DEFAULT, 1,
                                        out, sizeof(out)) == 0 &&
          strcmp(out, dir_exp) == 0,
          "L3 allow_dir=1 accepts trusted multi-module inDir with single trailing slash");

    /* 3. Untrusted authorities strictly rejected */
    CHECK(ctrl_bridge_sanitize_uri(
              "file://com.evil.app/data/storage/el2/base/haps/entry/files/paeonia_downloads/a/1/a.hap",
              out, sizeof(out)) == -EACCES,
          "L3 reject untrusted third-party authority com.evil.app");
    CHECK(ctrl_bridge_sanitize_uri(
              "file://org.paeoniaos.store.evil/data/storage/el2/base/haps/entry/files/paeonia_downloads/a/1/a.hap",
              out, sizeof(out)) == -EACCES,
          "L3 reject prefix-spoofed authority org.paeoniaos.store.evil");
    CHECK(ctrl_bridge_sanitize_uri(
              "file://ORG.PAEONIAOS.STORE/data/storage/el2/base/haps/entry/files/paeonia_downloads/a/1/a.hap",
              out, sizeof(out)) == -EACCES,
          "L3 reject case-mismatched authority");
    CHECK(ctrl_bridge_sanitize_uri(
              "file://localhost/etc/passwd.hap",
              out, sizeof(out)) == -EACCES,
          "L3 reject localhost authority");
    CHECK(ctrl_bridge_sanitize_uri(
              "file://org.paeoniaos.store@evil.com/data/storage/el2/base/haps/entry/files/paeonia_downloads/a/1/a.hap",
              out, sizeof(out)) == -EINVAL,
          "L3 reject userinfo '@' authority confusion");

    /* 4. Escape outside paeonia_downloads/ strictly rejected */
    CHECK(ctrl_bridge_sanitize_uri(
              "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_keystore/paeonia_store_device_pop_v1.json",
              out, sizeof(out)) == -EACCES,
          "L3 reject access to paeonia_keystore");
    CHECK(sanitize_uri_to_local_path_at(
              "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads_evil/a/1/a.hap",
              TRUSTED_STORE_HOST_DL_ROOT_DEFAULT, 1, out, sizeof(out)) == -EACCES,
          "L3 reject prefix-spoofed paeonia_downloads_evil");
    CHECK(sanitize_uri_to_local_path_at(
              "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/",
              TRUSTED_STORE_HOST_DL_ROOT_DEFAULT, 1, out, sizeof(out)) == -EACCES,
          "L3 reject empty paeonia_downloads root itself");
    CHECK(ctrl_bridge_sanitize_uri(
              "/data/app/el2/100/base/org.paeoniaos.store/haps/entry/files/paeonia_keystore/x.hap",
              out, sizeof(out)) == -EACCES,
          "L3 reject raw host path into org.paeoniaos.store keystore");
    CHECK(ctrl_bridge_sanitize_uri(
              "/data/app/el2/100/base/org.paeoniaos.store/haps/entry/files/paeonia_downloads_evil/x.hap",
              out, sizeof(out)) == -EACCES,
          "L3 reject raw host path into paeonia_downloads_evil");
    CHECK(sanitize_uri_to_local_path_at(
              "/storage/Users/currentUser/Download/not_a_dir",
              TRUSTED_STORE_HOST_DL_ROOT_DEFAULT, 1, out, sizeof(out)) == -EINVAL,
          "L3 allow_dir=1 does NOT allow arbitrary non-store directory");
    /* P0: Reject relative, root-only, or traversal store_dl_root strictly with -EINVAL */
    CHECK(sanitize_uri_to_local_path_at(dir_uri, "./paeonia_downloads", 1, out, sizeof(out)) == -EINVAL,
          "L3 P0 reject relative './paeonia_downloads' dl_root with -EINVAL");
    CHECK(sanitize_uri_to_local_path_at(dir_uri, "paeonia_downloads", 1, out, sizeof(out)) == -EINVAL,
          "L3 P0 reject relative 'paeonia_downloads' dl_root with -EINVAL");
    CHECK(sanitize_uri_to_local_path_at(dir_uri, "/", 1, out, sizeof(out)) == -EINVAL,
          "L3 P0 reject '/' root dl_root with -EINVAL");
    CHECK(sanitize_uri_to_local_path_at(dir_uri, "/var/../paeonia_downloads", 1, out, sizeof(out)) == -EINVAL,
          "L3 P0 reject traversal dl_root with -EINVAL");

    /* 5. Traversal, encoded traversal, NUL, double-slash, control chars, bad suffixes */
    const char *bad_eacces[] = {
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/../paeonia_keystore/a.hap",
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/%2e%2e/a.hap",
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/%2E%2E/a.hap",
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a%2eb/1/x.hap",
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a%2fb/x.hap",
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a%2Fb/x.hap",
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a%5cb/x.hap",
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a%5Cb/x.hap",
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a%252e%252e/x.hap",
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a//b.hap",
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/./b.hap",
        "file://org.paeoniaos.store//data/storage/el2/base/haps/entry/files/paeonia_downloads/b.hap",
        "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a\\b.hap",
        NULL
    };
    for (int i = 0; bad_eacces[i] != NULL; ++i) {
        int rc = sanitize_uri_to_local_path_at(bad_eacces[i], TRUSTED_STORE_HOST_DL_ROOT_DEFAULT,
                                               1, out, sizeof(out));
        CHECK(rc == -EACCES, bad_eacces[i]);
    }
    CHECK(ctrl_bridge_sanitize_uri(
              "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a%00.hap",
              out, sizeof(out)) == -EINVAL,
          "L3 reject %00 encoded NUL byte");
    CHECK(ctrl_bridge_sanitize_uri(
              "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a\x01.hap",
              out, sizeof(out)) == -EINVAL,
          "L3 reject control char 0x01");
    CHECK(ctrl_bridge_sanitize_uri(
              "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a.sh",
              out, sizeof(out)) == -EINVAL,
          "L3 reject illegal suffix .sh");
    CHECK(ctrl_bridge_sanitize_uri(
              "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a.hap?foo=1",
              out, sizeof(out)) == -EINVAL,
          "L3 reject query string");
    CHECK(ctrl_bridge_sanitize_uri(
              "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a.hap#frag",
              out, sizeof(out)) == -EINVAL,
          "L3 reject fragment");

    /* 6. Real filesystem symlink-escape defense inside isolated absolute NVMe temp dir.
     * NEVER fall back to relative "." and NEVER write under /tmp or /dev/shm. */
    char parent_buf[PATH_MAX];
    parent_buf[0] = '\0';
    const char *env_tmp = getenv("TMPDIR");
    if (env_tmp && env_tmp[0] == '/' &&
        strcmp(env_tmp, "/tmp") != 0 && strncmp(env_tmp, "/tmp/", 5U) != 0 &&
        strcmp(env_tmp, "/dev/shm") != 0 && strncmp(env_tmp, "/dev/shm/", 9U) != 0) {
        if (realpath(env_tmp, parent_buf) == NULL) {
            parent_buf[0] = '\0';
        }
    }
    if (parent_buf[0] == '\0') {
        char cwd_buf[PATH_MAX];
        if (getcwd(cwd_buf, sizeof(cwd_buf)) != NULL && cwd_buf[0] == '/' &&
            realpath(cwd_buf, parent_buf) != NULL &&
            strcmp(parent_buf, "/tmp") != 0 && strncmp(parent_buf, "/tmp/", 5U) != 0 &&
            strcmp(parent_buf, "/dev/shm") != 0 && strncmp(parent_buf, "/dev/shm/", 9U) != 0) {
            /* valid absolute NVMe cwd */
        } else {
            parent_buf[0] = '\0';
        }
    }
    CHECK(parent_buf[0] == '/' && strlen(parent_buf) < 460U,
          "L3 temp parent is absolute non-/tmp NVMe path < 460B");
    char tmpl[512];
    int tlen = snprintf(tmpl, sizeof(tmpl), "%.459s/dijun_l3_test_XXXXXX", parent_buf);
    char *base = (parent_buf[0] == '/' && tlen > 0 && (size_t)tlen < sizeof(tmpl))
                     ? mkdtemp(tmpl)
                     : NULL;
    CHECK(base != NULL && base[0] == '/' && strlen(base) < 490U, "L3 create absolute temp dir");
    if (base) {
        char dl_root[PATH_MAX], outside_dir[PATH_MAX], outside_hap[PATH_MAX];
        char app_dir[PATH_MAX], ver_dir[PATH_MAX], real_hap[PATH_MAX], real_txt[PATH_MAX];
        char fake_dir_hap[PATH_MAX];
        char sym_file[PATH_MAX], sym_inside[PATH_MAX], sym_dir[PATH_MAX], sym_root[PATH_MAX];

        join_path_checked(dl_root, sizeof(dl_root), base, "paeonia_downloads");
        join_path_checked(outside_dir, sizeof(outside_dir), base, "outside");
        join_path_checked(outside_hap, sizeof(outside_hap), outside_dir, "secret.hap");
        join_path_checked(app_dir, sizeof(app_dir), dl_root, "cn.demo.app");
        join_path_checked(ver_dir, sizeof(ver_dir), app_dir, "188");
        join_path_checked(real_hap, sizeof(real_hap), ver_dir, "entry.hap");
        join_path_checked(real_txt, sizeof(real_txt), ver_dir, "notes.txt");
        join_path_checked(fake_dir_hap, sizeof(fake_dir_hap), ver_dir, "dir.hap");
        join_path_checked(sym_file, sizeof(sym_file), ver_dir, "evil_link.hap");
        join_path_checked(sym_inside, sizeof(sym_inside), ver_dir, "in_link.hap");
        join_path_checked(sym_dir, sizeof(sym_dir), dl_root, "evil_dir");
        join_path_checked(sym_root, sizeof(sym_root), base, "sym_downloads");

        CHECK(mkdir(dl_root, 0755) == 0 && mkdir(outside_dir, 0755) == 0 &&
              mkdir(app_dir, 0755) == 0 && mkdir(ver_dir, 0755) == 0 &&
              mkdir(fake_dir_hap, 0755) == 0,
              "L3 setup real test tree");
        CHECK(write_tiny_file(outside_hap) == 0 && write_tiny_file(real_hap) == 0 &&
              write_tiny_file(real_txt) == 0,
              "L3 create test files");
        CHECK(symlink(outside_hap, sym_file) == 0 &&
              symlink(real_hap, sym_inside) == 0 &&
              symlink(outside_dir, sym_dir) == 0 &&
              symlink(outside_dir, sym_root) == 0,
              "L3 create test symlinks");

        CHECK(sanitize_uri_to_local_path_at(
                  "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/cn.demo.app/188/entry.hap",
                  dl_root, 1, out, sizeof(out)) == 0 &&
              strcmp(out, real_hap) == 0,
              "L3 real regular .hap inside paeonia_downloads accepted");
        CHECK(sanitize_uri_to_local_path_at(
                  "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/cn.demo.app/188",
                  dl_root, 1, out, sizeof(out)) == 0 &&
              strcmp(out, ver_dir) == 0,
              "L3 real multi-module dir inside paeonia_downloads accepted");
        CHECK(sanitize_uri_to_local_path_at(
                  "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/cn.demo.app/188/notes.txt",
                  dl_root, 1, out, sizeof(out)) == -EINVAL,
              "L3 real regular .txt rejected even with allow_dir=1");
        CHECK(sanitize_uri_to_local_path_at(
                  "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/cn.demo.app/188/dir.hap",
                  dl_root, 1, out, sizeof(out)) == -EINVAL,
              "L3 directory disguised as .hap rejected");
        CHECK(sanitize_uri_to_local_path_at(
                  "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/cn.demo.app/188/evil_link.hap",
                  dl_root, 1, out, sizeof(out)) == -ELOOP,
              "L3 symlink file escaping paeonia_downloads rejected -ELOOP");
        CHECK(sanitize_uri_to_local_path_at(
                  "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/cn.demo.app/188/in_link.hap",
                  dl_root, 1, out, sizeof(out)) == -ELOOP,
              "L3 symlink file inside paeonia_downloads rejected -ELOOP");
        CHECK(sanitize_uri_to_local_path_at(
                  "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/evil_dir/secret.hap",
                  dl_root, 1, out, sizeof(out)) == -ELOOP,
              "L3 symlink intermediate directory escaping rejected -ELOOP");
        CHECK(sanitize_uri_to_local_path_at(
                  "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/evil_dir",
                  dl_root, 1, out, sizeof(out)) == -ELOOP,
              "L3 symlink inDir escaping rejected -ELOOP");
        CHECK(sanitize_uri_to_local_path_at(
                  "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/secret.hap",
                  sym_root, 1, out, sizeof(out)) == -ELOOP,
              "L3 symlink paeonia_downloads root rejected -ELOOP");

        /* Clean up without recursive-remove */
        unlink(sym_root);
        unlink(sym_dir);
        unlink(sym_inside);
        unlink(sym_file);
        unlink(real_txt);
        unlink(real_hap);
        unlink(outside_hap);
        rmdir(fake_dir_hap);
        rmdir(ver_dir);
        rmdir(app_dir);
        rmdir(outside_dir);
        rmdir(dl_root);
        rmdir(base);
    }

    /* 7. Preserve media/docs legacy mappings */
    CHECK(ctrl_bridge_sanitize_uri("file://media/Download/a.hap", out, sizeof(out)) == 0 &&
          strcmp(out, "/storage/media/100/local/files/Download/a.hap") == 0,
          "L3 file://media mapping preserved");
    CHECK(ctrl_bridge_sanitize_uri("file://docs/storage/Users/currentUser/Download/a.hap",
                                   out, sizeof(out)) == 0 &&
          strcmp(out, "/storage/Users/currentUser/Download/a.hap") == 0,
          "L3 file://docs mapping preserved");

    printf("ALL_L3_URI_ASAN_TESTS %s checks=%d fails=%d\n",
           g_fails == 0 ? "PASS" : "FAIL", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
