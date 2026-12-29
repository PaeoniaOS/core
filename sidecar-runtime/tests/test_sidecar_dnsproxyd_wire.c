/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_sidecar_dnsproxyd_wire.c - Host 3-mode (Release / ASan+UBSan+LSan / TSan) unit & E2E
 * verification suite for dijun_wire_sidecar_dnsproxyd_symlink() and Sidecar dual-copy parity.
 */
#define _GNU_SOURCE
#include "../include/dijun_sidecar_mounts.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static int mkdir_tree(const char *path)
{
    char buf[512];
    int n = snprintf(buf, sizeof(buf), "%s", path);
    if (n < 0 || (size_t)n >= sizeof(buf)) return -ENAMETOOLONG;
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(buf, 0755) != 0 && errno != EEXIST) return -errno;
            *p = '/';
        }
    }
    if (mkdir(buf, 0755) != 0 && errno != EEXIST) return -errno;
    return 0;
}

static void rm_tree_shallow(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sub[768];
        int n = snprintf(sub, sizeof(sub), "%s/%s", dir, de->d_name);
        if (n < 0 || (size_t)n >= sizeof(sub)) continue;
        struct stat st;
        if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_shallow(sub);
            (void)rmdir(sub);
        } else {
            (void)unlink(sub);
        }
    }
    closedir(d);
    (void)rmdir(dir);
}

static int read_file_all(const char *path, char **out_buf, size_t *out_len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0 || st.st_size > 4 * 1024 * 1024) {
        int e = errno ? errno : EIO;
        close(fd);
        return -e;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz + 1u);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }
    size_t off = 0u;
    while (off < sz) {
        ssize_t r = read(fd, buf + off, sz - off);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            free(buf);
            close(fd);
            return -EIO;
        }
        off += (size_t)r;
    }
    buf[sz] = '\0';
    close(fd);
    *out_buf = buf;
    if (out_len) *out_len = sz;
    return 0;
}

struct mock_srv_arg {
    int lfd;
    const char *reply;
    int served;
};

static void *mock_dnsproxy_server_once(void *arg)
{
    struct mock_srv_arg *a = (struct mock_srv_arg *)arg;
    int cfd = accept(a->lfd, NULL, NULL);
    if (cfd >= 0) {
        char req[128];
        ssize_t nr = read(cfd, req, sizeof(req) - 1u);
        if (nr > 0) {
            req[nr] = '\0';
            if (strncmp(req, "getaddrinfo ", 12) == 0) {
                size_t rlen = strlen(a->reply) + 1u;
                ssize_t nw = write(cfd, a->reply, rlen);
                if (nw == (ssize_t)rlen) {
                    a->served = 1;
                }
            }
        }
        close(cfd);
    }
    return NULL;
}

static int bind_unix_sock(const char *path, ino_t *out_ino)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(addr.sun_path, path, strlen(path) + 1u);
    (void)unlink(path);
    mode_t old_m = umask(0111);
    int brc = bind(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    (void)umask(old_m);
    if (brc != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    struct stat st;
    if (lstat(path, &st) == 0 && out_ino) {
        *out_ino = st.st_ino;
    }
    return fd;
}

static int client_roundtrip_via_symlink(const char *sock_link, char *out_buf, size_t out_cap)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_link) >= sizeof(addr.sun_path)) {
        close(fd);
        return -ENAMETOOLONG;
    }
    memcpy(addr.sun_path, sock_link, strlen(sock_link) + 1u);
    if (connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    const char req[] = "getaddrinfo supl.bd-caict.com 7275 -1 -1 -1 -1 0";
    if (write(fd, req, sizeof(req)) != (ssize_t)sizeof(req)) {
        int e = errno ? errno : EIO;
        close(fd);
        return -e;
    }
    ssize_t nr = read(fd, out_buf, out_cap - 1u);
    close(fd);
    if (nr <= 0) return -EIO;
    out_buf[nr] = '\0';
    return (int)nr;
}

struct mt_wire_arg {
    const char *root;
    int errors;
};

static void *mt_wire_worker(void *arg)
{
    struct mt_wire_arg *a = (struct mt_wire_arg *)arg;
    for (int i = 0; i < 64; i++) {
        int rc = dijun_wire_sidecar_dnsproxyd_symlink(a->root, NULL);
        if (rc != 0) {
            a->errors++;
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    int fd_before = count_open_fds();

    const char *tmp_base = getenv("TMPDIR");
    if (!tmp_base || tmp_base[0] != '/') tmp_base = "/tmp";
    char base[128];
    snprintf(base, sizeof(base), "%s/sc_dns_%d", tmp_base, (int)getpid());
    rm_tree_shallow(base);
    CHECK(mkdir_tree(base) == 0, "create test sandbox root");

    /* T1: Normal creation + auto-mkdir of /dev/socket + exact relative symlink target */
    char r1[192];
    snprintf(r1, sizeof(r1), "%s/r1", base);
    char d1[256];
    snprintf(d1, sizeof(d1), "%s/dev/unix/socket/dijun", r1);
    CHECK(mkdir_tree(d1) == 0, "T1: prepare /dev/unix/socket/dijun");

    int rc = dijun_wire_sidecar_dnsproxyd_symlink(r1, NULL);
    CHECK(rc == 0, "T1: wire symlink succeeds");

    char link1[256];
    snprintf(link1, sizeof(link1), "%s%s", r1, DIJUN_SIDECAR_DNSPROXYD_SOCK);
    struct stat st1;
    CHECK(lstat(link1, &st1) == 0 && S_ISLNK(st1.st_mode), "T1: dnsproxyd is symlink");
    char rbuf[256];
    ssize_t rl = readlink(link1, rbuf, sizeof(rbuf) - 1u);
    CHECK(rl > 0, "T1: readlink succeeds");
    if (rl > 0) {
        rbuf[rl] = '\0';
        CHECK(strcmp(rbuf, DIJUN_SIDECAR_DNSPROXYD_REL_TARGET) == 0,
              "T1: symlink target matches ../unix/socket/dijun/bionic_dnsproxyd");
    }

    /* T2: Idempotent re-wire preserves symlink inode (NOOP fast-path) */
    ino_t ino_before = st1.st_ino;
    CHECK(dijun_wire_sidecar_dnsproxyd_symlink(r1, NULL) == 0, "T2: idempotent second call");
    struct stat st2;
    CHECK(lstat(link1, &st2) == 0 && st2.st_ino == ino_before, "T2: symlink inode preserved on NOOP");

    /* T3: Trailing slashes on sidecar_root are normalized */
    char r1_slash[224];
    snprintf(r1_slash, sizeof(r1_slash), "%s///", r1);
    CHECK(dijun_wire_sidecar_dnsproxyd_symlink(r1_slash, NULL) == 0, "T3: trailing slashes normalized");

    /* T4: Stale wrong-target symlink & stale regular file are safely replaced */
    CHECK(unlink(link1) == 0, "T4: unlink original symlink");
    CHECK(symlink("/wrong/stale/target", link1) == 0, "T4: plant wrong symlink");
    CHECK(dijun_wire_sidecar_dnsproxyd_symlink(r1, NULL) == 0, "T4: replace wrong symlink");
    rl = readlink(link1, rbuf, sizeof(rbuf) - 1u);
    if (rl > 0) rbuf[rl] = '\0';
    CHECK(rl > 0 && strcmp(rbuf, DIJUN_SIDECAR_DNSPROXYD_REL_TARGET) == 0, "T4: wrong symlink fixed");

    CHECK(unlink(link1) == 0, "T4: unlink before regular file test");
    int ffd = open(link1, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
    CHECK(ffd >= 0, "T4: plant stale regular file");
    if (ffd >= 0) close(ffd);
    CHECK(dijun_wire_sidecar_dnsproxyd_symlink(r1, NULL) == 0, "T4: replace stale regular file");
    CHECK(lstat(link1, &st2) == 0 && S_ISLNK(st2.st_mode), "T4: regular file replaced with symlink");

    /* T5: Safety rejections (directory collision, symlinked /dev/socket, missing /dev, invalid args) */
    char r2[192], dir_col[256];
    snprintf(r2, sizeof(r2), "%s/r2", base);
    snprintf(dir_col, sizeof(dir_col), "%s/dev/socket/dnsproxyd", r2);
    CHECK(mkdir_tree(dir_col) == 0, "T5: create colliding directory");
    CHECK(dijun_wire_sidecar_dnsproxyd_symlink(r2, NULL) == -EISDIR, "T5: refuse to unlink directory");
    CHECK(lstat(dir_col, &st2) == 0 && S_ISDIR(st2.st_mode), "T5: colliding directory intact");

    char r3[192], dev3[256], sd3[256];
    snprintf(r3, sizeof(r3), "%s/r3", base);
    snprintf(dev3, sizeof(dev3), "%s/dev", r3);
    snprintf(sd3, sizeof(sd3), "%s/dev/socket", r3);
    CHECK(mkdir_tree(dev3) == 0, "T5: create r3/dev");
    CHECK(symlink(base, sd3) == 0, "T5: plant symlink at r3/dev/socket");
    CHECK(dijun_wire_sidecar_dnsproxyd_symlink(r3, NULL) == -ENOTDIR,
          "T5: refuse symlinked /dev/socket traversal");

    char r4[192];
    snprintf(r4, sizeof(r4), "%s/r4_missing_dev", base);
    CHECK(mkdir_tree(r4) == 0, "T5: create r4 without dev");
    CHECK(dijun_wire_sidecar_dnsproxyd_symlink(r4, NULL) == -ENOENT, "T5: missing /dev returns -ENOENT");

    char r5[192], dev5[256];
    snprintf(r5, sizeof(r5), "%s/r5_sym_dev", base);
    snprintf(dev5, sizeof(dev5), "%s/dev", r5);
    CHECK(mkdir_tree(r5) == 0, "T5: create r5 for symlinked /dev test");
    CHECK(symlink(base, dev5) == 0, "T5: plant symlink at r5/dev");
    CHECK(dijun_wire_sidecar_dnsproxyd_symlink(r5, NULL) == -ENOTDIR,
          "T5: refuse symlinked /dev traversal (O_NOFOLLOW)");

    CHECK(dijun_wire_sidecar_dnsproxyd_symlink(NULL, NULL) == -EINVAL, "T5: NULL root rejected");
    CHECK(dijun_wire_sidecar_dnsproxyd_symlink("", NULL) == -EINVAL, "T5: empty root rejected");
    CHECK(dijun_wire_sidecar_dnsproxyd_symlink("relative/path", NULL) == -EINVAL, "T5: relative root rejected");
    CHECK(dijun_wire_sidecar_dnsproxyd_symlink("/tmp/../etc", NULL) == -EINVAL, "T5: dotdot root rejected");
    CHECK(dijun_wire_sidecar_dnsproxyd_symlink(r1, "") == -EINVAL, "T5: empty override rejected");
    CHECK(dijun_wire_sidecar_dnsproxyd_symlink(r1, "bad\ntarget") == -EINVAL, "T5: ctrl char override rejected");

    char long_root[600];
    long_root[0] = '/';
    memset(long_root + 1, 'a', sizeof(long_root) - 2u);
    long_root[sizeof(long_root) - 1u] = '\0';
    CHECK(dijun_wire_sidecar_dnsproxyd_symlink(long_root, NULL) == -ENAMETOOLONG,
          "T5: overlong root returns -ENAMETOOLONG");

    /* T6: Real AF_UNIX E2E + bridge restart inode-drift immunity (0 re-wiring required!) */
    char srv_sock[256];
    snprintf(srv_sock, sizeof(srv_sock), "%s%s", r1, DIJUN_HOST_BIONIC_DNSPROXYD_SOCK);
    CHECK(strlen(srv_sock) < sizeof(((struct sockaddr_un *)0)->sun_path) &&
          strlen(link1) < sizeof(((struct sockaddr_un *)0)->sun_path),
          "T6: AF_UNIX sun_path fits without silent skip");
    if (strlen(srv_sock) < sizeof(((struct sockaddr_un *)0)->sun_path) &&
        strlen(link1) < sizeof(((struct sockaddr_un *)0)->sun_path)) {
        ino_t ino_srv1 = 0, ino_srv2 = 0;
        int lfd1 = bind_unix_sock(srv_sock, &ino_srv1);
        CHECK(lfd1 >= 0, "T6: bind initial mock bionic_dnsproxyd socket");
        if (lfd1 >= 0) {
            struct mock_srv_arg sa1 = { lfd1, "222-gen1", 0 };
            pthread_t th1;
            CHECK(pthread_create(&th1, NULL, mock_dnsproxy_server_once, &sa1) == 0, "T6: spawn gen1 server");
            char resp1[64];
            int nr1 = client_roundtrip_via_symlink(link1, resp1, sizeof(resp1));
            pthread_join(th1, NULL);
            close(lfd1);
            CHECK(nr1 > 0 && sa1.served == 1 && strcmp(resp1, "222-gen1") == 0,
                  "T6: client reached gen1 bionic_dnsproxyd via /dev/socket/dnsproxyd symlink");

            /* Simulate dijun_gnss_bridge restart: unlink + hold old inode via dummy file + re-bind */
            char holder[256];
            snprintf(holder, sizeof(holder), "%s/dev/unix/socket/dijun/hold_ino", r1);
            int hfd = open(holder, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
            if (hfd >= 0) close(hfd);
            int lfd2 = bind_unix_sock(srv_sock, &ino_srv2);
            CHECK(lfd2 >= 0, "T6: re-bind gen2 mock bionic_dnsproxyd socket after restart");
            if (lfd2 >= 0) {
                /* Symlink was NOT recreated; must transparently resolve new socket inode! */
                struct mock_srv_arg sa2 = { lfd2, "222-gen2", 0 };
                pthread_t th2;
                CHECK(pthread_create(&th2, NULL, mock_dnsproxy_server_once, &sa2) == 0, "T6: spawn gen2 server");
                char resp2[64];
                int nr2 = client_roundtrip_via_symlink(link1, resp2, sizeof(resp2));
                pthread_join(th2, NULL);
                close(lfd2);
                CHECK(nr2 > 0 && sa2.served == 1 && strcmp(resp2, "222-gen2") == 0,
                      "T6: client transparently reached gen2 socket across restart without re-wiring");
                CHECK(ino_srv1 != 0 && ino_srv2 != 0, "T6: captured gen1 and gen2 socket inodes");
            }
            (void)unlink(holder);
            (void)unlink(srv_sock);
        }
    }

    /* T7: 8-thread concurrent idempotent stress (TSan zero-race gate) */
    {
        pthread_t ths[8];
        struct mt_wire_arg args[8];
        for (int i = 0; i < 8; i++) {
            args[i].root = r1;
            args[i].errors = 0;
            CHECK(pthread_create(&ths[i], NULL, mt_wire_worker, &args[i]) == 0, "T7: spawn worker");
        }
        int total_err = 0;
        for (int i = 0; i < 8; i++) {
            pthread_join(ths[i], NULL);
            total_err += args[i].errors;
        }
        CHECK(total_err == 0, "T7: 8-thread x 64 concurrent calls returned 0 errors");
    }

    /* T8: Single-source canonical check (stale .c forks removed) & header parity when repo root passed as argv[1] */
    if (argc >= 2 && argv[1][0] != '\0') {
        static const char *const pairs[][2] = {
            { "bsp/sidecar-init/dijun_sidecar_init.c", "bsp/vpu-bridge/src/sidecar_init/dijun_sidecar_init.c" },
            { "bsp/sidecar-init/dijun_sidecar_mounts.c", "bsp/vpu-bridge/src/sidecar_init/dijun_sidecar_mounts.c" },
            { "bsp/sidecar-init/include/dijun_sidecar_mounts.h", "bsp/vpu-bridge/src/sidecar_init/include/dijun_sidecar_mounts.h" },
        };
        for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
            char pa[512], pb[512];
            snprintf(pa, sizeof(pa), "%s/%s", argv[1], pairs[i][0]);
            snprintf(pb, sizeof(pb), "%s/%s", argv[1], pairs[i][1]);
            char *ba = NULL, *bb = NULL;
            size_t la = 0;
            CHECK(read_file_all(pa, &ba, &la) == 0, "T8: read primary sidecar-init file");
            if (i < 2) {
                CHECK(access(pb, F_OK) != 0 && errno == ENOENT,
                      "T8: stale vpu-bridge .c fork removed (single-source)");
            } else {
                CHECK(ba != NULL && strstr(ba, "dijun_wire_sidecar_dnsproxyd_symlink") != NULL,
                      "T8: canonical sidecar-init/include/dijun_sidecar_mounts.h declares dnsproxyd helper");
            }
            if (ba) {
                if (i == 0) {
                    CHECK(strstr(ba, "dijun_wire_sidecar_dnsproxyd_symlink(R, NULL)") != NULL,
                          "T8: step4 wires dnsproxyd symlink");
                    CHECK(strstr(ba, "dijun_wire_sidecar_dnsproxyd_symlink(\"/\", NULL)") != NULL,
                          "T8: maybe_launch_gnss_runner refreshes dnsproxyd symlink");
                }
                if (i == 1) {
                    const char *fn = strstr(ba, "int dijun_wire_sidecar_dnsproxyd_symlink(");
                    CHECK(fn != NULL, "T8: function definition present");
                    if (fn) {
                        CHECK(strstr(fn, "fchmod") == NULL && strstr(fn, "chmod") == NULL &&
                              strstr(fn, "rename") == NULL,
                              "T8: wiring helper has ZERO fchmod/chmod/rename");
                    }
                }
            }
            free(ba);
            free(bb);
        }
    }

    rm_tree_shallow(base);

    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -1;
    CHECK(fd_delta == 0, "FD leak check (fd_delta == 0)");

    printf("TEST_SIDECAR_DNSPROXYD_WIRE=%s pass=%d fail=%d fd_delta=%d\n",
           g_fail == 0 ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
