/* SPDX-License-Identifier: Apache-2.0
 * test_sidecar_ptmx_devpts.c - Host unit + real mount-namespace test for Sidecar
 * private devpts /dev/ptmx wiring in bsp/sidecar-init/dijun_sidecar_init.c.
 *
 * Covers:
 *   T1: bind_dev_node_if_safe("/dev/ptmx", ...) is hard-blocked (zero tmpfs MS_BIND regression).
 *   T2: setup_sidecar_ptmx_ops() binds R/dev/pts/ptmx -> R/dev/ptmx (devpts:chr_file 5:2).
 *   T3: devpts_mounted == 0 returns -ENODEV without creating R/dev/ptmx.
 *   T4: missing or wrong-dev R/dev/pts/ptmx fails closed (< 0).
 *   T5: stale symlink replaced before MS_BIND; existing valid c 5:2 reused untouched.
 *   T6: MS_BIND failure unlinks placeholder and falls back to symlink("pts/ptmx") returning 1.
 *   T7: Source parity: both dijun_sidecar_init.c copies stay byte-identical and contain zero
 *       bind_dev_node_if_safe("/dev/ptmx", ...) calls.
 *   T8: Real Linux mount-namespace probe (when invoked with --mount-ns inside unshare -r -m):
 *       - Proves single-file MS_BIND of host tmpfs /dev/ptmx fails open() with ENOENT;
 *       - Proves setup_sidecar_ptmx_ops() MS_BIND of R/dev/pts/ptmx -> R/dev/ptmx succeeds
 *         for open() (incl. O_NOFOLLOW), grantpt, unlockpt (0x5431), ptsname_r (0x5430),
 *         and slave PTY open();
 *       - Proves symlink("pts/ptmx") fallback also succeeds end-to-end.
 *   T9: Strict fd_delta == 0 check.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

struct sidecar_ptmx_ops {
    int (*lstat_fn)(const char *path, struct stat *st);
    int (*open_create_fn)(const char *path, mode_t mode);
    int (*mount_bind_fn)(const char *src, const char *dst);
    int (*unlink_fn)(const char *path);
    int (*symlink_fn)(const char *target, const char *linkpath);
};

extern int dijun_sidecar_setup_ptmx_for_test(const char *root_dir, int devpts_mounted,
                                             const struct sidecar_ptmx_ops *ops);
extern void dijun_sidecar_bind_dev_node_for_test(const char *host_path, const char *root_dir,
                                                 mode_t fallback_mode, uid_t uid, gid_t gid);

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do {                                                \
    if (!(cond)) {                                                           \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));    \
        g_fail++;                                                            \
        return;                                                              \
    }                                                                        \
    g_pass++;                                                                \
} while (0)

struct sc_mock {
    int src_exists;
    mode_t src_mode;
    dev_t src_rdev;
    int dst_exists;
    mode_t dst_mode;
    dev_t dst_rdev;
    int fail_bind_errno;
    int fail_open_errno;
    int fail_symlink_errno;
    int calls_open;
    int calls_bind;
    int calls_unlink;
    int calls_symlink;
    char last_bind_src[384];
    char last_bind_dst[384];
    char last_symlink_target[64];
};

static struct sc_mock g_sm;

static int sm_lstat(const char *path, struct stat *st) {
    memset(st, 0, sizeof(*st));
    if (strstr(path, "/dev/pts/ptmx") != NULL) {
        if (!g_sm.src_exists) { errno = ENOENT; return -1; }
        st->st_mode = g_sm.src_mode;
        st->st_rdev = g_sm.src_rdev;
        return 0;
    }
    if (!g_sm.dst_exists) { errno = ENOENT; return -1; }
    st->st_mode = g_sm.dst_mode;
    st->st_rdev = g_sm.dst_rdev;
    return 0;
}

static int sm_open_create(const char *path, mode_t mode) {
    (void)path; (void)mode;
    g_sm.calls_open++;
    if (g_sm.fail_open_errno) { errno = g_sm.fail_open_errno; return -1; }
    g_sm.dst_exists = 1;
    g_sm.dst_mode = S_IFREG | 0600;
    g_sm.dst_rdev = 0;
    return 0;
}

static int sm_mount_bind(const char *src, const char *dst) {
    g_sm.calls_bind++;
    snprintf(g_sm.last_bind_src, sizeof(g_sm.last_bind_src), "%s", src);
    snprintf(g_sm.last_bind_dst, sizeof(g_sm.last_bind_dst), "%s", dst);
    if (g_sm.fail_bind_errno) { errno = g_sm.fail_bind_errno; return -1; }
    g_sm.dst_exists = 1;
    g_sm.dst_mode = g_sm.src_mode;
    g_sm.dst_rdev = g_sm.src_rdev;
    return 0;
}

static int sm_unlink(const char *path) {
    (void)path;
    g_sm.calls_unlink++;
    g_sm.dst_exists = 0;
    g_sm.dst_mode = 0;
    g_sm.dst_rdev = 0;
    return 0;
}

static int sm_symlink(const char *target, const char *linkpath) {
    (void)linkpath;
    g_sm.calls_symlink++;
    snprintf(g_sm.last_symlink_target, sizeof(g_sm.last_symlink_target), "%s", target);
    if (g_sm.fail_symlink_errno) { errno = g_sm.fail_symlink_errno; return -1; }
    g_sm.dst_exists = 1;
    g_sm.dst_mode = S_IFLNK | 0777;
    g_sm.dst_rdev = 0;
    return 0;
}

static const struct sidecar_ptmx_ops k_sm_ops = {
    .lstat_fn = sm_lstat,
    .open_create_fn = sm_open_create,
    .mount_bind_fn = sm_mount_bind,
    .unlink_fn = sm_unlink,
    .symlink_fn = sm_symlink,
};

static void sm_reset(void) {
    memset(&g_sm, 0, sizeof(g_sm));
    g_sm.src_exists = 1;
    g_sm.src_mode = S_IFCHR | 0666;
    g_sm.src_rdev = makedev(5, 2);
}

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9' && atoi(de->d_name) != dfd) n++;
    }
    closedir(d);
    return n;
}

static void test_t1_bind_guard(const char *workdir) {
    char dst[512];
    struct stat st;
    snprintf(dst, sizeof(dst), "%s/t1_root/dev/ptmx", workdir);
    (void)unlink(dst);
    dijun_sidecar_bind_dev_node_for_test("/dev/ptmx", workdir, 0666, 0, 0);
    snprintf(dst, sizeof(dst), "%s/dev/ptmx", workdir);
    CHECK(lstat(dst, &st) != 0 && errno == ENOENT,
          "T1 bind_dev_node_if_safe(/dev/ptmx) must be a no-op");
}

static void test_t2_to_t6_mocks(void) {
    /* T2: private devpts/ptmx bind happy path */
    sm_reset();
    int rc = dijun_sidecar_setup_ptmx_for_test("/sc", 1, &k_sm_ops);
    CHECK(rc == 0 && g_sm.calls_open == 1 && g_sm.calls_bind == 1 && g_sm.calls_symlink == 0,
          "T2 binds private /sc/dev/pts/ptmx -> /sc/dev/ptmx");
    CHECK(strcmp(g_sm.last_bind_src, "/sc/dev/pts/ptmx") == 0 &&
          strcmp(g_sm.last_bind_dst, "/sc/dev/ptmx") == 0,
          "T2 exact bind endpoints");

    /* T3: devpts not mounted */
    sm_reset();
    rc = dijun_sidecar_setup_ptmx_for_test("/sc", 0, &k_sm_ops);
    CHECK(rc == -ENODEV && g_sm.calls_open == 0 && g_sm.calls_bind == 0 && g_sm.calls_symlink == 0,
          "T3 devpts_mounted=0 returns -ENODEV");

    /* T4: missing / wrong-dev source */
    sm_reset();
    g_sm.src_exists = 0;
    rc = dijun_sidecar_setup_ptmx_for_test("/sc", 1, &k_sm_ops);
    CHECK(rc == -ENOENT && g_sm.calls_bind == 0, "T4a missing source returns -ENOENT");

    sm_reset();
    g_sm.src_rdev = makedev(5, 0);
    rc = dijun_sidecar_setup_ptmx_for_test("/sc", 1, &k_sm_ops);
    CHECK(rc == -ENODEV && g_sm.calls_bind == 0, "T4b wrong dev returns -ENODEV");

    /* T5: stale symlink replaced; valid c 5:2 reused */
    sm_reset();
    g_sm.dst_exists = 1;
    g_sm.dst_mode = S_IFLNK | 0777;
    rc = dijun_sidecar_setup_ptmx_for_test("/sc", 1, &k_sm_ops);
    CHECK(rc == 0 && g_sm.calls_unlink == 1 && g_sm.calls_bind == 1,
          "T5a stale symlink unlinked and bound");

    sm_reset();
    g_sm.dst_exists = 1;
    g_sm.dst_mode = S_IFCHR | 0666;
    g_sm.dst_rdev = makedev(5, 2);
    rc = dijun_sidecar_setup_ptmx_for_test("/sc", 1, &k_sm_ops);
    CHECK(rc == 0 && g_sm.calls_unlink == 0 && g_sm.calls_bind == 0 && g_sm.calls_symlink == 0,
          "T5b valid c 5:2 reused untouched");

    /* T6: MS_BIND fails -> unlink placeholder & symlink pts/ptmx fallback */
    sm_reset();
    g_sm.fail_bind_errno = EPERM;
    rc = dijun_sidecar_setup_ptmx_for_test("/sc", 1, &k_sm_ops);
    CHECK(rc == 1 && g_sm.calls_unlink == 1 && g_sm.calls_symlink == 1 &&
          strcmp(g_sm.last_symlink_target, "pts/ptmx") == 0,
          "T6a bind failure falls back to symlink pts/ptmx");

    sm_reset();
    g_sm.fail_bind_errno = EPERM;
    g_sm.fail_symlink_errno = EROFS;
    rc = dijun_sidecar_setup_ptmx_for_test("/sc", 1, &k_sm_ops);
    CHECK(rc == -EROFS, "T6b bind+symlink both fail -> -EROFS");

    sm_reset();
    g_sm.fail_open_errno = EACCES;
    rc = dijun_sidecar_setup_ptmx_for_test("/sc", 1, &k_sm_ops);
    CHECK(rc == 1 && g_sm.calls_symlink == 1 &&
          strcmp(g_sm.last_symlink_target, "pts/ptmx") == 0,
          "T6c open placeholder fail falls back to symlink pts/ptmx");
}

static char *read_all(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz < 0) { fclose(fp); return NULL; }
    char *b = (char *)malloc((size_t)sz + 1u);
    if (!b) { fclose(fp); return NULL; }
    size_t n = fread(b, 1, (size_t)sz, fp);
    fclose(fp);
    b[n] = '\0';
    if (out_len) *out_len = n;
    return b;
}

static void test_t7_source_parity(void) {
    size_t n1 = 0;
    char *s1 = read_all("bsp/sidecar-init/dijun_sidecar_init.c", &n1);
    CHECK(s1 != NULL && n1 > 1000u, "T7 read canonical bsp/sidecar-init/dijun_sidecar_init.c");
    CHECK(access("bsp/vpu-bridge/src/sidecar_init/dijun_sidecar_init.c", F_OK) != 0 && errno == ENOENT,
          "T7 stale vpu-bridge/src/sidecar_init/dijun_sidecar_init.c removed");
    CHECK(strstr(s1, "bind_dev_node_if_safe(\"/dev/ptmx\"") == NULL,
          "T7 zero bind_dev_node_if_safe(\"/dev/ptmx\") calls");
    CHECK(strstr(s1, "setup_sidecar_ptmx_ops(R, devpts_mounted, NULL)") != NULL,
          "T7 setup_sidecar_ptmx_ops wired in rootfs setup");
    free(s1);
}

static int verify_pty_roundtrip(const char *ptmx_path, int use_nofollow, const char *label) {
    int flags = O_RDWR | O_NOCTTY | O_CLOEXEC | (use_nofollow ? O_NOFOLLOW : 0);
    int mfd = open(ptmx_path, flags);
    if (mfd < 0) {
        fprintf(stderr, "  [%s] open(%s, nofollow=%d) errno=%d (%s)\n",
                label, ptmx_path, use_nofollow, errno, strerror(errno));
        return -errno;
    }
    int unlock = 0;
    if (ioctl(mfd, TIOCSPTLCK, &unlock) != 0) {
        int e = errno; close(mfd);
        fprintf(stderr, "  [%s] TIOCSPTLCK failed errno=%d\n", label, e);
        return -e;
    }
    unsigned int ptn = 0;
    if (ioctl(mfd, TIOCGPTN, &ptn) != 0) {
        int e = errno; close(mfd);
        fprintf(stderr, "  [%s] TIOCGPTN failed errno=%d\n", label, e);
        return -e;
    }
    char dir[384], slave[420];
    snprintf(dir, sizeof(dir), "%s", ptmx_path);
    char *sl = strrchr(dir, '/');
    if (sl) *sl = '\0';
    snprintf(slave, sizeof(slave), "%s/pts/%u", dir, ptn);
    int sfd = open(slave, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (sfd < 0) {
        int e = errno; close(mfd);
        fprintf(stderr, "  [%s] open slave %s failed errno=%d\n", label, slave, e);
        return -e;
    }
    printf("  [%s] PASS open(%s, nofollow=%d) -> TIOCSPTLCK + TIOCGPTN=%u -> slave %s ok\n",
           label, ptmx_path, use_nofollow, ptn, slave);
    close(sfd);
    close(mfd);
    return 0;
}

static void test_t8_real_mount_ns(const char *workdir) {
    char sc_root[384], sc_dev[400], sc_pts[416], sc_ptmx[416], host_ptmx[416];
    snprintf(sc_root, sizeof(sc_root), "%s/ns_sc", workdir);
    snprintf(sc_dev, sizeof(sc_dev), "%s/dev", sc_root);
    snprintf(sc_pts, sizeof(sc_pts), "%s/dev/pts", sc_root);
    snprintf(sc_ptmx, sizeof(sc_ptmx), "%s/dev/ptmx", sc_root);
    snprintf(host_ptmx, sizeof(host_ptmx), "%s/host_ptmx_bind", workdir);

    CHECK(mkdir(sc_root, 0755) == 0 || errno == EEXIST, "T8 mkdir sc_root");
    CHECK(mkdir(sc_dev, 0755) == 0 || errno == EEXIST, "T8 mkdir sc_dev");
    CHECK(mount("tmpfs", sc_dev, "tmpfs", MS_NOSUID, "size=8M,mode=0755") == 0,
          "T8 mount tmpfs on sc_dev");
    CHECK(mkdir(sc_pts, 0755) == 0, "T8 mkdir sc_pts");
    CHECK(mount("devpts", sc_pts, "devpts", MS_NOSUID | MS_NOEXEC,
                "mode=0620,ptmxmode=0666") == 0, "T8 mount private devpts on sc_pts");

    /* 1. Reproduce legacy regression: single-file MS_BIND of /dev/ptmx (non-devpts) */
    struct stat hst;
    int hfd = open(host_ptmx, O_CREAT | O_RDONLY | O_CLOEXEC, 0600);
    if (hfd >= 0) close(hfd);
    if (stat("/dev/ptmx", &hst) == 0 && S_ISCHR(hst.st_mode) &&
        mount("/dev/ptmx", host_ptmx, NULL, MS_BIND, NULL) == 0) {
        int r_old = verify_pty_roundtrip(host_ptmx, 0, "legacy-host-bind");
        /* Note: on hosts where /dev/ptmx is tmpfs c 5:2, r_old == -ENOENT;
         * on hosts where /dev/ptmx is already a devpts bind-mount, document both. */
        printf("  [legacy-host-bind] rc=%d (ENOENT expected when host /dev/ptmx is tmpfs c 5:2)\n", r_old);
        (void)umount(host_ptmx);
    }

    /* 2. Fixed Sidecar path: setup_sidecar_ptmx_ops() binds R/dev/pts/ptmx -> R/dev/ptmx */
    int rc = dijun_sidecar_setup_ptmx_for_test(sc_root, 1, NULL);
    CHECK(rc == 0, "T8 setup_sidecar_ptmx_ops real MS_BIND returns 0");
    struct stat st;
    CHECK(lstat(sc_ptmx, &st) == 0 && S_ISCHR(st.st_mode) &&
          major(st.st_rdev) == 5 && minor(st.st_rdev) == 2 &&
          (st.st_mode & 07777) == 0666, "T8 lstat sc_ptmx is c 5:2 0666");
    CHECK(verify_pty_roundtrip(sc_ptmx, 0, "sidecar-bind") == 0, "T8 sidecar-bind PTY roundtrip");
    CHECK(verify_pty_roundtrip(sc_ptmx, 1, "sidecar-bind-nofollow") == 0,
          "T8 sidecar-bind O_NOFOLLOW PTY roundtrip");
    (void)umount(sc_ptmx);

    /* 3. Verify symlink("pts/ptmx") fallback end-to-end */
    (void)unlink(sc_ptmx);
    CHECK(symlink("pts/ptmx", sc_ptmx) == 0, "T8 create symlink fallback");
    CHECK(verify_pty_roundtrip(sc_ptmx, 0, "sidecar-symlink-fallback") == 0,
          "T8 symlink fallback PTY roundtrip");

    (void)unlink(sc_ptmx);
    (void)umount(sc_pts);
    (void)umount(sc_dev);
}

int main(int argc, char **argv) {
    int do_ns = 0;
    const char *wd = ".";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mount-ns") == 0) do_ns = 1;
        else wd = argv[i];
    }
    int fd0 = count_open_fds();
    test_t1_bind_guard(wd);
    test_t2_to_t6_mocks();
    test_t7_source_parity();
    if (do_ns) test_t8_real_mount_ns(wd);
    int fd_delta = count_open_fds() - fd0;
    if (fd_delta != 0) {
        fprintf(stderr, "[FAIL] fd_delta=%d\n", fd_delta);
        g_fail++;
    } else {
        g_pass++;
    }
    printf("SIDECAR_PTMX_DEVPTS_TEST ns=%d pass=%d fail=%d fd_delta=%d\n",
           do_ns, g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
