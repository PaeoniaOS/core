/* SPDX-License-Identifier: Apache-2.0
 * test_r3p3_enforcing_closure.c - Host 5-mode (Normal / ASan+UBSan+LSan / TSan 3x /
 * FORTIFY=3 Clang / FORTIFY=3 GCC) adversarial unit tests for R3.3 Day-0 Enforcing=1 closure:
 *   T1: dijun_sidecar_init write_existing_pseudo_file() strictly ZERO O_CREAT and ZERO O_TRUNC
 *       (existing pseudofile in 0555 read-only dir succeeds without truncating tail bytes;
 *        non-existent path returns -ENOENT without creating file; symlink returns -ELOOP).
 *   T2: dijun_sidecar_init write_pidfile_atomic_0644() atomic 0644 write/overwrite, rejects
 *       pid<=1, symlink destination, and dir destination, leaves zero stale .tmp files.
 *   T3: Multi-threaded TSan stress on write_existing_pseudo_file() + write_pidfile_atomic_0644().
 *   T4: dijun_sidecar_mounts dijun_copy_ro_block_to_sparse_file() uses lseek(SEEK_END) first
 *       (zero BLKGETSIZE64 ioctl dependency on regular files) and preserves exact content.
 *   T5: dijun_wmt_init CapEff parsing & u:r:dijun_wlan_init:s0 neverallow-safe cap gating.
 *   T6: Strict fd_delta == 0 across all scenarios.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../include/dijun_sidecar_mounts.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern int dijun_sidecar_write_existing_pseudo_file_for_test(const char *path, const char *s);
extern int dijun_sidecar_write_pidfile_atomic_for_test(const char *dir, const char *name, pid_t pid);
extern int test_r3p3_wmt_init_suite(const char *td);

static int g_pass = 0;
static int g_fail = 0;

#define RCHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt;
}

static void mkdir_p_r(const char *path)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_file_r(const char *path, const void *buf, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    assert(fd >= 0);
    assert(write(fd, buf, len) == (ssize_t)len);
    close(fd);
    (void)chmod(path, mode);
}

static ssize_t read_file_r(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n >= 0) buf[n] = '\0';
    return n;
}

static void test_t1_nocreat_notrunc_pseudofile(const char *td)
{
    char ro_dir[256], cg_file[320], noent[320], sym[320];
    snprintf(ro_dir, sizeof(ro_dir), "%s/t1_cg_ro", td);
    mkdir_p_r(ro_dir);
    snprintf(cg_file, sizeof(cg_file), "%s/cgroup.procs", ro_dir);
    write_file_r(cg_file, "99999999\n", 9u, 0644);

    /* Lock directory to 0555 (no write/create in dir): O_CREAT would fail if present;
     * writing shorter string preserves tail bytes, proving ZERO O_TRUNC. */
    RCHECK(chmod(ro_dir, 0555) == 0, "T1 chmod 0555 cg dir");
    int rc = dijun_sidecar_write_existing_pseudo_file_for_test(cg_file, "1234\n");
    RCHECK(rc == 0, "T1 write existing pseudofile in 0555 dir returns 0");
    char rbuf[64];
    ssize_t rn = read_file_r(cg_file, rbuf, sizeof(rbuf));
    RCHECK(rn == 9 && strcmp(rbuf, "1234\n999\n") == 0,
           "T1 tail bytes preserved (proves ZERO O_TRUNC)");
    (void)chmod(ro_dir, 0755);

    /* Non-existent path in writable dir MUST return -ENOENT and MUST NOT create file */
    snprintf(noent, sizeof(noent), "%s/does_not_exist.procs", td);
    (void)unlink(noent);
    rc = dijun_sidecar_write_existing_pseudo_file_for_test(noent, "1234\n");
    struct stat st;
    RCHECK(rc == -ENOENT, "T1 non-existent pseudofile returns -ENOENT");
    RCHECK(lstat(noent, &st) != 0 && errno == ENOENT,
           "T1 non-existent pseudofile was NOT created (proves ZERO O_CREAT)");

    /* Symlink MUST be rejected with -ELOOP (O_NOFOLLOW) */
    snprintf(sym, sizeof(sym), "%s/cg_symlink", td);
    (void)unlink(sym);
    RCHECK(symlink(cg_file, sym) == 0, "T1 create symlink");
    rc = dijun_sidecar_write_existing_pseudo_file_for_test(sym, "5678\n");
    RCHECK(rc == -ELOOP, "T1 symlink rejected with -ELOOP");

    /* Invalid args */
    RCHECK(dijun_sidecar_write_existing_pseudo_file_for_test(NULL, "1\n") == -EINVAL, "T1 NULL path");
    RCHECK(dijun_sidecar_write_existing_pseudo_file_for_test("", "1\n") == -EINVAL, "T1 empty path");
    RCHECK(dijun_sidecar_write_existing_pseudo_file_for_test(cg_file, NULL) == -EINVAL, "T1 NULL value");
}

static void test_t2_pidfile_atomic(const char *td)
{
    char pdir[256], pf[320], sym[320], sub[320];
    snprintf(pdir, sizeof(pdir), "%s/t2_pids", td);
    mkdir_p_r(pdir);

    RCHECK(dijun_sidecar_write_pidfile_atomic_for_test(pdir, "tee_supplicant.pid", 0) == -EINVAL,
           "T2 reject pid=0");
    RCHECK(dijun_sidecar_write_pidfile_atomic_for_test(pdir, "tee_supplicant.pid", 1) == -EINVAL,
           "T2 reject pid=1");
    RCHECK(dijun_sidecar_write_pidfile_atomic_for_test(pdir, "tee_supplicant.pid", 4242) == 0,
           "T2 initial atomic pidfile write");

    snprintf(pf, sizeof(pf), "%s/tee_supplicant.pid", pdir);
    struct stat st;
    char buf[64];
    RCHECK(lstat(pf, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644,
           "T2 pidfile mode 0644 regfile");
    RCHECK(read_file_r(pf, buf, sizeof(buf)) > 0 && strcmp(buf, "4242\n") == 0,
           "T2 pidfile content 4242");

    RCHECK(dijun_sidecar_write_pidfile_atomic_for_test(pdir, "tee_supplicant.pid", 5353) == 0,
           "T2 atomic overwrite pidfile");
    RCHECK(read_file_r(pf, buf, sizeof(buf)) > 0 && strcmp(buf, "5353\n") == 0,
           "T2 pidfile updated to 5353");

    /* Symlink and dir destinations rejected */
    snprintf(sym, sizeof(sym), "%s/sym.pid", pdir);
    RCHECK(symlink(pf, sym) == 0, "T2 plant symlink");
    RCHECK(dijun_sidecar_write_pidfile_atomic_for_test(pdir, "sym.pid", 6000) == -EPERM,
           "T2 symlink destination rejected");

    snprintf(sub, sizeof(sub), "%s/dir.pid", pdir);
    mkdir_p_r(sub);
    RCHECK(dijun_sidecar_write_pidfile_atomic_for_test(pdir, "dir.pid", 6001) == -EPERM,
           "T2 directory destination rejected");

    /* Verify zero leftover .tmp files */
    DIR *d = opendir(pdir);
    RCHECK(d != NULL, "T2 opendir");
    int stale_tmp = 0;
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strstr(de->d_name, ".tmp.") != NULL) stale_tmp++;
        }
        closedir(d);
    }
    RCHECK(stale_tmp == 0, "T2 zero leftover .tmp files");
}

struct stress_arg {
    char dir[256];
    int tid;
    int fails;
};

static void *stress_worker(void *vp)
{
    struct stress_arg *a = (struct stress_arg *)vp;
    char cg[320], pname[64], payload[32];
    snprintf(cg, sizeof(cg), "%s/cg_%d.procs", a->dir, a->tid);
    snprintf(pname, sizeof(pname), "svc_%d.pid", a->tid);
    for (int i = 0; i < 32; ++i) {
        snprintf(payload, sizeof(payload), "%d\n", 10000 + a->tid * 100 + i);
        if (dijun_sidecar_write_existing_pseudo_file_for_test(cg, payload) != 0) {
            a->fails++;
        }
        if (dijun_sidecar_write_pidfile_atomic_for_test(a->dir, pname, (pid_t)(10000 + a->tid * 100 + i)) != 0) {
            a->fails++;
        }
    }
    return NULL;
}

static void test_t3_tsan_concurrent_writes(const char *td)
{
    char sdir[256], cg[320];
    snprintf(sdir, sizeof(sdir), "%s/t3_stress", td);
    mkdir_p_r(sdir);
    struct stress_arg args[4];
    pthread_t ths[4];
    for (int i = 0; i < 4; ++i) {
        memset(&args[i], 0, sizeof(args[i]));
        snprintf(args[i].dir, sizeof(args[i].dir), "%s", sdir);
        args[i].tid = i;
        snprintf(cg, sizeof(cg), "%s/cg_%d.procs", sdir, i);
        write_file_r(cg, "00000000\n", 9u, 0644);
    }
    for (int i = 0; i < 4; ++i) {
        RCHECK(pthread_create(&ths[i], NULL, stress_worker, &args[i]) == 0, "T3 spawn thread");
    }
    int tot_fails = 0;
    for (int i = 0; i < 4; ++i) {
        pthread_join(ths[i], NULL);
        tot_fails += args[i].fails;
    }
    RCHECK(tot_fails == 0, "T3 4x32 concurrent pseudofile+pidfile writes zero failures");
}

static void test_t4_copy_ro_block_lseek_first(const char *td)
{
    char src[320], dst[320];
    snprintf(src, sizeof(src), "%s/t4_src.bin", td);
    snprintf(dst, sizeof(dst), "%s/t4_dst.bin", td);
    unsigned char raw[65536];
    memset(raw, 0, sizeof(raw));
    memcpy(raw + 17, "DIJUN_CAL_MAGIC_HEAD", 20u);
    memcpy(raw + 40960, "DIJUN_CAL_MAGIC_TAIL", 20u);
    write_file_r(src, raw, sizeof(raw), 0644);

    uint64_t bytes = 0u;
    int rc = dijun_copy_ro_block_to_sparse_file(src, dst, sizeof(raw), &bytes);
    RCHECK(rc == 0 && bytes == sizeof(raw), "T4 lseek-first copy_ro_block_to_sparse_file rc==0");

    unsigned char verify[65536];
    int fd = open(dst, O_RDONLY | O_CLOEXEC);
    RCHECK(fd >= 0, "T4 open dst");
    if (fd >= 0) {
        ssize_t n = read(fd, verify, sizeof(verify));
        close(fd);
        RCHECK(n == (ssize_t)sizeof(raw) && memcmp(raw, verify, sizeof(raw)) == 0,
               "T4 byte-exact sparse copy verified");
    }
}

int main(void)
{
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = ".";
    char td[128];
    snprintf(td, sizeof(td), "%s/r3p3_%ld", base, (long)getpid());
    mkdir_p_r(td);

    int fd0 = count_open_fds();
    test_t1_nocreat_notrunc_pseudofile(td);
    test_t2_pidfile_atomic(td);
    test_t3_tsan_concurrent_writes(td);
    test_t4_copy_ro_block_lseek_first(td);

    int wf = test_r3p3_wmt_init_suite(td);
    RCHECK(wf == 0, "T5 dijun_wmt_init CapEff & dijun_wlan_init domain gate");

    int fd1 = count_open_fds();
    RCHECK(fd0 >= 0 && fd1 >= 0 && fd0 == fd1, "T6 fd_delta == 0");

    printf("TEST_R3P3_ENFORCING_CLOSURE pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0);
    return (g_fail == 0) ? 0 : 1;
}
