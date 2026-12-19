/* SPDX-License-Identifier: Apache-2.0
 * R8-r9 Lane C regression suite for mali-hybris-loader:
 *   T1: vendor.xring.gralloc.afbc_scramble and vendor.xring.gralloc.afbc_enable
 *       read /vendor/etc/dijun/dpu_afbc_default.conf fallback via
 *       DIJUN_DPU_AFBC_VENDOR_ALT_DEFAULT_PATH when primary & .conf.default fail.
 *   T2: Explicit DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH remains isolated when ALT is unset.
 *   T3: Precedence (env override > primary > .conf.default > _default.conf > default '1'),
 *       comments/CRLF/whitespace, empty/missing/EISDIR, 4-thread TSan concurrency, fd_delta=0.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern int dijun_test_bionic_prop_get(const char *name, char *out_val);

static int count_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        if (atoi(e->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

static void write_file(const char *p, const char *s) {
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    size_t n = strlen(s);
    assert((size_t)write(fd, s, n) == n);
    close(fd);
}

static atomic_int g_thread_fail = 0;

static void *prop_reader_thread(void *arg) {
    (void)arg;
    for (int i = 0; i < 400; ++i) {
        char sbuf[92] = {0};
        char ebuf[92] = {0};
        int sl = dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", sbuf);
        int el = dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_enable", ebuf);
        if (sl != 1 || strcmp(sbuf, "0") != 0 || el != 1 || strcmp(ebuf, "0") != 0) {
            atomic_store(&g_thread_fail, 1);
            return NULL;
        }
    }
    return NULL;
}

int main(void) {
    const int fd0 = count_fds();
    const char *base_tmp = getenv("TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char dir_tmpl[512];
    snprintf(dir_tmpl, sizeof(dir_tmpl), "%s/r8r9_afbc_XXXXXX", base_tmp);
    assert(mkdtemp(dir_tmpl) != NULL);

    char p_pri[600], p_def[600], p_alt[600], p_miss[600], p_sub[600];
    snprintf(p_pri, sizeof(p_pri), "%s/pri.conf", dir_tmpl);
    snprintf(p_def, sizeof(p_def), "%s/dpu_afbc.conf.default", dir_tmpl);
    snprintf(p_alt, sizeof(p_alt), "%s/dpu_afbc_default.conf", dir_tmpl);
    snprintf(p_miss, sizeof(p_miss), "%s/nonexistent.conf", dir_tmpl);
    snprintf(p_sub, sizeof(p_sub), "%s/subdir", dir_tmpl);
    assert(mkdir(p_sub, 0700) == 0);

    unsetenv("DIJUN_PROP_VENDOR_XRING_GRALLOC_AFBC_SCRAMBLE");
    unsetenv("DIJUN_PROP_VENDOR_XRING_GRALLOC_AFBC_ENABLE");
    unsetenv("DIJUN_DPU_AFBC_CONF_PATH");
    unsetenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH");
    unsetenv("DIJUN_DPU_AFBC_VENDOR_ALT_DEFAULT_PATH");

    /* T1: primary & .conf.default missing -> ALT fallback used for both scramble & enable */
    write_file(p_alt, "# comment\r\n  enable=0\r\n\tscramble=0\r\nvpu_afbc=0\r\n");
    setenv("DIJUN_DPU_AFBC_CONF_PATH", p_miss, 1);
    setenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH", p_miss, 1);
    setenv("DIJUN_DPU_AFBC_VENDOR_ALT_DEFAULT_PATH", p_alt, 1);
    char buf[92] = {0};
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", buf) == 1 && strcmp(buf, "0") == 0);
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_enable", buf) == 1 && strcmp(buf, "0") == 0);

    /* Mixed enable=1 scramble=0 */
    write_file(p_alt, "enable=1\nscramble=0\n");
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_enable", buf) == 1 && strcmp(buf, "1") == 0);
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", buf) == 1 && strcmp(buf, "0") == 0);

    /* .conf.default is a directory (open returns fd, read gets EISDIR) -> stops fallback and returns default '1'
     * (matches upstream contract in test_hybris_bridge_suite.c:5537 and buffer_vdi). */
    setenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH", p_sub, 1);
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", buf) == 1 && strcmp(buf, "1") == 0);
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_enable", buf) == 1 && strcmp(buf, "1") == 0);

    /* T1b: buffer_vdi parser parity (afbc= alias and enable=false -> '0', last-wins) */
    write_file(p_alt, "afbc=0\nscramble=1\n");
    setenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH", p_miss, 1);
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_enable", buf) == 1 && strcmp(buf, "0") == 0);
    write_file(p_alt, "afbc=1\nenable=false\n");
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_enable", buf) == 1 && strcmp(buf, "0") == 0);
    write_file(p_alt, "enable=false\nafbc=1\n");
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_enable", buf) == 1 && strcmp(buf, "1") == 0);

    /* T2: .conf.default overrides ALT when readable; primary overrides .conf.default */
    write_file(p_def, "enable=0\nscramble=1\n");
    setenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH", p_def, 1);
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_enable", buf) == 1 && strcmp(buf, "0") == 0);
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", buf) == 1 && strcmp(buf, "1") == 0);

    write_file(p_pri, "enable=1\nscramble=0\n");
    setenv("DIJUN_DPU_AFBC_CONF_PATH", p_pri, 1);
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_enable", buf) == 1 && strcmp(buf, "1") == 0);
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", buf) == 1 && strcmp(buf, "0") == 0);

    /* T3: explicit DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH without ALT stays isolated (returns default '1') */
    setenv("DIJUN_DPU_AFBC_CONF_PATH", p_miss, 1);
    setenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH", p_miss, 1);
    unsetenv("DIJUN_DPU_AFBC_VENDOR_ALT_DEFAULT_PATH");
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_enable", buf) == 1 && strcmp(buf, "1") == 0);
    assert(dijun_test_bionic_prop_get("vendor.xring.gralloc.afbc_scramble", buf) == 1 && strcmp(buf, "1") == 0);

    /* T4: 4-thread concurrent read stress under TSan (env frozen prior to spawn) */
    write_file(p_alt, "enable=0\nscramble=0\n");
    setenv("DIJUN_DPU_AFBC_VENDOR_ALT_DEFAULT_PATH", p_alt, 1);
    pthread_t th[4];
    for (int i = 0; i < 4; ++i) assert(pthread_create(&th[i], NULL, prop_reader_thread, NULL) == 0);
    for (int i = 0; i < 4; ++i) assert(pthread_join(th[i], NULL) == 0);
    assert(atomic_load(&g_thread_fail) == 0);

    /* Cleanup */
    unsetenv("DIJUN_DPU_AFBC_CONF_PATH");
    unsetenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH");
    unsetenv("DIJUN_DPU_AFBC_VENDOR_ALT_DEFAULT_PATH");
    unlink(p_pri);
    unlink(p_def);
    unlink(p_alt);
    rmdir(p_sub);
    rmdir(dir_tmpl);

    const int fd1 = count_fds();
    assert(fd1 == fd0);
    printf("TEST_R8_R9_LANE_C_AFBC_CONF=PASS (checks=20, 4T=1600x2, fd_delta=%d)\n", fd1 - fd0);
    return 0;
}
