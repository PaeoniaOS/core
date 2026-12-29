/* SPDX-License-Identifier: Apache-2.0
 * test_wave_r3_sidecar_notrace_wiring.c - Wave R3 (P0-1) Host Regression Suite
 * verifying dijun_sidecar_init pivot_root notrace shim mounting and strict
 * /linkerconfig/ld.config.txt [vendor] <-> [system] namespace whitelist enforcement.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern const char *const *dijun_test_host_notrace_shim_vendor_cands(size_t *out_count);
extern const char *const *dijun_test_host_notrace_shim_system_cands(size_t *out_count);
extern const char *dijun_test_find_first_readable_notrace_so(const char *const *cands, size_t n);
extern const char *dijun_test_sidecar_ld_config_txt(void);
extern bool dijun_test_sidecar_ld_preload_matches_ns(bool is_vendor_ns, const char *ld_preload);
extern int dijun_test_sidecar_compose_notrace_preload(bool is_vendor_ns,
                                                      const char *base_preload,
                                                      const char *notrace_so,
                                                      char *out_buf,
                                                      size_t out_cap);
extern void dijun_test_sidecar_prepare_notrace_mounts(const char *core_root,
                                                      const char *shim_root,
                                                      const char *host_sys_so,
                                                      const char *host_vnd_so,
                                                      bool *out_bind_sys,
                                                      bool *out_bind_vnd,
                                                      bool *out_shim_sys,
                                                      bool *out_shim_vnd);

static void mkdirs(const char *path)
{
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    assert(n > 0 && (size_t)n < sizeof(tmp));
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_file(const char *path, const char *data)
{
    char dir[PATH_MAX];
    int dn = snprintf(dir, sizeof(dir), "%s", path);
    assert(dn > 0 && (size_t)dn < sizeof(dir));
    char *sl = strrchr(dir, '/');
    assert(sl != NULL);
    *sl = '\0';
    mkdirs(dir);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    size_t len = strlen(data);
    if (len > 0u) {
        assert(write(fd, data, len) == (ssize_t)len);
    }
    close(fd);
}

static void clean_tree(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        int n = snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) continue;
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            clean_tree(child);
        } else {
            unlink(child);
        }
    }
    closedir(d);
    rmdir(dir_path);
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

int main(void)
{
    int fd_base = count_open_fds();

    /* T1: Verify /linkerconfig/ld.config.txt [vendor] & [system] search/permitted contracts */
    const char *ld_cfg = dijun_test_sidecar_ld_config_txt();
    assert(ld_cfg != NULL);
    const char *vnd_sec = strstr(ld_cfg, "[vendor]");
    const char *sys_sec = strstr(ld_cfg, "[system]");
    assert(vnd_sec != NULL && sys_sec != NULL && vnd_sec < sys_sec);
    /* [vendor] default namespace permits /vendor and /vendor/lib64, NOT /system/lib64 */
    assert(strstr(vnd_sec, "namespace.default.search.paths") != NULL);
    assert(strstr(vnd_sec, "/vendor/lib64") != NULL);
    assert(strstr(vnd_sec, "namespace.default.permitted.paths = /odm:/vendor:/system/vendor") != NULL);
    /* [system] default namespace permits /system and /system/lib64 */
    assert(strstr(sys_sec, "/system/lib64") != NULL);
    assert(strstr(sys_sec, "namespace.default.permitted.paths = /system:/system_ext:/apex:/data") != NULL);

    /* T2: Strict namespace guard rejects cross-namespace LD_PRELOAD */
    assert(dijun_test_sidecar_ld_preload_matches_ns(true, "/vendor/lib64/libdijun_sidecar_notrace_shim.so"));
    assert(!dijun_test_sidecar_ld_preload_matches_ns(true, "/system/lib64/libdijun_sidecar_notrace_shim.so"));
    assert(!dijun_test_sidecar_ld_preload_matches_ns(true, "/vendor/lib64/a.so:/system/lib64/b.so"));
    assert(dijun_test_sidecar_ld_preload_matches_ns(false, "/system/lib64/libsidecar_selinux_shim.so:/system/lib64/libdijun_sidecar_notrace_shim.so"));
    assert(!dijun_test_sidecar_ld_preload_matches_ns(false, "/vendor/lib64/libdijun_sidecar_notrace_shim.so"));

    char out[512];
    /* Vendor attempting to compose /system/lib64 shim MUST fail with -EPERM */
    assert(dijun_test_sidecar_compose_notrace_preload(
               true, NULL, "/system/lib64/libdijun_sidecar_notrace_shim.so", out, sizeof(out)) == -EPERM);
    /* System attempting to compose /vendor/lib64 shim MUST fail with -EPERM */
    assert(dijun_test_sidecar_compose_notrace_preload(
               false, "/system/lib64/libsidecar_selinux_shim.so",
               "/vendor/lib64/libdijun_sidecar_notrace_shim.so", out, sizeof(out)) == -EPERM);

    /* T3: pivot_root RO mount placeholder preparation (both /system and /vendor + Fail-Closed symlinks) */
    const char *env_tmp = getenv("DIJUN_TEST_TMPDIR");
    const char *base_tmp = (env_tmp && env_tmp[0]) ? env_tmp : ".build_tmp";
    mkdirs(base_tmp);
    char tpl[PATH_MAX];
    assert(snprintf(tpl, sizeof(tpl), "%s/wave_r3_sc_wire_XXXXXX", base_tmp) < (int)sizeof(tpl));
    char *root = mkdtemp(tpl);
    assert(root != NULL);

    char core_root[PATH_MAX], shim_root[PATH_MAX];
    char host_sys[PATH_MAX], host_vnd[PATH_MAX], sym_so[PATH_MAX], empty_so[PATH_MAX];
    assert(snprintf(core_root, sizeof(core_root), "%s/core", root) < (int)sizeof(core_root));
    assert(snprintf(shim_root, sizeof(shim_root), "%s/shim", root) < (int)sizeof(shim_root));
    assert(snprintf(host_sys, sizeof(host_sys), "%s/host/libdijun_sidecar_notrace_shim_sys.so", root) < (int)sizeof(host_sys));
    assert(snprintf(host_vnd, sizeof(host_vnd), "%s/host/libdijun_sidecar_notrace_shim.so", root) < (int)sizeof(host_vnd));
    assert(snprintf(sym_so, sizeof(sym_so), "%s/host/symlink.so", root) < (int)sizeof(sym_so));
    assert(snprintf(empty_so, sizeof(empty_so), "%s/host/empty.so", root) < (int)sizeof(empty_so));
    mkdirs(core_root);
    mkdirs(shim_root);
    write_file(host_sys, "ELF_API37_SYS");
    write_file(host_vnd, "ELF_API35_VND");
    write_file(empty_so, "");
    assert(symlink(host_vnd, sym_so) == 0);

    bool bind_sys = false, bind_vnd = false, shim_sys = false, shim_vnd = false;
    dijun_test_sidecar_prepare_notrace_mounts(core_root, shim_root, host_sys, host_vnd,
                                              &bind_sys, &bind_vnd, &shim_sys, &shim_vnd);
    assert(bind_sys && bind_vnd && shim_sys && shim_vnd);

    char ph_sys[PATH_MAX], ph_vnd[PATH_MAX];
    assert(snprintf(ph_sys, sizeof(ph_sys), "%s/system/lib64/libdijun_sidecar_notrace_shim.so", shim_root) < (int)sizeof(ph_sys));
    assert(snprintf(ph_vnd, sizeof(ph_vnd), "%s/vendor/lib64/libdijun_sidecar_notrace_shim.so", shim_root) < (int)sizeof(ph_vnd));
    struct stat st;
    assert(lstat(ph_sys, &st) == 0 && S_ISREG(st.st_mode));
    assert(lstat(ph_vnd, &st) == 0 && S_ISREG(st.st_mode));

    /* Fail-Closed: symlink or empty file rejected with 0 bind and 0 shim */
    dijun_test_sidecar_prepare_notrace_mounts(core_root, shim_root, sym_so, empty_so,
                                              &bind_sys, &bind_vnd, &shim_sys, &shim_vnd);
    assert(!bind_sys && !bind_vnd && !shim_sys && !shim_vnd);

    /* When shims already exist in core_root, bind=true while shim placeholder is skipped */
    assert(unlink(ph_sys) == 0 && unlink(ph_vnd) == 0);
    char core_sys[PATH_MAX], core_vnd[PATH_MAX];
    assert(snprintf(core_sys, sizeof(core_sys), "%s/system/lib64/libdijun_sidecar_notrace_shim.so", core_root) < (int)sizeof(core_sys));
    assert(snprintf(core_vnd, sizeof(core_vnd), "%s/vendor/lib64/libdijun_sidecar_notrace_shim.so", core_root) < (int)sizeof(core_vnd));
    write_file(core_sys, "CORE_SYS");
    write_file(core_vnd, "CORE_VND");
    dijun_test_sidecar_prepare_notrace_mounts(core_root, shim_root, host_sys, host_vnd,
                                              &bind_sys, &bind_vnd, &shim_sys, &shim_vnd);
    assert(bind_sys && bind_vnd && !shim_sys && !shim_vnd);
    assert(lstat(ph_sys, &st) != 0 && errno == ENOENT);
    assert(lstat(ph_vnd, &st) != 0 && errno == ENOENT);

    /* T4: Real temp file composition (system base+extra vs vendor extra-only) */
    assert(dijun_test_sidecar_compose_notrace_preload(
               false, "/system/lib64/libsidecar_selinux_shim.so", host_sys, out, sizeof(out)) == 0);
    assert(strstr(out, "/system/lib64/libsidecar_selinux_shim.so:") == out);
    assert(strstr(out, host_sys) != NULL);
    assert(dijun_test_sidecar_compose_notrace_preload(
               true, NULL, host_vnd, out, sizeof(out)) == 0);
    assert(strcmp(out, host_vnd) == 0);

    /* T5: Symmetric host discovery candidate ordering (/vendor/etc/sidecar/ first) */
    size_t vnd_cnt = 0, sys_cnt = 0;
    const char *const *vnd_cands = dijun_test_host_notrace_shim_vendor_cands(&vnd_cnt);
    const char *const *sys_cands = dijun_test_host_notrace_shim_system_cands(&sys_cnt);
    assert(vnd_cands != NULL && vnd_cnt == 2u);
    assert(strcmp(vnd_cands[0], "/vendor/etc/sidecar/libdijun_sidecar_notrace_shim.so") == 0);
    assert(strcmp(vnd_cands[1], "/vendor/lib64/libdijun_sidecar_notrace_shim.so") == 0);
    assert(sys_cands != NULL && sys_cnt == 3u);
    assert(strcmp(sys_cands[0], "/vendor/etc/sidecar/libdijun_sidecar_notrace_shim_sys.so") == 0);
    assert(strcmp(sys_cands[1], "/vendor/lib64/sidecar/libdijun_sidecar_notrace_shim_sys.so") == 0);
    assert(strcmp(sys_cands[2], "/vendor/lib64/libdijun_sidecar_notrace_shim_sys.so") == 0);

    char pri_vnd[PATH_MAX], fb_vnd[PATH_MAX], sym_pri[PATH_MAX];
    assert(snprintf(pri_vnd, sizeof(pri_vnd), "%s/etc_sidecar/libdijun_sidecar_notrace_shim.so", root) < (int)sizeof(pri_vnd));
    assert(snprintf(fb_vnd, sizeof(fb_vnd), "%s/lib64/libdijun_sidecar_notrace_shim.so", root) < (int)sizeof(fb_vnd));
    assert(snprintf(sym_pri, sizeof(sym_pri), "%s/etc_sidecar/symlink_shim.so", root) < (int)sizeof(sym_pri));
    write_file(pri_vnd, "PRI_ETC_SIDECAR");
    write_file(fb_vnd, "FB_LIB64");
    assert(symlink(fb_vnd, sym_pri) == 0);

    const char *order_ok[] = { pri_vnd, fb_vnd };
    assert(dijun_test_find_first_readable_notrace_so(order_ok, 2u) == pri_vnd);
    const char *order_sym_first[] = { sym_pri, fb_vnd };
    assert(dijun_test_find_first_readable_notrace_so(order_sym_first, 2u) == fb_vnd);
    const char *order_empty_first[] = { empty_so, fb_vnd };
    assert(dijun_test_find_first_readable_notrace_so(order_empty_first, 2u) == fb_vnd);
    const char *order_none[] = { sym_pri, empty_so };
    assert(dijun_test_find_first_readable_notrace_so(order_none, 2u) == NULL);

    clean_tree(root);
    int fd_end = count_open_fds();
    assert(fd_end == fd_base);
    printf("PASS: test_wave_r3_sidecar_notrace_wiring (ld_config_ns=OK, pivot_root_mounts=OK, failclosed_symlink=OK, compose=OK, cand_order=OK, fd_delta=0)\n");
    return 0;
}
