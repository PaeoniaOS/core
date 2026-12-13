/* SPDX-License-Identifier: Apache-2.0
 * anco_early_setup.c - Container Android 17 Bootstrap Early-Init Helper
 * (/system/bin/bootstrap/anco_early_setup).
 *
 * Uses TMPDIR -> /data/local/tmp -> /tmp via w47_mkdtemp_safe() and removes its
 * temp directory before exit; mounts static APEXes read-only with clean permissions.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static int copy_file_bytes(const char *src, const char *dst, mode_t mode) {
    int sfd = open(src, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return -errno;
    int dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (dfd < 0) {
        int e = -errno;
        close(sfd);
        return e;
    }
    uint8_t buf[16384];
    for (;;) {
        ssize_t r = read(sfd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(sfd); close(dfd);
            return e;
        }
        if (r == 0) break;
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = write(dfd, buf + off, (size_t)r - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                int e = -errno;
                close(sfd); close(dfd);
                return e;
            }
            off += (size_t)w;
        }
    }
    close(sfd);
    close(dfd);
    (void)chmod(dst, mode);
    return ANCO_OK;
}

static int run_early_setup(const char *sysroot, bool force_symlink_only,
                           uint32_t *out_apex_dirs, uint32_t *out_apex_links,
                           bool *out_linker_ok, bool *out_apex_info_ok) {
    if (out_apex_dirs) *out_apex_dirs = 0;
    if (out_apex_links) *out_apex_links = 0;
    if (out_linker_ok) *out_linker_ok = false;
    if (out_apex_info_ok) *out_apex_info_ok = false;

    char apex_src_root[W45_PATH_MAX], apex_dst_root[W45_PATH_MAX];
    char lc_src[W45_PATH_MAX], lc_dst_root[W45_PATH_MAX];
    (void)w45_join_root(apex_src_root, sizeof(apex_src_root), sysroot, "/system/apex_static");
    (void)w45_join_root(apex_dst_root, sizeof(apex_dst_root), sysroot, "/apex");
    (void)w45_join_root(lc_src, sizeof(lc_src), sysroot, "/system/etc/linkerconfig/ld.config.txt");
    (void)w45_join_root(lc_dst_root, sizeof(lc_dst_root), sysroot, "/linkerconfig");

    (void)w45_mkdir_p(apex_dst_root, 0755);
    (void)w45_mkdir_p(lc_dst_root, 0755);

    char lc_main[W45_PATH_MAX], lc_bs_dir[W45_PATH_MAX], lc_bs_file[W45_PATH_MAX];
    snprintf(lc_main, sizeof(lc_main), "%s/ld.config.txt", lc_dst_root);
    snprintf(lc_bs_dir, sizeof(lc_bs_dir), "%s/bootstrap", lc_dst_root);
    snprintf(lc_bs_file, sizeof(lc_bs_file), "%s/bootstrap/ld.config.txt", lc_dst_root);
    (void)w45_mkdir_p(lc_bs_dir, 0755);
    if (copy_file_bytes(lc_src, lc_main, 0644) == ANCO_OK) {
        (void)copy_file_bytes(lc_src, lc_bs_file, 0644);
        if (out_linker_ok) *out_linker_ok = true;
    }

    char info_src[W45_PATH_MAX], info_dst[W45_PATH_MAX];
    snprintf(info_src, sizeof(info_src), "%s/apex-info-list.xml", apex_src_root);
    snprintf(info_dst, sizeof(info_dst), "%s/apex-info-list.xml", apex_dst_root);
    bool info_ok = (copy_file_bytes(info_src, info_dst, 0644) == ANCO_OK);
    if (out_apex_info_ok) *out_apex_info_ok = info_ok;

    DIR *dp = opendir(apex_src_root);
    if (!dp) return ANCO_ERR_NOENT;

    uint32_t n_dirs = 0, n_links = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        const char *nm = de->d_name;
        if (nm[0] == '.' || strcmp(nm, "apex-info-list.xml") == 0) continue;

        char sp[W45_PATH_MAX], tp[W45_PATH_MAX];
        int sn1 = snprintf(sp, sizeof(sp), "%s/%s", apex_src_root, nm);
        int sn2 = snprintf(tp, sizeof(tp), "%s/%s", apex_dst_root, nm);
        if (sn1 <= 0 || (size_t)sn1 >= sizeof(sp) || sn2 <= 0 || (size_t)sn2 >= sizeof(tp)) continue;

        struct stat lst;
        if (lstat(sp, &lst) != 0) continue;

        if (S_ISLNK(lst.st_mode)) {
            char lbuf[256];
            ssize_t rl = readlink(sp, lbuf, sizeof(lbuf) - 1u);
            if (rl > 0) {
                lbuf[rl] = '\0';
                (void)unlink(tp);
                if (symlink(lbuf, tp) == 0) n_links++;
            }
        } else if (S_ISDIR(lst.st_mode)) {
            bool mounted = false;
            if (!force_symlink_only && strcmp(sysroot, "/") == 0) {
                if (w45_mkdir_p(tp, 0755) == ANCO_OK &&
                    mount(sp, tp, NULL, MS_BIND | MS_REC, NULL) == 0) {
                    (void)mount(NULL, tp, NULL,
                                MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL);
                    mounted = true;
                } else {
                    (void)rmdir(tp);
                }
            }
            if (!mounted) {
                char abs_sp[W45_PATH_MAX];
                if (strcmp(sysroot, "/") == 0) w45_str_copy(abs_sp, sizeof(abs_sp), sp);
                else snprintf(abs_sp, sizeof(abs_sp), "/system/apex_static/%s", nm);
                (void)unlink(tp);
                if (symlink(abs_sp, tp) == 0) mounted = true;
            }
            if (mounted) {
                n_dirs++;
                if (strchr(nm, '@') == NULL) {
                    char mod_lc_dir[W45_PATH_MAX], mod_lc_lnk[W45_PATH_MAX];
                    snprintf(mod_lc_dir, sizeof(mod_lc_dir), "%s/%s", lc_dst_root, nm);
                    snprintf(mod_lc_lnk, sizeof(mod_lc_lnk), "%s/%s/ld.config.txt", lc_dst_root, nm);
                    if (w45_mkdir_p(mod_lc_dir, 0755) == ANCO_OK) {
                        (void)unlink(mod_lc_lnk);
                        (void)symlink("../ld.config.txt", mod_lc_lnk);
                    }
                }
            }
        }
    }
    closedir(dp);

    if (out_apex_dirs) *out_apex_dirs = n_dirs;
    if (out_apex_links) *out_apex_links = n_links;
    return (n_dirs > 0 && info_ok && (!out_linker_ok || *out_linker_ok)) ? ANCO_OK : ANCO_ERR_IO;
}

static int run_self_test(void) {
    char td[W45_PATH_MAX] = {0};
    if (w47_mkdtemp_safe("w47_stealth_early", td, sizeof(td)) != ANCO_OK) return 1;

    char mod_rt[W45_PATH_MAX], mod_art[W45_PATH_MAX], ver_lnk[W45_PATH_MAX];
    char lc_in[W45_PATH_MAX], info_in[W45_PATH_MAX];
    snprintf(mod_rt, sizeof(mod_rt), "%s/system/apex_static/com.android.runtime/lib64/bionic", td);
    snprintf(mod_art, sizeof(mod_art), "%s/system/apex_static/com.android.art/bin", td);
    snprintf(ver_lnk, sizeof(ver_lnk), "%s/system/apex_static/com.android.runtime@1", td);
    snprintf(lc_in, sizeof(lc_in), "%s/system/etc/linkerconfig/ld.config.txt", td);
    snprintf(info_in, sizeof(info_in), "%s/system/apex_static/apex-info-list.xml", td);

    (void)w45_mkdir_p(mod_rt, 0755);
    (void)w45_mkdir_p(mod_art, 0755);
    (void)symlink("com.android.runtime", ver_lnk);
    const char *sample_lc = "dir.system = /system/bin/\n[system]\nnamespace.default.isolated = false\n";
    const char *sample_info =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<apex-info-list>\n"
        "  <apex-info moduleName=\"com.android.runtime\" modulePath=\"/apex/com.android.runtime\" "
        "preinstalledModulePath=\"/system/apex/com.android.runtime.apex\" versionCode=\"1\" "
        "versionName=\"1\" isFactory=\"true\" isActive=\"true\"></apex-info>\n"
        "</apex-info-list>\n";
    (void)w45_write_file_atomic(lc_in, sample_lc, strlen(sample_lc), 0644);
    (void)w45_write_file_atomic(info_in, sample_info, strlen(sample_info), 0644);

    uint32_t nd = 0, nl = 0;
    bool lc_ok = false, info_ok = false;
    int rc = run_early_setup(td, true, &nd, &nl, &lc_ok, &info_ok);

    char out_lc[W45_PATH_MAX], out_rt_lc[W45_PATH_MAX], out_info[W45_PATH_MAX], info_rx[512] = {0};
    snprintf(out_lc, sizeof(out_lc), "%s/linkerconfig/ld.config.txt", td);
    snprintf(out_rt_lc, sizeof(out_rt_lc), "%s/linkerconfig/com.android.runtime/ld.config.txt", td);
    snprintf(out_info, sizeof(out_info), "%s/apex/apex-info-list.xml", td);
    struct stat st1, st2, st3;
    (void)w45_read_text_bounded(out_info, info_rx, sizeof(info_rx), NULL);
    bool ok = (rc == ANCO_OK && nd == 2u && nl == 1u && lc_ok && info_ok &&
               stat(out_lc, &st1) == 0 && lstat(out_rt_lc, &st2) == 0 &&
               stat(out_info, &st3) == 0 && (st3.st_mode & 0777u) == 0644u &&
               strstr(info_rx, "<apex-info-list>") != NULL);

    w47_remove_tree_bounded(td, 8);
    printf("{\"ok\":%s,\"self_test\":\"%s\",\"apex_dirs\":%u,\"apex_links\":%u,"
           "\"linkerconfig\":%s,\"apex_info_list_xml\":%s}\n",
           ok ? "true" : "false", ok ? "PASS" : "FAIL",
           nd, nl, lc_ok ? "true" : "false", info_ok ? "true" : "false");
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    const char *sysroot = "/";
    bool self_test = false;
    bool symlink_only = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) self_test = true;
        else if (strcmp(argv[i], "--symlink-only") == 0) symlink_only = true;
        else if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) sysroot = argv[++i];
    }

    if (self_test) return run_self_test();

    uint32_t nd = 0, nl = 0;
    bool lc_ok = false, info_ok = false;
    int rc = run_early_setup(sysroot, symlink_only, &nd, &nl, &lc_ok, &info_ok);
    return (rc == ANCO_OK) ? 0 : 1;
}
