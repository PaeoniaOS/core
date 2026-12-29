/* SPDX-License-Identifier: Apache-2.0
 * dijun_pkg_direct_install_main.c - CLI Entry for One-Tap Smart Package Router
 * (also invoked via multi-device alias paeonia_pkg_direct_install)
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "pkg_direct_core.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void fprint_json_str(FILE *fp, const char *src) {
    fputc('"', fp);
    for (size_t i = 0U; src && src[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            fputc('\\', fp);
            fputc((int)c, fp);
        } else if (c == '\n') {
            fputs("\\n", fp);
        } else if (c == '\r') {
            fputs("\\r", fp);
        } else if (c == '\t') {
            fputs("\\t", fp);
        } else if (c < 0x20U) {
            fprintf(fp, "\\u%04x", (unsigned)c);
        } else {
            fputc((int)c, fp);
        }
    }
    fputc('"', fp);
}

static int parse_passed_fd(const char *s, int *out_fd) {
    if (!s || !s[0] || !out_fd) return -1;
    unsigned long v = 0UL;
    for (size_t i = 0U; s[i] != '\0'; ++i) {
        if (s[i] < '0' || s[i] > '9') return -1;
        v = v * 10UL + (unsigned long)(s[i] - '0');
        if (v > 1048576UL) return -1;
    }
    if (v < 3UL) return -1;
    *out_fd = (int)v;
    return 0;
}

static int path_is_nonlink_dir(const char *path) {
    if (!path || !path[0]) return 0;
    char norm[PATH_MAX];
    size_t len = strlen(path);
    if (len >= sizeof(norm)) return 0;
    memcpy(norm, path, len + 1U);
    while (len > 1U && norm[len - 1U] == '/') {
        norm[--len] = '\0';
    }
    struct stat st;
    if (lstat(norm, &st) != 0) return 0;
    return (!S_ISLNK(st.st_mode) && S_ISDIR(st.st_mode)) ? 1 : 0;
}

static void print_usage(const char *prog) {
    printf("Usage: %s [--probe-caps] [--inspect-only] [--cert-dir <dir>] [--work-root <dir>] "
           "[--opt1-pkg-ctl <bin>] [--isulad-sock <sock>] [--freezer-sock <sock>] "
           "[--stage-dir <dir>] [--cont-stage-dir <dir>] [--container <name>] "
           "[--installed-dir <dir>] (--in <pkg> | --in-dir <dir> | --in-fd <fd> | --in-dir-fd <fd>)\n",
           prog);
}

int main(int argc, char **argv) {
    const char *pkg_path = NULL;
    const char *dir_path = NULL;
    int in_fd = -1;
    int in_dir_fd = -1;
    const char *cert_dir = "/data/service/el1/public/dijun_hap_installd/certs";
    const char *work_root = "/data/service/el1/public/dijun_pkg_stage";
    const char *opt1_ctl = NULL;
    const char *isulad_sock = NULL;
    const char *freezer_sock = NULL;
    const char *stage_dir = NULL;
    const char *cont_stage_dir = NULL;
    const char *container_name = NULL;
    const char *installed_dir = NULL;
    int inspect_only = 0;
    int probe_caps = 0;
    int mode_cnt = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--probe-caps") == 0) {
            probe_caps = 1;
        } else if (strcmp(argv[i], "--in") == 0) {
            if (i + 1 >= argc) { print_usage(argv[0]); return 2; }
            pkg_path = argv[++i];
            mode_cnt++;
        } else if (strcmp(argv[i], "--in-dir") == 0) {
            if (i + 1 >= argc) { print_usage(argv[0]); return 2; }
            dir_path = argv[++i];
            mode_cnt++;
        } else if (strcmp(argv[i], "--in-fd") == 0) {
            if (i + 1 >= argc || parse_passed_fd(argv[++i], &in_fd) != 0) {
                fprintf(stderr, "Usage error: invalid --in-fd descriptor\n");
                return 2;
            }
            mode_cnt++;
        } else if (strcmp(argv[i], "--in-dir-fd") == 0) {
            if (i + 1 >= argc || parse_passed_fd(argv[++i], &in_dir_fd) != 0) {
                fprintf(stderr, "Usage error: invalid --in-dir-fd descriptor\n");
                return 2;
            }
            mode_cnt++;
        } else if (strcmp(argv[i], "--cert-dir") == 0) {
            if (i + 1 >= argc) { print_usage(argv[0]); return 2; }
            cert_dir = argv[++i];
        } else if (strcmp(argv[i], "--work-root") == 0) {
            if (i + 1 >= argc) { print_usage(argv[0]); return 2; }
            work_root = argv[++i];
        } else if (strcmp(argv[i], "--opt1-pkg-ctl") == 0) {
            if (i + 1 >= argc) { print_usage(argv[0]); return 2; }
            opt1_ctl = argv[++i];
        } else if (strcmp(argv[i], "--isulad-sock") == 0) {
            if (i + 1 >= argc) { print_usage(argv[0]); return 2; }
            isulad_sock = argv[++i];
        } else if (strcmp(argv[i], "--freezer-sock") == 0) {
            if (i + 1 >= argc) { print_usage(argv[0]); return 2; }
            freezer_sock = argv[++i];
        } else if (strcmp(argv[i], "--stage-dir") == 0) {
            if (i + 1 >= argc) { print_usage(argv[0]); return 2; }
            stage_dir = argv[++i];
        } else if (strcmp(argv[i], "--cont-stage-dir") == 0) {
            if (i + 1 >= argc) { print_usage(argv[0]); return 2; }
            cont_stage_dir = argv[++i];
        } else if (strcmp(argv[i], "--container") == 0) {
            if (i + 1 >= argc) { print_usage(argv[0]); return 2; }
            container_name = argv[++i];
        } else if (strcmp(argv[i], "--installed-dir") == 0) {
            if (i + 1 >= argc) { print_usage(argv[0]); return 2; }
            installed_dir = argv[++i];
        } else if (strcmp(argv[i], "--inspect-only") == 0) {
            inspect_only = 1;
        } else if (argv[i][0] != '-' && mode_cnt == 0) {
            pkg_path = argv[i];
            mode_cnt++;
        }
    }

    if (probe_caps) {
        pkg_direct_caps_t caps;
        if (pkg_direct_probe_caps(cert_dir, &caps) != 0) {
            fprintf(stderr, "PROBE_ERR: failed probing runtime capabilities\n");
            return 1;
        }
        fputs("{\"engine\":", stdout);
        fprint_json_str(stdout, caps.engine);
        fputs(",\"compat_binary\":", stdout);
        fprint_json_str(stdout, caps.compat_binary);
        fputs(",\"device_profile\":", stdout);
        fprint_json_str(stdout, caps.device_profile);
        fprintf(stdout, ",\"max_native_libs\":%u,\"max_archive_bytes\":%llu,"
                        "\"supports_in_dir\":%s,\"supports_on_device_resign\":%s,"
                        "\"cert_dir\":",
                caps.max_native_libs, (unsigned long long)caps.max_archive_bytes,
                caps.supports_in_dir ? "true" : "false",
                caps.supports_on_device_resign ? "true" : "false");
        fprint_json_str(stdout, caps.cert_dir);
        fprintf(stdout, ",\"local_certs_ready\":%s,\"missing_cert_count\":%u}\n",
                caps.local_certs_ready ? "true" : "false",
                caps.missing_cert_count);
        if (fflush(stdout) != 0 || ferror(stdout)) {
            fprintf(stderr, "PROBE_ERR: failed writing capability JSON\n");
            return 1;
        }
        return 0;
    }

    if (mode_cnt > 1) {
        fprintf(stderr, "Usage error: --in, --in-dir, --in-fd, and --in-dir-fd are mutually exclusive\n");
        return 2;
    }

    if (mode_cnt == 0) {
        fprintf(stderr, "Usage: %s [--probe-caps] [--inspect-only] [--cert-dir <dir>] [--work-root <dir>] (--in <pkg> | --in-dir <dir> | --in-fd <fd> | --in-dir-fd <fd>)\n",
                argv[0]);
        return 2;
    }

    /* Auto-route --in <real_dir> through fail-closed pkg_direct_install_dir (never follow symlinks) */
    int use_dir_mode = (dir_path != NULL || in_dir_fd >= 0) ? 1 : path_is_nonlink_dir(pkg_path);
    const char *eff_dir = dir_path ? dir_path : pkg_path;

    char err[512] = "";
    if (inspect_only) {
        if (use_dir_mode) {
            fprintf(stderr, "INSPECT_ERR: --inspect-only does not support directory inputs\n");
            return 2;
        }
        pkg_direct_info_t info;
        int irc = (in_fd >= 0)
                      ? pkg_direct_inspect_fd(in_fd, "fd", cert_dir, &info, err, sizeof(err))
                      : pkg_direct_inspect(pkg_path, cert_dir, &info, err, sizeof(err));
        if (in_fd >= 0) (void)close(in_fd);
        if (irc != 0) {
            fprintf(stderr, "INSPECT_ERR: %s\n", err);
            return 1;
        }
        printf("INSPECT_OK kind=%d id=%s type=%s entries=%u so=%u unaligned=%u child_hap=%u child_hsp=%u btype=%s enc=%u\n",
               (int)info.kind, info.bundle_or_pkg, info.module_type, info.entry_count,
               info.so_count, info.unaligned_or_compressed_so_count,
               info.child_hap_count, info.child_hsp_count,
               info.bundle_type[0] ? info.bundle_type : "app",
               (unsigned)info.has_code_protect_enc);
        return 0;
    }

    pkg_direct_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cert_dir = cert_dir;
    cfg.work_root = work_root;
    cfg.opt1_pkg_ctl_bin = opt1_ctl;
    cfg.isulad_sock_path = isulad_sock;
    cfg.anco_freezer_sock = freezer_sock;
    cfg.anco_stage_host_dir = stage_dir;
    cfg.anco_stage_cont_dir = cont_stage_dir;
    cfg.anco_container_name = container_name;
    cfg.installed_reg_dir = installed_dir;

    pkg_direct_result_t res;
    int irc;
    if (in_dir_fd >= 0) {
        irc = pkg_direct_install_dir_fd(&cfg, in_dir_fd, "fd", &res, err, sizeof(err));
        (void)close(in_dir_fd);
    } else if (in_fd >= 0) {
        irc = pkg_direct_install_fd(&cfg, in_fd, "fd", &res, err, sizeof(err));
        (void)close(in_fd);
    } else if (use_dir_mode) {
        irc = pkg_direct_install_dir(&cfg, eff_dir, &res, err, sizeof(err));
    } else {
        irc = pkg_direct_install_file(&cfg, pkg_path, &res, err, sizeof(err));
    }
    if (irc != 0) {
        if (irc == PKG_DIRECT_ERR_CONTAINER_NOT_RUNNING) {
            fprintf(stderr, "INSTALL_ERR code=CONTAINER_NOT_RUNNING cleaned=%u warnings=%u%s%s: %s\n",
                    (unsigned)res.staging_cleaned, (unsigned)res.has_warnings,
                    res.warning_detail[0] ? " warn=" : "",
                    res.warning_detail[0] ? res.warning_detail : "",
                    err);
            return PKG_DIRECT_EXIT_CONTAINER_STOPPED;
        }
        fprintf(stderr, "INSTALL_ERR cleaned=%u warnings=%u%s%s: %s\n",
                (unsigned)res.staging_cleaned, (unsigned)res.has_warnings,
                res.warning_detail[0] ? " warn=" : "",
                res.warning_detail[0] ? res.warning_detail : "",
                err);
        return 1;
    }
    const char *bms_st = res.bms_sync_state[0] ? res.bms_sync_state : "pending_bms_sync";
    printf("INSTALL_OK kind=%d id=%s realigned=%u signed=%u bm=%u pm=%u pms=%u unfrozen=%u "
           "freezer_lease=%u container_running=%u rec_written=%u cleaned=%u bms_sync=%s sa66816=%u "
           "lease=%u/%u warnings=%u sig=v%u passthrough=%u%s%s\n",
           (int)res.kind, res.bundle_or_pkg, res.realigned_entries,
           res.signed_modules, res.bm_invocations, res.pm_invocations,
           (unsigned)res.pms_installed, (unsigned)res.anco_unfrozen,
           (unsigned)res.lease_acquired,
           (unsigned)res.container_running, (unsigned)res.installed_record_written,
           (unsigned)res.staging_cleaned, bms_st, (unsigned)res.sa66816_synced,
           (unsigned)res.lease_acquired, (unsigned)res.lease_released,
           (unsigned)res.has_warnings, res.apk_sig_scheme, res.passthrough_modules,
           res.warning_detail[0] ? " warn=" : "",
           res.warning_detail[0] ? res.warning_detail : "");
    return 0;
}
