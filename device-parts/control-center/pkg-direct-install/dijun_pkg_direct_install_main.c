/* SPDX-License-Identifier: Apache-2.0
 * dijun_pkg_direct_install_main.c - CLI Entry for One-Tap Smart Package Router
 */
#include "pkg_direct_core.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *pkg_path = NULL;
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

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: %s [--inspect-only] [--cert-dir <dir>] [--work-root <dir>] "
                   "[--opt1-pkg-ctl <bin>] [--isulad-sock <sock>] [--freezer-sock <sock>] "
                   "[--stage-dir <dir>] [--cont-stage-dir <dir>] [--container <name>] "
                   "[--installed-dir <dir>] --in <pkg>\n",
                   argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            pkg_path = argv[++i];
        } else if (strcmp(argv[i], "--cert-dir") == 0 && i + 1 < argc) {
            cert_dir = argv[++i];
        } else if (strcmp(argv[i], "--work-root") == 0 && i + 1 < argc) {
            work_root = argv[++i];
        } else if (strcmp(argv[i], "--opt1-pkg-ctl") == 0 && i + 1 < argc) {
            opt1_ctl = argv[++i];
        } else if (strcmp(argv[i], "--isulad-sock") == 0 && i + 1 < argc) {
            isulad_sock = argv[++i];
        } else if (strcmp(argv[i], "--freezer-sock") == 0 && i + 1 < argc) {
            freezer_sock = argv[++i];
        } else if (strcmp(argv[i], "--stage-dir") == 0 && i + 1 < argc) {
            stage_dir = argv[++i];
        } else if (strcmp(argv[i], "--cont-stage-dir") == 0 && i + 1 < argc) {
            cont_stage_dir = argv[++i];
        } else if (strcmp(argv[i], "--container") == 0 && i + 1 < argc) {
            container_name = argv[++i];
        } else if (strcmp(argv[i], "--installed-dir") == 0 && i + 1 < argc) {
            installed_dir = argv[++i];
        } else if (strcmp(argv[i], "--inspect-only") == 0) {
            inspect_only = 1;
        } else if (argv[i][0] != '-' && !pkg_path) {
            pkg_path = argv[i];
        }
    }

    if (!pkg_path) {
        fprintf(stderr, "Usage: %s [--inspect-only] [--cert-dir <dir>] [--work-root <dir>] --in <pkg>\n",
                argv[0]);
        return 2;
    }

    char err[512] = "";
    if (inspect_only) {
        pkg_direct_info_t info;
        if (pkg_direct_inspect(pkg_path, cert_dir, &info, err, sizeof(err)) != 0) {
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
    int irc = pkg_direct_install_file(&cfg, pkg_path, &res, err, sizeof(err));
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
