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
    int inspect_only = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            pkg_path = argv[++i];
        } else if (strcmp(argv[i], "--cert-dir") == 0 && i + 1 < argc) {
            cert_dir = argv[++i];
        } else if (strcmp(argv[i], "--work-root") == 0 && i + 1 < argc) {
            work_root = argv[++i];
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

    char err[256] = "";
    if (inspect_only) {
        pkg_direct_info_t info;
        if (pkg_direct_inspect(pkg_path, cert_dir, &info, err, sizeof(err)) != 0) {
            fprintf(stderr, "INSPECT_ERR: %s\n", err);
            return 1;
        }
        printf("INSPECT_OK kind=%d id=%s type=%s entries=%u so=%u unaligned=%u child_hap=%u child_hsp=%u\n",
               (int)info.kind, info.bundle_or_pkg, info.module_type, info.entry_count,
               info.so_count, info.unaligned_or_compressed_so_count,
               info.child_hap_count, info.child_hsp_count);
        return 0;
    }

    pkg_direct_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cert_dir = cert_dir;
    cfg.work_root = work_root;

    pkg_direct_result_t res;
    if (pkg_direct_install_file(&cfg, pkg_path, &res, err, sizeof(err)) != 0) {
        fprintf(stderr, "INSTALL_ERR: %s\n", err);
        return 1;
    }
    printf("INSTALL_OK kind=%d id=%s realigned=%u signed=%u bm=%u pm=%u sa66816=%u lease=%u/%u sig=v%u\n",
           (int)res.kind, res.bundle_or_pkg, res.realigned_entries,
           res.signed_modules, res.bm_invocations, res.pm_invocations,
           (unsigned)res.sa66816_synced, (unsigned)res.lease_acquired,
           (unsigned)res.lease_released, res.apk_sig_scheme);
    return 0;
}
