/* SPDX-License-Identifier: Apache-2.0
 * dijun_anco_lease_ctl_main.c - Zero-Daemon CLI for Multi-Tenant OS4 Android 17 Container Leases.
 *
 * Commands:
 *   acquire --owner <hald8_color_cam|app_session|apk_install|...> [--holder-pid <pid>]
 *   release --owner <hald8_color_cam|app_session|apk_install|...> [--force]
 *   status | gc
 *   run --owner <name> -- <cmd...>   (holds kernel flock for child lifetime; auto-reclaims on SIGKILL)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_anco_lease_ctl.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void usage(void) {
    fprintf(stderr,
            "Usage: dijun_anco_lease_ctl <acquire|release|status|gc|run> [options]\n"
            "  --owner <name>         Tenant owner (e.g. hald8_color_cam, app_session, apk_install)\n"
            "  --holder-pid <pid>     Holder PID for PID-mode lease (default: ppid)\n"
            "  --lease-dir <dir>      Lease directory (default: /data/vendor/dijun/anco_leases)\n"
            "  --img <path>           Container EROFS image (default: /data/dijun-ext/anco_os4_gms_rootfs.erofs)\n"
            "  --mnt <dir>            Container mount target (default: /data/virt_service/anco_os4_ro)\n"
            "  --mounter <bin>        Mounter binary (default: /vendor/bin/dijun_vfs_share_mounter)\n"
            "  --timeout-ms <ms>      Master flock timeout in ms (default: 5000)\n"
            "  --force                Force release owner refcount to 0\n"
            "  --no-gc                Read-only status without reclaiming dead leases\n"
            "  --skip-mount           Skip mounter exec (metadata/unit testing)\n"
            "  --dry-run              Dry-run without invoking mounter\n");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        usage();
        return 2;
    }
    const char *cmd = argv[1];
    if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0) {
        usage();
        return 0;
    }

    anco_lease_cfg_t cfg;
    anco_lease_cfg_init_defaults(&cfg);

    const char *owner = NULL;
    pid_t holder_pid = getppid();
    bool force_zero = false;
    bool no_gc = false;
    char *const *run_argv = NULL;

    const char *env_dry = getenv("FORCE_DRY_RUN");
    if (env_dry && strcmp(env_dry, "1") == 0) cfg.dry_run = true;

    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--") == 0 && i + 1 < argc) {
            run_argv = &argv[i + 1];
            break;
        } else if (strcmp(argv[i], "--owner") == 0 && i + 1 < argc) {
            owner = argv[++i];
        } else if (strcmp(argv[i], "--holder-pid") == 0 && i + 1 < argc) {
            long p = strtol(argv[++i], NULL, 10);
            if (p <= 0) {
                fprintf(stderr, "invalid --holder-pid\n");
                return 2;
            }
            holder_pid = (pid_t)p;
        } else if (strcmp(argv[i], "--lease-dir") == 0 && i + 1 < argc) {
            snprintf(cfg.lease_dir, sizeof(cfg.lease_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--img") == 0 && i + 1 < argc) {
            snprintf(cfg.img_path, sizeof(cfg.img_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--mnt") == 0 && i + 1 < argc) {
            snprintf(cfg.mnt_dir, sizeof(cfg.mnt_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--mounter") == 0 && i + 1 < argc) {
            snprintf(cfg.mounter_bin, sizeof(cfg.mounter_bin), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            long t = strtol(argv[++i], NULL, 10);
            if (t < 10 || t > 60000) return 2;
            cfg.lock_timeout_ms = (uint32_t)t;
        } else if (strcmp(argv[i], "--force") == 0) {
            force_zero = true;
        } else if (strcmp(argv[i], "--no-gc") == 0) {
            no_gc = true;
        } else if (strcmp(argv[i], "--skip-mount") == 0) {
            cfg.skip_mount_ops = true;
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            cfg.dry_run = true;
        } else {
            fprintf(stderr, "unknown option: %s\n", argv[i]);
            return 2;
        }
    }

    anco_lease_status_t st;
    memset(&st, 0, sizeof(st));
    char json[2048];
    int rc = ANCO_LEASE_ERR_ARG;

    if (strcmp(cmd, "acquire") == 0) {
        if (!owner || !anco_lease_is_valid_owner(owner)) {
            fprintf(stderr, "invalid or missing --owner\n");
            return 2;
        }
        rc = anco_lease_acquire(&cfg, owner, holder_pid, ANCO_LEASE_MODE_PID, NULL, &st);
        (void)anco_lease_format_status_json(&st, "acquire", owner, rc, json, sizeof(json));
        fputs(json, stdout);
        return (rc == ANCO_LEASE_OK) ? 0 : 1;
    }

    if (strcmp(cmd, "release") == 0) {
        if (!owner || !anco_lease_is_valid_owner(owner)) {
            fprintf(stderr, "invalid or missing --owner\n");
            return 2;
        }
        rc = anco_lease_release(&cfg, owner, holder_pid, force_zero, -1, &st);
        (void)anco_lease_format_status_json(&st, "release", owner, rc, json, sizeof(json));
        fputs(json, stdout);
        return (rc == ANCO_LEASE_OK) ? 0 : 1;
    }

    if (strcmp(cmd, "status") == 0 || strcmp(cmd, "gc") == 0) {
        bool do_gc = (strcmp(cmd, "gc") == 0) ? true : !no_gc;
        rc = anco_lease_query_status(&cfg, do_gc, &st);
        (void)anco_lease_format_status_json(&st, cmd, "", rc, json, sizeof(json));
        fputs(json, stdout);
        return (rc == ANCO_LEASE_OK) ? 0 : 1;
    }

    if (strcmp(cmd, "run") == 0) {
        if (!owner || !anco_lease_is_valid_owner(owner) || !run_argv || !run_argv[0]) {
            fprintf(stderr, "usage: dijun_anco_lease_ctl run --owner <name> -- <cmd...>\n");
            return 2;
        }
        int child_rc = 0;
        rc = anco_lease_run_supervised(&cfg, owner, run_argv, &child_rc, &st);
        if (rc != ANCO_LEASE_OK) {
            (void)anco_lease_format_status_json(&st, "run", owner, rc, json, sizeof(json));
            fputs(json, stderr);
            return 1;
        }
        return child_rc;
    }

    usage();
    return 2;
}
