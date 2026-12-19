/* SPDX-License-Identifier: Apache-2.0
 * dijun_anco_opt1_pkg_ctl_main.c - CLI Entrypoint for Option 1 Native Android Container
 * APK Sideload, Uninstall & Query Helper (/vendor/bin/dijun_anco_opt1_pkg_ctl).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "anco_opt1_pkg_ctl.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void opt1_cancel_sig_handler(int sig) {
    (void)sig;
    anco_opt1_pkg_request_cancel();
}

static void print_usage(FILE *fp, const char *argv0) {
    fprintf(fp,
            "Usage: %s <install|uninstall|query> [options]\n"
            "  install   --pkg <pkg> (--apk-path <path> | --apk-stdin) [--record-json <path>]\n"
            "  uninstall --pkg <pkg>\n"
            "  query\n"
            "Common options:\n"
            "  --isulad-sock <path>     (default %s)\n"
            "  --freezer-sock <path>    (default %s)\n"
            "  --stage-dir <path>       (default %s)\n"
            "  --cont-stage-dir <path>  (default %s)\n"
            "  --installed-dir <path>   (default %s)\n"
            "  --container <name>       (default %s)\n"
            "  --timeout <sec>          (1..300)\n"
            "  -h, --help               Show this help\n",
            argv0 ? argv0 : "dijun_anco_opt1_pkg_ctl",
            ANCO_OPT1_DEFAULT_ISULAD_SOCK,
            ANCO_OPT1_DEFAULT_FREEZER_SOCK,
            ANCO_OPT1_DEFAULT_STAGE_HOST_DIR,
            ANCO_OPT1_DEFAULT_STAGE_CONT_DIR,
            ANCO_OPT1_DEFAULT_INSTALLED_DIR,
            ANCO_OPT1_DEFAULT_CONTAINER_NAME);
}

static void json_esc_cli(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0U) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t oi = 0U;
    for (size_t i = 0U; src[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)src[i];
        const char *esc = NULL;
        if (c == '"') esc = "\\\"";
        else if (c == '\\') esc = "\\\\";
        else if (c == '\n') esc = "\\n";
        else if (c == '\r') esc = "\\r";
        else if (c == '\t') esc = "\\t";
        if (esc) {
            if (oi + 2U >= cap) break;
            dst[oi++] = esc[0];
            dst[oi++] = esc[1];
        } else if (c >= 0x20U && c != 0x7FU) {
            if (oi + 1U >= cap) break;
            dst[oi++] = (char)c;
        }
    }
    dst[oi] = '\0';
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(stderr, argv[0]);
        return 2;
    }
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = opt1_cancel_sig_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0; /* Do NOT set SA_RESTART so blocking I/O aborts cleanly to cleanup_both */
        (void)sigaction(SIGTERM, &sa, NULL);
        (void)sigaction(SIGINT, &sa, NULL);
    }
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(stdout, argv[0]);
            return 0;
        }
    }

    const char *action = argv[1];
    anco_opt1_pkg_cfg_t cfg;
    anco_opt1_pkg_cfg_defaults(&cfg);

    const char *pkg = NULL;
    const char *apk_path = NULL;
    const char *record_json = NULL;
    int apk_stdin = 0;

    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--pkg") == 0 && i + 1 < argc) {
            pkg = argv[++i];
        } else if (strcmp(argv[i], "--apk-path") == 0 && i + 1 < argc) {
            apk_path = argv[++i];
        } else if (strcmp(argv[i], "--apk-stdin") == 0) {
            apk_stdin = 1;
        } else if (strcmp(argv[i], "--record-json") == 0 && i + 1 < argc) {
            record_json = argv[++i];
        } else if (strcmp(argv[i], "--isulad-sock") == 0 && i + 1 < argc) {
            cfg.isulad_sock = argv[++i];
        } else if (strcmp(argv[i], "--freezer-sock") == 0 && i + 1 < argc) {
            cfg.freezer_sock = argv[++i];
        } else if (strcmp(argv[i], "--stage-dir") == 0 && i + 1 < argc) {
            cfg.stage_host_dir = argv[++i];
        } else if (strcmp(argv[i], "--stage-token") == 0 && i + 1 < argc) {
            cfg.stage_token = argv[++i];
        } else if (strcmp(argv[i], "--cont-stage-dir") == 0 && i + 1 < argc) {
            cfg.stage_cont_dir = argv[++i];
        } else if (strcmp(argv[i], "--installed-dir") == 0 && i + 1 < argc) {
            cfg.installed_dir = argv[++i];
        } else if (strcmp(argv[i], "--container") == 0 && i + 1 < argc) {
            cfg.container_name = argv[++i];
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            char *ep = NULL;
            long tv = strtol(argv[++i], &ep, 10);
            if (!ep || *ep != '\0' || tv < 1 || tv > 300) {
                fprintf(stderr, "OPT1_PKG_ERR: invalid --timeout\n");
                return 2;
            }
            cfg.exec_timeout_sec = (uint32_t)tv;
        } else {
            fprintf(stderr, "OPT1_PKG_ERR: unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    char err[512] = "";
    if (strcmp(action, "install") == 0) {
        if (!pkg || (!apk_path && !apk_stdin) || (apk_path && apk_stdin)) {
            fprintf(stderr, "OPT1_PKG_ERR: install requires --pkg and exactly one of --apk-path or --apk-stdin\n");
            return 2;
        }
        anco_opt1_pkg_res_t res;
        int rc = anco_opt1_pkg_install(&cfg, pkg, apk_path, apk_stdin ? STDIN_FILENO : -1,
                                       record_json, &res, err, sizeof(err));
        if (rc != 0) {
            char eerr[768], ecerr[256];
            json_esc_cli(err[0] ? err : "install failed", eerr, sizeof(eerr));
            json_esc_cli(res.cleanup_error, ecerr, sizeof(ecerr));
            int not_run = (rc == -ENODEV) ? 1 : 0;
            const char *ecode = not_run ? "CONTAINER_NOT_RUNNING"
                                        : (rc == -ENOSPC ? "INSUFFICIENT_SPACE"
                                                         : (rc == -ECANCELED ? "INSTALL_CANCELLED" : "INSTALL_FAILED"));
            fprintf(stderr,
                    "{\"ok\":false,\"action\":\"install\",\"code\":%d,"
                    "\"errorCode\":\"%s\",\"containerNotRunning\":%s,"
                    "\"containerRunning\":%s,\"freezerThawed\":%s,\"freezerLeaseAcquired\":%s,"
                    "\"pmsInstalled\":false,\"stagingCleaned\":%s,\"cleanupError\":\"%s\","
                    "\"hasWarnings\":%s,\"error\":\"%s\"}\n",
                    rc,
                    ecode,
                    not_run ? "true" : "false",
                    res.container_running ? "true" : "false",
                    res.freezer_thawed ? "true" : "false",
                    res.freezer_lease_acquired ? "true" : "false",
                    res.staging_cleaned ? "true" : "false",
                    ecerr,
                    (res.has_warnings || !res.staging_cleaned || res.cleanup_error[0]) ? "true" : "false",
                    eerr);
            return not_run ? ANCO_OPT1_EXIT_CONTAINER_STOPPED : 1;
        }
        char epkg[256], ecid[160], erec[512], ebms[64], ererr[256], ecerr[256];
        json_esc_cli(res.package_name, epkg, sizeof(epkg));
        json_esc_cli(res.container_id, ecid, sizeof(ecid));
        json_esc_cli(res.installed_record_path, erec, sizeof(erec));
        json_esc_cli(res.bms_sync_state[0] ? res.bms_sync_state : "pending_bms_sync", ebms, sizeof(ebms));
        json_esc_cli(res.record_write_error, ererr, sizeof(ererr));
        json_esc_cli(res.cleanup_error, ecerr, sizeof(ecerr));
        printf("{\"ok\":true,\"action\":\"install\",\"code\":0,\"via\":\"option1_isulad_pms\","
               "\"package\":\"%s\",\"container\":\"%s\",\"containerRunning\":%s,"
               "\"bytes\":%llu,\"freezerThawed\":%s,\"freezerLeaseAcquired\":%s,"
               "\"pmsInstalled\":%s,\"bmsSyncState\":\"%s\","
               "\"installedRecordWritten\":%s,\"record\":\"%s\",\"recordWriteError\":\"%s\","
               "\"stagingCleaned\":%s,\"cleanupError\":\"%s\",\"hasWarnings\":%s}\n",
               epkg, ecid, res.container_running ? "true" : "false",
               (unsigned long long)res.apk_bytes_staged,
               res.freezer_thawed ? "true" : "false",
               res.freezer_lease_acquired ? "true" : "false",
               res.pms_installed ? "true" : "false",
               ebms,
               res.installed_record_written ? "true" : "false",
               erec, ererr,
               res.staging_cleaned ? "true" : "false",
               ecerr,
               res.has_warnings ? "true" : "false");
        return 0;
    }

    if (strcmp(action, "uninstall") == 0) {
        if (!pkg) {
            fprintf(stderr, "OPT1_PKG_ERR: uninstall requires --pkg\n");
            return 2;
        }
        anco_opt1_pkg_res_t res;
        int rc = anco_opt1_pkg_uninstall(&cfg, pkg, &res, err, sizeof(err));
        if (rc != 0) {
            char eerr[768], ecerr[256];
            json_esc_cli(err[0] ? err : "uninstall failed", eerr, sizeof(eerr));
            json_esc_cli(res.cleanup_error, ecerr, sizeof(ecerr));
            int not_run = (rc == -ENODEV) ? 1 : 0;
            fprintf(stderr,
                    "{\"ok\":false,\"action\":\"uninstall\",\"code\":%d,"
                    "\"errorCode\":\"%s\",\"containerNotRunning\":%s,"
                    "\"stagingCleaned\":%s,\"cleanupError\":\"%s\",\"hasWarnings\":%s,\"error\":\"%s\"}\n",
                    rc,
                    not_run ? "CONTAINER_NOT_RUNNING" : "UNINSTALL_FAILED",
                    not_run ? "true" : "false",
                    res.staging_cleaned ? "true" : "false",
                    ecerr,
                    (res.has_warnings || !res.staging_cleaned || res.cleanup_error[0]) ? "true" : "false",
                    eerr);
            return not_run ? ANCO_OPT1_EXIT_CONTAINER_STOPPED : 1;
        }
        char epkg[256], ecid[160], ebms[64], ecerr[256];
        json_esc_cli(res.package_name, epkg, sizeof(epkg));
        json_esc_cli(res.container_id, ecid, sizeof(ecid));
        json_esc_cli(res.bms_sync_state[0] ? res.bms_sync_state : "pending_bms_sync", ebms, sizeof(ebms));
        json_esc_cli(res.cleanup_error, ecerr, sizeof(ecerr));
        printf("{\"ok\":true,\"action\":\"uninstall\",\"code\":0,\"via\":\"option1_isulad_pms\","
               "\"package\":\"%s\",\"container\":\"%s\",\"containerRunning\":%s,"
               "\"freezerThawed\":%s,\"bmsSyncState\":\"%s\","
               "\"stagingCleaned\":%s,\"cleanupError\":\"%s\",\"hasWarnings\":%s}\n",
               epkg, ecid, res.container_running ? "true" : "false",
               res.freezer_thawed ? "true" : "false",
               ebms,
               res.staging_cleaned ? "true" : "false",
               ecerr,
               res.has_warnings ? "true" : "false");
        return 0;
    }

    if (strcmp(action, "query") == 0) {
        char *jbuf = (char *)calloc(1U, 24576U);
        if (!jbuf) return 1;
        int rc = anco_opt1_pkg_query_json(&cfg, jbuf, 24576U, err, sizeof(err));
        if (rc != 0) {
            free(jbuf);
            char eerr[768];
            json_esc_cli(err[0] ? err : "query failed", eerr, sizeof(eerr));
            fprintf(stderr, "{\"ok\":false,\"action\":\"list_apks\",\"code\":%d,\"error\":\"%s\"}\n", rc, eerr);
            return 1;
        }
        printf("%s\n", jbuf);
        free(jbuf);
        return 0;
    }

    fprintf(stderr, "OPT1_PKG_ERR: unsupported action: %s\n", action);
    return 2;
}
