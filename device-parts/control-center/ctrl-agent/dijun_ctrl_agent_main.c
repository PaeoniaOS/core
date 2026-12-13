/* SPDX-License-Identifier: Apache-2.0
 * dijun_ctrl_agent_main.c - Entry point for on-demand oneshot ARM64 OHOS
 * privileged hardware control and package direct-install dispatcher.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_ctrl_agent.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static dijun_ctrl_server_t *g_ctrl_srv = NULL;

__attribute__((used))
static const char kCtrlAgentBuildAnchor[] = "mod11-w6-dijun-ctrl-agent-v1-20261206";

static void on_ctrl_term_signal(int sig) {
    (void)sig;
    dijun_ctrl_server_t *srv = __atomic_load_n(&g_ctrl_srv, __ATOMIC_ACQUIRE);
    if (srv) {
        dijun_ctrl_server_stop(srv);
    }
}

static void print_ctrl_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  --socket-env <NAME>    Adopt init-created socket fd (default %s)\n"
            "  --socket <PATH>        Bind standalone AF_UNIX socket\n"
            "  --idle-timeout <SEC>   Auto-exit after idle seconds (default %u, max 30)\n"
            "  --vendor-dir <DIR>     Hardware config directory (default /data/vendor/dijun)\n"
            "  --default-dir <DIR>    Read-only default config dir (default /vendor/etc/dijun)\n"
            "  --misc-path <PATH>     Misc block device for DJBC (default /dev/block/by-name/misc)\n"
            "  --installer-bin <PATH> Package direct installer binary\n"
            "  --version              Print version and exit\n",
            prog, DIJUN_CTRL_SOCKET_ENV, (unsigned)DIJUN_CTRL_DEFAULT_IDLE_SEC);
}

int main(int argc, char **argv) {
    umask(0022);
    signal(SIGPIPE, SIG_IGN);

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);

    const char *sock_env = DIJUN_CTRL_SOCKET_ENV;
    const char *sock_path = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_ctrl_agent 1.0.0 (%s)\n", kCtrlAgentBuildAnchor);
            return 0;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_ctrl_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--socket-env") == 0 && i + 1 < argc) {
            sock_env = argv[++i];
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--idle-timeout") == 0 && i + 1 < argc) {
            unsigned long sec = strtoul(argv[++i], NULL, 10);
            if (sec < 1UL) sec = 1UL;
            if (sec > 30UL) sec = 30UL;
            cfg.idle_timeout_ms = (uint32_t)(sec * 1000UL);
        } else if (strcmp(argv[i], "--vendor-dir") == 0 && i + 1 < argc) {
            snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--default-dir") == 0 && i + 1 < argc) {
            snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--misc-path") == 0 && i + 1 < argc) {
            snprintf(cfg.misc_path, sizeof(cfg.misc_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--installer-bin") == 0 && i + 1 < argc) {
            snprintf(cfg.pkg_installer_bin, sizeof(cfg.pkg_installer_bin), "%s", argv[++i]);
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            print_ctrl_usage(argv[0]);
            return 2;
        }
    }

    int lfd = -1;
    int bound_standalone = 0;
    if (sock_path && sock_path[0]) {
        lfd = dijun_ctrl_bind_unix_socket(sock_path, 0666);
        bound_standalone = 1;
    } else {
        lfd = dijun_ctrl_adopt_env_socket(sock_env);
        if (lfd < 0) {
            sock_path = DIJUN_CTRL_SOCKET_PATH;
            lfd = dijun_ctrl_bind_unix_socket(sock_path, 0666);
            bound_standalone = 1;
        }
    }

    if (lfd < 0) {
        fprintf(stderr, "dijun_ctrl_agent: socket setup failed (rc=%d)\n", lfd);
        return 1;
    }

    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    if (!srv) {
        close(lfd);
        if (bound_standalone && sock_path) (void)unlink(sock_path);
        return 1;
    }

    __atomic_store_n(&g_ctrl_srv, srv, __ATOMIC_RELEASE);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_ctrl_term_signal;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    int rc = dijun_ctrl_server_run(srv);

    __atomic_store_n(&g_ctrl_srv, (dijun_ctrl_server_t *)NULL, __ATOMIC_RELEASE);
    dijun_ctrl_server_destroy(srv);
    if (bound_standalone && sock_path) (void)unlink(sock_path);
    return (rc == 0) ? 0 : 1;
}
