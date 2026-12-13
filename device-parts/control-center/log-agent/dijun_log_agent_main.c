/* SPDX-License-Identifier: Apache-2.0
 * dijun_log_agent_main.c - Entry point for on-demand oneshot static ARM64
 * read-only log collector and mandatory local privacy sanitizer daemon.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_log_agent_server.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static dijun_agent_server_t *g_srv = NULL;

static void on_term_signal(int sig) {
    (void)sig;
    dijun_agent_server_t *srv = __atomic_load_n(&g_srv, __ATOMIC_ACQUIRE);
    if (srv) {
        dijun_agent_server_stop(srv);
    }
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  --socket-env <NAME>    Adopt init-created socket fd (default %s)\n"
            "  --socket <PATH>        Bind standalone AF_UNIX socket (mode 0660)\n"
            "  --idle-timeout <SEC>   Auto-exit after idle seconds (default %u, max 30)\n"
            "  --fs-root <DIR>        Read-only log root (default /)\n"
            "  --out-dir <DIR>        Override Download/DijunLogs output directory\n"
            "  --state-dir <DIR>      Recording session state directory\n"
            "  --min-free-mb <MB>     Free-space safety floor in MiB (default 256)\n"
            "  --version              Print version and exit\n",
            prog, DIJUN_LOG_SOCKET_ENV, (unsigned)DIJUN_LOG_DEFAULT_IDLE_SEC);
}

int main(int argc, char **argv) {
    /* 0022 allows user-visible 0755/0644 on Download/DijunLogs while private state_dir/tmp
     * and Unix socket explicitly enforce 0700/0600/0660. */
    umask(0022);
    signal(SIGPIPE, SIG_IGN);

    dijun_agent_cfg_t cfg;
    dijun_agent_cfg_defaults(&cfg);

    const char *sock_env = DIJUN_LOG_SOCKET_ENV;
    const char *sock_path = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_log_collector_agent 1.0.0 (read-only, offline, mandatory-sanitize)\n");
            return 0;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--socket-env") == 0 && i + 1 < argc) {
            sock_env = argv[++i];
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--idle-timeout") == 0 && i + 1 < argc) {
            unsigned long sec = strtoul(argv[++i], NULL, 10);
            if (sec < 1UL) sec = 1UL;
            if (sec > 30UL) sec = 30UL; /* enforce <= 30s oneshot idle exit contract */
            cfg.idle_timeout_ms = (uint32_t)(sec * 1000UL);
        } else if (strcmp(argv[i], "--fs-root") == 0 && i + 1 < argc) {
            snprintf(cfg.collector.fs_root, sizeof(cfg.collector.fs_root), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--out-dir") == 0 && i + 1 < argc) {
            snprintf(cfg.collector.out_dir, sizeof(cfg.collector.out_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) {
            snprintf(cfg.collector.state_dir, sizeof(cfg.collector.state_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--min-free-mb") == 0 && i + 1 < argc) {
            unsigned long mb = strtoul(argv[++i], NULL, 10);
            if (mb < 16UL) mb = 16UL;
            cfg.collector.min_free_bytes = (uint64_t)mb * 1024ULL * 1024ULL;
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    int lfd = -1;
    int bound_standalone = 0;
    if (sock_path && sock_path[0]) {
        lfd = dijun_agent_bind_unix_socket(sock_path, 0660);
        bound_standalone = 1;
    } else {
        lfd = dijun_agent_adopt_env_socket(sock_env);
        if (lfd < 0) {
            /* Standalone fallback if launched manually without init socket env */
            sock_path = DIJUN_LOG_SOCKET_PATH;
            lfd = dijun_agent_bind_unix_socket(sock_path, 0660);
            bound_standalone = 1;
        }
    }

    if (lfd < 0) {
        fprintf(stderr, "dijun_log_collector_agent: socket setup failed (rc=%d)\n", lfd);
        return 1;
    }

    dijun_agent_server_t *srv = dijun_agent_server_create(&cfg, lfd, 1);
    if (!srv) {
        close(lfd);
        if (bound_standalone && sock_path) (void)unlink(sock_path);
        return 1;
    }

    __atomic_store_n(&g_srv, srv, __ATOMIC_RELEASE);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term_signal;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    int rc = dijun_agent_server_run(srv);

    __atomic_store_n(&g_srv, (dijun_agent_server_t *)NULL, __ATOMIC_RELEASE);
    dijun_agent_server_destroy(srv);
    if (bound_standalone && sock_path) {
        (void)unlink(sock_path);
    }
    return (rc == 0) ? 0 : 1;
}
