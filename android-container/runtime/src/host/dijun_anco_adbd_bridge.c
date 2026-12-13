/* SPDX-License-Identifier: Apache-2.0
 * dijun_anco_adbd_bridge.c - Host OHOS musl PIE Multiplexed Network Bridge:
 *   1. Epoll Transparent ADB Bridge (127.0.0.1:5556 -> 172.31.240.2:5557, usb_ffs_opened == 0)
 *   2. Epoll Concurrent UDP DNS Forwarder (172.31.240.1:5353 -> 223.5.5.5:53, 128 inflight)
 *   3. Epoll Concurrent HTTP CONNECT WAN Proxy (172.31.240.1:10808, 128 concurrent streams,
 *      optional upstream HTTP proxy chaining + mtalk:5228 cgroup2/v1 auto-thaw wakeup).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile int g_adb_stop = 0;

static void on_adb_sig(int sig) {
    (void)sig;
    __atomic_store_n(&g_adb_stop, 1, __ATOMIC_RELEASE);
}

typedef struct {
    uint16_t bound_port;
    int      sessions;
} mock_upstream_t;

static void *mock_container_adbd_thr(void *arg) {
    mock_upstream_t *m = (mock_upstream_t *)arg;
    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return NULL;
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(lfd, (const struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(lfd, 16) != 0) {
        close(lfd);
        return NULL;
    }
    socklen_t sl = sizeof(sin);
    if (getsockname(lfd, (struct sockaddr *)&sin, &sl) == 0) {
        __atomic_store_n(&m->bound_port, ntohs(sin.sin_port), __ATOMIC_RELEASE);
    }

    for (int s = 0; s < m->sessions; ++s) {
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) break;
        uint8_t buf[16384];
        for (;;) {
            ssize_t r = recv(cfd, buf, sizeof(buf), 0);
            if (r <= 0) break;
            size_t off = 0;
            while (off < (size_t)r) {
                ssize_t w = send(cfd, buf + off, (size_t)r - off, MSG_NOSIGNAL);
                if (w <= 0) break;
                off += (size_t)w;
            }
        }
        close(cfd);
    }
    close(lfd);
    return NULL;
}

typedef struct {
    w45_adbd_relay_cfg_t   cfg;
    volatile int           stop_flag;
    uint16_t               bound_port;
    w45_adbd_relay_stats_t stats;
} relay_test_ctx_t;

static void *relay_test_thr(void *arg) {
    relay_test_ctx_t *ctx = (relay_test_ctx_t *)arg;
    (void)w45_adbd_run_relay(&ctx->cfg, &ctx->stop_flag, &ctx->bound_port, &ctx->stats);
    return NULL;
}

typedef struct {
    w46_http_proxy_cfg_t   cfg;
    volatile int           stop_flag;
    uint16_t               bound_port;
    w46_http_proxy_stats_t stats;
} proxy_test_ctx_t;

static void *proxy_test_thr(void *arg) {
    proxy_test_ctx_t *ctx = (proxy_test_ctx_t *)arg;
    (void)w46_http_connect_epoll_run(&ctx->cfg, &ctx->stop_flag, &ctx->bound_port, &ctx->stats);
    return NULL;
}

static int run_adbd_relay_self_test(void) {
    mock_upstream_t up = { .bound_port = 0, .sessions = 2 };
    pthread_t up_thr;
    if (pthread_create(&up_thr, NULL, mock_container_adbd_thr, &up) != 0) return 1;

    uint16_t up_port = 0;
    for (int i = 0; i < 100 && up_port == 0; ++i) {
        up_port = __atomic_load_n(&up.bound_port, __ATOMIC_ACQUIRE);
        if (up_port == 0) usleep(5000);
    }
    if (up_port == 0) {
        pthread_join(up_thr, NULL);
        return 1;
    }

    relay_test_ctx_t rctx;
    memset(&rctx, 0, sizeof(rctx));
    w45_str_copy(rctx.cfg.listen_ip, sizeof(rctx.cfg.listen_ip), "127.0.0.1");
    rctx.cfg.listen_port = 0;
    w45_str_copy(rctx.cfg.upstream_ip, sizeof(rctx.cfg.upstream_ip), "127.0.0.1");
    rctx.cfg.upstream_port = up_port;
    rctx.cfg.max_sessions = 1u;
    rctx.cfg.io_timeout_ms = 2000;

    pthread_t r_thr;
    if (pthread_create(&r_thr, NULL, relay_test_thr, &rctx) != 0) return 1;

    uint16_t bp = 0;
    for (int i = 0; i < 100 && bp == 0; ++i) {
        bp = __atomic_load_n(&rctx.bound_port, __ATOMIC_ACQUIRE);
        if (bp == 0) usleep(5000);
    }

    int cfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(bp);
    if (cfd < 0 || connect(cfd, (const struct sockaddr *)&dst, sizeof(dst)) != 0) {
        if (cfd >= 0) close(cfd);
        __atomic_store_n(&rctx.stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(r_thr, NULL);
        pthread_join(up_thr, NULL);
        return 1;
    }

    const size_t kTotal = 65536u;
    uint8_t *tx = (uint8_t *)malloc(kTotal);
    uint8_t *rx = (uint8_t *)malloc(kTotal);
    if (!tx || !rx) {
        free(tx);
        free(rx);
        close(cfd);
        return 1;
    }
    for (size_t i = 0; i < kTotal; ++i) tx[i] = (uint8_t)((i * 73u + 19u) & 0xFFu);

    size_t sent = 0;
    while (sent < kTotal) {
        ssize_t w = send(cfd, tx + sent, kTotal - sent, MSG_NOSIGNAL);
        if (w <= 0) break;
        sent += (size_t)w;
    }
    (void)shutdown(cfd, SHUT_WR);

    size_t got = 0;
    while (got < kTotal) {
        ssize_t r = recv(cfd, rx + got, kTotal - got, 0);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(cfd);
    pthread_join(r_thr, NULL);

    /* Session 2: Verify epoll HTTP CONNECT tunnel on the same upstream echo */
    proxy_test_ctx_t pctx;
    memset(&pctx, 0, sizeof(pctx));
    w45_str_copy(pctx.cfg.listen_ip, sizeof(pctx.cfg.listen_ip), "127.0.0.1");
    w45_str_copy(pctx.cfg.fixed_override_ip, sizeof(pctx.cfg.fixed_override_ip), "127.0.0.1");
    pctx.cfg.fixed_override_port = up_port;
    pctx.cfg.max_sessions = 1u;
    pctx.cfg.idle_timeout_ms = 2500;

    pthread_t p_thr;
    if (pthread_create(&p_thr, NULL, proxy_test_thr, &pctx) != 0) {
        free(tx); free(rx);
        pthread_join(up_thr, NULL);
        return 1;
    }
    uint16_t pbp = 0;
    for (int i = 0; i < 100 && pbp == 0; ++i) {
        pbp = __atomic_load_n(&pctx.bound_port, __ATOMIC_ACQUIRE);
        if (pbp == 0) usleep(5000);
    }

    int pfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    dst.sin_port = htons(pbp);
    bool prx_ok = false;
    if (pfd >= 0 && connect(pfd, (const struct sockaddr *)&dst, sizeof(dst)) == 0) {
        const char *creq = "CONNECT mtalk.google.com:5228 HTTP/1.1\r\nHost: mtalk.google.com:5228\r\n\r\n";
        (void)send(pfd, creq, strlen(creq), MSG_NOSIGNAL);
        char hrep[128] = {0};
        ssize_t hr = recv(pfd, hrep, sizeof(hrep) - 1u, 0);
        if (hr > 0 && strstr(hrep, "200") != NULL) {
            const char *ping = "FCM_MTALK_HEARTBEAT_OK";
            (void)send(pfd, ping, strlen(ping), MSG_NOSIGNAL);
            (void)shutdown(pfd, SHUT_WR);
            char pong[64] = {0};
            ssize_t pr = recv(pfd, pong, sizeof(pong) - 1u, 0);
            prx_ok = (pr == (ssize_t)strlen(ping) && memcmp(pong, ping, (size_t)pr) == 0);
        }
    }
    if (pfd >= 0) close(pfd);
    pthread_join(p_thr, NULL);
    pthread_join(up_thr, NULL);

    bool ok = (sent == kTotal && got == kTotal && memcmp(tx, rx, kTotal) == 0 &&
               prx_ok &&
               atomic_load(&rctx.stats.bytes_client_to_cont) == kTotal &&
               atomic_load(&rctx.stats.bytes_cont_to_client) == kTotal &&
               atomic_load(&rctx.stats.usb_ffs_opened) == 0u);
    free(tx);
    free(rx);

    printf("{\"ok\":%s,\"self_test\":\"%s\",\"default_upstream\":\"%s:%u\","
           "\"dns_relay_port\":%u,\"http_proxy_port\":%u,\"max_proxy_streams\":%u,"
           "\"streamed_bytes\":%zu,\"epoll_connect_ok\":%s,\"usb_ffs_opened\":0}\n",
           ok ? "true" : "false", ok ? "PASS" : "FAIL",
           W45_ADBD_CONT_UPSTREAM_IP, W45_ADBD_CONT_UPSTREAM_PORT,
           W45_DNS_RELAY_PORT, W45_HTTP_PROXY_PORT, W46_PROXY_MAX_STREAMS,
           got, prx_ok ? "true" : "false");
    return ok ? 0 : 1;
}

typedef struct {
    char                   listen_ip[64];
    uint16_t               dns_port;
    uint16_t               proxy_port;
    char                   dns_upstream[64];
    char                   upstream_proxy_ip[64];
    uint16_t               upstream_proxy_port;
    char                   freezer_sysroot[W45_PATH_MAX];
    _Atomic uint64_t       dns_queries;
    w46_http_proxy_stats_t proxy_stats;
} wan_bg_ctx_t;

static void *dns_bg_thr(void *arg) {
    wan_bg_ctx_t *w = (wan_bg_ctx_t *)arg;
    uint16_t bp = 0;
    (void)w45_dns_udp_relay_run(w->listen_ip, w->dns_port, w->dns_upstream, 53u,
                                0u, 2000, &g_adb_stop, &bp, &w->dns_queries);
    return NULL;
}

static void *proxy_bg_thr(void *arg) {
    wan_bg_ctx_t *w = (wan_bg_ctx_t *)arg;
    w46_http_proxy_cfg_t pcfg;
    memset(&pcfg, 0, sizeof(pcfg));
    w45_str_copy(pcfg.listen_ip, sizeof(pcfg.listen_ip), w->listen_ip);
    pcfg.listen_port = w->proxy_port;
    w45_str_copy(pcfg.upstream_proxy_ip, sizeof(pcfg.upstream_proxy_ip), w->upstream_proxy_ip);
    pcfg.upstream_proxy_port = w->upstream_proxy_port;
    w45_str_copy(pcfg.freezer_sysroot, sizeof(pcfg.freezer_sysroot), w->freezer_sysroot);
    pcfg.mtalk_thaw_hold_ms = W46_MTALK_THAW_HOLD_MS;
    pcfg.idle_timeout_ms = 30000;
    uint16_t bp = 0;
    (void)w46_http_connect_epoll_run(&pcfg, &g_adb_stop, &bp, &w->proxy_stats);
    return NULL;
}

static bool parse_host_port(const char *spec, char *out_ip, size_t ip_cap, uint16_t *out_port) {
    const char *colon = strrchr(spec, ':');
    if (!colon || colon == spec) return false;
    size_t ilen = (size_t)(colon - spec);
    if (ilen >= ip_cap) return false;
    memcpy(out_ip, spec, ilen);
    out_ip[ilen] = '\0';
    long p = strtol(colon + 1, NULL, 10);
    if (p < 1 || p > 65535) return false;
    *out_port = (uint16_t)p;
    return true;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    w45_adbd_relay_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    w45_str_copy(cfg.listen_ip, sizeof(cfg.listen_ip), W45_ADBD_HOST_LISTEN_IP);
    cfg.listen_port = W45_ADBD_HOST_LISTEN_PORT;
    w45_str_copy(cfg.upstream_ip, sizeof(cfg.upstream_ip), W45_ADBD_CONT_UPSTREAM_IP);
    cfg.upstream_port = W45_ADBD_CONT_UPSTREAM_PORT;
    cfg.io_timeout_ms = 30000;

    char upstream_prx_ip[64] = {0};
    uint16_t upstream_prx_port = 0;
    const char *freezer_sr = "/";
    bool self_test = false;
    bool daemon_mode = false;
    bool enable_wan_relay = true;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) self_test = true;
        else if (strcmp(argv[i], "--daemon") == 0) daemon_mode = true;
        else if (strcmp(argv[i], "--enable-wan-proxy") == 0) enable_wan_relay = true;
        else if (strcmp(argv[i], "--no-wan-relay") == 0) enable_wan_relay = false;
        else if (strcmp(argv[i], "--freezer-sysroot") == 0 && i + 1 < argc) freezer_sr = argv[++i];
        else if (strcmp(argv[i], "--upstream-proxy") == 0 && i + 1 < argc) {
            (void)parse_host_port(argv[++i], upstream_prx_ip, sizeof(upstream_prx_ip), &upstream_prx_port);
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            long p = strtol(argv[++i], NULL, 10);
            if (p >= 1024 && p <= 65535) cfg.listen_port = (uint16_t)p;
        } else if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
            (void)parse_host_port(argv[++i], cfg.listen_ip, sizeof(cfg.listen_ip), &cfg.listen_port);
        } else if (strcmp(argv[i], "--upstream") == 0 && i + 1 < argc) {
            (void)parse_host_port(argv[++i], cfg.upstream_ip, sizeof(cfg.upstream_ip), &cfg.upstream_port);
        } else if (strcmp(argv[i], "--upstream-port") == 0 && i + 1 < argc) {
            long p = strtol(argv[++i], NULL, 10);
            if (p >= 1024 && p <= 65535) cfg.upstream_port = (uint16_t)p;
        }
    }

    if (self_test) return run_adbd_relay_self_test();

    if (!daemon_mode) {
        printf("{\"ok\":true,\"bridge\":\"dijun_anco_adbd_bridge\",\"version\":\"%s\","
               "\"listen\":\"%s:%u\",\"upstream\":\"%s:%u\","
               "\"wan_dns_relay\":\"%s:%u->%s:53\",\"wan_http_proxy\":\"%s:%u\","
               "\"epoll_max_streams\":%u,\"mtalk_port\":%u,"
               "\"usb_ffs_mounted\":false,\"usb_ffs_opened\":0}\n",
               W45_ANCO_VERSION, cfg.listen_ip, (unsigned)cfg.listen_port,
               cfg.upstream_ip, (unsigned)cfg.upstream_port,
               W45_VETH_HOST_IP, (unsigned)W45_DNS_RELAY_PORT, W45_DNS_PRIMARY,
               W45_VETH_HOST_IP, (unsigned)W45_HTTP_PROXY_PORT,
               (unsigned)W46_PROXY_MAX_STREAMS, (unsigned)W46_MTALK_FCM_PORT);
        return 0;
    }

    signal(SIGINT, on_adb_sig);
    signal(SIGTERM, on_adb_sig);
    signal(SIGPIPE, SIG_IGN);

    wan_bg_ctx_t wan;
    memset(&wan, 0, sizeof(wan));
    w45_str_copy(wan.listen_ip, sizeof(wan.listen_ip), W45_VETH_HOST_IP);
    wan.dns_port = W45_DNS_RELAY_PORT;
    wan.proxy_port = W45_HTTP_PROXY_PORT;
    w45_str_copy(wan.dns_upstream, sizeof(wan.dns_upstream), W45_DNS_PRIMARY);
    w45_str_copy(wan.upstream_proxy_ip, sizeof(wan.upstream_proxy_ip), upstream_prx_ip);
    wan.upstream_proxy_port = upstream_prx_port;
    w45_str_copy(wan.freezer_sysroot, sizeof(wan.freezer_sysroot), freezer_sr);

    pthread_t dns_thr = 0, prx_thr = 0;
    bool has_dns = false, has_prx = false;
    if (enable_wan_relay) {
        if (pthread_create(&dns_thr, NULL, dns_bg_thr, &wan) == 0) has_dns = true;
        if (pthread_create(&prx_thr, NULL, proxy_bg_thr, &wan) == 0) has_prx = true;
    }

    uint16_t bound = 0;
    w45_adbd_relay_stats_t stats;
    int rc = w45_adbd_run_relay(&cfg, &g_adb_stop, &bound, &stats);

    __atomic_store_n(&g_adb_stop, 1, __ATOMIC_RELEASE);
    if (has_dns) pthread_join(dns_thr, NULL);
    if (has_prx) pthread_join(prx_thr, NULL);
    return (rc == ANCO_OK) ? 0 : 1;
}
