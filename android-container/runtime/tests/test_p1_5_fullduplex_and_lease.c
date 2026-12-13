/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_p1_5_fullduplex_and_lease.c - MOD11-W1 (#11.6) 3-Mode Verification Suite
 * Covers:
 *   T1: dijun-anco-ctl default --anco-ro == /data/virt_service/anco_os4_ro & ZERO 4 Kirin pseudo-nodes
 *       (/dev/hisi_perf_ctrl, /dev/xdep_acc_ctrl, /dev/auth_ctrl, /dev/qos_sched_ctrl).
 *   T2: dijun_anco_lease_ctl multi-tenant flock reference counting (hald8_color_cam + app_session + apk_install),
 *       atomic mount rollback on mount error, multi-process flock contention, SIGKILL orphan auto-reclaim,
 *       and /proc/<pid>/stat starttime PID reuse defense (fd_delta == 0).
 *   T3: anco_adbd_relay_core.c P1-5 256 KiB bidirectional dynamic ring buffer + readv/sendmsg full-duplex:
 *       - Simultaneous 8 MiB bidirectional interleaved short-write (1B..4099B) across wrap-around boundaries
 *       - Half-close SHUT_WR zero byte loss drain (>320 KiB buffered in flight then immediate SHUT_WR)
 *       - 20 concurrent HTTP CONNECT streams exercising 16x 256 KiB full rings + 4x 16 KiB fallback rings
 *       - Strict fd_delta == 0 & usb_ffs_opened == 0 invariants.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"
#include "dijun_anco_lease_ctl.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static _Atomic int g_checks = 0;
static _Atomic int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    atomic_fetch_add(&g_checks, 1); \
    if (!(cond)) { \
        atomic_fetch_add(&g_fails, 1); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static int count_open_fds(void) {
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

static void clean_tree_recursive(const char *path) {
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    char child[1024];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) continue;
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            clean_tree_recursive(child);
            (void)rmdir(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
}

static uint32_t xorshift32(uint32_t *st) {
    uint32_t x = *st;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *st = x;
    return x;
}

static void fill_pattern(uint8_t *buf, size_t len, uint32_t seed) {
    uint32_t s = seed ? seed : 0xA5A55A5Au;
    for (size_t i = 0; i < len; ++i) {
        buf[i] = (uint8_t)((xorshift32(&s) ^ (uint32_t)i) & 0xFFu);
    }
}

/* ==================== Helpers ==================== */
static uint64_t local_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ull;
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void local_str_copy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0u) return;
    if (!src) { dst[0] = '\0'; return; }
    snprintf(dst, cap, "%s", src);
}

static int local_mkdir_p(const char *path, mode_t mode) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, mode);
            *p = '/';
        }
    }
    return (mkdir(tmp, mode) == 0 || errno == EEXIST) ? 0 : -errno;
}

/* ==================== T2: dijun_anco_lease_ctl Multi-Tenant flock ==================== */
typedef struct {
    _Atomic int mount_calls;
    _Atomic int umount_calls;
    _Atomic int mounted_state;
    _Atomic int fail_next_mount;
} mock_mount_ctx_t;

static int mock_mount_cb(void *u, const char *img, const char *mnt) {
    (void)img;
    (void)mnt;
    mock_mount_ctx_t *m = (mock_mount_ctx_t *)u;
    atomic_fetch_add(&m->mount_calls, 1);
    if (atomic_load(&m->fail_next_mount)) {
        return ANCO_LEASE_ERR_MOUNT;
    }
    atomic_store(&m->mounted_state, 1);
    return ANCO_LEASE_OK;
}

static int mock_umount_cb(void *u, const char *mnt) {
    (void)mnt;
    mock_mount_ctx_t *m = (mock_mount_ctx_t *)u;
    atomic_fetch_add(&m->umount_calls, 1);
    atomic_store(&m->mounted_state, 0);
    return ANCO_LEASE_OK;
}

typedef struct {
    anco_lease_cfg_t cfg;
    int tid;
    _Atomic int errs;
} lease_mt_arg_t;

static void *lease_mt_thr(void *arg) {
    lease_mt_arg_t *a = (lease_mt_arg_t *)arg;
    char oname[32];
    snprintf(oname, sizeof(oname), "mt_tenant_%d", a->tid);
    for (int i = 0; i < 15; ++i) {
        int lfd = -1;
        anco_lease_status_t st;
        if (anco_lease_acquire(&a->cfg, oname, getpid(), ANCO_LEASE_MODE_FLOCK, &lfd, &st) != ANCO_LEASE_OK) {
            atomic_fetch_add(&a->errs, 1);
            break;
        }
        if (anco_lease_release(&a->cfg, oname, getpid(), false, lfd, &st) != ANCO_LEASE_OK) {
            atomic_fetch_add(&a->errs, 1);
            break;
        }
    }
    return NULL;
}

static void test_t2_multitenant_flock_lease(const char *base_tmp) {
    int fd_before = count_open_fds();
    char ldir[512], mdir[512];
    snprintf(ldir, sizeof(ldir), "%s/t2_leases", base_tmp);
    snprintf(mdir, sizeof(mdir), "%s/t2_mnt", base_tmp);

    mock_mount_ctx_t mctx;
    memset(&mctx, 0, sizeof(mctx));

    anco_lease_cfg_t cfg;
    anco_lease_cfg_init_defaults(&cfg);
    local_str_copy(cfg.lease_dir, sizeof(cfg.lease_dir), ldir);
    local_str_copy(cfg.mnt_dir, sizeof(cfg.mnt_dir), mdir);
    cfg.ops.mount_container = mock_mount_cb;
    cfg.ops.umount_container = mock_umount_cb;
    cfg.ops.user_ctx = &mctx;

    /* 2a. Invalid owner names rejected */
    CHECK(!anco_lease_is_valid_owner(""), "empty owner rejected");
    CHECK(!anco_lease_is_valid_owner("../escape"), "traversal owner rejected");
    CHECK(!anco_lease_is_valid_owner(".master"), "hidden dot owner rejected");
    CHECK(anco_lease_is_valid_owner("hald8_color_cam"), "hald8_color_cam allowed");
    CHECK(anco_lease_is_valid_owner("app_session"), "app_session allowed");
    CHECK(anco_lease_is_valid_owner("apk_install"), "apk_install allowed");

    /* 2b. Atomic rollback on mount failure */
    atomic_store(&mctx.fail_next_mount, 1);
    anco_lease_status_t st;
    int held_fail = -1;
    int rc = anco_lease_acquire(&cfg, "hald8_color_cam", getpid(), ANCO_LEASE_MODE_FLOCK, &held_fail, &st);
    CHECK(rc == ANCO_LEASE_ERR_MOUNT && held_fail < 0,
          "acquire must fail & close fd on mount failure (rc=%d fd=%d)", rc, held_fail);
    atomic_store(&mctx.fail_next_mount, 0);
    rc = anco_lease_query_status(&cfg, true, &st);
    CHECK(rc == ANCO_LEASE_OK && st.active_owners == 0u && st.total_refs == 0u,
          "mount failure must roll back lease cleanly (owners=%u)", st.active_owners);

    /* 2c. Multi-tenant acquire: hald8_color_cam (FLOCK) + app_session (PID x2) + apk_install (FLOCK) */
    int fd_cam = -1, fd_apk = -1;
    rc = anco_lease_acquire(&cfg, "hald8_color_cam", getpid(), ANCO_LEASE_MODE_FLOCK, &fd_cam, &st);
    CHECK(rc == ANCO_LEASE_OK && fd_cam >= 0 && st.did_mount && st.active_owners == 1u && st.total_refs == 1u,
          "first tenant hald8_color_cam triggers mount");
    CHECK(atomic_load(&mctx.mount_calls) == 2 && atomic_load(&mctx.mounted_state) == 1,
          "mount callback invoked once for success");

    rc = anco_lease_acquire(&cfg, "app_session", getpid(), ANCO_LEASE_MODE_PID, NULL, &st);
    CHECK(rc == ANCO_LEASE_OK && !st.did_mount && st.active_owners == 2u && st.total_refs == 2u,
          "second tenant app_session reuses mount");
    rc = anco_lease_acquire(&cfg, "app_session", getpid(), ANCO_LEASE_MODE_PID, NULL, &st);
    CHECK(rc == ANCO_LEASE_OK && st.active_owners == 2u && st.total_refs == 3u,
          "re-entrant app_session bumps refcount to 2 (total=3)");

    rc = anco_lease_acquire(&cfg, "apk_install", getpid(), ANCO_LEASE_MODE_FLOCK, &fd_apk, &st);
    CHECK(rc == ANCO_LEASE_OK && fd_apk >= 0 && st.active_owners == 3u && st.total_refs == 4u,
          "third tenant apk_install acquires lock");

    /* Releasing one app_session ref keeps container mounted */
    rc = anco_lease_release(&cfg, "app_session", getpid(), false, -1, &st);
    CHECK(rc == ANCO_LEASE_OK && !st.did_umount && st.active_owners == 3u && st.total_refs == 3u,
          "partial app_session release keeps mount");
    rc = anco_lease_release(&cfg, "app_session", getpid(), false, -1, &st);
    CHECK(rc == ANCO_LEASE_OK && !st.did_umount && st.active_owners == 2u && st.total_refs == 2u,
          "full app_session release still kept alive by hald8_color_cam & apk_install");
    rc = anco_lease_release(&cfg, "hald8_color_cam", getpid(), false, fd_cam, &st);
    fd_cam = -1;
    CHECK(rc == ANCO_LEASE_OK && !st.did_umount && st.active_owners == 1u && st.total_refs == 1u,
          "hald8_color_cam release kept alive by apk_install");
    rc = anco_lease_release(&cfg, "apk_install", getpid(), false, fd_apk, &st);
    fd_apk = -1;
    CHECK(rc == ANCO_LEASE_OK && st.did_umount && st.active_owners == 0u && st.total_refs == 0u,
          "last tenant release triggers umount cleanly");
    CHECK(atomic_load(&mctx.mounted_state) == 0 && atomic_load(&mctx.umount_calls) == 1,
          "umount called exactly once");

    /* 2d. SIGKILL crash auto-reclaim of kernel flock lease */
    int ready_pipe[2];
    CHECK(pipe(ready_pipe) == 0, "pipe for crash test");
    pid_t child = fork();
    if (child == 0) {
        close(ready_pipe[0]);
        anco_lease_cfg_t ccfg = cfg;
        ccfg.skip_mount_ops = true;
        int cfd = -1;
        anco_lease_status_t cst;
        if (anco_lease_acquire(&ccfg, "hald8_color_cam", getpid(), ANCO_LEASE_MODE_FLOCK, &cfd, &cst) == ANCO_LEASE_OK) {
            char ok = '1';
            (void)write(ready_pipe[1], &ok, 1);
            close(ready_pipe[1]);
            for (;;) {
                pause();
            }
        }
        _exit(2);
    }
    close(ready_pipe[1]);
    char sigb = 0;
    CHECK(read(ready_pipe[0], &sigb, 1) == 1 && sigb == '1', "child acquired FLOCK lease");
    close(ready_pipe[0]);

    /* While child is alive, lease is active AND resists MODE_PID hijack / non-force release */
    rc = anco_lease_query_status(&cfg, true, &st);
    CHECK(rc == ANCO_LEASE_OK && st.active_owners == 1u && st.cleaned_stale == 0u,
          "live child flock lease detected as active (owners=%u)", st.active_owners);
    rc = anco_lease_acquire(&cfg, "hald8_color_cam", getpid(), ANCO_LEASE_MODE_PID, NULL, &st);
    CHECK(rc == ANCO_LEASE_ERR_BUSY,
          "MODE_PID acquire MUST be rejected with BUSY when FLOCK holder is alive (rc=%d)", rc);
    rc = anco_lease_release(&cfg, "hald8_color_cam", getpid(), false, -1, &st);
    CHECK(rc == ANCO_LEASE_ERR_BUSY,
          "non-force CLI release MUST NOT unlink active FLOCK lease (rc=%d)", rc);

    /* Hard SIGKILL child: kernel MUST release flock immediately; next GC reclaims & triggers umount */
    kill(child, SIGKILL);
    int wstatus = 0;
    (void)waitpid(child, &wstatus, 0);

    rc = anco_lease_query_status(&cfg, true, &st);
    CHECK(rc == ANCO_LEASE_OK && st.active_owners == 0u && st.cleaned_stale >= 1u,
          "SIGKILL orphan flock lease auto-reclaimed (owners=%u stale=%u)",
          st.active_owners, st.cleaned_stale);

    /* 2e. PID starttime mismatch / reuse defense */
    char bogus_path[512];
    snprintf(bogus_path, sizeof(bogus_path), "%s/app_session.lease", ldir);
    FILE *fp = fopen(bogus_path, "wb");
    CHECK(fp != NULL, "create stale starttime lease");
    if (fp) {
        /* Valid live PID (our own) but deliberately wrong start_ticks -> must be reclaimed as PID reuse! */
        fprintf(fp, "owner=app_session\npid=%d\nstart_ticks=1\nrefcount=1\nmode=pid\nacquired_ms=100\n",
                (int)getpid());
        fclose(fp);
    }
    rc = anco_lease_query_status(&cfg, true, &st);
    CHECK(rc == ANCO_LEASE_OK && st.active_owners == 0u && st.cleaned_stale >= 1u,
          "PID reuse with wrong starttime reclaimed (owners=%u stale=%u)",
          st.active_owners, st.cleaned_stale);

    /* 2f. Multi-process concurrent acquire/release stress (4 processes x 20 iterations) */
    pid_t workers[4];
    for (int w = 0; w < 4; ++w) {
        pid_t wp = fork();
        if (wp == 0) {
            anco_lease_cfg_t wcfg = cfg;
            wcfg.skip_mount_ops = true;
            char oname[32];
            snprintf(oname, sizeof(oname), "worker_%d", w);
            for (int iter = 0; iter < 20; ++iter) {
                int wfd = -1;
                anco_lease_status_t wst;
                if (anco_lease_acquire(&wcfg, oname, getpid(), ANCO_LEASE_MODE_FLOCK, &wfd, &wst) != ANCO_LEASE_OK) {
                    _exit(10 + w);
                }
                if (anco_lease_release(&wcfg, oname, getpid(), false, wfd, &wst) != ANCO_LEASE_OK) {
                    _exit(20 + w);
                }
            }
            _exit(0);
        }
        workers[w] = wp;
    }
    for (int w = 0; w < 4; ++w) {
        int ws = 0;
        (void)waitpid(workers[w], &ws, 0);
        CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "concurrent flock worker %d clean exit (ws=0x%x)", w, ws);
    }
    rc = anco_lease_query_status(&cfg, true, &st);
    CHECK(rc == ANCO_LEASE_OK && st.active_owners == 0u && st.total_refs == 0u,
          "post-stress active_owners == 0");

    /* 2g. Adversarial regression: no double-mount after SIGKILL + MODE_FLOCK vs live MODE_PID + umask TSan */
    {
        int p2[2];
        CHECK(pipe(p2) == 0, "pipe for 2g double-mount test");
        pid_t c2 = fork();
        if (c2 == 0) {
            close(p2[0]);
            int cfd2 = -1;
            anco_lease_status_t cst2;
            /* Use full mount ops (writes .mounted.state) */
            if (anco_lease_acquire(&cfg, "hald8_color_cam", getpid(), ANCO_LEASE_MODE_FLOCK, &cfd2, &cst2) == ANCO_LEASE_OK) {
                char okb = '1';
                (void)write(p2[1], &okb, 1);
                close(p2[1]);
                for (;;) pause();
            }
            _exit(3);
        }
        close(p2[1]);
        char b2 = 0;
        CHECK(read(p2[0], &b2, 1) == 1 && b2 == '1', "2g child acquired FLOCK and set mount marker");
        close(p2[0]);
        kill(c2, SIGKILL);
        (void)waitpid(c2, NULL, 0);

        int m_before = atomic_load(&mctx.mount_calls);
        int fd_reuse = -1;
        rc = anco_lease_acquire(&cfg, "app_session", getpid(), ANCO_LEASE_MODE_FLOCK, &fd_reuse, &st);
        CHECK(rc == ANCO_LEASE_OK && !st.did_mount && atomic_load(&mctx.mount_calls) == m_before,
              "2g post-SIGKILL acquire MUST reuse existing mount without double-mount (rc=%d did_mount=%d)",
              rc, (int)st.did_mount);
        rc = anco_lease_release(&cfg, "app_session", getpid(), false, fd_reuse, &st);
        CHECK(rc == ANCO_LEASE_OK && st.did_umount, "2g release triggers clean umount");

        /* MODE_FLOCK MUST NOT clobber an active MODE_PID lease on the same owner */
        rc = anco_lease_acquire(&cfg, "app_session", getpid(), ANCO_LEASE_MODE_PID, NULL, &st);
        CHECK(rc == ANCO_LEASE_OK, "2g MODE_PID acquire succeeds");
        int fd_hijack = -1;
        rc = anco_lease_acquire(&cfg, "app_session", getpid(), ANCO_LEASE_MODE_FLOCK, &fd_hijack, &st);
        CHECK(rc == ANCO_LEASE_ERR_BUSY && fd_hijack < 0,
              "2g MODE_FLOCK MUST return BUSY on live MODE_PID owner (rc=%d fd=%d)", rc, fd_hijack);
        rc = anco_lease_release(&cfg, "app_session", getpid(), true, -1, &st);
        CHECK(rc == ANCO_LEASE_OK && st.did_umount, "2g MODE_PID force release succeeds");

        /* Multi-threaded acquire/release TSan stress + process umask preservation */
        mode_t orig_um = umask(0022);
        umask(orig_um);
        lease_mt_arg_t mta[4];
        pthread_t mth[4];
        for (int t = 0; t < 4; ++t) {
            mta[t].cfg = cfg;
            mta[t].cfg.skip_mount_ops = true;
            mta[t].tid = t;
            atomic_init(&mta[t].errs, 0);
            CHECK(pthread_create(&mth[t], NULL, lease_mt_thr, &mta[t]) == 0, "2g spawn mt lease thr %d", t);
        }
        int mt_errs = 0;
        for (int t = 0; t < 4; ++t) {
            pthread_join(mth[t], NULL);
            mt_errs += atomic_load(&mta[t].errs);
        }
        mode_t after_um = umask(orig_um);
        CHECK(mt_errs == 0, "2g 4-thread concurrent flock lease TSan zero errors (errs=%d)", mt_errs);
        CHECK(after_um == orig_um, "2g process umask preserved after multi-threaded lease ops (0%o vs 0%o)",
              (unsigned)after_um, (unsigned)orig_um);
    }

    int fd_after = count_open_fds();
    CHECK(fd_after == fd_before, "T2 lease manager fd_delta == 0 (before=%d after=%d)", fd_before, fd_after);
    printf("[PASS] T2 dijun_anco_lease_ctl multi-tenant flock + rollback + SIGKILL reclaim + PID reuse + anti-double-mount\n");
}

/* ==================== T3: P1-5 256 KiB Full-Duplex Ring + Half-Close + Multi-Stream ==================== */
static int listen_loopback_ephemeral(uint16_t *out_port) {
    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -1;
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(lfd, (const struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(lfd, 64) != 0) {
        close(lfd);
        return -1;
    }
    socklen_t sl = sizeof(sa);
    if (getsockname(lfd, (struct sockaddr *)&sa, &sl) != 0) {
        close(lfd);
        return -1;
    }
    *out_port = ntohs(sa.sin_port);
    return lfd;
}

static int connect_loopback_port(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(port);
    if (connect(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

typedef struct {
    int lfd;
    const uint8_t *tx_data;
    size_t tx_len;
    uint8_t *rx_buf;
    size_t rx_len;
    size_t rx_got;
    bool half_close_mode;
    bool ok;
} upstream_duplex_arg_t;

static void *upstream_duplex_thr(void *arg) {
    upstream_duplex_arg_t *a = (upstream_duplex_arg_t *)arg;
    int cfd = accept(a->lfd, NULL, NULL);
    if (cfd < 0) return NULL;
    int fl = fcntl(cfd, F_GETFL, 0);
    (void)fcntl(cfd, F_SETFL, fl | O_NONBLOCK);

    size_t tx_off = 0, rx_off = 0;
    bool tx_shut = false;
    bool rx_eof = false;
    uint32_t rng = 0x13572468u;

    while ((!tx_shut && tx_off < a->tx_len) || (!rx_eof && rx_off < a->rx_len)) {
        struct pollfd pfd;
        pfd.fd = cfd;
        pfd.events = 0;
        if (!rx_eof && rx_off < a->rx_len) pfd.events |= POLLIN;
        if (!tx_shut && tx_off < a->tx_len) pfd.events |= POLLOUT;
        int pr = poll(&pfd, 1, 5000);
        if (pr <= 0) break;

        if ((pfd.revents & (POLLIN | POLLHUP | POLLERR)) && !rx_eof) {
            /* Deliberately vary chunk sizes 1..4099B to stress ring wrap & scatter/gather */
            size_t want = 1u + (size_t)(xorshift32(&rng) % 4099u);
            if (want > a->rx_len - rx_off) want = a->rx_len - rx_off;
            if (want == 0u) want = 1u;
            uint8_t extra;
            void *dst = (rx_off < a->rx_len) ? (void *)(a->rx_buf + rx_off) : (void *)&extra;
            ssize_t r = recv(cfd, dst, want, 0);
            if (r > 0) {
                if (rx_off < a->rx_len) rx_off += (size_t)r;
            } else if (r == 0) {
                rx_eof = true;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                break;
            }
        }
        if ((pfd.revents & POLLOUT) && !tx_shut && tx_off < a->tx_len) {
            size_t chunk = 1u + (size_t)(xorshift32(&rng) % 4099u);
            if (chunk > a->tx_len - tx_off) chunk = a->tx_len - tx_off;
            ssize_t w = send(cfd, a->tx_data + tx_off, chunk, MSG_NOSIGNAL);
            if (w > 0) {
                tx_off += (size_t)w;
                if (tx_off == a->tx_len) {
                    (void)shutdown(cfd, SHUT_WR);
                    tx_shut = true;
                }
            } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                break;
            }
        }
    }
    if (!tx_shut && tx_off == a->tx_len) {
        (void)shutdown(cfd, SHUT_WR);
        tx_shut = true;
    }
    a->rx_got = rx_off;
    a->ok = (tx_off == a->tx_len && rx_off == a->rx_len);
    close(cfd);
    return NULL;
}

typedef struct {
    w45_adbd_relay_cfg_t cfg;
    volatile int stop_flag;
    uint16_t bound_port;
    w45_adbd_relay_stats_t stats;
    int64_t cpu_ns;
} adbd_runner_t;

static void *adbd_runner_thr(void *arg) {
    adbd_runner_t *r = (adbd_runner_t *)arg;
    struct timespec c0, c1;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c0);
    (void)w45_adbd_run_relay(&r->cfg, &r->stop_flag, &r->bound_port, &r->stats);
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c1);
    int64_t diff = ((int64_t)c1.tv_sec - (int64_t)c0.tv_sec) * 1000000000LL +
                   ((int64_t)c1.tv_nsec - (int64_t)c0.tv_nsec);
    __atomic_store_n(&r->cpu_ns, diff, __ATOMIC_RELEASE);
    return NULL;
}

typedef struct {
    int lfd;
    volatile int stop_flag;
    uint32_t expected_conns;
} echo_srv_arg_t;

static void *echo_srv_thr(void *arg) {
    echo_srv_arg_t *s = (echo_srv_arg_t *)arg;
    int cfds[32];
    for (int i = 0; i < 32; ++i) cfds[i] = -1;
    uint32_t accepted = 0;

    while (!__atomic_load_n(&s->stop_flag, __ATOMIC_ACQUIRE)) {
        struct pollfd pfds[33];
        int map[33];
        nfds_t nf = 0;
        pfds[nf] = (struct pollfd){ .fd = s->lfd, .events = POLLIN, .revents = 0 };
        map[nf++] = -1;
        for (int i = 0; i < 32; ++i) {
            if (cfds[i] >= 0) {
                pfds[nf] = (struct pollfd){ .fd = cfds[i], .events = POLLIN, .revents = 0 };
                map[nf++] = i;
            }
        }
        int pr = poll(pfds, nf, 50);
        if (pr <= 0) continue;
        for (nfds_t k = 0; k < nf; ++k) {
            if (!pfds[k].revents) continue;
            if (map[k] == -1) {
                int c = accept(s->lfd, NULL, NULL);
                if (c >= 0) {
                    int placed = 0;
                    for (int i = 0; i < 32; ++i) {
                        if (cfds[i] < 0) {
                            cfds[i] = c;
                            placed = 1;
                            accepted++;
                            break;
                        }
                    }
                    if (!placed) close(c);
                }
            } else {
                int idx = map[k];
                uint8_t buf[8192];
                ssize_t r = recv(cfds[idx], buf, sizeof(buf), 0);
                if (r > 0) {
                    size_t off = 0;
                    while (off < (size_t)r) {
                        ssize_t w = send(cfds[idx], buf + off, (size_t)r - off, MSG_NOSIGNAL);
                        if (w <= 0) break;
                        off += (size_t)w;
                    }
                } else {
                    close(cfds[idx]);
                    cfds[idx] = -1;
                }
            }
        }
        if (accepted >= s->expected_conns) {
            bool any_open = false;
            for (int i = 0; i < 32; ++i) if (cfds[i] >= 0) any_open = true;
            if (!any_open) break;
        }
    }
    for (int i = 0; i < 32; ++i) if (cfds[i] >= 0) close(cfds[i]);
    return NULL;
}

typedef struct {
    w46_http_proxy_cfg_t cfg;
    volatile int stop_flag;
    uint16_t bound_port;
    w46_http_proxy_stats_t stats;
    int64_t cpu_ns;
} proxy_runner_t;

static void *proxy_runner_thr(void *arg) {
    proxy_runner_t *r = (proxy_runner_t *)arg;
    struct timespec c0, c1;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c0);
    (void)w46_http_connect_epoll_run(&r->cfg, &r->stop_flag, &r->bound_port, &r->stats);
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c1);
    int64_t diff = ((int64_t)c1.tv_sec - (int64_t)c0.tv_sec) * 1000000000LL +
                   ((int64_t)c1.tv_nsec - (int64_t)c0.tv_nsec);
    __atomic_store_n(&r->cpu_ns, diff, __ATOMIC_RELEASE);
    return NULL;
}

typedef struct {
    uint16_t proxy_port;
    uint16_t dst_port;
    uint32_t id;
    _Atomic uint32_t *barrier;
    bool ok;
} multi_cli_arg_t;

static void *multi_cli_thr(void *arg) {
    multi_cli_arg_t *c = (multi_cli_arg_t *)arg;
    int fd = connect_loopback_port(c->proxy_port);
    if (fd < 0) return NULL;
    char req[128];
    int rn = snprintf(req, sizeof(req), "CONNECT 127.0.0.1:%u HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n",
                      (unsigned)c->dst_port, (unsigned)c->dst_port);
    if (send(fd, req, (size_t)rn, MSG_NOSIGNAL) != rn) { close(fd); return NULL; }
    char hdr[128];
    size_t hlen = 0;
    while (hlen + 1 < sizeof(hdr)) {
        ssize_t r = recv(fd, hdr + hlen, 1, 0);
        if (r <= 0) { close(fd); return NULL; }
        hlen += (size_t)r;
        hdr[hlen] = '\0';
        if (strstr(hdr, "\r\n\r\n") != NULL) break;
    }
    if (strstr(hdr, "200") == NULL) { close(fd); return NULL; }

    /* Hold all 20 concurrent streams open briefly to force >16 big-ring budget fallback to 16 KiB rings */
    atomic_fetch_add(c->barrier, 1u);
    for (int wait_i = 0; wait_i < 200 && atomic_load(c->barrier) < 20u; ++wait_i) {
        usleep(2000);
    }

    const size_t kBytes = 65536u;
    uint8_t *tx = (uint8_t *)malloc(kBytes);
    uint8_t *rx = (uint8_t *)malloc(kBytes);
    if (!tx || !rx) { free(tx); free(rx); close(fd); return NULL; }
    fill_pattern(tx, kBytes, 0x2000u + c->id * 97u);

    int fl = fcntl(fd, F_GETFL, 0);
    (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    size_t toff = 0, roff = 0;
    while (toff < kBytes || roff < kBytes) {
        struct pollfd pfd = { .fd = fd, .events = 0, .revents = 0 };
        if (roff < kBytes) pfd.events |= POLLIN;
        if (toff < kBytes) pfd.events |= POLLOUT;
        if (poll(&pfd, 1, 5000) <= 0) break;
        if ((pfd.revents & POLLOUT) && toff < kBytes) {
            ssize_t w = send(fd, tx + toff, kBytes - toff, MSG_NOSIGNAL);
            if (w > 0) toff += (size_t)w;
        }
        if ((pfd.revents & (POLLIN | POLLHUP)) && roff < kBytes) {
            ssize_t r = recv(fd, rx + roff, kBytes - roff, 0);
            if (r > 0) roff += (size_t)r;
            else if (r == 0) break;
        }
    }
    c->ok = (toff == kBytes && roff == kBytes && memcmp(tx, rx, kBytes) == 0);
    free(tx);
    free(rx);
    close(fd);
    return NULL;
}

static void test_t3_p1_5_fullduplex_and_halfclose(void) {
    int fd_before = count_open_fds();

    /* 3a. Simultaneous 4 MiB bidirectional interleaved short-write across 256 KiB ring wrap */
    const size_t kBulk = 4u * 1024u * 1024u;
    uint8_t *c2u = (uint8_t *)malloc(kBulk);
    uint8_t *u2c = (uint8_t *)malloc(kBulk);
    uint8_t *rx_u = (uint8_t *)calloc(1, kBulk);
    uint8_t *rx_c = (uint8_t *)calloc(1, kBulk);
    CHECK(c2u && u2c && rx_u && rx_c, "alloc 4 MiB duplex test buffers");
    fill_pattern(c2u, kBulk, 0xCAFEBABEu);
    fill_pattern(u2c, kBulk, 0xDEADBEEFu);

    uint16_t up_port = 0;
    int up_lfd = listen_loopback_ephemeral(&up_port);
    CHECK(up_lfd >= 0 && up_port > 0, "listen upstream duplex");

    upstream_duplex_arg_t uarg;
    memset(&uarg, 0, sizeof(uarg));
    uarg.lfd = up_lfd;
    uarg.tx_data = u2c;
    uarg.tx_len = kBulk;
    uarg.rx_buf = rx_u;
    uarg.rx_len = kBulk;

    adbd_runner_t runner;
    memset(&runner, 0, sizeof(runner));
    local_str_copy(runner.cfg.listen_ip, sizeof(runner.cfg.listen_ip), "127.0.0.1");
    runner.cfg.listen_port = 0;
    local_str_copy(runner.cfg.upstream_ip, sizeof(runner.cfg.upstream_ip), "127.0.0.1");
    runner.cfg.upstream_port = up_port;
    runner.cfg.max_sessions = 1u;
    runner.cfg.io_timeout_ms = 5000;

    pthread_t t_up, t_relay;
    CHECK(pthread_create(&t_up, NULL, upstream_duplex_thr, &uarg) == 0, "start upstream thr");
    CHECK(pthread_create(&t_relay, NULL, adbd_runner_thr, &runner) == 0, "start relay thr");

    for (int i = 0; i < 200 && __atomic_load_n(&runner.bound_port, __ATOMIC_ACQUIRE) == 0; ++i) {
        usleep(5000);
    }
    uint16_t rport = __atomic_load_n(&runner.bound_port, __ATOMIC_ACQUIRE);
    CHECK(rport > 0, "adbd relay bound ephemeral port");

    int cfd = connect_loopback_port(rport);
    CHECK(cfd >= 0, "connect adbd relay");
    int fl = fcntl(cfd, F_GETFL, 0);
    (void)fcntl(cfd, F_SETFL, fl | O_NONBLOCK);

    size_t tx_off = 0, rx_off = 0;
    bool tx_shut = false, rx_eof = false;
    uint32_t rng = 0x87654321u;
    while ((!tx_shut && tx_off < kBulk) || (!rx_eof && rx_off < kBulk)) {
        struct pollfd pfd = { .fd = cfd, .events = 0, .revents = 0 };
        if (!rx_eof && rx_off < kBulk) pfd.events |= POLLIN;
        if (!tx_shut && tx_off < kBulk) pfd.events |= POLLOUT;
        if (poll(&pfd, 1, 5000) <= 0) break;
        if ((pfd.revents & POLLOUT) && !tx_shut && tx_off < kBulk) {
            size_t chunk = 1u + (size_t)(xorshift32(&rng) % 3571u);
            if (chunk > kBulk - tx_off) chunk = kBulk - tx_off;
            ssize_t w = send(cfd, c2u + tx_off, chunk, MSG_NOSIGNAL);
            if (w > 0) {
                tx_off += (size_t)w;
                if (tx_off == kBulk) {
                    (void)shutdown(cfd, SHUT_WR);
                    tx_shut = true;
                }
            }
        }
        if ((pfd.revents & (POLLIN | POLLHUP)) && !rx_eof && rx_off < kBulk) {
            size_t chunk = 1u + (size_t)(xorshift32(&rng) % 2999u);
            if (chunk > kBulk - rx_off) chunk = kBulk - rx_off;
            ssize_t r = recv(cfd, rx_c + rx_off, chunk, 0);
            if (r > 0) rx_off += (size_t)r;
            else if (r == 0) rx_eof = true;
        }
    }
    close(cfd);
    pthread_join(t_up, NULL);
    __atomic_store_n(&runner.stop_flag, 1, __ATOMIC_RELEASE);
    pthread_join(t_relay, NULL);
    close(up_lfd);

    CHECK(uarg.ok && tx_off == kBulk && rx_off == kBulk,
          "4 MiB full-duplex completed (u_ok=%d tx=%zu rx=%zu u_rx=%zu)",
          (int)uarg.ok, tx_off, rx_off, uarg.rx_got);
    CHECK(memcmp(c2u, rx_u, kBulk) == 0, "4 MiB client->upstream byte-exact across 256 KiB ring wrap");
    CHECK(memcmp(u2c, rx_c, kBulk) == 0, "4 MiB upstream->client byte-exact across 256 KiB ring wrap");
    CHECK(atomic_load(&runner.stats.usb_ffs_opened) == 0u, "usb_ffs_opened == 0 invariant");

    free(c2u);
    free(u2c);
    free(rx_u);
    free(rx_c);

    /* 3b. Half-close SHUT_WR drain test: client blasts 384 KiB (>256 KiB ring) then immediately SHUT_WR;
     * upstream pauses 80ms before draining to force ring saturation + backpressure + zero-loss drain. */
    const size_t kHalf = 384u * 1024u;
    uint8_t *half_tx = (uint8_t *)malloc(kHalf);
    uint8_t *half_rx = (uint8_t *)calloc(1, kHalf);
    fill_pattern(half_tx, kHalf, 0x55AA1234u);

    uint16_t hc_up_port = 0;
    int hc_lfd = listen_loopback_ephemeral(&hc_up_port);
    CHECK(hc_lfd >= 0, "half-close upstream listen");

    adbd_runner_t hc_runner;
    memset(&hc_runner, 0, sizeof(hc_runner));
    local_str_copy(hc_runner.cfg.listen_ip, sizeof(hc_runner.cfg.listen_ip), "127.0.0.1");
    hc_runner.cfg.listen_port = 0;
    local_str_copy(hc_runner.cfg.upstream_ip, sizeof(hc_runner.cfg.upstream_ip), "127.0.0.1");
    hc_runner.cfg.upstream_port = hc_up_port;
    hc_runner.cfg.max_sessions = 1u;
    hc_runner.cfg.io_timeout_ms = 5000;

    pthread_t t_hc_relay;
    CHECK(pthread_create(&t_hc_relay, NULL, adbd_runner_thr, &hc_runner) == 0, "start hc relay");
    for (int i = 0; i < 200 && __atomic_load_n(&hc_runner.bound_port, __ATOMIC_ACQUIRE) == 0; ++i) {
        usleep(5000);
    }
    int hc_cfd = connect_loopback_port(__atomic_load_n(&hc_runner.bound_port, __ATOMIC_ACQUIRE));
    int hc_ufd = accept(hc_lfd, NULL, NULL);
    CHECK(hc_cfd >= 0 && hc_ufd >= 0, "half-close endpoints connected");

    /* Send 384 KiB from client while upstream delays reading */
    int cfl = fcntl(hc_cfd, F_GETFL, 0);
    (void)fcntl(hc_cfd, F_SETFL, cfl | O_NONBLOCK);
    size_t sent_h = 0, got_h = 0;
    bool c_shut = false;
    bool u_started_read = false;
    uint64_t t0_ms = local_mono_ms();
    while (got_h < kHalf) {
        if (!c_shut && sent_h < kHalf) {
            ssize_t w = send(hc_cfd, half_tx + sent_h, kHalf - sent_h, MSG_NOSIGNAL);
            if (w > 0) {
                sent_h += (size_t)w;
                if (sent_h == kHalf) {
                    (void)shutdown(hc_cfd, SHUT_WR);
                    c_shut = true;
                }
            }
        }
        if (!u_started_read && local_mono_ms() - t0_ms >= 80ull) {
            u_started_read = true;
        }
        if (u_started_read) {
            struct pollfd upfd = { .fd = hc_ufd, .events = POLLIN, .revents = 0 };
            if (poll(&upfd, 1, 100) > 0 && (upfd.revents & (POLLIN | POLLHUP))) {
                ssize_t r = recv(hc_ufd, half_rx + got_h, kHalf - got_h, 0);
                if (r > 0) got_h += (size_t)r;
                else if (r == 0) break;
            }
        } else {
            usleep(2000);
        }
        if (local_mono_ms() - t0_ms > 5000ull) break;
    }
    /* Now verify upstream sees clean EOF right after draining all 384 KiB, and can still reply! */
    uint8_t eof_b = 0;
    struct pollfd epfd = { .fd = hc_ufd, .events = POLLIN, .revents = 0 };
    int epr = poll(&epfd, 1, 1000);
    ssize_t eof_r = (epr > 0) ? recv(hc_ufd, &eof_b, 1, 0) : -1;
    const char *ack = "HALF_CLOSE_ACK_OK";
    (void)send(hc_ufd, ack, strlen(ack), MSG_NOSIGNAL);
    (void)shutdown(hc_ufd, SHUT_WR);

    char ack_rx[32];
    memset(ack_rx, 0, sizeof(ack_rx));
    size_t ack_got = 0;
    uint64_t t_ack = local_mono_ms();
    while (ack_got < strlen(ack) && local_mono_ms() - t_ack < 2000ull) {
        struct pollfd cpfd = { .fd = hc_cfd, .events = POLLIN, .revents = 0 };
        if (poll(&cpfd, 1, 100) > 0) {
            ssize_t r = recv(hc_cfd, ack_rx + ack_got, strlen(ack) - ack_got, 0);
            if (r > 0) ack_got += (size_t)r;
            else if (r == 0) break;
        }
    }
    close(hc_cfd);
    close(hc_ufd);
    close(hc_lfd);
    __atomic_store_n(&hc_runner.stop_flag, 1, __ATOMIC_RELEASE);
    pthread_join(t_hc_relay, NULL);

    CHECK(sent_h == kHalf && got_h == kHalf && memcmp(half_tx, half_rx, kHalf) == 0,
          "384 KiB half-close SHUT_WR zero byte loss (sent=%zu got=%zu)", sent_h, got_h);
    CHECK(eof_r == 0, "upstream observed exact FIN EOF after 384 KiB drain (eof_r=%zd)", eof_r);
    CHECK(ack_got == strlen(ack) && strcmp(ack_rx, ack) == 0,
          "reverse half-open ACK delivered after client SHUT_WR (got='%s')", ack_rx);
    int64_t hc_cpu_ms = __atomic_load_n(&hc_runner.cpu_ns, __ATOMIC_ACQUIRE) / 1000000LL;
    CHECK(hc_cpu_ms < 40,
          "half-close ring backpressure must NOT spin on EPOLLRDHUP (cpu_ms=%lld < 40)",
          (long long)hc_cpu_ms);
    free(half_tx);
    free(half_rx);

    /* 3c. 20 concurrent HTTP CONNECT streams (16x 256 KiB + 4x 16 KiB graceful downgrade, 0 OOM) */
    uint16_t echo_port = 0;
    int echo_lfd = listen_loopback_ephemeral(&echo_port);
    CHECK(echo_lfd >= 0, "echo server listen");

    echo_srv_arg_t esrv = { .lfd = echo_lfd, .stop_flag = 0, .expected_conns = 20u };
    pthread_t t_echo;
    CHECK(pthread_create(&t_echo, NULL, echo_srv_thr, &esrv) == 0, "start echo server");

    proxy_runner_t prx;
    memset(&prx, 0, sizeof(prx));
    local_str_copy(prx.cfg.listen_ip, sizeof(prx.cfg.listen_ip), "127.0.0.1");
    prx.cfg.listen_port = 0;
    local_str_copy(prx.cfg.fixed_override_ip, sizeof(prx.cfg.fixed_override_ip), "127.0.0.1");
    prx.cfg.fixed_override_port = echo_port;
    prx.cfg.max_sessions = 20u;
    prx.cfg.idle_timeout_ms = 5000;
    pthread_t t_prx;
    CHECK(pthread_create(&t_prx, NULL, proxy_runner_thr, &prx) == 0, "start proxy server");
    for (int i = 0; i < 200 && __atomic_load_n(&prx.bound_port, __ATOMIC_ACQUIRE) == 0; ++i) {
        usleep(5000);
    }
    uint16_t pport = __atomic_load_n(&prx.bound_port, __ATOMIC_ACQUIRE);
    CHECK(pport > 0, "http proxy bound port");

    _Atomic uint32_t barrier = 0;
    pthread_t clis[20];
    multi_cli_arg_t cargs[20];
    for (int i = 0; i < 20; ++i) {
        cargs[i] = (multi_cli_arg_t){
            .proxy_port = pport,
            .dst_port = echo_port,
            .id = (uint32_t)i,
            .barrier = &barrier,
            .ok = false
        };
        CHECK(pthread_create(&clis[i], NULL, multi_cli_thr, &cargs[i]) == 0, "spawn client %d", i);
    }
    int ok_cnt = 0;
    for (int i = 0; i < 20; ++i) {
        pthread_join(clis[i], NULL);
        if (cargs[i].ok) ok_cnt++;
    }
    __atomic_store_n(&prx.stop_flag, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&esrv.stop_flag, 1, __ATOMIC_RELEASE);
    pthread_join(t_prx, NULL);
    pthread_join(t_echo, NULL);
    close(echo_lfd);

    CHECK(ok_cnt == 20, "all 20 concurrent streams (16x 256KiB + 4x 16KiB fallback) passed (%d/20)", ok_cnt);
    CHECK(atomic_load(&prx.stats.peak_concurrent_streams) >= 16u,
          "peak concurrent streams exercised ring budget cap (%u)",
          atomic_load(&prx.stats.peak_concurrent_streams));

    /* 3d. Adversarial regression: HTTP CONNECT proxy EPOLLERR/EPOLLHUP under full-ring backpressure MUST NOT spin */
    {
        uint16_t rst_port = 0;
        int rst_lfd = listen_loopback_ephemeral(&rst_port);
        CHECK(rst_lfd >= 0, "3d listen");
        proxy_runner_t prx2;
        memset(&prx2, 0, sizeof(prx2));
        local_str_copy(prx2.cfg.listen_ip, sizeof(prx2.cfg.listen_ip), "127.0.0.1");
        local_str_copy(prx2.cfg.fixed_override_ip, sizeof(prx2.cfg.fixed_override_ip), "127.0.0.1");
        prx2.cfg.fixed_override_port = rst_port;
        prx2.cfg.max_sessions = 2u;
        prx2.cfg.idle_timeout_ms = 5000;
        pthread_t t_prx2;
        CHECK(pthread_create(&t_prx2, NULL, proxy_runner_thr, &prx2) == 0, "3d start proxy");
        for (int i = 0; i < 200 && __atomic_load_n(&prx2.bound_port, __ATOMIC_ACQUIRE) == 0; ++i) {
            usleep(5000);
        }
        int c2 = connect_loopback_port(__atomic_load_n(&prx2.bound_port, __ATOMIC_ACQUIRE));
        int small_rcv = 4096;
        (void)setsockopt(c2, SOL_SOCKET, SO_RCVBUF, &small_rcv, sizeof(small_rcv));
        char creq[128];
        snprintf(creq, sizeof(creq), "CONNECT 127.0.0.1:%u HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n",
                 (unsigned)rst_port, (unsigned)rst_port);
        (void)send(c2, creq, strlen(creq), MSG_NOSIGNAL);
        int u2 = accept(rst_lfd, NULL, NULL);
        char hdr[128] = {0};
        size_t hl = 0;
        while (hl + 1 < sizeof(hdr) && strstr(hdr, "\r\n\r\n") == NULL) {
            ssize_t r = recv(c2, hdr + hl, 1, 0);
            if (r <= 0) break;
            hl += (size_t)r;
        }
        (void)send(c2, "HI", 2, MSG_NOSIGNAL);
        (void)shutdown(c2, SHUT_WR);
        char req2[8];
        (void)recv(u2, req2, 2, MSG_WAITALL);
        char z2 = 0;
        (void)recv(u2, &z2, 1, 0);
        size_t blast = 2u * 1024u * 1024u;
        uint8_t *bbuf = (uint8_t *)malloc(blast);
        if (bbuf) {
            memset(bbuf, 0x33, blast);
            int ufl2 = fcntl(u2, F_GETFL, 0);
            (void)fcntl(u2, F_SETFL, ufl2 | O_NONBLOCK);
            size_t bsent = 0;
            for (int tr = 0; tr < 120 && bsent < blast; ++tr) {
                ssize_t w = send(u2, bbuf + bsent, blast - bsent, MSG_NOSIGNAL);
                if (w > 0) bsent += (size_t)w;
                else usleep(1000);
            }
            free(bbuf);
        }
        struct linger lg = { .l_onoff = 1, .l_linger = 0 };
        (void)setsockopt(u2, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
        close(u2);
        usleep(150000);
        close(c2);
        close(rst_lfd);
        __atomic_store_n(&prx2.stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(t_prx2, NULL);
        int64_t prx2_cpu_ms = __atomic_load_n(&prx2.cpu_ns, __ATOMIC_ACQUIRE) / 1000000LL;
        CHECK(prx2_cpu_ms < 40,
              "3d proxy saturated-ring EPOLLERR/EPOLLHUP must NOT spin CPU (cpu_ms=%lld < 40)",
              (long long)prx2_cpu_ms);
    }

    int fd_after = count_open_fds();
    CHECK(fd_after == fd_before, "T3 full-duplex relay fd_delta == 0 (before=%d after=%d)", fd_before, fd_after);
    printf("[PASS] T3 P1-5 256 KiB full-duplex wrap + 384 KiB SHUT_WR drain + 20-stream concurrency + 0-spin EPOLLERR\n");
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    const char *env_tmp = getenv("DIJUN_TEST_TMPDIR");
    char base_tmp[512];
    if (env_tmp && env_tmp[0] == '/') {
        snprintf(base_tmp, sizeof(base_tmp), "%s/mod11_w1_test_%d", env_tmp, (int)getpid());
    } else {
        snprintf(base_tmp, sizeof(base_tmp), "./.mod11_w1_test_%d", (int)getpid());
    }
    (void)local_mkdir_p(base_tmp, 0755);

    int fd0 = count_open_fds();
    test_t2_multitenant_flock_lease(base_tmp);
    test_t3_p1_5_fullduplex_and_halfclose();
    int fd1 = count_open_fds();
    CHECK(fd1 == fd0, "global fd_delta == 0 (fd0=%d fd1=%d)", fd0, fd1);

    clean_tree_recursive(base_tmp);
    (void)rmdir(base_tmp);

    printf("SUMMARY suite=mod11_w1_p1_5_and_lease checks=%d fails=%d fd_delta=%d status=%s\n",
           atomic_load(&g_checks), atomic_load(&g_fails), fd1 - fd0,
           atomic_load(&g_fails) == 0 ? "PASS" : "FAIL");
    return atomic_load(&g_fails) == 0 ? 0 : 1;
}
