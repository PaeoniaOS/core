/* SPDX-License-Identifier: Apache-2.0
 * dijun_seaaudio_worker.c - Dedicated Isolated Sidecar Worker Process
 * (/vendor/bin/dijun_seaaudio_worker) hosting libRecordCNN.so (seaaudio.v1).
 *
 * Isolation guarantees (Wave H4 B-11):
 *   1. Isolates libc++_shared.so (402 strong clashes vs platform libc++.so) and
 *      libxnn.so -> libNPURuntime.so / libmnne_crypto.so (/dev/hpc-mitee-crypto)
 *      completely out of dijun_sidecar_bridge (audio.v1).
 *   2. Uses RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE and NEVER calls dlclose().
 *   3. Runs under the existing dijun_sidecar_bridge SELinux domain (zero new domains).
 *   4. Validates exact 20 ms frame byte_len and SCM_RIGHTS memfd size bounds; closes
 *      every received memfd immediately after processing (fd_delta == 0).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_seaaudio_protocol.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define SEA_WORKER_MAX_CLIENTS 8u

typedef void *(*fn_mirecord_init_t)(const char *model_path, int sample_rate,
                                    int channels, int bit_width_flags);
typedef void  (*fn_mirecord_process_t)(void *handle, const void *in_buf,
                                       void *out_buf, size_t byte_len);
typedef void  (*fn_mirecord_deinit_t)(void *handle);

struct dijun_sea_worker {
    int                   listen_fd;
    int                   clients[SEA_WORKER_MAX_CLIENTS];
    uid_t                 client_uids[SEA_WORKER_MAX_CLIENTS];
    bool                  restrict_single_uid;
    uid_t                 allowed_single_uid;
    char                  sock_path[256];
    char                  lib_path[256];
    char                  model_path[256];
    void                 *dl_handle; /* NEVER dlclose()d (RTLD_NODELETE) */
    fn_mirecord_init_t    fn_init;
    fn_mirecord_process_t fn_process;
    fn_mirecord_deinit_t  fn_deinit;
    void                 *rec_handle;
    bool                  lib_loaded;
    bool                  model_loaded;
    uint32_t              sample_rate;
    uint32_t              channels;
    uint32_t              bit_width_flags;
    uint32_t              backend_active;
    int32_t               last_err;
    uint64_t              frames_processed;
    uint64_t              frames_fallback;
    uint32_t              last_frame_us;
    uint32_t              rtf_q16;
    volatile int          stop_flag;
};

static uint64_t sea_mono_us(void)
{
    struct timespec ts = { 0, 0 };
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)(ts.tv_nsec / 1000l);
}

static uint32_t sea_read_rss_kib(void)
{
    FILE *fp = fopen("/proc/self/statm", "r");
    if (!fp) return 0u;
    unsigned long size_pg = 0ul, res_pg = 0ul;
    int ok = fscanf(fp, "%lu %lu", &size_pg, &res_pg);
    fclose(fp);
    if (ok != 2) return 0u;
    long pgsz = sysconf(_SC_PAGESIZE);
    if (pgsz <= 0) pgsz = 4096;
    return (uint32_t)((res_pg * (unsigned long)pgsz) / 1024ul);
}

static void sea_fill_state(const struct dijun_sea_worker *w, struct dijun_seaaudio_state_v1 *st)
{
    memset(st, 0, sizeof(*st));
    st->version = 1u;
    st->active_track = (w->model_loaded && w->rec_handle)
                           ? DIJUN_B11_ACTIVE_TRACK_B
                           : DIJUN_B11_ACTIVE_TRACK_OFF;
    st->worker_alive = 1u;
    st->worker_pid = (uint32_t)getpid();
    st->lib_loaded = w->lib_loaded ? 1u : 0u;
    st->model_loaded = w->model_loaded ? 1u : 0u;
    st->backend_active = w->backend_active;
    st->last_err = w->last_err;
    st->frames_processed = w->frames_processed;
    st->frames_fallback = w->frames_fallback;
    st->last_frame_us = w->last_frame_us;
    st->rtf_q16 = w->rtf_q16;
    st->rss_kib = sea_read_rss_kib();
}

static int sea_send_msg(int fd, const struct dijun_sea_ipc_hdr *hdr, const void *payload)
{
    struct iovec iov[2];
    iov[0].iov_base = (void *)hdr;
    iov[0].iov_len = sizeof(*hdr);
    size_t n_iov = 1u;
    if (payload && hdr->payload_len > 0u) {
        iov[1].iov_base = (void *)payload;
        iov[1].iov_len = hdr->payload_len;
        n_iov = 2u;
    }
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = n_iov;
    ssize_t sn = sendmsg(fd, &msg, MSG_NOSIGNAL);
    return (sn == (ssize_t)(sizeof(*hdr) + (n_iov == 2u ? hdr->payload_len : 0u))) ? 0 : -EIO;
}

static bool sea_uid_allowed(const struct dijun_sea_worker *w, uid_t uid)
{
    if (w && w->restrict_single_uid) {
        return uid == w->allowed_single_uid;
    }
    return (uid == 0u || uid == 1000u || uid == 1041u || uid == 3127u || uid == geteuid());
}

static bool sea_uid_can_stop(const struct dijun_sea_worker *w, uid_t uid)
{
    if (w && w->restrict_single_uid) {
        return uid == w->allowed_single_uid;
    }
    return (uid == 0u || uid == 1041u || uid == geteuid());
}

static ssize_t sea_recv_msg(int fd, void *buf, size_t cap, int *out_fd)
{
    if (out_fd) *out_fd = -1;
    struct iovec iov = { .iov_base = buf, .iov_len = cap };
    char cbuf[CMSG_SPACE(sizeof(int) * 4)];
    memset(cbuf, 0, sizeof(cbuf));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1u;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    ssize_t n;
    do {
        n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC | MSG_TRUNC);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) return n;

    int first_fd = -1;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            size_t cnt = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            int *fds = (int *)CMSG_DATA(cm);
            for (size_t i = 0u; i < cnt; i++) {
                if (first_fd < 0) first_fd = fds[i];
                else close(fds[i]);
            }
        }
    }
    /* Reject truncated datagrams or ancillary control buffers and close all received FDs */
    if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 || (size_t)n > cap) {
        if (first_fd >= 0) close(first_fd);
        return -EMSGSIZE;
    }
    if (out_fd) *out_fd = first_fd;
    else if (first_fd >= 0) close(first_fd);
    return n;
}

static int sea_load_lib(struct dijun_sea_worker *w)
{
    if (w->lib_loaded) return 0;
    if (dijun_sea_is_forbidden_lib_path(w->lib_path)) {
        w->last_err = -EPERM;
        return -EPERM;
    }
    /* Prefer XNN CPU backend by default to avoid missing NPU/MITEE nodes failing startup */
    (void)setenv("XNN_BACKEND", "CPU", 0);
    void *h = dlopen(w->lib_path, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    if (!h) {
        w->last_err = -ENOENT;
        return -ENOENT;
    }
    w->dl_handle = h;
    w->fn_init = (fn_mirecord_init_t)dlsym(h, "mirecord_api_init");
    w->fn_process = (fn_mirecord_process_t)dlsym(h, "mirecord_api_process");
    w->fn_deinit = (fn_mirecord_deinit_t)dlsym(h, "mirecord_api_deinit");
    if (!w->fn_init || !w->fn_process || !w->fn_deinit) {
        w->last_err = -ELIBBAD;
        return -ELIBBAD;
    }
    w->lib_loaded = true;
    return 0;
}

static void sea_close_model(struct dijun_sea_worker *w)
{
    if (w->rec_handle && w->fn_deinit) {
        w->fn_deinit(w->rec_handle);
    }
    w->rec_handle = NULL;
    w->model_loaded = false;
    w->backend_active = 0u;
}

static int sea_configure(struct dijun_sea_worker *w, const struct dijun_sea_cfg_req *req)
{
    if (!req) return -EINVAL;
    uint32_t fsamp = dijun_sea_frame_samples_20ms(req->sample_rate);
    uint32_t bps = dijun_sea_bit_width_bytes(req->bit_width_flags);
    if (fsamp == 0u || (req->channels != 1u && req->channels != 2u) || bps == 0u) {
        w->last_err = -EINVAL;
        return -EINVAL;
    }
    if (req->backend_pref > 3u) {
        w->last_err = -EINVAL;
        return -EINVAL;
    }
    int lrc = sea_load_lib(w);
    if (lrc != 0) return lrc;

    const char *mpath = w->model_path;
    char req_mpath[DIJUN_SEAAUDIO_MODEL_PATH_MAX];
    if (req->model_path_len > 0u) {
        if (req->model_path_len >= sizeof(req_mpath)) {
            w->last_err = -ENAMETOOLONG;
            return -ENAMETOOLONG;
        }
        memcpy(req_mpath, req->model_path, req->model_path_len);
        req_mpath[req->model_path_len] = '\0';
        mpath = req_mpath;
    }
    if (access(mpath, R_OK) != 0) {
        sea_close_model(w);
        w->last_err = -ENOENT;
        return -ENOENT;
    }

    bool force_reload = (req->flags & 1u) != 0u;
    if (!force_reload && w->model_loaded &&
        w->sample_rate == req->sample_rate &&
        w->channels == req->channels &&
        w->bit_width_flags == req->bit_width_flags &&
        strcmp(w->model_path, mpath) == 0) {
        return 0;
    }

    sea_close_model(w);
    void *handle = w->fn_init(mpath, (int)req->sample_rate, (int)req->channels,
                              (int)req->bit_width_flags);
    if (!handle) {
        w->last_err = -EIO;
        return -EIO;
    }
    w->rec_handle = handle;
    w->model_loaded = true;
    w->sample_rate = req->sample_rate;
    w->channels = req->channels;
    w->bit_width_flags = req->bit_width_flags;
    w->backend_active = (req->backend_pref == 0u) ? 1u : req->backend_pref;
    snprintf(w->model_path, sizeof(w->model_path), "%s", mpath);
    w->last_err = 0;
    return 0;
}

static void sea_handle_client(struct dijun_sea_worker *w, int cfd, uid_t peer_uid,
                              uint8_t *rx_buf, size_t rx_cap)
{
    int mfd = -1;
    ssize_t n = sea_recv_msg(cfd, rx_buf, rx_cap, &mfd);
    if (n == -EMSGSIZE) {
        if (mfd >= 0) close(mfd);
        struct dijun_sea_ipc_hdr eresp;
        memset(&eresp, 0, sizeof(eresp));
        eresp.magic = DIJUN_SEAAUDIO_IPC_MAGIC;
        eresp.version = DIJUN_SEAAUDIO_IPC_VERSION;
        eresp.status = -EMSGSIZE;
        (void)sea_send_msg(cfd, &eresp, NULL);
        return;
    }
    if (n <= 0) {
        if (mfd >= 0) close(mfd);
        return;
    }
    if ((size_t)n < sizeof(struct dijun_sea_ipc_hdr)) {
        if (mfd >= 0) close(mfd);
        return;
    }

    struct dijun_sea_ipc_hdr req, resp;
    memcpy(&req, rx_buf, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    resp.magic = DIJUN_SEAAUDIO_IPC_MAGIC;
    resp.version = DIJUN_SEAAUDIO_IPC_VERSION;
    resp.opcode = req.opcode;
    resp.req_id = req.req_id;

    uint8_t tx_payload[sizeof(struct dijun_seaaudio_state_v1) > sizeof(struct dijun_sea_memfd_resp)
                           ? sizeof(struct dijun_seaaudio_state_v1)
                           : sizeof(struct dijun_sea_memfd_resp)];
    memset(tx_payload, 0, sizeof(tx_payload));

    if (req.magic != DIJUN_SEAAUDIO_IPC_MAGIC || req.version != DIJUN_SEAAUDIO_IPC_VERSION ||
        sizeof(req) + req.payload_len > (size_t)n) {
        if (mfd >= 0) close(mfd);
        resp.status = -EPROTO;
        (void)sea_send_msg(cfd, &resp, NULL);
        return;
    }

    const uint8_t *rpay = rx_buf + sizeof(req);
    int rc = 0;

    switch (req.opcode) {
    case DIJUN_SEA_OP_PING:
    case DIJUN_SEA_OP_GET_STATE: {
        struct dijun_seaaudio_state_v1 st;
        sea_fill_state(w, &st);
        memcpy(tx_payload, &st, sizeof(st));
        resp.payload_len = sizeof(st);
        break;
    }
    case DIJUN_SEA_OP_CONFIGURE: {
        if (req.payload_len != sizeof(struct dijun_sea_cfg_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_sea_cfg_req creq;
        memcpy(&creq, rpay, sizeof(creq));
        rc = sea_configure(w, &creq);
        struct dijun_seaaudio_state_v1 st;
        sea_fill_state(w, &st);
        memcpy(tx_payload, &st, sizeof(st));
        resp.payload_len = sizeof(st);
        break;
    }
    case DIJUN_SEA_OP_PROCESS_MEMFD: {
        if (req.payload_len != sizeof(struct dijun_sea_memfd_req) || mfd < 0) {
            rc = -EINVAL;
            break;
        }
        struct dijun_sea_memfd_req mreq;
        memcpy(&mreq, rpay, sizeof(mreq));
        struct stat st;
        if (fstat(mfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
            (size_t)st.st_size > DIJUN_SEAAUDIO_MAX_MEMFD_BYTES) {
            rc = -EINVAL;
            break;
        }
        /* Require F_SEAL_SHRINK so peer cannot truncate the memfd mid-process and trigger SIGBUS */
        int seals = fcntl(mfd, F_GET_SEALS);
        if (seals < 0 || (seals & F_SEAL_SHRINK) == 0) {
            rc = -EPERM;
            break;
        }
        uint32_t fsamp = dijun_sea_frame_samples_20ms(mreq.sample_rate);
        uint32_t bps = dijun_sea_bit_width_bytes(w->bit_width_flags ? w->bit_width_flags : 16u);
        size_t need = (size_t)mreq.frame_bytes;
        if (need == 0u || need > (size_t)st.st_size) {
            rc = -EINVAL;
            break;
        }
        void *map = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
        if (map == MAP_FAILED) {
            rc = -ENOMEM;
            break;
        }
        struct dijun_sea_memfd_resp mresp;
        memset(&mresp, 0, sizeof(mresp));
        size_t expected = (size_t)fsamp * (size_t)mreq.channels * (size_t)bps;
        uint64_t t0 = sea_mono_us();
        if (!w->model_loaded || !w->rec_handle || !w->fn_process ||
            mreq.sample_rate != w->sample_rate ||
            mreq.channels != w->channels ||
            need != expected) {
            /* Fail-open passthrough keeps recording stream unbroken */
            mresp.fallback_used = 1u;
            mresp.out_bytes = (uint32_t)need;
            w->frames_fallback += fsamp;
        } else {
            uint8_t out_stage[65536];
            if (need > sizeof(out_stage)) {
                munmap(map, (size_t)st.st_size);
                rc = -EMSGSIZE;
                break;
            }
            w->fn_process(w->rec_handle, map, out_stage, need);
            memcpy(map, out_stage, need);
            mresp.out_bytes = (uint32_t)need;
            w->frames_processed += fsamp;
        }
        uint32_t dt = (uint32_t)(sea_mono_us() - t0);
        mresp.proc_us = dt;
        w->last_frame_us = dt;
        w->rtf_q16 = (uint32_t)(((uint64_t)dt << 16) / 20000ull);
        munmap(map, (size_t)st.st_size);
        memcpy(tx_payload, &mresp, sizeof(mresp));
        resp.payload_len = sizeof(mresp);
        break;
    }
    case DIJUN_SEA_OP_STOP:
        if (!sea_uid_can_stop(w, peer_uid)) {
            rc = -EPERM;
            break;
        }
        sea_close_model(w);
        __atomic_store_n(&w->stop_flag, 1, __ATOMIC_RELEASE);
        break;
    default:
        rc = -ENOTSUP;
        break;
    }

    if (mfd >= 0) close(mfd);
    resp.status = rc;
    (void)sea_send_msg(cfd, &resp, resp.payload_len ? tx_payload : NULL);
}

static volatile sig_atomic_t g_sea_stop = 0;

static void on_sea_sig(int sig)
{
    (void)sig;
    g_sea_stop = 1;
}

int main(int argc, char **argv)
{
    const char *sock_path = DIJUN_SEAAUDIO_SOCK_PATH;
    const char *env_lib = getenv("DIJUN_SEAAUDIO_LIB_PATH");
    const char *env_model = getenv("DIJUN_SEAAUDIO_MODEL_PATH");
    const char *lib_path = (env_lib && env_lib[0]) ? env_lib : DIJUN_SEAAUDIO_LIB_DEFAULT;
    const char *model_path = (env_model && env_model[0]) ? env_model : DIJUN_SEAAUDIO_MODEL_DEFAULT;
    bool probe_only = false;
    bool restrict_single_uid = false;
    uid_t allowed_single_uid = 0u;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--lib") == 0 && i + 1 < argc) {
            lib_path = argv[++i];
        } else if (strcmp(argv[i], "--model") == 0 && i + 1 < argc) {
            model_path = argv[++i];
        } else if (strcmp(argv[i], "--probe") == 0) {
            probe_only = true;
        } else if (strcmp(argv[i], "--allowed-uid") == 0 && i + 1 < argc) {
            /* Non-root test hook only: root production always enforces the built-in whitelist */
            if (geteuid() != 0u) {
                char *ep = NULL;
                unsigned long u = strtoul(argv[++i], &ep, 10);
                if (ep && *ep == '\0') {
                    restrict_single_uid = true;
                    allowed_single_uid = (uid_t)u;
                }
            } else {
                i++;
            }
        }
    }

    struct dijun_sea_worker w;
    memset(&w, 0, sizeof(w));
    w.listen_fd = -1;
    w.restrict_single_uid = restrict_single_uid;
    w.allowed_single_uid = allowed_single_uid;
    for (size_t i = 0u; i < SEA_WORKER_MAX_CLIENTS; i++) w.clients[i] = -1;
    snprintf(w.sock_path, sizeof(w.sock_path), "%s", sock_path);
    snprintf(w.lib_path, sizeof(w.lib_path), "%s", lib_path);
    snprintf(w.model_path, sizeof(w.model_path), "%s", model_path);

    if (probe_only) {
        int lrc = sea_load_lib(&w);
        int m_ok = (access(w.model_path, R_OK) == 0) ? 1 : 0;
        printf("SEAAUDIO_PROBE rc=%d lib_loaded=%d model_ok=%d rss_kib=%u\n",
               lrc, w.lib_loaded ? 1 : 0, m_ok, sea_read_rss_kib());
        return (lrc == 0 && m_ok == 1) ? 0 : 1;
    }

    signal(SIGINT, on_sea_sig);
    signal(SIGTERM, on_sea_sig);
    signal(SIGPIPE, SIG_IGN);

    if (strlen(w.sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return 1;
    }
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) return 1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", w.sock_path);
    (void)unlink(w.sock_path);
    /* Atomic owner-only bind via umask(0077) so socket never exposes a world-accessible window */
    mode_t prev_um = umask(0077);
    int brc = bind(lfd, (const struct sockaddr *)&addr, sizeof(addr));
    int berr = errno;
    (void)umask(prev_um);
    if (brc != 0) {
        errno = berr;
        close(lfd);
        return 1;
    }
    if (chmod(w.sock_path, 0660) != 0) {
        close(lfd);
        (void)unlink(w.sock_path);
        return 1;
    }
    if (listen(lfd, 8) != 0) {
        close(lfd);
        (void)unlink(w.sock_path);
        return 1;
    }
    w.listen_fd = lfd;

    uint8_t rx_buf[4096];
    while (!g_sea_stop && !__atomic_load_n(&w.stop_flag, __ATOMIC_ACQUIRE)) {
        struct pollfd pfds[1u + SEA_WORKER_MAX_CLIENTS];
        size_t idx_map[SEA_WORKER_MAX_CLIENTS];
        nfds_t nfds = 0u;
        pfds[nfds].fd = w.listen_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
        for (size_t i = 0u; i < SEA_WORKER_MAX_CLIENTS; i++) {
            if (w.clients[i] >= 0) {
                idx_map[nfds - 1u] = i;
                pfds[nfds].fd = w.clients[i];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
        }
        int prc = poll(pfds, nfds, 100);
        if (prc <= 0) continue;

        if (pfds[0].revents & POLLIN) {
            int cfd = accept4(w.listen_fd, NULL, NULL, SOCK_CLOEXEC);
            if (cfd >= 0) {
                struct ucred cred;
                memset(&cred, 0, sizeof(cred));
                socklen_t clen = sizeof(cred);
                if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
                    !sea_uid_allowed(&w, cred.uid)) {
                    close(cfd);
                } else {
                    bool placed = false;
                    for (size_t i = 0u; i < SEA_WORKER_MAX_CLIENTS; i++) {
                        if (w.clients[i] < 0) {
                            w.clients[i] = cfd;
                            w.client_uids[i] = cred.uid;
                            placed = true;
                            break;
                        }
                    }
                    if (!placed) close(cfd);
                }
            }
        }
        for (nfds_t k = 1u; k < nfds; k++) {
            size_t slot = idx_map[k - 1u];
            if (pfds[k].revents & POLLIN) {
                char peek_b = 0;
                ssize_t pk = recv(w.clients[slot], &peek_b, 1u, MSG_PEEK | MSG_DONTWAIT);
                if (pk <= 0) {
                    close(w.clients[slot]);
                    w.clients[slot] = -1;
                } else {
                    sea_handle_client(&w, w.clients[slot], w.client_uids[slot], rx_buf, sizeof(rx_buf));
                }
            } else if (pfds[k].revents & (POLLHUP | POLLERR | POLLNVAL)) {
                close(w.clients[slot]);
                w.clients[slot] = -1;
            }
        }
    }

    sea_close_model(&w);
    for (size_t i = 0u; i < SEA_WORKER_MAX_CLIENTS; i++) {
        if (w.clients[i] >= 0) {
            close(w.clients[i]);
            w.clients[i] = -1;
        }
    }
    close(w.listen_fd);
    (void)unlink(w.sock_path);
    /* NEVER dlclose(w.dl_handle) */
    return 0;
}
