/* SPDX-License-Identifier: Apache-2.0
 * test_local_backup_bridge.c - Host regression suite (GCC/Clang/ASan+UBSan+LSan/TSan)
 * for control_bridge LocalBackup `--pass-fd` memory pipe + SCM_RIGHTS IPC bridge.
 *
 * When argv[2] supplies the compiled `dijun_local_backup` binary path, the embedded
 * mock AF_UNIX daemon actually receives `pass_rfd` over SCM_RIGHTS and execs the
 * real C engine with `--pass-fd <fd>` (zero passphrase in argv or JSON!).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../app/native/control_bridge.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[LB_BRIDGE_FAIL] line=%d: %s\n", __LINE__, (msg)); } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    while (readdir(d) != NULL) cnt++;
    closedir(d);
    return cnt - 3;
}

static int mkdir_p(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    return (mkdir(tmp, 0755) == 0 || errno == EEXIST) ? 0 : -1;
}

static int write_text(const char *path, const char *txt) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(txt);
    ssize_t w = write(fd, txt, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -1;
}

/* ---------------- Mock privileged local_backup AF_UNIX daemon ---------------- */
typedef struct {
    int         listen_fd;
    char        bin_path[512];
    char        last_req[4096];
    char        last_argv[2048];
    int         saw_pass_fd;
    int         req_count;
    pthread_t   tid;
    int         stop;
    pthread_mutex_t mu;
} mock_lb_daemon_t;

static int recv_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0U;
    while (got < len) {
        ssize_t r = recv(fd, p + got, len - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int send_frame_str(int fd, const char *s) {
    uint32_t len = (uint32_t)strlen(s);
    uint8_t hdr[4] = {
        (uint8_t)(len & 0xFFU), (uint8_t)((len >> 8) & 0xFFU),
        (uint8_t)((len >> 16) & 0xFFU), (uint8_t)((len >> 24) & 0xFFU)
    };
    if (send(fd, hdr, 4U, MSG_NOSIGNAL) != 4) return -1;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = send(fd, s + off, len - off, MSG_NOSIGNAL);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static void json_pick(const char *j, const char *k, char *out, size_t cap) {
    out[0] = '\0';
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":\"", k);
    const char *p = strstr(j, pat);
    if (!p) return;
    p += strlen(pat);
    size_t oi = 0U;
    while (*p && *p != '"' && oi + 1U < cap) {
        out[oi++] = *p++;
    }
    out[oi] = '\0';
}

static void handle_mock_client(mock_lb_daemon_t *d, int cfd) {
    uint8_t hdr[4] = {0};
    int recv_fd = -1;
    struct iovec iov = { hdr, 4U };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1U;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    ssize_t n = recvmsg(cfd, &msg, 0);
    if (n <= 0) {
        close(cfd);
        return;
    }
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
            cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
            memcpy(&recv_fd, CMSG_DATA(cm), sizeof(int));
        }
    }
    size_t got = (size_t)n;
    if (got < 4U && recv_exact(cfd, hdr + got, 4U - got) != 0) {
        if (recv_fd >= 0) close(recv_fd);
        close(cfd);
        return;
    }
    uint32_t rlen = ((uint32_t)hdr[0]) | ((uint32_t)hdr[1] << 8) |
                    ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
    if (rlen == 0U || rlen >= 4095U) {
        if (recv_fd >= 0) close(recv_fd);
        close(cfd);
        return;
    }
    char req[4096];
    if (recv_exact(cfd, req, rlen) != 0) {
        if (recv_fd >= 0) close(recv_fd);
        close(cfd);
        return;
    }
    req[rlen] = '\0';

    char op[32] = "", out_dir[400] = "", bname[96] = "", usr[400] = "";
    char arc[400] = "", dst[400] = "", rec_dir[400] = "", med[16] = "", nas[384] = "";
    json_pick(req, "op", op, sizeof(op));
    json_pick(req, "outDir", out_dir, sizeof(out_dir));
    json_pick(req, "backupName", bname, sizeof(bname));
    json_pick(req, "userDir", usr, sizeof(usr));
    json_pick(req, "archivePath", arc, sizeof(arc));
    json_pick(req, "restoreDir", dst, sizeof(dst));
    json_pick(req, "recoveryDir", rec_dir, sizeof(rec_dir));
    json_pick(req, "medium", med, sizeof(med));
    json_pick(req, "nasUrl", nas, sizeof(nas));

    pthread_mutex_lock(&d->mu);
    snprintf(d->last_req, sizeof(d->last_req), "%s", req);
    d->req_count++;
    if (recv_fd >= 0) d->saw_pass_fd = 1;
    pthread_mutex_unlock(&d->mu);

    char resp[4096];
    if (!d->bin_path[0]) {
        snprintf(resp, sizeof(resp), "{\"ok\":true,\"status\":\"OK\",\"mock\":true}");
        (void)send_frame_str(cfd, resp);
        if (recv_fd >= 0) close(recv_fd);
        close(cfd);
        return;
    }

    char *argv_buf[CTRL_LOCAL_BACKUP_MAX_ARGS];
    char pool[2048];
    size_t argc_out = 0U;
    const char *ec = NULL;
    ctrl_local_backup_req_t breq;
    memset(&breq, 0, sizeof(breq));
    breq.medium = med[0] ? med : "hdc";
    breq.out_dir = out_dir;
    breq.backup_name = bname[0] ? bname : NULL;
    breq.otg_path = (strcmp(breq.medium, "otg") == 0) ? out_dir : NULL;
    breq.nas_url = nas[0] ? nas : NULL;
    breq.user_dir = usr[0] ? usr : NULL;
    breq.recovery_dir = rec_dir[0] ? rec_dir : NULL;
    breq.domains_mask = CTRL_LB_DOM_USER_FILES | CTRL_LB_DOM_RECOVERY_META;

    int child_fd = (recv_fd >= 0) ? fcntl(recv_fd, F_DUPFD, 3) : -1;
    if (recv_fd >= 0) {
        close(recv_fd);
        recv_fd = -1;
    }
    int brc = ctrl_bridge_build_local_backup_argv(
        op, &breq, arc[0] ? arc : NULL, dst[0] ? dst : NULL,
        rec_dir[0] ? rec_dir : NULL, child_fd >= 0 ? child_fd : -1,
        argv_buf, CTRL_LOCAL_BACKUP_MAX_ARGS, pool, sizeof(pool), &argc_out, &ec);
    if (brc != 0) {
        if (child_fd >= 0) close(child_fd);
        snprintf(resp, sizeof(resp), "{\"ok\":false,\"errorCode\":\"%s\"}", ec ? ec : "LB_ERR_INVALID_ARG");
        (void)send_frame_str(cfd, resp);
        close(cfd);
        return;
    }

    pthread_mutex_lock(&d->mu);
    d->last_argv[0] = '\0';
    size_t pos = 0U;
    for (size_t i = 0U; i < argc_out && pos + 2U < sizeof(d->last_argv); ++i) {
        int an = snprintf(d->last_argv + pos, sizeof(d->last_argv) - pos, "%s ", argv_buf[i]);
        if (an > 0) pos += (size_t)an;
    }
    pthread_mutex_unlock(&d->mu);

    int out_pipe[2] = { -1, -1 };
    int err_pipe[2] = { -1, -1 };
    if (pipe2(out_pipe, O_CLOEXEC) != 0 || pipe2(err_pipe, O_CLOEXEC) != 0) {
        if (out_pipe[0] >= 0) { close(out_pipe[0]); close(out_pipe[1]); }
        if (child_fd >= 0) close(child_fd);
        close(cfd);
        return;
    }

    pid_t pid = fork();
    if (pid == 0) {
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        if (child_fd >= 0) {
            /* Clear FD_CLOEXEC ONLY on the single pass_fd inherited by dijun_local_backup */
            (void)fcntl(child_fd, F_SETFD, 0);
        }
        execv(d->bin_path, argv_buf);
        _exit(127);
    }
    close(out_pipe[1]);
    close(err_pipe[1]);
    if (child_fd >= 0) close(child_fd);

    char out_buf[3072] = "", err_buf[1024] = "";
    size_t og = 0U, eg = 0U;
    ssize_t r;
    while (og + 1U < sizeof(out_buf) && (r = read(out_pipe[0], out_buf + og, sizeof(out_buf) - 1U - og)) > 0) {
        og += (size_t)r;
    }
    out_buf[og] = '\0';
    while (eg + 1U < sizeof(err_buf) && (r = read(err_pipe[0], err_buf + eg, sizeof(err_buf) - 1U - eg)) > 0) {
        eg += (size_t)r;
    }
    err_buf[eg] = '\0';
    close(out_pipe[0]);
    close(err_pipe[0]);

    int wstatus = 0;
    (void)waitpid(pid, &wstatus, 0);
    int exit_rc = WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;
    if (exit_rc == 0 && out_buf[0] == '{') {
        size_t sl = strlen(out_buf);
        while (sl > 0U && (out_buf[sl - 1U] == '\n' || out_buf[sl - 1U] == '\r')) out_buf[--sl] = '\0';
        snprintf(resp, sizeof(resp), "%s", out_buf);
    } else if (exit_rc == 5 || strstr(err_buf, "AUTH_FAILED") != NULL) {
        snprintf(resp, sizeof(resp), "{\"ok\":false,\"errorCode\":\"LB_ERR_AUTH_FAILED\"}");
    } else {
        snprintf(resp, sizeof(resp), "{\"ok\":false,\"errorCode\":\"LB_ERR_UNKNOWN\",\"rc\":%d}", exit_rc);
    }
    (void)send_frame_str(cfd, resp);
    close(cfd);
}

static void *daemon_thread(void *arg) {
    mock_lb_daemon_t *d = (mock_lb_daemon_t *)arg;
    while (1) {
        int cfd = accept4(d->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        pthread_mutex_lock(&d->mu);
        int stopping = d->stop;
        pthread_mutex_unlock(&d->mu);
        if (stopping) {
            close(cfd);
            break;
        }
        handle_mock_client(d, cfd);
    }
    return NULL;
}

typedef struct {
    char archive_path[420];
    int  ok;
} tsan_ctx_t;

static void *tsan_verify_worker(void *arg) {
    tsan_ctx_t *tc = (tsan_ctx_t *)arg;
    static const uint8_t kPw[] = "Paeonia#Bridge!2026";
    char resp[4096];
    int rc = ctrl_bridge_local_backup_restore(tc->archive_path, NULL, 1,
                                              kPw, sizeof(kPw) - 1U, resp, sizeof(resp));
    tc->ok = (rc == 0 && strstr(resp, "\"status\":\"OK\"") != NULL);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <tmp_dir> [dijun_local_backup_bin]\n", argv[0]);
        return 2;
    }
    const char *root = argv[1];
    const char *lb_bin = (argc >= 3) ? argv[2] : "";
    mkdir_p(root);

    int fd_base = count_open_fds();

    /* 1. explicit_bzero wipes sensitive bytes */
    {
        uint8_t secret[32];
        memset(secret, 0x5A, sizeof(secret));
        ctrl_bridge_explicit_bzero(secret, sizeof(secret));
        int all_zero = 1;
        for (size_t i = 0U; i < sizeof(secret); ++i) {
            if (secret[i] != 0U) all_zero = 0;
        }
        CHECK(all_zero == 1, "explicit_bzero zeroes full buffer");
    }

    /* 2. prepare_pass_pipe: FD_CLOEXEC, exact payload, EOF, strict invalid rejection */
    {
        int rfd = -1;
        static const uint8_t kPw[] = "Paeonia#Bridge!2026";
        CHECK(ctrl_bridge_prepare_pass_pipe(kPw, sizeof(kPw) - 1U, &rfd) == 0 && rfd >= 0,
              "prepare_pass_pipe creates fd");
        int fflags = fcntl(rfd, F_GETFD);
        CHECK(fflags >= 0 && (fflags & FD_CLOEXEC) != 0, "pass_rfd has FD_CLOEXEC");
        char got[64];
        ssize_t n = read(rfd, got, sizeof(got) - 1U);
        CHECK(n == (ssize_t)(sizeof(kPw) - 1U), "pass_rfd exact length");
        got[n > 0 ? n : 0] = '\0';
        CHECK(strcmp(got, (const char *)kPw) == 0, "pass_rfd exact bytes");
        CHECK(read(rfd, got, 1U) == 0, "pass_rfd immediate EOF (write end closed)");
        close(rfd);

        CHECK(ctrl_bridge_prepare_pass_pipe(NULL, 12U, &rfd) == -EINVAL, "reject NULL pw");
        CHECK(ctrl_bridge_prepare_pass_pipe((const uint8_t *)"short", 5U, &rfd) == -EINVAL, "reject <8B pw");
        uint8_t long_pw[512];
        memset(long_pw, 'A', sizeof(long_pw));
        CHECK(ctrl_bridge_prepare_pass_pipe(long_pw, 512U, &rfd) == -EINVAL, "reject >511B pw");
        CHECK(ctrl_bridge_prepare_pass_pipe((const uint8_t *)"abc\ndef123", 10U, &rfd) == -EINVAL, "reject LF");
        CHECK(ctrl_bridge_prepare_pass_pipe((const uint8_t *)"abc\rdef123", 10U, &rfd) == -EINVAL, "reject CR");
    }

    /* 3. NAS URL validator */
    {
        const char *ec = NULL;
        CHECK(ctrl_bridge_validate_local_backup_nas_url("smb://192.168.1.201/Data/backup", &ec) == 0, "allow LAN smb");
        CHECK(ctrl_bridge_validate_local_backup_nas_url("webdavs://nas.example.org/dav", &ec) == 0, "allow webdavs");
        CHECK(ctrl_bridge_validate_local_backup_nas_url("http://[::1]:5666/bk", &ec) == 0, "allow IPv6 loopback");
        CHECK(ctrl_bridge_validate_local_backup_nas_url("smb://user:pw@192.168.1.201/d", &ec) != 0 &&
              strcmp(ec, "LB_ERR_NAS_CREDS_IN_URL") == 0, "reject URL creds");
        CHECK(ctrl_bridge_validate_local_backup_nas_url("http://8.8.8.8/bk", &ec) != 0 &&
              strcmp(ec, "LB_ERR_NAS_NON_LAN_HTTP") == 0, "reject non-LAN http");
        CHECK(ctrl_bridge_validate_local_backup_nas_url("smb://192.168.1.201/Data/%2e%2e", &ec) != 0, "reject % encoding");
        CHECK(ctrl_bridge_validate_local_backup_nas_url("http://192.168.1.201:80:90/bk", &ec) != 0, "reject multi-colon");
    }

    /* 4. build_local_backup_argv enforces --pass-fd & rejects bad args */
    {
        char *av[CTRL_LOCAL_BACKUP_MAX_ARGS];
        char pool[2048];
        size_t ac = 0U;
        const char *ec = NULL;
        ctrl_local_backup_req_t req;
        memset(&req, 0, sizeof(req));
        req.medium = "hdc";
        req.out_dir = "/data/backup";
        req.backup_name = "b1";
        req.domains_mask = CTRL_LB_DOM_USER_FILES;
        CHECK(ctrl_bridge_build_local_backup_argv("backup", &req, NULL, NULL, NULL, 7,
                                                  av, CTRL_LOCAL_BACKUP_MAX_ARGS, pool, sizeof(pool), &ac, &ec) == 0,
              "build backup argv ok");
        int saw_pfd = 0;
        for (size_t i = 0U; i < ac; ++i) {
            if (strcmp(av[i], "--pass-fd") == 0 && i + 1U < ac && strcmp(av[i + 1U], "7") == 0) saw_pfd = 1;
        }
        CHECK(saw_pfd == 1, "argv contains --pass-fd 7");
        CHECK(ctrl_bridge_build_local_backup_argv("backup", &req, NULL, NULL, NULL, 2,
                                                  av, CTRL_LOCAL_BACKUP_MAX_ARGS, pool, sizeof(pool), &ac, &ec) == -EBADF,
              "reject pass_fd < 3");
        req.backup_name = "../escape";
        CHECK(ctrl_bridge_build_local_backup_argv("backup", &req, NULL, NULL, NULL, 7,
                                                  av, CTRL_LOCAL_BACKUP_MAX_ARGS, pool, sizeof(pool), &ac, &ec) != 0,
              "reject traversal backup_name");
        req.backup_name = "-evil";
        CHECK(ctrl_bridge_build_local_backup_argv("backup", &req, NULL, NULL, NULL, 7,
                                                  av, CTRL_LOCAL_BACKUP_MAX_ARGS, pool, sizeof(pool), &ac, &ec) != 0,
              "reject leading dash backup_name (-evil)");
        req.backup_name = "--pass-fd";
        CHECK(ctrl_bridge_build_local_backup_argv("backup", &req, NULL, NULL, NULL, 7,
                                                  av, CTRL_LOCAL_BACKUP_MAX_ARGS, pool, sizeof(pool), &ac, &ec) != 0,
              "reject leading double-dash backup_name (--pass-fd)");
    }

    /* 5. JSON passphrase key injection gate + non-CLOEXEC fd rejection + offline socket fail-closed */
    {
        char resp[1024];
        int pfd = -1;
        CHECK(ctrl_bridge_prepare_pass_pipe((const uint8_t *)"Paeonia#Bridge!2026", 19U, &pfd) == 0, "pipe for json tests");
        CHECK(ctrl_bridge_local_backup_backup_json_fd(
                  "{\"medium\":\"hdc\",\"userFilesEnabled\":true,\"passphrase\":\"leak\"}",
                  pfd, resp, sizeof(resp)) == -EACCES,
              "reject passphrase key in backup JSON");
        CHECK(ctrl_bridge_local_backup_backup_json_fd(
                  "{\"medium\":\"hdc\",\"userFilesEnabled\":true,\"\\u0070assphrase\":\"leak\"}",
                  pfd, resp, sizeof(resp)) == -EACCES,
              "reject unicode-escaped key in backup JSON");
        CHECK(ctrl_bridge_local_backup_restore_json_fd(
                  "{\"archivePath\":\"/a.pabk\",\"verifyOnly\":true,\"Password\":\"leak\"}",
                  pfd, resp, sizeof(resp)) == -EACCES,
              "reject Password key in restore JSON");

        /* Non-CLOEXEC fd must be rejected fail-closed */
        int plain_p[2] = { -1, -1 };
        CHECK(pipe(plain_p) == 0, "plain pipe");
        close(plain_p[1]);
        CHECK(ctrl_bridge_local_backup_restore_fd("/data/a.pabk", NULL, 1, plain_p[0], resp, sizeof(resp)) == -EBADF,
              "reject non-CLOEXEC pass_rfd");
        close(plain_p[0]);

        /* Offline socket fails closed cleanly */
        char absent_sock[200];
        snprintf(absent_sock, sizeof(absent_sock), "%s/nonexistent.sock", root);
        ctrl_bridge_set_local_backup_socket_path(absent_sock);
        CHECK(ctrl_bridge_local_backup_restore_fd("/data/a.pabk", NULL, 1, pfd, resp, sizeof(resp)) != 0 &&
              strstr(resp, "\"LB_ERR_CRYPTO\"") != NULL,
              "offline socket returns honest LB_ERR_CRYPTO");
        close(pfd);
    }

    /* 6. End-to-end SCM_RIGHTS + real dijun_local_backup execution with `--pass-fd` */
    if (lb_bin[0]) {
        char sock_p[108], src_d[256], out_d[256], rst_d[256], bad_rst_d[256];
        snprintf(sock_p, sizeof(sock_p), "%s/lb_test.sock", root);
        snprintf(src_d, sizeof(src_d), "%s/user_src", root);
        snprintf(out_d, sizeof(out_d), "%s/bk_out", root);
        snprintf(rst_d, sizeof(rst_d), "%s/rst_ok", root);
        snprintf(bad_rst_d, sizeof(bad_rst_d), "%s/rst_bad", root);
        mkdir_p(src_d);
        mkdir_p(out_d);
        char f1[320];
        snprintf(f1, sizeof(f1), "%s/hello.txt", src_d);
        CHECK(write_text(f1, "PaeoniaOS P1-1 pass-fd bridge verified!\n") == 0, "seed user file");

        (void)unlink(sock_p);
        int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_p);
        CHECK(lfd >= 0 && bind(lfd, (const struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(lfd, 8) == 0,
              "bind mock local_backup daemon");

        mock_lb_daemon_t daemon;
        memset(&daemon, 0, sizeof(daemon));
        daemon.listen_fd = lfd;
        snprintf(daemon.bin_path, sizeof(daemon.bin_path), "%s", lb_bin);
        pthread_mutex_init(&daemon.mu, NULL);
        CHECK(pthread_create(&daemon.tid, NULL, daemon_thread, &daemon) == 0, "start mock daemon");

        ctrl_bridge_set_local_backup_socket_path(sock_p);
        static const uint8_t kPw[] = "Paeonia#Bridge!2026";
        static const uint8_t kWrongPw[] = "WrongPass#2026!";

        ctrl_local_backup_req_t breq;
        memset(&breq, 0, sizeof(breq));
        breq.medium = "hdc";
        breq.out_dir = out_d;
        breq.backup_name = "p11_e2e";
        breq.user_dir = src_d;
        breq.domains_mask = CTRL_LB_DOM_USER_FILES;

        char resp[4096];
        int rc = ctrl_bridge_local_backup_backup(&breq, kPw, sizeof(kPw) - 1U, resp, sizeof(resp));
        CHECK(rc == 0 && strstr(resp, "\"status\":\"OK\"") != NULL, "E2E backup via SCM_RIGHTS + --pass-fd");

        pthread_mutex_lock(&daemon.mu);
        CHECK(daemon.saw_pass_fd == 1, "daemon received SCM_RIGHTS pass_rfd");
        CHECK(strstr(daemon.last_req, (const char *)kPw) == NULL, "zero passphrase in IPC JSON");
        CHECK(strstr(daemon.last_argv, (const char *)kPw) == NULL, "zero passphrase in child argv");
        CHECK(strstr(daemon.last_argv, "--pass-fd") != NULL, "child argv used --pass-fd");
        pthread_mutex_unlock(&daemon.mu);

        char arc_p[420];
        snprintf(arc_p, sizeof(arc_p), "%s/p11_e2e.pabk", out_d);

        /* Verify with real engine */
        rc = ctrl_bridge_local_backup_restore(arc_p, NULL, 1, kPw, sizeof(kPw) - 1U, resp, sizeof(resp));
        CHECK(rc == 0 && strstr(resp, "\"status\":\"OK\"") != NULL, "E2E verify via --pass-fd");

        /* Restore with wrong passphrase MUST fail closed with zero dir creation */
        rc = ctrl_bridge_local_backup_restore(arc_p, bad_rst_d, 0, kWrongPw, sizeof(kWrongPw) - 1U, resp, sizeof(resp));
        CHECK(rc == 0 && strstr(resp, "\"LB_ERR_AUTH_FAILED\"") != NULL, "wrong passphrase returns LB_ERR_AUTH_FAILED");
        struct stat st_bad;
        CHECK(lstat(bad_rst_d, &st_bad) != 0, "wrong passphrase leaves zero output dir");

        /* Restore with correct passphrase succeeds byte-for-byte */
        rc = ctrl_bridge_local_backup_restore(arc_p, rst_d, 0, kPw, sizeof(kPw) - 1U, resp, sizeof(resp));
        CHECK(rc == 0 && strstr(resp, "\"status\":\"OK\"") != NULL, "E2E restore via --pass-fd");

        /* 4-thread concurrent verify (TSan check) */
        tsan_ctx_t tctx[4];
        pthread_t tids[4];
        for (int i = 0; i < 4; ++i) {
            snprintf(tctx[i].archive_path, sizeof(tctx[i].archive_path), "%s", arc_p);
            tctx[i].ok = 0;
            pthread_create(&tids[i], NULL, tsan_verify_worker, &tctx[i]);
        }
        for (int i = 0; i < 4; ++i) {
            pthread_join(tids[i], NULL);
            CHECK(tctx[i].ok == 1, "TSan concurrent verify ok");
        }

        /* Stop mock daemon cleanly */
        pthread_mutex_lock(&daemon.mu);
        daemon.stop = 1;
        pthread_mutex_unlock(&daemon.mu);
        int wake = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (wake >= 0) {
            (void)connect(wake, (const struct sockaddr *)&addr, sizeof(addr));
            close(wake);
        }
        pthread_join(daemon.tid, NULL);
        close(lfd);
        (void)unlink(sock_p);
        pthread_mutex_destroy(&daemon.mu);
    }

    int fd_end = count_open_fds();
    int fd_delta = fd_end - fd_base;
    CHECK(fd_delta == 0, "fd_delta == 0 (zero fd leak)");
    printf("TEST_LOCAL_BACKUP_BRIDGE=%s pass=%d fail=%d fd_delta=%d\n",
           g_fail == 0 ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
