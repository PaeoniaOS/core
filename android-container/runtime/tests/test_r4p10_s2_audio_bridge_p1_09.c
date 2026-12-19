/* SPDX-License-Identifier: Apache-2.0
 * test_r4p10_s2_audio_bridge_p1_09.c - Regression test for Prev-3 P1-09:
 *   When the owner client of dijun_anco_audio_bridge disconnects abruptly,
 *   the daemon MUST immediately stop playback/capture callbacks, release
 *   renderer/capturer, unmap shm_ring, close shm_fd & evt_fd (0 fd leak),
 *   reset state_path to "0\n", and allow a fresh owner to register cleanly.
 */
#define _GNU_SOURCE
#include "w45_anco_gms.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); g_fail++; } \
} while (0)

static int count_pid_fds(pid_t pid)
{
    char path[64];
    if (pid <= 0) snprintf(path, sizeof(path), "/proc/self/fd");
    else snprintf(path, sizeof(path), "/proc/%d/fd", (int)pid);
    DIR *d = opendir(path);
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (pid <= 0 && atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

static int connect_seqpacket(const char *sock_path)
{
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(su.sun_path)) return -ENAMETOOLONG;
    snprintf(su.sun_path, sizeof(su.sun_path), "%s", sock_path);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, (const struct sockaddr *)&su, sizeof(su)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static int send_register_ring(int cfd, int shm_fd, int evt_fd, uint32_t *out_status)
{
    w45_audio_wire_msg_t req;
    memset(&req, 0, sizeof(req));
    req.magic = W45_AUDIO_MAGIC;
    req.cmd = W45_AUDIO_CMD_REGISTER_RING;
    req.stream_usage = 1u;
    req.sample_rate = W45_AUDIO_SAMPLE_RATE;
    req.channels = W45_AUDIO_CHANNELS;
    req.period_frames = W45_AUDIO_PERIOD_FRAMES;
    req.ring_frames = W45_AUDIO_RING_FRAMES;

    struct iovec iov = { .iov_base = &req, .iov_len = sizeof(req) };
    int fds[2] = { shm_fd, evt_fd };
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(fds))];
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(fds));
    memcpy(CMSG_DATA(cm), fds, sizeof(fds));

    if (sendmsg(cfd, &msg, MSG_NOSIGNAL) != (ssize_t)sizeof(req)) return -EIO;
    w45_audio_wire_msg_t rsp;
    memset(&rsp, 0, sizeof(rsp));
    ssize_t rn = recv(cfd, &rsp, sizeof(rsp), 0);
    if (rn != (ssize_t)sizeof(rsp)) return -EIO;
    if (out_status) {
        *out_status = (rsp.magic == W45_AUDIO_MAGIC && rsp.cmd == W45_AUDIO_CMD_REGISTER_RING) ? 0u : 1u;
    }
    return 0;
}

static int read_state_char(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char b[8] = {0};
    ssize_t n = read(fd, b, sizeof(b) - 1u);
    close(fd);
    return (n > 0) ? (int)b[0] : -1;
}

static int create_ring_file(const char *path)
{
    int fd = open(path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)sizeof(w45_audio_shm_ring_t)) != 0) {
        close(fd);
        return -1;
    }
    w45_audio_shm_ring_t *r = (w45_audio_shm_ring_t *)mmap(
        NULL, sizeof(w45_audio_shm_ring_t), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (r == MAP_FAILED) {
        close(fd);
        return -1;
    }
    memset(r, 0, sizeof(*r));
    r->magic = W45_AUDIO_MAGIC;
    r->sample_rate = W45_AUDIO_SAMPLE_RATE;
    r->channels = W45_AUDIO_CHANNELS;
    r->period_frames = W45_AUDIO_PERIOD_FRAMES;
    r->ring_frames = W45_AUDIO_RING_FRAMES;
    munmap(r, sizeof(*r));
    return fd;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <dijun_anco_audio_bridge_bin> <workdir>\n", argv[0]);
        return 2;
    }
    const char *bridge_bin = argv[1];
    const char *workdir = argv[2];
    int fd0 = count_pid_fds(0);

    char sock_p[104], state_p[256], ime_p[104], call_p[256], ring1_p[256], ring2_p[256];
    snprintf(sock_p,  sizeof(sock_p),  "%s/pcm_%d.sock", workdir, (int)getpid());
    snprintf(state_p, sizeof(state_p), "%s/aud_%d.state", workdir, (int)getpid());
    snprintf(ime_p,   sizeof(ime_p),   "%s/ime_%d.sock", workdir, (int)getpid());
    snprintf(call_p,  sizeof(call_p),  "%s/call_%d.state", workdir, (int)getpid());
    snprintf(ring1_p, sizeof(ring1_p), "%s/ring1_%d.shm", workdir, (int)getpid());
    snprintf(ring2_p, sizeof(ring2_p), "%s/ring2_%d.shm", workdir, (int)getpid());
    (void)unlink(sock_p); (void)unlink(state_p); (void)unlink(call_p);

    pid_t dpid = fork();
    CHECK(dpid >= 0, "fork dijun_anco_audio_bridge --daemon");
    if (dpid == 0) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) {
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            close(dn);
        }
        execl(bridge_bin, bridge_bin, "--daemon",
              "--sock", sock_p,
              "--state-file", state_p,
              "--ime-sock", ime_p,
              "--call-state-file", call_p, NULL);
        _exit(127);
    }

    /* Synchronize with daemon entering its main poll loop via a round-trip QUERY_STATS probe */
    int ready = 0;
    for (int i = 0; i < 80; i++) {
        int pfd = connect_seqpacket(sock_p);
        if (pfd >= 0) {
            w45_audio_wire_msg_t q, qr;
            memset(&q, 0, sizeof(q));
            q.magic = W45_AUDIO_MAGIC;
            q.cmd = W45_AUDIO_CMD_QUERY_STATS;
            if (send(pfd, &q, sizeof(q), MSG_NOSIGNAL) == (ssize_t)sizeof(q) &&
                recv(pfd, &qr, sizeof(qr), 0) == (ssize_t)sizeof(qr) &&
                qr.magic == W45_AUDIO_MAGIC) {
                ready = 1;
            }
            close(pfd);
            if (ready) break;
        }
        usleep(10000);
    }
    CHECK(ready == 1, "audio bridge daemon entered main poll loop");
    /* Let daemon reap the closed probe fd before snapshotting baseline fd count */
    usleep(30000);

    int daemon_fd_base = count_pid_fds(dpid);
    CHECK(daemon_fd_base >= 3, "daemon baseline fd count readable");

    /* Connect owner client A + bystander client B */
    int cfd_a = connect_seqpacket(sock_p);
    int cfd_b = connect_seqpacket(sock_p);
    CHECK(cfd_a >= 0 && cfd_b >= 0, "connect owner A and bystander B");

    int shm1 = create_ring_file(ring1_p);
    int evt1 = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    CHECK(shm1 >= 0 && evt1 >= 0, "create ring1 shm_fd and evt_fd");

    uint32_t st_code = 99u;
    CHECK(send_register_ring(cfd_a, shm1, evt1, &st_code) == 0 && st_code == 0u,
          "owner A REGISTER_RING succeeds");
    close(shm1);
    close(evt1);

    int daemon_fd_active = count_pid_fds(dpid);
    CHECK(daemon_fd_active == daemon_fd_base + 4,
          "daemon holds exactly +4 fds (client A + client B + shm_fd + evt_fd)");

    /* Abruptly disconnect owner A WITHOUT UNREGISTER -> Prev-3 P1-09 MUST release shm_fd & evt_fd & state=0 */
    close(cfd_a);
    int reaped_fds = 0;
    for (int tries = 0; tries < 80; tries++) {
        if (count_pid_fds(dpid) == daemon_fd_base + 1) {
            reaped_fds = 1;
            break;
        }
        usleep(10000);
    }
    CHECK(reaped_fds == 1,
          "Prev-3 P1-09: owner disconnect immediately released client_fd + shm_fd + evt_fd (0 fd leak)");
    int st_ch = read_state_char(state_p);
    CHECK(st_ch == -1 || st_ch == '0',
          "Prev-3 P1-09: active state file reset to 0 after owner disconnect");

    /* Fresh owner C can immediately register a brand new ring cleanly */
    int cfd_c = connect_seqpacket(sock_p);
    int shm2 = create_ring_file(ring2_p);
    int evt2 = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    CHECK(cfd_c >= 0 && shm2 >= 0 && evt2 >= 0, "prepare fresh owner C ring");
    st_code = 99u;
    CHECK(send_register_ring(cfd_c, shm2, evt2, &st_code) == 0 && st_code == 0u,
          "Prev-3 P1-09: fresh owner C REGISTER_RING succeeds cleanly after A dropped");
    close(shm2);
    close(evt2);

    close(cfd_b);
    close(cfd_c);
    int all_back_to_base = 0;
    for (int tries = 0; tries < 80; tries++) {
        if (count_pid_fds(dpid) == daemon_fd_base) {
            all_back_to_base = 1;
            break;
        }
        usleep(10000);
    }
    CHECK(all_back_to_base == 1, "Prev-3 P1-09: daemon fd count returns identically to baseline");

    (void)kill(dpid, SIGTERM);
    int wstat = 0;
    CHECK(waitpid(dpid, &wstat, 0) == dpid && WIFEXITED(wstat) && WEXITSTATUS(wstat) == 0,
          "audio bridge daemon exits cleanly on SIGTERM");

    (void)unlink(sock_p); (void)unlink(state_p); (void)unlink(call_p);
    (void)unlink(ring1_p); (void)unlink(ring2_p);
    char compat_lnk[256], compat_dir[256];
    snprintf(compat_lnk, sizeof(compat_lnk), "%s/anco_audio/pcm.sock", workdir);
    snprintf(compat_dir, sizeof(compat_dir), "%s/anco_audio", workdir);
    (void)unlink(compat_lnk);
    (void)rmdir(compat_dir);

    int fd1 = count_pid_fds(0);
    int fd_delta = fd1 - fd0;
    CHECK(fd_delta == 0, "strict fd_delta == 0");
    printf("TEST_R4P10_S2_AUDIO_BRIDGE_P1_09 pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
