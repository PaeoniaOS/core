/* SPDX-License-Identifier: Apache-2.0
 * test_wave_a3_b11_sidecar_ab.c - Wave H4 B-11 Track B + Isolation + Fail-Open E2E Test.
 *
 * Tests:
 *   1. Forbidden library blacklist rejection (libozoaidl, libav_ozoencoder, libmisoundfx_aidl_ext,
 *      libmisoundsa, libspatializeraidl).
 *   2. xr_ozo_bridge direct mock_ozoaudio.so loading with RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE,
 *      DataReader license passthrough, FourCC control mapping, 500 frames @ 960f, RTF < 0.25,
 *      missing-license AUTO fallback to Track A & FORCE_SEED -> -ENOENT.
 *   3. Isolated child process `dijun_seaaudio_worker` (fork/exec) with mock_recordcnn.so:
 *      - /proc/<self>/maps does NOT contain mock_recordcnn.so
 *      - /proc/<worker>/maps DOES contain mock_recordcnn.so
 *      - Full dijun_sidecar_bridge (audio.v1) opcodes 0x0050..0x0058 over SOCK_SEQPACKET
 *      - 500 frames via SCM_RIGHTS memfd zero-copy, RSS < 96 MiB, RTF < 0.35
 *      - kill -9 worker -> next frame seamlessly falls back to Track A (rc=0, fallback_triggered=1)
 *      - Restart worker -> next frame automatically reconnects and resumes Track B (restarts >= 1)
 *   4. 2x init -> 50 frames -> deinit cycle checking fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_seaaudio_protocol.h"
#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "xr_ozo_bridge.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002u
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#define F_SEAL_SHRINK 0x0002
#define F_SEAL_GROW 0x0004
#endif

static uint64_t t_mono_ms(void)
{
    struct timespec ts = { 0, 0 };
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

static int rpc_audio_fd(int fd, uint32_t *seq, uint16_t op,
                        const void *req, uint32_t rlen, int send_fd,
                        void *resp, uint32_t rcap, uint32_t *out_len)
{
    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_SC_MAGIC;
    hdr.version = DIJUN_SC_VERSION;
    hdr.subsys = DIJUN_SUBSYS_AUDIO;
    hdr.msg_type = DIJUN_MSG_REQ;
    hdr.opcode = op;
    hdr.req_id = ++(*seq);
    hdr.fd_count = (send_fd >= 0) ? 1u : 0u;
    hdr.payload_len = rlen;
    if (dijun_sc_send_frame(fd, &hdr, req, (send_fd >= 0) ? &send_fd : NULL,
                            (send_fd >= 0) ? 1u : 0u) != 0) {
        return -EIO;
    }
    struct dijun_sc_hdr rh;
    size_t got_fds = 0u;
    int rc = dijun_sc_recv_frame(fd, &rh, resp, rcap, NULL, 0u, &got_fds);
    if (rc != 0) return rc;
    if (out_len) *out_len = rh.payload_len;
    return rh.status;
}

static int make_test_memfd(const void *data, size_t len, bool sealed)
{
    int flags = MFD_CLOEXEC | (sealed ? MFD_ALLOW_SEALING : 0u);
    int fd = memfd_create("b11_test_pcm", flags);
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)len) != 0) { close(fd); return -1; }
    void *m = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) { close(fd); return -1; }
    memcpy(m, data, len);
    munmap(m, len);
    if (sealed) {
        (void)fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL);
    }
    return fd;
}

struct stall_srv_arg {
    char path[256];
    volatile int ready;
    volatile int stop;
};

static void *stall_sea_server(void *arg)
{
    struct stall_srv_arg *a = (struct stall_srv_arg *)arg;
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) return NULL;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(a->path);
    if (plen == 0u || plen >= sizeof(addr.sun_path)) { close(lfd); return NULL; }
    memcpy(addr.sun_path, a->path, plen + 1u);
    (void)unlink(a->path);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 4) != 0) {
        close(lfd);
        return NULL;
    }
    __atomic_store_n(&a->ready, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&a->stop, __ATOMIC_ACQUIRE)) {
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) { usleep(5000); continue; }
        uint8_t buf[512];
        ssize_t n = recv(cfd, buf, sizeof(buf), 0);
        if (n > 0) {
            usleep(200000); /* 200ms stall inside fake seaaudio.v1 */
            struct dijun_sea_ipc_hdr req, resp;
            memcpy(&req, buf, sizeof(req));
            memset(&resp, 0, sizeof(resp));
            resp.magic = DIJUN_SEAAUDIO_IPC_MAGIC;
            resp.version = DIJUN_SEAAUDIO_IPC_VERSION;
            resp.opcode = req.opcode;
            resp.req_id = req.req_id;
            resp.status = 0;
            struct dijun_seaaudio_state_v1 st;
            memset(&st, 0, sizeof(st));
            st.version = 1u;
            st.worker_alive = 1u;
            st.worker_pid = 99999u;
            resp.payload_len = sizeof(st);
            struct iovec iov[2] = { { &resp, sizeof(resp) }, { &st, sizeof(st) } };
            struct msghdr m;
            memset(&m, 0, sizeof(m));
            m.msg_iov = iov;
            m.msg_iovlen = 2u;
            (void)sendmsg(cfd, &m, MSG_NOSIGNAL);
        }
        close(cfd);
    }
    close(lfd);
    (void)unlink(a->path);
    return NULL;
}

struct async_req_arg {
    int cfd;
    int rc;
};

static void *async_sea_get_state(void *arg)
{
    struct async_req_arg *a = (struct async_req_arg *)arg;
    uint32_t seq = 100u, rlen = 0u;
    struct dijun_seaaudio_state_v1 st;
    a->rc = rpc_audio_fd(a->cfd, &seq, DIJUN_AUDIO_OP_SEAAUDIO_GET_STATE,
                         NULL, 0u, -1, &st, sizeof(st), &rlen);
    return NULL;
}

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); g_fail++; } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d), cnt = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.' || atoi(e->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static bool proc_maps_contains(pid_t pid, const char *needle)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", (int)pid);
    FILE *fp = fopen(path, "r");
    if (!fp) return false;
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, needle) != NULL) {
            found = true;
            break;
        }
    }
    fclose(fp);
    return found;
}

struct srv_thread_arg {
    struct dijun_bridge_server *srv;
    volatile int stop;
};

static void *bridge_loop(void *arg)
{
    struct srv_thread_arg *a = (struct srv_thread_arg *)arg;
    while (!__atomic_load_n(&a->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_bridge_poll_once(a->srv, 25);
    }
    return NULL;
}

static int connect_audio_v1(const char *sock_dir)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    int n = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/audio.v1", sock_dir);
    if (n <= 0 || (size_t)n >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int rpc_audio(int fd, uint32_t *seq, uint16_t op,
                     const void *req, uint32_t rlen,
                     void *resp, uint32_t rcap, uint32_t *out_len)
{
    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_SC_MAGIC;
    hdr.version = DIJUN_SC_VERSION;
    hdr.subsys = DIJUN_SUBSYS_AUDIO;
    hdr.msg_type = DIJUN_MSG_REQ;
    hdr.opcode = op;
    hdr.req_id = ++(*seq);
    hdr.payload_len = rlen;
    if (dijun_sc_send_frame(fd, &hdr, req, NULL, 0u) != 0) return -EIO;
    struct dijun_sc_hdr rh;
    size_t got_fds = 0u;
    int rc = dijun_sc_recv_frame(fd, &rh, resp, rcap, NULL, 0u, &got_fds);
    if (rc != 0) return rc;
    if (out_len) *out_len = rh.payload_len;
    return rh.status;
}

static pid_t spawn_sea_worker(const char *worker_bin, const char *sock_path,
                              const char *lib_path, const char *model_path)
{
    pid_t pid = fork();
    if (pid == 0) {
        execl(worker_bin, worker_bin,
              "--sock", sock_path,
              "--lib", lib_path,
              "--model", model_path,
              (char *)NULL);
        _exit(127);
    }
    for (int i = 0; i < 60; i++) {
        struct stat st;
        if (stat(sock_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            return pid;
        }
        usleep(15000);
    }
    return pid;
}

int main(int argc, char **argv)
{
    if (argc < 5) {
        fprintf(stderr, "Usage: %s <work_dir> <mock_ozo.so> <mock_recordcnn.so> <sea_worker_bin>\n", argv[0]);
        return 2;
    }
    const char *work_dir = argv[1];
    const char *mock_ozo_so = argv[2];
    const char *mock_sea_so = argv[3];
    const char *sea_worker_bin = argv[4];

    int fd_before = count_open_fds();

    /* 1. Blacklist guards */
    CHECK(xr_ozo_is_forbidden_lib_path("/vendor/lib64/soundfx/libozoaidl.so"), "deny libozoaidl.so");
    CHECK(xr_ozo_is_forbidden_lib_path("/vendor/lib64/libav_ozoencoder.so"), "deny libav_ozoencoder.so");
    CHECK(xr_ozo_is_forbidden_lib_path("/vendor/lib64/libmisoundfx_aidl_ext.so"), "deny libmisoundfx_aidl_ext.so");
    CHECK(xr_ozo_is_forbidden_lib_path("/vendor/lib64/libmisoundsa.so"), "deny libmisoundsa.so");
    CHECK(xr_ozo_is_forbidden_lib_path("/vendor/lib64/soundfx/libspatializeraidl.so"), "deny libspatializeraidl.so");
    CHECK(dijun_sea_is_forbidden_lib_path("/vendor/lib64/soundfx/libswdapaidl.so"), "sea deny libswdapaidl.so");
    CHECK(dijun_sea_is_forbidden_lib_path("/vendor/lib64/libmisoundsa.so"), "sea deny libmisoundsa.so");

    /* Create temporary license & model placeholders inside work_dir */
    char lic_path[256], model_path[256], sea_sock[256], sock_dir[256];
    snprintf(lic_path, sizeof(lic_path), "%s/ozosdk.license", work_dir);
    snprintf(model_path, sizeof(model_path), "%s/mock.minn", work_dir);
    snprintf(sea_sock, sizeof(sea_sock), "%s/seaaudio.v1", work_dir);
    snprintf(sock_dir, sizeof(sock_dir), "%s/sc", work_dir);
    (void)mkdir(sock_dir, 0755);

    FILE *fp = fopen(lic_path, "wb");
    CHECK(fp != NULL, "create mock ozosdk.license");
    if (fp) { const char *d = "MOCK_OZO_LICENSE_BLOB_V1"; fwrite(d, 1, strlen(d), fp); fclose(fp); }
    fp = fopen(model_path, "wb");
    CHECK(fp != NULL, "create mock.minn");
    if (fp) { const char *d = "NNiM_MOCK_MODEL"; fwrite(d, 1, strlen(d), fp); fclose(fp); }

    /* 2. OZO Track B direct bridge unit tests (missing license -> fallback / -ENOENT; valid -> FourCC + 500 frames) */
    {
        struct xr_ozo_ctx ozo;
        CHECK(xr_ozo_init(&ozo, mock_ozo_so, "/nonexistent_missing_ozo.license") == 0, "ozo init missing lic");
        struct dijun_ozo_cfg_v1 ocfg;
        memset(&ocfg, 0, sizeof(ocfg));
        ocfg.version = 1u;
        ocfg.track_mode = DIJUN_B11_TRACK_FORCE_SEED;
        ocfg.flags = DIJUN_OZO_FLAG_ENABLE | DIJUN_OZO_FLAG_WNR | DIJUN_OZO_FLAG_FOCUS;
        ocfg.zoom_gain = 2.5f;
        ocfg.focus_azimuth = 15.0f;
        CHECK(xr_ozo_set_cfg(&ozo, &ocfg) == -ENOENT, "OZO FORCE_SEED missing license returns -ENOENT");

        ocfg.track_mode = DIJUN_B11_TRACK_AUTO;
        CHECK(xr_ozo_set_cfg(&ozo, &ocfg) == 0, "OZO AUTO missing license fail-open returns 0");
        struct dijun_ozo_state_v1 ost;
        xr_ozo_get_state(&ozo, &ost);
        CHECK(ost.active_track == DIJUN_B11_ACTIVE_TRACK_A && ost.fallback_count >= 1u,
              "OZO AUTO falls back to Track A");
        xr_ozo_deinit(&ozo);

        /* Reject forbidden library path */
        CHECK(xr_ozo_init(&ozo, "/vendor/lib64/soundfx/libozoaidl.so", lic_path) == 0, "ozo init bad lib");
        ocfg.track_mode = DIJUN_B11_TRACK_FORCE_SEED;
        CHECK(xr_ozo_set_cfg(&ozo, &ocfg) == -EPERM, "OZO rejects libozoaidl.so with -EPERM");
        xr_ozo_deinit(&ozo);
    }

    /* Reject bad license returning bool false (libozoaudio.so 0x23c004) */
    {
        char bad_lic[256];
        snprintf(bad_lic, sizeof(bad_lic), "%s/bad_ozo.license", work_dir);
        FILE *bfp = fopen(bad_lic, "wb");
        if (bfp) { fwrite("BAD!INVALID", 1, 11, bfp); fclose(bfp); }
        struct xr_ozo_ctx ozo;
        CHECK(xr_ozo_init(&ozo, mock_ozo_so, bad_lic) == 0, "ozo init bad lic");
        struct dijun_ozo_cfg_v1 ocfg;
        memset(&ocfg, 0, sizeof(ocfg));
        ocfg.version = 1u;
        ocfg.track_mode = DIJUN_B11_TRACK_FORCE_SEED;
        ocfg.flags = DIJUN_OZO_FLAG_ENABLE | DIJUN_OZO_FLAG_WNR;
        CHECK(xr_ozo_set_cfg(&ozo, &ocfg) == -EACCES, "OZO rejects bool-false setLicense with -EACCES");
        xr_ozo_deinit(&ozo);
        (void)unlink(bad_lic);
    }

    /* 3. Launch isolated dijun_seaaudio_worker + dijun_sidecar_bridge E2E */
    setenv("DIJUN_OZO_LIB_PATH", mock_ozo_so, 1);
    setenv("DIJUN_OZO_LICENSE_PATH", lic_path, 1);
    setenv("DIJUN_SEAAUDIO_SOCK_PATH", sea_sock, 1);
    setenv("DIJUN_SEAAUDIO_MODEL_PATH", model_path, 1);

    pid_t sea_pid = spawn_sea_worker(sea_worker_bin, sea_sock, mock_sea_so, model_path);
    CHECK(sea_pid > 0, "spawn isolated dijun_seaaudio_worker");

    /* P0-3: Verify socket mode is 0660 (never 0666) */
    {
        struct stat sst_mode;
        CHECK(stat(sea_sock, &sst_mode) == 0 && (sst_mode.st_mode & 0777) == 0660,
              "seaaudio.v1 socket mode strictly 0660");
    }

    /* P0-3: Verify SO_PEERCRED rejects unauthorized UID (cannot GET_STATE or OP_STOP) */
    {
        char auth_sock[256];
        snprintf(auth_sock, sizeof(auth_sock), "%s/seaaudio_auth.v1", work_dir);
        pid_t apid = fork();
        if (apid == 0) {
            execl(sea_worker_bin, sea_worker_bin,
                  "--sock", auth_sock, "--lib", mock_sea_so, "--model", model_path,
                  "--allowed-uid", "65534", (char *)NULL);
            _exit(127);
        }
        for (int i = 0; i < 60; i++) {
            struct stat st;
            if (stat(auth_sock, &st) == 0 && S_ISSOCK(st.st_mode)) break;
            usleep(10000);
        }
        int afd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        struct sockaddr_un aa;
        memset(&aa, 0, sizeof(aa));
        aa.sun_family = AF_UNIX;
        size_t alen = strlen(auth_sock);
        if (alen == 0u || alen >= sizeof(aa.sun_path)) { if (afd >= 0) close(afd); afd = -1; }
        else memcpy(aa.sun_path, auth_sock, alen + 1u);
        int crc = (afd >= 0) ? connect(afd, (struct sockaddr *)&aa, sizeof(aa)) : -1;
        bool denied = false;
        if (crc == 0) {
            struct dijun_sea_ipc_hdr stop_req;
            memset(&stop_req, 0, sizeof(stop_req));
            stop_req.magic = DIJUN_SEAAUDIO_IPC_MAGIC;
            stop_req.version = DIJUN_SEAAUDIO_IPC_VERSION;
            stop_req.opcode = DIJUN_SEA_OP_STOP;
            stop_req.req_id = 1u;
            (void)send(afd, &stop_req, sizeof(stop_req), MSG_NOSIGNAL);
            uint8_t rbuf[64];
            ssize_t rn = recv(afd, rbuf, sizeof(rbuf), 0);
            denied = (rn <= 0);
        } else {
            denied = true;
        }
        if (afd >= 0) close(afd);
        usleep(50000);
        int wstat = 0;
        bool still_alive = (waitpid(apid, &wstat, WNOHANG) == 0);
        CHECK(denied && still_alive, "SO_PEERCRED blocks unauthorized UID from OP_STOP");
        kill(apid, SIGTERM);
        (void)waitpid(apid, NULL, 0);
        (void)unlink(auth_sock);
    }

    /* P0-3: Verify worker rejects unsealed memfd (-EPERM) without crashing */
    {
        int wfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        struct sockaddr_un wa;
        memset(&wa, 0, sizeof(wa));
        wa.sun_family = AF_UNIX;
        size_t wlen = strlen(sea_sock);
        if (wlen == 0u || wlen >= sizeof(wa.sun_path)) { if (wfd >= 0) close(wfd); wfd = -1; }
        else memcpy(wa.sun_path, sea_sock, wlen + 1u);
        if (wfd >= 0 && connect(wfd, (struct sockaddr *)&wa, sizeof(wa)) == 0) {
            int16_t zeros[960];
            memset(zeros, 0, sizeof(zeros));
            int bad_mfd = make_test_memfd(zeros, sizeof(zeros), false);
            struct dijun_sea_ipc_hdr hdr;
            memset(&hdr, 0, sizeof(hdr));
            hdr.magic = DIJUN_SEAAUDIO_IPC_MAGIC;
            hdr.version = DIJUN_SEAAUDIO_IPC_VERSION;
            hdr.opcode = DIJUN_SEA_OP_PROCESS_MEMFD;
            hdr.req_id = 1u;
            struct dijun_sea_memfd_req mreq = {
                .frame_bytes = sizeof(zeros), .sample_rate = 48000u, .channels = 1u, .flags = 0u,
            };
            hdr.payload_len = sizeof(mreq);
            struct iovec iov[2] = { { &hdr, sizeof(hdr) }, { &mreq, sizeof(mreq) } };
            char cbuf[CMSG_SPACE(sizeof(int))];
            memset(cbuf, 0, sizeof(cbuf));
            struct msghdr m;
            memset(&m, 0, sizeof(m));
            m.msg_iov = iov;
            m.msg_iovlen = 2u;
            m.msg_control = cbuf;
            m.msg_controllen = sizeof(cbuf);
            struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
            cm->cmsg_level = SOL_SOCKET;
            cm->cmsg_type = SCM_RIGHTS;
            cm->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(cm), &bad_mfd, sizeof(int));
            (void)sendmsg(wfd, &m, MSG_NOSIGNAL);
            close(bad_mfd);
            struct dijun_sea_ipc_hdr resp;
            ssize_t rn = recv(wfd, &resp, sizeof(resp), 0);
            CHECK(rn >= (ssize_t)sizeof(resp) && resp.status == -EPERM,
                  "worker rejects unsealed memfd (missing F_SEAL_SHRINK) with -EPERM");
        } else {
            CHECK(false, "connect worker for unsealed memfd negative test");
        }
        if (wfd >= 0) close(wfd);
    }

    /* Process isolation maps check */
    CHECK(!proc_maps_contains(getpid(), "mock_recordcnn"), "audio.v1/host process does NOT map mock_recordcnn.so");
    CHECK(!proc_maps_contains(getpid(), "libozoaidl"), "audio.v1/host process does NOT map libozoaidl.so");

    struct dijun_bridge_cfg bcfg;
    memset(&bcfg, 0, sizeof(bcfg));
    bcfg.sock_dir = sock_dir;
    bcfg.stage_mask = 1u;
    bcfg.audio_only = true;
    bcfg.mock_audio = true;
    bcfg.enable_extra_uid = true;
    bcfg.extra_allowed_uid = geteuid();
    bcfg.deny_endpoint_subsys = -1;
    struct dijun_bridge_server srv;
    CHECK(dijun_bridge_init(&srv, &bcfg) == 0, "dijun_bridge_init audio.v1");

    struct srv_thread_arg ta = { .srv = &srv, .stop = 0 };
    pthread_t btid;
    CHECK(pthread_create(&btid, NULL, bridge_loop, &ta) == 0, "start bridge poll thread");

    int cfd = connect_audio_v1(sock_dir);
    CHECK(cfd >= 0, "connect audio.v1");
    uint32_t seq = 0u;

    /* 3a. MiSound 0x0050/0x0051 */
    struct dijun_misound_cfg_v1 mcfg;
    memset(&mcfg, 0, sizeof(mcfg));
    mcfg.version = 1u;
    mcfg.enable_mask = DIJUN_MISOUND_EN_TGEQ | DIJUN_MISOUND_EN_TECP_AGE;
    mcfg.age_preset = 2u;
    mcfg.tgeq_db[0] = 3.0f;
    CHECK(rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_MISOUND_SET_CFG, &mcfg, sizeof(mcfg), NULL, 0u, NULL) == 0,
          "0x0050 MISOUND_SET_CFG");
    struct dijun_misound_state_v1 mst;
    uint32_t rlen = 0u;
    CHECK(rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_MISOUND_GET_STATE, NULL, 0u, &mst, sizeof(mst), &rlen) == 0 &&
          rlen == sizeof(mst) && mst.active == 1u && mst.cfg.age_preset == 2u,
          "0x0051 MISOUND_GET_STATE");

    /* 3b. OZO 0x0052/0x0053/0x0054: Track B 500 frames @ 960f */
    struct dijun_ozo_cfg_v1 ocfg;
    memset(&ocfg, 0, sizeof(ocfg));
    ocfg.version = 1u;
    ocfg.track_mode = DIJUN_B11_TRACK_AUTO;
    ocfg.flags = DIJUN_OZO_FLAG_ENABLE | DIJUN_OZO_FLAG_WNR | DIJUN_OZO_FLAG_FOCUS;
    ocfg.zoom_gain = 3.0f;
    ocfg.focus_azimuth = 10.0f;
    CHECK(rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_OZO_SET_CFG, &ocfg, sizeof(ocfg), NULL, 0u, NULL) == 0,
          "0x0052 OZO_SET_CFG Track B");
    struct dijun_ozo_state_v1 ost;
    CHECK(rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_OZO_GET_STATE, NULL, 0u, &ost, sizeof(ost), &rlen) == 0 &&
          ost.active_track == DIJUN_B11_ACTIVE_TRACK_B && ost.license_loaded == 1u,
          "0x0053 OZO_GET_STATE Track B active + license_loaded=1");

    /* Verify FourCC mock recorded exact calls */
    void *oh = dlopen(mock_ozo_so, RTLD_NOW | RTLD_NOLOAD);
    if (oh) {
        int (*get_st)(uint32_t *, uint32_t *, double *, uint32_t *, size_t *) =
            (int (*)(uint32_t *, uint32_t *, double *, uint32_t *, size_t *))dlsym(oh, "mock_ozo_test_get_stats");
        uint32_t wnr_v = 0u, foc_v = 0u, calls = 0u;
        double zg = 0.0;
        size_t lbytes = 0u;
        if (get_st) {
            CHECK(get_st(&wnr_v, &foc_v, &zg, &calls, &lbytes) == 1 &&
                  wnr_v == XR_OZO_CC_WNR1 && foc_v == XR_OZO_CC_FOM1 &&
                  fabs(zg - 3.0) < 1e-6 && lbytes > 0u,
                  "mock OZO FourCC wnr1/fom1/focg=3.0 & license bytes read");
        }
        void (*get_dims)(uint32_t *, uint32_t *) =
            (void (*)(uint32_t *, uint32_t *))dlsym(oh, "mock_ozo_test_get_focus_dims_calls");
        uint32_t fw_c = 99u, fh_c = 99u;
        if (get_dims) {
            get_dims(&fw_c, &fh_c);
            CHECK(fw_c == 0u && fh_c == 0u,
                  "P1: zero focus_width/height does NOT emit FOCW/FOCH calls");
        }
    }

    static uint8_t req_buf[sizeof(struct dijun_b11_pcm_req_hdr) + 960 * 2 * 2];
    static uint8_t rsp_buf[sizeof(struct dijun_b11_pcm_resp_hdr) + 960 * 2 * 2];
    struct dijun_b11_pcm_req_hdr ph = {
        .sample_rate = 48000u, .channels = 2u, .frames = 960u,
        .bit_width_flags = 16u, .track_mode = DIJUN_B11_TRACK_AUTO, .flags = 0u,
    };
    int16_t *in_s = (int16_t *)(req_buf + sizeof(ph));
    for (int i = 0; i < 960 * 2; i++) in_s[i] = 4000;
    memcpy(req_buf, &ph, sizeof(ph));

    int ozo_b_ok = 0;
    for (int i = 0; i < 500; i++) {
        if (rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_OZO_PROCESS_PCM, req_buf, sizeof(req_buf),
                      rsp_buf, sizeof(rsp_buf), &rlen) == 0) {
            struct dijun_b11_pcm_resp_hdr rh;
            memcpy(&rh, rsp_buf, sizeof(rh));
            if (rh.active_track == DIJUN_B11_ACTIVE_TRACK_B) ozo_b_ok++;
        }
    }
    CHECK(ozo_b_ok == 500, "OZO Track B processed 500/500 frames @ 960f");

    /* 3c. seaaudio 0x0055/0x0056/0x0057: 500 frames @ 960f mono via isolated worker memfd */
    struct dijun_seaaudio_cfg_v1 scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.version = 1u;
    scfg.track_mode = DIJUN_B11_TRACK_AUTO;
    scfg.enable = 1u;
    scfg.sample_rate = 48000u;
    scfg.channels = 1u;
    scfg.bit_width_flags = 16u;
    scfg.backend_pref = 1u; /* CPU */
    CHECK(rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_SEAAUDIO_SET_CFG, &scfg, sizeof(scfg), NULL, 0u, NULL) == 0,
          "0x0055 SEAAUDIO_SET_CFG");

    struct dijun_seaaudio_state_v1 sst;
    CHECK(rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_SEAAUDIO_GET_STATE, NULL, 0u, &sst, sizeof(sst), &rlen) == 0 &&
          sst.worker_alive == 1u && sst.model_loaded == 1u && sst.worker_pid == (uint32_t)sea_pid,
          "0x0056 SEAAUDIO_GET_STATE alive + isolated PID");
    CHECK(proc_maps_contains(sea_pid, "mock_recordcnn"), "isolated worker maps DOES contain mock_recordcnn.so");
    CHECK(sst.rss_kib > 0u && sst.rss_kib < 98304u, "seaaudio worker RSS < 96 MiB");

    struct dijun_b11_pcm_req_hdr sph = {
        .sample_rate = 48000u, .channels = 1u, .frames = 960u,
        .bit_width_flags = 16u, .track_mode = DIJUN_B11_TRACK_AUTO, .flags = 0u,
    };
    uint8_t sreq[sizeof(sph) + 960 * 2];
    uint8_t srsp[sizeof(struct dijun_b11_pcm_resp_hdr) + 960 * 2];
    memcpy(sreq, &sph, sizeof(sph));
    int16_t *sin_s = (int16_t *)(sreq + sizeof(sph));
    for (int i = 0; i < 960; i++) sin_s[i] = 8000;

    int sea_b_ok = 0;
    for (int i = 0; i < 500; i++) {
        if (rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_SEAAUDIO_PROCESS_PCM, sreq, sizeof(sreq),
                      srsp, sizeof(srsp), &rlen) == 0) {
            struct dijun_b11_pcm_resp_hdr rh;
            memcpy(&rh, srsp, sizeof(rh));
            int16_t *sout_s = (int16_t *)(srsp + sizeof(rh));
            if (rh.active_track == DIJUN_B11_ACTIVE_TRACK_B && sout_s[0] == 2000) sea_b_ok++;
        }
    }
    CHECK(sea_b_ok == 500, "seaaudio Track B processed 500/500 frames via isolated worker memfd");

    /* 3d. kill -9 fault injection -> immediate Track A fallback -> restart -> Track B recovery */
    kill(sea_pid, SIGKILL);
    (void)waitpid(sea_pid, NULL, 0);
    (void)unlink(sea_sock);

    CHECK(rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_SEAAUDIO_PROCESS_PCM, sreq, sizeof(sreq),
                    srsp, sizeof(srsp), &rlen) == 0,
          "post kill -9 frame still succeeds via Track A");
    struct dijun_b11_pcm_resp_hdr fbh;
    memcpy(&fbh, srsp, sizeof(fbh));
    CHECK(fbh.active_track == DIJUN_B11_ACTIVE_TRACK_A && fbh.fallback_triggered == 1u,
          "kill -9 triggers seamless Track A fallback");

    /* Respawn isolated worker (simulating dijun_sidecar_init SIGCHLD supervisor) */
    sea_pid = spawn_sea_worker(sea_worker_bin, sea_sock, mock_sea_so, model_path);
    CHECK(sea_pid > 0, "respawn isolated dijun_seaaudio_worker");
    /* P0-4 regression: call GET_STATE FIRST after restart (reconnects sea_fd before PROCESS_PCM!) */
    struct dijun_seaaudio_state_v1 post_rst_st;
    CHECK(rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_SEAAUDIO_GET_STATE, NULL, 0u,
                    &post_rst_st, sizeof(post_rst_st), &rlen) == 0 &&
          post_rst_st.worker_alive == 1u && post_rst_st.model_loaded == 0u &&
          post_rst_st.worker_pid == (uint32_t)sea_pid,
          "P0-4: post-restart GET_STATE reconnects first (model_loaded=0)");
    CHECK(rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_SEAAUDIO_PROCESS_PCM, sreq, sizeof(sreq),
                    srsp, sizeof(srsp), &rlen) == 0,
          "post respawn frame succeeds");
    struct dijun_b11_pcm_resp_hdr rbh;
    memcpy(&rbh, srsp, sizeof(rbh));
    int16_t *rout_s = (int16_t *)(srsp + sizeof(rbh));
    CHECK(rbh.active_track == DIJUN_B11_ACTIVE_TRACK_B && rbh.fallback_triggered == 0u &&
          rout_s[0] == 2000,
          "P0-4: GET_STATE-first reconnect still auto-reconfigures and restores Track B");

    /* P1: Zero-copy sealed memfd mode on BOTH 0x0054 (OZO) and 0x0057 (seaaudio) */
    {
        int16_t ozo_pcm[960 * 2];
        for (int i = 0; i < 960 * 2; i++) ozo_pcm[i] = 4000;
        int omfd = make_test_memfd(ozo_pcm, sizeof(ozo_pcm), true);
        struct dijun_b11_pcm_resp_hdr zrh;
        CHECK(omfd >= 0 && rpc_audio_fd(cfd, &seq, DIJUN_AUDIO_OP_OZO_PROCESS_PCM,
                                        &ph, sizeof(ph), omfd, &zrh, sizeof(zrh), &rlen) == 0 &&
              rlen == sizeof(zrh) && zrh.active_track == DIJUN_B11_ACTIVE_TRACK_B,
              "P1: 0x0054 OZO zero-copy sealed memfd succeeds");
        if (omfd >= 0) {
            int16_t *om = (int16_t *)mmap(NULL, sizeof(ozo_pcm), PROT_READ, MAP_SHARED, omfd, 0);
            CHECK(om != MAP_FAILED && om[0] == 5200, "P1: 0x0054 OZO memfd transformed in-place (4000->5200)");
            if (om != MAP_FAILED) munmap(om, sizeof(ozo_pcm));
            close(omfd);
        }

        int16_t sea_pcm[960];
        for (int i = 0; i < 960; i++) sea_pcm[i] = 8000;
        int smfd = make_test_memfd(sea_pcm, sizeof(sea_pcm), true);
        CHECK(smfd >= 0 && rpc_audio_fd(cfd, &seq, DIJUN_AUDIO_OP_SEAAUDIO_PROCESS_PCM,
                                        &sph, sizeof(sph), smfd, &zrh, sizeof(zrh), &rlen) == 0 &&
              rlen == sizeof(zrh) && zrh.active_track == DIJUN_B11_ACTIVE_TRACK_B,
              "P1: 0x0057 seaaudio zero-copy sealed memfd succeeds");
        if (smfd >= 0) {
            int16_t *sm = (int16_t *)mmap(NULL, sizeof(sea_pcm), PROT_READ, MAP_SHARED, smfd, 0);
            CHECK(sm != MAP_FAILED && sm[0] == 2000, "P1: 0x0057 seaaudio memfd transformed in-place (8000->2000)");
            if (sm != MAP_FAILED) munmap(sm, sizeof(sea_pcm));
            close(smfd);
        }

        int bad_mfd = make_test_memfd(sea_pcm, sizeof(sea_pcm), false);
        CHECK(bad_mfd >= 0 && rpc_audio_fd(cfd, &seq, DIJUN_AUDIO_OP_SEAAUDIO_PROCESS_PCM,
                                           &sph, sizeof(sph), bad_mfd, &zrh, sizeof(zrh), &rlen) == -EPERM,
              "P1: bridge rejects unsealed memfd on 0x0057 with -EPERM");
        if (bad_mfd >= 0) close(bad_mfd);
    }

    /* 3e. 0x0058 A/B Telemetry */
    struct dijun_b11_ab_telemetry_v1 tel;
    CHECK(rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_B11_AB_TELEMETRY, NULL, 0u, &tel, sizeof(tel), &rlen) == 0 &&
          rlen == sizeof(tel),
          "0x0058 B11_AB_TELEMETRY");
    CHECK(tel.ozo_track_b_frames == 501u * 960u &&
          tel.sea_track_b_frames == 502u * 960u &&
          tel.sea_fallbacks >= 1u &&
          tel.sea_worker_restarts >= 1u &&
          tel.sea_worker_alive == 1u,
          "telemetry exact Track A/B counts, fallback, restart");
    CHECK(((double)tel.ozo_rtf_q16_b / 65536.0) < 0.25 &&
          ((double)tel.sea_rtf_q16_b / 65536.0) < 0.35,
          "Track B RTF gates (OZO < 0.25, seaaudio < 0.35)");

    printf("INFO: B11_AB ozo_b_us=%u ozo_rtf=%.4f sea_b_us=%u sea_rtf=%.4f sea_fb=%u sea_restarts=%u sea_rss_kib=%u\n",
           tel.ozo_last_us_b, (double)tel.ozo_rtf_q16_b / 65536.0,
           tel.sea_last_us_b, (double)tel.sea_rtf_q16_b / 65536.0,
           tel.sea_fallbacks, tel.sea_worker_restarts, tel.sea_rss_kib);

    /* 4. Two full init -> 50 frames -> deinit cycles checking fd_delta == 0 */
    for (int cyc = 0; cyc < 2; cyc++) {
        struct dijun_seaaudio_cfg_v1 c2 = scfg;
        CHECK(rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_SEAAUDIO_SET_CFG, &c2, sizeof(c2), NULL, 0u, NULL) == 0,
              "cycle sea configure");
        for (int i = 0; i < 50; i++) {
            CHECK(rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_SEAAUDIO_PROCESS_PCM, sreq, sizeof(sreq),
                            srsp, sizeof(srsp), &rlen) == 0, "cycle sea frame");
        }
        c2.enable = 0u;
        CHECK(rpc_audio(cfd, &seq, DIJUN_AUDIO_OP_SEAAUDIO_SET_CFG, &c2, sizeof(c2), NULL, 0u, NULL) == 0,
              "cycle sea disable");
    }

    close(cfd);
    __atomic_store_n(&ta.stop, 1, __ATOMIC_RELEASE);
    (void)pthread_join(btid, NULL);
    (void)dijun_bridge_shutdown(&srv);

    kill(sea_pid, SIGTERM);
    (void)waitpid(sea_pid, NULL, 0);
    (void)unlink(sea_sock);

    /* P0-4: Non-blocking main epoll verification (200ms stalling seaaudio.v1 must NOT stall GET_AUDIO_PROFILE) */
    {
        struct stall_srv_arg starg;
        memset(&starg, 0, sizeof(starg));
        snprintf(starg.path, sizeof(starg.path), "%s/stall_sea.v1", work_dir);
        pthread_t stid;
        CHECK(pthread_create(&stid, NULL, stall_sea_server, &starg) == 0, "spawn stalling sea server");
        while (!__atomic_load_n(&starg.ready, __ATOMIC_ACQUIRE)) usleep(2000);

        setenv("DIJUN_SEAAUDIO_SOCK_PATH", starg.path, 1);
        char sdir2[256];
        snprintf(sdir2, sizeof(sdir2), "%s/sc2", work_dir);
        (void)mkdir(sdir2, 0755);
        struct dijun_bridge_cfg bcfg2 = bcfg;
        bcfg2.sock_dir = sdir2;
        struct dijun_bridge_server srv2;
        CHECK(dijun_bridge_init(&srv2, &bcfg2) == 0, "init bridge2 for non-blocking epoll test");
        struct srv_thread_arg ta2 = { .srv = &srv2, .stop = 0 };
        pthread_t btid2;
        CHECK(pthread_create(&btid2, NULL, bridge_loop, &ta2) == 0, "start bridge2 poll");

        int c_slow = connect_audio_v1(sdir2);
        int c_fast = connect_audio_v1(sdir2);
        struct async_req_arg areq = { .cfd = c_slow, .rc = -99 };
        pthread_t art;
        uint64_t t0 = t_mono_ms();
        CHECK(pthread_create(&art, NULL, async_sea_get_state, &areq) == 0, "dispatch slow sea GET_STATE");
        usleep(15000);
        uint32_t fseq = 1u, flen = 0u;
        struct dijun_audio_profile_cfg pcfg;
        int frc = rpc_audio(c_fast, &fseq, DIJUN_AUDIO_OP_GET_AUDIO_PROFILE,
                            NULL, 0u, &pcfg, sizeof(pcfg), &flen);
        uint64_t fast_dt = t_mono_ms() - t0;
        (void)pthread_join(art, NULL);
        printf("INFO: NONBLOCK_EPOLL fast_profile_ms=%llu slow_rc=%d fast_rc=%d\n",
               (unsigned long long)fast_dt, areq.rc, frc);
        CHECK(frc == 0 && areq.rc == 0 && fast_dt < 100ull,
              "P0-4: stalling 200ms seaaudio.v1 does NOT block main epoll GET_AUDIO_PROFILE (<100ms)");

        close(c_slow);
        close(c_fast);
        __atomic_store_n(&ta2.stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(btid2, NULL);
        (void)dijun_bridge_shutdown(&srv2);
        __atomic_store_n(&starg.stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(stid, NULL);
        (void)rmdir(sdir2);
        setenv("DIJUN_SEAAUDIO_SOCK_PATH", sea_sock, 1);
    }

    (void)unlink(lic_path);
    (void)unlink(model_path);
    (void)rmdir(sock_dir);

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0, "fd_delta == 0");

    printf("WAVE_A3_B11_SIDECAR_AB_TEST %s pass=%d fail=%d fd_delta=%d\n",
           (g_fail == 0) ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
