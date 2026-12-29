/* SPDX-License-Identifier: Apache-2.0
 * test_r8_r10_cam_provider_sidecar_hook.c - 3-mode host integration test for
 * the minimal CAM-S1 hook in `bsp/sidecar-init/dijun_sidecar_init.c`.
 *
 * Verifies:
 *   1. k_ld_config_txt includes /odm/lib64/camera/plugins/common & /odm/lib64/camera/zsl.
 *   2. is_restricted_sec_socket_name("cam_provider.v1") == true and
 *      ensure_dijun_socket_perms_in_dir() keeps cam_provider.v1 strictly 0660
 *      (tightens 0666 -> 0660; never widens).
 *   3. Minimal surgical hook in dijun_sidecar_init.c preserves existing
 *      launch_xring_cam_host() (os4_hal_bridge.cpp) unchanged and does not
 *      touch R2 face_misa.v1 implementation blocks.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../../camera-daemon/src/cam_provider_sidecar_ctrl.h"
#include "../include/dijun_prop_area.h"
#include "../include/dijun_sidecar_mounts.h"

extern const char *dijun_sidecar_ld_config_for_test(void);
extern bool dijun_sidecar_is_restricted_sec_socket_for_test(const char *name);
extern void dijun_test_ensure_socket_perms_in_dir(const char *sock_dir);
extern int dijun_sidecar_setup_pids_cgroups_for_test(const char *pids_root, pid_t self_pid);
extern int dijun_sidecar_setup_pids_cgroups_with_dirfd_for_test(const char *pids_root,
                                                                pid_t self_pid,
                                                                int *out_cam_dirfd);
extern unsigned dijun_sidecar_pids_max_default_for_test(void);
extern unsigned dijun_sidecar_cam_pids_max_default_for_test(void);
extern void dijun_test_cam_prov_set_cgroup_procs_path(const char *path);
extern int dijun_test_cam_prov_set_cgroup_dirfd(int dirfd);
extern uint64_t dijun_test_cam_prov_get_cgroup_enroll_err_count(void);
extern void dijun_test_cam_prov_reset_cgroup_enroll_err_count(void);
extern pid_t dijun_test_spawn_sidecar_pdeathsig_probe(const char *bin_path, const char *arg1);
extern pid_t dijun_test_spawn_sidecar_pdeathsig_probe_ex(const char *bin_path,
                                                         const char *arg1,
                                                         uint64_t caps_mask);
extern int dijun_test_cam_prov_hook_arm_and_run(const char *conf_path,
                                                const struct cam_prov_sys_ops *override_ops,
                                                void *ops_ctx,
                                                struct cam_prov_snapshot *out_after_arm,
                                                struct cam_prov_snapshot *out_after_reclaim);
extern void dijun_test_cam_prov_hook_set_paths(const char *sdsr_src,
                                               const char *sdsr_dst,
                                               const char *etc_tz_path);
extern pid_t dijun_test_cam_prov_spawn_adapter_direct(const struct cam_prov_spawn_req *req);
extern bool dijun_test_sidecar_periodic_sync_due(uint64_t now_ms, uint64_t *last_ms,
                                                 uint64_t interval_ms, bool defer_for_cam);
extern int dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(const char *core_root,
                                                                      const char *cam_root,
                                                                      bool cam_mounted,
                                                                      const char *shim_root,
                                                                      bool *out_injected);

struct dijun_test_t748_interlock_result {
    uint64_t prewarm_barrier_elapsed_ms;
    uint64_t prop_pumps_during_wait;
    uint64_t acq_pumps_during_wait;
    uint64_t sm_ready_prop_seq;
    bool     prop_val_is_true;
    bool     coalesce_during_wait_ok;
    bool     acquire_ready_ok;
    bool     a10_reclaim_ok;
    bool     prewarm_ttl_abort_ok;
    bool     reclaim_force_cancel_ok;
    uint32_t cap_250ms_warn_count;
};

extern int dijun_test_cam_prov_t748_interlock_e2e(
    const char *conf_path,
    const char *prop_dir,
    const char *sock_std_path,
    const char *sock_sys_path,
    const struct cam_prov_sys_ops *override_ops,
    void *ops_ctx,
    int mode,
    void (*on_entering_prewarm_bg)(const char *cam_sock_path, void *bg_ctx),
    void *bg_ctx,
    struct dijun_test_t748_interlock_result *out_res);

/* ---- R11-FaceT748 Real Interlock Simulation Fixtures ---- */
struct t748_mock_ctx {
    char sock_std_path[256];
    char sock_sys_path[256];
    char cam_sock_path[256];
    int mode; /* 0=interlock+coalesce, 1=ttl_hang, 2=reclaim_force */
    uint32_t sm_delay_ms;
    uint32_t bg_send_gap_ms; /* optional delay between connect() and send() to test sibling peer wakeup */
    int sm_ready;
    int vnd_ready;
    int sm_prop_ack;
    int vnd_prop_ack;
    int cap_250ms_warns;
    int provider_alive;
    int slots_killed;
    int bg_acq_ok;
    int bg_cancel_ok;
    pthread_t sm_tid;
    pthread_t vnd_tid;
    pthread_t bg_tid;
    bool sm_started;
    bool vnd_started;
    bool bg_started;
    pthread_mutex_t mu;
};

static int t748_send_setprop2_sync(const char *sock_path, const char *name, const char *val)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    uint32_t cmd = DIJUN_PROP_MSG_SETPROP2;
    uint32_t nlen = (uint32_t)strlen(name);
    uint32_t vlen = (uint32_t)strlen(val);
    if (send(fd, &cmd, sizeof(cmd), MSG_NOSIGNAL) != (ssize_t)sizeof(cmd) ||
        send(fd, &nlen, sizeof(nlen), MSG_NOSIGNAL) != (ssize_t)sizeof(nlen) ||
        send(fd, name, nlen, MSG_NOSIGNAL) != (ssize_t)nlen ||
        send(fd, &vlen, sizeof(vlen), MSG_NOSIGNAL) != (ssize_t)sizeof(vlen) ||
        send(fd, val, vlen, MSG_NOSIGNAL) != (ssize_t)vlen) {
        close(fd);
        return -EIO;
    }
    int32_t status = -1;
    struct timeval tv;
    tv.tv_sec = 1;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ssize_t rn = recv(fd, &status, sizeof(status), MSG_WAITALL);
    close(fd);
    if (rn != (ssize_t)sizeof(status)) return -ETIMEDOUT;
    return (status == DIJUN_PROP_SUCCESS) ? 0 : -EIO;
}

static void *t748_fake_sm_thread(void *arg)
{
    struct t748_mock_ctx *m = (struct t748_mock_ctx *)arg;
    if (m->sm_delay_ms > 0u) {
        usleep(m->sm_delay_ms * 1000u);
    }
    if (m->mode == 1) {
        /* TTL expiry test: never responds to PING */
        return NULL;
    }
    /* Real interlock: MUST synchronously write servicemanager.ready=true to T748
     * and wait for DIJUN_PROP_SUCCESS reply BEFORE becoming ready to answer PING! */
    int rc = t748_send_setprop2_sync(m->sock_std_path, "servicemanager.ready", "true");
    if (rc == 0) {
        __atomic_store_n(&m->sm_prop_ack, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&m->sm_ready, 1, __ATOMIC_RELEASE);
    }
    return NULL;
}

static void *t748_fake_vndsm_thread(void *arg)
{
    struct t748_mock_ctx *m = (struct t748_mock_ctx *)arg;
    if (m->sm_delay_ms > 0u) {
        usleep((m->sm_delay_ms + 2u) * 1000u);
    }
    if (m->mode == 1) {
        return NULL;
    }
    int rc = t748_send_setprop2_sync(m->sock_sys_path, "servicemanager.ready", "true");
    if (rc == 0) {
        __atomic_store_n(&m->vnd_prop_ack, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&m->vnd_ready, 1, __ATOMIC_RELEASE);
    }
    return NULL;
}

static void *t748_bg_client_thread(void *arg)
{
    struct t748_mock_ctx *m = (struct t748_mock_ctx *)arg;
    /* Wait briefly so T748 has entered wait_sm_ready_locked() */
    usleep(5000);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return NULL;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", m->cam_sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return NULL;
    }
    if (m->bg_send_gap_ms > 0u) {
        usleep(m->bg_send_gap_ms * 1000u);
    }
    struct timeval tv = { 2, 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (m->mode == 0) {
        const char *cmd = "ACQUIRE xring_cam_host";
        if (send(fd, cmd, strlen(cmd), MSG_NOSIGNAL) == (ssize_t)strlen(cmd)) {
            char resp[256];
            memset(resp, 0, sizeof(resp));
            ssize_t rn = recv(fd, resp, sizeof(resp) - 1u, 0);
            if (rn > 0 && strncmp(resp, "OK READY ", 9) == 0) {
                __atomic_store_n(&m->bg_acq_ok, 1, __ATOMIC_RELEASE);
            }
        }
        /* Disconnect immediately after OK READY -> triggers A10 idle reclaim */
    } else if (m->mode == 2) {
        const char *cmd = "RECLAIM FORCE";
        if (send(fd, cmd, strlen(cmd), MSG_NOSIGNAL) == (ssize_t)strlen(cmd)) {
            char resp[256];
            memset(resp, 0, sizeof(resp));
            ssize_t rn = recv(fd, resp, sizeof(resp) - 1u, 0);
            if (rn > 0 && (strncmp(resp, "OK IDLE", 7) == 0 || strncmp(resp, "OK STOPPING", 11) == 0)) {
                __atomic_store_n(&m->bg_cancel_ok, 1, __ATOMIC_RELEASE);
            }
        }
    }
    close(fd);
    return NULL;
}

static void t748_on_entering_prewarm_bg(const char *cam_sock_path, void *bg_ctx)
{
    struct t748_mock_ctx *m = (struct t748_mock_ctx *)bg_ctx;
    if (!m || !cam_sock_path) return;
    snprintf(m->cam_sock_path, sizeof(m->cam_sock_path), "%s", cam_sock_path);
    if (m->mode == 0 || m->mode == 2) {
        if (pthread_create(&m->bg_tid, NULL, t748_bg_client_thread, m) == 0) {
            m->bg_started = true;
        }
    }
}

static pid_t t748_mock_spawn(const struct cam_prov_spawn_req *req, void *ctx)
{
    struct t748_mock_ctx *m = (struct t748_mock_ctx *)ctx;
    if (!req || !m) return -EINVAL;
    if (req->slot == CAM_SLOT_SERVICEMANAGER) {
        if (!m->sm_started && pthread_create(&m->sm_tid, NULL, t748_fake_sm_thread, m) == 0) {
            m->sm_started = true;
        }
        return 21001;
    }
    if (req->slot == CAM_SLOT_VNDSERVICEMANAGER) {
        if (!m->vnd_started && pthread_create(&m->vnd_tid, NULL, t748_fake_vndsm_thread, m) == 0) {
            m->vnd_started = true;
        }
        return 21002;
    }
    if (req->slot == CAM_SLOT_PROVIDER) {
        __atomic_store_n(&m->provider_alive, 1, __ATOMIC_RELEASE);
    }
    return 21000 + (pid_t)req->slot + 1;
}

static int t748_mock_probe_sm_ready(const char *dir, const char *dev_name, void *ctx)
{
    (void)dir;
    struct t748_mock_ctx *m = (struct t748_mock_ctx *)ctx;
    if (!m || !dev_name) return -EINVAL;
    if (strcmp(dev_name, "binder") == 0) {
        return __atomic_load_n(&m->sm_ready, __ATOMIC_ACQUIRE) ? 0 : -EAGAIN;
    }
    if (strcmp(dev_name, "vndbinder") == 0) {
        return __atomic_load_n(&m->vnd_ready, __ATOMIC_ACQUIRE) ? 0 : -EAGAIN;
    }
    return -EAGAIN;
}

static int t748_mock_probe_aidl(const char *dir, const char *name, void *ctx)
{
    (void)dir;
    (void)name;
    struct t748_mock_ctx *m = (struct t748_mock_ctx *)ctx;
    return (m && __atomic_load_n(&m->provider_alive, __ATOMIC_ACQUIRE)) ? 0 : -EAGAIN;
}

static int t748_mock_signal(pid_t pid, int sig, void *ctx)
{
    (void)pid;
    (void)sig;
    struct t748_mock_ctx *m = (struct t748_mock_ctx *)ctx;
    if (m) {
        __atomic_store_n(&m->provider_alive, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&m->slots_killed, 1, __ATOMIC_RELEASE);
    }
    return 0;
}

static pid_t t748_mock_waitpid_nb(pid_t pid, int *wstatus, void *ctx)
{
    struct t748_mock_ctx *m = (struct t748_mock_ctx *)ctx;
    if (m && __atomic_load_n(&m->slots_killed, __ATOMIC_ACQUIRE) != 0 && pid >= 21000) {
        if (wstatus) *wstatus = 0;
        return pid;
    }
    return 0;
}

static void t748_mock_log(const char *msg, void *ctx)
{
    struct t748_mock_ctx *m = (struct t748_mock_ctx *)ctx;
    if (m && msg && strstr(msg, "cap 250ms") != NULL) {
        __atomic_fetch_add(&m->cap_250ms_warns, 1, __ATOMIC_RELAXED);
    }
}

struct hook_mock_ctx {
    int probe_calls;
};

static int hook_mock_mount(const char *dir, uint32_t *maj, void *ctx)
{
    (void)ctx;
    (void)mkdir(dir, 0755);
    if (maj) *maj = 511u;
    return 0;
}

static int hook_mock_umount(const char *dir, void *ctx)
{
    (void)ctx;
    (void)rmdir(dir);
    return 0;
}

struct r12_ttl_mock_ctx {
    uint64_t vclock;
    int killed;
};

static uint64_t r12_mock_now_ms_cb(void *ctx)
{
    struct r12_ttl_mock_ctx *m = (struct r12_ttl_mock_ctx *)ctx;
    return __atomic_load_n(&m->vclock, __ATOMIC_ACQUIRE);
}

static void r12_mock_sleep_noop(uint32_t ms, void *ctx)
{
    (void)ms;
    (void)ctx;
}

static pid_t r12_mock_spawn_noop(const struct cam_prov_spawn_req *req, void *ctx)
{
    struct r12_ttl_mock_ctx *m = (struct r12_ttl_mock_ctx *)ctx;
    __atomic_store_n(&m->killed, 0, __ATOMIC_RELEASE);
    return (pid_t)(42000 + (int)req->slot);
}

static int r12_mock_probe_ok(const char *dir, const char *name, void *ctx)
{
    (void)dir; (void)name; (void)ctx;
    return 0;
}

static int r12_mock_sig_ok(pid_t pid, int sig, void *ctx)
{
    struct r12_ttl_mock_ctx *m = (struct r12_ttl_mock_ctx *)ctx;
    (void)pid;
    if (sig != 0) __atomic_store_n(&m->killed, 1, __ATOMIC_RELEASE);
    return 0;
}

static pid_t r12_mock_waitpid_reaped(pid_t pid, int *status, void *ctx)
{
    struct r12_ttl_mock_ctx *m = (struct r12_ttl_mock_ctx *)ctx;
    if (__atomic_load_n(&m->killed, __ATOMIC_ACQUIRE) == 0) {
        return 0; /* still alive */
    }
    if (status) *status = 0;
    return pid;
}

static int r12_mock_mount_ok(const char *dir, uint32_t *out_major, void *ctx)
{
    (void)dir; (void)ctx;
    if (out_major) *out_major = 250u;
    return 0;
}

static int r12_mock_umount_ok(const char *dir, void *ctx)
{
    (void)dir; (void)ctx;
    return 0;
}

static int hook_mock_probe(const char *dir, const char *name, void *ctx)
{
    (void)dir;
    (void)name;
    struct hook_mock_ctx *hm = (struct hook_mock_ctx *)ctx;
    hm->probe_calls++;
    return (hm->probe_calls >= 2) ? 0 : -EAGAIN;
}

static void hook_mock_log(const char *msg, void *ctx)
{
    (void)msg;
    (void)ctx;
}

static void write_file_perm(const char *path, const char *content, mode_t mode)
{
    (void)unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd >= 0) {
        if (content && content[0]) {
            ssize_t w = write(fd, content, strlen(content));
            (void)w;
        }
        close(fd);
        (void)chmod(path, mode);
    }
}

static int g_pass = 0;
static int g_fail = 0;

#define HCHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt;
}

static int bind_unix_sock(const char *path, mode_t mode)
{
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    memcpy(addr.sun_path, path, strlen(path) + 1u);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    (void)chmod(path, mode);
    return fd;
}

static char g_hook_pd_mark[256];
static void hook_pd_sigterm_handler(int sig)
{
    (void)sig;
    if (g_hook_pd_mark[0]) {
        int fd = open(g_hook_pd_mark, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0) {
            ssize_t w = write(fd, "GOT_SIGTERM\n", 12);
            (void)w;
            close(fd);
        }
    }
    _exit(0);
}

static bool hook_parse_core_zero(const char *limits_path, char *out_pair, size_t out_cap)
{
    if (out_pair && out_cap > 0u) out_pair[0] = '\0';
    int fd = open(limits_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return false;
    buf[(size_t)n] = '\0';
    char *line = strstr(buf, "Max core file size");
    if (!line) return false;
    char soft[64] = {0}, hard[64] = {0};
    if (sscanf(line + strlen("Max core file size"), "%63s %63s", soft, hard) != 2) {
        return false;
    }
    if (out_pair && out_cap > 0u) {
        snprintf(out_pair, out_cap, "core_soft=%s core_hard=%s", soft, hard);
    }
    return strcmp(soft, "0") == 0 && strcmp(hard, "0") == 0;
}

static int maybe_run_hook_pd_child(int argc, char **argv)
{
    if (argc < 2 || strncmp(argv[1], "--hook-pd-child=", 16) != 0) return -1;
    char spec[1024];
    snprintf(spec, sizeof(spec), "%s", argv[1] + 16);
    char *s1 = strchr(spec, '|');
    if (!s1) _exit(2);
    *s1++ = '\0';
    char *s2 = strchr(s1, '|');
    if (!s2) _exit(2);
    *s2++ = '\0';
    char *s3 = strchr(s2, '|');
    if (!s3) _exit(2);
    *s3++ = '\0';
    snprintf(g_hook_pd_mark, sizeof(g_hook_pd_mark), "%s", s2);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = hook_pd_sigterm_handler;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGTERM, &sa, NULL);

    char pair[128];
    (void)hook_parse_core_zero("/proc/self/limits", pair, sizeof(pair));
    int dumpable = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
    int pdsig = 0;
    (void)prctl(PR_GET_PDEATHSIG, &pdsig, 0, 0, 0);
    char lrep[256];
    snprintf(lrep, sizeof(lrep), "%s dumpable=%d pdeathsig=%d\n",
             pair[0] ? pair : "core_soft=missing core_hard=missing", dumpable, pdsig);
    write_file_perm(s3, lrep, 0644);
    char b[32];
    snprintf(b, sizeof(b), "%d\n", pdsig);
    write_file_perm(s1, b, 0644);
    snprintf(b, sizeof(b), "%d\n", (int)getpid());
    write_file_perm(spec, b, 0644);
    for (;;) pause();
    _exit(0);
}

int main(int argc, char **argv)
{
    int cm = maybe_run_hook_pd_child(argc, argv);
    if (cm >= 0) return cm;
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    const char *bsp_root = (argc > 2 && argv[2][0]) ? argv[2] : "";
    char td[80];
    snprintf(td, sizeof(td), "%s/csh_%ld", base, (long)getpid());
    (void)mkdir(td, 0775);

    int fd0 = count_open_fds();

    /* 1. Verify Bionic linker search paths cover all 79+15 MIVI subdirectories */
    const char *ldcfg = dijun_sidecar_ld_config_for_test();
    HCHECK(ldcfg != NULL, "ld.config.txt non-NULL");
    HCHECK(strstr(ldcfg, "/odm/lib64/camera/suite:") != NULL, "ld.config includes /odm/lib64/camera/suite");
    HCHECK(strstr(ldcfg, "/odm/lib64/camera/node:") != NULL, "ld.config includes /odm/lib64/camera/node");
    HCHECK(strstr(ldcfg, "/odm/lib64/camera/plugins:") != NULL, "ld.config includes /odm/lib64/camera/plugins");
    HCHECK(strstr(ldcfg, "/odm/lib64/camera/plugins/common:") != NULL, "ld.config includes /odm/lib64/camera/plugins/common");
    HCHECK(strstr(ldcfg, "/odm/lib64/camera/zsl:") != NULL, "ld.config includes /odm/lib64/camera/zsl");

    /* 2. Verify cam_provider.v1 is restricted (0660) alongside fp.v1 / face_misa.v1,
     *    and anco_s4b_uwb_ese.v1 is registered restricted AND completely skipped before lstat/chmod. */
    HCHECK(dijun_sidecar_is_restricted_sec_socket_for_test("cam_provider.v1"), "cam_provider.v1 restricted");
    HCHECK(dijun_sidecar_is_restricted_sec_socket_for_test("face_misa.v1"), "face_misa.v1 still restricted");
    HCHECK(dijun_sidecar_is_restricted_sec_socket_for_test("anco_s4b_uwb_ese.v1"), "anco_s4b_uwb_ese.v1 restricted");
    HCHECK(!dijun_sidecar_is_restricted_sec_socket_for_test("cam.v1"), "legacy cam.v1 unchanged");

    char p_prov[104], p_cam[104], p_s4b[112], p_ota[104], p_km[104];
    snprintf(p_prov, sizeof(p_prov), "%s/cam_provider.v1", td);
    snprintf(p_cam, sizeof(p_cam), "%s/cam.v1", td);
    snprintf(p_s4b, sizeof(p_s4b), "%s/anco_s4b_uwb_ese.v1", td);
    snprintf(p_ota, sizeof(p_ota), "%s/ota.v1", td);
    snprintf(p_km, sizeof(p_km), "%s/keymint.v1", td);
    int fd_p = bind_unix_sock(p_prov, 0666);
    int fd_c = bind_unix_sock(p_cam, 0660);
    int fd_s = bind_unix_sock(p_s4b, 0600);
    int fd_o = bind_unix_sock(p_ota, 0600);
    int fd_k = bind_unix_sock(p_km, 0666);
    HCHECK(fd_p >= 0 && fd_c >= 0 && fd_s >= 0 && fd_o >= 0 && fd_k >= 0,
           "bind cam_provider.v1, cam.v1, anco_s4b_uwb_ese.v1, ota.v1, and keymint.v1");
    if (fd_p >= 0 && fd_c >= 0 && fd_s >= 0 && fd_o >= 0 && fd_k >= 0) {
        dijun_test_ensure_socket_perms_in_dir(td);
        struct stat stp, stc, sts, sto, stk;
        HCHECK(lstat(p_prov, &stp) == 0 && (stp.st_mode & 0777) == 0660, "cam_provider.v1 tightened 0666->0660");
        HCHECK(lstat(p_cam, &stc) == 0 && (stc.st_mode & 0777) == 0666, "legacy cam.v1 preserved 0666");
        HCHECK(lstat(p_km, &stk) == 0 && (stk.st_mode & 0777) == 0660, "keymint.v1 tightened 0666->0660");
        HCHECK(lstat(p_s4b, &sts) == 0 && (sts.st_mode & 0777) == 0600, "anco_s4b_uwb_ese.v1 0600 untouched (skipped)");
        HCHECK(lstat(p_ota, &sto) == 0 && (sto.st_mode & 0777) == 0600, "ota.v1 0600 untouched (skipped)");
        HCHECK(chmod(p_s4b, 0666) == 0, "chmod anco_s4b_uwb_ese.v1 to 0666");
        HCHECK(chmod(p_ota, 0666) == 0, "chmod ota.v1 to 0666");
        dijun_test_ensure_socket_perms_in_dir(td);
        HCHECK(lstat(p_s4b, &sts) == 0 && (sts.st_mode & 0777) == 0666, "anco_s4b_uwb_ese.v1 0666 untouched (skipped)");
        HCHECK(lstat(p_ota, &sto) == 0 && (sto.st_mode & 0777) == 0666, "ota.v1 0666 untouched (skipped)");
        /* Also ensure skipped sockets do not update ctime/mtime when directory is scanned */
        HCHECK(chmod(p_ota, 0640) == 0, "chmod ota.v1 to 0640");
        struct stat sto_before, sts_before;
        HCHECK(lstat(p_ota, &sto_before) == 0 && lstat(p_s4b, &sts_before) == 0, "stat skipped sockets before rescan");
        dijun_test_ensure_socket_perms_in_dir(td);
        HCHECK(lstat(p_ota, &sto) == 0 && (sto.st_mode & 0777) == 0640 &&
                   sto.st_ctim.tv_sec == sto_before.st_ctim.tv_sec &&
                   sto.st_ctim.tv_nsec == sto_before.st_ctim.tv_nsec,
               "ota.v1 0640 untouched with unchanged ctime");
        HCHECK(lstat(p_s4b, &sts) == 0 && (sts.st_mode & 0777) == 0666 &&
                   sts.st_ctim.tv_sec == sts_before.st_ctim.tv_sec &&
                   sts.st_ctim.tv_nsec == sts_before.st_ctim.tv_nsec,
               "anco_s4b_uwb_ese.v1 0666 untouched with unchanged ctime");
    }
    if (fd_p >= 0) close(fd_p);
    if (fd_c >= 0) close(fd_c);
    if (fd_s >= 0) close(fd_s);
    if (fd_o >= 0) close(fd_o);
    if (fd_k >= 0) close(fd_k);
    (void)unlink(p_prov);
    (void)unlink(p_cam);
    (void)unlink(p_s4b);
    (void)unlink(p_ota);
    (void)unlink(p_km);

    /* 3. Exercise real dijun_sidecar_init CAM-S1 hook E2E: arm -> non-blocking ACQUIRE ->
     *    delayed probe -> peer disconnect auto-release -> Layer-4 idle reclaim -> shutdown */
    {
        char cdir[128], bdir[144], sdir[144], pdir[144], confp[144], spath[144], lpath[160];
        char bin_p[144], bin_sm[144], so_hc[144], so_ma[144];
        snprintf(cdir, sizeof(cdir), "%s/hk", td);
        (void)mkdir(cdir, 0755);
        snprintf(bdir, sizeof(bdir), "%s/bfs", cdir);
        snprintf(pdir, sizeof(pdir), "%s/plg", cdir);
        snprintf(sdir, sizeof(sdir), "%s/sui", cdir);
        (void)mkdir(pdir, 0755);
        (void)mkdir(sdir, 0755);
        snprintf(confp, sizeof(confp), "%s/cp.conf", cdir);
        snprintf(spath, sizeof(spath), "%s/cp.v1", cdir);
        snprintf(lpath, sizeof(lpath), "%s/cp.v1.lock", cdir);
        snprintf(bin_p, sizeof(bin_p), "%s/prov", cdir);
        snprintf(bin_sm, sizeof(bin_sm), "%s/sm", cdir);
        snprintf(so_hc, sizeof(so_hc), "%s/hc.so", cdir);
        snprintf(so_ma, sizeof(so_ma), "%s/ma.so", cdir);

        char env_dump[160], sdsr_src[160], sdsr_dst_dir[160], sdsr_dst[192], sdsr_sym[160], tz_missing[160], tz_tokyo[160];
        snprintf(env_dump, sizeof(env_dump), "%s/hook_prov_ld.txt", cdir);
        snprintf(sdsr_src, sizeof(sdsr_src), "%s/odm_sdsr_version.txt", cdir);
        snprintf(sdsr_dst_dir, sizeof(sdsr_dst_dir), "%s/data_cam", cdir);
        snprintf(sdsr_dst, sizeof(sdsr_dst), "%s/sdsr_version.txt", sdsr_dst_dir);
        snprintf(sdsr_sym, sizeof(sdsr_sym), "%s/sdsr_sym.txt", cdir);
        snprintf(tz_missing, sizeof(tz_missing), "%s/no_such_tz", cdir);
        snprintf(tz_tokyo, sizeof(tz_tokyo), "%s/tz_tokyo", cdir);
        write_file_perm(sdsr_src, "1.1.8.4\n# hook sync\n", 0644);
        write_file_perm(tz_tokyo, "Asia/Tokyo\n", 0644);
        (void)unlink(sdsr_dst);
        (void)unlink(sdsr_sym);
        char prov_sh[512];
        snprintf(prov_sh, sizeof(prov_sh),
                 "#!/bin/sh\n"
                 "printf 'LD=%%s\\nCWD=%%s\\nTZ=%%s\\n' \"${LD_LIBRARY_PATH:-UNSET}\" \"$(pwd)\" \"${TZ:-UNSET}\" > '%s'\n"
                 "trap 'exit 0' TERM INT\n"
                 "sleep 30\n",
                 env_dump);
        const char *sh = "#!/bin/sh\ntrap 'exit 0' TERM INT\nsleep 30\n";
        write_file_perm(bin_p, prov_sh, 0755);
        write_file_perm(bin_sm, sh, 0755);
        write_file_perm(so_hc, "HC", 0644);
        write_file_perm(so_ma, "MA", 0644);
        for (unsigned i = 0; i < 20u; i++) {
            char fp[176];
            snprintf(fp, sizeof(fp), "%s/p%02u.so", pdir, i);
            write_file_perm(fp, "P", 0644);
        }
        for (unsigned i = 0; i < 15u; i++) {
            char fp[176];
            snprintf(fp, sizeof(fp), "%s/s%02u.so", sdir, i);
            write_file_perm(fp, "S", 0644);
        }
        char conf_txt[1536];
        snprintf(conf_txt, sizeof(conf_txt),
                 "enable=1\n"
                 "backend_mode=aidl_dual\n"
                 "isolate_mount_ns=0\n"
                 "binderfs_mount_dir=%s\n"
                 "control_sock_path=%s\n"
                 "provider_bin=%s\n"
                 "servicemanager_bin=%s\n"
                 "vndservicemanager_bin=none\n"
                 "allocator_bin=none\n"
                 "hal_core_so=%s\n"
                 "mialgo_so=%s\n"
                 "mivi_plugins_dir=%s\n"
                 "mivi_suite_dir=%s\n"
                 "idle_timeout_ms=80\n"
                 "probe_interval_ms=10\n"
                 "stop_grace_ms=300\n",
                 bdir, spath, bin_p, bin_sm, so_hc, so_ma, pdir, sdir);
        write_file_perm(confp, conf_txt, 0644);

        /* Pollute parent LD_LIBRARY_PATH to prove real cam_prov_sidecar_spawn_adapter +
         * spawn_sidecar_daemon strips it when req->ld_library_path == NULL and restores it! */
        char fake_cam_cg[160];
        snprintf(fake_cam_cg, sizeof(fake_cam_cg), "%s/cam_cg.procs", cdir);
        write_file_perm(fake_cam_cg, "", 0644);
        dijun_test_cam_prov_set_cgroup_procs_path(fake_cam_cg);

        const char *old_ld = getenv("LD_LIBRARY_PATH");
        char saved_ld[256];
        bool had_old_ld = (old_ld != NULL);
        if (had_old_ld) snprintf(saved_ld, sizeof(saved_ld), "%s", old_ld);
        setenv("LD_LIBRARY_PATH", "/system/lib64:/system_ext/lib64", 1);

        const char *old_tz = getenv("TZ");
        char saved_tz[128];
        bool had_old_tz = (old_tz != NULL);
        if (had_old_tz) snprintf(saved_tz, sizeof(saved_tz), "%s", old_tz);
        unsetenv("TZ");

        dijun_test_cam_prov_hook_set_paths(sdsr_src, sdsr_dst, tz_missing);

        struct cam_prov_sys_ops ops;
        memset(&ops, 0, sizeof(ops)); /* keep real cam_prov_sidecar_spawn_adapter! */
        ops.mount_binderfs = hook_mock_mount;
        ops.umount_binderfs = hook_mock_umount;
        ops.probe_aidl_service = hook_mock_probe;
        ops.log_line = hook_mock_log;
        struct hook_mock_ctx hm = { .probe_calls = 0 };
        struct cam_prov_snapshot s_arm, s_rec;
        memset(&s_arm, 0, sizeof(s_arm));
        memset(&s_rec, 0, sizeof(s_rec));
        char saved_cwd[512];
        bool changed_cwd = false;
        if (cdir[0] == '/' && getcwd(saved_cwd, sizeof(saved_cwd)) != NULL) {
            if (chdir(cdir) == 0) changed_cwd = true;
        }
        int hrc = dijun_test_cam_prov_hook_arm_and_run(confp, &ops, &hm, &s_arm, &s_rec);
        if (changed_cwd) {
            (void)chdir(saved_cwd);
        }
        HCHECK(hrc == 0, "hook E2E epoll wakeup + multi-peer batch + dynamic timeout + ACQUIRE + reclaim PASS");
        HCHECK(s_arm.state == CAM_PROV_STATE_IDLE && s_arm.resident_procs == 0u, "hook armed at 0 resident");
        HCHECK(s_rec.state == CAM_PROV_STATE_IDLE && s_rec.resident_procs == 0u && s_rec.reclaim_count >= 1ULL,
               "hook reclaimed back to 0 resident");
        {
            char cgb[64];
            memset(cgb, 0, sizeof(cgb));
            int cgfd = open(fake_cam_cg, O_RDONLY | O_CLOEXEC);
            if (cgfd >= 0) {
                ssize_t nr = read(cgfd, cgb, sizeof(cgb) - 1u);
                if (nr > 0) cgb[(size_t)nr] = '\0';
                close(cgfd);
            }
            long enrolled_pid = strtol(cgb, NULL, 10);
            HCHECK(enrolled_pid > 1L, "cam_prov_sidecar_spawn_adapter enrolled camera child PID into cam_provider/cgroup.procs");
        }
        dijun_test_cam_prov_set_cgroup_procs_path(NULL);
        (void)unlink(fake_cam_cg);
        {
            char ebuf[128];
            memset(ebuf, 0, sizeof(ebuf));
            int efd = open(env_dump, O_RDONLY | O_CLOEXEC);
            if (efd >= 0) {
                ssize_t er = read(efd, ebuf, sizeof(ebuf) - 1u);
                if (er > 0) ebuf[(size_t)er] = '\0';
                close(efd);
            }
            const char *post_ld = getenv("LD_LIBRARY_PATH");
            const char *post_tz = getenv("TZ");
            HCHECK(strstr(ebuf, "LD=UNSET") != NULL && strstr(ebuf, "/system/lib64") == NULL,
                   "hook real spawn_sidecar_daemon stripped /system/lib64 LD_LIBRARY_PATH");
            HCHECK(strstr(ebuf, "CWD=/\n") != NULL,
                   "hook real cam_prov_sidecar_spawn_adapter enforced child CWD == /");
            HCHECK(strstr(ebuf, "TZ=CST-8\n") != NULL,
                   "hook real cam_prov_sidecar_spawn_adapter injected TZ=CST-8 into child env");
            HCHECK(post_tz == NULL,
                   "hook real cam_prov_sidecar_spawn_adapter left parent TZ unpolluted");
            HCHECK(post_ld != NULL && strcmp(post_ld, "/system/lib64:/system_ext/lib64") == 0,
                   "hook spawn adapter restored parent LD_LIBRARY_PATH cleanly");

            struct stat sdst;
            char sbuf[64];
            memset(sbuf, 0, sizeof(sbuf));
            int sfd = open(sdsr_dst, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (sfd >= 0) {
                ssize_t sr = read(sfd, sbuf, sizeof(sbuf) - 1u);
                if (sr > 0) sbuf[(size_t)sr] = '\0';
                close(sfd);
            }
            HCHECK(lstat(sdsr_dst, &sdst) == 0 && S_ISREG(sdst.st_mode) &&
                       (sdst.st_mode & 0777) == 0644 && strncmp(sbuf, "1.1.8.4\n", 8) == 0,
                   "hook real production path synced sdsr_version.txt (0644, 1.1.8.4)");
        }

        /* Direct cam_prov_sidecar_spawn_adapter test (bypassing cam_prov_ctrl):
         * verifies upgraded sdsr_version sync + Asia/Tokyo -> JST-9 TZ + symlink refusal. */
        {
            char direct_dump[160], direct_sh[160];
            snprintf(direct_dump, sizeof(direct_dump), "%s/direct_adapter.txt", cdir);
            snprintf(direct_sh, sizeof(direct_sh), "%s/direct_prov.sh", cdir);
            char dbody[320];
            snprintf(dbody, sizeof(dbody),
                     "#!/bin/sh\nprintf 'TZ=%%s\\n' \"${TZ:-UNSET}\" > '%s'\nexit 0\n",
                     direct_dump);
            write_file_perm(direct_sh, dbody, 0755);
            write_file_perm(sdsr_src, "1.1.8.9\n# upgraded\n", 0644);
            (void)unlink(direct_dump);

            struct cam_prov_spawn_req dreq;
            memset(&dreq, 0, sizeof(dreq));
            dreq.slot = CAM_SLOT_PROVIDER;
            dreq.name = "direct_provider";
            dreq.bin_path = direct_sh;
            dreq.secon = "u:r:dijun_sidecar_cam:s0";
            dreq.sdsr_ver_src = sdsr_src;
            dreq.sdsr_ver_dst = sdsr_dst;
            dreq.etc_timezone_path = tz_tokyo;
            pid_t dpid = dijun_test_cam_prov_spawn_adapter_direct(&dreq);
            HCHECK(dpid > 1, "direct cam_prov_sidecar_spawn_adapter forked child");
            if (dpid > 1) {
                int wst = 0;
                HCHECK(waitpid(dpid, &wst, 0) == dpid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
                       "direct adapter child exited 0");
            }
            char dbuf[64];
            memset(dbuf, 0, sizeof(dbuf));
            int dfd = open(direct_dump, O_RDONLY | O_CLOEXEC);
            if (dfd >= 0) {
                ssize_t dr = read(dfd, dbuf, sizeof(dbuf) - 1u);
                if (dr > 0) dbuf[(size_t)dr] = '\0';
                close(dfd);
            }
            char sbuf2[64];
            memset(sbuf2, 0, sizeof(sbuf2));
            int sfd2 = open(sdsr_dst, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (sfd2 >= 0) {
                ssize_t sr2 = read(sfd2, sbuf2, sizeof(sbuf2) - 1u);
                if (sr2 > 0) sbuf2[(size_t)sr2] = '\0';
                close(sfd2);
            }
            HCHECK(strcmp(dbuf, "TZ=JST-9\n") == 0,
                   "direct adapter injected mapped /etc/timezone TZ=JST-9 into child");
            HCHECK(strncmp(sbuf2, "1.1.8.9\n", 8) == 0,
                   "direct adapter atomically updated sdsr_version.txt to 1.1.8.9");

            /* Adversarial: symlink dst must NOT be followed/overwritten by direct adapter */
            (void)unlink(sdsr_sym);
            HCHECK(symlink(tz_tokyo, sdsr_sym) == 0, "create sdsr dst symlink");
            dreq.sdsr_ver_dst = sdsr_sym;
            (void)unlink(direct_dump);
            pid_t dpid2 = dijun_test_cam_prov_spawn_adapter_direct(&dreq);
            HCHECK(dpid2 > 1, "direct adapter still spawns cleanly on symlink sdsr dst warning");
            if (dpid2 > 1) {
                int wst = 0;
                (void)waitpid(dpid2, &wst, 0);
            }
            struct stat sym_st;
            char tbuf[64];
            memset(tbuf, 0, sizeof(tbuf));
            int tfd = open(tz_tokyo, O_RDONLY | O_CLOEXEC);
            if (tfd >= 0) {
                ssize_t tr = read(tfd, tbuf, sizeof(tbuf) - 1u);
                if (tr > 0) tbuf[(size_t)tr] = '\0';
                close(tfd);
            }
            HCHECK(lstat(sdsr_sym, &sym_st) == 0 && S_ISLNK(sym_st.st_mode) &&
                       strcmp(tbuf, "Asia/Tokyo\n") == 0,
                   "direct adapter refused symlink overwrite (-ELOOP preserved target)");
            (void)unlink(sdsr_sym);
            (void)unlink(direct_dump);
            (void)unlink(direct_sh);
        }

        dijun_test_cam_prov_hook_set_paths(NULL, NULL, NULL);
        if (had_old_tz) setenv("TZ", saved_tz, 1);
        else unsetenv("TZ");
        if (had_old_ld) setenv("LD_LIBRARY_PATH", saved_ld, 1);
        else unsetenv("LD_LIBRARY_PATH");
        (void)unlink(sdsr_dst);
        (void)rmdir(sdsr_dst_dir);
        (void)unlink(sdsr_src);
        (void)unlink(tz_tokyo);
        (void)unlink(env_dump);

        /* Negative: invalid config (non-ENOENT) fails closed without arming */
        char badconf[160];
        snprintf(badconf, sizeof(badconf), "%s/bad.conf", cdir);
        write_file_perm(badconf, "enable=1\nunknown_key=1\n", 0644);
        int brc = dijun_test_cam_prov_hook_arm_and_run(badconf, &ops, &hm, NULL, NULL);
        HCHECK(brc == -EPERM, "hook refuses invalid non-ENOENT config Fail-Closed");
        (void)unlink(badconf);

        for (unsigned i = 0; i < 20u; i++) {
            char fp[176];
            snprintf(fp, sizeof(fp), "%s/p%02u.so", pdir, i);
            (void)unlink(fp);
        }
        for (unsigned i = 0; i < 15u; i++) {
            char fp[176];
            snprintf(fp, sizeof(fp), "%s/s%02u.so", sdir, i);
            (void)unlink(fp);
        }
        (void)rmdir(pdir); (void)rmdir(sdir); (void)rmdir(bdir);
        (void)unlink(bin_p); (void)unlink(bin_sm); (void)unlink(so_hc); (void)unlink(so_ma);
        (void)unlink(confp); (void)unlink(spath); (void)unlink(lpath);
        (void)rmdir(cdir);
    }

    /* 4. b000030 D1: pids.max=2048 + cam_provider sub-cgroup pids.max=640 */
    {
        HCHECK(dijun_sidecar_pids_max_default_for_test() == 2048u, "sidecar pids.max default == 2048");
        HCHECK(dijun_sidecar_cam_pids_max_default_for_test() == 640u, "cam_provider sub-cgroup pids.max default == 640");

        char pids_root[160], cam_sub[200], p_max[200], p_procs[200], c_max[240];
        snprintf(pids_root, sizeof(pids_root), "%s/pids_root", td);
        snprintf(cam_sub, sizeof(cam_sub), "%s/cam_provider", pids_root);
        snprintf(p_max, sizeof(p_max), "%s/pids.max", pids_root);
        snprintf(p_procs, sizeof(p_procs), "%s/cgroup.procs", pids_root);
        snprintf(c_max, sizeof(c_max), "%s/pids.max", cam_sub);
        (void)mkdir(pids_root, 0755);
        (void)mkdir(cam_sub, 0755);
        write_file_perm(p_max, "512\n", 0644);
        write_file_perm(p_procs, "", 0644);
        write_file_perm(c_max, "max\n", 0644);

        int prc = dijun_sidecar_setup_pids_cgroups_for_test(pids_root, 12345);
        HCHECK(prc == 0, "setup_sidecar_pids_cgroups_in succeeds");

        char b1[32] = {0}, b2[32] = {0}, b3[32] = {0};
        int f1 = open(p_max, O_RDONLY | O_CLOEXEC);
        if (f1 >= 0) { (void)read(f1, b1, sizeof(b1) - 1u); close(f1); }
        int f2 = open(p_procs, O_RDONLY | O_CLOEXEC);
        if (f2 >= 0) { (void)read(f2, b2, sizeof(b2) - 1u); close(f2); }
        int f3 = open(c_max, O_RDONLY | O_CLOEXEC);
        if (f3 >= 0) { (void)read(f3, b3, sizeof(b3) - 1u); close(f3); }

        HCHECK(strcmp(b1, "2048\n") == 0, "pids.max written as 2048");
        HCHECK(strcmp(b2, "12345\n") == 0, "self pid enrolled into dijun_sidecar/cgroup.procs");
        HCHECK(strcmp(b3, "640\n") == 0, "cam_provider/pids.max written as 640");

        /* 4b (P0-1): Pinned cam_provider dirfd penetrates simulated pivot_root / path switch
         * (old path detached & shadowed by empty dir -> open(old) == ENOENT), enrolls camera
         * children via openat(dirfd, "cgroup.procs"), and sweeps escaped grandchild cleanly. */
        {
            char old_pids[160], det_pids[160], old_cam_sub[200], det_cam_sub[200];
            char old_procs[240], det_procs[240], old_max[200], old_pprocs[200], old_cmax[240];
            snprintf(old_pids, sizeof(old_pids), "%s/old_pids_root", td);
            snprintf(det_pids, sizeof(det_pids), "%s/det_pids_root", td);
            snprintf(old_cam_sub, sizeof(old_cam_sub), "%s/cam_provider", old_pids);
            snprintf(det_cam_sub, sizeof(det_cam_sub), "%s/cam_provider", det_pids);
            snprintf(old_max, sizeof(old_max), "%s/pids.max", old_pids);
            snprintf(old_pprocs, sizeof(old_pprocs), "%s/cgroup.procs", old_pids);
            snprintf(old_cmax, sizeof(old_cmax), "%s/pids.max", old_cam_sub);
            snprintf(old_procs, sizeof(old_procs), "%s/cgroup.procs", old_cam_sub);
            snprintf(det_procs, sizeof(det_procs), "%s/cgroup.procs", det_cam_sub);
            (void)mkdir(old_pids, 0755);
            (void)mkdir(old_cam_sub, 0755);
            write_file_perm(old_max, "512\n", 0644);
            write_file_perm(old_pprocs, "", 0644);
            write_file_perm(old_cmax, "max\n", 0644);
            write_file_perm(old_procs, "", 0644);

            int pinned_dirfd = -1;
            int drc = dijun_sidecar_setup_pids_cgroups_with_dirfd_for_test(old_pids, getpid(), &pinned_dirfd);
            HCHECK(drc == 0 && pinned_dirfd >= 0, "setup_sidecar_pids_cgroups_with_dirfd pins valid cam_provider dirfd");
            int df = (pinned_dirfd >= 0) ? fcntl(pinned_dirfd, F_GETFD, 0) : -1;
            HCHECK(df >= 0 && (df & FD_CLOEXEC) != 0, "pinned cam_provider dirfd has FD_CLOEXEC");

            /* Detach old tree and shadow old path with empty dir (simulating pivot_root + empty /dev tmpfs) */
            HCHECK(rename(old_pids, det_pids) == 0, "detach old_pids_root simulating pivot_root");
            HCHECK(mkdir(old_pids, 0755) == 0, "shadow old_pids_root with empty dir");
            HCHECK(open(old_procs, O_RDONLY | O_CLOEXEC) < 0 && errno == ENOENT,
                   "old cam_provider/cgroup.procs path strictly returns ENOENT after switch");

            /* Build hook assets & run E2E with pinned_dirfd + stale old_procs path */
            char pdir2[160], bdir2[180], plg2[180], sui2[180], conf2[180], sock2[180], lock2[200];
            char binp2[180], bins2[180], hc2[180], ma2[180];
            snprintf(pdir2, sizeof(pdir2), "%s/hk_dirfd", td);
            (void)mkdir(pdir2, 0755);
            snprintf(bdir2, sizeof(bdir2), "%s/bfs", pdir2);
            snprintf(plg2, sizeof(plg2), "%s/plg", pdir2);
            snprintf(sui2, sizeof(sui2), "%s/sui", pdir2);
            (void)mkdir(plg2, 0755);
            (void)mkdir(sui2, 0755);
            snprintf(conf2, sizeof(conf2), "%s/cp.conf", pdir2);
            snprintf(sock2, sizeof(sock2), "%s/cp.v1", pdir2);
            snprintf(lock2, sizeof(lock2), "%s/cp.v1.lock", pdir2);
            snprintf(binp2, sizeof(binp2), "%s/prov", pdir2);
            snprintf(bins2, sizeof(bins2), "%s/sm", pdir2);
            snprintf(hc2, sizeof(hc2), "%s/hc.so", pdir2);
            snprintf(ma2, sizeof(ma2), "%s/ma.so", pdir2);
            const char *sh2 = "#!/bin/sh\ntrap 'exit 0' TERM INT\nsleep 30\n";
            write_file_perm(binp2, sh2, 0755);
            write_file_perm(bins2, sh2, 0755);
            write_file_perm(hc2, "HC", 0644);
            write_file_perm(ma2, "MA", 0644);
            for (unsigned i = 0; i < 20u; i++) {
                char fp[220];
                snprintf(fp, sizeof(fp), "%s/p%02u.so", plg2, i);
                write_file_perm(fp, "P", 0644);
            }
            for (unsigned i = 0; i < 15u; i++) {
                char fp[220];
                snprintf(fp, sizeof(fp), "%s/s%02u.so", sui2, i);
                write_file_perm(fp, "S", 0644);
            }
            char ctxt2[1536];
            snprintf(ctxt2, sizeof(ctxt2),
                     "enable=1\nbackend_mode=aidl_dual\nisolate_mount_ns=0\n"
                     "binderfs_mount_dir=%s\ncontrol_sock_path=%s\n"
                     "provider_bin=%s\nservicemanager_bin=%s\n"
                     "vndservicemanager_bin=none\nallocator_bin=none\n"
                     "hal_core_so=%s\nmialgo_so=%s\n"
                     "mivi_plugins_dir=%s\nmivi_suite_dir=%s\n"
                     "idle_timeout_ms=80\nprobe_interval_ms=10\nstop_grace_ms=200\n",
                     bdir2, sock2, binp2, bins2, hc2, ma2, plg2, sui2);
            write_file_perm(conf2, ctxt2, 0644);

            /* Arm pinned dirfd AND set stale ENOENT path to prove dirfd takes precedence */
            dijun_test_cam_prov_reset_cgroup_enroll_err_count();
            dijun_test_cam_prov_set_cgroup_procs_path(old_procs);
            HCHECK(dijun_test_cam_prov_set_cgroup_dirfd(pinned_dirfd) == 0, "arm global cam_provider dirfd");
            if (pinned_dirfd >= 0) close(pinned_dirfd);

            struct cam_prov_sys_ops ops2;
            memset(&ops2, 0, sizeof(ops2));
            ops2.mount_binderfs = hook_mock_mount;
            ops2.umount_binderfs = hook_mock_umount;
            ops2.probe_aidl_service = hook_mock_probe;
            ops2.log_line = hook_mock_log;
            struct hook_mock_ctx hm2 = { .probe_calls = 0 };
            struct cam_prov_snapshot sa2, sr2;
            memset(&sa2, 0, sizeof(sa2));
            memset(&sr2, 0, sizeof(sr2));
            int hrc2 = dijun_test_cam_prov_hook_arm_and_run(conf2, &ops2, &hm2, &sa2, &sr2);
            HCHECK(hrc2 == 0 && sr2.state == CAM_PROV_STATE_IDLE && sr2.resident_procs == 0u,
                   "hook E2E with pinned dirfd survived path switch and reclaimed cleanly");
            HCHECK(dijun_test_cam_prov_get_cgroup_enroll_err_count() == 0ULL && sr2.cgroup_io_err_count == 0ULL,
                   "pinned dirfd achieved ZERO enroll errors and ZERO cgroup_io_err_count across path switch");
            {
                char rb[64] = {0};
                int rfd = open(det_procs, O_RDONLY | O_CLOEXEC);
                if (rfd >= 0) {
                    ssize_t nr = read(rfd, rb, sizeof(rb) - 1u);
                    if (nr > 0) rb[(size_t)nr] = '\0';
                    close(rfd);
                }
                HCHECK(strtol(rb, NULL, 10) > 1L,
                       "openat(pinned_dirfd, cgroup.procs) genuinely enrolled child PID into detached cgroup tree");
            }

            /* Negative: without dirfd, stale ENOENT path MUST record explicit enroll + scan errors */
            HCHECK(dijun_test_cam_prov_set_cgroup_dirfd(-1) == 0, "clear global cam_provider dirfd");
            dijun_test_cam_prov_reset_cgroup_enroll_err_count();
            dijun_test_cam_prov_set_cgroup_procs_path(old_procs); /* ENOENT */
            struct hook_mock_ctx hm3 = { .probe_calls = 0 };
            struct cam_prov_snapshot sa3, sr3;
            memset(&sa3, 0, sizeof(sa3));
            memset(&sr3, 0, sizeof(sr3));
            int hrc3 = dijun_test_cam_prov_hook_arm_and_run(conf2, &ops2, &hm3, &sa3, &sr3);
            HCHECK(hrc3 == 0 && dijun_test_cam_prov_get_cgroup_enroll_err_count() > 0ULL &&
                   sr3.cgroup_io_err_count > 0ULL,
                   "armed ENOENT without dirfd NEVER swallowed: enroll_err_count > 0 && cgroup_io_err_count > 0");
            dijun_test_cam_prov_set_cgroup_procs_path(NULL);

            for (unsigned i = 0; i < 20u; i++) {
                char fp[220];
                snprintf(fp, sizeof(fp), "%s/p%02u.so", plg2, i);
                (void)unlink(fp);
            }
            for (unsigned i = 0; i < 15u; i++) {
                char fp[220];
                snprintf(fp, sizeof(fp), "%s/s%02u.so", sui2, i);
                (void)unlink(fp);
            }
            (void)rmdir(plg2); (void)rmdir(sui2); (void)rmdir(bdir2);
            (void)unlink(binp2); (void)unlink(bins2); (void)unlink(hc2); (void)unlink(ma2);
            (void)unlink(conf2); (void)unlink(sock2); (void)unlink(lock2);
            (void)rmdir(pdir2);
            (void)rmdir(old_pids);
            char det_max[200], det_pprocs[200], det_cmax[240];
            snprintf(det_max, sizeof(det_max), "%s/pids.max", det_pids);
            snprintf(det_pprocs, sizeof(det_pprocs), "%s/cgroup.procs", det_pids);
            snprintf(det_cmax, sizeof(det_cmax), "%s/pids.max", det_cam_sub);
            (void)unlink(det_procs); (void)unlink(det_cmax); (void)rmdir(det_cam_sub);
            (void)unlink(det_max); (void)unlink(det_pprocs); (void)rmdir(det_pids);
        }

        (void)unlink(c_max);
        (void)rmdir(cam_sub);
        (void)unlink(p_max);
        (void)unlink(p_procs);
        (void)rmdir(pids_root);
    }

    /* 5. b000030 D1 (P1-2) + b000036 P0-2a: real Linux kernel RLIMIT_CORE=0,
     *    PR_SET_DUMPABLE=0 (pre-execve window), and PR_SET_PDEATHSIG=SIGTERM after
     *    credential/capset setup in spawn_sidecar_daemon() */
    {
        char pd_dir[160], pd_pidf[200], pd_sigf[200], pd_mark[200], pd_limf[200];
        snprintf(pd_dir, sizeof(pd_dir), "%s/pdeath", td);
        (void)mkdir(pd_dir, 0755);
        snprintf(pd_pidf, sizeof(pd_pidf), "%s/gc.pid", pd_dir);
        snprintf(pd_sigf, sizeof(pd_sigf), "%s/gc.pdsig", pd_dir);
        snprintf(pd_mark, sizeof(pd_mark), "%s/got_sigterm", pd_dir);
        snprintf(pd_limf, sizeof(pd_limf), "%s/gc.limits", pd_dir);

        char self_exe[512];
        ssize_t elen = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1u);
        HCHECK(elen > 0, "resolve /proc/self/exe for PR_SET_PDEATHSIG probe");
        if (elen > 0) {
            self_exe[(size_t)elen] = '\0';
            char arg_spec[1024];
            snprintf(arg_spec, sizeof(arg_spec), "--hook-pd-child=%s|%s|%s|%s",
                     pd_pidf, pd_sigf, pd_mark, pd_limf);

            pid_t mp = fork();
            HCHECK(mp >= 0, "fork middle-parent for PR_SET_PDEATHSIG probe");
            if (mp == 0) {
                /* Exercise caps_mask != 0 (CAP_SYS_NICE) path so capset/ambient runs BEFORE RLIMIT_CORE/DUMPABLE/PDEATHSIG */
                pid_t gc = dijun_test_spawn_sidecar_pdeathsig_probe_ex(self_exe, arg_spec, (1ULL << 23));
                if (gc <= 1) _exit(2);
                for (;;) pause();
                _exit(0);
            }

            pid_t gc_pid = -1;
            int got_pdsig = -1;
            for (int tries = 0; tries < 300; tries++) {
                int pfd = open(pd_pidf, O_RDONLY | O_CLOEXEC);
                int sfd = open(pd_sigf, O_RDONLY | O_CLOEXEC);
                if (pfd >= 0 && sfd >= 0) {
                    char pb[32] = {0}, sb[32] = {0};
                    ssize_t np = read(pfd, pb, sizeof(pb) - 1u);
                    ssize_t ns = read(sfd, sb, sizeof(sb) - 1u);
                    close(pfd);
                    close(sfd);
                    if (np > 0 && ns > 0) {
                        long v = strtol(pb, NULL, 10);
                        long sv = strtol(sb, NULL, 10);
                        if (v > 1L) {
                            gc_pid = (pid_t)v;
                            got_pdsig = (int)sv;
                            break;
                        }
                    }
                } else {
                    if (pfd >= 0) close(pfd);
                    if (sfd >= 0) close(sfd);
                }
                usleep(5000);
            }
            HCHECK(gc_pid > 1 && got_pdsig == SIGTERM,
                   "spawn_sidecar_daemon(caps_mask!=0) child observes PR_GET_PDEATHSIG == SIGTERM");

            char lbuf[256] = {0};
            int lfd = open(pd_limf, O_RDONLY | O_CLOEXEC);
            if (lfd >= 0) {
                ssize_t nl = read(lfd, lbuf, sizeof(lbuf) - 1u);
                close(lfd);
                if (nl > 0) lbuf[(size_t)nl] = '\0';
            }
            HCHECK(strstr(lbuf, "core_soft=0 core_hard=0") != NULL,
                   "spawn_sidecar_daemon(caps_mask!=0) child /proc/self/limits Max core file size soft=0 hard=0");
            char plim[96];
            snprintf(plim, sizeof(plim), "/proc/%d/limits", (int)gc_pid);
            HCHECK(gc_pid > 1 && hook_parse_core_zero(plim, NULL, 0u),
                   "parent verified spawn_sidecar_daemon child /proc/<pid>/limits Max core file size == 0 0");
            printf("HOOK_SPAWN_OBS: %s", lbuf[0] ? lbuf : "(empty)\n");

            /* Abruptly SIGKILL middle-parent -> kernel MUST deliver SIGTERM to child via PR_SET_PDEATHSIG */
            (void)kill(mp, SIGKILL);
            int mp_st = 0;
            (void)waitpid(mp, &mp_st, 0);

            bool got_term = false;
            bool gc_gone = false;
            for (int tries = 0; tries < 300; tries++) {
                if (!got_term && access(pd_mark, F_OK) == 0) got_term = true;
                if (gc_pid > 1 && kill(gc_pid, 0) != 0 && errno == ESRCH) gc_gone = true;
                if (got_term && gc_gone) break;
                usleep(5000);
            }
            if (gc_pid > 1 && !gc_gone) {
                (void)kill(gc_pid, SIGKILL);
            }
            HCHECK(got_term && gc_gone, "PR_SET_PDEATHSIG delivered SIGTERM and terminated child on parent death");
        }

        (void)unlink(pd_limf);
        (void)unlink(pd_mark);
        (void)unlink(pd_sigf);
        (void)unlink(pd_pidf);
        (void)rmdir(pd_dir);
    }

    /* 6. Optional repo config verification when bsp_root passed */
    if (bsp_root && bsp_root[0]) {
        char sc_cfg_p[512];
        snprintf(sc_cfg_p, sizeof(sc_cfg_p), "%s/bsp/perf-standby/configs/00c/init.dijun.sidecar.cfg", bsp_root);
        int sfd = open(sc_cfg_p, O_RDONLY | O_CLOEXEC);
        HCHECK(sfd >= 0, "open repo init.dijun.sidecar.cfg");
        if (sfd >= 0) {
            char buf[32768];
            size_t tot = 0u;
            while (tot + 1u < sizeof(buf)) {
                ssize_t nr = read(sfd, buf + tot, sizeof(buf) - 1u - tot);
                if (nr <= 0) break;
                tot += (size_t)nr;
            }
            close(sfd);
            buf[tot] = '\0';
            const char *svc = strstr(buf, "\"name\": \"dijun_sidecar_init\"");
            const char *caps = svc ? strstr(svc, "\"caps\": [") : NULL;
            const char *end = caps ? strchr(caps, ']') : NULL;
            const char *kp = caps ? strstr(caps, "\"KILL\"") : NULL;
            HCHECK(kp != NULL && end != NULL && kp < end, "init.dijun.sidecar.cfg grants KILL to dijun_sidecar_init");
        }
    }

    /* 6b. b000033 D1: Verify VEU/GCB /dev/graphics/{gcb_wb,cmdlist,dpu_iommu,dpu_iommu_dev}
     *     and Linux 6.18.67-4k devtmpfs /dev/{dpu_iommu_dev,cmdlist,gcb_wb} are explicitly
     *     allowlisted while /dev/dri/{card0,renderD128}, /dev/rpmb0, /dev/mem remain blocked */
    HCHECK(dijun_is_cam_modem_bind_candidate("/dev/graphics/gcb_wb"), "allow /dev/graphics/gcb_wb");
    HCHECK(dijun_is_cam_modem_bind_candidate("/dev/graphics/cmdlist"), "allow /dev/graphics/cmdlist");
    HCHECK(dijun_is_cam_modem_bind_candidate("/dev/graphics/dpu_iommu"), "allow /dev/graphics/dpu_iommu");
    HCHECK(dijun_is_cam_modem_bind_candidate("/dev/graphics/dpu_iommu_dev"), "allow /dev/graphics/dpu_iommu_dev");
    HCHECK(dijun_is_cam_modem_bind_candidate("/dev/dpu_iommu_dev"), "allow 6.18.67 /dev/dpu_iommu_dev");
    HCHECK(dijun_is_cam_modem_bind_candidate("/dev/cmdlist"), "allow 6.18.67 /dev/cmdlist");
    HCHECK(dijun_is_cam_modem_bind_candidate("/dev/gcb_wb"), "allow 6.18.67 /dev/gcb_wb");
    HCHECK(!dijun_is_cam_modem_bind_candidate("/dev/dri/card0"), "block /dev/dri/card0");
    HCHECK(!dijun_is_cam_modem_bind_candidate("/dev/dri/renderD128"), "block /dev/dri/renderD128");
    HCHECK(!dijun_is_cam_modem_bind_candidate("/dev/rpmb0"), "block /dev/rpmb0");
    HCHECK(!dijun_is_cam_modem_bind_candidate("/dev/mem"), "block /dev/mem");
    HCHECK(!dijun_is_cam_modem_bind_candidate("/dev/kmem"), "block /dev/kmem");

    /* 6c. Verify dijun_sidecar_init.c includes GID 1003 (graphics) for CAM_SLOT_GCB DAC parity
     *     and 6.18.67-4k /dev/{dpu_iommu_dev,cmdlist,gcb_wb} BPF + rootfs alias entries */
    if (bsp_root && bsp_root[0]) {
        char si_p[512];
        snprintf(si_p, sizeof(si_p), "%s/bsp/sidecar-init/dijun_sidecar_init.c", bsp_root);
        int sifd = open(si_p, O_RDONLY | O_CLOEXEC);
        HCHECK(sifd >= 0, "open repo dijun_sidecar_init.c");
        if (sifd >= 0) {
            size_t cap = 512u * 1024u;
            char *sbuf = (char *)malloc(cap);
            HCHECK(sbuf != NULL, "alloc dijun_sidecar_init.c buffer");
            if (sbuf) {
                size_t tot = 0u;
                while (tot + 1u < cap) {
                    ssize_t nr = read(sifd, sbuf + tot, cap - 1u - tot);
                    if (nr <= 0) break;
                    tot += (size_t)nr;
                }
                sbuf[tot] = '\0';
                const char *gids = strstr(sbuf, "static const gid_t cam_prov_gids[]");
                const char *gids_end = gids ? strchr(gids, '}') : NULL;
                const char *g1003 = gids ? strstr(gids, "1003") : NULL;
                HCHECK(g1003 != NULL && gids_end != NULL && g1003 < gids_end,
                       "cam_prov_gids[] includes GID 1003 (graphics) for GCB /dev/graphics/* DAC");
                {
                    size_t def_ngids = 0u;
                    const gid_t *def_gids = cam_prov_default_cam_gids(&def_ngids);
                    bool def_has_1003 = false;
                    for (size_t gi = 0u; def_gids != NULL && gi < def_ngids; ++gi) {
                        if (def_gids[gi] == CAM_PROV_GRAPHICS_GID) {
                            def_has_1003 = true;
                            break;
                        }
                    }
                    HCHECK(def_has_1003 && def_ngids == 13u,
                           "cam_provider_sidecar_ctrl default_spawn_service cam_gids[] matches 13-GID table incl. GID 1003");
                }
                HCHECK(strstr(sbuf, "bind_dev_node_alias_if_safe(\"/dev/dpu_iommu_dev\",          \"/dev/graphics/dpu_iommu\"") != NULL &&
                       strstr(sbuf, "bind_dev_node_alias_if_safe(\"/dev/cmdlist\",                \"/dev/graphics/cmdlist\"") != NULL &&
                       strstr(sbuf, "bind_dev_node_alias_if_safe(\"/dev/gcb_wb\",                 \"/dev/graphics/gcb_wb\"") != NULL,
                       "dijun_sidecar_init.c aliases 6.18.67-4k /dev/{dpu_iommu_dev,cmdlist,gcb_wb} -> /dev/graphics/*");
                free(sbuf);
            }
            close(sifd);
        }
    }

    /* 6d. b000034 D1: Verify w3_odm_shim runtime read-only overlay fallback for
     *     /odm/etc/camera/xiaomi/{ecoenginevendorstreamconfig,satsettings,misensormodesettings}.json:
     *       - clones ecovendorstreamconfig.json + creates missing JSONs as 0644 regular files;
     *       - generates minimal valid JSON when ecovendorstreamconfig.json is absent;
     *       - NEVER overrides existing regular files in .sidecar_cam / .sidecar_core;
     *       - strictly refuses symlinks (O_NOFOLLOW) and path traversal with zero host escape. */
    {
        char xbase[144];
        snprintf(xbase, sizeof(xbase), "%s/xj", td);
        (void)mkdir(xbase, 0755);

        char core_a[160], cam_a[160], shim_a[160], pbuf[256], fbuf[512];
        snprintf(core_a, sizeof(core_a), "%s/core_a", xbase);
        snprintf(cam_a, sizeof(cam_a), "%s/cam_a", xbase);
        snprintf(shim_a, sizeof(shim_a), "%s/shim_a", xbase);
        (void)mkdir(core_a, 0755);
        (void)mkdir(cam_a, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm", cam_a); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc", cam_a); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera", cam_a); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi", cam_a); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/ecovendorstreamconfig.json", cam_a);
        const char *stock_eco = "{\"ModeList\":{\"Mode\":[{\"ModeName\":\"PORTRAIT\",\"Tag\":\"STOCK_ECO\"}]}}\n";
        write_file_perm(pbuf, stock_eco, 0644);

        /* Case A: missing 3 target JSONs, stock ecovendorstreamconfig.json present in cam */
        bool inj_a = false;
        int rc_a = dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, cam_a, true, shim_a, &inj_a);
        HCHECK(rc_a == 0 && inj_a, "w3_odm_shim Case A injects missing xiaomi JSONs");

        struct stat st_e, st_s, st_m;
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json", shim_a);
        HCHECK(lstat(pbuf, &st_e) == 0 && S_ISREG(st_e.st_mode) && (st_e.st_mode & 0777) == 0644,
               "w3_odm_shim Case A ecoenginevendorstreamconfig.json is 0644 regular file");
        int rfd = open(pbuf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        ssize_t rn = (rfd >= 0) ? read(rfd, fbuf, sizeof(fbuf) - 1u) : -1;
        if (rfd >= 0) close(rfd);
        if (rn >= 0) fbuf[rn] = '\0';
        HCHECK(rn == (ssize_t)strlen(stock_eco) && strcmp(fbuf, stock_eco) == 0,
               "w3_odm_shim Case A cloned stock ecovendorstreamconfig.json verbatim");

        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/satsettings.json", shim_a);
        HCHECK(lstat(pbuf, &st_s) == 0 && S_ISREG(st_s.st_mode) && (st_s.st_mode & 0777) == 0644,
               "w3_odm_shim Case A satsettings.json is 0644 regular file");
        rfd = open(pbuf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        rn = (rfd >= 0) ? read(rfd, fbuf, sizeof(fbuf) - 1u) : -1;
        if (rfd >= 0) close(rfd);
        if (rn >= 0) fbuf[rn] = '\0';
        HCHECK(rn == 3 && strcmp(fbuf, "{}\n") == 0, "w3_odm_shim Case A satsettings.json content == {}\\n");

        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/misensormodesettings.json", shim_a);
        HCHECK(lstat(pbuf, &st_m) == 0 && S_ISREG(st_m.st_mode) && (st_m.st_mode & 0777) == 0644,
               "w3_odm_shim Case A misensormodesettings.json is 0644 regular file");
        rfd = open(pbuf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        rn = (rfd >= 0) ? read(rfd, fbuf, sizeof(fbuf) - 1u) : -1;
        if (rfd >= 0) close(rfd);
        if (rn >= 0) fbuf[rn] = '\0';
        const char *exp_sm = "{\"supportSensorModeUp\":false,\"supportSensorlist\":[]}\n";
        HCHECK(rn == (ssize_t)strlen(exp_sm) && strcmp(fbuf, exp_sm) == 0,
               "w3_odm_shim Case A misensormodesettings.json minimal schema exact");

        /* Case B: all absent (even ecovendorstreamconfig.json absent) -> minimal valid JSON fallback */
        char shim_b[160];
        snprintf(shim_b, sizeof(shim_b), "%s/shim_b", xbase);
        bool inj_b = false;
        int rc_b = dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, NULL, false, shim_b, &inj_b);
        HCHECK(rc_b == 0 && inj_b, "w3_odm_shim Case B minimal fallback when cam unmounted/absent");
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json", shim_b);
        rfd = open(pbuf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        rn = (rfd >= 0) ? read(rfd, fbuf, sizeof(fbuf) - 1u) : -1;
        if (rfd >= 0) close(rfd);
        if (rn >= 0) fbuf[rn] = '\0';
        const char *exp_eco_min = "{\"ModeList\":{\"Mode\":[]}}\n";
        HCHECK(rn == (ssize_t)strlen(exp_eco_min) && strcmp(fbuf, exp_eco_min) == 0,
               "w3_odm_shim Case B writes minimal valid ecoenginevendorstreamconfig.json");

        /* Case C1: partial existing in .sidecar_cam (satsettings.json exists) -> zero-override skip! */
        char shim_c1[160];
        snprintf(shim_c1, sizeof(shim_c1), "%s/shim_c1", xbase);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/satsettings.json", cam_a);
        write_file_perm(pbuf, "{\"custom\":1}\n", 0644);
        bool inj_c1 = false;
        int rc_c1 = dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, cam_a, true, shim_c1, &inj_c1);
        HCHECK(rc_c1 == 0 && inj_c1, "w3_odm_shim Case C1 injects only missing files");
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/satsettings.json", shim_c1);
        HCHECK(lstat(pbuf, &st_s) != 0 && errno == ENOENT,
               "w3_odm_shim Case C1 does NOT create satsettings.json in shim when .sidecar_cam already has it");
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/misensormodesettings.json", shim_c1);
        HCHECK(lstat(pbuf, &st_m) == 0 && S_ISREG(st_m.st_mode),
               "w3_odm_shim Case C1 still injects missing misensormodesettings.json");

        /* Case C2: all 3 already exist in .sidecar_cam -> skip completely (injected==false, no shim dir) */
        char shim_c2[160];
        snprintf(shim_c2, sizeof(shim_c2), "%s/shim_c2", xbase);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json", cam_a);
        write_file_perm(pbuf, stock_eco, 0644);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/misensormodesettings.json", cam_a);
        write_file_perm(pbuf, exp_sm, 0644);
        bool inj_c2 = true;
        int rc_c2 = dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, cam_a, true, shim_c2, &inj_c2);
        HCHECK(rc_c2 == 0 && !inj_c2, "w3_odm_shim Case C2 skips completely when all 3 JSONs exist in .sidecar_cam");
        HCHECK(lstat(shim_c2, &st_e) != 0 && errno == ENOENT,
               "w3_odm_shim Case C2 does not create shim directory when nothing is missing");

        /* Case C3: 0-byte existing regular file in .sidecar_cam -> MUST zero-override skip (not overwrite!),
         *          and non-regular existing entry (directory) -> Fail-Closed -EPERM! */
        char cam_c3[160], shim_c3[160], cam_c3_dir[160], shim_c3_dir[160];
        snprintf(cam_c3, sizeof(cam_c3), "%s/cam_c3", xbase);
        snprintf(shim_c3, sizeof(shim_c3), "%s/shim_c3", xbase);
        (void)mkdir(cam_c3, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm", cam_c3); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc", cam_c3); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera", cam_c3); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi", cam_c3); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/satsettings.json", cam_c3);
        write_file_perm(pbuf, "", 0644); /* 0-byte existing regular file */
        bool inj_c3 = false;
        int rc_c3 = dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, cam_c3, true, shim_c3, &inj_c3);
        HCHECK(rc_c3 == 0 && inj_c3, "w3_odm_shim Case C3 injects only missing JSONs around 0-byte existing file");
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/satsettings.json", shim_c3);
        HCHECK(lstat(pbuf, &st_s) != 0 && errno == ENOENT,
               "w3_odm_shim Case C3 zero-override skipped 0-byte satsettings.json in .sidecar_cam");

        snprintf(cam_c3_dir, sizeof(cam_c3_dir), "%s/cam_c3_dir", xbase);
        snprintf(shim_c3_dir, sizeof(shim_c3_dir), "%s/shim_c3_dir", xbase);
        (void)mkdir(cam_c3_dir, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm", cam_c3_dir); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc", cam_c3_dir); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera", cam_c3_dir); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi", cam_c3_dir); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/satsettings.json", cam_c3_dir);
        (void)mkdir(pbuf, 0755); /* directory where regular file expected */
        bool inj_c3d = true;
        int rc_c3d = dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, cam_c3_dir, true, shim_c3_dir, &inj_c3d);
        HCHECK(rc_c3d == -EPERM && !inj_c3d,
               "w3_odm_shim Case C3 refuses non-regular directory target in .sidecar_cam (-EPERM)");

        /* Case E: Restrictive umask(0077) -> created shim dirs MUST still be 0755 (traversable by uid=1047) */
        char shim_e[160];
        snprintf(shim_e, sizeof(shim_e), "%s/shim_e", xbase);
        mode_t old_um = umask(0077);
        bool inj_e = false;
        int rc_e = dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, NULL, false, shim_e, &inj_e);
        (void)umask(old_um);
        HCHECK(rc_e == 0 && inj_e, "w3_odm_shim Case E succeeds under restrictive umask(0077)");
        struct stat st_dir;
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi", shim_e);
        HCHECK(lstat(pbuf, &st_dir) == 0 && S_ISDIR(st_dir.st_mode) && (st_dir.st_mode & 0777) == 0755,
               "w3_odm_shim Case E created xiaomi dir with exact 0755 mode despite umask(0077)");
        snprintf(pbuf, sizeof(pbuf), "%s/odm", shim_e);
        HCHECK(lstat(pbuf, &st_dir) == 0 && S_ISDIR(st_dir.st_mode) && (st_dir.st_mode & 0777) == 0755,
               "w3_odm_shim Case E created odm dir with exact 0755 mode despite umask(0077)");

        /* Case E2: Pre-existing 0700 dirs at ALL 5 levels + pre-existing 0600 files under umask(0077) ->
         *          MUST repair every dir level to 0755 and every target JSON to 0644 with fresh content! */
        char shim_e2[160];
        snprintf(shim_e2, sizeof(shim_e2), "%s/shim_e2", xbase);
        (void)mkdir(shim_e2, 0700); (void)chmod(shim_e2, 0700);
        snprintf(pbuf, sizeof(pbuf), "%s/odm", shim_e2); (void)mkdir(pbuf, 0700); (void)chmod(pbuf, 0700);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc", shim_e2); (void)mkdir(pbuf, 0700); (void)chmod(pbuf, 0700);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera", shim_e2); (void)mkdir(pbuf, 0700); (void)chmod(pbuf, 0700);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi", shim_e2); (void)mkdir(pbuf, 0700); (void)chmod(pbuf, 0700);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json", shim_e2);
        write_file_perm(pbuf, "{\"stale\":1}\n", 0600); (void)chmod(pbuf, 0600);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/satsettings.json", shim_e2);
        write_file_perm(pbuf, "{\"stale\":2}\n", 0600); (void)chmod(pbuf, 0600);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/misensormodesettings.json", shim_e2);
        write_file_perm(pbuf, "{\"stale\":3}\n", 0600); (void)chmod(pbuf, 0600);

        old_um = umask(0077);
        bool inj_e2 = false;
        int rc_e2 = dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, NULL, false, shim_e2, &inj_e2);
        (void)umask(old_um);
        HCHECK(rc_e2 == 0 && inj_e2, "w3_odm_shim Case E2 repairs pre-existing 0700 dirs and 0600 files under umask(0077)");
        static const char *const k_e2_dirs[5] = { "", "/odm", "/odm/etc", "/odm/etc/camera", "/odm/etc/camera/xiaomi" };
        bool all_e2_dirs_0755 = true;
        for (size_t di = 0u; di < 5u; ++di) {
            snprintf(pbuf, sizeof(pbuf), "%s%s", shim_e2, k_e2_dirs[di]);
            if (lstat(pbuf, &st_dir) != 0 || !S_ISDIR(st_dir.st_mode) || (st_dir.st_mode & 0777) != 0755) {
                all_e2_dirs_0755 = false;
            }
        }
        HCHECK(all_e2_dirs_0755, "w3_odm_shim Case E2 repaired all 5 pre-existing 0700 dir levels to exact 0755");
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json", shim_e2);
        HCHECK(lstat(pbuf, &st_e) == 0 && S_ISREG(st_e.st_mode) && (st_e.st_mode & 0777) == 0644,
               "w3_odm_shim Case E2 repaired pre-existing 0600 ecoenginevendorstreamconfig.json to 0644");
        rfd = open(pbuf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        rn = (rfd >= 0) ? read(rfd, fbuf, sizeof(fbuf) - 1u) : -1;
        if (rfd >= 0) close(rfd);
        if (rn >= 0) fbuf[rn] = '\0';
        HCHECK(rn == (ssize_t)strlen(exp_eco_min) && strcmp(fbuf, exp_eco_min) == 0,
               "w3_odm_shim Case E2 replaced stale 0600 ecoenginevendorstreamconfig.json content");
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/satsettings.json", shim_e2);
        HCHECK(lstat(pbuf, &st_s) == 0 && S_ISREG(st_s.st_mode) && (st_s.st_mode & 0777) == 0644,
               "w3_odm_shim Case E2 repaired pre-existing 0600 satsettings.json to 0644");
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/misensormodesettings.json", shim_e2);
        HCHECK(lstat(pbuf, &st_m) == 0 && S_ISREG(st_m.st_mode) && (st_m.st_mode & 0777) == 0644,
               "w3_odm_shim Case E2 repaired pre-existing 0600 misensormodesettings.json to 0644");

        /* Case E3: Pre-existing 0700 shim root with symlinked odm -> external 0700 dir MUST fail -ELOOP
         *          and leave external 0700 directory permissions strictly untouched! */
        char host_priv_dir[180], shim_e3[160], shim_e3_bad[160];
        snprintf(host_priv_dir, sizeof(host_priv_dir), "%s/host_priv_0700", xbase);
        (void)mkdir(host_priv_dir, 0700); (void)chmod(host_priv_dir, 0700);
        snprintf(shim_e3, sizeof(shim_e3), "%s/shim_e3", xbase);
        (void)mkdir(shim_e3, 0700); (void)chmod(shim_e3, 0700);
        snprintf(pbuf, sizeof(pbuf), "%s/odm", shim_e3);
        HCHECK(symlink(host_priv_dir, pbuf) == 0, "w3_odm_shim Case E3 create symlink to external 0700 dir");
        bool inj_e3 = true;
        int rc_e3 = dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, NULL, false, shim_e3, &inj_e3);
        HCHECK(rc_e3 == -ELOOP && !inj_e3, "w3_odm_shim Case E3 refuses symlinked odm dir (-ELOOP)");
        HCHECK(lstat(host_priv_dir, &st_dir) == 0 && S_ISDIR(st_dir.st_mode) && (st_dir.st_mode & 0777) == 0700,
               "w3_odm_shim Case E3 left external 0700 dir permissions strictly untouched");

        snprintf(shim_e3_bad, sizeof(shim_e3_bad), "%s/shim_e3_bad", xbase);
        (void)mkdir(shim_e3_bad, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm", shim_e3_bad); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc", shim_e3_bad); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera", shim_e3_bad); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi", shim_e3_bad); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/satsettings.json", shim_e3_bad);
        (void)mkdir(pbuf, 0755);
        bool inj_e3b = true;
        int rc_e3b = dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, NULL, false, shim_e3_bad, &inj_e3b);
        HCHECK(rc_e3b == -EPERM && !inj_e3b,
               "w3_odm_shim Case E3 refuses pre-existing non-regular directory at shim target (-EPERM)");

        /* Case D: symlink refusal & zero host path escape */
        char host_secret[180], host_out_dir[180], host_target[180];
        snprintf(host_secret, sizeof(host_secret), "%s/host_secret.txt", xbase);
        snprintf(host_out_dir, sizeof(host_out_dir), "%s/host_out_dir", xbase);
        snprintf(host_target, sizeof(host_target), "%s/host_target.txt", xbase);
        write_file_perm(host_secret, "TOP_SECRET_HOST_CONTENT\n", 0644);
        write_file_perm(host_target, "ORIGINAL_HOST_TARGET\n", 0644);
        (void)mkdir(host_out_dir, 0755);

        /* D1: symlink ecovendorstreamconfig.json -> MUST NOT leak host_secret; falls back safely */
        char cam_d1[160], shim_d1[160];
        snprintf(cam_d1, sizeof(cam_d1), "%s/cam_d1", xbase);
        snprintf(shim_d1, sizeof(shim_d1), "%s/shim_d1", xbase);
        (void)mkdir(cam_d1, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm", cam_d1); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc", cam_d1); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera", cam_d1); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi", cam_d1); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/ecovendorstreamconfig.json", cam_d1);
        HCHECK(symlink(host_secret, pbuf) == 0, "w3_odm_shim Case D1 create symlink eco source");
        bool inj_d1 = false;
        int rc_d1 = dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, cam_d1, true, shim_d1, &inj_d1);
        HCHECK(rc_d1 == 0 && inj_d1, "w3_odm_shim Case D1 ignores symlink eco source and uses minimal fallback");
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json", shim_d1);
        rfd = open(pbuf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        rn = (rfd >= 0) ? read(rfd, fbuf, sizeof(fbuf) - 1u) : -1;
        if (rfd >= 0) close(rfd);
        if (rn >= 0) fbuf[rn] = '\0';
        HCHECK(rn == (ssize_t)strlen(exp_eco_min) && strcmp(fbuf, exp_eco_min) == 0 &&
               strstr(fbuf, "TOP_SECRET") == NULL,
               "w3_odm_shim Case D1 refused symlink source (zero host secret leak)");

        /* D2: shim xiaomi dir is a symlink to host_out_dir -> returns -ELOOP, zero write outside */
        char shim_d2[160];
        snprintf(shim_d2, sizeof(shim_d2), "%s/shim_d2", xbase);
        (void)mkdir(shim_d2, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm", shim_d2); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc", shim_d2); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera", shim_d2); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi", shim_d2);
        HCHECK(symlink(host_out_dir, pbuf) == 0, "w3_odm_shim Case D2 create symlink shim dir");
        bool inj_d2 = true;
        int rc_d2 = dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, NULL, false, shim_d2, &inj_d2);
        HCHECK(rc_d2 == -ELOOP && !inj_d2, "w3_odm_shim Case D2 refuses symlink shim xiaomi directory (-ELOOP)");
        snprintf(pbuf, sizeof(pbuf), "%s/satsettings.json", host_out_dir);
        HCHECK(lstat(pbuf, &st_s) != 0 && errno == ENOENT,
               "w3_odm_shim Case D2 wrote zero files into host_out_dir");

        /* D3: shim target file satsettings.json is a symlink to host_target -> returns -ELOOP, target intact */
        char shim_d3[160];
        snprintf(shim_d3, sizeof(shim_d3), "%s/shim_d3", xbase);
        (void)mkdir(shim_d3, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm", shim_d3); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc", shim_d3); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera", shim_d3); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi", shim_d3); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/satsettings.json", shim_d3);
        HCHECK(symlink(host_target, pbuf) == 0, "w3_odm_shim Case D3 create symlink dst file");
        bool inj_d3 = true;
        int rc_d3 = dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, NULL, false, shim_d3, &inj_d3);
        HCHECK(rc_d3 == -ELOOP && !inj_d3, "w3_odm_shim Case D3 refuses symlink target file (-ELOOP)");
        rfd = open(host_target, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        rn = (rfd >= 0) ? read(rfd, fbuf, sizeof(fbuf) - 1u) : -1;
        if (rfd >= 0) close(rfd);
        if (rn >= 0) fbuf[rn] = '\0';
        HCHECK(strcmp(fbuf, "ORIGINAL_HOST_TARGET\n") == 0,
               "w3_odm_shim Case D3 preserved host_target verbatim");

        /* D4: cam xiaomi dir is a symlink + ".." traversal rejected */
        char cam_d4[160], shim_d4[160];
        snprintf(cam_d4, sizeof(cam_d4), "%s/cam_d4", xbase);
        snprintf(shim_d4, sizeof(shim_d4), "%s/shim_d4", xbase);
        (void)mkdir(cam_d4, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm", cam_d4); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc", cam_d4); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera", cam_d4); (void)mkdir(pbuf, 0755);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi", cam_d4);
        HCHECK(symlink(host_out_dir, pbuf) == 0, "w3_odm_shim Case D4 create symlink cam dir");
        bool inj_d4 = true;
        int rc_d4 = dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, cam_d4, true, shim_d4, &inj_d4);
        HCHECK(rc_d4 == -ELOOP && !inj_d4, "w3_odm_shim Case D4 refuses symlink cam xiaomi directory (-ELOOP)");
        snprintf(pbuf, sizeof(pbuf), "%s/../escape", xbase);
        HCHECK(dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(core_a, NULL, false, pbuf, NULL) == -EINVAL,
               "w3_odm_shim Case D4 refuses '..' path traversal (-EINVAL)");

        /* Cleanup xbase cleanly */
        const char *jnames[4] = {
            "ecoenginevendorstreamconfig.json",
            "ecovendorstreamconfig.json",
            "satsettings.json",
            "misensormodesettings.json",
        };
        const char *roots_clean[16] = {
            core_a, cam_a, shim_a, shim_b, shim_c1, cam_c3, shim_c3, cam_c3_dir, shim_c3_dir, shim_e,
            shim_e2, shim_e3_bad, cam_d1, shim_d1, shim_d3, cam_d4
        };
        for (size_t ri = 0u; ri < 16u; ++ri) {
            for (size_t ji = 0u; ji < 4u; ++ji) {
                snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi/%s", roots_clean[ri], jnames[ji]);
                (void)unlink(pbuf);
                (void)rmdir(pbuf);
            }
            snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi", roots_clean[ri]);
            (void)unlink(pbuf);
            (void)rmdir(pbuf);
            snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera", roots_clean[ri]);
            (void)rmdir(pbuf);
            snprintf(pbuf, sizeof(pbuf), "%s/odm/etc", roots_clean[ri]);
            (void)rmdir(pbuf);
            snprintf(pbuf, sizeof(pbuf), "%s/odm", roots_clean[ri]);
            (void)rmdir(pbuf);
            (void)rmdir(roots_clean[ri]);
        }
        snprintf(pbuf, sizeof(pbuf), "%s/odm", shim_e3); (void)unlink(pbuf);
        (void)rmdir(shim_e3);
        (void)rmdir(host_priv_dir);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera/xiaomi", shim_d2); (void)unlink(pbuf);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc/camera", shim_d2); (void)rmdir(pbuf);
        snprintf(pbuf, sizeof(pbuf), "%s/odm/etc", shim_d2); (void)rmdir(pbuf);
        snprintf(pbuf, sizeof(pbuf), "%s/odm", shim_d2); (void)rmdir(pbuf);
        (void)rmdir(shim_d2);
        (void)unlink(host_secret);
        (void)unlink(host_target);
        (void)rmdir(host_out_dir);
        (void)rmdir(xbase);
    }

    /* 7. R11-FaceT748 Real Interlock Regression Suite:
     *    7a. Dual cam_servicemanager + cam_vndservicemanager synchronously SetProperty
     *        ("servicemanager.ready"="true") before answering PING -> total barrier < 30ms,
     *        0 cap 250ms warnings;
     *    7b. Concurrent formal ACQUIRE arriving DURING wait_sm_ready_locked coalesces
     *        PREWARM immediately and completes A10 reclaim to resident=0, binderfs=0;
     *    7c. PREWARM -> TTL (200ms) expiring during wait_sm_ready_locked aborts with
     *        -ETIMEDOUT and reclaims cleanly to resident=0, binderfs=0;
     *    7d. RECLAIM FORCE arriving during wait_sm_ready_locked cancels cleanly (-ECANCELED)
     *        with zero deadlock / zero UAF / resident=0. */
    {
        char t748_dir[160], t748_pdir[192], t748_sstd[192], t748_ssys[192];
        char t748_conf[192], t748_sock[192], t748_bdir[192];
        snprintf(t748_dir, sizeof(t748_dir), "%s/t748", td);
        (void)mkdir(t748_dir, 0755);
        snprintf(t748_pdir, sizeof(t748_pdir), "%s/props", t748_dir);
        snprintf(t748_sstd, sizeof(t748_sstd), "%s/prop_std.sock", t748_dir);
        snprintf(t748_ssys, sizeof(t748_ssys), "%s/prop_sys.sock", t748_dir);
        snprintf(t748_conf, sizeof(t748_conf), "%s/cam_t748.conf", t748_dir);
        snprintf(t748_sock, sizeof(t748_sock), "%s/cam_t748.v1", t748_dir);
        snprintf(t748_bdir, sizeof(t748_bdir), "%s/bdir", t748_dir);

        char t748_bin_prov[192], t748_bin_sm[192], t748_bin_vnd[192];
        char t748_so_core[192], t748_so_mialgo[192], t748_pplug[192], t748_psuite[192];
        snprintf(t748_bin_prov, sizeof(t748_bin_prov), "%s/prov", t748_dir);
        snprintf(t748_bin_sm, sizeof(t748_bin_sm), "%s/sm", t748_dir);
        snprintf(t748_bin_vnd, sizeof(t748_bin_vnd), "%s/vndsm", t748_dir);
        snprintf(t748_so_core, sizeof(t748_so_core), "%s/core.so", t748_dir);
        snprintf(t748_so_mialgo, sizeof(t748_so_mialgo), "%s/mialgo.so", t748_dir);
        snprintf(t748_pplug, sizeof(t748_pplug), "%s/plugs", t748_dir);
        snprintf(t748_psuite, sizeof(t748_psuite), "%s/suite", t748_dir);
        write_file_perm(t748_bin_prov, "#!/bin/sh\n", 0755);
        write_file_perm(t748_bin_sm, "#!/bin/sh\n", 0755);
        write_file_perm(t748_bin_vnd, "#!/bin/sh\n", 0755);
        write_file_perm(t748_so_core, "ELF", 0644);
        write_file_perm(t748_so_mialgo, "ELF", 0644);
        (void)mkdir(t748_pplug, 0755);
        (void)mkdir(t748_psuite, 0755);
        {
            char f1[224], f2[224];
            snprintf(f1, sizeof(f1), "%s/p0.so", t748_pplug);
            snprintf(f2, sizeof(f2), "%s/s0.so", t748_psuite);
            write_file_perm(f1, "p", 0644);
            write_file_perm(f2, "s", 0644);
        }
        {
            char ctxt[2048];
            snprintf(ctxt, sizeof(ctxt),
                     "enable=1\n"
                     "backend_mode=aidl_dual\n"
                     "isolate_mount_ns=0\n"
                     "require_mivi_plugins=1\n"
                     "min_mivi_plugin_count=1\n"
                     "min_suite_count=1\n"
                     "require_gcb_probe=0\n"
                     "require_bgservice_probe=0\n"
                     "require_postproc_probe=0\n"
                     "idle_timeout_ms=60\n"
                     "probe_interval_ms=10\n"
                     "stop_grace_ms=100\n"
                     "binderfs_mount_dir=%s\n"
                     "control_sock_path=%s\n"
                     "provider_bin=%s\n"
                     "servicemanager_bin=%s\n"
                     "vndservicemanager_bin=%s\n"
                     "allocator_bin=none\n"
                     "gcb_bin=none\n"
                     "hal_core_so=%s\n"
                     "mialgo_so=%s\n"
                     "mivi_plugins_dir=%s\n"
                     "mivi_suite_dir=%s\n",
                     t748_bdir, t748_sock, t748_bin_prov, t748_bin_sm, t748_bin_vnd,
                     t748_so_core, t748_so_mialgo, t748_pplug, t748_psuite);
            write_file_perm(t748_conf, ctxt, 0644);
        }

        struct cam_prov_sys_ops t748_ops;
        memset(&t748_ops, 0, sizeof(t748_ops));
        /* Intentionally leave sleep_ms == NULL so production cam_prov_sidecar_sleep_ms_adapter runs! */
        t748_ops.mount_binderfs = hook_mock_mount;
        t748_ops.umount_binderfs = hook_mock_umount;
        t748_ops.spawn_service = t748_mock_spawn;
        t748_ops.probe_sm_ready = t748_mock_probe_sm_ready;
        t748_ops.probe_aidl_service = t748_mock_probe_aidl;
        t748_ops.send_signal = t748_mock_signal;
        t748_ops.waitpid_nb = t748_mock_waitpid_nb;
        t748_ops.log_line = t748_mock_log;

        /* Helper lambda-style block: clear read-only 0444 prop files between runs */
        char pf1[224], pf2[224], pf3[224];
        snprintf(pf1, sizeof(pf1), "%s/property_info", t748_pdir);
        snprintf(pf2, sizeof(pf2), "%s/properties_serial", t748_pdir);
        snprintf(pf3, sizeof(pf3), "%s/u:object_r:default_prop:s0", t748_pdir);

        /* 7a. Fast dual-SM interlock (< 30ms, 0 cap 250ms warnings) */
        {
            (void)unlink(pf1); (void)unlink(pf2); (void)unlink(pf3);
            struct t748_mock_ctx mc;
            memset(&mc, 0, sizeof(mc));
            snprintf(mc.sock_std_path, sizeof(mc.sock_std_path), "%s", t748_sstd);
            snprintf(mc.sock_sys_path, sizeof(mc.sock_sys_path), "%s", t748_ssys);
            mc.mode = 0;
            mc.sm_delay_ms = 0u; /* immediate SetProperty interlock */
            struct dijun_test_t748_interlock_result res;
            int rc = dijun_test_cam_prov_t748_interlock_e2e(
                t748_conf, t748_pdir, t748_sstd, t748_ssys,
                &t748_ops, &mc, 0, NULL, NULL, &res);
            if (mc.sm_started) (void)pthread_join(mc.sm_tid, NULL);
            if (mc.vnd_started) (void)pthread_join(mc.vnd_tid, NULL);
            HCHECK(rc == 0, "T748-7a fast interlock harness rc==0");
            HCHECK(__atomic_load_n(&mc.sm_prop_ack, __ATOMIC_ACQUIRE) == 1 &&
                   __atomic_load_n(&mc.vnd_prop_ack, __ATOMIC_ACQUIRE) == 1 &&
                   res.prop_val_is_true && res.sm_ready_prop_seq >= 2ULL,
                   "T748-7a both cam_sm and cam_vndsm received DIJUN_PROP_SUCCESS reply");
            HCHECK(res.prewarm_barrier_elapsed_ms < 30ULL,
                   "T748-7a dual servicemanager readiness barrier elapsed < 30ms (deadlock broken)");
            HCHECK(__atomic_load_n(&mc.cap_250ms_warns, __ATOMIC_RELAXED) == 0,
                   "T748-7a zero cap 250ms barrier timeout warnings");
            printf("T748_7A_OBS: elapsed_ms=%llu prop_pumps=%llu sm_seq=%llu cap_warns=%d\n",
                   (unsigned long long)res.prewarm_barrier_elapsed_ms,
                   (unsigned long long)res.prop_pumps_during_wait,
                   (unsigned long long)res.sm_ready_prop_seq,
                   __atomic_load_n(&mc.cap_250ms_warns, __ATOMIC_RELAXED));
        }

        /* 7b. Concurrent formal ACQUIRE coalescing PREWARM DURING wait_sm_ready_locked + A10 reclaim */
        {
            (void)unlink(pf1); (void)unlink(pf2); (void)unlink(pf3);
            struct t748_mock_ctx mc;
            memset(&mc, 0, sizeof(mc));
            snprintf(mc.sock_std_path, sizeof(mc.sock_std_path), "%s", t748_sstd);
            snprintf(mc.sock_sys_path, sizeof(mc.sock_sys_path), "%s", t748_ssys);
            mc.mode = 0;
            mc.sm_delay_ms = 20u; /* keeps T748 in wait_sm_ready while bg client sends ACQUIRE at ~5ms */
            struct dijun_test_t748_interlock_result res;
            int rc = dijun_test_cam_prov_t748_interlock_e2e(
                t748_conf, t748_pdir, t748_sstd, t748_ssys,
                &t748_ops, &mc, 0, t748_on_entering_prewarm_bg, &mc, &res);
            if (mc.bg_started) (void)pthread_join(mc.bg_tid, NULL);
            if (mc.sm_started) (void)pthread_join(mc.sm_tid, NULL);
            if (mc.vnd_started) (void)pthread_join(mc.vnd_tid, NULL);
            HCHECK(rc == 0 && __atomic_load_n(&mc.cap_250ms_warns, __ATOMIC_RELAXED) == 0,
                   "T748-7b concurrent PREWARM+ACQUIRE rc==0 and 0 cap 250ms warnings");
            HCHECK(res.acq_pumps_during_wait >= 1ULL && res.coalesce_during_wait_ok,
                   "T748-7b formal ACQUIRE coalesced PREWARM strictly DURING wait_sm_ready_locked");
            HCHECK(__atomic_load_n(&mc.bg_acq_ok, __ATOMIC_ACQUIRE) == 1 && res.acquire_ready_ok,
                   "T748-7b coalesced ACQUIRE client received OK READY");
            HCHECK(res.a10_reclaim_ok,
                   "T748-7b A10 idle reclaim returned to resident=0 binderfs=unmounted");
        }

        /* 7c. PREWARM -> TTL (200ms) expiring DURING wait_sm_ready_locked + graceful A10 reclaim */
        {
            (void)unlink(pf1); (void)unlink(pf2); (void)unlink(pf3);
            struct t748_mock_ctx mc;
            memset(&mc, 0, sizeof(mc));
            snprintf(mc.sock_std_path, sizeof(mc.sock_std_path), "%s", t748_sstd);
            snprintf(mc.sock_sys_path, sizeof(mc.sock_sys_path), "%s", t748_ssys);
            mc.mode = 1; /* hung SM -> PREWARM 200ms hard TTL triggers abort */
            struct dijun_test_t748_interlock_result res;
            int rc = dijun_test_cam_prov_t748_interlock_e2e(
                t748_conf, t748_pdir, t748_sstd, t748_ssys,
                &t748_ops, &mc, 1, NULL, NULL, &res);
            if (mc.sm_started) (void)pthread_join(mc.sm_tid, NULL);
            if (mc.vnd_started) (void)pthread_join(mc.vnd_tid, NULL);
            HCHECK(rc == 0 && res.prewarm_ttl_abort_ok && res.a10_reclaim_ok,
                   "T748-7c PREWARM 200ms TTL expiry mid-barrier aborted -ETIMEDOUT & reclaimed to resident=0");
        }

        /* 7d. RECLAIM FORCE cancellation DURING wait_sm_ready_locked -> -ECANCELED, 0 deadlock */
        {
            (void)unlink(pf1); (void)unlink(pf2); (void)unlink(pf3);
            struct t748_mock_ctx mc;
            memset(&mc, 0, sizeof(mc));
            snprintf(mc.sock_std_path, sizeof(mc.sock_std_path), "%s", t748_sstd);
            snprintf(mc.sock_sys_path, sizeof(mc.sock_sys_path), "%s", t748_ssys);
            mc.mode = 2;
            mc.sm_delay_ms = 80u; /* bg RECLAIM FORCE fires at ~5ms while inside wait_sm_ready */
            struct dijun_test_t748_interlock_result res;
            int rc = dijun_test_cam_prov_t748_interlock_e2e(
                t748_conf, t748_pdir, t748_sstd, t748_ssys,
                &t748_ops, &mc, 2, t748_on_entering_prewarm_bg, &mc, &res);
            if (mc.bg_started) (void)pthread_join(mc.bg_tid, NULL);
            if (mc.sm_started) (void)pthread_join(mc.sm_tid, NULL);
            if (mc.vnd_started) (void)pthread_join(mc.vnd_tid, NULL);
            HCHECK(rc == 0 && __atomic_load_n(&mc.bg_cancel_ok, __ATOMIC_ACQUIRE) == 1 &&
                   res.reclaim_force_cancel_ok && res.a10_reclaim_ok,
                   "T748-7d RECLAIM FORCE mid-barrier canceled startup (-ECANCELED) with zero deadlock");
        }

        /* 7e. Split connect() + 10ms gap + send("ACQUIRE") during wait_sm_ready_locked:
         *     verifies newly accepted sibling peer is immediately added to poll set (never starved). */
        {
            (void)unlink(pf1); (void)unlink(pf2); (void)unlink(pf3);
            struct t748_mock_ctx mc;
            memset(&mc, 0, sizeof(mc));
            snprintf(mc.sock_std_path, sizeof(mc.sock_std_path), "%s", t748_sstd);
            snprintf(mc.sock_sys_path, sizeof(mc.sock_sys_path), "%s", t748_ssys);
            mc.mode = 0;
            mc.sm_delay_ms = 60u;
            mc.bg_send_gap_ms = 10u; /* connect() accepted first -> EAGAIN -> send("ACQUIRE") 10ms later */
            struct dijun_test_t748_interlock_result res;
            int rc = dijun_test_cam_prov_t748_interlock_e2e(
                t748_conf, t748_pdir, t748_sstd, t748_ssys,
                &t748_ops, &mc, 0, t748_on_entering_prewarm_bg, &mc, &res);
            if (mc.bg_started) (void)pthread_join(mc.bg_tid, NULL);
            if (mc.sm_started) (void)pthread_join(mc.sm_tid, NULL);
            if (mc.vnd_started) (void)pthread_join(mc.vnd_tid, NULL);
            HCHECK(rc == 0 && __atomic_load_n(&mc.cap_250ms_warns, __ATOMIC_RELAXED) == 0,
                   "T748-7e split connect+send ACQUIRE rc==0 and 0 cap 250ms warnings");
            HCHECK(res.acq_pumps_during_wait >= 2ULL && res.coalesce_during_wait_ok,
                   "T748-7e split connect+10ms+send ACQUIRE coalesced strictly DURING wait_sm_ready_locked");
            HCHECK(__atomic_load_n(&mc.bg_acq_ok, __ATOMIC_ACQUIRE) == 1 && res.acquire_ready_ok && res.a10_reclaim_ok,
                   "T748-7e split-send ACQUIRE got OK READY and completed A10 reclaim to resident=0");
        }

        /* Cleanup t748 scratch dir */
        {
            char f1[224], f2[224], f6[224];
            snprintf(f1, sizeof(f1), "%s/p0.so", t748_pplug); (void)unlink(f1);
            snprintf(f2, sizeof(f2), "%s/s0.so", t748_psuite); (void)unlink(f2);
            (void)unlink(pf1);
            (void)unlink(pf2);
            (void)unlink(pf3);
            snprintf(f6, sizeof(f6), "%s.lock", t748_sock); (void)unlink(f6);
            (void)rmdir(t748_pplug);
            (void)rmdir(t748_psuite);
            (void)rmdir(t748_pdir);
            (void)rmdir(t748_bdir);
            (void)unlink(t748_sstd);
            (void)unlink(t748_ssys);
            (void)unlink(t748_conf);
            (void)unlink(t748_sock);
            (void)unlink(t748_bin_prov);
            (void)unlink(t748_bin_sm);
            (void)unlink(t748_bin_vnd);
            (void)unlink(t748_so_core);
            (void)unlink(t748_so_mialgo);
            (void)rmdir(t748_dir);
        }
    }

    /* 8. R12 Track B: Periodic sync 10ms-storm guard, 1500ms PREWARM TTL forced reclaim,
     *    and sidecar cold-boot parallelization anti-regression audit. */
    {
        /* 8a. sidecar_periodic_sync_due() suppresses /sys+/dev scans during CAM_PROV_STATE_STARTING
         *     10ms fast-ticks and throttles steady-state rescans to >=1000ms. */
        uint64_t last_ms = 0ULL;
        HCHECK(!dijun_test_sidecar_periodic_sync_due(1000ULL, &last_ms, 1000ULL, true) && last_ms == 0ULL,
               "R12-8a: defer_for_cam=true strictly suppresses periodic scan during PREWARM/STARTING");
        HCHECK(dijun_test_sidecar_periodic_sync_due(1000ULL, &last_ms, 1000ULL, false) && last_ms == 1000ULL,
               "R12-8a: first non-deferred scan fires immediately");
        HCHECK(!dijun_test_sidecar_periodic_sync_due(1999ULL, &last_ms, 1000ULL, false) && last_ms == 1000ULL,
               "R12-8a: throttled strictly below 1000ms interval");
        HCHECK(dijun_test_sidecar_periodic_sync_due(2000ULL, &last_ms, 1000ULL, false) && last_ms == 2000ULL,
               "R12-8a: fires cleanly at exact 1000ms boundary");
        HCHECK(!dijun_test_sidecar_periodic_sync_due(5000ULL, &last_ms, 1000ULL, true) && last_ms == 2000ULL,
               "R12-8a: active camera transition defers scan even past interval");

        /* 8b. Exact 1500ms PREWARM TTL forced reclaim boundary (1499ms READY -> 1501ms IDLE resident=0) */
        char r12_dir[160], r12_bdir[192], r12_sock[192];
        char r12_bin_prov[192], r12_bin_sm[192], r12_bin_vnd[192], r12_core[192], r12_mialgo[192];
        char r12_pplug[192], r12_psuite[192];
        snprintf(r12_dir, sizeof(r12_dir), "%s/r12ttl", td);
        (void)mkdir(r12_dir, 0755);
        snprintf(r12_bdir, sizeof(r12_bdir), "%s/bdir", r12_dir);
        snprintf(r12_sock, sizeof(r12_sock), "%s/cam.v1", r12_dir);
        snprintf(r12_bin_prov, sizeof(r12_bin_prov), "%s/prov", r12_dir);
        snprintf(r12_bin_sm, sizeof(r12_bin_sm), "%s/sm", r12_dir);
        snprintf(r12_bin_vnd, sizeof(r12_bin_vnd), "%s/vnd", r12_dir);
        snprintf(r12_core, sizeof(r12_core), "%s/core.so", r12_dir);
        snprintf(r12_mialgo, sizeof(r12_mialgo), "%s/mialgo.so", r12_dir);
        snprintf(r12_pplug, sizeof(r12_pplug), "%s/plugs", r12_dir);
        snprintf(r12_psuite, sizeof(r12_psuite), "%s/suite", r12_dir);
        write_file_perm(r12_bin_prov, "#!/bin/sh\n", 0755);
        write_file_perm(r12_bin_sm, "#!/bin/sh\n", 0755);
        write_file_perm(r12_bin_vnd, "#!/bin/sh\n", 0755);
        write_file_perm(r12_core, "ELF", 0644);
        write_file_perm(r12_mialgo, "ELF", 0644);
        (void)mkdir(r12_pplug, 0755);
        (void)mkdir(r12_psuite, 0755);
        {
            char fp1[224], fp2[224];
            snprintf(fp1, sizeof(fp1), "%s/p0.so", r12_pplug);
            snprintf(fp2, sizeof(fp2), "%s/s0.so", r12_psuite);
            write_file_perm(fp1, "p", 0644);
            write_file_perm(fp2, "s", 0644);
        }
        struct cam_prov_config rcfg;
        cam_prov_config_init_defaults(&rcfg);
        rcfg.enable = true;
        rcfg.backend_mode = CAM_PROV_MODE_AIDL_DUAL;
        rcfg.isolate_mount_ns = false;
        rcfg.require_mivi_plugins = true;
        rcfg.min_mivi_plugin_count = 1u;
        rcfg.min_suite_count = 1u;
        rcfg.require_gcb_probe = false;
        rcfg.require_bgservice_probe = false;
        rcfg.require_postproc_probe = false;
        rcfg.idle_timeout_ms = 5000u;
        rcfg.probe_interval_ms = 10u;
        snprintf(rcfg.binderfs_mount_dir, sizeof(rcfg.binderfs_mount_dir), "%s", r12_bdir);
        snprintf(rcfg.control_sock_path, sizeof(rcfg.control_sock_path), "%s", r12_sock);
        snprintf(rcfg.provider_bin, sizeof(rcfg.provider_bin), "%s", r12_bin_prov);
        snprintf(rcfg.servicemanager_bin, sizeof(rcfg.servicemanager_bin), "%s", r12_bin_sm);
        snprintf(rcfg.vndservicemanager_bin, sizeof(rcfg.vndservicemanager_bin), "%s", r12_bin_vnd);
        rcfg.allocator_bin[0] = '\0';
        rcfg.gcb_bin[0] = '\0';
        snprintf(rcfg.hal_core_so, sizeof(rcfg.hal_core_so), "%s", r12_core);
        snprintf(rcfg.mialgo_so, sizeof(rcfg.mialgo_so), "%s", r12_mialgo);
        snprintf(rcfg.mivi_plugins_dir, sizeof(rcfg.mivi_plugins_dir), "%s", r12_pplug);
        snprintf(rcfg.mivi_suite_dir, sizeof(rcfg.mivi_suite_dir), "%s", r12_psuite);

        struct r12_ttl_mock_ctx rmctx;
        rmctx.vclock = 10000ULL;
        rmctx.killed = 0;
        struct cam_prov_sys_ops rops;
        memset(&rops, 0, sizeof(rops));
        rops.now_ms = r12_mock_now_ms_cb;
        rops.sleep_ms = r12_mock_sleep_noop;
        rops.mount_binderfs = r12_mock_mount_ok;
        rops.umount_binderfs = r12_mock_umount_ok;
        rops.spawn_service = r12_mock_spawn_noop;
        rops.probe_sm_ready = r12_mock_probe_ok;
        rops.probe_aidl_service = r12_mock_probe_ok;
        rops.send_signal = r12_mock_sig_ok;
        rops.waitpid_nb = r12_mock_waitpid_reaped;
        rops.log_line = hook_mock_log;

        struct cam_prov_ctrl rctrl;
        HCHECK(cam_prov_ctrl_init(&rctrl, &rcfg, &rops, &rmctx) == 0, "R12-8b: init 1500ms TTL ctrl");
        uint32_t clamped = 0u;
        bool pw_ready = false;
        struct cam_prov_snapshot rsnap;
        memset(&rsnap, 0, sizeof(rsnap));
        int prc = cam_prov_ctrl_prewarm_nb(&rctrl, 1500u, "face_pickup", &clamped, &pw_ready, &rsnap);
        HCHECK(prc == 0 && clamped == 1500u, "R12-8b: PREWARM 1500ms accepted");
        /* Pump bounded readiness ticks if still STARTING; instant-ready mock reaches READY on prewarm_nb */
        for (int ti = 0; ti < 6 && rsnap.state == CAM_PROV_STATE_STARTING; ++ti) {
            __atomic_store_n(&rmctx.vclock, 10010ULL + (uint64_t)ti * 15ULL, __ATOMIC_RELEASE);
            (void)cam_prov_ctrl_tick(&rctrl);
            cam_prov_ctrl_get_snapshot(&rctrl, &rsnap);
        }
        HCHECK(rsnap.state == CAM_PROV_STATE_READY && pw_ready && rsnap.prewarm_active &&
               rsnap.resident_procs > 0u && rsnap.binderfs_mounted,
               "R12-8b: PREWARM reached READY with active prewarm lease");
        /* At +1499ms from deadline anchor (11499ms): MUST stay live (READY/DRAINING) under prewarm TTL */
        __atomic_store_n(&rmctx.vclock, 11499ULL, __ATOMIC_RELEASE);
        (void)cam_prov_ctrl_tick(&rctrl);
        cam_prov_ctrl_get_snapshot(&rctrl, &rsnap);
        HCHECK((rsnap.state == CAM_PROV_STATE_READY || rsnap.state == CAM_PROV_STATE_DRAINING) &&
               rsnap.prewarm_active && rsnap.resident_procs > 0u && rsnap.binderfs_mounted,
               "R12-8b: PREWARM stays live at 1499ms (<1500ms TTL)");
        /* At +1501ms (past 1.5s TTL): MUST force-reclaim to IDLE resident=0 binderfs=unmounted */
        __atomic_store_n(&rmctx.vclock, 11525ULL, __ATOMIC_RELEASE);
        (void)cam_prov_ctrl_tick(&rctrl);
        (void)cam_prov_ctrl_tick(&rctrl);
        cam_prov_ctrl_get_snapshot(&rctrl, &rsnap);
        HCHECK(rsnap.state == CAM_PROV_STATE_IDLE && !rsnap.prewarm_active &&
               rsnap.resident_procs == 0u && !rsnap.binderfs_mounted &&
               rsnap.prewarm_expired_reclaim_count >= 1ULL,
               "R12-8b: 1.5s PREWARM TTL forced A10 reclaim to resident=0 binderfs=unmounted");
        cam_prov_ctrl_destroy(&rctrl);
        {
            char fp1[224], fp2[224];
            snprintf(fp1, sizeof(fp1), "%s/p0.so", r12_pplug); (void)unlink(fp1);
            snprintf(fp2, sizeof(fp2), "%s/s0.so", r12_psuite); (void)unlink(fp2);
            (void)rmdir(r12_pplug); (void)rmdir(r12_psuite);
            (void)unlink(r12_bin_prov); (void)unlink(r12_bin_sm); (void)unlink(r12_bin_vnd);
            (void)unlink(r12_core); (void)unlink(r12_mialgo);
            (void)rmdir(r12_dir);
        }

        /* 8c. Static anti-regression audit on dijun_sidecar_init.c cold-boot parallelization */
        if (bsp_root && bsp_root[0]) {
            char spath[512];
            snprintf(spath, sizeof(spath), "%s/bsp/sidecar-init/dijun_sidecar_init.c", bsp_root);
            FILE *sfp = fopen(spath, "rb");
            HCHECK(sfp != NULL, "R12-8c: open dijun_sidecar_init.c");
            if (sfp) {
                fseek(sfp, 0, SEEK_END);
                long ssz = ftell(sfp);
                fseek(sfp, 0, SEEK_SET);
                char *sbuf = (ssz > 0) ? (char *)calloc(1u, (size_t)ssz + 1u) : NULL;
                if (sbuf && fread(sbuf, 1u, (size_t)ssz, sfp) == (size_t)ssz) {
                    const char *fn = strstr(sbuf, "static void launch_stage_workloads(");
                    const char *fn_end = fn ? strstr(fn, "ensure_dijun_socket_perms();") : NULL;
                    HCHECK(fn && fn_end && fn_end > fn, "R12-8c: locate launch_stage_workloads body");
                    if (fn && fn_end && fn_end > fn) {
                        size_t bl = (size_t)(fn_end - fn);
                        char *blk = (char *)calloc(1u, bl + 1u);
                        if (blk) {
                            memcpy(blk, fn, bl);
                            HCHECK(strstr(blk, "wait_brief_with_props(pctx, nv_pid, 6000") == NULL,
                                   "R12-8c: zero blocking 6000ms nvram_daemon wait inside launch_stage_workloads");
                            HCHECK(strstr(blk, "for (int w = 0; w < 15; w++)") == NULL,
                                   "R12-8c: zero blocking 300ms NPU poll loop inside launch_stage_workloads");
                            HCHECK(strstr(blk, "lst->thin_modem_pending = true;") != NULL &&
                                   strstr(blk, "lst->npu_probe_pending = true;") != NULL,
                                   "R12-8c: nvram_daemon & npu_RuntimeProbe handed off async");
                            free(blk);
                        }
                    }
                    const char *ml = strstr(sbuf, "while (!g_stop) {");
                    if (ml) {
                        const char *p_tick = strstr(ml, "cam_prov_hook_tick(&lst);");
                        const char *p_wwan = strstr(ml, "sync_dynamic_wwan_nodes();");
                        const char *p_camv = strstr(ml, "sync_dynamic_cam_v4l_nodes();");
                        HCHECK(p_tick && p_wwan && p_camv && p_tick < p_wwan && p_tick < p_camv,
                               "R12-8c: cam_prov_hook_tick prioritized before periodic /sys+/dev scans");
                    }
                }
                free(sbuf);
                fclose(sfp);
            }
        }
    }

    (void)rmdir(td);

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    HCHECK(fd_delta == 0, "strict fd_delta == 0");

    printf("TEST_R8_R10_CAM_PROVIDER_SIDECAR_HOOK pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
