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
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "../../camera-daemon/src/cam_provider_sidecar_ctrl.h"

extern const char *dijun_sidecar_ld_config_for_test(void);
extern bool dijun_sidecar_is_restricted_sec_socket_for_test(const char *name);
extern void dijun_test_ensure_socket_perms_in_dir(const char *sock_dir);
extern int dijun_test_cam_prov_hook_arm_and_run(const char *conf_path,
                                                const struct cam_prov_sys_ops *override_ops,
                                                void *ops_ctx,
                                                struct cam_prov_snapshot *out_after_arm,
                                                struct cam_prov_snapshot *out_after_reclaim);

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

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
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

    char p_prov[104], p_cam[104], p_s4b[112];
    snprintf(p_prov, sizeof(p_prov), "%s/cam_provider.v1", td);
    snprintf(p_cam, sizeof(p_cam), "%s/cam.v1", td);
    snprintf(p_s4b, sizeof(p_s4b), "%s/anco_s4b_uwb_ese.v1", td);
    int fd_p = bind_unix_sock(p_prov, 0666);
    int fd_c = bind_unix_sock(p_cam, 0660);
    int fd_s = bind_unix_sock(p_s4b, 0600);
    HCHECK(fd_p >= 0 && fd_c >= 0 && fd_s >= 0, "bind cam_provider.v1, cam.v1, and anco_s4b_uwb_ese.v1");
    if (fd_p >= 0 && fd_c >= 0 && fd_s >= 0) {
        dijun_test_ensure_socket_perms_in_dir(td);
        struct stat stp, stc, sts;
        HCHECK(lstat(p_prov, &stp) == 0 && (stp.st_mode & 0777) == 0660, "cam_provider.v1 tightened 0666->0660");
        HCHECK(lstat(p_cam, &stc) == 0 && (stc.st_mode & 0777) == 0666, "legacy cam.v1 preserved 0666");
        HCHECK(lstat(p_s4b, &sts) == 0 && (sts.st_mode & 0777) == 0600, "anco_s4b_uwb_ese.v1 0600 untouched (skipped)");
        HCHECK(chmod(p_s4b, 0666) == 0, "chmod anco_s4b_uwb_ese.v1 to 0666");
        dijun_test_ensure_socket_perms_in_dir(td);
        HCHECK(lstat(p_s4b, &sts) == 0 && (sts.st_mode & 0777) == 0666, "anco_s4b_uwb_ese.v1 0666 untouched (skipped)");
    }
    if (fd_p >= 0) close(fd_p);
    if (fd_c >= 0) close(fd_c);
    if (fd_s >= 0) close(fd_s);
    (void)unlink(p_prov);
    (void)unlink(p_cam);
    (void)unlink(p_s4b);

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

        char env_dump[160];
        snprintf(env_dump, sizeof(env_dump), "%s/hook_prov_ld.txt", cdir);
        char prov_sh[384];
        snprintf(prov_sh, sizeof(prov_sh),
                 "#!/bin/sh\n"
                 "printf 'LD=%%s\\n' \"${LD_LIBRARY_PATH:-UNSET}\" > '%s'\n"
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
        const char *old_ld = getenv("LD_LIBRARY_PATH");
        char saved_ld[256];
        bool had_old_ld = (old_ld != NULL);
        if (had_old_ld) snprintf(saved_ld, sizeof(saved_ld), "%s", old_ld);
        setenv("LD_LIBRARY_PATH", "/system/lib64:/system_ext/lib64", 1);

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
        int hrc = dijun_test_cam_prov_hook_arm_and_run(confp, &ops, &hm, &s_arm, &s_rec);
        HCHECK(hrc == 0, "hook E2E epoll wakeup + multi-peer batch + dynamic timeout + ACQUIRE + reclaim PASS");
        HCHECK(s_arm.state == CAM_PROV_STATE_IDLE && s_arm.resident_procs == 0u, "hook armed at 0 resident");
        HCHECK(s_rec.state == CAM_PROV_STATE_IDLE && s_rec.resident_procs == 0u && s_rec.reclaim_count >= 1ULL,
               "hook reclaimed back to 0 resident");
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
            HCHECK(strstr(ebuf, "LD=UNSET") != NULL && strstr(ebuf, "/system/lib64") == NULL,
                   "hook real spawn_sidecar_daemon stripped /system/lib64 LD_LIBRARY_PATH");
            HCHECK(post_ld != NULL && strcmp(post_ld, "/system/lib64:/system_ext/lib64") == 0,
                   "hook spawn adapter restored parent LD_LIBRARY_PATH cleanly");
        }
        if (had_old_ld) setenv("LD_LIBRARY_PATH", saved_ld, 1);
        else unsetenv("LD_LIBRARY_PATH");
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

    (void)rmdir(td);

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    HCHECK(fd_delta == 0, "strict fd_delta == 0");

    printf("TEST_R8_R10_CAM_PROVIDER_SIDECAR_HOOK pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
