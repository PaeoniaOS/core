/* SPDX-License-Identifier: Apache-2.0
 * test_r8r8_lane_f_misa_spawn.c - Host 3-mode tests for REQ-SIDECAR-01:
 *   T1: misa_probe_should_spawn_paths() 8-way (bin, ta, sock_dir) truth table
 *       + negative cases (NULL/empty, symlink, dir, empty TA, non-exec bin, non-regular bin)
 *   T2: is_restricted_sec_socket_name() includes face_misa.v1 alongside fp.v1/keymint.v1/gatekeeper.v1
 *       and ensure_dijun_socket_perms_in_dir() tightens 0666 -> 0660 (never widens 0660 -> 0666)
 *   T3: dijun_misa_probe launch spec (bin, TA, sock_dir, secon=dijun_sidecar_bridge, uid=0, gid=1000, caps)
 *   T4: Static source audit on dijun_sidecar_init.c (ordering after dijun_ril_bridge, before
 *       ensure_dijun_socket_perms, no exit/waitpid on failure)
 *   T5: Multi-threaded concurrent gate read check (TSan) + strict fd_delta == 0
 */
#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

extern void dijun_test_ensure_socket_perms_in_dir(const char *sock_dir);
extern bool dijun_sidecar_is_restricted_sec_socket_for_test(const char *name);
extern bool dijun_sidecar_misa_probe_should_spawn_for_test(const char *bin_path,
                                                           const char *ta_path,
                                                           const char *sock_dir);
extern void dijun_sidecar_misa_probe_spec_for_test(const char **out_bin,
                                                   const char **out_ta,
                                                   const char **out_sock_dir,
                                                   const char **out_secon,
                                                   uid_t *out_uid,
                                                   gid_t *out_gid,
                                                   uint64_t *out_caps);
extern bool dijun_sidecar_misa_track_a_conf_enabled_for_test(const char *conf_path);
extern int dijun_sidecar_misa_open_listen_socket_for_test(const char *sock_path);
extern int dijun_sidecar_misa_activation_e2e_for_test(const char *worker_bin,
                                                      const char *ta_path,
                                                      const char *conf_path,
                                                      const char *sock_dir,
                                                      const char *sock_path,
                                                      int cycles,
                                                      int *out_spawns);

static int g_pass = 0;
static int g_fail = 0;

#define MCHECK(cond, msg) do { \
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

static void write_file_mode(const char *path, const void *data, size_t len, mode_t mode)
{
    (void)unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd >= 0) {
        if (len > 0u) {
            ssize_t wr = write(fd, data, len);
            (void)wr;
        }
        close(fd);
        (void)chmod(path, mode);
    }
}

static char *read_all_text(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    rewind(fp);
    char *buf = (char *)calloc(1u, (size_t)sz + 1u);
    if (!buf) { fclose(fp); return NULL; }
    if (sz > 0 && fread(buf, 1u, (size_t)sz, fp) != (size_t)sz) {
        free(buf);
        fclose(fp);
        return NULL;
    }
    fclose(fp);
    return buf;
}

static void test_t1_spawn_gate_matrix(const char *td)
{
    char bin_ok[256], bin_noexec[256], bin_sym[256], bin_dir[256];
    char ta_ok[256], ta_empty[256], ta_sym[256], ta_dir[256];
    char sdir_ok[256], sdir_file[256], sdir_sym[256], missing[256];

    snprintf(bin_ok, sizeof(bin_ok), "%s/bin_ok", td);
    snprintf(bin_noexec, sizeof(bin_noexec), "%s/bin_noexec", td);
    snprintf(bin_sym, sizeof(bin_sym), "%s/bin_sym", td);
    snprintf(bin_dir, sizeof(bin_dir), "%s/bin_dir", td);
    snprintf(ta_ok, sizeof(ta_ok), "%s/ta_ok.ta", td);
    snprintf(ta_empty, sizeof(ta_empty), "%s/ta_empty.ta", td);
    snprintf(ta_sym, sizeof(ta_sym), "%s/ta_sym.ta", td);
    snprintf(ta_dir, sizeof(ta_dir), "%s/ta_dir.ta", td);
    snprintf(sdir_ok, sizeof(sdir_ok), "%s/sdir_ok", td);
    snprintf(sdir_file, sizeof(sdir_file), "%s/sdir_file", td);
    snprintf(sdir_sym, sizeof(sdir_sym), "%s/sdir_sym", td);
    snprintf(missing, sizeof(missing), "%s/does_not_exist", td);

    write_file_mode(bin_ok, "#!/bin/sh\n", 10u, 0755);
    write_file_mode(bin_noexec, "#!/bin/sh\n", 10u, 0644);
    (void)symlink(bin_ok, bin_sym);
    (void)mkdir(bin_dir, 0755);

    write_file_mode(ta_ok, "TA_PAYLOAD", 10u, 0644);
    write_file_mode(ta_empty, "", 0u, 0644);
    (void)symlink(ta_ok, ta_sym);
    (void)mkdir(ta_dir, 0755);

    (void)mkdir(sdir_ok, 0775);
    write_file_mode(sdir_file, "x", 1u, 0644);
    (void)symlink(sdir_ok, sdir_sym);

    /* Full 8-way (bin, ta, sock_dir) truth table */
    for (int b = 0; b < 2; ++b) {
        for (int t = 0; t < 2; ++t) {
            for (int d = 0; d < 2; ++d) {
                bool expect = (b == 1 && t == 1 && d == 1);
                bool got = dijun_sidecar_misa_probe_should_spawn_for_test(
                    b ? bin_ok : missing,
                    t ? ta_ok : missing,
                    d ? sdir_ok : missing);
                MCHECK(got == expect, "T1 8-way spawn gate truth table");
            }
        }
    }

    /* Negative cases */
    MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test(NULL, ta_ok, sdir_ok), "T1 NULL bin");
    MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test("", ta_ok, sdir_ok), "T1 empty bin");
    MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test(bin_ok, NULL, sdir_ok), "T1 NULL ta");
    MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test(bin_ok, "", sdir_ok), "T1 empty ta");
    MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test(bin_ok, ta_ok, NULL), "T1 NULL sdir");
    MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test(bin_ok, ta_ok, ""), "T1 empty sdir");
    MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test(bin_noexec, ta_ok, sdir_ok), "T1 non-exec bin");
    MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test(bin_sym, ta_ok, sdir_ok), "T1 symlink bin rejected");
    MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test(bin_dir, ta_ok, sdir_ok), "T1 dir bin rejected");
    MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test(bin_ok, ta_empty, sdir_ok), "T1 empty TA rejected");
    MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test(bin_ok, ta_sym, sdir_ok), "T1 symlink TA rejected");
    MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test(bin_ok, ta_dir, sdir_ok), "T1 dir TA rejected");
    MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test(bin_ok, ta_ok, sdir_file), "T1 file sdir rejected");
    MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test(bin_ok, ta_ok, sdir_sym), "T1 symlink sdir rejected");

    if (geteuid() != 0u) {
        char ta_unreadable[256];
        snprintf(ta_unreadable, sizeof(ta_unreadable), "%s/ta_000.ta", td);
        write_file_mode(ta_unreadable, "SECRET", 6u, 0000);
        MCHECK(!dijun_sidecar_misa_probe_should_spawn_for_test(bin_ok, ta_unreadable, sdir_ok),
               "T1 unreadable TA rejected");
        (void)chmod(ta_unreadable, 0600);
        (void)unlink(ta_unreadable);
    }

    (void)unlink(bin_ok); (void)unlink(bin_noexec); (void)unlink(bin_sym); (void)rmdir(bin_dir);
    (void)unlink(ta_ok); (void)unlink(ta_empty); (void)unlink(ta_sym); (void)rmdir(ta_dir);
    (void)rmdir(sdir_ok); (void)unlink(sdir_file); (void)unlink(sdir_sym);
}

static int bind_unix_sock(const char *path, mode_t mode)
{
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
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

static void test_t2_restricted_socket_perms(const char *td)
{
    MCHECK(dijun_sidecar_is_restricted_sec_socket_for_test("face_misa.v1"), "T2 face_misa.v1 restricted");
    MCHECK(dijun_sidecar_is_restricted_sec_socket_for_test("fp.v1"), "T2 fp.v1 restricted");
    MCHECK(dijun_sidecar_is_restricted_sec_socket_for_test("keymint.v1"), "T2 keymint.v1 restricted");
    MCHECK(dijun_sidecar_is_restricted_sec_socket_for_test("gatekeeper.v1"), "T2 gatekeeper.v1 restricted");
    MCHECK(!dijun_sidecar_is_restricted_sec_socket_for_test("audio.v1"), "T2 audio.v1 unrestricted");
    MCHECK(!dijun_sidecar_is_restricted_sec_socket_for_test(NULL), "T2 NULL unrestricted");

    char sdir[80], p_misa[104], p_audio[104];
    snprintf(sdir, sizeof(sdir), "%s/sp", td);
    (void)mkdir(sdir, 0775);
    snprintf(p_misa, sizeof(p_misa), "%s/face_misa.v1", sdir);
    snprintf(p_audio, sizeof(p_audio), "%s/audio.v1", sdir);

    int fd_m = bind_unix_sock(p_misa, 0660);
    int fd_a = bind_unix_sock(p_audio, 0660);
    MCHECK(fd_m >= 0 && fd_a >= 0, "T2 bind test sockets");
    if (fd_m >= 0 && fd_a >= 0) {
        dijun_test_ensure_socket_perms_in_dir(sdir);
        struct stat stm, sta;
        MCHECK(lstat(p_misa, &stm) == 0 && (stm.st_mode & 0777) == 0660,
               "T2 face_misa.v1 stays 0660 (never widened to 0666)");
        MCHECK(lstat(p_audio, &sta) == 0 && (sta.st_mode & 0777) == 0666,
               "T2 non-restricted audio.v1 widened to 0666 as before");

        /* Tightens 0666 -> 0660 */
        (void)chmod(p_misa, 0666);
        dijun_test_ensure_socket_perms_in_dir(sdir);
        MCHECK(lstat(p_misa, &stm) == 0 && (stm.st_mode & 0777) == 0660,
               "T2 face_misa.v1 tightened from 0666 back to 0660");
    }
    if (fd_m >= 0) close(fd_m);
    if (fd_a >= 0) close(fd_a);
    (void)unlink(p_misa);
    (void)unlink(p_audio);
    (void)rmdir(sdir);
}

static void test_t3_spec_and_source_audit(const char *bsp_root)
{
    const char *bin = NULL, *ta = NULL, *sdir = NULL, *secon = NULL;
    uid_t uid = 9999u;
    gid_t gid = 9999u;
    uint64_t caps = 0ull;
    dijun_sidecar_misa_probe_spec_for_test(&bin, &ta, &sdir, &secon, &uid, &gid, &caps);
    MCHECK(bin && strcmp(bin, "/vendor/bin/dijun_misa_probe") == 0, "T3 bin path");
    MCHECK(ta && strcmp(ta, "/odm/mitee/ta/a3ba6512-6e0e-4065-93165e4a7d04ca08.ta") == 0, "T3 TA path");
    MCHECK(sdir && strcmp(sdir, "/dev/unix/socket/dijun") == 0, "T3 sock_dir");
    MCHECK(secon && strcmp(secon, "u:r:dijun_sidecar_bridge:s0") == 0, "T3 secon");
    MCHECK(uid == 0u && gid == 1000u, "T3 uid=0 gid=1000");
    MCHECK(caps == ((1ull << CAP_CHOWN) | (1ull << CAP_SYS_NICE)), "T3 caps CAP_CHOWN|CAP_SYS_NICE");

    if (bsp_root && bsp_root[0]) {
        char sp[512];
        snprintf(sp, sizeof(sp), "%s/bsp/sidecar-init/dijun_sidecar_init.c", bsp_root);
        char *src = read_all_text(sp);
        MCHECK(src != NULL, "T4 read dijun_sidecar_init.c");
        if (src) {
            const char *fn = strstr(src, "static void launch_stage_workloads(");
            MCHECK(fn != NULL, "T4 locate launch_stage_workloads");
            if (fn) {
                const char *p_ril = strstr(fn, "\"/vendor/bin/dijun_ril_bridge\"");
                const char *p_misa = strstr(fn, "misa_probe_should_spawn_paths(SIDECAR_MISA_PROBE_BIN");
                const char *p_perm = strstr(fn, "ensure_dijun_socket_perms();");
                MCHECK(p_ril && p_misa && p_perm && p_ril < p_misa && p_misa < p_perm,
                       "T4 dijun_misa_probe launched after dijun_ril_bridge and before ensure_dijun_socket_perms");
                if (p_misa && p_perm && p_misa < p_perm) {
                    size_t blen = (size_t)(p_perm - p_misa);
                    char *blk = (char *)calloc(1u, blen + 1u);
                    if (blk) {
                        memcpy(blk, p_misa, blen);
                        MCHECK(strstr(blk, "waitpid") == NULL && strstr(blk, "_exit(") == NULL &&
                               strstr(blk, "exit(") == NULL && strstr(blk, "abort(") == NULL,
                               "T4 misa_probe launch block never blocks or terminates sidecar_init");
                        MCHECK(strstr(blk, "misa_track_a_conf_enabled_path(SIDECAR_MISA_CONF_PATH)") != NULL &&
                               strstr(blk, "misa_open_listen_socket_at(SIDECAR_MISA_SOCK_PATH") != NULL &&
                               strstr(blk, "misa_arm_listen_epoll(lst)") != NULL &&
                               strstr(blk, "spawn_sidecar_daemon") == NULL,
                               "T4 Stage 1B R2 (P1-2): Layer-4 arms face_misa.v1 socket with 0 resident boot spawn");
                        free(blk);
                    }
                }
            }
            const char *act = strstr(src, "static void misa_activate_worker_on_demand(");
            MCHECK(act != NULL, "T4 locate misa_activate_worker_on_demand");
            if (act) {
                const char *act_end = strstr(act, "static void maybe_manage_misa_activation(");
                if (act_end && act_end > act) {
                    size_t alen = (size_t)(act_end - act);
                    char *ablk = (char *)calloc(1u, alen + 1u);
                    if (ablk) {
                        memcpy(ablk, act, alen);
                        MCHECK(strstr(ablk, "\"--serve\"") != NULL &&
                               strstr(ablk, "\"--adopt-fd\"") != NULL &&
                               strstr(ablk, "\"--idle-exit\"") != NULL &&
                               strstr(ablk, "\"--config\"") != NULL,
                               "T4 on-demand activation passes --serve --adopt-fd --idle-exit --config");
                        MCHECK(strstr(ablk, ".pass_sock_fd = lst->misa_listen_fd") != NULL &&
                               strstr(ablk, ".pass_sock_env = SIDECAR_MISA_LISTEN_FD_ENV") != NULL,
                               "T4 on-demand activation hands listening fd via DIJUN_MISA_LISTEN_FD");
                        MCHECK(strstr(ablk, "publish_sidecar_pidfile(\"misa_probe.pid\"") != NULL,
                               "T4 publishes misa_probe.pid when activated");
                        free(ablk);
                    }
                }
            }
            free(src);
        }
    }
}

struct mt_arg {
    const char *bin;
    const char *ta;
    const char *sdir;
    int bad;
};

static void *mt_worker(void *vp)
{
    struct mt_arg *a = (struct mt_arg *)vp;
    for (int i = 0; i < 64; ++i) {
        if (!dijun_sidecar_misa_probe_should_spawn_for_test(a->bin, a->ta, a->sdir)) a->bad++;
        if (!dijun_sidecar_is_restricted_sec_socket_for_test("face_misa.v1")) a->bad++;
    }
    return NULL;
}

static void test_t5_mt_tsan(const char *td)
{
    char b[256], t[256], d[256];
    snprintf(b, sizeof(b), "%s/mt_bin", td);
    snprintf(t, sizeof(t), "%s/mt_ta", td);
    snprintf(d, sizeof(d), "%s/mt_dir", td);
    write_file_mode(b, "x", 1u, 0755);
    write_file_mode(t, "x", 1u, 0644);
    (void)mkdir(d, 0775);

    pthread_t th[4];
    struct mt_arg args[4];
    for (int i = 0; i < 4; ++i) {
        args[i].bin = b; args[i].ta = t; args[i].sdir = d; args[i].bad = 0;
        MCHECK(pthread_create(&th[i], NULL, mt_worker, &args[i]) == 0, "T5 pthread_create");
    }
    for (int i = 0; i < 4; ++i) {
        (void)pthread_join(th[i], NULL);
        MCHECK(args[i].bad == 0, "T5 worker zero mismatch");
    }
    (void)unlink(b); (void)unlink(t); (void)rmdir(d);
}

static int run_mock_misa_adopted_worker(int argc, char **argv)
{
    /* Verify dijun_sidecar_init passed --serve --adopt-fd --idle-exit --config <path>
     * and DIJUN_MISA_LISTEN_FD >= 3 referencing the listening SOCK_SEQPACKET socket. */
    bool has_serve = false, has_adopt = false, has_idle = false, has_conf = false;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--serve") == 0) has_serve = true;
        else if (strcmp(argv[i], "--adopt-fd") == 0) has_adopt = true;
        else if (strcmp(argv[i], "--idle-exit") == 0) has_idle = true;
        else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) { has_conf = true; i++; }
    }
    if (!has_serve || !has_adopt || !has_idle || !has_conf) return 21;

    const char *env_fd = getenv("DIJUN_MISA_LISTEN_FD");
    if (!env_fd || !env_fd[0]) return 22;
    int lfd = atoi(env_fd);
    if (lfd < 3) return 23;

    struct pollfd pfd;
    pfd.fd = lfd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, 1000) <= 0) return 24;
    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) return 24;
    char buf[16] = { 0 };
    ssize_t n = recv(cfd, buf, sizeof(buf) - 1u, 0);
    if (n == 4 && memcmp(buf, "PING", 4) == 0) {
        const char pong[] = "PONG";
        (void)send(cfd, pong, 4u, MSG_NOSIGNAL);
    }
    close(cfd);
    close(lfd);
    return (n == 4) ? 0 : 25;
}

static void test_t6_layer4_socket_activation_e2e(const char *td, const char *self_exe)
{
    char conf_ok[256], conf_bad1[256], conf_bad2[256], conf_bad3[256], conf_bad4[256], conf_sym[256], conf_miss[256];
    snprintf(conf_ok, sizeof(conf_ok), "%s/misa_ok.conf", td);
    snprintf(conf_bad1, sizeof(conf_bad1), "%s/misa_bad1.conf", td);
    snprintf(conf_bad2, sizeof(conf_bad2), "%s/misa_bad2.conf", td);
    snprintf(conf_bad3, sizeof(conf_bad3), "%s/misa_bad3.conf", td);
    snprintf(conf_bad4, sizeof(conf_bad4), "%s/misa_bad4.conf", td);
    snprintf(conf_sym, sizeof(conf_sym), "%s/misa_sym.conf", td);
    snprintf(conf_miss, sizeof(conf_miss), "%s/misa_missing.conf", td);

    const char *valid_txt =
        "require_hw_tee=1\n"
        "software_fallback=0\n"
        "atl_clamp=10000\n"
        "esl_clamp=1\n";
    const char *bad_tee = "require_hw_tee=0\nsoftware_fallback=0\natl_clamp=10000\nesl_clamp=1\n";
    const char *bad_atl = "require_hw_tee=1\nsoftware_fallback=0\natl_clamp=30000\nesl_clamp=1\n";
    const char *miss_atl = "require_hw_tee=1\nsoftware_fallback=0\nesl_clamp=1\n";
    const char *miss_esl = "require_hw_tee=1\nsoftware_fallback=0\natl_clamp=10000\n";
    write_file_mode(conf_ok, valid_txt, strlen(valid_txt), 0644);
    write_file_mode(conf_bad1, bad_tee, strlen(bad_tee), 0644);
    write_file_mode(conf_bad2, bad_atl, strlen(bad_atl), 0644);
    write_file_mode(conf_bad3, miss_atl, strlen(miss_atl), 0644);
    write_file_mode(conf_bad4, miss_esl, strlen(miss_esl), 0644);
    (void)symlink(conf_ok, conf_sym);

    MCHECK(dijun_sidecar_misa_track_a_conf_enabled_for_test(conf_ok), "T6 valid Track A conf enabled");
    MCHECK(!dijun_sidecar_misa_track_a_conf_enabled_for_test(conf_miss), "T6 missing conf disabled (CLEAN safe)");
    MCHECK(!dijun_sidecar_misa_track_a_conf_enabled_for_test(conf_bad1), "T6 require_hw_tee=0 rejected");
    MCHECK(!dijun_sidecar_misa_track_a_conf_enabled_for_test(conf_bad2), "T6 atl_clamp=30000 rejected");
    MCHECK(!dijun_sidecar_misa_track_a_conf_enabled_for_test(conf_bad3), "T6 missing atl_clamp rejected Fail-Closed");
    MCHECK(!dijun_sidecar_misa_track_a_conf_enabled_for_test(conf_bad4), "T6 missing esl_clamp rejected Fail-Closed");
    MCHECK(!dijun_sidecar_misa_track_a_conf_enabled_for_test(conf_sym), "T6 symlink conf rejected");

    char sdir[80], sock_p[104], ta_p[256];
    snprintf(sdir, sizeof(sdir), "%s/l4", td);
    (void)mkdir(sdir, 0775);
    snprintf(sock_p, sizeof(sock_p), "%s/face_misa.v1", sdir);
    snprintf(ta_p, sizeof(ta_p), "%s/misa.ta", td);
    write_file_mode(ta_p, "MOCK_MISA_TA", 12u, 0644);

    /* Socket bind check: strict 0660 SOCK_SEQPACKET listening */
    int lfd = dijun_sidecar_misa_open_listen_socket_for_test(sock_p);
    MCHECK(lfd >= 0, "T6 misa_open_listen_socket_at succeeds");
    if (lfd >= 0) {
        struct stat sst;
        int stype = 0, acc = 0;
        socklen_t sl = (socklen_t)sizeof(int);
        MCHECK(lstat(sock_p, &sst) == 0 && S_ISSOCK(sst.st_mode) && (sst.st_mode & 0777) == 0660,
               "T6 face_misa.v1 bound with strict 0660 permissions");
        MCHECK(getsockopt(lfd, SOL_SOCKET, SO_TYPE, &stype, &sl) == 0 && stype == SOCK_SEQPACKET,
               "T6 face_misa.v1 is SOCK_SEQPACKET");
        sl = (socklen_t)sizeof(int);
        MCHECK(getsockopt(lfd, SOL_SOCKET, SO_ACCEPTCONN, &acc, &sl) == 0 && acc == 1,
               "T6 face_misa.v1 is listening (SO_ACCEPTCONN==1)");
        int fl = fcntl(lfd, F_GETFL, 0);
        MCHECK(fl >= 0 && (fl & O_NONBLOCK) != 0,
               "T6 face_misa.v1 listening fd is SOCK_NONBLOCK (never stalls sidecar_init loop)");
        close(lfd);
        (void)unlink(sock_p);
    }

    /* Real E2E epoll activation -> spawn self_exe -> adopt DIJUN_MISA_LISTEN_FD -> PING/PONG ->
     * idle exit 0 -> reap -> 0 resident -> 2nd activation -> TA removal Fail-Closed rejection */
    int spawns = 0;
    int e2e_rc = dijun_sidecar_misa_activation_e2e_for_test(
        self_exe, ta_p, conf_ok, sdir, sock_p, 2, &spawns);
    MCHECK(e2e_rc == 0 && spawns == 2,
           "T6 Layer-4 socket activation E2E: 2 on-demand wake/reap cycles + TA-missing 0-spawn reject");

    (void)unlink(conf_ok); (void)unlink(conf_bad1); (void)unlink(conf_bad2);
    (void)unlink(conf_bad3); (void)unlink(conf_bad4);
    (void)unlink(conf_sym); (void)unlink(ta_p); (void)unlink(sock_p); (void)rmdir(sdir);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--serve") == 0) {
        return run_mock_misa_adopted_worker(argc, argv);
    }
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    const char *bsp_root = (argc > 2 && argv[2][0]) ? argv[2] : "";
    char td[64];
    snprintf(td, sizeof(td), "%s/lf_%ld", base, (long)getpid());
    (void)mkdir(td, 0755);

    int fd0 = count_open_fds();
    test_t1_spawn_gate_matrix(td);
    test_t2_restricted_socket_perms(td);
    test_t3_spec_and_source_audit(bsp_root);
    test_t5_mt_tsan(td);
    char self_abs[512];
    const char *self_path = realpath(argv[0], self_abs) ? self_abs : argv[0];
    test_t6_layer4_socket_activation_e2e(td, self_path);
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    (void)rmdir(td);

    MCHECK(fd_delta == 0, "T5 strict fd_delta == 0");
    printf("TEST_R8R8_LANE_F_MISA_SPAWN pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
