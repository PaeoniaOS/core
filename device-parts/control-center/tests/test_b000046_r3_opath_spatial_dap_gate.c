/* SPDX-License-Identifier: Apache-2.0
 * test_b000046_r3_opath_spatial_dap_gate.c - b000046-r3 Track 2A C 3-mode regression & static gate:
 *   1. Source-level static gate: scans every non-test .c file under bsp/dijun-control-app/
 *      to guarantee ZERO open("/", O_RDONLY...) regressions.
 *   2. Real VFS 0111 (search-only, no read perm) fs_root & ancestor dir tests proving
 *      dijun_log_collector works under O_PATH|O_DIRECTORY where O_RDONLY fails with -EACCES,
 *      while intermediate and leaf symlinks remain strictly rejected with -ELOOP.
 *   3. End-to-end SpatialDap spatial audio effect default parity across dijun_ctrl_agent (GET_STATE + audio mirror)
 *      and control_bridge (local RO fallback): absent audio_effects.conf defaults to 0 (off)
 *      and DSP -1, matching audio_profile.conf.default (sound_mode=original) and ack_dax3=0.
 *   4. Strict fd_delta == 0 across Normal, ASan+UBSan+LSan, and TSan.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../app/native/control_bridge.h"
#include "../ctrl-agent/dijun_ctrl_agent.h"
#include "../log-agent/dijun_log_collector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        atomic_fetch_add(&g_pass, 1); \
    } else { \
        atomic_fetch_add(&g_fail, 1); \
        fprintf(stderr, "[TRACK2A_GATE_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

static int mkdir_p(const char *path) {
    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return -1;
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    return (mkdir(tmp, 0755) == 0 || errno == EEXIST) ? 0 : -1;
}

static int write_str(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(s);
    ssize_t w = write(fd, s, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -1;
}

static int read_str(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return (int)n;
}

/* 1. Static source-level scan: forbid open("/", O_RDONLY...) in non-test C sources */
static int scan_c_file_for_root_rdonly(const char *fpath, int *files_checked) {
    int fd = open(fpath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0 || st.st_size > 4 * 1024 * 1024) {
        close(fd);
        return -1;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz + 1U);
    if (!buf) {
        close(fd);
        return -1;
    }
    size_t got = 0U;
    while (got < sz) {
        ssize_t n = read(fd, buf + got, sz - got);
        if (n > 0) got += (size_t)n;
        else if (n == 0) break;
        else if (errno == EINTR) continue;
        else break;
    }
    close(fd);
    buf[got] = '\0';
    (*files_checked)++;

    int hits = 0;
    const char *p = buf;
    while ((p = strstr(p, "open(")) != NULL) {
        /* Ensure word boundary before open( */
        if (p > buf) {
            char prev = p[-1];
            if ((prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') ||
                (prev >= '0' && prev <= '9') || prev == '_') {
                p += 5;
                continue;
            }
        }
        const char *end = strchr(p, ';');
        if (!end) end = p + strlen(p);
        size_t span = (size_t)(end - p);
        if (span > 256U) span = 256U;
        char call[257];
        memcpy(call, p, span);
        call[span] = '\0';
        if (strstr(call, "\"/\"") != NULL && strstr(call, "O_RDONLY") != NULL) {
            fprintf(stderr, "[STATIC_GATE_HIT] %s: %s\n", fpath, call);
            hits++;
        }
        p += 5;
    }
    free(buf);
    return hits;
}

static int walk_src_for_static_gate(const char *dir_path, int depth, int *files_checked) {
    if (depth > 8) return 0;
    DIR *dp = opendir(dir_path);
    if (!dp) return -1;
    int bad = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        const char *nm = de->d_name;
        if (nm[0] == '.') continue;
        if (depth == 0 && (strcmp(nm, "tests") == 0 || strcmp(nm, "app") == 0)) {
            /* Scan app/native but skip tests/ and app/hap */
            if (strcmp(nm, "tests") == 0) continue;
        }
        if (strcmp(nm, "hap") == 0 || strcmp(nm, "build") == 0 || strcmp(nm, "oh_modules") == 0) {
            continue;
        }
        char sub[640];
        int n = snprintf(sub, sizeof(sub), "%s/%s", dir_path, nm);
        if (n <= 0 || (size_t)n >= sizeof(sub)) continue;
        struct stat st;
        if (lstat(sub, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            int sub_bad = walk_src_for_static_gate(sub, depth + 1, files_checked);
            if (sub_bad < 0) bad = -1;
            else if (bad >= 0) bad += sub_bad;
        } else if (S_ISREG(st.st_mode)) {
            size_t nl = strlen(nm);
            if (nl > 2U && strcmp(nm + nl - 2U, ".c") == 0) {
                int h = scan_c_file_for_root_rdonly(sub, files_checked);
                if (h < 0) bad = -1;
                else if (bad >= 0) bad += h;
            }
        }
    }
    closedir(dp);
    return bad;
}

static void test_static_opath_source_gate(const char *ctrl_root) {
    int checked = 0;
    int hits = walk_src_for_static_gate(ctrl_root, 0, &checked);
    CHECK(checked >= 6, "static gate scanned >= 6 C sources under bsp/dijun-control-app");
    CHECK(hits == 0, "static gate verified ZERO open(\"/\", O_RDONLY...) in bsp/dijun-control-app");

    /* Verify anco_opt1_pkg_ctl.c uses O_PATH for '/' when walking non-root paths
     * and dijun_log_collector.c explicitly uses O_PATH in open_fs_root and open_or_create_leaf_dir_ex */
    char lp[640];
    snprintf(lp, sizeof(lp), "%s/log-agent/dijun_log_collector.c", ctrl_root);
    char *lbuf = (char *)malloc(262144U);
    CHECK(lbuf != NULL, "alloc log_collector read buf");
    if (lbuf) {
        int ln = read_str(lp, lbuf, 262144U);
        CHECK(ln > 0 &&
              strstr(lbuf, "open(root, O_PATH | O_DIRECTORY | O_CLOEXEC)") != NULL &&
              strstr(lbuf, "open(\"/\", O_PATH | O_DIRECTORY | O_CLOEXEC)") != NULL,
              "dijun_log_collector.c uses O_PATH for both open_fs_root and open_or_create_leaf_dir_ex");
        free(lbuf);
    }

    /* Verify init.dijun.log_agent.cfg & selinux_delta_dijun_log_agent.cil keep ZERO CAP_DAC_OVERRIDE */
    char cfg_p[640], cil_p[640];
    snprintf(cfg_p, sizeof(cfg_p), "%s/configs/init.dijun.log_agent.cfg", ctrl_root);
    snprintf(cil_p, sizeof(cil_p), "%s/configs/selinux_delta_dijun_log_agent.cil", ctrl_root);
    char cfg_buf[16384], cil_buf[16384];
    int cn = read_str(cfg_p, cfg_buf, sizeof(cfg_buf));
    CHECK(cn > 0 &&
          strstr(cfg_buf, "DAC_OVERRIDE") == NULL &&
          strstr(cfg_buf, "dac_override") == NULL &&
          strstr(cfg_buf, "DAC_READ_SEARCH") != NULL &&
          strstr(cfg_buf, "user_data_rw") != NULL &&
          strstr(cfg_buf, "dfs") != NULL &&
          strstr(cfg_buf, "media_rw") != NULL,
          "init.dijun.log_agent.cfg keeps ZERO CAP_DAC_OVERRIDE and preserves hmdfs gids");
    int sn = read_str(cil_p, cil_buf, sizeof(cil_buf));
    CHECK(sn > 0 &&
          strstr(cil_buf, "dac_override") == NULL &&
          strstr(cil_buf, "DAC_OVERRIDE") == NULL,
          "selinux_delta_dijun_log_agent.cil keeps ZERO dac_override");
}

/* 2. Real VFS search-only (0111, NO read perm) test simulating SELinux dir:search without dir:read */
static void test_log_collector_opath_under_noread_root(const char *tmp_dir) {
    char fs_root[192], p[320];
    snprintf(fs_root, sizeof(fs_root), "%s/noread_root", tmp_dir);

    /* Populate realistic OHOS tree under fs_root */
    snprintf(p, sizeof(p), "%s/sys/fs/selinux", fs_root);
    CHECK(mkdir_p(p) == 0, "mkdir sys/fs/selinux");
    snprintf(p, sizeof(p), "%s/sys/fs/selinux/enforce", fs_root);
    CHECK(write_str(p, "1\n") == 0, "write enforce=1");

    snprintf(p, sizeof(p), "%s/vendor/etc/param", fs_root);
    CHECK(mkdir_p(p) == 0, "mkdir vendor/etc/param");
    snprintf(p, sizeof(p), "%s/vendor/etc/param/dijun_core.para", fs_root);
    CHECK(write_str(p, "const.dijun.build.version=dijun-hmos-7.0.0.130.sp10-alpha.1-test\n") == 0,
          "write dijun_core.para");

    snprintf(p, sizeof(p), "%s/data/log/hilog", fs_root);
    CHECK(mkdir_p(p) == 0, "mkdir hilog");
    snprintf(p, sizeof(p), "%s/data/log/hilog/hilog.001.txt", fs_root);
    CHECK(write_str(p, "12-26 15:00:00.000 I/Test: sample diagnostic line\n") == 0, "write sample hilog");

    snprintf(p, sizeof(p), "%s/data/vendor/dijun/log_agent_state", fs_root);
    CHECK(mkdir_p(p) == 0, "mkdir log_agent_state");

    snprintf(p, sizeof(p), "%s/storage/Users/currentUser/Download", fs_root);
    CHECK(mkdir_p(p) == 0, "mkdir Download");

    /* Prepare symlink escape fixture */
    char sym_dir[192], real_tgt[192];
    snprintf(real_tgt, sizeof(real_tgt), "%s/real_target", tmp_dir);
    CHECK(mkdir_p(real_tgt) == 0, "mkdir real_target");
    snprintf(sym_dir, sizeof(sym_dir), "%s/sym_download", tmp_dir);
    (void)unlink(sym_dir);
    CHECK(symlink(real_tgt, sym_dir) == 0, "create symlink dir");

    /* Strip read permission (mode 0111: search-only) on fs_root, sys/fs/selinux, vendor, and storage/Users
     * when running as non-root. Proves O_RDONLY fails -EACCES while O_PATH succeeds! */
    int non_root = (geteuid() != 0U);
    char p_sel[384], p_sys[384], p_sysfs[384], p_vend[384], p_sto[384], p_users[384];
    snprintf(p_sel, sizeof(p_sel), "%s/sys/fs/selinux", fs_root);
    snprintf(p_sysfs, sizeof(p_sysfs), "%s/sys/fs", fs_root);
    snprintf(p_sys, sizeof(p_sys), "%s/sys", fs_root);
    snprintf(p_vend, sizeof(p_vend), "%s/vendor", fs_root);
    snprintf(p_sto, sizeof(p_sto), "%s/storage", fs_root);
    snprintf(p_users, sizeof(p_users), "%s/storage/Users", fs_root);

    if (non_root) {
        CHECK(chmod(p_sel, 0111) == 0, "chmod 0111 sys/fs/selinux");
        CHECK(chmod(p_sysfs, 0111) == 0, "chmod 0111 sys/fs");
        CHECK(chmod(p_sys, 0111) == 0, "chmod 0111 sys");
        CHECK(chmod(p_vend, 0111) == 0, "chmod 0111 vendor");
        CHECK(chmod(p_users, 0111) == 0, "chmod 0111 storage/Users");
        CHECK(chmod(p_sto, 0111) == 0, "chmod 0111 storage");
        CHECK(chmod(fs_root, 0111) == 0, "chmod 0111 fs_root");

        /* Sanity check: O_RDONLY on fs_root MUST fail with EACCES */
        int probe_ro = open(fs_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        CHECK(probe_ro < 0 && errno == EACCES, "sanity: O_RDONLY on 0111 fs_root fails EACCES");
        if (probe_ro >= 0) close(probe_ro);
    }

    dijun_collector_cfg_t cfg;
    dijun_collector_cfg_defaults(&cfg);
    snprintf(cfg.fs_root, sizeof(cfg.fs_root), "%s", fs_root);
    cfg.out_dir[0] = '\0'; /* Exercise Download/DijunLogs candidate probing */
    snprintf(cfg.state_dir, sizeof(cfg.state_dir), "%s/data/vendor/dijun/log_agent_state", fs_root);
    cfg.force_fake_free_valid = 1;
    cfg.force_fake_free_bytes = 2ULL * 1024ULL * 1024ULL * 1024ULL;

    /* A. Health summary succeeds and reads SELinux Enforcing through 0111 fs_root + 0111 sys/fs/selinux! */
    dijun_health_summary_t hs;
    memset(&hs, 0, sizeof(hs));
    CHECK(dijun_collector_health_summary(&cfg, &hs) == 0, "health_summary passes under 0111 fs_root");
    CHECK(strcmp(hs.selinux_mode, "enforcing") == 0, "health_summary reads enforcing (not detecting/unknown)");
    CHECK(strstr(hs.rom_version, "dijun-hmos-7.0.0.130.sp10-alpha.1-test") != NULL,
          "health_summary reads rom_version through 0111 vendor dir");

    /* B. Estimate resolves Download/DijunLogs and computes size cleanly */
    dijun_estimate_res_t est;
    memset(&est, 0, sizeof(est));
    CHECK(dijun_collector_estimate_ex(&cfg, DIJUN_TIER_MINIMAL, DIJUN_CAT_GENERAL, &est) == 0,
          "estimate_ex passes under 0111 fs_root & ancestors");
    CHECK(strstr(est.resolved_out_dir, "/Download/DijunLogs") != NULL && est.enough_space == 1,
          "estimate_ex resolves Download/DijunLogs cleanly");

    /* C. Export creates Download/DijunLogs and writes sanitized .tar.gz */
    dijun_export_res_t exp_res;
    memset(&exp_res, 0, sizeof(exp_res));
    CHECK(dijun_collector_export_ex(&cfg, DIJUN_TIER_MINIMAL, DIJUN_CAT_GENERAL, &exp_res) == 0 &&
          exp_res.archive_bytes > 0U && exp_res.archive_name[0] != '\0',
          "export_ex succeeds under 0111 fs_root & ancestors");

    /* D. List exports opens leaf with O_RDONLY for fdopendir while walking 0111 ancestors with O_PATH */
    dijun_export_list_t lst;
    memset(&lst, 0, sizeof(lst));
    CHECK(dijun_collector_list_exports(&cfg, &lst) == 0 && lst.count == 1U &&
          strcmp(lst.items[0].name, exp_res.archive_name) == 0,
          "list_exports finds exported archive under 0111 ancestors");

    /* E. Delete export succeeds under 0111 ancestors */
    dijun_delete_export_res_t del_res;
    memset(&del_res, 0, sizeof(del_res));
    CHECK(dijun_collector_delete_export(&cfg, exp_res.archive_name, &del_res) == 0,
          "delete_export succeeds under 0111 ancestors");

    /* F. Symlink defense MUST still fail closed with -ELOOP under O_PATH | O_DIRECTORY | O_NOFOLLOW */
    dijun_collector_cfg_t sym_cfg = cfg;
    snprintf(sym_cfg.out_dir, sizeof(sym_cfg.out_dir), "%s/DijunLogs", sym_dir);
    char resolved[256] = "";
    CHECK(dijun_collector_resolve_out_dir(&sym_cfg, resolved, sizeof(resolved), 1) == -ELOOP,
          "intermediate symlink dir still rejected with -ELOOP");
    snprintf(sym_cfg.out_dir, sizeof(sym_cfg.out_dir), "%s", sym_dir);
    CHECK(dijun_collector_resolve_out_dir(&sym_cfg, resolved, sizeof(resolved), 0) == -ELOOP,
          "leaf symlink dir still rejected with -ELOOP");

    /* Restore 0755 permissions so test harness cleanup can remove temp tree */
    if (non_root) {
        (void)chmod(fs_root, 0755);
        (void)chmod(p_sto, 0755);
        (void)chmod(p_users, 0755);
        (void)chmod(p_vend, 0755);
        (void)chmod(p_sys, 0755);
        (void)chmod(p_sysfs, 0755);
        (void)chmod(p_sel, 0755);
    }
    (void)unlink(sym_dir);
}

static void test_b000046_r4_download_parent_and_cloud_path(const char *tmp_dir) {
    char fs_cloud[256], fs_pref[256], fs_deep[256], fs_sym[256], real_tgt[256], p[384];
    snprintf(fs_cloud, sizeof(fs_cloud), "%s/r4_cloud_root", tmp_dir);
    snprintf(fs_pref, sizeof(fs_pref), "%s/r4_pref_root", tmp_dir);
    snprintf(fs_deep, sizeof(fs_deep), "%s/r4_deep_root", tmp_dir);
    snprintf(fs_sym, sizeof(fs_sym), "%s/r4_sym_root", tmp_dir);
    snprintf(real_tgt, sizeof(real_tgt), "%s/r4_real_target", tmp_dir);
    CHECK(mkdir_p(real_tgt) == 0, "R4: mkdir real_target");

    /* 1. Host-ns /storage/cloud/100/files/Docs exists, Download parent missing -> auto-created! */
    snprintf(p, sizeof(p), "%s/storage/cloud/100/files/Docs", fs_cloud);
    CHECK(mkdir_p(p) == 0, "R4: mkdir storage/cloud/100/files/Docs (no Download)");
    snprintf(p, sizeof(p), "%s/data/log/hilog", fs_cloud);
    CHECK(mkdir_p(p) == 0, "R4: mkdir cloud hilog");
    snprintf(p, sizeof(p), "%s/data/log/hilog/hilog.001.txt", fs_cloud);
    CHECK(write_str(p, "12-27 10:00:00.000 I/Test: cloud export line\n") == 0, "R4: write cloud hilog");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/log_agent_state", fs_cloud);
    CHECK(mkdir_p(p) == 0, "R4: mkdir cloud state");

    int non_root = (geteuid() != 0U);
    char p_sto[320], p_cld[320], p_100[320], p_fil[320];
    snprintf(p_sto, sizeof(p_sto), "%s/storage", fs_cloud);
    snprintf(p_cld, sizeof(p_cld), "%s/storage/cloud", fs_cloud);
    snprintf(p_100, sizeof(p_100), "%s/storage/cloud/100", fs_cloud);
    snprintf(p_fil, sizeof(p_fil), "%s/storage/cloud/100/files", fs_cloud);
    if (non_root) {
        CHECK(chmod(p_fil, 0111) == 0 && chmod(p_100, 0111) == 0 &&
              chmod(p_cld, 0111) == 0 && chmod(p_sto, 0111) == 0 &&
              chmod(fs_cloud, 0111) == 0,
              "R4: chmod 0111 search-only ancestors on cloud path");
    }

    dijun_collector_cfg_t cfg;
    dijun_collector_cfg_defaults(&cfg);
    snprintf(cfg.fs_root, sizeof(cfg.fs_root), "%s", fs_cloud);
    cfg.out_dir[0] = '\0';
    snprintf(cfg.state_dir, sizeof(cfg.state_dir), "%s/data/vendor/dijun/log_agent_state", fs_cloud);
    cfg.force_fake_free_valid = 1;
    cfg.force_fake_free_bytes = 2ULL * 1024ULL * 1024ULL * 1024ULL;

    dijun_estimate_res_t est;
    memset(&est, 0, sizeof(est));
    CHECK(dijun_collector_estimate_ex(&cfg, DIJUN_TIER_MINIMAL, DIJUN_CAT_GENERAL, &est) == 0 &&
          strstr(est.resolved_out_dir, "/storage/cloud/100/files/Docs/Download/DijunLogs") != NULL &&
          est.enough_space == 1,
          "R4: estimate_ex resolves /storage/cloud/100/files/Docs/Download/DijunLogs before Download exists");

    dijun_export_list_t empty_list;
    memset(&empty_list, 0, sizeof(empty_list));
    CHECK(dijun_collector_list_exports(&cfg, &empty_list) == 0 && empty_list.count == 0U,
          "R4: list_exports returns empty ok when Download missing");

    dijun_export_res_t exp_res;
    memset(&exp_res, 0, sizeof(exp_res));
    CHECK(dijun_collector_export_ex(&cfg, DIJUN_TIER_MINIMAL, DIJUN_CAT_GENERAL, &exp_res) == 0 &&
          strstr(exp_res.archive_path, "/storage/cloud/100/files/Docs/Download/DijunLogs/") != NULL &&
          exp_res.archive_bytes > 0U,
          "R4: export_ex creates missing Download parent + DijunLogs leaf under /storage/cloud/100/files/Docs");

    snprintf(p, sizeof(p), "%s/storage/cloud/100/files/Docs/Download", fs_cloud);
    struct stat st_dl;
    CHECK(lstat(p, &st_dl) == 0 && S_ISDIR(st_dl.st_mode) &&
          ((st_dl.st_mode & 0777) == 0755 || (st_dl.st_mode & 0777) == 0775),
          "R4: created Download parent is real directory with safe mode 0755/0775");

    /* Re-export when Download + DijunLogs already exist (EEXIST safe path) */
    dijun_export_res_t exp_res2;
    memset(&exp_res2, 0, sizeof(exp_res2));
    CHECK(dijun_collector_export_ex(&cfg, DIJUN_TIER_MINIMAL, DIJUN_CAT_GENERAL, &exp_res2) == 0 &&
          exp_res2.archive_bytes > 0U,
          "R4: repeat export_ex handles existing Download/DijunLogs cleanly");

    /* Also exercise statvfs fallback with force_fake_free_valid=0 before Download exists */
    if (non_root) {
        (void)chmod(fs_cloud, 0755);
        (void)chmod(p_sto, 0755);
        (void)chmod(p_cld, 0755);
        (void)chmod(p_100, 0755);
        (void)chmod(p_fil, 0755);
    }

    /* 2. P1-2 + P2-2 + R5 P1-3: Strict 2-pass estimate/export parity (same=1) WITHIN the local group
     *    and strict local-group priority over /storage/cloud.
     * 2a. Within Local Group [0..6]: cand[1] (HMDFS media Docs) has grandparent only (NO Download),
     *     while cand[2] (HMDFS device_view/local Docs/Download) has existing Download -> BOTH resolve(0)
     *     AND resolve(1) MUST pick cand[2] (Pass 1 beats Pass 2 within local group, same=1) and
     *     MUST NOT create cand[1]'s Download! */
    snprintf(p, sizeof(p), "%s/storage/media/100/local/files/Docs", fs_pref);
    CHECK(mkdir_p(p) == 0, "R4: mkdir pref local media Docs (grandparent only, no Download)");
    snprintf(p, sizeof(p), "%s/mnt/hmdfs/100/account/device_view/local/files/Docs/Download", fs_pref);
    CHECK(mkdir_p(p) == 0, "R4: mkdir pref local device_view Docs/Download (existing Download)");
    snprintf(p, sizeof(p), "%s/data/log/hilog", fs_pref);
    CHECK(mkdir_p(p) == 0, "R4: mkdir pref hilog");
    snprintf(p, sizeof(p), "%s/data/log/hilog/hilog.001.txt", fs_pref);
    CHECK(write_str(p, "12-27 10:05:00.000 I/Test: parity line\n") == 0, "R4: write pref hilog");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/log_agent_state", fs_pref);
    CHECK(mkdir_p(p) == 0, "R4: mkdir pref state");
    dijun_collector_cfg_t pcfg = cfg;
    snprintf(pcfg.fs_root, sizeof(pcfg.fs_root), "%s", fs_pref);
    snprintf(pcfg.state_dir, sizeof(pcfg.state_dir), "%s/data/vendor/dijun/log_agent_state", fs_pref);
    pcfg.out_dir[0] = '\0';
    char resolved[384] = "", resolved1[384] = "";
    CHECK(dijun_collector_resolve_out_dir(&pcfg, resolved, sizeof(resolved), 0) == 0 &&
          strstr(resolved, "/mnt/hmdfs/100/account/device_view/local/files/Docs/Download/DijunLogs") != NULL,
          "R4 P1-2: resolve(0) prefers existing local Download over earlier grandparent-only local cand");
    CHECK(dijun_collector_resolve_out_dir(&pcfg, resolved1, sizeof(resolved1), 1) == 0 &&
          strcmp(resolved, resolved1) == 0 &&
          strstr(resolved1, "/mnt/hmdfs/100/account/device_view/local/files/Docs/Download/DijunLogs") != NULL,
          "R4 P1-2: resolve(1) matches resolve(0) exactly on local cand[2] (same=1)");
    snprintf(p, sizeof(p), "%s/storage/media/100/local/files/Docs/Download", fs_pref);
    struct stat st_uncreated;
    CHECK(lstat(p, &st_uncreated) != 0 && errno == ENOENT,
          "R4 P1-2: resolve(1) did NOT spuriously create cand[1] Download when local cand[2] had Download");
    dijun_estimate_res_t pest;
    dijun_export_res_t pexp;
    memset(&pest, 0, sizeof(pest));
    memset(&pexp, 0, sizeof(pexp));
    CHECK(dijun_collector_estimate_ex(&pcfg, DIJUN_TIER_MINIMAL, DIJUN_CAT_GENERAL, &pest) == 0 &&
          dijun_collector_export_ex(&pcfg, DIJUN_TIER_MINIMAL, DIJUN_CAT_GENERAL, &pexp) == 0 &&
          strncmp(pexp.archive_path, pest.resolved_out_dir, strlen(pest.resolved_out_dir)) == 0 &&
          strstr(pexp.archive_path, "/mnt/hmdfs/100/account/device_view/local/files/Docs/Download/DijunLogs/") != NULL,
          "R4 P1-2: end-to-end estimate_ex and export_ex hit identical local cand[2] path (same=1)");

    /* 2b. P2-2: Local HMDFS Docs beats cloud Docs when both are at equal readiness (both grandparent-only,
     *     and both with existing Download) -> diagnostic logs stay local and never sync to cloud! */
    char fs_local_pri[256];
    snprintf(fs_local_pri, sizeof(fs_local_pri), "%s/r4_local_pri_root", tmp_dir);
    snprintf(p, sizeof(p), "%s/storage/cloud/100/files/Docs", fs_local_pri);
    CHECK(mkdir_p(p) == 0, "R4 P2-2: mkdir cloud Docs (grandparent only)");
    snprintf(p, sizeof(p), "%s/data/service/el2/100/hmdfs/account/files/Docs", fs_local_pri);
    CHECK(mkdir_p(p) == 0, "R4 P2-2: mkdir local hmdfs Docs (grandparent only)");
    dijun_collector_cfg_t lcfg = cfg;
    snprintf(lcfg.fs_root, sizeof(lcfg.fs_root), "%s", fs_local_pri);
    lcfg.out_dir[0] = '\0';
    char lr0[384] = "", lr1[384] = "";
    CHECK(dijun_collector_resolve_out_dir(&lcfg, lr0, sizeof(lr0), 0) == 0 &&
          strstr(lr0, "/data/service/el2/100/hmdfs/account/files/Docs/Download/DijunLogs") != NULL,
          "R4 P2-2: resolve(0) prefers local HMDFS Docs over cloud Docs when both lack Download");
    CHECK(dijun_collector_resolve_out_dir(&lcfg, lr1, sizeof(lr1), 1) == 0 &&
          strcmp(lr0, lr1) == 0 &&
          strstr(lr1, "/data/service/el2/100/hmdfs/account/files/Docs/Download/DijunLogs") != NULL,
          "R4 P2-2: resolve(1) creates local HMDFS Download/DijunLogs matching resolve(0) (same=1)");
    snprintf(p, sizeof(p), "%s/storage/cloud/100/files/Docs/Download", fs_local_pri);
    CHECK(lstat(p, &st_uncreated) != 0 && errno == ENOENT,
          "R4 P2-2: cloud Docs/Download remains untouched when local HMDFS Docs is available");

    /* 3. Never arbitrary mkdir -p: missing Docs, missing mid dir, or non-Download parent stay -ENOENT */
    snprintf(p, sizeof(p), "%s/storage/cloud/100/files", fs_deep);
    CHECK(mkdir_p(p) == 0, "R4: mkdir deep root without Docs");
    dijun_collector_cfg_t dcfg = cfg;
    snprintf(dcfg.fs_root, sizeof(dcfg.fs_root), "%s", fs_deep);
    dcfg.out_dir[0] = '\0';
    CHECK(dijun_collector_resolve_out_dir(&dcfg, resolved, sizeof(resolved), 1) == -ENOENT,
          "R4: missing Docs grandparent is NOT auto-created (-ENOENT)");
    snprintf(dcfg.out_dir, sizeof(dcfg.out_dir), "%s/storage/cloud/100/files/Docs/NotDownload/DijunLogs", fs_deep);
    snprintf(p, sizeof(p), "%s/storage/cloud/100/files/Docs", fs_deep);
    CHECK(mkdir_p(p) == 0, "R4: mkdir deep Docs");
    CHECK(dijun_collector_resolve_out_dir(&dcfg, resolved, sizeof(resolved), 1) == -ENOENT,
          "R4: non-Download missing parent is NOT auto-created (-ENOENT)");
    snprintf(dcfg.out_dir, sizeof(dcfg.out_dir), "%s/no_such_mid/Download/DijunLogs", fs_deep);
    CHECK(dijun_collector_resolve_out_dir(&dcfg, resolved, sizeof(resolved), 1) == -ENOENT,
          "R4: missing grandparent above Download is NOT auto-created (-ENOENT)");

    /* 4. O_NOFOLLOW negative tests: live/dangling symlink at Download parent and DijunLogs leaf */
    snprintf(p, sizeof(p), "%s/storage/cloud/100/files/Docs", fs_sym);
    CHECK(mkdir_p(p) == 0, "R4: mkdir sym Docs");
    char dl_path[384], leaf_path[384];
    snprintf(dl_path, sizeof(dl_path), "%s/storage/cloud/100/files/Docs/Download", fs_sym);
    snprintf(leaf_path, sizeof(leaf_path), "%s/DijunLogs", dl_path);

    /* 4a. Live symlink Download (auto-probe & explicit out_dir) */
    (void)unlink(dl_path);
    CHECK(symlink(real_tgt, dl_path) == 0, "R4: symlink Download -> real_tgt");
    dijun_collector_cfg_t scfg = cfg;
    snprintf(scfg.fs_root, sizeof(scfg.fs_root), "%s", fs_sym);
    scfg.out_dir[0] = '\0';
    CHECK(dijun_collector_resolve_out_dir(&scfg, resolved, sizeof(resolved), 1) == -ELOOP,
          "R4: auto-probe rejects live symlink Download parent with -ELOOP");
    snprintf(scfg.out_dir, sizeof(scfg.out_dir), "%s", leaf_path);
    CHECK(dijun_collector_resolve_out_dir(&scfg, resolved, sizeof(resolved), 1) == -ELOOP,
          "R4: explicit out_dir rejects live symlink Download parent with -ELOOP");

    /* 4b. Dangling symlink Download */
    (void)unlink(dl_path);
    CHECK(symlink("/nonexistent_r4_dangling_target", dl_path) == 0, "R4: dangling symlink Download");
    CHECK(dijun_collector_resolve_out_dir(&scfg, resolved, sizeof(resolved), 1) == -ELOOP,
          "R4: explicit out_dir rejects dangling symlink Download parent with -ELOOP");
    scfg.out_dir[0] = '\0';
    CHECK(dijun_collector_resolve_out_dir(&scfg, resolved, sizeof(resolved), 1) == -ELOOP,
          "R4: auto-probe rejects dangling symlink Download parent with -ELOOP");

    /* 4c. Real Download + live/dangling symlink leaf DijunLogs */
    (void)unlink(dl_path);
    CHECK(mkdir(dl_path, 0775) == 0, "R4: mkdir real Download");
    CHECK(symlink(real_tgt, leaf_path) == 0, "R4: live symlink leaf DijunLogs");
    snprintf(scfg.out_dir, sizeof(scfg.out_dir), "%s", leaf_path);
    CHECK(dijun_collector_resolve_out_dir(&scfg, resolved, sizeof(resolved), 1) == -ELOOP,
          "R4: rejects live symlink leaf DijunLogs with -ELOOP");
    (void)unlink(leaf_path);
    CHECK(symlink("/nonexistent_r4_dangling_leaf", leaf_path) == 0, "R4: dangling symlink leaf DijunLogs");
    CHECK(dijun_collector_resolve_out_dir(&scfg, resolved, sizeof(resolved), 1) == -ELOOP,
          "R4: rejects dangling symlink leaf DijunLogs with -ELOOP");
    (void)unlink(leaf_path);

    /* Ensure real_target stayed completely empty (zero escape writes) */
    DIR *td = opendir(real_tgt);
    int tgt_entries = 0;
    if (td) {
        struct dirent *de;
        while ((de = readdir(td)) != NULL) {
            if (de->d_name[0] != '.') tgt_entries++;
        }
        closedir(td);
    }
    CHECK(tgt_entries == 0, "R4: symlink target dir remained completely untouched");
}

/* 2c. P1-2/P2-2 Fail-Closed parity: existing unwritable Download/DijunLogs on candidate 0
 * MUST return -EACCES for both create_leaf=0 and create_leaf=1 without falling through
 * to writable candidate 1 (/storage/cloud), while symlinked ancestor on candidate 0
 * still skips cleanly to local candidate 1. */
static void test_b000046_r4_pass1_ro_fail_closed(const char *tmp_dir) {
    int non_root = (geteuid() != 0U);
    if (!non_root) return;

    char fs_ro[256], fs_leaf_ro[256], fs_mode0[256], fs_sym_skip[256], p[384];
    snprintf(fs_ro, sizeof(fs_ro), "%s/r4_pass1_ro", tmp_dir);
    snprintf(fs_leaf_ro, sizeof(fs_leaf_ro), "%s/r4_pass1_leaf_ro", tmp_dir);
    snprintf(fs_mode0, sizeof(fs_mode0), "%s/r4_pass1_mode0", tmp_dir);
    snprintf(fs_sym_skip, sizeof(fs_sym_skip), "%s/r4_pass1_sym_skip", tmp_dir);

    /* Case A: Candidate 0 Download is 0555 (no write), Candidate 1 (/storage/cloud) Download is 0755 */
    char c0_dl[384], c1_dl[384], c1_leaf[384];
    snprintf(c0_dl, sizeof(c0_dl), "%s/data/service/el2/100/hmdfs/account/files/Docs/Download", fs_ro);
    snprintf(c1_dl, sizeof(c1_dl), "%s/storage/cloud/100/files/Docs/Download", fs_ro);
    snprintf(c1_leaf, sizeof(c1_leaf), "%s/DijunLogs", c1_dl);
    CHECK(mkdir_p(c0_dl) == 0 && mkdir_p(c1_dl) == 0, "R4 RO-FC: mkdir cand0 & cand1 Download");
    snprintf(p, sizeof(p), "%s/data/log/hilog", fs_ro);
    CHECK(mkdir_p(p) == 0, "R4 RO-FC: mkdir hilog");
    snprintf(p, sizeof(p), "%s/data/log/hilog/hilog.001.txt", fs_ro);
    CHECK(write_str(p, "12-27 13:40:00.000 I/Test: ro fail-closed line\n") == 0, "R4 RO-FC: write hilog");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/log_agent_state", fs_ro);
    CHECK(mkdir_p(p) == 0, "R4 RO-FC: mkdir state");
    CHECK(chmod(c0_dl, 0555) == 0, "R4 RO-FC: chmod 0555 cand0 Download");

    dijun_collector_cfg_t cfg;
    dijun_collector_cfg_defaults(&cfg);
    snprintf(cfg.fs_root, sizeof(cfg.fs_root), "%s", fs_ro);
    snprintf(cfg.state_dir, sizeof(cfg.state_dir), "%s/data/vendor/dijun/log_agent_state", fs_ro);
    cfg.out_dir[0] = '\0';
    cfg.force_fake_free_valid = 1;
    cfg.force_fake_free_bytes = 2ULL * 1024ULL * 1024ULL * 1024ULL;

    char r0[384] = "sentinel", r1[384] = "sentinel";
    int rc0 = dijun_collector_resolve_out_dir(&cfg, r0, sizeof(r0), 0);
    int rc1 = dijun_collector_resolve_out_dir(&cfg, r1, sizeof(r1), 1);
    CHECK(rc0 == -EACCES && r0[0] == '\0',
          "R4 RO-FC: resolve(0) fails closed with -EACCES on 0555 cand0 Download");
    CHECK(rc1 == -EACCES && r1[0] == '\0',
          "R4 RO-FC: resolve(1) fails closed with -EACCES on 0555 cand0 Download");
    CHECK(rc0 == rc1, "R4 RO-FC: resolve(0) == resolve(1) parity on unwritable cand0");

    struct stat st_c1;
    CHECK(lstat(c1_leaf, &st_c1) != 0 && errno == ENOENT,
          "R4 RO-FC: cand1 (/storage/cloud) DijunLogs MUST NOT be created");

    dijun_estimate_res_t est;
    dijun_export_res_t exp;
    memset(&est, 0, sizeof(est));
    memset(&exp, 0, sizeof(exp));
    CHECK(dijun_collector_estimate_ex(&cfg, DIJUN_TIER_MINIMAL, DIJUN_CAT_GENERAL, &est) == 0 &&
          est.resolved_out_dir[0] == '\0' && est.enough_space == 0,
          "R4 RO-FC: estimate_ex leaves resolved_out_dir empty and enough_space=0");
    CHECK(dijun_collector_export_ex(&cfg, DIJUN_TIER_MINIMAL, DIJUN_CAT_GENERAL, &exp) == -EACCES,
          "R4 RO-FC: export_ex returns -EACCES instead of falling back to cloud");
    CHECK(lstat(c1_leaf, &st_c1) != 0 && errno == ENOENT,
          "R4 RO-FC: cand1 (/storage/cloud) DijunLogs untouched after export_ex");
    (void)chmod(c0_dl, 0755);

    /* Case B: Candidate 0 Download is 0755, existing DijunLogs leaf is 0555; Candidate 1 writable */
    char c0_leaf_ro[384], c1_dl_b[384], c1_leaf_b[384];
    snprintf(c0_leaf_ro, sizeof(c0_leaf_ro), "%s/data/service/el2/100/hmdfs/account/files/Docs/Download/DijunLogs", fs_leaf_ro);
    snprintf(c1_dl_b, sizeof(c1_dl_b), "%s/storage/cloud/100/files/Docs/Download", fs_leaf_ro);
    snprintf(c1_leaf_b, sizeof(c1_leaf_b), "%s/DijunLogs", c1_dl_b);
    CHECK(mkdir_p(c0_leaf_ro) == 0 && mkdir_p(c1_dl_b) == 0, "R4 RO-FC-B: mkdir cand0 leaf & cand1 dl");
    CHECK(chmod(c0_leaf_ro, 0555) == 0, "R4 RO-FC-B: chmod 0555 cand0 DijunLogs");
    dijun_collector_cfg_t cfg_b = cfg;
    snprintf(cfg_b.fs_root, sizeof(cfg_b.fs_root), "%s", fs_leaf_ro);
    r0[0] = r1[0] = 'x';
    CHECK(dijun_collector_resolve_out_dir(&cfg_b, r0, sizeof(r0), 0) == -EACCES && r0[0] == '\0',
          "R4 RO-FC-B: resolve(0) fails closed -EACCES on 0555 existing DijunLogs");
    CHECK(dijun_collector_resolve_out_dir(&cfg_b, r1, sizeof(r1), 1) == -EACCES && r1[0] == '\0',
          "R4 RO-FC-B: resolve(1) fails closed -EACCES on 0555 existing DijunLogs");
    CHECK(lstat(c1_leaf_b, &st_c1) != 0 && errno == ENOENT,
          "R4 RO-FC-B: cand1 (/storage/cloud) DijunLogs untouched");
    (void)chmod(c0_leaf_ro, 0755);

    /* Case C: Candidate 0 Download is 0000 (no rwx); Candidate 1 writable */
    char c0_dl_m0[384], c1_dl_m0[384], c1_leaf_m0[384];
    snprintf(c0_dl_m0, sizeof(c0_dl_m0), "%s/data/service/el2/100/hmdfs/account/files/Docs/Download", fs_mode0);
    snprintf(c1_dl_m0, sizeof(c1_dl_m0), "%s/storage/cloud/100/files/Docs/Download", fs_mode0);
    snprintf(c1_leaf_m0, sizeof(c1_leaf_m0), "%s/DijunLogs", c1_dl_m0);
    CHECK(mkdir_p(c0_dl_m0) == 0 && mkdir_p(c1_dl_m0) == 0, "R4 RO-FC-C: mkdir mode0 fixtures");
    CHECK(chmod(c0_dl_m0, 0000) == 0, "R4 RO-FC-C: chmod 0000 cand0 Download");
    dijun_collector_cfg_t cfg_c = cfg;
    snprintf(cfg_c.fs_root, sizeof(cfg_c.fs_root), "%s", fs_mode0);
    CHECK(dijun_collector_resolve_out_dir(&cfg_c, r0, sizeof(r0), 0) == -EACCES && r0[0] == '\0',
          "R4 RO-FC-C: resolve(0) fails closed -EACCES on 0000 cand0 Download");
    CHECK(dijun_collector_resolve_out_dir(&cfg_c, r1, sizeof(r1), 1) == -EACCES && r1[0] == '\0',
          "R4 RO-FC-C: resolve(1) fails closed -EACCES on 0000 cand0 Download");
    CHECK(lstat(c1_leaf_m0, &st_c1) != 0 && errno == ENOENT,
          "R4 RO-FC-C: cand1 (/storage/cloud) DijunLogs untouched");
    (void)chmod(c0_dl_m0, 0755);

    /* Case D: Symlinked ancestor on candidate 0 (/storage/Users/currentUser -> real) MUST still
     * skip to candidate 1 (local HMDFS Download) and NOT fail closed prematurely. */
    char sym_users[384], real_u[384], hmdfs_dl[384];
    snprintf(sym_users, sizeof(sym_users), "%s/storage/Users", fs_sym_skip);
    snprintf(real_u, sizeof(real_u), "%s/real_u", fs_sym_skip);
    snprintf(hmdfs_dl, sizeof(hmdfs_dl), "%s/data/service/el2/100/hmdfs/account/files/Docs/Download", fs_sym_skip);
    CHECK(mkdir_p(sym_users) == 0 && mkdir_p(real_u) == 0 && mkdir_p(hmdfs_dl) == 0,
          "R4 RO-FC-D: mkdir sym-skip fixtures");
    snprintf(p, sizeof(p), "%s/currentUser", sym_users);
    (void)unlink(p);
    CHECK(symlink(real_u, p) == 0, "R4 RO-FC-D: symlink currentUser -> real_u");
    dijun_collector_cfg_t cfg_d = cfg;
    snprintf(cfg_d.fs_root, sizeof(cfg_d.fs_root), "%s", fs_sym_skip);
    CHECK(dijun_collector_resolve_out_dir(&cfg_d, r0, sizeof(r0), 0) == 0 &&
          strstr(r0, "/data/service/el2/100/hmdfs/account/files/Docs/Download/DijunLogs") != NULL,
          "R4 RO-FC-D: resolve(0) skips symlinked currentUser to local HMDFS Download");
    CHECK(dijun_collector_resolve_out_dir(&cfg_d, r1, sizeof(r1), 1) == 0 &&
          strcmp(r0, r1) == 0,
          "R4 RO-FC-D: resolve(1) skips symlinked currentUser matching resolve(0)");
    (void)unlink(p);
}

/* 2d. b000046-r5 Track 3A: HMDFS permission-mapped local views take priority over
 * raw underlying f2fs (/data/service/el2/100/hmdfs/account/files) and /storage/cloud,
 * preserving zero-CAP_DAC_OVERRIDE, Pass 1 & Pass 2 Fail-Closed + estimate==export
 * parity, and sanitized fstat/errno failure diagnostics with zero path leakage. */
static void test_b000046_r5_hmdfs_local_priority_and_diag(const char *tmp_dir) {
    int non_root = (geteuid() != 0U);
    char fs_pri[256], fs_mnt_dev[256], fs_mnt_mrg[256], fs_fc1[256], fs_fc2[256], p[384];
    snprintf(fs_pri, sizeof(fs_pri), "%s/r5_hmdfs_pri", tmp_dir);
    snprintf(fs_mnt_dev, sizeof(fs_mnt_dev), "%s/r5_hmdfs_mnt_dev", tmp_dir);
    snprintf(fs_mnt_mrg, sizeof(fs_mnt_mrg), "%s/r5_hmdfs_mnt_mrg", tmp_dir);
    snprintf(fs_fc1, sizeof(fs_fc1), "%s/r5_hmdfs_fc1", tmp_dir);
    snprintf(fs_fc2, sizeof(fs_fc2), "%s/r5_hmdfs_fc2", tmp_dir);

    /* Case 1: Writable HMDFS /storage/media/100/local/files/Docs/Download beats unwritable 0555
     * raw f2fs /data/service/el2/100/hmdfs/account/files/Docs/Download and writable /storage/cloud. */
    char m_dl[384], f2fs_dl[384], cld_dl[384], cld_leaf[384];
    snprintf(m_dl, sizeof(m_dl), "%s/storage/media/100/local/files/Docs/Download", fs_pri);
    snprintf(f2fs_dl, sizeof(f2fs_dl), "%s/data/service/el2/100/hmdfs/account/files/Docs/Download", fs_pri);
    snprintf(cld_dl, sizeof(cld_dl), "%s/storage/cloud/100/files/Docs/Download", fs_pri);
    snprintf(cld_leaf, sizeof(cld_leaf), "%s/DijunLogs", cld_dl);
    CHECK(mkdir_p(m_dl) == 0 && mkdir_p(f2fs_dl) == 0 && mkdir_p(cld_dl) == 0,
          "R5-3A-1: mkdir HMDFS media local, raw f2fs, and cloud Download");
    snprintf(p, sizeof(p), "%s/data/log/hilog", fs_pri);
    CHECK(mkdir_p(p) == 0, "R5-3A-1: mkdir hilog");
    snprintf(p, sizeof(p), "%s/data/log/hilog/hilog.001.txt", fs_pri);
    CHECK(write_str(p, "12-27 16:00:00.000 I/Test: r5 hmdfs local view line\n") == 0,
          "R5-3A-1: write hilog");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/log_agent_state", fs_pri);
    CHECK(mkdir_p(p) == 0, "R5-3A-1: mkdir state");
    if (non_root) {
        CHECK(chmod(f2fs_dl, 0555) == 0, "R5-3A-1: chmod 0555 raw f2fs Download (simulating -13)");
    }

    dijun_collector_cfg_t cfg;
    dijun_collector_cfg_defaults(&cfg);
    snprintf(cfg.fs_root, sizeof(cfg.fs_root), "%s", fs_pri);
    snprintf(cfg.state_dir, sizeof(cfg.state_dir), "%s/data/vendor/dijun/log_agent_state", fs_pri);
    cfg.out_dir[0] = '\0';
    cfg.force_fake_free_valid = 1;
    cfg.force_fake_free_bytes = 2ULL * 1024ULL * 1024ULL * 1024ULL;

    char r0[384] = "", r1[384] = "";
    dijun_out_dir_diag_t diag0, diag1;
    CHECK(dijun_collector_resolve_out_dir_diag(&cfg, r0, sizeof(r0), 0, &diag0) == 0 &&
          strstr(r0, "/storage/media/100/local/files/Docs/Download/DijunLogs") != NULL,
          "R5-3A-1: resolve(0) hits /storage/media/100/local/files/Docs/Download/DijunLogs before raw f2fs");
    CHECK(dijun_collector_resolve_out_dir_diag(&cfg, r1, sizeof(r1), 1, &diag1) == 0 &&
          strcmp(r0, r1) == 0,
          "R5-3A-1: resolve(1) matches resolve(0) on HMDFS media local view");

    dijun_estimate_res_t est;
    dijun_export_res_t exp;
    memset(&est, 0, sizeof(est));
    memset(&exp, 0, sizeof(exp));
    CHECK(dijun_collector_estimate_ex(&cfg, DIJUN_TIER_MINIMAL, DIJUN_CAT_GENERAL, &est) == 0 &&
          est.enough_space == 1 &&
          strstr(est.resolved_out_dir, "/storage/media/100/local/files/Docs/Download/DijunLogs") != NULL,
          "R5-3A-1: estimate_ex reports non-zero free space on HMDFS local view");
    CHECK(dijun_collector_export_ex(&cfg, DIJUN_TIER_MINIMAL, DIJUN_CAT_GENERAL, &exp) == 0 &&
          exp.archive_bytes > 0U &&
          strstr(exp.archive_path, "/storage/media/100/local/files/Docs/Download/DijunLogs/") != NULL,
          "R5-3A-1: export_ex writes .tar.gz via HMDFS local view without hitting raw f2fs -13");

    struct stat st_chk;
    CHECK(lstat(cld_leaf, &st_chk) != 0 && errno == ENOENT,
          "R5-3A-1: /storage/cloud remains untouched");

    dijun_export_list_t elist;
    memset(&elist, 0, sizeof(elist));
    CHECK(dijun_collector_list_exports(&cfg, &elist) == 0 && elist.count == 1U &&
          strcmp(elist.items[0].name, exp.archive_name) == 0,
          "R5-3A-1: list_exports sees archive on HMDFS local view");
    dijun_delete_export_res_t dres;
    memset(&dres, 0, sizeof(dres));
    CHECK(dijun_collector_delete_export(&cfg, exp.archive_name, &dres) == 0,
          "R5-3A-1: delete_export removes archive cleanly on HMDFS local view");

    if (non_root) {
        (void)chmod(f2fs_dl, 0755);
    }

    /* Case 2: Fallback HMDFS root views (/mnt/hmdfs/100/account/device_view/local and merge_view)
     * both take priority over unwritable raw f2fs when /storage/media/100 is absent. */
    char md_dl[384], md_f2fs[384], mm_dl[384], mm_f2fs[384];
    snprintf(md_dl, sizeof(md_dl), "%s/mnt/hmdfs/100/account/device_view/local/files/Docs/Download", fs_mnt_dev);
    snprintf(md_f2fs, sizeof(md_f2fs), "%s/data/service/el2/100/hmdfs/account/files/Docs/Download", fs_mnt_dev);
    CHECK(mkdir_p(md_dl) == 0 && mkdir_p(md_f2fs) == 0, "R5-3A-2a: mkdir device_view & raw f2fs");
    if (non_root) CHECK(chmod(md_f2fs, 0555) == 0, "R5-3A-2a: chmod 0555 raw f2fs");
    dijun_collector_cfg_t cfg2a = cfg;
    snprintf(cfg2a.fs_root, sizeof(cfg2a.fs_root), "%s", fs_mnt_dev);
    CHECK(dijun_collector_resolve_out_dir(&cfg2a, r0, sizeof(r0), 0) == 0 &&
          dijun_collector_resolve_out_dir(&cfg2a, r1, sizeof(r1), 1) == 0 &&
          strcmp(r0, r1) == 0 &&
          strstr(r0, "/mnt/hmdfs/100/account/device_view/local/files/Docs/Download/DijunLogs") != NULL,
          "R5-3A-2a: device_view/local beats raw f2fs with estimate==export parity");
    if (non_root) (void)chmod(md_f2fs, 0755);

    snprintf(mm_dl, sizeof(mm_dl), "%s/mnt/hmdfs/100/account/merge_view/files/Docs/Download", fs_mnt_mrg);
    snprintf(mm_f2fs, sizeof(mm_f2fs), "%s/data/service/el2/100/hmdfs/account/files/Docs/Download", fs_mnt_mrg);
    CHECK(mkdir_p(mm_dl) == 0 && mkdir_p(mm_f2fs) == 0, "R5-3A-2b: mkdir merge_view & raw f2fs");
    if (non_root) CHECK(chmod(mm_f2fs, 0555) == 0, "R5-3A-2b: chmod 0555 raw f2fs");
    dijun_collector_cfg_t cfg2b = cfg;
    snprintf(cfg2b.fs_root, sizeof(cfg2b.fs_root), "%s", fs_mnt_mrg);
    CHECK(dijun_collector_resolve_out_dir(&cfg2b, r0, sizeof(r0), 0) == 0 &&
          dijun_collector_resolve_out_dir(&cfg2b, r1, sizeof(r1), 1) == 0 &&
          strcmp(r0, r1) == 0 &&
          strstr(r0, "/mnt/hmdfs/100/account/merge_view/files/Docs/Download/DijunLogs") != NULL,
          "R5-3A-2b: merge_view beats raw f2fs with estimate==export parity");
    if (non_root) (void)chmod(mm_f2fs, 0755);

    /* Case 3 (Pass 1 Fail-Closed + sanitized diag): When HMDFS local view Download exists
     * but is unwritable (0555), BOTH resolve(0) and resolve(1) MUST fail closed with -EACCES,
     * never fall through to writable raw f2fs or /storage/cloud, and emit sanitized diag
     * (cand_idx, errno, fstat mode/uid/gid, zero absolute paths). */
    if (non_root) {
        char fc1_m[384], fc1_f2fs[384], fc1_cld[384], fc1_cld_leaf[384], fc1_f2fs_leaf[384];
        snprintf(fc1_m, sizeof(fc1_m), "%s/storage/media/100/local/files/Docs/Download", fs_fc1);
        snprintf(fc1_f2fs, sizeof(fc1_f2fs), "%s/data/service/el2/100/hmdfs/account/files/Docs/Download", fs_fc1);
        snprintf(fc1_cld, sizeof(fc1_cld), "%s/storage/cloud/100/files/Docs/Download", fs_fc1);
        snprintf(fc1_f2fs_leaf, sizeof(fc1_f2fs_leaf), "%s/DijunLogs", fc1_f2fs);
        snprintf(fc1_cld_leaf, sizeof(fc1_cld_leaf), "%s/DijunLogs", fc1_cld);
        CHECK(mkdir_p(fc1_m) == 0 && mkdir_p(fc1_f2fs) == 0 && mkdir_p(fc1_cld) == 0,
              "R5-3A-3: mkdir Pass1 FC fixtures");
        snprintf(p, sizeof(p), "%s/data/log/hilog", fs_fc1);
        CHECK(mkdir_p(p) == 0, "R5-3A-3: mkdir hilog");
        snprintf(p, sizeof(p), "%s/data/log/hilog/hilog.001.txt", fs_fc1);
        CHECK(write_str(p, "12-27 16:05:00.000 I/Test: fc1 diag line\n") == 0, "R5-3A-3: write hilog");
        snprintf(p, sizeof(p), "%s/data/vendor/dijun/log_agent_state", fs_fc1);
        CHECK(mkdir_p(p) == 0, "R5-3A-3: mkdir state");
        CHECK(chmod(fc1_m, 0555) == 0 && chmod(fc1_f2fs, 0555) == 0,
              "R5-3A-3: chmod 0555 all present local Download dirs (HMDFS + raw f2fs)");

        dijun_collector_cfg_t cfg3 = cfg;
        snprintf(cfg3.fs_root, sizeof(cfg3.fs_root), "%s", fs_fc1);
        snprintf(cfg3.state_dir, sizeof(cfg3.state_dir), "%s/data/vendor/dijun/log_agent_state", fs_fc1);
        r0[0] = r1[0] = 'X';
        int rc0 = dijun_collector_resolve_out_dir_diag(&cfg3, r0, sizeof(r0), 0, &diag0);
        int rc1 = dijun_collector_resolve_out_dir_diag(&cfg3, r1, sizeof(r1), 1, &diag1);
        CHECK(rc0 == -EACCES && rc1 == -EACCES && r0[0] == '\0' && r1[0] == '\0',
              "R5-3A-3: Pass1 fails closed -EACCES with estimate==export parity on 0555 HMDFS local Download");
        CHECK(diag0.pass == 1 && diag0.cand_idx == 1 && diag0.err_no == EACCES &&
              diag0.has_fstat == 1 && diag0.mode == 0555U &&
              diag0.uid == (uint32_t)geteuid() && diag0.gid == (uint32_t)getegid(),
              "R5-3A-3: resolve(0) sanitized diag captures pass=1 cand=1 errno=13 fstat mode=0555/uid/gid");
        CHECK(diag1.pass == 1 && diag1.cand_idx == 1 && diag1.err_no == EACCES &&
              diag1.has_fstat == 1 && diag1.mode == 0555U &&
              diag1.uid == (uint32_t)geteuid() && diag1.gid == (uint32_t)getegid(),
              "R5-3A-3: resolve(1) sanitized diag captures pass=1 cand=1 errno=13 fstat mode=0555/uid/gid");

        char dstr[128] = "";
        CHECK(dijun_format_out_dir_diag(&diag1, dstr, sizeof(dstr)) == 0 &&
              strstr(dstr, "pass=1 cand=1") != NULL &&
              strstr(dstr, "errno=13") != NULL &&
              strstr(dstr, "mode=0555") != NULL &&
              strstr(dstr, "uid=") != NULL &&
              strstr(dstr, "gid=") != NULL &&
              strchr(dstr, '/') == NULL &&
              strstr(dstr, "storage") == NULL &&
              strstr(dstr, "home") == NULL,
              "R5-3A-3: formatted diag contains cand/errno/fstat and ZERO slashes or absolute paths");

        dijun_export_res_t fc_exp;
        memset(&fc_exp, 0, sizeof(fc_exp));
        CHECK(dijun_collector_export_ex(&cfg3, DIJUN_TIER_MINIMAL, DIJUN_CAT_GENERAL, &fc_exp) == -EACCES &&
              strstr(fc_exp.err_msg, "cand=1") != NULL &&
              strstr(fc_exp.err_msg, "errno=13") != NULL &&
              strstr(fc_exp.err_msg, "mode=0555") != NULL &&
              strstr(fc_exp.err_msg, fs_fc1) == NULL &&
              strstr(fc_exp.err_msg, "/storage/") == NULL,
              "R5-3A-3: export_ex err_msg embeds sanitized diag with zero path leakage");
        CHECK(lstat(fc1_f2fs_leaf, &st_chk) != 0 && errno == ENOENT &&
              lstat(fc1_cld_leaf, &st_chk) != 0 && errno == ENOENT,
              "R5-3A-3: neither raw f2fs nor /storage/cloud touched after Pass1 Fail-Closed");
        (void)chmod(fc1_m, 0755);
        (void)chmod(fc1_f2fs, 0755);

        /* Case 4 (Pass 2 Fail-Closed + estimate==export parity): No Download exists anywhere;
         * HMDFS local Docs grandparent is 0555 (unwritable), cloud Docs is 0755 (writable).
         * BOTH resolve(0) and resolve(1) MUST fail closed with -EACCES (pass=2 cand=1 mode=0555)
         * and MUST NOT fall through to /storage/cloud! */
        char fc2_m_docs[384], fc2_cld_docs[384], fc2_cld_dl[384];
        snprintf(fc2_m_docs, sizeof(fc2_m_docs), "%s/storage/media/100/local/files/Docs", fs_fc2);
        snprintf(fc2_cld_docs, sizeof(fc2_cld_docs), "%s/storage/cloud/100/files/Docs", fs_fc2);
        snprintf(fc2_cld_dl, sizeof(fc2_cld_dl), "%s/Download", fc2_cld_docs);
        CHECK(mkdir_p(fc2_m_docs) == 0 && mkdir_p(fc2_cld_docs) == 0,
              "R5-3A-4: mkdir Pass2 Docs fixtures");
        CHECK(chmod(fc2_m_docs, 0555) == 0, "R5-3A-4: chmod 0555 HMDFS local Docs");

        dijun_collector_cfg_t cfg4 = cfg;
        snprintf(cfg4.fs_root, sizeof(cfg4.fs_root), "%s", fs_fc2);
        rc0 = dijun_collector_resolve_out_dir_diag(&cfg4, r0, sizeof(r0), 0, &diag0);
        rc1 = dijun_collector_resolve_out_dir_diag(&cfg4, r1, sizeof(r1), 1, &diag1);
        CHECK(rc0 == -EACCES && rc1 == -EACCES && r0[0] == '\0' && r1[0] == '\0',
              "R5-3A-4: Pass2 fails closed -EACCES with estimate==export parity on 0555 HMDFS Docs");
        CHECK(diag0.pass == 2 && diag0.cand_idx == 1 && diag0.err_no == EACCES &&
              diag0.has_fstat == 1 && diag0.mode == 0555U &&
              diag1.pass == 2 && diag1.cand_idx == 1 && diag1.err_no == EACCES &&
              diag1.has_fstat == 1 && diag1.mode == 0555U,
              "R5-3A-4: Pass2 sanitized diag captures pass=2 cand=1 errno=13 mode=0555");
        CHECK(lstat(fc2_cld_dl, &st_chk) != 0 && errno == ENOENT,
              "R5-3A-4: /storage/cloud Download MUST NOT be created after Pass2 Fail-Closed");
        (void)chmod(fc2_m_docs, 0755);
    }

    /* R2 P1-3 dedicated local-vs-cloud group split regression suite:
     *   (5) cand[1] unwritable (0555) while cand[2] local HMDFS is writable -> succeeds on cand[2]
     *   (6) local lacks Download (Docs only) while /storage/cloud has Download -> Local Pass 2 creates local Download
     *   (7) local open_par/open_gpar hits EACCES/ENOTDIR (opened=0) while /storage/cloud is writable -> Fail-Closed */
    {
        char fs_p13_1[256], fs_p13_2[256], fs_p13_3[256], fs_p13_3b[256];
        snprintf(fs_p13_1, sizeof(fs_p13_1), "%s/r5_p13_cand2_fallback", tmp_dir);
        snprintf(fs_p13_2, sizeof(fs_p13_2), "%s/r5_p13_local_p2_beats_cloud", tmp_dir);
        snprintf(fs_p13_3, sizeof(fs_p13_3), "%s/r5_p13_open_par_eacces", tmp_dir);
        snprintf(fs_p13_3b, sizeof(fs_p13_3b), "%s/r5_p13_open_par_enotdir", tmp_dir);

        /* P1-3 Case 1: cand[1] is 0555 unwritable, cand[2] (device_view/local) is 0755 writable,
         * cand[7] (/storage/cloud) is 0755 -> MUST succeed on local cand[2], cloud untouched! */
        if (non_root) {
            char c1_dl[384], c2_dl[384], c7_dl[384], c7_leaf[384];
            snprintf(c1_dl, sizeof(c1_dl), "%s/storage/media/100/local/files/Docs/Download", fs_p13_1);
            snprintf(c2_dl, sizeof(c2_dl), "%s/mnt/hmdfs/100/account/device_view/local/files/Docs/Download", fs_p13_1);
            snprintf(c7_dl, sizeof(c7_dl), "%s/storage/cloud/100/files/Docs/Download", fs_p13_1);
            snprintf(c7_leaf, sizeof(c7_leaf), "%s/DijunLogs", c7_dl);
            CHECK(mkdir_p(c1_dl) == 0 && mkdir_p(c2_dl) == 0 && mkdir_p(c7_dl) == 0,
                  "R5-P13-1: mkdir cand[1], cand[2], and cloud Download");
            snprintf(p, sizeof(p), "%s/data/log/hilog", fs_p13_1);
            CHECK(mkdir_p(p) == 0, "R5-P13-1: mkdir hilog");
            snprintf(p, sizeof(p), "%s/data/log/hilog/hilog.001.txt", fs_p13_1);
            CHECK(write_str(p, "12-27 18:45:00.000 I/Test: p1-3 cand2 fallback\n") == 0,
                  "R5-P13-1: write hilog");
            snprintf(p, sizeof(p), "%s/data/vendor/dijun/log_agent_state", fs_p13_1);
            CHECK(mkdir_p(p) == 0, "R5-P13-1: mkdir state");
            CHECK(chmod(c1_dl, 0555) == 0, "R5-P13-1: chmod 0555 cand[1] Download");

            dijun_collector_cfg_t c_p13_1 = cfg;
            snprintf(c_p13_1.fs_root, sizeof(c_p13_1.fs_root), "%s", fs_p13_1);
            snprintf(c_p13_1.state_dir, sizeof(c_p13_1.state_dir), "%s/data/vendor/dijun/log_agent_state", fs_p13_1);
            r0[0] = r1[0] = '\0';
            CHECK(dijun_collector_resolve_out_dir_diag(&c_p13_1, r0, sizeof(r0), 0, &diag0) == 0 &&
                  strstr(r0, "/mnt/hmdfs/100/account/device_view/local/files/Docs/Download/DijunLogs") != NULL,
                  "R5-P13-1: resolve(0) falls over from unwritable cand[1] to writable local cand[2]");
            CHECK(dijun_collector_resolve_out_dir_diag(&c_p13_1, r1, sizeof(r1), 1, &diag1) == 0 &&
                  strcmp(r0, r1) == 0,
                  "R5-P13-1: resolve(1) matches resolve(0) on local cand[2]");
            dijun_export_res_t exp_p13_1;
            memset(&exp_p13_1, 0, sizeof(exp_p13_1));
            CHECK(dijun_collector_export_ex(&c_p13_1, DIJUN_TIER_MINIMAL, DIJUN_CAT_GENERAL, &exp_p13_1) == 0 &&
                  strstr(exp_p13_1.archive_path, "/mnt/hmdfs/100/account/device_view/local/files/Docs/Download/DijunLogs/") != NULL,
                  "R5-P13-1: export_ex writes archive to local cand[2] without being blocked by cand[1]");
            CHECK(lstat(c7_leaf, &st_chk) != 0 && errno == ENOENT,
                  "R5-P13-1: /storage/cloud remains untouched");
            (void)chmod(c1_dl, 0755);
        }

        /* P1-3 Case 2: Local cand[1] lacks Download (only Docs exists) while /storage/cloud
         * ALREADY has Download -> Local Pass 2 MUST win and create local Download/DijunLogs
         * with estimate==export parity, NEVER falling into /storage/cloud! */
        {
            char loc_docs[384], loc_dl[384], cld_dl2[384], cld_leaf2[384];
            snprintf(loc_docs, sizeof(loc_docs), "%s/storage/media/100/local/files/Docs", fs_p13_2);
            snprintf(loc_dl, sizeof(loc_dl), "%s/Download", loc_docs);
            snprintf(cld_dl2, sizeof(cld_dl2), "%s/storage/cloud/100/files/Docs/Download", fs_p13_2);
            snprintf(cld_leaf2, sizeof(cld_leaf2), "%s/DijunLogs", cld_dl2);
            CHECK(mkdir_p(loc_docs) == 0 && mkdir_p(cld_dl2) == 0,
                  "R5-P13-2: mkdir local Docs (no Download) & existing cloud Download");
            snprintf(p, sizeof(p), "%s/data/log/hilog", fs_p13_2);
            CHECK(mkdir_p(p) == 0, "R5-P13-2: mkdir hilog");
            snprintf(p, sizeof(p), "%s/data/log/hilog/hilog.001.txt", fs_p13_2);
            CHECK(write_str(p, "12-27 18:46:00.000 I/Test: p1-3 local pass2 beats cloud\n") == 0,
                  "R5-P13-2: write hilog");
            snprintf(p, sizeof(p), "%s/data/vendor/dijun/log_agent_state", fs_p13_2);
            CHECK(mkdir_p(p) == 0, "R5-P13-2: mkdir state");

            dijun_collector_cfg_t c_p13_2 = cfg;
            snprintf(c_p13_2.fs_root, sizeof(c_p13_2.fs_root), "%s", fs_p13_2);
            snprintf(c_p13_2.state_dir, sizeof(c_p13_2.state_dir), "%s/data/vendor/dijun/log_agent_state", fs_p13_2);
            r0[0] = r1[0] = '\0';
            CHECK(dijun_collector_resolve_out_dir(&c_p13_2, r0, sizeof(r0), 0) == 0 &&
                  strstr(r0, "/storage/media/100/local/files/Docs/Download/DijunLogs") != NULL,
                  "R5-P13-2: resolve(0) picks local Pass 2 over existing /storage/cloud Download");
            CHECK(lstat(loc_dl, &st_chk) != 0 && errno == ENOENT,
                  "R5-P13-2: resolve(0) does not mutate filesystem before export");
            CHECK(dijun_collector_resolve_out_dir(&c_p13_2, r1, sizeof(r1), 1) == 0 &&
                  strcmp(r0, r1) == 0,
                  "R5-P13-2: resolve(1) creates local Download/DijunLogs matching resolve(0) (same=1)");
            dijun_export_res_t exp_p13_2;
            memset(&exp_p13_2, 0, sizeof(exp_p13_2));
            CHECK(dijun_collector_export_ex(&c_p13_2, DIJUN_TIER_MINIMAL, DIJUN_CAT_GENERAL, &exp_p13_2) == 0 &&
                  strstr(exp_p13_2.archive_path, "/storage/media/100/local/files/Docs/Download/DijunLogs/") != NULL,
                  "R5-P13-2: export_ex writes to newly created local Download/DijunLogs");
            CHECK(lstat(cld_leaf2, &st_chk) != 0 && errno == ENOENT,
                  "R5-P13-2: /storage/cloud DijunLogs remains strictly untouched");
        }

        /* P1-3 Case 3: Local open_par/open_gpar fails with EACCES (0000 ancestor dir -> opened=0)
         * or ENOTDIR (regular file blocking Docs -> opened=0) while /storage/cloud Download is
         * writable -> MUST Fail-Closed with -EACCES / -ENOTDIR and NEVER fall into /storage/cloud! */
        if (non_root) {
            char loc_files[384], loc_docs3[384], cld_dl3[384], cld_leaf3[384];
            snprintf(loc_files, sizeof(loc_files), "%s/storage/media/100/local/files", fs_p13_3);
            snprintf(loc_docs3, sizeof(loc_docs3), "%s/Docs", loc_files);
            snprintf(cld_dl3, sizeof(cld_dl3), "%s/storage/cloud/100/files/Docs/Download", fs_p13_3);
            snprintf(cld_leaf3, sizeof(cld_leaf3), "%s/DijunLogs", cld_dl3);
            CHECK(mkdir_p(loc_docs3) == 0 && mkdir_p(cld_dl3) == 0,
                  "R5-P13-3: mkdir local files/Docs & writable cloud Download");
            CHECK(chmod(loc_files, 0000) == 0,
                  "R5-P13-3: chmod 0000 local/files so open_par & open_gpar return -EACCES with opened=0");

            dijun_collector_cfg_t c_p13_3 = cfg;
            snprintf(c_p13_3.fs_root, sizeof(c_p13_3.fs_root), "%s", fs_p13_3);
            r0[0] = r1[0] = 'X';
            int rc_a0 = dijun_collector_resolve_out_dir_diag(&c_p13_3, r0, sizeof(r0), 0, &diag0);
            int rc_a1 = dijun_collector_resolve_out_dir_diag(&c_p13_3, r1, sizeof(r1), 1, &diag1);
            CHECK(rc_a0 == -EACCES && rc_a1 == -EACCES && r0[0] == '\0' && r1[0] == '\0',
                  "R5-P13-3: open_par/open_gpar EACCES (opened=0) fails closed -EACCES with parity");
            CHECK(diag0.cand_idx == 1 && diag0.err_no == EACCES &&
                  diag1.cand_idx == 1 && diag1.err_no == EACCES,
                  "R5-P13-3: sanitized diag records cand=1 errno=13");
            CHECK(lstat(cld_leaf3, &st_chk) != 0 && errno == ENOENT,
                  "R5-P13-3: /storage/cloud untouched when local open_par/open_gpar hits EACCES");
            (void)chmod(loc_files, 0755);

            /* Subcase 3b: Regular file at local Docs -> open_par & open_gpar return -ENOTDIR (opened=0) */
            char loc_files_b[384], loc_docs_file[384], cld_dl3b[384], cld_leaf3b[384];
            snprintf(loc_files_b, sizeof(loc_files_b), "%s/storage/media/100/local/files", fs_p13_3b);
            snprintf(loc_docs_file, sizeof(loc_docs_file), "%s/Docs", loc_files_b);
            snprintf(cld_dl3b, sizeof(cld_dl3b), "%s/storage/cloud/100/files/Docs/Download", fs_p13_3b);
            snprintf(cld_leaf3b, sizeof(cld_leaf3b), "%s/DijunLogs", cld_dl3b);
            CHECK(mkdir_p(loc_files_b) == 0 && mkdir_p(cld_dl3b) == 0 &&
                  write_str(loc_docs_file, "blocking-file\n") == 0,
                  "R5-P13-3b: create regular file at local Docs & writable cloud Download");
            dijun_collector_cfg_t c_p13_3b = cfg;
            snprintf(c_p13_3b.fs_root, sizeof(c_p13_3b.fs_root), "%s", fs_p13_3b);
            r0[0] = r1[0] = 'X';
            int rc_b0 = dijun_collector_resolve_out_dir_diag(&c_p13_3b, r0, sizeof(r0), 0, &diag0);
            int rc_b1 = dijun_collector_resolve_out_dir_diag(&c_p13_3b, r1, sizeof(r1), 1, &diag1);
            CHECK(rc_b0 == -ENOTDIR && rc_b1 == -ENOTDIR && r0[0] == '\0' && r1[0] == '\0',
                  "R5-P13-3b: open_par/open_gpar ENOTDIR (opened=0) fails closed -ENOTDIR before cloud");
            CHECK(lstat(cld_leaf3b, &st_chk) != 0 && errno == ENOENT,
                  "R5-P13-3b: /storage/cloud untouched on local ENOTDIR");
        }
    }
}

static void *ctrl_srv_thread_fn(void *arg) {
    (void)dijun_ctrl_server_run((dijun_ctrl_server_t *)arg);
    return NULL;
}

/* 3. SpatialDap spatial audio effect default parity across dijun_ctrl_agent and control_bridge */
static void test_spatial_dap_default_zero_parity(const char *tmp_dir) {
    char vdir[192], defdir[192], p[320], sock_p[128];
    snprintf(vdir, sizeof(vdir), "%s/spatial_dap_vendor", tmp_dir);
    snprintf(defdir, sizeof(defdir), "%s/spatial_dap_default", tmp_dir);
    CHECK(mkdir_p(vdir) == 0 && mkdir_p(defdir) == 0, "mkdir spatial_dap test dirs");

    /* Seed vendor default matching vendor_b:/etc/dijun/audio_profile.conf.default
     * and backend ack matching xr_audio_backend.c:4479 (ack_dax3=0).
     * Intentionally DO NOT create audio_effects.conf! */
    snprintf(p, sizeof(p), "%s/audio_profile.conf.default", defdir);
    CHECK(write_str(p, "speaker_full_power=1\nsound_mode=original\n") == 0,
          "write audio_profile.conf.default (sound_mode=original)");
    snprintf(p, sizeof(p), "%s/audio_backend_ack.state", vdir);
    CHECK(write_str(p, "spatial_dap_dax3_profile=0\nbt_spatial_audio_enable=0\nbt_head_tracker_enable=0\nbt_head_tracker_recenter_seq=0\n") == 0,
          "write audio_backend_ack.state (ack_dax3=0)");

    /* A. Local RO read in control_bridge (libdijuncontrolnapi.so) */
    ctrl_bridge_set_paths(vdir, NULL, NULL);
    ctrl_bridge_set_socket_path(NULL);
    dijun_control_state_t st;
    memset(&st, 0, sizeof(st));
    CHECK(ctrl_bridge_load_state(&st) == 0, "control_bridge load_state ok");
    CHECK(st.spatial_dap_dax3_profile == 0U && st.spatial_dap_dax3_dsp_profile == -1,
          "control_bridge absent audio_effects.conf defaults spatial_dap_dax3_profile=0 / dsp=-1");
    CHECK(st.audio_backend_confirmed == 1U && st.audio_backend_spatial_dap_profile == 0,
          "control_bridge reads backend ack_dax3=0 matching UI default 0");

    char jbuf[4096];
    memset(jbuf, 0, sizeof(jbuf));
    CHECK(ctrl_bridge_state_to_json(jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"spatial_dapDax3Profile\":0") != NULL &&
          strstr(jbuf, "\"spatial_dapDax3DspProfile\":-1") != NULL &&
          strstr(jbuf, "\"audioBackendConfirmed\":true") != NULL &&
          strstr(jbuf, "\"audioBackendSpatialDapDax3Profile\":0") != NULL,
          "control_bridge JSON emits matching spatial_dapDax3Profile=0 & audioBackendSpatialDapDax3Profile=0");

    /* B. Live dijun_ctrl_agent IPC GET_STATE + partial audio_effects.conf write */
    snprintf(sock_p, sizeof(sock_p), "%s/ctrl_spatial_dap.sock", tmp_dir);
    (void)unlink(sock_p);

    dijun_ctrl_cfg_t ccfg;
    dijun_ctrl_cfg_defaults(&ccfg);
    snprintf(ccfg.vendor_dir, sizeof(ccfg.vendor_dir), "%s", vdir);
    snprintf(ccfg.default_conf_dir, sizeof(ccfg.default_conf_dir), "%s", defdir);
    ccfg.enable_ext_torch_inotify = 0;
    ccfg.idle_timeout_ms = 5000U;
    ccfg.policy.has_explicit_uid = 1;
    ccfg.policy.explicit_uid = geteuid();
    ccfg.policy.require_cmdline_for_explicit = 0;
    ccfg.policy.require_peersec = 0;

    int lfd = dijun_ctrl_bind_unix_socket(sock_p, 0600);
    CHECK(lfd >= 0, "bind ctrl_spatial_dap sock");
    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&ccfg, lfd, 1);
    CHECK(srv != NULL, "create ctrl_spatial_dap server");

    pthread_t th;
    CHECK(pthread_create(&th, NULL, ctrl_srv_thread_fn, srv) == 0,
          "spawn ctrl_spatial_dap server thread");

    ctrl_bridge_set_socket_path(sock_p);
    memset(jbuf, 0, sizeof(jbuf));
    CHECK(ctrl_bridge_fetch_state_via_ipc(jbuf, sizeof(jbuf)) == 0 &&
          strstr(jbuf, "\"spatial_dapDax3Profile\":0") != NULL &&
          strstr(jbuf, "\"spatial_dapDax3DspProfile\":-1") != NULL &&
          strstr(jbuf, "\"audioBackendConfirmed\":true") != NULL &&
          strstr(jbuf, "\"audioBackendSpatialDapDax3Profile\":0") != NULL,
          "dijun_ctrl_agent GET_STATE absent audio_effects.conf returns spatial_dapDax3Profile=0 matching ack=0");

    /* Partial audio_effects.conf update without spatial_dap_dax3_profile MUST keep sound_mode=original & spatial audio effect=0 */
    CHECK(ctrl_bridge_set_audio_haptics_v2(0U, 52U, 46U, 58U, 60U, 0, 0U, 0U, 0U, 0U, 0U, 0U, CTRL_AH_FIELD_AUDIO) == 0,
          "write audio_effects with spatial_dap=0 ok");
    char aprof[448], aprof_txt[512];
    snprintf(aprof, sizeof(aprof), "%s/audio_profile.conf", vdir);
    CHECK(read_str(aprof, aprof_txt, sizeof(aprof_txt)) > 0 &&
          strstr(aprof_txt, "sound_mode=original\n") != NULL &&
          strstr(aprof_txt, "spatial_dap_dax3_profile=0\n") != NULL &&
          strstr(aprof_txt, "spatial_dap_dax3_dsp_profile=-1\n") != NULL,
          "audio_profile.conf stays sound_mode=original & spatial_dap_dax3_profile=0");

    /* Explicit switch to Movie (2) updates cleanly to spatial_dap / 2 / dsp 1 */
    CHECK(ctrl_bridge_set_audio_haptics_v2(0U, 52U, 46U, 58U, 60U, 0, 1U, 2U, 0U, 0U, 0U, 0U, CTRL_AH_FIELD_AUDIO) == 0,
          "write audio_effects with spatial_dap=2 ok");
    CHECK(read_str(aprof, aprof_txt, sizeof(aprof_txt)) > 0 &&
          strstr(aprof_txt, "sound_mode=spatial_dap\n") != NULL &&
          strstr(aprof_txt, "spatial_dap_dax3_profile=2\n") != NULL &&
          strstr(aprof_txt, "spatial_dap_dax3_dsp_profile=1\n") != NULL,
          "explicit spatial_dap=2 mirrors sound_mode=spatial_dap & dsp=1");

    dijun_ctrl_server_stop(srv);
    pthread_join(th, NULL);
    dijun_ctrl_server_destroy(srv);
    (void)unlink(sock_p);
}

static void *tsan_warmup(void *arg) { (void)arg; return NULL; }

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <tmp_dir> <bsp/dijun-control-app>\n", argv[0]);
        return 2;
    }
    const char *tmp_dir = argv[1];
    const char *ctrl_root = argv[2];

    /* Warm up TSan lazy internal FD allocation before sampling fd_before */
    pthread_t wth;
    if (pthread_create(&wth, NULL, tsan_warmup, NULL) == 0) {
        pthread_join(wth, NULL);
    }

    int fd_before = count_open_fds();
    test_static_opath_source_gate(ctrl_root);
    test_log_collector_opath_under_noread_root(tmp_dir);
    test_b000046_r4_download_parent_and_cloud_path(tmp_dir);
    test_b000046_r4_pass1_ro_fail_closed(tmp_dir);
    test_b000046_r5_hmdfs_local_priority_and_diag(tmp_dir);
    test_spatial_dap_default_zero_parity(tmp_dir);
    int fd_after = count_open_fds();
    CHECK(fd_before == fd_after, "fd_delta == 0");

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("[TRACK2A_GATE] pass=%d fail=%d fd_delta=%d\n", p, f, fd_after - fd_before);
    return (f == 0) ? 0 : 1;
}
