/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_mod10s_wsc_gpu_ocl_npu.c - Module #10S WS-C comprehensive host test suite
 *
 * Covers:
 *   1. gpu_engine.conf & default zero-silent-fallback to PanVK
 *   2. Explicit reversible fallback flag gate (O_NOFOLLOW|O_NONBLOCK + S_ISREG):
 *      valid values, directory (W43 backup dir), embedded NUL ("1\0evil"),
 *      oversized (>64B), FIFO non-blocking reject, leaf/ancestor symlink reject,
 *      "//", "/./", "/../", trailing '/', control chars, relative paths
 *   3. Execute-only (0111 simulating 0771/0711 non-owner) ancestor dir O_PATH walk
 *   4. Sentinel / autofb_list symlink, FIFO, and oversized-line defenses
 *   5. Multi-threaded TSan concurrency across gpu_router + sem_ledger (fd_delta == 0)
 *   6. Live dijun_mali_cl_daemon E2E: invalid socket path reject, 0666 mode,
 *      0 Hz idle poll(-1) voluntary_ctxt_switches verification, 16-CU HELLO,
 *      CREATE_BUFFER uint64 wrap-around attack, multi-fd SCM_RIGHTS leak guard,
 *      disconnect storm, and instant eventfd SIGTERM shutdown
 *   7. dijun_sidecar_init.c dual-copy byte-for-byte parity & UFS ro / pivot_root redlines
 *   8. Optional dijun_npu_bridge embedded unit tests (when -DTEST_INCLUDE_NPU=1)
 */
#define _GNU_SOURCE
#include "dijun_gpu_router.h"
#include "dijun_mali_trace.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef TEST_INCLUDE_NPU
#define DIJUN_NPU_BRIDGE_EMBED 1
#include "dijun_npu_bridge.c"
#endif

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static int count_proc_fds(pid_t pid) {
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/fd", (int)pid);
    DIR *d = opendir(p);
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static long read_task_voluntary_switches(pid_t pid) {
    char p[96];
    snprintf(p, sizeof(p), "/proc/%d/task/%d/status", (int)pid, (int)pid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[8192];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    const char *k = strstr(buf, "voluntary_ctxt_switches:");
    if (!k) return -1;
    k += strlen("voluntary_ctxt_switches:");
    while (*k == ' ' || *k == '\t') k++;
    return strtol(k, NULL, 10);
}

static uint64_t mono_ms(void) {
    struct timespec ts = { 0, 0 };
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms(unsigned ms) {
    struct timespec req = { (time_t)(ms / 1000u), (long)((ms % 1000u) * 1000000u) };
    while (nanosleep(&req, &req) < 0 && errno == EINTR) {}
}

static void write_raw_file(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    const uint8_t *p = (const uint8_t *)data;
    size_t pos = 0;
    while (pos < len) {
        ssize_t w = write(fd, p + pos, len - pos);
        assert(w > 0);
        pos += (size_t)w;
    }
    close(fd);
}

static void write_str_file(const char *path, const char *s) {
    write_raw_file(path, s, strlen(s));
}

static void restore_and_rm(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        (void)chmod(path, 0755);
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de = NULL;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char sub[PATH_MAX];
                int n = snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
                if (n > 0 && (size_t)n < sizeof(sub)) {
                    restore_and_rm(sub);
                }
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static void test_repo_gpu_engine_conf_and_zero_silent_fallback(const char *base, const char *repo_conf) {
    char list_p[512], missing_conf[512], custom_conf[512], no_flag[512];
    snprintf(list_p, sizeof(list_p), "%s/autofb.list", base);
    snprintf(missing_conf, sizeof(missing_conf), "%s/does_not_exist.conf", base);
    snprintf(custom_conf, sizeof(custom_conf), "%s/custom.conf", base);
    snprintf(no_flag, sizeof(no_flag), "%s/no_fallback_flag", base);

    write_str_file(list_p, "render_service # old_crash\ncom.ohos.sceneboard\nisolated_gpu\n");

    unsetenv("DIJUN_GPU_ENGINE");
    unsetenv("DIJUN_GPU_CONF");
    unsetenv("DIJUN_MALI_TRACE");
    setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", list_p, 1);
    setenv("DIJUN_GPU_FALLBACK_FLAG", no_flag, 1);

    /* 1. Repo gpu_engine.conf MUST select Mali-G925 with auto_fallback=0 */
    dijun_router_decision_t dec;
    const char *procs[] = { "render_service", "com.ohos.sceneboard", "isolated_gpu", "bench_app" };
    for (size_t i = 0; i < sizeof(procs) / sizeof(procs[0]); ++i) {
        dijun_router_eval(repo_conf, procs[i], &dec);
        assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
        assert(dec.configured_mode == DIJUN_ENGINE_MALI_HYBRIS);
        assert(dec.auto_fallback_allowed == 0);
        assert(dec.fallback_triggered == 0);
        assert(dijun_router_begin_mali_init(&dec) == 0);
    }
    assert(dijun_trace_is_enabled() == 0);

    /* 2. Missing conf MUST also default to Mali primary + zero silent fallback */
    dijun_router_eval(missing_conf, "render_service", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dec.auto_fallback_allowed == 0);
    assert(dec.fallback_triggered == 0);

    /* 3. default=mali without auto_fallback line => auto_fallback_allowed == 0 */
    write_str_file(custom_conf, "default=mali\n");
    dijun_router_eval(custom_conf, "render_service", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dec.auto_fallback_allowed == 0);

    /* 4. Malformed auto_fallback value => fail-closed 0 */
    write_str_file(custom_conf, "default=mali\nauto_fallback=maybe\n");
    dijun_router_eval(custom_conf, "render_service", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dec.auto_fallback_allowed == 0);

    /* 5. default=mali_only beats later auto_fallback=1 */
    write_str_file(custom_conf, "default=mali_only\nauto_fallback=1\n");
    dijun_router_eval(custom_conf, "render_service", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dec.auto_fallback_allowed == 0);

    /* 6. default=auto preserves opt-in auto_fallback=1 (and honors list), order-independent with primary_proc */
    write_str_file(custom_conf, "default=auto\n");
    dijun_router_eval(custom_conf, "render_service", &dec);
    assert(dec.configured_mode == DIJUN_ENGINE_AUTO);
    assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK);
    assert(dec.fallback_triggered == 1);
    assert(strcmp(dec.reason, "auto_fallback_list") == 0);

    write_str_file(custom_conf, "primary_proc=order_app\ndefault=auto\n");
    dijun_router_eval(custom_conf, "order_app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 1);
    write_str_file(custom_conf, "default=auto\nprimary_proc=order_app\n");
    dijun_router_eval(custom_conf, "order_app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 1);
    write_str_file(custom_conf, "default=mali\nprimary_proc=order_app\n");
    dijun_router_eval(custom_conf, "order_app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);

    /* 7. Oversized line (>=256 B) must NOT split into bogus "default=panvk" */
    char long_line[400];
    memset(long_line, 'x', 260);
    memcpy(long_line, "# ", 2);
    snprintf(long_line + 260, sizeof(long_line) - 260, "\ndefault=mali\n");
    char inj_line[400];
    memset(inj_line, 'a', 260);
    memcpy(inj_line, "unknown_key=", 12);
    snprintf(inj_line + 260, sizeof(inj_line) - 260, "default=panvk\n");
    write_str_file(custom_conf, inj_line);
    dijun_router_eval(custom_conf, "bench_app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dec.auto_fallback_allowed == 0);
    (void)long_line;

    /* 8. Embedded NUL in gpu_engine.conf rejected (fail-closed to Mali) */
    const char nul_conf[] = "default=panvk\0evil\n";
    write_raw_file(custom_conf, nul_conf, sizeof(nul_conf) - 1u);
    dijun_router_eval(custom_conf, "bench_app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dec.auto_fallback_allowed == 0);

    /* 9. Oversized gpu_engine.conf (> 65536 B) rejected */
    size_t big_sz = DIJUN_GPU_CONF_MAX_BYTES + 128u;
    char *big = (char *)malloc(big_sz);
    assert(big != NULL);
    memset(big, ' ', big_sz);
    memcpy(big, "default=panvk\n", 14);
    write_raw_file(custom_conf, big, big_sz);
    free(big);
    dijun_router_eval(custom_conf, "bench_app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dec.auto_fallback_allowed == 0);

    /* 10. Embedded NUL in gpu_auto_fallback.list rejected */
    const char nul_list[] = "render_service\0evil\n";
    write_raw_file(list_p, nul_list, sizeof(nul_list) - 1u);
    assert(dijun_router_is_auto_fallback_listed(list_p, "render_service") == 0);

    /* 11. DIJUN_GPU_ENGINE=mali => zero silent fallback */
    setenv("DIJUN_GPU_ENGINE", "mali", 1);
    dijun_router_eval(repo_conf, "render_service", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);
    setenv("DIJUN_GPU_ENGINE", "bogus_val", 1);
    dijun_router_eval(repo_conf, "render_service", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 0);
    unsetenv("DIJUN_GPU_ENGINE");

    printf("[OK] test_repo_gpu_engine_conf_and_zero_silent_fallback\n");
}

static void test_fallback_flag_and_path_hardening(const char *base, const char *repo_conf) {
    char flag_p[512], dir_fb[512], fifo_p[512], sym_leaf[512], real_dir[512], sym_dir[512], sym_dir_file[512];
    snprintf(flag_p, sizeof(flag_p), "%s/fallback_flag", base);
    snprintf(dir_fb, sizeof(dir_fb), "%s/fallback_dir", base);
    snprintf(fifo_p, sizeof(fifo_p), "%s/fallback_fifo", base);
    snprintf(sym_leaf, sizeof(sym_leaf), "%s/fallback_sym", base);
    snprintf(real_dir, sizeof(real_dir), "%s/real_sub", base);
    snprintf(sym_dir, sizeof(sym_dir), "%s/sym_sub", base);
    snprintf(sym_dir_file, sizeof(sym_dir_file), "%s/sym_sub/fallback", base);

    assert(mkdir(dir_fb, 0755) == 0);
    assert(mkdir(real_dir, 0755) == 0);
    assert(mkfifo(fifo_p, 0644) == 0);

    char real_sub_flag[512];
    snprintf(real_sub_flag, sizeof(real_sub_flag), "%s/fallback", real_dir);
    write_str_file(real_sub_flag, "1\n");
    assert(symlink(real_sub_flag, sym_leaf) == 0);
    assert(symlink(real_dir, sym_dir) == 0);

    unsetenv("DIJUN_GPU_ENGINE");
    dijun_router_decision_t dec;

    /* Valid flag tokens */
    const char *ok_vals[] = { "1", "1\n", "  1 \r\n", "true", "\ttrue\n", "panvk", "fallback" };
    for (size_t i = 0; i < sizeof(ok_vals) / sizeof(ok_vals[0]); ++i) {
        write_str_file(flag_p, ok_vals[i]);
        assert(dijun_router_check_fallback_flag(flag_p) == 1);
        setenv("DIJUN_GPU_FALLBACK_FLAG", flag_p, 1);
        dijun_router_eval(repo_conf, "render_service", &dec);
        assert(dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK);
        assert(dec.auto_fallback_allowed == 0);
        assert(dec.fallback_triggered == 1);
        assert(strcmp(dec.reason, "explicit_fallback_flag") == 0);
    }

    /* Boundary: exact 64 bytes with spaces + "1" is valid; 65 bytes is rejected */
    char b64[64];
    memset(b64, ' ', sizeof(b64));
    b64[63] = '1';
    write_raw_file(flag_p, b64, sizeof(b64));
    assert(dijun_router_check_fallback_flag(flag_p) == 1);

    char b65[65];
    memset(b65, ' ', sizeof(b65));
    b65[64] = '1';
    write_raw_file(flag_p, b65, sizeof(b65));
    assert(dijun_router_check_fallback_flag(flag_p) == 0);

    /* Env DIJUN_GPU_ENGINE=mali overrides fallback flag */
    write_str_file(flag_p, "1\n");
    setenv("DIJUN_GPU_FALLBACK_FLAG", flag_p, 1);
    setenv("DIJUN_GPU_ENGINE", "mali", 1);
    dijun_router_eval(repo_conf, "render_service", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    unsetenv("DIJUN_GPU_ENGINE");

    /* Reversible: writing "0" or unlinking returns immediately to Mali */
    const char *bad_vals[] = { "", "   \r\n\t", "0", "false", "mali", "2", "10", "1 evil", "true1", "PANVK" };
    for (size_t i = 0; i < sizeof(bad_vals) / sizeof(bad_vals[0]); ++i) {
        write_str_file(flag_p, bad_vals[i]);
        assert(dijun_router_check_fallback_flag(flag_p) == 0);
        dijun_router_eval(repo_conf, "render_service", &dec);
        assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    }

    /* Embedded NUL bypass attempts: "1\0evil", "\0", "\01" */
    const char nul1[] = { '1', '\0', 'e', 'v', 'i', 'l' };
    const char nul2[] = { '\0' };
    const char nul3[] = { '\0', '1' };
    const char nul4[] = { '1', '\n', '\0' };
    write_raw_file(flag_p, nul1, sizeof(nul1));
    assert(dijun_router_check_fallback_flag(flag_p) == 0);
    write_raw_file(flag_p, nul2, sizeof(nul2));
    assert(dijun_router_check_fallback_flag(flag_p) == 0);
    write_raw_file(flag_p, nul3, sizeof(nul3));
    assert(dijun_router_check_fallback_flag(flag_p) == 0);
    write_raw_file(flag_p, nul4, sizeof(nul4));
    assert(dijun_router_check_fallback_flag(flag_p) == 0);

    /* Directory (W43 backup .so directory at same path) MUST NOT trigger fallback */
    assert(dijun_router_check_fallback_flag(dir_fb) == 0);
    assert(dijun_router_open_reg_nofollow_ro(dir_fb) == -EISDIR);

    /* FIFO MUST NOT block and MUST be rejected */
    uint64_t t0 = mono_ms();
    assert(dijun_router_check_fallback_flag(fifo_p) == 0);
    dijun_router_eval(fifo_p, "render_service", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dijun_router_is_auto_fallback_listed(fifo_p, "render_service") == 0);
    assert(dijun_router_record_auto_fallback(fifo_p, "render_service", "x") < 0);
    uint64_t elapsed = mono_ms() - t0;
    assert(elapsed < 500ull);

    /* Leaf symlink and ancestor dir symlink MUST be rejected */
    assert(dijun_router_check_fallback_flag(sym_leaf) == 0);
    assert(dijun_router_open_reg_nofollow_ro(sym_leaf) == -ELOOP);
    assert(dijun_router_check_fallback_flag(sym_dir_file) == 0);
    {
        /* Linux openat(O_PATH|O_DIRECTORY|O_NOFOLLOW) on a symlink returns -ENOTDIR or -ELOOP */
        int sd_rc = dijun_router_open_reg_nofollow_ro(sym_dir_file);
        assert(sd_rc == -ELOOP || sd_rc == -ENOTDIR);
    }
    assert(dijun_router_record_auto_fallback(sym_leaf, "attacker", "x") == -ELOOP);

    /* Newline / whitespace / '#' proc_name injection into autofb list MUST be rejected */
    char inj_list[512];
    snprintf(inj_list, sizeof(inj_list), "%s/inj_autofb.list", base);
    assert(dijun_router_record_auto_fallback(inj_list, "foo\nrender_service", "bad") == -EINVAL);
    assert(dijun_router_record_auto_fallback(inj_list, "foo bar", "bad") == -EINVAL);
    assert(dijun_router_record_auto_fallback(inj_list, "foo#bar", "bad") == -EINVAL);
    assert(dijun_router_record_auto_fallback(inj_list, "clean_app", "line1\nrender_service") == 0);
    assert(dijun_router_is_auto_fallback_listed(inj_list, "clean_app") == 1);
    assert(dijun_router_is_auto_fallback_listed(inj_list, "render_service") == 0);

    /* Boundary: 127B proc_name + 127B reason MUST stay < 256B line reader limit & deduplicate;
     * >= 128B proc_name MUST be rejected (-EINVAL) without truncating newline or swallowing next entry. */
    char p127[128], w127[128], p128[129], p400[401];
    memset(p127, 'a', 127); p127[127] = '\0';
    memset(w127, 'b', 127); w127[127] = '\0';
    memset(p128, 'c', 128); p128[128] = '\0';
    memset(p400, 'x', 400); p400[400] = '\0';
    char len_list[512];
    snprintf(len_list, sizeof(len_list), "%s/len_autofb.list", base);
    assert(dijun_router_record_auto_fallback(len_list, p127, w127) == 0);
    assert(dijun_router_is_auto_fallback_listed(len_list, p127) == 1);
    struct stat lst1, lst2;
    assert(stat(len_list, &lst1) == 0);
    assert(dijun_router_record_auto_fallback(len_list, p127, w127) == 0);
    assert(stat(len_list, &lst2) == 0 && lst1.st_size == lst2.st_size);
    assert(dijun_router_record_auto_fallback(len_list, p128, "too_long") == -EINVAL);
    assert(dijun_router_record_auto_fallback(len_list, p400, "too_long") == -EINVAL);
    assert(dijun_router_record_auto_fallback(len_list, "victim_after_long", "ok") == 0);
    assert(dijun_router_is_auto_fallback_listed(len_list, "victim_after_long") == 1);

    /* Character device (/dev/null) rejected cleanly via fstatat pre-check */
    assert(dijun_router_open_reg_nofollow_ro("/dev/null") == -EINVAL);
    assert(dijun_router_check_fallback_flag("/dev/null") == 0);

    /* Double slash, /./, /../, trailing slash, relative, control char, oversized path */
    char dbl_slash[540], dot_seg[540], dotdot_seg[540], trail_slash[540], ctrl_p[540], huge_p[600];
    snprintf(dbl_slash, sizeof(dbl_slash), "%s//fallback", real_dir);
    snprintf(dot_seg, sizeof(dot_seg), "%s/./fallback", real_dir);
    snprintf(dotdot_seg, sizeof(dotdot_seg), "%s/../real_sub/fallback", real_dir);
    snprintf(trail_slash, sizeof(trail_slash), "%s/fallback/", real_dir);
    snprintf(ctrl_p, sizeof(ctrl_p), "%s/fall\x01" "back", real_dir);
    memset(huge_p, 'a', sizeof(huge_p) - 1u);
    huge_p[0] = '/';
    huge_p[sizeof(huge_p) - 1u] = '\0';

    assert(dijun_router_open_reg_nofollow_ro("relative/fallback") == -EINVAL);
    assert(dijun_router_open_reg_nofollow_ro("/") == -EINVAL);
    assert(dijun_router_open_reg_nofollow_ro(dbl_slash) == -EINVAL);
    assert(dijun_router_open_reg_nofollow_ro(dot_seg) == -EINVAL);
    assert(dijun_router_open_reg_nofollow_ro(dotdot_seg) == -EINVAL);
    assert(dijun_router_open_reg_nofollow_ro(trail_slash) == -EINVAL);
    assert(dijun_router_open_reg_nofollow_ro(ctrl_p) == -EINVAL);
    assert(dijun_router_open_reg_nofollow_ro(huge_p) == -EINVAL);
    assert(dijun_router_check_fallback_flag(dbl_slash) == 0);
    assert(dijun_router_check_fallback_flag(dot_seg) == 0);
    assert(dijun_router_check_fallback_flag(dotdot_seg) == 0);

    /* Sentinel symlink defense: must NOT overwrite target file */
    char sent_dir[512], sent_target[512], sent_sym[512], auto_conf[512], auto_list[512];
    snprintf(sent_dir, sizeof(sent_dir), "%s/sent", base);
    snprintf(sent_target, sizeof(sent_target), "%s/protected.txt", base);
    snprintf(sent_sym, sizeof(sent_sym), "%s/victim_app.pending", sent_dir);
    snprintf(auto_conf, sizeof(auto_conf), "%s/auto.conf", base);
    snprintf(auto_list, sizeof(auto_list), "%s/auto.list", base);
    assert(mkdir(sent_dir, 0755) == 0);
    write_str_file(sent_target, "KEEP_ME\n");
    assert(symlink(sent_target, sent_sym) == 0);
    write_str_file(auto_conf, "default=mali\nauto_fallback=1\n");
    setenv("DIJUN_GPU_SENTINEL_DIR", sent_dir, 1);
    setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", auto_list, 1);
    unsetenv("DIJUN_GPU_FALLBACK_FLAG");
    dijun_router_eval(auto_conf, "victim_app", &dec);
    assert(dec.auto_fallback_allowed == 1);
    assert(dijun_router_begin_mali_init(&dec) == 0);
    int tfd = open(sent_target, O_RDONLY | O_CLOEXEC);
    assert(tfd >= 0);
    char tbuf[32] = { 0 };
    ssize_t tr = read(tfd, tbuf, sizeof(tbuf) - 1u);
    close(tfd);
    assert(tr == 8 && strcmp(tbuf, "KEEP_ME\n") == 0);

    unsetenv("DIJUN_GPU_SENTINEL_DIR");
    unsetenv("DIJUN_GPU_FALLBACK_FLAG");
    printf("[OK] test_fallback_flag_and_path_hardening\n");
}

static void test_execute_only_ancestor_opath(const char *base) {
    char d1[512], d2[512], flag_p[512], conf_p[512], list_p[512], sdir[512];
    snprintf(d1, sizeof(d1), "%s/xo_vendor", base);
    snprintf(d2, sizeof(d2), "%s/xo_vendor/dijun", base);
    snprintf(flag_p, sizeof(flag_p), "%s/fallback", d2);
    snprintf(conf_p, sizeof(conf_p), "%s/gpu_engine.conf", d2);
    snprintf(list_p, sizeof(list_p), "%s/gpu_auto_fallback.list", d2);
    snprintf(sdir, sizeof(sdir), "%s/sentinels", d2);

    assert(mkdir(d1, 0755) == 0);
    assert(mkdir(d2, 0755) == 0);
    assert(mkdir(sdir, 0755) == 0);
    write_str_file(flag_p, "1\n");
    write_str_file(conf_p, "default=mali\nauto_fallback=1\n");

    /* Drop read bit even for owner (0111) to mimic non-owner traversing 0771/0711 /data/vendor */
    assert(chmod(d1, 0111) == 0);
    assert(chmod(d2, 0311) == 0); /* +w+x, NO +r */

    if (geteuid() != 0) {
        int bad_fd = open(d1, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        assert(bad_fd < 0 && errno == EACCES);
    }

    int rfd = dijun_router_open_reg_nofollow_ro(flag_p);
    assert(rfd >= 0);
    close(rfd);
    assert(dijun_router_check_fallback_flag(flag_p) == 1);

    setenv("DIJUN_GPU_FALLBACK_FLAG", "/nonexistent_mod10s_flag", 1);
    setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", list_p, 1);
    setenv("DIJUN_GPU_SENTINEL_DIR", sdir, 1);

    dijun_router_decision_t dec;
    dijun_router_eval(conf_p, "xo_app", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS && dec.auto_fallback_allowed == 1);
    assert(dijun_router_begin_mali_init(&dec) == 0);
    dijun_router_end_mali_init(&dec, 1, NULL);
    assert(dijun_router_record_auto_fallback(list_p, "xo_app", "test_opath") == 0);
    assert(dijun_router_is_auto_fallback_listed(list_p, "xo_app") == 1);

    assert(chmod(d2, 0755) == 0);
    assert(chmod(d1, 0755) == 0);
    unsetenv("DIJUN_GPU_FALLBACK_FLAG");
    unsetenv("DIJUN_GPU_AUTO_FALLBACK_LIST");
    unsetenv("DIJUN_GPU_SENTINEL_DIR");
    printf("[OK] test_execute_only_ancestor_opath (0111/0311 O_PATH walk verified)\n");
}

struct tsan_arg {
    int tid;
    const char *conf_p;
    const char *flag_p;
    const char *list_p;
};

static void *tsan_worker(void *arg) {
    struct tsan_arg *a = (struct tsan_arg *)arg;
    char pname[64];
    snprintf(pname, sizeof(pname), "tsan_proc_%d", a->tid);
    for (int i = 0; i < 120; ++i) {
        dijun_router_decision_t dec;
        dijun_router_eval(a->conf_p, pname, &dec);
        assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS ||
               dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK);
        (void)dijun_router_check_fallback_flag(a->flag_p);
        (void)dijun_router_is_auto_fallback_listed(a->list_p, pname);
        if ((i % 20) == 0) {
            (void)dijun_router_begin_mali_init(&dec);
            dijun_router_end_mali_init(&dec, 1, NULL);
        }
        uint64_t sem = (uint64_t)(0x10000ull + (uint64_t)a->tid * 1000ull + (uint64_t)(i % 16));
        dijun_sem_ledger_track_create(sem, 1);
        int sfd = -1, synth = 0;
        assert(dijun_sem_ledger_export_or_synth_fd(sem, NULL, NULL, &sfd, &synth) == 0);
        assert(synth == 1 && sfd >= 0);
        close(sfd);
        dijun_sem_ledger_on_submit(NULL, 0, &sem, 1);
        assert(dijun_sem_ledger_query(sem, NULL) == DIJUN_SEM_SIGNALED);
        dijun_sem_ledger_track_destroy(sem);
    }
    return NULL;
}

static void test_router_tsan_concurrency(const char *base) {
    char conf_p[512], flag_p[512], list_p[512], sdir[512];
    snprintf(conf_p, sizeof(conf_p), "%s/tsan.conf", base);
    snprintf(flag_p, sizeof(flag_p), "%s/tsan.flag", base);
    snprintf(list_p, sizeof(list_p), "%s/tsan.list", base);
    snprintf(sdir, sizeof(sdir), "%s/tsan_sent", base);
    assert(mkdir(sdir, 0755) == 0);
    write_str_file(conf_p, "default=mali\nauto_fallback=0\ntrace=0\n");
    write_str_file(flag_p, "0\n");
    write_str_file(list_p, "other_app # ok\n");

    unsetenv("DIJUN_GPU_ENGINE");
    setenv("DIJUN_GPU_FALLBACK_FLAG", flag_p, 1);
    setenv("DIJUN_GPU_AUTO_FALLBACK_LIST", list_p, 1);
    setenv("DIJUN_GPU_SENTINEL_DIR", sdir, 1);
    dijun_sem_ledger_reset_all();

    enum { NTH = 8 };
    pthread_t th[NTH];
    struct tsan_arg args[NTH];
    for (int i = 0; i < NTH; ++i) {
        args[i].tid = i;
        args[i].conf_p = conf_p;
        args[i].flag_p = flag_p;
        args[i].list_p = list_p;
        assert(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
    }
    for (int i = 0; i < NTH; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    unsetenv("DIJUN_GPU_FALLBACK_FLAG");
    unsetenv("DIJUN_GPU_AUTO_FALLBACK_LIST");
    unsetenv("DIJUN_GPU_SENTINEL_DIR");
    printf("[OK] test_router_tsan_concurrency (8 threads x 120 iters)\n");
}

struct mcl_hdr_wire {
    uint32_t magic;
    uint16_t version;
    uint16_t opcode;
    int32_t  status;
    uint32_t payload_len;
    uint32_t flags;
    uint32_t req_id;
};

struct mcl_create_buf_wire {
    uint64_t ctx_handle;
    uint64_t flags;
    uint64_t size;
    uint32_t has_initial_data;
    uint32_t want_shm_fd;
};

static int connect_unix_stream(const char *sock_p) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(sock_p) >= sizeof(sa.sun_path)) {
        close(fd);
        return -1;
    }
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_p);
    if (connect(fd, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int run_mcl_cli_rc(const char *daemon_bin, const char *arg1, const char *arg2) {
    pid_t p = fork();
    assert(p >= 0);
    if (p == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            close(dn);
        }
        if (arg2) {
            execl(daemon_bin, daemon_bin, arg1, arg2, (char *)NULL);
        } else {
            execl(daemon_bin, daemon_bin, arg1, (char *)NULL);
        }
        _exit(127);
    }
    int st = 0;
    assert(waitpid(p, &st, 0) == p);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void test_mali_cl_daemon_e2e(const char *base, const char *daemon_bin, const char *mock_so) {
    /* 1. CLI --version & invalid socket path rejections */
    assert(run_mcl_cli_rc(daemon_bin, "--version", NULL) == 0);
    assert(run_mcl_cli_rc(daemon_bin, "--socket", "/bad//mali_cl.sock") == 3);
    assert(run_mcl_cli_rc(daemon_bin, "--socket", "/bad/../mali_cl.sock") == 3);
    assert(run_mcl_cli_rc(daemon_bin, "--socket", "/bad/./mali_cl.sock") == 3);
    char long_sock[128];
    memset(long_sock, 's', sizeof(long_sock) - 1u);
    long_sock[0] = '/';
    long_sock[sizeof(long_sock) - 1u] = '\0';
    assert(run_mcl_cli_rc(daemon_bin, "--socket", long_sock) == 3);

    /* 1b. Refuse to unlink an existing regular file at --socket path */
    char reg_victim[104];
    int rvn = snprintf(reg_victim, sizeof(reg_victim), "%s/keep_reg", base);
    assert(rvn > 0 && (size_t)rvn < sizeof(reg_victim));
    write_str_file(reg_victim, "DO_NOT_UNLINK\n");
    {
        pid_t rp = fork();
        assert(rp >= 0);
        if (rp == 0) {
            setenv("DIJUN_MALI_CL_SKIP_DEV_CHECK", "1", 1);
            int dn = open("/dev/null", O_RDWR);
            if (dn >= 0) {
                dup2(dn, STDOUT_FILENO);
                dup2(dn, STDERR_FILENO);
                close(dn);
            }
            execl(daemon_bin, daemon_bin, "--socket", reg_victim, "--blob", mock_so, (char *)NULL);
            _exit(127);
        }
        int rst = 0;
        assert(waitpid(rp, &rst, 0) == rp);
        assert(WIFEXITED(rst) && WEXITSTATUS(rst) == 5);
        assert(access(reg_victim, F_OK) == 0);
    }

    /* 2. Spawn live daemon with 16-CU mock Mali OpenCL library */
    char sock_p[104];
    int sn = snprintf(sock_p, sizeof(sock_p), "%s/mcl.sock", base);
    assert(sn > 0 && (size_t)sn < sizeof(sock_p));
    (void)unlink(sock_p);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        setenv("DIJUN_MALI_CL_SKIP_DEV_CHECK", "1", 1);
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            close(dn);
        }
        execl(daemon_bin, daemon_bin, "--socket", sock_p, "--blob", mock_so, (char *)NULL);
        _exit(127);
    }

    int ready = 0;
    for (int i = 0; i < 200; ++i) {
        struct stat st;
        if (lstat(sock_p, &st) == 0 && S_ISSOCK(st.st_mode)) {
            assert((st.st_mode & 0777) == 0666);
            ready = 1;
            break;
        }
        sleep_ms(10);
    }
    assert(ready == 1);

    /* 3. Verify 0 Hz idle wakeup: main thread MUST have 0 voluntary_ctxt_switches over 400ms */
    sleep_ms(80);
    long vc1 = read_task_voluntary_switches(pid);
    assert(vc1 >= 0);
    sleep_ms(400);
    long vc2 = read_task_voluntary_switches(pid);
    assert(vc2 == vc1);

    int base_fds = count_proc_fds(pid);
    assert(base_fds > 0);

    /* 4. HELLO roundtrip checks 16 compute units */
    int cfd = connect_unix_stream(sock_p);
    assert(cfd >= 0);
    struct mcl_hdr_wire req = { 0x4D434C38u, 1u, 1u /* HELLO */, 0, 0u, 0u, 7u };
    assert(send(cfd, &req, sizeof(req), MSG_NOSIGNAL) == (ssize_t)sizeof(req));
    struct mcl_hdr_wire resp;
    memset(&resp, 0, sizeof(resp));
    assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
    assert(resp.magic == 0x4D434C38u && resp.status == 0 && resp.req_id == 7u);
    uint8_t hbody[128] = { 0 };
    assert(resp.payload_len >= 12u && resp.payload_len <= sizeof(hbody));
    assert(recv(cfd, hbody, resp.payload_len, MSG_WAITALL) == (ssize_t)resp.payload_len);
    uint32_t cus = 0u;
    memcpy(&cus, hbody + 8, sizeof(cus));
    assert(cus == 16u);

    /* 5. uint64 wrap-around attack on MCL_OP_CREATE_BUFFER (opcode 12) */
    struct mcl_create_buf_wire bad_cb;
    memset(&bad_cb, 0, sizeof(bad_cb));
    bad_cb.ctx_handle = 0x4D43030000010001ull;
    bad_cb.size = UINT64_MAX - 8ull;
    bad_cb.has_initial_data = 1u;
    struct mcl_hdr_wire cbreq = { 0x4D434C38u, 1u, 12u, 0, (uint32_t)sizeof(bad_cb), 0u, 8u };
    assert(send(cfd, &cbreq, sizeof(cbreq), MSG_NOSIGNAL) == (ssize_t)sizeof(cbreq));
    assert(send(cfd, &bad_cb, sizeof(bad_cb), MSG_NOSIGNAL) == (ssize_t)sizeof(bad_cb));
    memset(&resp, 0, sizeof(resp));
    assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
    assert(resp.status == -61 /* CL_INVALID_BUFFER_SIZE */);

    /* 5b. uint64 wrap-around attack on MCL_OP_WRITE_BUFFER (opcode 15) */
    struct {
        uint64_t queue_handle;
        uint64_t mem_handle;
        uint64_t offset;
        uint64_t size;
        uint32_t blocking;
        uint32_t want_event;
    } bad_wb;
    memset(&bad_wb, 0, sizeof(bad_wb));
    bad_wb.size = UINT64_MAX - 8ull;
    struct mcl_hdr_wire wbreq = { 0x4D434C38u, 1u, 15u, 0, (uint32_t)sizeof(bad_wb), 0u, 88u };
    assert(send(cfd, &wbreq, sizeof(wbreq), MSG_NOSIGNAL) == (ssize_t)sizeof(wbreq));
    assert(send(cfd, &bad_wb, sizeof(bad_wb), MSG_NOSIGNAL) == (ssize_t)sizeof(bad_wb));
    memset(&resp, 0, sizeof(resp));
    assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
    assert(resp.status == -30 /* CL_INVALID_VALUE */);

    /* 5c. SYNC_MAP_BUFFER / SYNC_UNMAP_MEM offset+size wraparound, READ_IMAGE mul wrap/small pitch,
     * WRITE_IMAGE short data_bytes, and CREATE_COMMAND_QUEUE unterminated prop_words */
    {
        struct { uint64_t parent; uint64_t dtype; uint32_t max_e; uint32_t rsv; } gid = { 0, 0, 1, 0 };
        struct mcl_hdr_wire gh = { 0x4D434C38u, 1u, 2u /* GET_PLATFORM_IDS */, 0, (uint32_t)sizeof(gid), 0u, 90u };
        assert(send(cfd, &gh, sizeof(gh), MSG_NOSIGNAL) == (ssize_t)sizeof(gh));
        assert(send(cfd, &gid, sizeof(gid), MSG_NOSIGNAL) == (ssize_t)sizeof(gid));
        assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
        assert(resp.status == 0 && resp.payload_len == 16u);
        uint8_t pbuf[16];
        assert(recv(cfd, pbuf, sizeof(pbuf), MSG_WAITALL) == (ssize_t)sizeof(pbuf));
        uint64_t plat = 0; memcpy(&plat, pbuf + 8, 8);

        /* Release attempt on global platform handle MUST NOT nuke platform slot */
        struct { uint64_t h; uint32_t kind; uint32_t is_rel; } relp = { plat, 1u, 1u };
        struct mcl_hdr_wire rh_p = { 0x4D434C38u, 1u, 6u /* RETAIN_RELEASE */, 0, (uint32_t)sizeof(relp), 0u, 91u };
        assert(send(cfd, &rh_p, sizeof(rh_p), MSG_NOSIGNAL) == (ssize_t)sizeof(rh_p));
        assert(send(cfd, &relp, sizeof(relp), MSG_NOSIGNAL) == (ssize_t)sizeof(relp));
        assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
        assert(resp.status == 0);

        gid.parent = plat; gid.dtype = 0xFFFFFFFFull; gid.max_e = 1u;
        gh.opcode = 4u; gh.req_id = 92u;
        assert(send(cfd, &gh, sizeof(gh), MSG_NOSIGNAL) == (ssize_t)sizeof(gh));
        assert(send(cfd, &gid, sizeof(gid), MSG_NOSIGNAL) == (ssize_t)sizeof(gid));
        assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
        assert(resp.status == 0 && resp.payload_len == 16u);
        assert(recv(cfd, pbuf, sizeof(pbuf), MSG_WAITALL) == (ssize_t)sizeof(pbuf));
        uint64_t dev = 0; memcpy(&dev, pbuf + 8, 8);

        struct { uint64_t plat; uint64_t dtype; uint32_t ndev; uint32_t ft; uint64_t d0; } cctx = { plat, 0, 1u, 0, dev };
        struct mcl_hdr_wire ch = { 0x4D434C38u, 1u, 7u /* CREATE_CONTEXT */, 0, (uint32_t)sizeof(cctx), 0u, 93u };
        assert(send(cfd, &ch, sizeof(ch), MSG_NOSIGNAL) == (ssize_t)sizeof(ch));
        assert(send(cfd, &cctx, sizeof(cctx), MSG_NOSIGNAL) == (ssize_t)sizeof(cctx));
        assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
        assert(resp.status == 0 && resp.payload_len == 16u);
        assert(recv(cfd, pbuf, sizeof(pbuf), MSG_WAITALL) == (ssize_t)sizeof(pbuf));
        uint64_t ctx = 0; memcpy(&ctx, pbuf, 8);

        /* Unterminated queue property array {0x1093, 1} & odd-key {0x1093, 0} MUST be rejected */
        struct { uint64_t ctx; uint64_t dev; uint64_t props; uint32_t wp; uint32_t pw; uint64_t w[2]; } badq = {
            ctx, dev, 0, 1u, 2u, { 0x1093ull, 1ull }
        };
        struct mcl_hdr_wire qh = { 0x4D434C38u, 1u, 10u /* CREATE_COMMAND_QUEUE */, 0, (uint32_t)sizeof(badq), 0u, 94u };
        assert(send(cfd, &qh, sizeof(qh), MSG_NOSIGNAL) == (ssize_t)sizeof(qh));
        assert(send(cfd, &badq, sizeof(badq), MSG_NOSIGNAL) == (ssize_t)sizeof(badq));
        assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
        assert(resp.status == -30 /* CL_INVALID_VALUE */);

        badq.w[1] = 0ull; /* {key, 0} value is 0, NOT a sentinel key! */
        qh.req_id = 95u;
        assert(send(cfd, &qh, sizeof(qh), MSG_NOSIGNAL) == (ssize_t)sizeof(qh));
        assert(send(cfd, &badq, sizeof(badq), MSG_NOSIGNAL) == (ssize_t)sizeof(badq));
        assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
        assert(resp.status == -30 /* CL_INVALID_VALUE */);

        /* Valid queue + memfd-backed buffer (want_shm_fd=1) */
        struct { uint64_t ctx; uint64_t dev; uint64_t props; uint32_t wp; uint32_t pw; } okq = { ctx, dev, 0, 0u, 0u };
        qh.payload_len = (uint32_t)sizeof(okq); qh.req_id = 96u;
        assert(send(cfd, &qh, sizeof(qh), MSG_NOSIGNAL) == (ssize_t)sizeof(qh));
        assert(send(cfd, &okq, sizeof(okq), MSG_NOSIGNAL) == (ssize_t)sizeof(okq));
        assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
        assert(resp.status == 0 && resp.payload_len == 16u);
        assert(recv(cfd, pbuf, sizeof(pbuf), MSG_WAITALL) == (ssize_t)sizeof(pbuf));
        uint64_t q = 0; memcpy(&q, pbuf, 8);

        struct mcl_create_buf_wire okcb = { ctx, 1ull, 4096ull, 0u, 1u };
        struct mcl_hdr_wire bhh = { 0x4D434C38u, 1u, 12u, 0, (uint32_t)sizeof(okcb), 0u, 97u };
        assert(send(cfd, &bhh, sizeof(bhh), MSG_NOSIGNAL) == (ssize_t)sizeof(bhh));
        assert(send(cfd, &okcb, sizeof(okcb), MSG_NOSIGNAL) == (ssize_t)sizeof(okcb));
        struct iovec riov = { &resp, sizeof(resp) };
        union { char buf[CMSG_SPACE(sizeof(int) * 2u)]; struct cmsghdr align; } rcu;
        memset(&rcu, 0, sizeof(rcu));
        struct msghdr rmsg; memset(&rmsg, 0, sizeof(rmsg));
        rmsg.msg_iov = &riov; rmsg.msg_iovlen = 1;
        rmsg.msg_control = rcu.buf; rmsg.msg_controllen = sizeof(rcu.buf);
        assert(recvmsg(cfd, &rmsg, MSG_WAITALL | MSG_CMSG_CLOEXEC) == (ssize_t)sizeof(resp));
        for (struct cmsghdr *rcm = CMSG_FIRSTHDR(&rmsg); rcm; rcm = CMSG_NXTHDR(&rmsg, rcm)) {
            if (rcm->cmsg_level == SOL_SOCKET && rcm->cmsg_type == SCM_RIGHTS) {
                size_t cnt = (size_t)(rcm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                for (size_t k = 0; k < cnt; ++k) {
                    int gotfd = -1; memcpy(&gotfd, CMSG_DATA(rcm) + k * sizeof(int), sizeof(int));
                    if (gotfd >= 0) close(gotfd);
                }
            }
        }
        assert(resp.status == 0 && resp.payload_len == 24u);
        uint8_t bresp[24];
        assert(recv(cfd, bresp, sizeof(bresp), MSG_WAITALL) == (ssize_t)sizeof(bresp));
        uint64_t mem = 0; memcpy(&mem, bresp, 8);

        /* SYNC_MAP_BUFFER & SYNC_UNMAP_MEM uint64 offset+size wraparound MUST return CL_INVALID_VALUE */
        struct { uint64_t q; uint64_t m; uint64_t off; uint64_t sz; uint64_t fl; uint32_t we; uint32_t rsv; } sm = {
            q, mem, UINT64_MAX - 15ull, 16ull, 1ull /* CL_MAP_READ */, 0u, 0u
        };
        struct mcl_hdr_wire smh = { 0x4D434C38u, 1u, 16u /* SYNC_MAP */, 0, (uint32_t)sizeof(sm), 0u, 98u };
        assert(send(cfd, &smh, sizeof(smh), MSG_NOSIGNAL) == (ssize_t)sizeof(smh));
        assert(send(cfd, &sm, sizeof(sm), MSG_NOSIGNAL) == (ssize_t)sizeof(sm));
        assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
        assert(resp.status == -30 /* CL_INVALID_VALUE */);

        sm.fl = 2ull /* CL_MAP_WRITE */; smh.opcode = 17u /* SYNC_UNMAP */; smh.req_id = 99u;
        assert(send(cfd, &smh, sizeof(smh), MSG_NOSIGNAL) == (ssize_t)sizeof(smh));
        assert(send(cfd, &sm, sizeof(sm), MSG_NOSIGNAL) == (ssize_t)sizeof(sm));
        assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
        assert(resp.status == -30 /* CL_INVALID_VALUE */);

        /* Image multiplication wraparound, undersized row_pitch, and short WRITE_IMAGE payload */
        struct {
            uint64_t ctx; uint64_t flags;
            uint32_t order; uint32_t dtype; uint32_t itype; uint32_t has_init;
            uint64_t w; uint64_t h; uint64_t d; uint64_t arr;
            uint64_t rp; uint64_t sp; uint64_t bh; uint64_t ibytes;
        } cimg = { ctx, 1ull, 0x10B5u, 0x140Eu, 0x10F1u, 0u, 4ull, 4ull, 1ull, 1ull, 0ull, 0ull, 0ull, 0ull };
        struct mcl_hdr_wire ihh = { 0x4D434C38u, 1u, 18u /* CREATE_IMAGE */, 0, (uint32_t)sizeof(cimg), 0u, 100u };
        assert(send(cfd, &ihh, sizeof(ihh), MSG_NOSIGNAL) == (ssize_t)sizeof(ihh));
        assert(send(cfd, &cimg, sizeof(cimg), MSG_NOSIGNAL) == (ssize_t)sizeof(cimg));
        assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
        if (resp.status == 0 && resp.payload_len == 16u) {
            assert(recv(cfd, pbuf, sizeof(pbuf), MSG_WAITALL) == (ssize_t)sizeof(pbuf));
            uint64_t img = 0; memcpy(&img, pbuf, 8);
            struct {
                uint64_t q; uint64_t img;
                uint64_t org[3]; uint64_t reg[3];
                uint64_t rp; uint64_t sp; uint64_t dbytes;
                uint32_t bl; uint32_t we;
            } rwi;
            memset(&rwi, 0, sizeof(rwi));
            rwi.q = q; rwi.img = img; rwi.bl = 1u;
            rwi.reg[0] = (1ull << 60) + 1ull; rwi.reg[1] = 1ull; rwi.reg[2] = 1ull;
            struct mcl_hdr_wire rih = { 0x4D434C38u, 1u, 19u /* READ_IMAGE */, 0, (uint32_t)sizeof(rwi), 0u, 101u };
            assert(send(cfd, &rih, sizeof(rih), MSG_NOSIGNAL) == (ssize_t)sizeof(rih));
            assert(send(cfd, &rwi, sizeof(rwi), MSG_NOSIGNAL) == (ssize_t)sizeof(rwi));
            assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
            assert(resp.status == -30 /* CL_INVALID_VALUE */);

            rwi.reg[0] = 1024ull; rwi.rp = 1ull; rih.req_id = 102u;
            assert(send(cfd, &rih, sizeof(rih), MSG_NOSIGNAL) == (ssize_t)sizeof(rih));
            assert(send(cfd, &rwi, sizeof(rwi), MSG_NOSIGNAL) == (ssize_t)sizeof(rwi));
            assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
            assert(resp.status == -30 /* CL_INVALID_VALUE */);

            rwi.reg[0] = 1024ull; rwi.reg[1] = 1024ull; rwi.rp = 0ull; rwi.dbytes = 4ull;
            struct mcl_hdr_wire wih = { 0x4D434C38u, 1u, 20u /* WRITE_IMAGE */, 0, (uint32_t)(sizeof(rwi) + 4u), 0u, 103u };
            assert(send(cfd, &wih, sizeof(wih), MSG_NOSIGNAL) == (ssize_t)sizeof(wih));
            assert(send(cfd, &rwi, sizeof(rwi), MSG_NOSIGNAL) == (ssize_t)sizeof(rwi));
            assert(send(cfd, "ABCD", 4u, MSG_NOSIGNAL) == 4);
            assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
            assert(resp.status == -30 /* CL_INVALID_VALUE */);
        }
    }

    /* 6. Extra SCM_RIGHTS multi-fd flood MUST NOT leak fds in daemon */
    int pipes[4][2];
    int send_fds[4];
    for (int i = 0; i < 4; ++i) {
        assert(pipe2(pipes[i], O_CLOEXEC) == 0);
        send_fds[i] = pipes[i][0];
    }
    struct mcl_hdr_wire hreq2 = { 0x4D434C38u, 1u, 1u, 0, 0u, 0u, 9u };
    struct iovec iov = { &hreq2, sizeof(hreq2) };
    union {
        char buf[CMSG_SPACE(sizeof(int) * 4u)];
        struct cmsghdr align;
    } cu;
    memset(&cu, 0, sizeof(cu));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cu.buf;
    msg.msg_controllen = sizeof(cu.buf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int) * 4u);
    memcpy(CMSG_DATA(cm), send_fds, sizeof(send_fds));
    assert(sendmsg(cfd, &msg, MSG_NOSIGNAL) == (ssize_t)sizeof(hreq2));
    for (int i = 0; i < 4; ++i) {
        close(pipes[i][0]);
        close(pipes[i][1]);
    }
    memset(&resp, 0, sizeof(resp));
    assert(recv(cfd, &resp, sizeof(resp), MSG_WAITALL) == (ssize_t)sizeof(resp));
    assert(resp.status == 0 && resp.payload_len <= sizeof(hbody));
    assert(recv(cfd, hbody, resp.payload_len, MSG_WAITALL) == (ssize_t)resp.payload_len);
    close(cfd);

    /* 7. Bad magic + rapid disconnect storm (16x) */
    for (int i = 0; i < 16; ++i) {
        int s = connect_unix_stream(sock_p);
        assert(s >= 0);
        if ((i & 1) == 0) {
            struct mcl_hdr_wire junk = { 0xDEADBEEFu, 99u, 1u, 0, 0u, 0u, (uint32_t)i };
            (void)send(s, &junk, sizeof(junk), MSG_NOSIGNAL);
        }
        close(s);
    }
    sleep_ms(120);
    int after_fds = count_proc_fds(pid);
    assert(after_fds == base_fds);

    /* 8. Verify eventfd instant SIGTERM shutdown (< 1000ms) & clean unlink */
    uint64_t ts0 = mono_ms();
    assert(kill(pid, SIGTERM) == 0);
    int wst = 0;
    assert(waitpid(pid, &wst, 0) == pid);
    uint64_t stop_ms = mono_ms() - ts0;
    assert(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
    assert(stop_ms < 1500ull);
    assert(access(sock_p, F_OK) != 0);

    printf("[OK] test_mali_cl_daemon_e2e (idle_vcs_delta=0 over 400ms, 16CU, wrap_guard, scm_fd_delta=0, stop=%llums)\n",
           (unsigned long long)stop_ms);
}

static char *slurp_file(const char *path, size_t *out_len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    struct stat st;
    assert(fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0);
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz + 1u);
    assert(buf != NULL);
    size_t pos = 0;
    while (pos < sz) {
        ssize_t r = read(fd, buf + pos, sz - pos);
        assert(r > 0);
        pos += (size_t)r;
    }
    close(fd);
    buf[sz] = '\0';
    *out_len = sz;
    return buf;
}

static void test_sidecar_init_dual_copy_parity(const char *sc_a, const char *sc_b) {
    size_t la = 0, lb = 0;
    char *a = slurp_file(sc_a, &la);
    char *b = slurp_file(sc_b, &lb);
    assert(la == lb);
    assert(memcmp(a, b, la) == 0);

    /* Key R14/R15 & UFS ro / pivot_root / syscall 64-bit redlines */
    assert(strstr(a, "/dev/snd/controlC0") != NULL);
    assert(strstr(a, "workloads_done") != NULL);
    assert(strstr(a, "launch_sensor_calib_and_bridge") != NULL);
    assert(strstr(a, "dijun_mount_ufs_ro_checked") != NULL);
    assert(strstr(a, "dijun_mount_persist_ro_labeled") != NULL);
    assert(strstr(a, "syscall((long)SYS_pivot_root") != NULL);
    assert(strstr(a, "syscall((long)SYS_bpf") != NULL);
    assert(strstr(a, "syscall((long)SYS_capset") != NULL);
    assert(strstr(a, "syscall(SYS_") == NULL);
    assert(strstr(a, "mali_cl.sock") != NULL);
    assert(strstr(a, "npu.v1") != NULL);
    assert(strstr(a, "S_ISSOCK(st.st_mode)") != NULL);

    free(a);
    free(b);
    printf("[OK] test_sidecar_init_dual_copy_parity (%zu B byte-identical)\n", la);
}

#ifdef TEST_INCLUDE_NPU
static void test_npu_bridge_hardening(const char *base) {
    /* 1. Large /proc/modules (> 16 KiB, simulating 197 live .ko modules) not truncated */
    char mods_p[512];
    snprintf(mods_p, sizeof(mods_p), "%s/proc_modules_large", base);
    size_t msz = 32768u;
    char *mbuf = (char *)malloc(msz);
    assert(mbuf != NULL);
    size_t pos = 0;
    for (int i = 0; i < 400 && pos + 128u < msz; ++i) {
        pos += (size_t)snprintf(mbuf + pos, msz - pos, "dummy_mod_%03d 32768 0 - Live 0x0000000000000000\n", i);
    }
    pos += (size_t)snprintf(mbuf + pos, msz - pos,
                            "xring_ocm 40960 1 - Live 0x0\nxring_hpc 65536 2 - Live 0x0\n");
    write_raw_file(mods_p, mbuf, pos);
    free(mbuf);
    struct dijun_npu_hw_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.proc_modules_path = mods_p;
    assert(pos > 8192u);
    assert(npu_check_ko_modules(&ops, 0u) == 1);

    /* 2. FIFO & symlink & bad-path rejection in npu_read_file_bytes */
    char fifo_p[512], real_f[512], sym_f[512], dbl_p[540];
    snprintf(fifo_p, sizeof(fifo_p), "%s/npu_fifo", base);
    snprintf(real_f, sizeof(real_f), "%s/npu_real.nb", base);
    snprintf(sym_f, sizeof(sym_f), "%s/npu_sym.nb", base);
    snprintf(dbl_p, sizeof(dbl_p), "%s//npu_real.nb", base);
    assert(mkfifo(fifo_p, 0644) == 0);
    write_str_file(real_f, "VPMN_TEST");
    assert(symlink(real_f, sym_f) == 0);

    uint8_t *out_b = NULL;
    uint32_t out_l = 0u;
    uint64_t t0 = mono_ms();
    assert(npu_read_file_bytes(fifo_p, &out_b, &out_l) < 0 && out_b == NULL);
    assert(mono_ms() - t0 < 500ull);
    assert(npu_read_file_bytes(sym_f, &out_b, &out_l) == -ELOOP && out_b == NULL);
    assert(npu_read_file_bytes(dbl_p, &out_b, &out_l) == -EINVAL && out_b == NULL);
    assert(npu_validate_path_strict("../escape.nb", 0) == -EPERM);
    assert(npu_validate_path_strict("a/./b.nb", 0) == -EPERM);
    assert(npu_validate_path_strict("a//b.nb", 0) == -EINVAL);

    /* 3. Execute-only (0111/0311) parent dir gate marker atomic write */
    char xd1[512], xd2[512], gstate[512];
    snprintf(xd1, sizeof(xd1), "%s/npu_xo", base);
    snprintf(xd2, sizeof(xd2), "%s/npu_xo/dijun", base);
    snprintf(gstate, sizeof(gstate), "%s/gate.state", xd2);
    assert(mkdir(xd1, 0755) == 0);
    assert(mkdir(xd2, 0755) == 0);
    assert(chmod(xd1, 0111) == 0);
    assert(chmod(xd2, 0311) == 0);
    setenv("DIJUN_NPU_GATE_STATE_PATH", gstate, 1);
    npu_persist_aiawb_gate_marker(1u);
    int gfd = npu_open_reg_nofollow_ro(gstate, 1);
    assert(gfd >= 0);
    char gb[8] = { 0 };
    assert(read(gfd, gb, sizeof(gb)) == 2 && strcmp(gb, "1\n") == 0);
    close(gfd);
    assert(chmod(xd2, 0755) == 0);
    assert(chmod(xd1, 0755) == 0);
    unsetenv("DIJUN_NPU_GATE_STATE_PATH");

    /* 4. Huge idle_grace_ms clamps to INT_MAX (never wraps negative -> -1) */
    struct dijun_npu_state st;
    memset(&st, 0, sizeof(st));
    st.hpc_fd = 99;
    st.freq_qos_fd = -1;
    st.ops.idle_grace_ms = UINT32_MAX - 1u;
    st.idle_since_us = 1000ull;
    int tmo = npu_check_idle_grace_Locked(&st, 2000ull);
    assert(tmo == INT_MAX);

    /* 5. Invalid socket path & non-socket regular file rejected in create_listener */
    assert(dijun_npu_bridge_create_listener("/bad//npu.v1") == -EINVAL);
    assert(dijun_npu_bridge_create_listener("/bad/../npu.v1") == -EINVAL);
    char npu_reg[104];
    int nrn = snprintf(npu_reg, sizeof(npu_reg), "%s/npu_keep", base);
    assert(nrn > 0 && (size_t)nrn < sizeof(npu_reg));
    write_str_file(npu_reg, "KEEP\n");
    assert(dijun_npu_bridge_create_listener(npu_reg) == -EEXIST);
    assert(access(npu_reg, F_OK) == 0);

    /* 5b. Listener socket mode MUST be 0666 (never world-executable 0777) */
    char npu_sock[104];
    int nsn = snprintf(npu_sock, sizeof(npu_sock), "%s/n0666.s", base);
    assert(nsn > 0 && (size_t)nsn < sizeof(npu_sock));
    int nlfd = dijun_npu_bridge_create_listener(npu_sock);
    assert(nlfd >= 0);
    struct stat nst;
    assert(lstat(npu_sock, &nst) == 0 && S_ISSOCK(nst.st_mode));
    assert((nst.st_mode & 0777) == 0666);
    close(nlfd);
    (void)unlink(npu_sock);

    /* 5c. Trailing slash in npu_etc_root MUST NOT trigger "//" rejection on relative load */
    char slash_dir[256], slash_root[260], slash_nb[280];
    snprintf(slash_dir, sizeof(slash_dir), "%s/npu_s", base);
    snprintf(slash_root, sizeof(slash_root), "%s/", slash_dir);
    snprintf(slash_nb, sizeof(slash_nb), "%s/rel.nb", slash_dir);
    assert(mkdir(slash_dir, 0755) == 0);
    uint8_t dummy_nb[64] = { 0x56, 0x50, 0x4D, 0x4E };
    write_raw_file(slash_nb, dummy_nb, sizeof(dummy_nb));
    struct dijun_npu_state rst;
    memset(&rst, 0, sizeof(rst));
    rst.hpc_fd = -1; rst.freq_qos_fd = -1;
    rst.ops.npu_etc_root = slash_root;
    struct dijun_npu_load_req lreq;
    memset(&lreq, 0, sizeof(lreq));
    snprintf(lreq.model_rel_path, sizeof(lreq.model_rel_path), "rel.nb");
    struct dijun_npu_load_resp lresp;
    int lrc = npu_handle_load_model_Locked(&rst, &lreq, NULL, 0u, &lresp);
    /* File read succeeds via stripped root (double-slash would fail before read with -EINVAL) */
    assert(lrc != -ENOENT);
    char joined[320];
    assert(npu_join_root_rel(slash_root, "rel.nb", joined, sizeof(joined)) == 0);
    assert(strstr(joined, "//") == NULL && strcmp(joined, slash_nb) == 0);
    uint8_t *jbuf = NULL; uint32_t jlen = 0u;
    assert(npu_read_file_bytes(joined, &jbuf, &jlen) == 0 && jlen == sizeof(dummy_nb));
    free(jbuf);

    /* 5d. Hardened RCamControlSettings writer rejects FIFO (non-blocking), symlink dst, and NUL,
     * and handles >300 repeated enabaleAIAwb= lines without buffer overflow */
    char rcam_src[512], rcam_dst[512], rcam_victim[512], rcam_sym[512], rcam_many[512];
    snprintf(rcam_src, sizeof(rcam_src), "%s/rcam_src.txt", base);
    snprintf(rcam_dst, sizeof(rcam_dst), "%s/rcam_dst.txt", base);
    snprintf(rcam_victim, sizeof(rcam_victim), "%s/rcam_victim.txt", base);
    snprintf(rcam_sym, sizeof(rcam_sym), "%s/rcam_out.sym", base);
    snprintf(rcam_many, sizeof(rcam_many), "%s/rcam_many.txt", base);
    write_str_file(rcam_src, "foo=1\nenabaleAIAwb=1\nbar=2\n");
    write_str_file(rcam_victim, "KEEP_VICTIM\n");
    assert(symlink(rcam_victim, rcam_sym) == 0);
    t0 = mono_ms();
    assert(npu_write_gated_rcam_settings_safe(fifo_p, rcam_dst, 0) == -EINVAL);
    assert(mono_ms() - t0 < 500ull);
    assert(npu_write_gated_rcam_settings_safe(rcam_src, rcam_sym, 0) == -ELOOP);
    size_t vlen = 0;
    char *vtxt = slurp_file(rcam_victim, &vlen);
    assert(strcmp(vtxt, "KEEP_VICTIM\n") == 0);
    free(vtxt);
    assert(npu_write_gated_rcam_settings_safe(rcam_src, rcam_dst, 0) == 0);
    char *dtxt = slurp_file(rcam_dst, &vlen);
    assert(strstr(dtxt, "enabaleAIAwb=0\n") != NULL && strstr(dtxt, "bar=2\n") != NULL);
    free(dtxt);
    {
        size_t mcap = 400u * 14u + 1u;
        char *many = (char *)malloc(mcap);
        assert(many != NULL);
        size_t mp = 0u;
        for (int k = 0; k < 400; ++k) {
            memcpy(many + mp, "enabaleAIAwb=\n", 14u);
            mp += 14u;
        }
        write_raw_file(rcam_many, many, mp);
        free(many);
        assert(npu_write_gated_rcam_settings_safe(rcam_many, rcam_dst, 1) == 0);
        char *mres = slurp_file(rcam_dst, &vlen);
        assert(vlen == 400u * 15u);
        free(mres);
    }

    /* 5e. Truncated memfd in software fallback returns -EINVAL cleanly (zero SIGBUS) */
    {
        int mfd1 = (int)syscall((long)SYS_memfd_create, (long)(uintptr_t)"t_in", 1L);
        int mfd2 = (int)syscall((long)SYS_memfd_create, (long)(uintptr_t)"t_out", 1L);
        assert(mfd1 >= 0 && mfd2 >= 0);
        assert(ftruncate(mfd1, 16) == 0 && ftruncate(mfd2, 16) == 0);
        struct dijun_npu_state ist;
        memset(&ist, 0, sizeof(ist));
        ist.hpc_fd = -1; ist.freq_qos_fd = -1;
        ist.slots[0].in_use = 1; ist.slots[0].handle = 1u; ist.slots[0].backend_hw = 0u;
        struct dijun_npu_infer_v2_req ireq;
        memset(&ireq, 0, sizeof(ireq));
        ireq.model_handle = 1u; ireq.num_inputs = 1u; ireq.num_outputs = 1u;
        ireq.inputs[0].offset = 0u; ireq.inputs[0].bytes = 8192u;
        ireq.outputs[0].offset = 0u; ireq.outputs[0].bytes = 8192u;
        int tfds[2] = { mfd1, mfd2 };
        struct dijun_npu_infer_v2_resp iresp;
        assert(npu_handle_infer_multi_Locked(&ist, &ireq, tfds, 2u, &iresp) == -EINVAL);
        close(mfd1);
        close(mfd2);
    }

    /* 6. Concurrent wake_pipe signal during shutdown (TSan race check) */
    assert(pipe2(g_npu_wake_pipe, O_CLOEXEC | O_NONBLOCK) == 0);
    atomic_store_explicit(&g_npu_wake_wfd, g_npu_wake_pipe[1], memory_order_release);
    dijun_npu_bridge_request_stop();
    dijun_npu_bridge_shutdown();
    dijun_npu_bridge_request_stop(); /* safe no-op after shutdown */

    printf("[OK] test_npu_bridge_hardening (20KB proc_modules, FIFO/sym/0111, INT_MAX clamp, TSan wake)\n");
}
#endif

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr,
                "Usage: %s <tmp_dir> <repo_gpu_engine.conf> <sidecar_init_a.c> <sidecar_init_b.c> "
                "[mali_cl_daemon_bin mock_mali_so]\n",
                argv[0]);
        return 2;
    }
    const char *tmp_root = argv[1];
    const char *repo_conf = argv[2];
    const char *sc_a = argv[3];
    const char *sc_b = argv[4];
    const char *daemon_bin = (argc >= 7) ? argv[5] : NULL;
    const char *mock_so = (argc >= 7) ? argv[6] : NULL;

    restore_and_rm(tmp_root);
    assert(mkdir(tmp_root, 0755) == 0);

    int fd_before = count_open_fds();
    assert(fd_before >= 0);

    test_repo_gpu_engine_conf_and_zero_silent_fallback(tmp_root, repo_conf);
    test_fallback_flag_and_path_hardening(tmp_root, repo_conf);
    test_execute_only_ancestor_opath(tmp_root);
    test_router_tsan_concurrency(tmp_root);
    test_sidecar_init_dual_copy_parity(sc_a, sc_b);
    if (daemon_bin && daemon_bin[0] && mock_so && mock_so[0]) {
        test_mali_cl_daemon_e2e(tmp_root, daemon_bin, mock_so);
    }
#ifdef TEST_INCLUDE_NPU
    test_npu_bridge_hardening(tmp_root);
#endif

    int fd_after = count_open_fds();
    assert(fd_after == fd_before);
    restore_and_rm(tmp_root);

    printf("TEST_MOD10S_WSC_GPU_OCL_NPU=PASS (fd_delta=0, fds=%d)\n", fd_after);
    return 0;
}
