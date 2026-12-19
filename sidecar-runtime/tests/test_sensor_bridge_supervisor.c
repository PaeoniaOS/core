/* SPDX-License-Identifier: Apache-2.0
 * test_sensor_bridge_supervisor.c - Multi-mode host tests for RC-A sensor_bridge
 * supervision hardening in dijun_sidecar_init.c:
 *   T1: Exponential backoff schedule & cap (0..12)
 *   T2: Rapid SIGILL / exec(126,127) fast-fail streak tracking & fast_exec_fault status
 *   T3: Stable runtime (>=60000ms) resets restarts & sigill_streak while preserving total_restarts
 *   T4: Budget exhaustion (>=12 restarts) emits budget_exhausted status with next_backoff_ms=0
 *   T5: Restart gate state machine: pending_restart at last_exit_ms==0 (no deadlock),
 *       monotonic clock backward clamp (no backoff bypass), cooldown enforcement & release,
 *       and budget/binary/stage gating
 *   T6: Symlink destination refusal, zero stale .tmp files, and fd_delta == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_sidecar_mounts.h"
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern uint64_t dijun_sidecar_sensor_backoff_ms_for_test(int restarts);
extern int dijun_sidecar_sensor_reap_for_test(int wstatus, uint64_t start_ms, uint64_t now_ms,
                                              int *io_restarts, int *io_total_restarts,
                                              int *io_sigill_streak,
                                              int *out_exit_code, int *out_term_sig,
                                              uint64_t *out_uptime_ms);
extern int dijun_sidecar_sensor_restart_gate_for_test(int stage, int workloads_started,
                                                      int bridge_started, int pending_restart,
                                                      int bridge_pid, int restarts,
                                                      uint64_t *io_last_exit_ms, uint64_t now_ms,
                                                      int bin_exec_ok, uint64_t *out_cooldown_ms);

static int g_pass = 0;
static int g_fail = 0;

#define TCHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); \
    } \
} while (0)

static int count_open_fds(void) {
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

static ssize_t read_text_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n >= 0) buf[n] = '\0';
    return n;
}

static int count_tmp_files(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strstr(de->d_name, ".tmp.") != NULL) cnt++;
    }
    closedir(d);
    return cnt;
}

int main(void) {
    int fds_before = count_open_fds();
    char td_tmpl[256];
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = ".";
    int tn = snprintf(td_tmpl, sizeof(td_tmpl), "%s/t_sens_sup_XXXXXX", base_tmp);
    TCHECK(tn > 0 && (size_t)tn < sizeof(td_tmpl), "td_tmpl fits");
    char *td = mkdtemp(td_tmpl);
    TCHECK(td != NULL, "mkdtemp sandbox");
    if (!td) return 1;

    char st_path[320];
    snprintf(st_path, sizeof(st_path), "%s/sensor_bridge_supervisor.status", td);
    setenv("DIJUN_TEST_SENSOR_STATUS_PATH", st_path, 1);

    /* T1: Exponential backoff schedule (host-test scale 80->160->320->640->1200ms) */
    TCHECK(dijun_sidecar_sensor_backoff_ms_for_test(-1) == 80ULL, "T1 backoff(-1)==80");
    TCHECK(dijun_sidecar_sensor_backoff_ms_for_test(0) == 80ULL, "T1 backoff(0)==80");
    TCHECK(dijun_sidecar_sensor_backoff_ms_for_test(1) == 160ULL, "T1 backoff(1)==160");
    TCHECK(dijun_sidecar_sensor_backoff_ms_for_test(2) == 320ULL, "T1 backoff(2)==320");
    TCHECK(dijun_sidecar_sensor_backoff_ms_for_test(3) == 640ULL, "T1 backoff(3)==640");
    TCHECK(dijun_sidecar_sensor_backoff_ms_for_test(4) == 1200ULL, "T1 backoff(4)==1200");
    TCHECK(dijun_sidecar_sensor_backoff_ms_for_test(12) == 1200ULL, "T1 backoff(12)==1200 capped");

    /* T2: Rapid SIGILL fast-fail streak detection (3 consecutive -> fast_exec_fault) */
    int restarts = 0, total = 0, streak = 0, exit_code = 0, term_sig = 0;
    uint64_t up_ms = 0;
    int w_sigill = W_EXITCODE(0, SIGILL);
    for (int i = 1; i <= 3; i++) {
        restarts = i;
        total = i;
        int rc = dijun_sidecar_sensor_reap_for_test(w_sigill, 1000ULL, 1020ULL,
                                                    &restarts, &total, &streak,
                                                    &exit_code, &term_sig, &up_ms);
        TCHECK(rc == 0, "T2 reap status write rc==0");
        TCHECK(streak == i, "T2 sigill_streak increments");
        TCHECK(term_sig == SIGILL && exit_code == -1 && up_ms == 20ULL, "T2 SIGILL fields accurate");
    }
    char buf[512];
    TCHECK(read_text_file(st_path, buf, sizeof(buf)) > 0, "T2 read status file");
    TCHECK(strstr(buf, "state=fast_exec_fault\n") != NULL, "T2 fast_exec_fault state recorded");
    TCHECK(strstr(buf, "sigill_streak=3\n") != NULL, "T2 sigill_streak=3 recorded");
    TCHECK(strstr(buf, "last_term_sig=4\n") != NULL, "T2 last_term_sig=4 recorded");
    struct stat st;
    TCHECK(stat(st_path, &st) == 0 && (st.st_mode & 0777) == 0644, "T2 status file mode 0644");

    /* T2b: exit_code 127 fast-fail also increments streak */
    int w_127 = W_EXITCODE(127, 0);
    TCHECK(dijun_sidecar_sensor_reap_for_test(w_127, 2000ULL, 2050ULL,
                                              &restarts, &total, &streak,
                                              &exit_code, &term_sig, &up_ms) == 0, "T2b exit 127 rc==0");
    TCHECK(streak == 4 && exit_code == 127 && term_sig == 0, "T2b exit 127 increments streak");

    /* T3: Stable runtime >= 60000ms resets restarts & sigill_streak, keeps total_restarts */
    restarts = 7;
    total = 9;
    int w_sigterm = W_EXITCODE(0, SIGTERM);
    TCHECK(dijun_sidecar_sensor_reap_for_test(w_sigterm, 10000ULL, 75000ULL,
                                              &restarts, &total, &streak,
                                              &exit_code, &term_sig, &up_ms) == 0, "T3 stable reset rc==0");
    TCHECK(restarts == 0, "T3 restarts reset to 0 after >=60s stable");
    TCHECK(streak == 0, "T3 sigill_streak reset to 0 after >=60s stable");
    TCHECK(total == 9, "T3 total_restarts preserved");
    TCHECK(up_ms == 65000ULL, "T3 uptime_ms==65000");
    TCHECK(read_text_file(st_path, buf, sizeof(buf)) > 0, "T3 read status");
    TCHECK(strstr(buf, "state=backoff_wait\n") != NULL, "T3 backoff_wait after stable exit");
    TCHECK(strstr(buf, "restarts=0/12\n") != NULL, "T3 restarts=0/12");

    /* T4: Budget exhaustion (>=12) emits budget_exhausted with next_backoff_ms=0 */
    restarts = 12;
    total = 21;
    TCHECK(dijun_sidecar_sensor_reap_for_test(w_sigill, 80000ULL, 80015ULL,
                                              &restarts, &total, &streak,
                                              &exit_code, &term_sig, &up_ms) == 0, "T4 budget exhausted write rc==0");
    TCHECK(read_text_file(st_path, buf, sizeof(buf)) > 0, "T4 read status");
    TCHECK(strstr(buf, "state=budget_exhausted\n") != NULL, "T4 budget_exhausted state recorded");
    TCHECK(strstr(buf, "restarts=12/12\n") != NULL, "T4 restarts=12/12");
    TCHECK(strstr(buf, "next_backoff_ms=0\n") != NULL, "T4 budget_exhausted reports next_backoff_ms=0");

    /* T5: Restart gate state machine (DIJUN_STAGE_TIER1 == 3) */
    uint64_t last_exit = 0ULL, cd = 0ULL;
    /* T5a: Initial failure at last_exit_ms==0 with pending_restart=1 MUST NOT deadlock once cooldown passes */
    TCHECK(dijun_sidecar_sensor_restart_gate_for_test(DIJUN_STAGE_TIER1, 1, 1, 1, -1, 0, &last_exit, 50ULL, 1, &cd) == 0,
           "T5a blocks before 80ms cooldown when last_exit==0");
    TCHECK(cd == 80ULL, "T5a cooldown==80ms");
    TCHECK(dijun_sidecar_sensor_restart_gate_for_test(DIJUN_STAGE_TIER1, 1, 1, 1, -1, 0, &last_exit, 80ULL, 1, &cd) == 1,
           "T5a allows restart at 80ms when last_exit==0 (zero deadlock)");
    /* T5b: Monotonic clock backward (now < last_exit_ms) MUST clamp baseline and NOT bypass backoff */
    last_exit = 5000ULL;
    TCHECK(dijun_sidecar_sensor_restart_gate_for_test(DIJUN_STAGE_TIER1, 1, 1, 1, -1, 1, &last_exit, 100ULL, 1, &cd) == 0,
           "T5b backward clock must NOT bypass backoff");
    TCHECK(last_exit == 100ULL, "T5b backward clock re-anchors last_exit_ms to now");
    TCHECK(dijun_sidecar_sensor_restart_gate_for_test(DIJUN_STAGE_TIER1, 1, 1, 1, -1, 1, &last_exit, 259ULL, 1, &cd) == 0,
           "T5b still held before 160ms from re-anchored baseline");
    TCHECK(dijun_sidecar_sensor_restart_gate_for_test(DIJUN_STAGE_TIER1, 1, 1, 1, -1, 1, &last_exit, 260ULL, 1, &cd) == 1,
           "T5b releases at 160ms from re-anchored baseline");
    /* T5c: Budget exhausted / binary missing / not pending / live pid / wrong stage all block */
    last_exit = 100ULL;
    TCHECK(dijun_sidecar_sensor_restart_gate_for_test(DIJUN_STAGE_TIER1, 1, 1, 1, -1, 12, &last_exit, 99999ULL, 1, &cd) == 0,
           "T5c budget exhausted blocks restart");
    TCHECK(dijun_sidecar_sensor_restart_gate_for_test(DIJUN_STAGE_TIER1, 1, 1, 1, -1, 0, &last_exit, 99999ULL, 0, &cd) == 0,
           "T5c missing binary blocks restart");
    TCHECK(dijun_sidecar_sensor_restart_gate_for_test(DIJUN_STAGE_TIER1, 1, 1, 0, -1, 0, &last_exit, 99999ULL, 1, &cd) == 0,
           "T5c pending_restart==0 blocks restart");
    TCHECK(dijun_sidecar_sensor_restart_gate_for_test(DIJUN_STAGE_TIER1, 1, 1, 1, 1234, 0, &last_exit, 99999ULL, 1, &cd) == 0,
           "T5c live pid blocks restart");
    TCHECK(dijun_sidecar_sensor_restart_gate_for_test(DIJUN_STAGE_W3, 1, 1, 1, -1, 0, &last_exit, 99999ULL, 1, &cd) == 0,
           "T5c STAGE_W3 blocks restart");

    /* T6: Symlink destination refusal (zero symlink follow) */
    char target_path[320], sym_path[320];
    snprintf(target_path, sizeof(target_path), "%s/sentinel.txt", td);
    snprintf(sym_path, sizeof(sym_path), "%s/evil_symlink.status", td);
    int sfd = open(target_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    TCHECK(sfd >= 0 && write(sfd, "SAFE\n", 5) == 5, "T6 create sentinel");
    if (sfd >= 0) close(sfd);
    TCHECK(symlink(target_path, sym_path) == 0, "T6 create symlink");
    setenv("DIJUN_TEST_SENSOR_STATUS_PATH", sym_path, 1);
    int sym_rc = dijun_sidecar_sensor_reap_for_test(w_sigill, 90000ULL, 90010ULL,
                                                    &restarts, &total, &streak,
                                                    &exit_code, &term_sig, &up_ms);
    TCHECK(sym_rc == -EPERM, "T6 symlink destination returns -EPERM");
    TCHECK(read_text_file(target_path, buf, sizeof(buf)) == 5 && strcmp(buf, "SAFE\n") == 0,
           "T6 symlink target untouched");

    /* Cleanup and check zero stale .tmp files and fd_delta == 0 */
    TCHECK(count_tmp_files(td) == 0, "T6 zero stale .tmp files left behind");
    (void)unlink(st_path);
    (void)unlink(sym_path);
    (void)unlink(target_path);
    (void)rmdir(td);
    int fds_after = count_open_fds();
    TCHECK(fds_after == fds_before, "T6 fd_delta == 0");

    printf("test_sensor_bridge_supervisor: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fds_after - fds_before);
    return (g_fail == 0) ? 0 : 1;
}
