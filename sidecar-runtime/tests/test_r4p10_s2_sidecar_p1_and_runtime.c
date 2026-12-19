/* SPDX-License-Identifier: Apache-2.0
 * test_r4p10_s2_sidecar_p1_and_runtime.c - Regression suite for:
 *   - Prev-2 P1-05: dijun_prop_handle_client non-blocking bounded framing (anti-supervisor-stall)
 *   - Prev-2 P1-06: wait_brief_with_props / wait_file_ready_with_props monotonic absolute deadline
 *   - W6 P0-02: Dual-runtime boundary audit (zero Bionic PIE or selftest tool in host OHOS .cfg;
 *               dijun_spatializer_worker & dijun_ht_daemon supervised post-pivot_root)
 */
#define _GNU_SOURCE
#include "dijun_prop_area.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern int dijun_sidecar_wait_brief_with_props_for_test(struct dijun_prop_ctx *pctx,
                                                        pid_t pid,
                                                        unsigned int max_ms);
extern int dijun_sidecar_wait_file_ready_with_props_for_test(struct dijun_prop_ctx *pctx,
                                                             const char *ready_path,
                                                             pid_t watch_pid,
                                                             unsigned int max_ms,
                                                             unsigned int *out_elapsed_ms);

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); g_fail++; } \
} while (0)

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int count_open_fds(void)
{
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

static char *read_text_file(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    fseek(fp, 0, SEEK_SET);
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

/* --- Test 1: Prev-2 P1-05 non-blocking bounded property_service framing --- */
static void test_prev2_p1_05_prop_client_nonblocking(const char *tmpdir)
{
    char pdir[256];
    snprintf(pdir, sizeof(pdir), "%s/prop_p105_%d", tmpdir, (int)getpid());
    (void)mkdir(pdir, 0750);

    struct dijun_prop_ctx pctx;
    CHECK(dijun_prop_init(&pctx, pdir) == 0, "dijun_prop_init ok");

    /* 1a. Silent stalled client MUST time out cleanly in <= 350ms without blocking supervisor */
    int sv[2] = { -1, -1 };
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0, "socketpair silent");
    uint64_t t0 = mono_ms();
    int rc = dijun_prop_handle_client(&pctx, sv[0], NULL, NULL);
    uint64_t dt = mono_ms() - t0;
    CHECK(rc < 0 && dt >= 80ull && dt < 400ull,
          "Prev-2 P1-05: silent property client times out bounded (~100ms, never blocks forever)");
    close(sv[0]);
    close(sv[1]);

    /* 1b. Partial-header trickling client (2 of 4 bytes then stall) MUST also time out bounded */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0, "socketpair partial");
    uint8_t half_hdr[2] = { 0x01u, 0x00u };
    CHECK(write(sv[1], half_hdr, sizeof(half_hdr)) == 2, "write 2B partial header");
    t0 = mono_ms();
    rc = dijun_prop_handle_client(&pctx, sv[0], NULL, NULL);
    dt = mono_ms() - t0;
    CHECK(rc < 0 && dt < 450ull,
          "Prev-2 P1-05: partial-header stalled property client bounded timeout");
    close(sv[0]);
    close(sv[1]);

    /* 1c. Valid SETPROP2 framed request succeeds immediately and updates prop area */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0, "socketpair valid");
    const char *k = "vendor.dijun.p105.test";
    const char *v = "ok_bounded";
    uint32_t cmd = DIJUN_PROP_MSG_SETPROP2;
    uint32_t klen = (uint32_t)strlen(k);
    uint32_t vlen = (uint32_t)strlen(v);
    uint8_t pkt[128];
    size_t off = 0u;
    memcpy(pkt + off, &cmd, 4u);  off += 4u;
    memcpy(pkt + off, &klen, 4u); off += 4u;
    memcpy(pkt + off, k, klen);   off += klen;
    memcpy(pkt + off, &vlen, 4u); off += 4u;
    memcpy(pkt + off, v, vlen);   off += vlen;
    CHECK(write(sv[1], pkt, off) == (ssize_t)off, "write valid SETPROP2");
    CHECK(dijun_prop_handle_client(&pctx, sv[0], NULL, NULL) == 0, "valid SETPROP2 handled ok");
    uint32_t rep = 0xFFFFFFFFu;
    CHECK(read(sv[1], &rep, 4u) == 4 && rep == DIJUN_PROP_SUCCESS, "SETPROP2 replied SUCCESS");
    char got[96] = {0};
    CHECK(dijun_prop_get(&pctx, k, got, sizeof(got)) == (int)strlen(v) && strcmp(got, v) == 0,
          "SETPROP2 persisted key/value in prop area");
    close(sv[0]);
    close(sv[1]);

    dijun_prop_close(&pctx);
    char f1[320], f2[320], f3[320];
    snprintf(f1, sizeof(f1), "%s/u:object_r:default_prop:s0", pdir);
    snprintf(f2, sizeof(f2), "%s/properties_serial", pdir);
    snprintf(f3, sizeof(f3), "%s/property_info", pdir);
    (void)unlink(f1); (void)unlink(f2); (void)unlink(f3);
    (void)rmdir(pdir);
}

/* --- Test 2: Prev-2 P1-06 monotonic absolute deadline (zero poll+usleep 2x slowdown) --- */
static void test_prev2_p1_06_monotonic_deadline(const char *tmpdir)
{
    char pdir[256], s1[280], s2[280];
    snprintf(pdir, sizeof(pdir), "%s/prop_p106_%d", tmpdir, (int)getpid());
    (void)mkdir(pdir, 0750);
    snprintf(s1, sizeof(s1), "%s/ps1", pdir);
    snprintf(s2, sizeof(s2), "%s/ps2", pdir);

    struct dijun_prop_ctx pctx;
    CHECK(dijun_prop_init(&pctx, pdir) == 0, "p106 prop init");
    CHECK(dijun_prop_open_sockets(&pctx, s1, s2) == 0, "p106 open prop sockets");

    /* 2a. wait_brief_with_props(160ms) with open poll sockets MUST finish near 160ms (< 260ms, NOT 320ms+) */
    pid_t cpid = fork();
    CHECK(cpid >= 0, "fork sleeper child");
    if (cpid == 0) {
        sleep(2);
        _exit(0);
    }
    uint64_t t0 = mono_ms();
    int wrc = dijun_sidecar_wait_brief_with_props_for_test(&pctx, cpid, 160u);
    uint64_t dt = mono_ms() - t0;
    (void)kill(cpid, SIGKILL);
    (void)waitpid(cpid, NULL, 0);
    CHECK(wrc == -ETIMEDOUT && dt >= 140ull && dt < 260ull,
          "Prev-2 P1-06: wait_brief_with_props respects monotonic deadline without 2x poll+sleep drag");

    /* 2b. wait_file_ready_with_props(150ms) on missing file MUST finish near 150ms (< 250ms) */
    char missing[320];
    snprintf(missing, sizeof(missing), "%s/never_created.flag", pdir);
    unsigned int rep_el = 0u;
    t0 = mono_ms();
    int frc = dijun_sidecar_wait_file_ready_with_props_for_test(&pctx, missing, 0, 150u, &rep_el);
    dt = mono_ms() - t0;
    CHECK(frc == -ETIMEDOUT && dt >= 130ull && dt < 250ull && rep_el >= 130u && rep_el < 250u,
          "Prev-2 P1-06: wait_file_ready_with_props respects monotonic deadline without 2x drag");

    dijun_prop_close(&pctx);
    (void)unlink(s1); (void)unlink(s2);
    char f1[320], f2[320], f3[320];
    snprintf(f1, sizeof(f1), "%s/u:object_r:default_prop:s0", pdir);
    snprintf(f2, sizeof(f2), "%s/properties_serial", pdir);
    snprintf(f3, sizeof(f3), "%s/property_info", pdir);
    (void)unlink(f1); (void)unlink(f2); (void)unlink(f3);
    (void)rmdir(pdir);
}

/* --- Test 3: W6 P0-02 Dual-Runtime Startup Boundary Audit --- */
static void test_w6_p0_02_dual_runtime_cfg_audit(const char *bsp_root)
{
    char p_spat_cfg[512], p_lhdc_cfg[512], p_init_c[512];
    snprintf(p_spat_cfg, sizeof(p_spat_cfg), "%s/bsp/sidecar-init/configs/init.dijun.spatializer_ht.cfg", bsp_root);
    snprintf(p_lhdc_cfg, sizeof(p_lhdc_cfg), "%s/bsp/audio-bt-dac/src/lhdcv5_avdtp_proxy/configs/init.dijun.lhdcv5_proxy.cfg", bsp_root);
    snprintf(p_init_c, sizeof(p_init_c), "%s/bsp/sidecar-init/dijun_sidecar_init.c", bsp_root);

    char *spat_cfg = read_text_file(p_spat_cfg);
    CHECK(spat_cfg != NULL, "read init.dijun.spatializer_ht.cfg");
    if (spat_cfg) {
        CHECK(strstr(spat_cfg, "/vendor/bin/dijun_spatializer_worker") == NULL &&
              strstr(spat_cfg, "/vendor/bin/dijun_ht_daemon") == NULL,
              "W6 P0-02: host OHOS .cfg launches ZERO Bionic PIE spatializer/ht binaries");
        free(spat_cfg);
    }

    char *lhdc_cfg = read_text_file(p_lhdc_cfg);
    CHECK(lhdc_cfg != NULL, "read init.dijun.lhdcv5_proxy.cfg");
    if (lhdc_cfg) {
        CHECK(strstr(lhdc_cfg, "dijun_lhdcv5_proxy_ctl") == NULL,
              "W6 P0-02: self-test-only dijun_lhdcv5_proxy_ctl removed from production boot .cfg");
        free(lhdc_cfg);
    }

    char *init_c = read_text_file(p_init_c);
    CHECK(init_c != NULL, "read dijun_sidecar_init.c");
    if (init_c) {
        const char *piv = strstr(init_c, "step6_pivot_root");
        const char *spw = strstr(init_c, "/vendor/bin/dijun_spatializer_worker");
        const char *htd = strstr(init_c, "/vendor/bin/dijun_ht_daemon");
        CHECK(piv != NULL && spw != NULL && htd != NULL,
              "W6 P0-02: dijun_sidecar_init.c supervises Bionic PIE spatializer_worker and ht_daemon inside Sidecar");
        free(init_c);
    }
}

int main(int argc, char **argv)
{
    const char *tmpdir = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    const char *bsp_root = (argc > 2 && argv[2][0]) ? argv[2] : ".";
    int fd0 = count_open_fds();
    test_prev2_p1_05_prop_client_nonblocking(tmpdir);
    test_prev2_p1_06_monotonic_deadline(tmpdir);
    test_w6_p0_02_dual_runtime_cfg_audit(bsp_root);
    int fd1 = count_open_fds();
    int fd_delta = fd1 - fd0;
    CHECK(fd_delta == 0, "strict fd_delta == 0");
    printf("TEST_R4P10_S2_SIDECAR_P1_RUNTIME pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
