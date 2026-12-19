/* SPDX-License-Identifier: Apache-2.0
 * test_r5_day0_sidecar_fastpath.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * regression tests for R5 Day-0 Ring-A dijun_sidecar_init fixes:
 *   T1: Missing /dev/snd/controlC0 + pcmC0D* does NOT stall 5000ms (returns <100ms when 6 core nodes exist).
 *   T2: Delayed core node (tee0/teepriv0) converges cleanly and missing core nodes obey bounded cap.
 *   T3: keymint.v1 path spelling fixed (zero km.v1 leftovers), wait_file_ready_with_props serves
 *       SETPROP2 concurrently during keymint.v1 handoff, and launch_stage_workloads ordering verified.
 *   T4: 4-thread TSan concurrency stress + strict fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_prop_area.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

extern unsigned dijun_sidecar_wait_early_core_devs_for_test(const char *dev_root, unsigned max_wait_ms);
extern const char *dijun_sidecar_keymint_sock_path_for_test(void);
extern int dijun_sidecar_wait_file_ready_with_props_for_test(struct dijun_prop_ctx *pctx,
                                                             const char *ready_path,
                                                             pid_t watch_pid,
                                                             unsigned int max_ms,
                                                             unsigned int *out_elapsed_ms);

static int g_pass = 0;
static int g_fail = 0;

#define SCHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); \
    } \
} while (0)

static uint64_t mono_ms_t(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms_t(unsigned ms)
{
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&req, &req) != 0 && errno == EINTR) {
    }
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static void mkdir_p_t(const char *path)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void touch_file_t(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) close(fd);
}

static char *read_all_text_t(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    if (fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return NULL; }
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

/* T1: Missing /dev/snd/controlC0 + pcmC0D* does NOT stall 5000ms */
static void test_t1_snd_decoupled_fast_return(const char *td)
{
    char devdir[256], p[320];
    snprintf(devdir, sizeof(devdir), "%s/t1_dev", td);
    mkdir_p_t(devdir);

    static const char *const k_core[] = {
        "app_router_hal", "direct_channel",
        "xring_audio_cal", "xring_audio_tool",
        "tee0", "teepriv0"
    };
    for (size_t i = 0; i < sizeof(k_core) / sizeof(k_core[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", devdir, k_core[i]);
        touch_file_t(p);
    }

    /* Deliberately leave /dev/snd completely absent (mimics 6.18.67-4k fs stage) */
    uint64_t t0 = mono_ms_t();
    unsigned waited = dijun_sidecar_wait_early_core_devs_for_test(devdir, 1500u);
    uint64_t dt = mono_ms_t() - t0;
    SCHECK(waited < 100u && dt < 100ULL,
           "T1 missing /dev/snd/controlC0 does NOT block (returns <100ms, never 5000ms)");

    for (size_t i = 0; i < sizeof(k_core) / sizeof(k_core[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", devdir, k_core[i]);
        (void)unlink(p);
    }
    (void)rmdir(devdir);
}

struct delayed_node_arg {
    char p1[320];
    char p2[320];
    unsigned delay_ms;
};

static void *delayed_node_thread(void *vp)
{
    struct delayed_node_arg *a = (struct delayed_node_arg *)vp;
    sleep_ms_t(a->delay_ms);
    touch_file_t(a->p1);
    touch_file_t(a->p2);
    return NULL;
}

/* T2: Delayed core node converges early; missing node respects bounded cap */
static void test_t2_delayed_core_and_bounded_cap(const char *td)
{
    char devdir[256], p[320];
    snprintf(devdir, sizeof(devdir), "%s/t2_dev", td);
    mkdir_p_t(devdir);

    static const char *const k_pre[] = {
        "app_router_hal", "direct_channel", "xring_audio_cal", "xring_audio_tool"
    };
    for (size_t i = 0; i < sizeof(k_pre) / sizeof(k_pre[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", devdir, k_pre[i]);
        touch_file_t(p);
    }

    struct delayed_node_arg arg;
    snprintf(arg.p1, sizeof(arg.p1), "%s/tee0", devdir);
    snprintf(arg.p2, sizeof(arg.p2), "%s/teepriv0", devdir);
    (void)unlink(arg.p1);
    (void)unlink(arg.p2);
    arg.delay_ms = 80u;

    pthread_t th;
    SCHECK(pthread_create(&th, NULL, delayed_node_thread, &arg) == 0, "T2 spawn delayed tee node thread");
    uint64_t t0 = mono_ms_t();
    unsigned waited = dijun_sidecar_wait_early_core_devs_for_test(devdir, 1500u);
    uint64_t dt = mono_ms_t() - t0;
    pthread_join(th, NULL);
    SCHECK(waited >= 60u && waited < 500u && dt < 500ULL,
           "T2 delayed tee0/teepriv0 exits immediately upon readiness (<500ms)");

    /* Missing node cap test */
    (void)unlink(arg.p1);
    t0 = mono_ms_t();
    waited = dijun_sidecar_wait_early_core_devs_for_test(devdir, 120u);
    dt = mono_ms_t() - t0;
    SCHECK(waited >= 100u && waited < 400u && dt < 400ULL,
           "T2 permanently missing core node honors bounded cap (~120ms)");

    for (size_t i = 0; i < sizeof(k_pre) / sizeof(k_pre[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", devdir, k_pre[i]);
        (void)unlink(p);
    }
    (void)unlink(arg.p2);
    (void)rmdir(devdir);
}

struct handoff_client_arg {
    char prop_sock[108];
    char km_file[320];
    int setprop_rc;
};

static int send_all_t(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0u;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        off += (size_t)n;
    }
    return 0;
}

static void *handoff_setprop_thread(void *vp)
{
    struct handoff_client_arg *a = (struct handoff_client_arg *)vp;
    sleep_ms_t(30u);

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
        struct sockaddr_un sa;
        memset(&sa, 0, sizeof(sa));
        sa.sun_family = AF_UNIX;
        snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", a->prop_sock);
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
            const char *k = "ro.boot.verifiedbootstate";
            const char *v = "orange";
            uint32_t cmd = DIJUN_PROP_MSG_SETPROP2;
            uint32_t kl = (uint32_t)strlen(k);
            uint32_t vl = (uint32_t)strlen(v);
            int32_t st = -1;
            if (send_all_t(fd, &cmd, 4u) == 0 &&
                send_all_t(fd, &kl, 4u) == 0 &&
                send_all_t(fd, k, kl) == 0 &&
                send_all_t(fd, &vl, 4u) == 0 &&
                send_all_t(fd, v, vl) == 0 &&
                recv(fd, &st, sizeof(st), 0) == (ssize_t)sizeof(st) &&
                st == 0) {
                a->setprop_rc = 0;
            }
        }
        close(fd);
    }

    sleep_ms_t(30u);
    touch_file_t(a->km_file);
    return NULL;
}

/* T3: keymint.v1 path spelling, property servicing during handoff, and source order checks */
static void test_t3_keymint_spelling_and_launch_order(const char *td, const char *bsp_root)
{
    const char *km_path = dijun_sidecar_keymint_sock_path_for_test();
    SCHECK(km_path != NULL && strcmp(km_path, "/dev/unix/socket/dijun/keymint.v1") == 0,
           "T3 SIDECAR_KEYMINT_SOCK_PATH is exact /dev/unix/socket/dijun/keymint.v1");

    /* Live handoff with concurrent SETPROP2 */
    char pdir[200], s1[108], s2[108], kmf[320];
    snprintf(pdir, sizeof(pdir), "%s/t3p", td);
    mkdir_p_t(pdir);
    snprintf(s1, sizeof(s1), "%s/ps1", pdir);
    snprintf(s2, sizeof(s2), "%s/ps2", pdir);
    snprintf(kmf, sizeof(kmf), "%s/keymint.v1", pdir);
    (void)unlink(s1);
    (void)unlink(s2);
    (void)unlink(kmf);

    struct dijun_prop_ctx pctx;
    SCHECK(dijun_prop_init(&pctx, pdir) == 0, "T3 dijun_prop_init ok");
    SCHECK(dijun_prop_open_sockets(&pctx, s1, s2) == 0, "T3 open prop sockets ok");

    struct handoff_client_arg harg;
    memset(&harg, 0, sizeof(harg));
    snprintf(harg.prop_sock, sizeof(harg.prop_sock), "%s", s1);
    snprintf(harg.km_file, sizeof(harg.km_file), "%s", kmf);
    harg.setprop_rc = -1;

    pthread_t th;
    SCHECK(pthread_create(&th, NULL, handoff_setprop_thread, &harg) == 0, "T3 spawn setprop+km thread");
    unsigned int elapsed = 0u;
    int wrc = dijun_sidecar_wait_file_ready_with_props_for_test(&pctx, kmf, 0, 400u, &elapsed);
    pthread_join(th, NULL);

    char got[64] = {0};
    SCHECK(wrc == 0 && elapsed < 350u, "T3 keymint.v1 handoff converged promptly");
    SCHECK(harg.setprop_rc == 0, "T3 concurrent sc_hw_ctl SETPROP2 succeeded during handoff");
    SCHECK(dijun_prop_get(&pctx, "ro.boot.verifiedbootstate", got, sizeof(got)) > 0 &&
           strcmp(got, "orange") == 0,
           "T3 prop persisted during handoff wait");

    dijun_prop_close(&pctx);
    (void)unlink(s1);
    (void)unlink(s2);
    (void)unlink(kmf);
    char f1[320], f2[320], f3[320];
    snprintf(f1, sizeof(f1), "%s/u:object_r:default_prop:s0", pdir);
    snprintf(f2, sizeof(f2), "%s/properties_serial", pdir);
    snprintf(f3, sizeof(f3), "%s/property_info", pdir);
    (void)unlink(f1); (void)unlink(f2); (void)unlink(f3);
    (void)rmdir(pdir);

    /* Static source audit on dijun_sidecar_init.c */
    if (bsp_root && bsp_root[0]) {
        char src_p[512];
        snprintf(src_p, sizeof(src_p), "%s/bsp/sidecar-init/dijun_sidecar_init.c", bsp_root);
        char *src = read_all_text_t(src_p);
        SCHECK(src != NULL, "T3 read dijun_sidecar_init.c");
        if (src) {
            SCHECK(strstr(src, "km.v1") == NULL, "T3 ZERO km.v1 typo leftovers in dijun_sidecar_init.c");
            SCHECK(strstr(src, "mount(\"/dev/snd\", pbuf, NULL, MS_BIND, NULL)") != NULL,
                   "T3 /dev/snd directory MS_BIND preserved");
            SCHECK(strstr(src, "sync_dynamic_audio_nodes();") != NULL,
                   "T3 sync_dynamic_audio_nodes() main loop hook preserved");

            const char *fn = strstr(src, "static void launch_stage_workloads(");
            SCHECK(fn != NULL, "T3 locate launch_stage_workloads");
            if (fn) {
                const char *p_tee  = strstr(fn, "\"/vendor/bin/tee-supplicant\"");
                const char *p_sec  = strstr(fn, "\"/vendor/bin/dijun_sec_fp_bridge\"");
                const char *p_susp = strstr(fn, "launch_suspend_stub_and_wait(pctx, lst);");
                const char *p_thrm = strstr(fn, "\"/vendor/bin/dijun_sidecar_thermal_stub\"");
                const char *p_aud  = strstr(fn, "\"/vendor/bin/hw/android.hardware.audio.service-aidl\"");
                const char *p_fpb  = strstr(fn, "\"/vendor/bin/dijun_fp_sidecar_bridge\"");
                SCHECK(p_tee && p_sec && p_susp && p_thrm && p_aud && p_fpb,
                       "T3 all workload launch markers present");
                if (p_tee && p_sec && p_susp && p_thrm && p_aud && p_fpb) {
                    SCHECK(p_tee < p_sec && p_sec < p_susp,
                           "T3 tee-supplicant + dijun_sec_fp_bridge launched BEFORE suspend_stub");
                    SCHECK(p_susp < p_thrm && p_thrm < p_aud,
                           "T3 suspend_stub -> thermal_stub -> audio.service-aidl order preserved");
                    SCHECK(p_sec < p_fpb,
                           "T3 dijun_sec_fp_bridge precedes dijun_fp_sidecar_bridge handoff");
                }
            }
            free(src);
        }
    }
}

struct mt_dev_arg {
    const char *devdir;
    int bad;
};

static void *mt_dev_worker(void *vp)
{
    struct mt_dev_arg *a = (struct mt_dev_arg *)vp;
    for (int i = 0; i < 16; i++) {
        unsigned w = dijun_sidecar_wait_early_core_devs_for_test(a->devdir, 500u);
        if (w >= 100u) a->bad++;
    }
    return NULL;
}

static void test_t4_mt_stress(const char *td)
{
    char devdir[256], p[320];
    snprintf(devdir, sizeof(devdir), "%s/t4_dev", td);
    mkdir_p_t(devdir);
    static const char *const k_core[] = {
        "app_router_hal", "direct_channel",
        "xring_audio_cal", "xring_audio_tool",
        "tee0", "teepriv0"
    };
    for (size_t i = 0; i < sizeof(k_core) / sizeof(k_core[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", devdir, k_core[i]);
        touch_file_t(p);
    }

    pthread_t ths[4];
    struct mt_dev_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].devdir = devdir;
        args[i].bad = 0;
        SCHECK(pthread_create(&ths[i], NULL, mt_dev_worker, &args[i]) == 0, "T4 spawn worker");
    }
    int bad = 0;
    for (int i = 0; i < 4; i++) {
        pthread_join(ths[i], NULL);
        bad += args[i].bad;
    }
    SCHECK(bad == 0, "T4 4-thread x 16 concurrent early-dev checks 0 stalls");

    for (size_t i = 0; i < sizeof(k_core) / sizeof(k_core[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", devdir, k_core[i]);
        (void)unlink(p);
    }
    (void)rmdir(devdir);
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    const char *bsp_root = (argc > 2 && argv[2][0]) ? argv[2] : "";
    char td[80];
    snprintf(td, sizeof(td), "%s/r5sc_%ld", base, (long)getpid());
    mkdir_p_t(td);

    int fd0 = count_open_fds();
    test_t1_snd_decoupled_fast_return(td);
    test_t2_delayed_core_and_bounded_cap(td);
    test_t3_keymint_spelling_and_launch_order(td, bsp_root);
    test_t4_mt_stress(td);
    (void)rmdir(td);

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    SCHECK(fd_delta == 0, "strict fd_delta == 0");

    printf("TEST_R5_DAY0_SIDECAR_FASTPATH pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
