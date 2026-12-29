/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_b000029_t4_torch_writeback.c - 3-Mode Host Regression Suite (Normal / ASan+UBSan+LSan / TSan)
 * for b000029 Track 4 Item 1:
 *   - dijun_ctrl_agent.c:7388 external torch state writeback across 1%-100% (6-250 mA/ch)
 *   - Smooth gamma/linear consistency below 42% (no 45 mA flat clamp, single-ch <= 250 mA, total <= 500 mA)
 *   - torch_hw.state (hw_led1_ma/hw_led2_ma/hw_ma) + torch_state.conf (remembered_per_ch_ma) synced on
 *     external level update & OFF
 *   - C12j anti-pullback preserved on opaque click-ON (hint=255 / hint=0)
 *   - power_owner=agent protected against stale external powered=0
 *   - Thread safety under TSan & zero FD leak
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_ctrl_agent.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[T4_CTRL_TORCH_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    while (readdir(d) != NULL) n++;
    closedir(d);
    return n - 3;
}

static int write_text(const char *path, const char *txt) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(txt);
    ssize_t n = write(fd, txt, len);
    close(fd);
    return (n == (ssize_t)len) ? 0 : -1;
}

static int read_text(const char *path, char *out, size_t cap) {
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, cap - 1U);
    close(fd);
    if (n < 0) return -1;
    out[n] = '\0';
    return (int)n;
}

static uint32_t parse_u32_key(const char *txt, const char *key, uint32_t fallback) {
    size_t klen = strlen(key);
    const char *p = txt;
    while (p && *p) {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            return (uint32_t)strtoul(p + klen + 1U, NULL, 10);
        }
        p = strchr(p, '\n');
        if (p) p++;
    }
    return fallback;
}

static void read_host_boot_id(char *out, size_t cap) {
    out[0] = '\0';
    if (read_text("/proc/sys/kernel/random/boot_id", out, cap) > 0) {
        size_t n = strlen(out);
        while (n > 0U && (out[n - 1U] == '\n' || out[n - 1U] == '\r' || out[n - 1U] == ' ')) {
            out[--n] = '\0';
        }
    }
}

/* Exact CameraDaemon SetFlashlight_V1_2 -> torch_ext_power.state linear hint:
 * matches dijun_torch_decide_v12_transition() verbatim:
 *   ratio >= 0.999 -> ext_level_0_255 = 255u (100% full scale)
 *   otherwise      -> clamp(round(ratio * 254.0), 1, 254). */
static uint32_t per_ch_ma_to_ext_hint(uint32_t per_ch_ma) {
    double ratio = (double)per_ch_ma / 250.0;
    if (ratio >= 0.999) return 255U;
    uint32_t hint = (uint32_t)llround(ratio * 254.0);
    if (hint < 1U) hint = 1U;
    if (hint > 254U) hint = 254U;
    return hint;
}

typedef struct {
    dijun_ctrl_server_t *srv;
    int fails;
} tsan_worker_ctx_t;

static void *tsan_worker_fn(void *arg) {
    tsan_worker_ctx_t *w = (tsan_worker_ctx_t *)arg;
    const uint32_t mas[] = { 6U, 15U, 28U, 41U, 120U, 250U };
    for (int i = 0; i < 20; ++i) {
        uint32_t hint = per_ch_ma_to_ext_hint(mas[(size_t)i % 6U]);
        dijun_torch_solution_t sol;
        memset(&sol, 0, sizeof(sol));
        if (dijun_ctrl_server_handle_external_torch_transition(w->srv, 1, hint, &sol) != 0) {
            w->fails++;
        }
        if (sol.led1_ma > 250U || sol.led2_ma > 250U || sol.eff_total_ma > 500U) {
            w->fails++;
        }
    }
    return NULL;
}

int main(void) {
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    char tmpl[512];
    if (base_tmp && base_tmp[0] == '/') {
        snprintf(tmpl, sizeof(tmpl), "%s/dijun_t4_ctrl_XXXXXX", base_tmp);
    } else {
        snprintf(tmpl, sizeof(tmpl), "./.dijun_t4_ctrl_XXXXXX");
    }
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "T0: mkdtemp sandbox ok");
    if (!root) return 1;

    char sys_root[192];
    char flash_dir[224];
    char therm_dir[224];
    char tz0_dir[256];
    char vendor_dir[192];
    char def_dir[192];
    char lock_path[224];
    char boot_id_path[224];
    char hw_state_path[224];
    char conf_path[224];
    char sock_path[224];
    char real_bid[64];
    read_host_boot_id(real_bid, sizeof(real_bid));

    snprintf(sys_root, sizeof(sys_root), "%s/sys", root);
    snprintf(flash_dir, sizeof(flash_dir), "%s/kernel/xrisp/xrisp_flash", sys_root);
    snprintf(therm_dir, sizeof(therm_dir), "%s/class/thermal", sys_root);
    snprintf(tz0_dir, sizeof(tz0_dir), "%s/thermal_zone0", therm_dir);
    snprintf(vendor_dir, sizeof(vendor_dir), "%s/vendor_dijun", root);
    snprintf(def_dir, sizeof(def_dir), "%s/def_etc", root);
    snprintf(lock_path, sizeof(lock_path), "%s/dijun_torch.lock", vendor_dir);
    snprintf(boot_id_path, sizeof(boot_id_path), "%s/boot_id", root);
    snprintf(hw_state_path, sizeof(hw_state_path), "%s/torch_hw.state", vendor_dir);
    snprintf(conf_path, sizeof(conf_path), "%s/torch_state.conf", vendor_dir);
    snprintf(sock_path, sizeof(sock_path), "%s/ctrl.sock", root);

    mkdir(sys_root, 0755);
    char kdir[224], xdir[224], cdir[224];
    snprintf(kdir, sizeof(kdir), "%s/kernel", sys_root);
    snprintf(xdir, sizeof(xdir), "%s/kernel/xrisp", sys_root);
    snprintf(cdir, sizeof(cdir), "%s/class", sys_root);
    mkdir(kdir, 0755);
    mkdir(xdir, 0755);
    mkdir(flash_dir, 0755);
    mkdir(cdir, 0755);
    mkdir(therm_dir, 0755);
    mkdir(tz0_dir, 0755);
    mkdir(vendor_dir, 0755);
    mkdir(def_dir, 0755);

    char p_power[256], p_level[256], p_en[256], p_cct[256], tz_type[288], tz_temp[288];
    snprintf(p_power, sizeof(p_power), "%s/xrisp_flash_power", flash_dir);
    snprintf(p_level, sizeof(p_level), "%s/xrisp_flash_torch_curr", flash_dir);
    snprintf(p_en, sizeof(p_en), "%s/xrisp_flash_torch_en", flash_dir);
    snprintf(p_cct, sizeof(p_cct), "%s/xrisp_flash_cct_mode", flash_dir);
    snprintf(tz_type, sizeof(tz_type), "%s/type", tz0_dir);
    snprintf(tz_temp, sizeof(tz_temp), "%s/temp", tz0_dir);

    write_text(p_power, "0\n");
    write_text(p_level, "0\n");
    write_text(p_en, "0\n");
    write_text(p_cct, "0\n");
    write_text(tz_type, "flash_therm\n");
    write_text(tz_temp, "34000\n");
    write_text(boot_id_path, real_bid[0] ? real_bid : "11111111-2222-3333-4444-555555555555");

    const int fd_start = count_open_fds();

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vendor_dir);
    snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", def_dir);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sys_root);
    snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s", lock_path);
    snprintf(cfg.boot_id_path, sizeof(cfg.boot_id_path), "%s", boot_id_path);
    cfg.enable_ext_torch_inotify = 0;

    int lfd = dijun_ctrl_bind_unix_socket(sock_path, 0600);
    CHECK(lfd >= 0, "T1a: bind unix socket ok");
    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    CHECK(srv != NULL, "T1b: dijun_ctrl_server_create ok");
    if (!srv) return 1;

    /* 1. Sweep full 1%..100% per-channel mA (6..250 mA/ch), including dense <=42% points (6..41 mA/ch) */
    const uint32_t target_mas[] = { 6U, 10U, 16U, 24U, 33U, 41U, 59U, 125U, 190U, 250U };
    uint32_t prev_ch_ma = 0U;
    uint32_t ch_ma_min = 0U;
    uint32_t ch_ma_42 = 0U;
    for (size_t i = 0; i < sizeof(target_mas) / sizeof(target_mas[0]); ++i) {
        uint32_t req_ch = target_mas[i];
        uint32_t hint = per_ch_ma_to_ext_hint(req_ch);
        dijun_torch_solution_t sol;
        memset(&sol, 0, sizeof(sol));
        int rc = dijun_ctrl_server_handle_external_torch_transition(srv, 1, hint, &sol);
        CHECK(rc == 0, "T2a: external torch transition rc==0");

        char hw_buf[512], conf_buf[1024];
        CHECK(read_text(hw_state_path, hw_buf, sizeof(hw_buf)) > 0, "T2b: torch_hw.state written");
        CHECK(read_text(conf_path, conf_buf, sizeof(conf_buf)) > 0, "T2c: torch_state.conf written");

        uint32_t hw_pw = parse_u32_key(hw_buf, "hw_powered", 99U);
        uint32_t hw_tot = parse_u32_key(hw_buf, "hw_ma", 0U);
        uint32_t hw_l1 = parse_u32_key(hw_buf, "hw_led1_ma", 0U);
        uint32_t hw_l2 = parse_u32_key(hw_buf, "hw_led2_ma", 0U);
        uint32_t rem_ch = parse_u32_key(conf_buf, "remembered_per_ch_ma", 0U);
        CHECK(hw_pw == 1U, "T2d: hw_powered == 1");
        CHECK(strstr(hw_buf, "power_owner=system") != NULL, "T2e: power_owner == system");
        CHECK(strstr(hw_buf, "mono_ms=") != NULL, "T2e2: torch_hw.state persists monotonic mono_ms");
        CHECK(hw_l1 >= 6U && hw_l1 <= 250U && hw_l2 >= 6U && hw_l2 <= 250U,
              "T2f: hw_led1_ma & hw_led2_ma strictly within [6, 250] mA/ch");
        CHECK(hw_tot >= 12U && hw_tot <= 500U && hw_tot == sol.eff_total_ma,
              "T2f2: hw_ma total strictly within [12, 500] mA");
        CHECK(sol.led1_ma == hw_l1 && sol.led2_ma == hw_l2,
              "T2g: sol.led1_ma/led2_ma match torch_hw.state");
        CHECK(rem_ch == hw_l1, "T2h: remembered_per_ch_ma matches hw_led1_ma");
        int diff = (int)hw_l1 - (int)req_ch;
        if (diff < 0) diff = -diff;
        CHECK(diff <= 3, "T2h2: synced per-ch mA tracks requested target within <=3 mA (zero step)");
        if (i > 0U) {
            CHECK(hw_l1 > prev_ch_ma, "T2i: hw_led1_ma strictly increasing across sweep (zero flat plateau)");
        }
        if (req_ch == 6U) ch_ma_min = hw_l1;
        if (req_ch == 41U) ch_ma_42 = hw_l1;
        prev_ch_ma = hw_l1;
    }
    CHECK(ch_ma_min == 6U, "T2j: 1% resolves to exact 6 mA/ch (zero 45mA clamp)");
    CHECK(ch_ma_42 >= 39U && ch_ma_42 <= 43U, "T2k: 42% resolves ~41 mA/ch (strictly below old 45mA clamp)");
    CHECK(ch_ma_42 > ch_ma_min + 30U, "T2l: 1%..42% spans wide dynamic brightness range");
    CHECK(prev_ch_ma == 250U, "T2m: 100% caps at 250 mA/ch (never 500u single-ch)");
    CHECK(dijun_ctrl_server_is_torch_active(srv) == 1, "T2n: thermal monitor armed while external torch ON");

    /* 2. External OFF syncs torch_hw.state hw_powered=0 & disarms active monitor */
    {
        dijun_torch_solution_t sol;
        memset(&sol, 0, sizeof(sol));
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv, 0, 0U, &sol) == 0,
              "T3a: external torch OFF rc==0");
        CHECK(dijun_ctrl_server_is_torch_active(srv) == 0, "T3b: torch_active cleared after OFF");
        char hw_buf[512];
        CHECK(read_text(hw_state_path, hw_buf, sizeof(hw_buf)) > 0, "T3c: torch_hw.state readable");
        CHECK(parse_u32_key(hw_buf, "hw_powered", 99U) == 0U, "T3d: hw_powered == 0 after OFF");
    }

    /* 3. External OFF clears live hw_powered=1 owner=system even when srv was inactive */
    {
        char live_hw[256];
        snprintf(live_hw, sizeof(live_hw),
                 "hw_powered=1\npower_owner=system\nhw_level=120\nhw_ma=110\n"
                 "hw_led1_ma=55\nhw_led2_ma=55\nboot_id=%s\n",
                 real_bid);
        write_text(hw_state_path, live_hw);
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv, 0, 0U, NULL) == 0,
              "T4a: external OFF when inactive clears system owner");
        char hw_buf[512];
        read_text(hw_state_path, hw_buf, sizeof(hw_buf));
        CHECK(parse_u32_key(hw_buf, "hw_powered", 99U) == 0U,
              "T4b: hw_powered cleared to 0 for system owner");
    }

    /* 4. Stale external OFF does NOT clobber power_owner=agent */
    {
        char agent_hw[256];
        snprintf(agent_hw, sizeof(agent_hw),
                 "hw_powered=1\npower_owner=agent\nhw_level=180\nhw_ma=236\n"
                 "hw_led1_ma=118\nhw_led2_ma=118\nboot_id=%s\n",
                 real_bid);
        write_text(hw_state_path, agent_hw);
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv, 0, 0U, NULL) == 0,
              "T5a: external OFF with agent owner returns 0");
        char hw_buf[512];
        read_text(hw_state_path, hw_buf, sizeof(hw_buf));
        CHECK(parse_u32_key(hw_buf, "hw_powered", 0U) == 1U &&
              strstr(hw_buf, "power_owner=agent") != NULL,
              "T5b: power_owner=agent preserved against stale external OFF");
    }

    /* 5. Real 100% slider writeback (hint=255 while active) vs C12j OFF->ON opaque click restore */
    {
        /* 5a: Ensure clean OFF -> arm 59 mA/ch active -> explicit drag to 100% (hint=255) MUST reach 250 mA/ch! */
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv, 0, 0U, NULL) == 0,
              "T6-pre: reset OFF before 59%->100% test");
        dijun_torch_solution_t sol1, sol2, sol3;
        memset(&sol1, 0, sizeof(sol1));
        memset(&sol2, 0, sizeof(sol2));
        memset(&sol3, 0, sizeof(sol3));
        uint32_t h59 = per_ch_ma_to_ext_hint(59U);
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv, 1, h59, &sol1) == 0 &&
              sol1.led1_ma >= 57U && sol1.led1_ma <= 61U,
              "T6a: arm 59 mA/ch active");
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv, 1, 255U, &sol2) == 0 &&
              sol2.level == 255U && sol2.led1_ma == 250U && sol2.led2_ma == 250U &&
              sol2.eff_total_ma == 500U,
              "T6b: explicit 100% drag (hint=255 while active) syncs to 250 mA/ch without dropping step");
        char hw_buf[512], conf_buf[1024];
        read_text(hw_state_path, hw_buf, sizeof(hw_buf));
        read_text(conf_path, conf_buf, sizeof(conf_buf));
        CHECK(parse_u32_key(hw_buf, "hw_led1_ma", 0U) == 250U &&
              parse_u32_key(hw_buf, "hw_led2_ma", 0U) == 250U &&
              parse_u32_key(hw_buf, "hw_ma", 0U) == 500U &&
              parse_u32_key(conf_buf, "remembered_per_ch_ma", 0U) == 250U &&
              parse_u32_key(conf_buf, "remembered_level", 0U) == 255U,
              "T6c: torch_hw.state + torch_state.conf accurately persist 100% (250 mA/ch, level=255)");

        /* 5b: OFF -> ON opaque click (hint=255) STILL restores remembered brightness (C12j anti-blast) */
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv, 1, h59, &sol1) == 0,
              "T6d: set remembered brightness back to ~59 mA/ch");
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv, 0, 0U, NULL) == 0,
              "T6e: turn OFF cleanly");
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv, 1, 255U, &sol3) == 0 &&
              sol3.led1_ma == sol1.led1_ma && sol3.led1_ma < 100U,
              "T6f: OFF->ON opaque click (hint=255) restores remembered ~59 mA/ch (NOT 250 mA/ch)");
        CHECK(dijun_ctrl_server_handle_external_torch_transition(srv, 0, 0U, NULL) == 0,
              "T6g: clean OFF after C12j restore check");
    }

    /* 6. Concurrent TSan stress on external writeback */
    {
        tsan_worker_ctx_t w1 = { srv, 0 }, w2 = { srv, 0 };
        pthread_t t1, t2;
        CHECK(pthread_create(&t1, NULL, tsan_worker_fn, &w1) == 0, "T7a: pthread_create t1");
        CHECK(pthread_create(&t2, NULL, tsan_worker_fn, &w2) == 0, "T7b: pthread_create t2");
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        CHECK(w1.fails == 0 && w2.fails == 0, "T7c: concurrent external torch writeback zero failures");
    }

    dijun_ctrl_server_destroy(srv);
    const int fd_end = count_open_fds();
    CHECK(fd_end == fd_start, "T8: zero FD leak across ctrl_agent torch writeback tests");

    /* Cleanup sandbox (no recursive-remove) */
    unlink(p_power);
    unlink(p_level);
    unlink(p_en);
    unlink(p_cct);
    rmdir(flash_dir);
    rmdir(xdir);
    rmdir(kdir);
    unlink(tz_type);
    unlink(tz_temp);
    rmdir(tz0_dir);
    rmdir(therm_dir);
    rmdir(cdir);
    rmdir(sys_root);
    unlink(hw_state_path);
    unlink(conf_path);
    unlink(lock_path);
    rmdir(vendor_dir);
    rmdir(def_dir);
    unlink(boot_id_path);
    unlink(sock_path);
    rmdir(root);

    printf("CTRL_AGENT_B000029_T4_TORCH_WRITEBACK pass=%d fail=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
