/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_mod10b_stage1_charger_route.c -- 10B.6 Offline Charger UI & Full Stage-1 Routing Matrix
 * 3-Mode Host C Unit Tests (O2 / ASan+UBSan+LSan / TSan, fd_delta == 0).
 *
 * Covers:
 *   T1. Normal _a and _b boots (zero false trigger to charger or recovery)
 *   T2. Offline charger tokens in cmdline & bootconfig (androidboot.mode=charger,
 *       bootmode=charger, quoted bootconfig, offmode_charging, _a and _b slots)
 *   T3. Adversarial false-trigger rejection (charger2, xbootmode=charger,
 *       androidboot.charger=1, unclosed quote, mode=normal, empty/NULL)
 *   T4. Priority precedence: DJBC > KEY_VOLUMEUP > recovery > charger > normal,
 *       plus slot conflict fail-closed hold
 *   T5. Synthetic valid ANDROID! v4 + LZ4-legacy (02214c18) + newc cpio recovery_b unpack
 *       verifies /run/dijun_recovery_mode == "charger\n" AND corrupt recovery fail-safe fallback
 *   T6. Static source guard: dijun_stage1_main.c passes "--mode=charger" & zero unlink("/dev/kmsg")
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "stage1_router.h"
#include "../common/dijun_boot_ctrl.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_checks = 0;

#define CHECK(cond, fmt, ...)                                              \
    do {                                                                   \
        g_checks++;                                                        \
        if (!(cond)) {                                                     \
            fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, \
                    ##__VA_ARGS__);                                        \
            abort();                                                       \
        }                                                                  \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        n++;
    }
    closedir(d);
    return n - 1;
}

static void rm_tree_safe(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char p[512];
        snprintf(p, sizeof(p), "%s/%s", dir_path, de->d_name);
        struct stat st;
        if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_safe(p);
            (void)rmdir(p);
        } else {
            (void)unlink(p);
        }
    }
    closedir(d);
    (void)rmdir(dir_path);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static size_t append_cpio_entry(uint8_t *dst, size_t cap, size_t off,
                                const char *name, uint32_t mode,
                                const uint8_t *data, size_t dlen)
{
    size_t nlen = strlen(name) + 1U;
    char hdr[111];
    snprintf(hdr, sizeof(hdr),
             "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
             1U, mode, 0U, 0U, 1U, 0U, (unsigned)dlen, 0U, 0U, 0U, 0U, (unsigned)nlen, 0U);
    CHECK(off + 110U + nlen + dlen + 8U <= cap, "cpio buffer overflow");
    memcpy(dst + off, hdr, 110U);
    off += 110U;
    memcpy(dst + off, name, nlen);
    off += nlen;
    while (off & 3U) dst[off++] = 0;
    if (dlen > 0U && data) {
        memcpy(dst + off, data, dlen);
        off += dlen;
        while (off & 3U) dst[off++] = 0;
    }
    return off;
}

/* Build a minimal valid ANDROID! v4 image whose ramdisk is an LZ4-legacy (02214c18) literal block
 * containing a valid newc cpio archive with /init. */
static void build_synthetic_recovery_v4(const char *img_path)
{
    uint8_t cpio[1024];
    memset(cpio, 0, sizeof(cpio));
    static const uint8_t kInitBody[] = "#!/bin/sh\nexit 0\n";
    size_t cpio_len = 0;
    cpio_len = append_cpio_entry(cpio, sizeof(cpio), cpio_len,
                                 "init", S_IFREG | 0755U, kInitBody, sizeof(kInitBody) - 1U);
    cpio_len = append_cpio_entry(cpio, sizeof(cpio), cpio_len,
                                 "TRAILER!!!", 0U, NULL, 0U);

    /* Encode cpio as a single valid LZ4-legacy literal-only block (magic 0x184C2102) */
    uint8_t lz4[1200];
    size_t lpos = 0;
    wr_le32(lz4 + lpos, 0x184C2102U);
    lpos += 4U;
    size_t blk_sz_pos = lpos;
    lpos += 4U;

    size_t blk_start = lpos;
    /* Token: high nibble 15 (lit_len >= 15), low nibble 0 (no match at end of block) */
    CHECK(cpio_len >= 15U && cpio_len < 1000U, "cpio_len range");
    lz4[lpos++] = 0xF0U;
    size_t rem = cpio_len - 15U;
    while (rem >= 255U) {
        lz4[lpos++] = 255U;
        rem -= 255U;
    }
    lz4[lpos++] = (uint8_t)rem;
    memcpy(lz4 + lpos, cpio, cpio_len);
    lpos += cpio_len;
    wr_le32(lz4 + blk_sz_pos, (uint32_t)(lpos - blk_start));

    uint8_t hdr[4096];
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr, "ANDROID!", 8U);
    wr_le32(hdr + 8, 0U);                /* kernel_size = 0 */
    wr_le32(hdr + 12, (uint32_t)lpos);   /* ramdisk_size */
    wr_le32(hdr + 20, 1584U);            /* boot_img_hdr_v4 = 1584 */
    wr_le32(hdr + 40, 4U);               /* header_version = 4 */

    int fd = open(img_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(fd >= 0, "create synthetic recovery img %s", img_path);
    CHECK(write(fd, hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr), "write hdr");
    CHECK(write(fd, lz4, lpos) == (ssize_t)lpos, "write ramdisk");
    close(fd);
}

static void test_t1_normal_ab_and_conflict(void)
{
    stage1_route_plan_t p;

    /* Normal slot _b */
    CHECK(stage1_decide_route(NULL, 0,
                              "console=ttyAMA0 androidboot.slot_suffix=_b",
                              "androidboot.force_normal_boot = \"1\"\n",
                              1, &p) == 0, "normal _b ok");
    CHECK(p.active_slot == STAGE1_SLOT_B && strcmp(p.slot_suffix, "_b") == 0, "slot _b");
    CHECK(p.route == STAGE1_ROUTE_HMOS_MAIN, "normal _b -> HMOS_MAIN");
    CHECK(strcmp(p.recovery_part, "recovery_b") == 0, "recovery_b");

    /* Normal slot _a */
    CHECK(stage1_decide_route(NULL, 0,
                              "console=ttyAMA0 androidboot.slot_suffix=_a",
                              "androidboot.slot_suffix = \"_a\"\n",
                              0, &p) == 0, "normal _a ok");
    CHECK(p.active_slot == STAGE1_SLOT_A && strcmp(p.slot_suffix, "_a") == 0, "slot _a");
    CHECK(p.route == STAGE1_ROUTE_HMOS_MAIN, "normal _a -> HMOS_MAIN");
    CHECK(strcmp(p.recovery_part, "recovery_a") == 0, "recovery_a");

    /* Explicit slot conflict (_a vs _b) -> fail-closed even if charger present! */
    CHECK(stage1_decide_route(NULL, 0,
                              "androidboot.slot_suffix=_a androidboot.mode=charger",
                              "androidboot.slot_suffix = \"_b\"\n",
                              1, &p) == 0, "conflict handled");
    CHECK(p.active_slot == STAGE1_SLOT_UNKNOWN && p.route == STAGE1_ROUTE_FAIL_CLOSED_HOLD,
          "slot conflict fails closed even with mode=charger");

    printf("[PASS] T1 normal_a, normal_b, and slot conflict fail-closed\n");
}

static void test_t2_charger_positive_matrix(void)
{
    stage1_route_plan_t p;

    /* 1. cmdline androidboot.mode=charger on _b */
    CHECK(stage1_decide_route(NULL, 0,
                              "androidboot.slot_suffix=_b androidboot.mode=charger quiet",
                              "", 1, &p) == 0, "cmdline androidboot.mode=charger");
    CHECK(p.route == STAGE1_ROUTE_CHARGER_UI && strcmp(p.slot_suffix, "_b") == 0 &&
          strcmp(p.recovery_part, "recovery_b") == 0 &&
          strcmp(p.reason, "bootconfig_charger_mode") == 0,
          "androidboot.mode=charger -> STAGE1_ROUTE_CHARGER_UI (_b)");

    /* 2. cmdline bootmode=charger on _a */
    CHECK(stage1_decide_route(NULL, 0,
                              "bootmode=charger androidboot.slot_suffix=_a",
                              "", 1, &p) == 0, "cmdline bootmode=charger");
    CHECK(p.route == STAGE1_ROUTE_CHARGER_UI && strcmp(p.slot_suffix, "_a") == 0 &&
          strcmp(p.recovery_part, "recovery_a") == 0,
          "bootmode=charger -> STAGE1_ROUTE_CHARGER_UI (_a)");

    /* 3. bootconfig quoted syntax: androidboot.mode = "charger" */
    CHECK(stage1_decide_route(NULL, 0,
                              "androidboot.slot_suffix=_b",
                              "androidboot.mode = \"charger\"\nandroidboot.hardware = \"dijun\"\n",
                              1, &p) == 0, "bootconfig quoted charger");
    CHECK(p.route == STAGE1_ROUTE_CHARGER_UI, "bootconfig quoted charger -> CHARGER_UI");

    /* 4. Xiaomi/Android offmode_charging alias */
    CHECK(stage1_decide_route(NULL, 0,
                              "androidboot.slot_suffix=_b androidboot.mode=offmode_charging",
                              "", 1, &p) == 0, "offmode_charging");
    CHECK(p.route == STAGE1_ROUTE_CHARGER_UI, "offmode_charging -> CHARGER_UI");

    /* 5. Review Bug 9 regression: Android GKI VAB v4 offline charging emits BOTH
     *    androidboot.force_normal_boot="0" AND androidboot.mode="charger"!
     *    MUST route to CHARGER_UI, NOT be hijacked into RECOVERY_UI! */
    CHECK(stage1_decide_route(NULL, 0,
                              "androidboot.slot_suffix=_b",
                              "androidboot.force_normal_boot = \"0\"\nandroidboot.mode = \"charger\"\n",
                              1, &p) == 0, "GKI VAB v4 force_normal_boot=0 + charger");
    CHECK(p.route == STAGE1_ROUTE_CHARGER_UI && strcmp(p.reason, "bootconfig_charger_mode") == 0,
          "force_normal_boot=0 + mode=charger -> CHARGER_UI (got %d)", (int)p.route);

    /* 6. force_normal_boot="0" ALONE (no charger flag) -> still routes to RECOVERY_UI! */
    CHECK(stage1_decide_route(NULL, 0,
                              "androidboot.slot_suffix=_b",
                              "androidboot.force_normal_boot = \"0\"\n",
                              1, &p) == 0, "force_normal_boot=0 alone");
    CHECK(p.route == STAGE1_ROUTE_RECOVERY_UI && strcmp(p.reason, "bootconfig_recovery_mode") == 0,
          "force_normal_boot=0 alone -> RECOVERY_UI (got %d)", (int)p.route);

    /* 7. Explicit bootconfig bootmode = "recovery" beats charger */
    CHECK(stage1_decide_route(NULL, 0,
                              "androidboot.slot_suffix=_b androidboot.mode=charger",
                              "bootmode = \"recovery\"\n",
                              1, &p) == 0, "explicit bootconfig recovery > charger");
    CHECK(p.route == STAGE1_ROUTE_RECOVERY_UI, "explicit bootconfig recovery beats charger");

    printf("[PASS] T2 offline charger positive matrix (cmdline, bootconfig, GKI VAB v4 fnb=0, _a/_b)\n");
}

static void test_t3_adversarial_false_triggers(void)
{
    static const char *const kBadTexts[] = {
        NULL,
        "",
        "androidboot.mode=normal androidboot.slot_suffix=_b",
        "androidboot.mode=charger2 androidboot.slot_suffix=_b",
        "androidboot.mode=charger_test androidboot.slot_suffix=_b",
        "xandroidboot.mode=charger androidboot.slot_suffix=_b",
        "xbootmode=charger androidboot.slot_suffix=_b",
        "my_bootmode=charger androidboot.slot_suffix=_b",
        "androidboot.charger=1 androidboot.slot_suffix=_b",
        "charger=1 androidboot.slot_suffix=_b",
        "androidboot.mode=\"charger androidboot.slot_suffix=_b",
        "androidboot.mode='charger\" androidboot.slot_suffix=_b",
        "androidboot.mode=\"charger\"extra androidboot.slot_suffix=_b",
        "usb.charger=true androidboot.slot_suffix=_b",
    };

    for (size_t i = 0; i < sizeof(kBadTexts) / sizeof(kBadTexts[0]); ++i) {
        CHECK(stage1_boot_text_requests_charger(kBadTexts[i]) == 0,
              "adversarial case #%zu MUST NOT trigger charger: %s",
              i, kBadTexts[i] ? kBadTexts[i] : "<NULL>");
        if (kBadTexts[i] && strstr(kBadTexts[i], "slot_suffix=_b")) {
            stage1_route_plan_t p;
            CHECK(stage1_decide_route(NULL, 0, kBadTexts[i], "", 1, &p) == 0, "decide ok");
            CHECK(p.route == STAGE1_ROUTE_HMOS_MAIN,
                  "adversarial case #%zu MUST route HMOS_MAIN (got %d)", i, (int)p.route);
        }
    }
    printf("[PASS] T3 14 adversarial false-trigger strings rejected cleanly\n");
}

static void test_t4_priority_precedence(const char *tmp_dir)
{
    char misc_p[256];
    snprintf(misc_p, sizeof(misc_p), "%s/misc_prio.bin", tmp_dir);
    uint8_t z[8192];
    memset(z, 0, sizeof(z));
    int fd = open(misc_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(fd >= 0 && write(fd, z, sizeof(z)) == (ssize_t)sizeof(z), "init misc");
    close(fd);

    stage1_route_plan_t p;

    /* Recovery flag beats charger flag */
    CHECK(stage1_decide_route(misc_p, 0,
                              "androidboot.slot_suffix=_b androidboot.mode=charger bootmode=recovery",
                              "", 1, &p) == 0, "recovery > charger");
    CHECK(p.route == STAGE1_ROUTE_RECOVERY_UI, "recovery beats charger");

    /* KEY_VOLUMEUP beats charger flag */
    CHECK(stage1_decide_route(misc_p, 1,
                              "androidboot.slot_suffix=_b androidboot.mode=charger",
                              "", 1, &p) == 0, "volup > charger");
    CHECK(p.route == STAGE1_ROUTE_RECOVERY_UI && strcmp(p.reason, "key_volumeup_500ms") == 0,
          "volup beats charger");

    /* DJBC fastbootd beats charger flag & consumes one-shot */
    char derr[128] = "";
    CHECK(djbc_write_oneshot(misc_p, DJBC_MODE_FASTBOOTD, NULL, 12345U, derr, sizeof(derr)) == 0,
          "write djbc: %s", derr);
    CHECK(stage1_decide_route(misc_p, 0,
                              "androidboot.slot_suffix=_b androidboot.mode=charger",
                              "", 1, &p) == 0, "djbc > charger");
    CHECK(p.route == STAGE1_ROUTE_FASTBOOTD && p.djbc_consumed == 1, "DJBC fastbootd beats charger");

    /* Next boot after DJBC consumed -> falls through cleanly to charger! */
    CHECK(stage1_decide_route(misc_p, 0,
                              "androidboot.slot_suffix=_b androidboot.mode=charger",
                              "", 1, &p) == 0, "post-djbc charger");
    CHECK(p.route == STAGE1_ROUTE_CHARGER_UI && p.djbc_consumed == 0,
          "after DJBC consumed, routes to CHARGER_UI");

    printf("[PASS] T4 priority order (DJBC > VOLUP > RECOVERY > CHARGER > NORMAL)\n");
}

static void test_t5_recovery_unpack_and_fallback(const char *tmp_dir)
{
    char rec_img[256], bad_img[256], dest_ok[256], dest_bad[256], mode_f[320];
    snprintf(rec_img, sizeof(rec_img), "%s/recovery_v4.img", tmp_dir);
    snprintf(bad_img, sizeof(bad_img), "%s/corrupt_rec.img", tmp_dir);
    snprintf(dest_ok, sizeof(dest_ok), "%s/newroot_ok", tmp_dir);
    snprintf(dest_bad, sizeof(dest_bad), "%s/newroot_bad", tmp_dir);

    build_synthetic_recovery_v4(rec_img);

    /* Valid recovery image -> unpacks and writes "charger\n" to /run/dijun_recovery_mode */
    stage1_route_plan_t p;
    CHECK(stage1_decide_route(NULL, 0,
                              "androidboot.slot_suffix=_b androidboot.mode=charger",
                              "", 1, &p) == 0, "decide charger");
    CHECK(p.route == STAGE1_ROUTE_CHARGER_UI, "route CHARGER_UI");

    char err[128] = "";
    int rc = stage1_prepare_recovery_or_fallback(rec_img, dest_ok, &p, err, sizeof(err));
    CHECK(rc == 0 && p.route == STAGE1_ROUTE_CHARGER_UI && p.fallback_from_corrupt_recovery == 0,
          "valid recovery unpack kept CHARGER_UI (rc=%d err=%s)", rc, err);

    snprintf(mode_f, sizeof(mode_f), "%s/run/dijun_recovery_mode", dest_ok);
    char mbuf[64] = {0};
    int mfd = open(mode_f, O_RDONLY | O_CLOEXEC);
    CHECK(mfd >= 0, "open %s", mode_f);
    ssize_t nr = read(mfd, mbuf, sizeof(mbuf) - 1U);
    close(mfd);
    CHECK(nr > 0 && strcmp(mbuf, "charger\n") == 0,
          "/run/dijun_recovery_mode must be 'charger\\n' (got '%s')", mbuf);

    /* Corrupt recovery image -> fail-safe fallback to HMOS_MAIN (never hangs PID1!) */
    int bfd = open(bad_img, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(bfd >= 0 && write(bfd, "BADDATA!", 8) == 8, "write bad img");
    close(bfd);
    rc = stage1_prepare_recovery_or_fallback(bad_img, dest_bad, &p, err, sizeof(err));
    CHECK(rc == 1 && p.route == STAGE1_ROUTE_HMOS_MAIN && p.fallback_from_corrupt_recovery == 1,
          "corrupt recovery image falls back safely to HMOS_MAIN");

    printf("[PASS] T5 synthetic ANDROID! v4 unpack -> charger mode file + corrupt fallback\n");
}

static void test_t6_source_contract(const char *main_src_path)
{
    if (!main_src_path || !main_src_path[0]) return;
    int fd = open(main_src_path, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0, "open %s", main_src_path);
    char *buf = (char *)calloc(1U, 65536U);
    CHECK(buf != NULL, "calloc");
    ssize_t n = read(fd, buf, 65535U);
    close(fd);
    CHECK(n > 0, "read %s", main_src_path);
    CHECK(strstr(buf, "STAGE1_ROUTE_CHARGER_UI") != NULL, "main handles STAGE1_ROUTE_CHARGER_UI");
    CHECK(strstr(buf, "--mode=charger") != NULL, "main passes --mode=charger");
    CHECK(strstr(buf, "unlink(\"/dev/kmsg\")") == NULL, "main has ZERO unlink(/dev/kmsg)");
    free(buf);
    printf("[PASS] T6 dijun_stage1_main.c source contract verified\n");
}

int main(int argc, char **argv)
{
    int fds_before = count_open_fds();
    const char *main_src = (argc > 1) ? argv[1] : NULL;
    const char *base_tmp = getenv("MOD10B_TEST_TMP");
    char tmp_dir[160];
    if (base_tmp && base_tmp[0]) {
        snprintf(tmp_dir, sizeof(tmp_dir), "%s/m10b_s1_%d", base_tmp, (int)getpid());
    } else {
        snprintf(tmp_dir, sizeof(tmp_dir), "/tmp/m10b_s1_%d", (int)getpid());
    }
    (void)mkdir(tmp_dir, 0700);

    test_t1_normal_ab_and_conflict();
    test_t2_charger_positive_matrix();
    test_t3_adversarial_false_triggers();
    test_t4_priority_precedence(tmp_dir);
    test_t5_recovery_unpack_and_fallback(tmp_dir);
    test_t6_source_contract(main_src);

    rm_tree_safe(tmp_dir);
    int fds_after = count_open_fds();
    int fd_delta = fds_after - fds_before;
    CHECK(fd_delta == 0, "fd leak: before=%d after=%d delta=%d", fds_before, fds_after, fd_delta);
    printf("TEST_MOD10B_STAGE1_CHARGER_ROUTE=PASS checks=%d fd_delta=%d\n", g_checks, fd_delta);
    return 0;
}
