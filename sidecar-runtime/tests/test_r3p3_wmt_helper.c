/* SPDX-License-Identifier: Apache-2.0
 * test_r3p3_wmt_helper.c - Dedicated translation unit verifying dijun_wmt_init.c
 * CapEff hex parsing and u:r:dijun_wlan_init:s0 neverallow-safe capability gating.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_WMT_INIT_UNIT_TEST 1

#include "../../perf-standby/src/dijun_wmt_init.c"

#include <assert.h>

static void wmt_write_str(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    size_t len = strlen(s);
    assert(write(fd, s, len) == (ssize_t)len);
    close(fd);
}

int test_r3p3_wmt_init_suite(const char *td)
{
    (void)next_wmt_backoff_ms;
    (void)run_bin;
    (void)read_wifi_regdom_override;
    (void)heal_wpa_supplicant_conf;
    (void)copy_hostapd_coex;
    (void)proc_comm_alive;
    (void)wait_for_wifi_hdi_ready;

    int fails = 0;
    uint64_t mask = 0xdeadbeefULL;

    if (!parse_cap_eff_mask("Name:\tdijun_wmt_init\nCapEff:\t0000000000000000\n", &mask) || mask != 0ULL) {
        fprintf(stderr, "[FAIL] WMT parse_cap_eff_mask 0 failed: mask=0x%llx\n", (unsigned long long)mask);
        fails++;
    }
    if (!parse_cap_eff_mask("CapInh:\t0\nCapEff:\t0000000000001001\nCapBnd:\t0\n", &mask) ||
        ((mask >> 0u) & 1ULL) != 1ULL || ((mask >> 12u) & 1ULL) != 1ULL || ((mask >> 1u) & 1ULL) != 0ULL) {
        fprintf(stderr, "[FAIL] WMT parse_cap_eff_mask CHOWN+NET_ADMIN failed: mask=0x%llx\n",
                (unsigned long long)mask);
        fails++;
    }
    if (parse_cap_eff_mask("Name:\tfoo\nCapPrm:\t0000000000001001\n", &mask)) {
        fprintf(stderr, "[FAIL] WMT parse_cap_eff_mask should fail when CapEff missing\n");
        fails++;
    }
    if (parse_cap_eff_mask("CapEff:\tnot_hex\n", &mask)) {
        fprintf(stderr, "[FAIL] WMT parse_cap_eff_mask should fail on malformed hex\n");
        fails++;
    }

    char curr_p[256];
    snprintf(curr_p, sizeof(curr_p), "%s/selinux_curr", td);
    wmt_write_str(curr_p, "u:r:dijun_wlan_init:s0");
    setenv("DIJUN_TEST_SELINUX_CURR_PATH", curr_p, 1);
    if (!is_restricted_wlan_init_domain()) {
        fprintf(stderr, "[FAIL] WMT expected u:r:dijun_wlan_init:s0 to be restricted\n");
        fails++;
    }
    if (can_use_wlan_cap(0u) || can_use_wlan_cap(12u)) {
        fprintf(stderr, "[FAIL] WMT CHOWN/NET_ADMIN must be gated off under dijun_wlan_init\n");
        fails++;
    }

    wmt_write_str(curr_p, "u:r:su:s0");
    if (is_restricted_wlan_init_domain()) {
        fprintf(stderr, "[FAIL] WMT u:r:su:s0 must not match dijun_wlan_init\n");
        fails++;
    }

    (void)unlink(curr_p);
    if (is_restricted_wlan_init_domain()) {
        fprintf(stderr, "[FAIL] WMT missing attr/current must fail closed to false\n");
        fails++;
    }
    unsetenv("DIJUN_TEST_SELINUX_CURR_PATH");
    return fails;
}
