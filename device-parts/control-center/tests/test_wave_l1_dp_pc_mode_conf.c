/* SPDX-License-Identifier: Apache-2.0
 * test_wave_l1_dp_pc_mode_conf.c - Host validation test for runtime-only
 * dp_pc_mode.conf allowlist in dijun_ctrl_agent.c (R3: 4 real runtime keys,
 * zero boot-only const.* pseudo-switches, strict single-char bool/mode checks).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../ctrl-agent/dijun_ctrl_agent.h"

#include <errno.h>
#include <stdio.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { g_fails++; fprintf(stderr, "[FAIL] %d: %s\n", __LINE__, (msg)); } \
} while (0)

int main(void) {
    char err[160] = {0};
    const char *valid =
        "enabled=0\n"
        "expand_enabled=1\n"
        "auto_pc_mode=0\n"
        "external_default_mode=1\n";
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", valid, err, sizeof(err)) == 0,
          "valid 4-key runtime dp_pc_mode.conf accepted");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "enabled=1\nauto_pc_mode=1\nexternal_default_mode=2\n", err, sizeof(err)) == 0,
          "active pc mode profile accepted");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "external_default_mode=0\n", err, sizeof(err)) == 0,
          "mirror mode=0 accepted");

    /* P0-2 (R3): Boot-only const.* pseudo-switches MUST be rejected */
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "pc_mode_switch=1\n", err, sizeof(err)) == -EINVAL,
          "reject boot-only pseudo-key pc_mode_switch");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "extend_display_func_mask=15\n", err, sizeof(err)) == -EINVAL,
          "reject boot-only pseudo-key extend_display_func_mask");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "support_expand=1\n", err, sizeof(err)) == -EINVAL,
          "reject boot-only pseudo-key support_expand");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "virtualtouchpad_enabled=1\n", err, sizeof(err)) == -EINVAL,
          "reject boot-only pseudo-key virtualtouchpad_enabled");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "free_multi_window=1\n", err, sizeof(err)) == -EINVAL,
          "reject boot-only pseudo-key free_multi_window");

    /* P0-3 strict single-char bool bypass negatives */
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "expand_enabled=01\n", err, sizeof(err)) == -ERANGE,
          "reject expand_enabled=01");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "expand_enabled=00\n", err, sizeof(err)) == -ERANGE,
          "reject expand_enabled=00");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "enabled=-0\n", err, sizeof(err)) == -ERANGE,
          "reject enabled=-0");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "auto_pc_mode=00001\n", err, sizeof(err)) == -ERANGE,
          "reject auto_pc_mode=00001");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "expand_enabled=true\n", err, sizeof(err)) == -ERANGE,
          "reject expand_enabled=true");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "expand_enabled=2\n", err, sizeof(err)) == -ERANGE,
          "reject expand_enabled=2");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "auto_pc_mode= 1\n", err, sizeof(err)) == -ERANGE,
          "reject leading whitespace bool");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "auto_pc_mode=1 \n", err, sizeof(err)) == -ERANGE,
          "reject trailing whitespace bool");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "external_default_mode=01\n", err, sizeof(err)) == -ERANGE,
          "reject mode=01");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "external_default_mode=-0\n", err, sizeof(err)) == -ERANGE,
          "reject mode=-0");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "external_default_mode=3\n", err, sizeof(err)) == -ERANGE,
          "reject mode=3");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "# comment only\n", err, sizeof(err)) == -EINVAL,
          "reject comment-only empty body");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "", err, sizeof(err)) == -EINVAL,
          "reject empty body");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "enabled=1\nenabled=0\n", err, sizeof(err)) == -EINVAL,
          "reject duplicate key");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "persist.virtualtouchpad.isexpand=false\n", err, sizeof(err)) == -EINVAL,
          "reject bogus persist.virtualtouchpad.isexpand key");
    CHECK(dijun_ctrl_validate_conf("dp_pc_mode.conf", "bri_zero=1\n", err, sizeof(err)) == -EINVAL,
          "reject bri_zero key");
    CHECK(dijun_ctrl_validate_conf("unknown_dp.conf", "enabled=1\n", err, sizeof(err)) == -EACCES,
          "reject non-allowlisted filename");
    CHECK(dijun_ctrl_validate_conf("power_menu_policy.conf", "power_menu_advanced=1\n", err, sizeof(err)) == -EPERM,
          "preserve P0-09 power_menu_policy fail-closed");

    printf("WAVE_L1_DP_PC_MODE_CONF_TESTS checks=%d fail=%d\n", g_checks, g_fails);
    return (g_fails == 0) ? 0 : 1;
}
