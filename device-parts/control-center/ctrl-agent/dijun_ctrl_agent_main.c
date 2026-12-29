/* SPDX-License-Identifier: Apache-2.0
 * dijun_ctrl_agent_main.c - Entry point for on-demand oneshot ARM64 OHOS
 * privileged hardware control, 256-level torch, advanced reboot, game bridge,
 * privacy-apply trigger, and package direct-install dispatcher.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_ctrl_agent.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static dijun_ctrl_server_t *g_ctrl_srv = NULL;

__attribute__((used))
static const char kCtrlAgentBuildAnchor[] = "r4p10-s2-dijun-ctrl-agent-v3-20261214";

static void on_ctrl_term_signal(int sig) {
    (void)sig;
    dijun_ctrl_server_t *srv = __atomic_load_n(&g_ctrl_srv, __ATOMIC_ACQUIRE);
    if (srv) {
        dijun_ctrl_server_stop(srv);
    }
}

static void print_ctrl_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  --socket-env <NAME>      Adopt init-created socket fd (default %s)\n"
            "  --socket <PATH>          Bind standalone AF_UNIX socket\n"
            "  --idle-timeout <SEC>     Auto-exit after idle seconds (default %u, max 30)\n"
            "  --vendor-dir <DIR>       Hardware config directory (default /data/vendor/dijun)\n"
            "  --default-dir <DIR>      Default config directory (default /vendor/etc/dijun)\n"
            "  --sysfs-root <DIR>       Sysfs root (default /sys)\n"
            "  --misc-path <PATH>       misc partition path (default /dev/block/by-name/misc)\n"
            "  --torch-lock <PATH>      Torch flock path (default /data/vendor/dijun_torch.lock)\n"
            "  --installer-bin <PATH>   Direct package installer binary path\n"
            "  --privacy-bin <PATH>     Oneshot privacy executor binary path\n"
            "  --param-bin <PATH>       OHOS param binary path\n"
            "  --shared-hald8_color-dir <D>   Shared hald8_color_lut.conf mirror dir (default /dev/unix/socket/dijun)\n"
            "  --gpu-conf-mirror-dir <D> Shared gpu_engine.conf RO mirror dir (default /dev/dijun_gpu_conf)\n"
            "  --sync-gpu-mirror        Idempotently sync /data/vendor/dijun/gpu_engine.conf to mirror and exit\n"
            "  --f2f3-overlay-dir <D>   Read-only F-2/F-3 preset overlay dir\n"
            "  --self-test              Run offline self-check and exit 0\n",
            prog, DIJUN_CTRL_SOCKET_ENV, DIJUN_CTRL_DEFAULT_IDLE_SEC);
}

static int run_ctrl_agent_selftest(void) {
    dijun_torch_solution_t sol;
    int32_t norm_mc = 0;
    if (dijun_torch_normalize_sysfs_temp_mc(650L, &norm_mc) != 0 || norm_mc != 65000) return 11;
    if (dijun_torch_solve(255U, 100U, 0U, 0U, 30000, &sol) != 0) return 1;
    if (sol.eff_total_ma != 500U || sol.led1_ma != 250U || sol.led2_ma != 250U) return 2;
    if (dijun_torch_solve(255U, 100U, 0U, 0U, 66000, &sol) != 0) return 3;
    if (sol.eff_total_ma != 120U) return 4;
    if (dijun_torch_solve(255U, 100U, 0U, 0U, DIJUN_TORCH_THERM_UNKNOWN_MC, &sol) != 0) return 12;
    if (sol.eff_total_ma != 120U || sol.thermal_sensor_ok != 0U) return 13;
    if (dijun_torch_solve(255U, 100U, 0U, 0U, 75000, &sol) != 0) return 14;
    if (sol.eff_total_ma != 0U || sol.thermal_state != DIJUN_TORCH_THERM_STATE_SHUTOFF) return 15;
    if (dijun_torch_solve(256U, 50U, 0U, 0U, 30000, &sol) != -ERANGE) return 5;
    if (!dijun_torch_is_soc_junction_zone_type("cpu-big0") ||
        !dijun_torch_is_soc_junction_zone_type("shell-thermal") ||
        dijun_torch_is_soc_junction_zone_type("flash_therm") ||
        dijun_torch_is_soc_junction_zone_type("quiet_therm")) return 20;
    if (dijun_torch_solve_with_chassis(255U, 50U, 0U, 0U, 64000, 32000, &sol) != 0 ||
        sol.thermal_state != DIJUN_TORCH_THERM_STATE_NORMAL || sol.eff_total_ma != 500U) return 21;
    if (dijun_torch_solve_with_chassis(255U, 50U, 0U, 0U, 75000, 32000, &sol) != 0 ||
        sol.thermal_state != DIJUN_TORCH_THERM_STATE_SHUTOFF || sol.eff_total_ma != 0U) return 22;
    if (dijun_torch_solve_with_chassis(255U, 50U, 0U, 0U, 40000, 56000, &sol) != 0 ||
        sol.thermal_state != DIJUN_TORCH_THERM_STATE_SHUTOFF || sol.eff_total_ma != 0U) return 23;
    char err[128] = "";
    if (dijun_ctrl_validate_conf("gnss_nlp.conf", "offline_nlp_on=1\n", err, sizeof(err)) != -EACCES) return 6;
    if (dijun_ctrl_validate_conf("audio_effects.conf", "dual_spk_vocal_200=1\n", err, sizeof(err)) != -EINVAL) return 7;
    if (dijun_ctrl_validate_conf("audio_effects.conf", "dijun_spatial_dap_profile=1\n", err, sizeof(err)) != -EINVAL) return 16;
    if (dijun_ctrl_validate_conf("power_menu_policy.conf", "power_menu_advanced=1\n", err, sizeof(err)) != -EPERM) return 17;
    if (dijun_ctrl_validate_conf("gpu_engine.conf", "gpu_mode=2\n", err, sizeof(err)) != -EACCES) return 8;
    if (dijun_ctrl_validate_conf("android_compat.conf", "anco_enabled=1\n", err, sizeof(err)) != -EACCES) return 18;
    dijun_ctrl_cfg_t scfg;
    dijun_ctrl_cfg_defaults(&scfg);
    if (scfg.anco_native_ctl_bin[0] != '\0') return 19;
    {
        uint32_t pl = 0U, pc = 0U, po = 0U, pf = 0U;
        if (dijun_ctrl_parse_torch_request_v2("SET_TORCH 255 50 system_restore\n", &pl, &pc, &po, &pf) != 0 ||
            pl != 255U || po != DIJUN_TORCH_OWNER_SYSTEM ||
            pf != DIJUN_TORCH_FLAG_RESTORE_REMEMBERED) return 24;
        dijun_torch_cct_plan_t cplan;
        if (dijun_ctrl_compute_torch_cct_plan(300U, 100U, 0U, 0U, &cplan) != 0 ||
            cplan.effective_cct != 50U || cplan.led1_permille != 500U ||
            cplan.led2_permille != 500U || cplan.led1_ma != 150U || cplan.led2_ma != 150U) return 25;
        if (dijun_ctrl_compute_torch_cct_plan(500U, 80U, 1U, 0U, &cplan) != 0 ||
            cplan.led1_permille + cplan.led2_permille != 1000U ||
            cplan.led1_ma > 250U || cplan.led2_ma > 250U || cplan.total_ma > 500U) return 26;
    }
    {
        dijun_ctrl_display_policy_t dpol;
        char dfmt[512] = "";
        if (dijun_ctrl_validate_conf("mi_disp_policy.conf", "color_mode_preset=2\n", err, sizeof(err)) != 0) return 27;
        if (dijun_ctrl_validate_conf("mi_disp_policy.conf", "color_mode_preset=4\n", err, sizeof(err)) != -ERANGE) return 28;
        if (dijun_ctrl_parse_display_policy("color_mode_preset=1\ndbi_enable=1\n", &dpol, err, sizeof(err)) != 0 ||
            dpol.color_mode_preset != 1U || dpol.dbi_raw != 0U) return 29;
        if (dijun_ctrl_format_display_policy(&dpol, dfmt, sizeof(dfmt)) <= 0 ||
            strstr(dfmt, "color_mode_preset=1\n") == NULL ||
            strstr(dfmt, "dbi_raw=0") != NULL) return 30;
        dijun_ctrl_display_runtime_t drt;
        if (dijun_ctrl_parse_display_runtime(
                "cie2015_active=1\ncie2015_source=vendor_o2s\ncie2015_lut_file=miLut_16.txt\n"
                "dc_hw_supported=0\nflatmode_hw_supported=0\ndbi_hw_val=32\nambient_cct_k=5200\npolicy_synced=1\n",
                &drt) != 0 ||
            drt.cie2015_active != 1U || strcmp(drt.cie2015_source, "vendor_o2s") != 0 ||
            strcmp(drt.cie2015_lut_file, "miLut_16.txt") != 0 || drt.dbi_hw_val != 32U ||
            drt.ambient_cct_k != 5200U || drt.policy_synced != 1U) return 31;
    }
    {
        char sresp[256] = "";
        if (dijun_ctrl_set_5stage_switch(&scfg, "switch=unknown_sw\nmode=1\n",
                                         sresp, sizeof(sresp), err, sizeof(err)) != -EACCES) return 32;
        if (dijun_ctrl_set_5stage_switch(&scfg, "switch=gpu_dual\nmode=panvk\nauto_fallback=1\nproc=vk_test\n",
                                         sresp, sizeof(sresp), err, sizeof(err)) != -EACCES) return 33;
        if (dijun_ctrl_set_5stage_switch(&scfg, "switch=fas_dvfs\nmode=fas_dvfs\nenabled=1\ntarget_fps=144\n",
                                         sresp, sizeof(sresp), err, sizeof(err)) != -EINVAL) return 34;
        if (dijun_ctrl_set_5stage_switch(&scfg, "switch=vpp\nDIJUN_VPP_NPU_MODEL_DIR=/tmp\n",
                                         sresp, sizeof(sresp), err, sizeof(err)) != -EINVAL) return 35;
        if (dijun_ctrl_set_5stage_switch(&scfg, "switch=vpp\nDIJUN_VPP_NPU_MODEL_DIR=bad\n",
                                         sresp, sizeof(sresp), err, sizeof(err)) != -EACCES) return 36;
        if (dijun_ctrl_set_5stage_switch(&scfg, "switch=cb1_nscale\nenabled=1\n",
                                         sresp, sizeof(sresp), err, sizeof(err)) != -ENOTSUP) return 37;
        if (dijun_ctrl_set_5stage_switch(&scfg, "switch=xplayer\nenable_slice_identifier=1\n",
                                         sresp, sizeof(sresp), err, sizeof(err)) != -ENOTSUP) return 38;
    }
    printf("CTRL_AGENT_SELFTEST_OK slim_allowlist=1 torch256_max500=1 therm65_120=1 therm_fail_safe=1 p009_stock_power=1 p003_no_lxc_fallback=1 p101_no_fake_conf=1 torch_restore_cct=1 d5_color_backend=1 five_stage_ipc=1 g3_8switch_opt2a=1\n");
    return 0;
}

int main(int argc, char **argv) {
    (void)signal(SIGPIPE, SIG_IGN);
    /* P1-13: Force 0022 umask so atomic_write_conf_nosymlink(..., 0644) always yields
     * world/group-readable torch_state.conf without calling chmod/fchmod. */
    (void)umask(0022);
    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);

    const char *sock_env = DIJUN_CTRL_SOCKET_ENV;
    const char *sock_path = NULL;
    int sync_gpu_only = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_ctrl_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            return run_ctrl_agent_selftest();
        } else if (strcmp(argv[i], "--socket-env") == 0 && i + 1 < argc) {
            sock_env = argv[++i];
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--idle-timeout") == 0 && i + 1 < argc) {
            long sec = strtol(argv[++i], NULL, 10);
            if (sec < 1) sec = 1;
            if (sec > 30) sec = 30;
            cfg.idle_timeout_ms = (uint32_t)sec * 1000U;
        } else if (strcmp(argv[i], "--vendor-dir") == 0 && i + 1 < argc) {
            snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--default-dir") == 0 && i + 1 < argc) {
            snprintf(cfg.default_conf_dir, sizeof(cfg.default_conf_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--sysfs-root") == 0 && i + 1 < argc) {
            snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--misc-path") == 0 && i + 1 < argc) {
            snprintf(cfg.misc_path, sizeof(cfg.misc_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--torch-lock") == 0 && i + 1 < argc) {
            snprintf(cfg.torch_lock_path, sizeof(cfg.torch_lock_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--installer-bin") == 0 && i + 1 < argc) {
            snprintf(cfg.pkg_installer_bin, sizeof(cfg.pkg_installer_bin), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--privacy-bin") == 0 && i + 1 < argc) {
            snprintf(cfg.privacy_apply_bin, sizeof(cfg.privacy_apply_bin), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--param-bin") == 0 && i + 1 < argc) {
            snprintf(cfg.param_bin, sizeof(cfg.param_bin), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--shared-hald8_color-dir") == 0 && i + 1 < argc) {
            snprintf(cfg.shared_hald8_color_dir, sizeof(cfg.shared_hald8_color_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--gpu-conf-mirror-dir") == 0 && i + 1 < argc) {
            snprintf(cfg.gpu_conf_mirror_dir, sizeof(cfg.gpu_conf_mirror_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--sync-gpu-mirror") == 0) {
            sync_gpu_only = 1;
        } else if (strcmp(argv[i], "--f2f3-overlay-dir") == 0 && i + 1 < argc) {
            snprintf(cfg.f2f3_overlay_dir, sizeof(cfg.f2f3_overlay_dir), "%s", argv[++i]);
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            print_ctrl_usage(argv[0]);
            return 2;
        }
    }

    int src = dijun_ctrl_sync_gpu_mirror(&cfg);
    if (sync_gpu_only) {
        if (src != 0) {
            fprintf(stderr, "dijun_ctrl_agent: sync-gpu-mirror failed (rc=%d)\n", src);
            return 1;
        }
        return 0;
    }
    if (src != 0) {
        fprintf(stderr, "dijun_ctrl_agent: startup gpu mirror sync warn (rc=%d)\n", src);
    }

    int lfd = -1;
    int bound_standalone = 0;
    if (sock_path && sock_path[0]) {
        lfd = dijun_ctrl_bind_unix_socket(sock_path, 0666);
        bound_standalone = 1;
    } else {
        lfd = dijun_ctrl_adopt_env_socket(sock_env);
        if (lfd < 0) {
            sock_path = DIJUN_CTRL_SOCKET_PATH;
            lfd = dijun_ctrl_bind_unix_socket(sock_path, 0666);
            bound_standalone = 1;
        }
    }

    if (lfd < 0) {
        fprintf(stderr, "dijun_ctrl_agent: socket setup failed (rc=%d)\n", lfd);
        return 1;
    }

    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    if (!srv) {
        close(lfd);
        if (bound_standalone && sock_path) (void)unlink(sock_path);
        return 1;
    }

    __atomic_store_n(&g_ctrl_srv, srv, __ATOMIC_RELEASE);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_ctrl_term_signal;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    int rc = dijun_ctrl_server_run(srv);

    __atomic_store_n(&g_ctrl_srv, (dijun_ctrl_server_t *)NULL, __ATOMIC_RELEASE);
    dijun_ctrl_server_destroy(srv);
    if (bound_standalone && sock_path) (void)unlink(sock_path);
    return (rc == 0) ? 0 : 1;
}
