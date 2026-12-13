/* SPDX-License-Identifier: Apache-2.0
 * dijun_anco_ns_init.c - Host OHOS musl PIE Container Namespace
 * Launcher + Re-Kernel (<2ms Binder/Netlink Wakeup Daemon) + W46 3 P0 Closure:
 *   - Spawns Android 17 (OS4.0.5.0) PID1 inside isolated CLONE_NEWPID|CLONE_NEWNS|
 *     CLONE_NEWUTS|CLONE_NEWNET with child-only rootfs assembly, private binderfs,
 *     physically isolated sec_mux_only (/data/virt_sec_mux, 0750 root:1000),
 *     controlled MiTEE Widevine/ChinaDRM RO persist mount, CONFIG_FUSE_PASSTHROUGH,
 *     HarmonyOS ip rule pref 10000/10001 bypass + cleanup, and Sidecar PID mirror;
 *   - `--rekernel-watch` (RETIRED in MOD11-W6): duplicate /dev/dijun_rekernel_hmos
 *     reader & blind Netlink 22..28 bind removed; sole unified consumer is now
 *     /vendor/bin/dijun_rekernel_unfreeze (single destructive-pop ring discipline).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "anco_fuse_passthrough.h"
#include "w45_anco_gms.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    w45_ns_init_cfg_t    cfg;
    w45_ns_boot_report_t rep;
    int                  sync_pipe[2];
    int                  diag_fd;
} ns_child_arg_t;

static void write_diag_line(int fd, const char *msg, int err_code) {
    if (fd < 0 || !msg) return;
    char buf[256];
    int n = snprintf(buf, sizeof(buf), "[anco_ns_child] %s (rc=%d)\n", msg, err_code);
    if (n > 0) {
        ssize_t w = write(fd, buf, (size_t)n);
        (void)w;
    }
}

static int container_pid1_entry(void *arg) {
    ns_child_arg_t *ca = (ns_child_arg_t *)arg;
    close(ca->sync_pipe[1]);
    char go = 0;
    ssize_t r = read(ca->sync_pipe[0], &go, 1);
    close(ca->sync_pipe[0]);
    if (r != 1 || go != '1') {
        write_diag_line(ca->diag_fd, "parent_abort_before_exec", -1);
        if (ca->diag_fd >= 0) close(ca->diag_fd);
        return 125;
    }

    (void)sethostname("dijun", 5);
    write_diag_line(ca->diag_fd, "assembling_child_mounts_and_pivot_root", 0);

    int mrc = w45_ns_assemble_child_rootfs(&ca->cfg, NULL, true, &ca->rep);
    if (mrc != ANCO_OK) {
        write_diag_line(ca->diag_fd, "assemble_child_rootfs_failed", mrc);
        if (ca->diag_fd >= 0) close(ca->diag_fd);
        return 126;
    }

    write_diag_line(ca->diag_fd, "execve_init_second_stage", 0);
    if (ca->diag_fd >= 0) {
        (void)dup2(ca->diag_fd, STDOUT_FILENO);
        (void)dup2(ca->diag_fd, STDERR_FILENO);
        if (ca->diag_fd > 2) close(ca->diag_fd);
    }

    char *init_argv[] = { "/system/bin/init", "second_stage", NULL };
    char *init_envp[] = {
        "PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/vendor/bin",
        "ANDROID_ROOT=/system",
        "ANDROID_DATA=/data",
        "ANDROID_TZDATA_ROOT=/apex/com.android.tzdata",
        "ANDROID_I18N_ROOT=/apex/com.android.i18n",
        NULL
    };
    execve("/system/bin/init", init_argv, init_envp);
    int e = errno;
    dprintf(STDERR_FILENO, "[anco_ns_child] execve(/system/bin/init) failed errno=%d\n", e);
    return 127;
}

static void mirror_sidecar_pid_file(const char *sysroot, pid_t cpid) {
    if (!sysroot || cpid <= 1) return;
    char sc_dv[W45_PATH_MAX], sc_ctl[W45_PATH_MAX], sc_pid[W45_PATH_MAX];
    (void)w45_join_root(sc_dv, sizeof(sc_dv), sysroot, W47_SIDECAR_DATA_VENDOR_HOST_DIR);
    struct stat st;
    if (stat(sc_dv, &st) != 0 || !S_ISDIR(st.st_mode)) return;
    (void)w45_join_root(sc_ctl, sizeof(sc_ctl), sysroot, W47_SIDECAR_CTL_HOST_DIR);
    (void)w45_join_root(sc_pid, sizeof(sc_pid), sysroot, W47_SIDECAR_NS_PID_HOST_FILE);
    if (w45_mkdir_p(sc_ctl, 0700) != ANCO_OK) return;
    (void)chmod(sc_ctl, 0700);
    if (strcmp(sysroot, "/") == 0) (void)chown(sc_ctl, W45_AID_ROOT, W45_AID_ROOT);
    char pstr[32];
    int n = snprintf(pstr, sizeof(pstr), "%d\n", (int)cpid);
    if (n > 0) (void)w45_write_file_atomic(sc_pid, pstr, (size_t)n, 0600);
}

static void cleanup_host_runtime(const w45_ns_init_cfg_t *cfg, const char *sysroot, bool dry_run) {
    char pid_p[W45_PATH_MAX], sc_pid_p[W45_PATH_MAX], lease_p[W45_PATH_MAX], pbuf[64] = {0};
    (void)w45_join_root(pid_p, sizeof(pid_p), sysroot, W45_NS_PID_FILE);
    (void)w45_join_root(sc_pid_p, sizeof(sc_pid_p), sysroot, W47_SIDECAR_NS_PID_HOST_FILE);
    (void)w45_join_root(lease_p, sizeof(lease_p), sysroot, W46_THAW_LEASE_FILE);
    if (!dry_run) {
        (void)unlink(lease_p);
        (void)unlink(sc_pid_p);
        w45_freezer_kind_t fk = W45_FREEZER_NONE;
        char cg_dir[W45_PATH_MAX] = {0};
        if (w45_freezer_probe_and_init(sysroot, false, false, &fk, cg_dir, sizeof(cg_dir)) == ANCO_OK) {
            (void)w45_freezer_set_state(fk, cg_dir, false);
        }
        if (w45_read_text_bounded(pid_p, pbuf, sizeof(pbuf), NULL) == ANCO_OK) {
            long p = strtol(pbuf, NULL, 10);
            if (p > 1) {
                (void)kill((pid_t)p, SIGTERM);
                usleep(100000);
                (void)kill((pid_t)p, SIGKILL);
            }
            (void)unlink(pid_p);
        }
        if (strcmp(sysroot, "/") == 0) {
            for (int u = 0; u < 8; ++u) {
                if (umount2(cfg->ro_mnt, MNT_DETACH) != 0) break;
            }
            w47_host_cleanup_ip_rules(false);

            pid_t ip_pid = fork();
            if (ip_pid == 0) {
                char *del_veth[] = { "ip", "link", "del", W45_VETH_HOST_NAME, NULL };
                execv("/system/bin/ip", del_veth);
                execv("/bin/ip", del_veth);
                _exit(0);
            }
            if (ip_pid > 0) (void)w45_waitpid_retry(ip_pid, NULL, 0);

            pid_t ipt_pid = fork();
            if (ipt_pid == 0) {
                char *del_nat[] = {
                    "iptables", "-t", "nat", "-D", "POSTROUTING",
                    "-s", W45_VETH_SUBNET_CIDR, "!", "-d", W45_VETH_SUBNET_CIDR,
                    "-j", "MASQUERADE", NULL
                };
                execv("/system/bin/iptables", del_nat);
                execv("/bin/iptables", del_nat);
                _exit(0);
            }
            if (ipt_pid > 0) (void)w45_waitpid_retry(ipt_pid, NULL, 0);

            pid_t dns_pid = fork();
            if (dns_pid == 0) {
                char *del_dns[] = {
                    "iptables", "-t", "nat", "-D", "PREROUTING",
                    "-i", W45_VETH_HOST_NAME, "-p", "udp", "--dport", "53",
                    "-j", "REDIRECT", "--to-ports", "5353", NULL
                };
                execv("/system/bin/iptables", del_dns);
                execv("/bin/iptables", del_dns);
                _exit(0);
            }
            if (dns_pid > 0) (void)w45_waitpid_retry(dns_pid, NULL, 0);

            for (int dir_out = 0; dir_out <= 1; ++dir_out) {
                pid_t fwd_pid = fork();
                if (fwd_pid == 0) {
                    char *del_fwd[] = {
                        "iptables", "-D", "FORWARD",
                        dir_out ? "-o" : "-i", W45_VETH_HOST_NAME, "-j", "ACCEPT", NULL
                    };
                    execv("/system/bin/iptables", del_fwd);
                    execv("/bin/iptables", del_fwd);
                    _exit(0);
                }
                if (fwd_pid > 0) (void)w45_waitpid_retry(fwd_pid, NULL, 0);
            }

            if (cg_dir[0]) (void)rmdir(cg_dir);
        }
    }
}

/* Re-Kernel single-consumer handoff (MOD11-W6):
 * Kernel /dev/dijun_rekernel_hmos has a single destructive-pop global ring (g_dev_core).
 * Duplicate consumption and blind Netlink 22..28 binding are removed from dijun_anco_ns_init;
 * all AnCo + OHOS 16GB freeze wakeups are owned exclusively by /vendor/bin/dijun_rekernel_unfreeze. */
static int run_rekernel_watch_daemon(const char *sysroot, bool dry_run) {
    (void)sysroot;
    if (dry_run) {
        printf("{\"ok\":true,\"action\":\"rekernel_watch\",\"retired\":true,"
               "\"delegate\":\"/vendor/bin/dijun_rekernel_unfreeze\",\"dry_run\":true}\n");
        return 0;
    }
    fprintf(stderr,
            "dijun_anco_ns_init: --rekernel-watch is retired (MOD11-W6 single-consumer architecture); "
            "use /vendor/bin/dijun_rekernel_unfreeze exclusively\n");
    return 2;
}

static int run_ns_init_self_test(void) {
    char td[W45_PATH_MAX] = {0};
    if (w47_mkdtemp_safe("w48_ns_selftest", td, sizeof(td)) != ANCO_OK) {
        return 1;
    }

    w45_ns_init_cfg_t cfg;
    w45_ns_default_cfg(&cfg, td);

    char cg2_ctrl[W45_PATH_MAX], cg2_anco[W45_PATH_MAX], cg2_frz[W45_PATH_MAX], cg2_procs[W45_PATH_MAX];
    (void)w45_join_root(cg2_ctrl, sizeof(cg2_ctrl), td, "/sys/fs/cgroup/unified/cgroup.controllers");
    (void)w45_join_root(cg2_anco, sizeof(cg2_anco), td, W45_CGROUP2_DIR);
    snprintf(cg2_frz, sizeof(cg2_frz), "%s/cgroup.freeze", cg2_anco);
    snprintf(cg2_procs, sizeof(cg2_procs), "%s/cgroup.procs", cg2_anco);
    (void)w45_write_file_atomic(cg2_ctrl, "memory pids\n", 12, 0444);
    (void)w45_write_file_atomic(cg2_frz, "0\n", 2, 0644);
    (void)w45_write_file_atomic(cg2_procs, "4242\n", 5, 0644);

    /* Mock FUSE passthrough sysfs + Re-Kernel device node in test sysroot */
    char p_dev_fuse[W45_PATH_MAX], p_fs[W45_PATH_MAX], p_stack[W45_PATH_MAX], p_rek[W45_PATH_MAX];
    (void)w45_join_root(p_dev_fuse, sizeof(p_dev_fuse), td, "/dev/fuse");
    (void)w45_join_root(p_fs, sizeof(p_fs), td, "/proc/filesystems");
    (void)w45_join_root(p_stack, sizeof(p_stack), td, "/sys/fs/fuse/max_stack_depth");
    (void)w45_join_root(p_rek, sizeof(p_rek), td, W48_REKERNEL_DEV_PATH);
    (void)w45_write_file_atomic(p_dev_fuse, "", 0, 0666);
    (void)w45_write_file_atomic(p_fs, "nodev\tfuse\n", 11, 0444);
    (void)w45_write_file_atomic(p_stack, "2\n", 2, 0444);
    (void)w45_write_file_atomic(p_rek, "", 0, 0600);

    w45_ns_boot_report_t rep;
    char json[2560] = {0};
    int rc = w45_ns_prepare_host(&cfg, &rep, json, sizeof(json));

    char host_old_root[W45_PATH_MAX], host_dev[W45_PATH_MAX];
    snprintf(host_old_root, sizeof(host_old_root), "%s/.old_root", cfg.rootfs_dir);
    snprintf(host_dev, sizeof(host_dev), "%s/dev", cfg.rootfs_dir);
    struct stat st_tmp;
    bool host_clean = (stat(host_old_root, &st_tmp) != 0 && stat(host_dev, &st_tmp) != 0);

    /* Test Re-Kernel <2ms wakeup from frozen state */
    int frz_ok = w45_freezer_set_state(rep.freezer_kind, rep.active_cgroup_dir, true);
    w48_rekernel_event_t rek_ev;
    int nl_prc = w48_rekernel_parse_nl_msg(
        "type=Binder,bindertype=transaction,oneway=0,from_pid=900,from=1000,target_pid=4242,target=10100;",
        &rek_ev);
    uint64_t rek_lat_us = 999999ull;
    bool rek_thawed = false;
    int rek_rc = w48_rekernel_handle_wakeup_event(td, &rek_ev, &rek_lat_us, &rek_thawed);
    bool lease_on = w46_freezer_is_thaw_lease_active(td);

    char fake_cg[W45_PATH_MAX];
    (void)w45_join_root(fake_cg, sizeof(fake_cg), td, "/sys/fs/cgroup/anco_hmos");
    (void)w45_mkdir_p(fake_cg, 0755);
    int fake_rc = w45_freezer_set_state(W45_FREEZER_CGROUP2, fake_cg, true);

    char err[64] = {0};
    int blk_card0 = w45_validate_safe_path("/dev/dri/card0", "/", err, sizeof(err));
    int blk_sb = w45_validate_safe_path("/system/app/SceneBoard/SceneBoard.hap", "/", err, sizeof(err));
    int blk_usb = w45_validate_safe_path("/dev/usb-ffs/adb/ep0", "/", err, sizeof(err));
    int blk_reg = w45_validate_safe_path("/work/research/WORKFLOW-STATE.md", "/", err, sizeof(err));
    int blk_tee = w45_validate_safe_path("/dev/tee0", "/", err, sizeof(err));
    int blk_rpmb = w45_validate_safe_path("/dev/rpmb0", "/", err, sizeof(err));

    char sc_dv[W45_PATH_MAX], sc_pid_p[W45_PATH_MAX], sc_pbuf[32] = {0};
    (void)w45_join_root(sc_dv, sizeof(sc_dv), td, W47_SIDECAR_DATA_VENDOR_HOST_DIR);
    (void)w45_join_root(sc_pid_p, sizeof(sc_pid_p), td, W47_SIDECAR_NS_PID_HOST_FILE);
    (void)w45_mkdir_p(sc_dv, 0755);
    mirror_sidecar_pid_file(td, 4242);
    bool sc_pid_mirrored = (w45_read_text_bounded(sc_pid_p, sc_pbuf, sizeof(sc_pbuf), NULL) == ANCO_OK &&
                            strncmp(sc_pbuf, "4242", 4) == 0);
    cleanup_host_runtime(&cfg, td, false);
    bool sc_pid_cleaned = (stat(sc_pid_p, &st_tmp) != 0);

    bool ok = (rc == ANCO_OK && rep.ok && host_clean &&
               rep.freezer_kind == W45_FREEZER_CGROUP2 &&
               frz_ok == ANCO_OK && nl_prc == ANCO_OK && rek_rc == ANCO_OK &&
               rek_thawed && rek_lat_us < 2000ull && lease_on &&
               fake_rc != ANCO_OK && rep.binder_nodes_created == 3u &&
               rep.dev_nodes_bound == 15u &&
               rep.ipc_run_bound && rep.sec_mux_bound &&
               rep.widevine_persist_ro_bound && rep.mitee_drm_wired &&
               rep.fuse_passthrough_available && rep.rekernel_ready &&
               rep.hwc_cn_cmdline_ok && rep.ip_rule_configured && rep.rpmb_blocked &&
               rep.netns_lo_eth0_up && rep.net_validated_seeded &&
               sc_pid_mirrored && sc_pid_cleaned &&
               blk_card0 == ANCO_ERR_REDLINE_PATH &&
               blk_sb == ANCO_ERR_REDLINE_PATH &&
               blk_usb == ANCO_ERR_REDLINE_PATH &&
               blk_reg == ANCO_ERR_REDLINE_PATH &&
               blk_tee == ANCO_ERR_REDLINE_PATH &&
               blk_rpmb == ANCO_ERR_REDLINE_PATH);

    w47_remove_tree_bounded(td, 8);

    printf("{\"ok\":%s,\"self_test\":\"%s\",\"binder_nodes\":%u,\"dev_nodes\":%u,"
           "\"host_clean\":%s,\"freezer_kind\":%d,\"rekernel_wakeup_us\":%llu,"
           "\"sec_mux_bound\":%s,\"mitee_drm_wired\":%s,\"fuse_passthrough\":%s,"
           "\"hwc_cn_cmdline_ok\":%s,\"ip_rule_configured\":%s,"
           "\"fake_tmpfs_rejected\":%s,\"redlines_blocked\":6}\n",
           ok ? "true" : "false", ok ? "PASS" : "FAIL",
           rep.binder_nodes_created, rep.dev_nodes_bound,
           host_clean ? "true" : "false", (int)rep.freezer_kind,
           (unsigned long long)rek_lat_us,
           rep.sec_mux_bound ? "true" : "false",
           rep.mitee_drm_wired ? "true" : "false",
           rep.fuse_passthrough_available ? "true" : "false",
           rep.hwc_cn_cmdline_ok ? "true" : "false",
           rep.ip_rule_configured ? "true" : "false",
           (fake_rc != ANCO_OK) ? "true" : "false");
    return ok ? 0 : 1;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    const char *sysroot = "/";
    bool dry_run = false;
    bool self_test = false;
    bool do_prepare = false;
    bool do_start = false;
    bool do_stop = false;
    bool do_freeze = false;
    bool do_thaw = false;
    bool do_push_thaw = false;
    bool do_rekernel_watch = false;
    bool disable_mitee_drm = false;
    bool force_freeze = false;
    bool do_status = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--dry-run") == 0) dry_run = true;
        else if (strcmp(argv[i], "--self-test") == 0) self_test = true;
        else if (strcmp(argv[i], "--prepare") == 0) do_prepare = true;
        else if (strcmp(argv[i], "--start") == 0) do_start = true;
        else if (strcmp(argv[i], "--stop") == 0 || strcmp(argv[i], "--rollback") == 0) do_stop = true;
        else if (strcmp(argv[i], "--freeze") == 0) do_freeze = true;
        else if (strcmp(argv[i], "--force") == 0) force_freeze = true;
        else if (strcmp(argv[i], "--thaw") == 0) do_thaw = true;
        else if (strcmp(argv[i], "--mtalk-thaw") == 0) do_push_thaw = true;
        else if (strcmp(argv[i], "--rekernel-watch") == 0) do_rekernel_watch = true;
        else if (strcmp(argv[i], "--no-mitee-drm") == 0) disable_mitee_drm = true;
        else if (strcmp(argv[i], "--status") == 0) do_status = true;
        else if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) sysroot = argv[++i];
    }

    if (self_test) return run_ns_init_self_test();
    if (do_rekernel_watch) return run_rekernel_watch_daemon(sysroot, dry_run);

    w45_ns_init_cfg_t cfg;
    w45_ns_default_cfg(&cfg, sysroot);
    cfg.dry_run = dry_run;
    if (disable_mitee_drm) cfg.enable_mitee_drm = false;

    if (do_push_thaw) {
        bool was_frozen = false;
        int rc = dry_run ? ANCO_OK : w46_freezer_mtalk_push_thaw(sysroot, W46_MTALK_THAW_HOLD_MS, &was_frozen);
        printf("{\"ok\":%s,\"action\":\"mtalk_thaw\",\"was_frozen\":%s,\"hold_ms\":%llu}\n",
               (rc == ANCO_OK) ? "true" : "false", was_frozen ? "true" : "false",
               (unsigned long long)W46_MTALK_THAW_HOLD_MS);
        return (rc == ANCO_OK) ? 0 : 1;
    }

    if (do_freeze || do_thaw) {
        if (do_freeze && !force_freeze && !dry_run && w46_freezer_is_thaw_lease_active(sysroot)) {
            printf("{\"ok\":true,\"action\":\"freeze_deferred\",\"reason\":\"mtalk_push_lease_active\"}\n");
            return 0;
        }
        w45_freezer_kind_t fk = W45_FREEZER_NONE;
        char cg_dir[W45_PATH_MAX] = {0};
        int rc = w45_freezer_probe_and_init(sysroot, dry_run, true, &fk, cg_dir, sizeof(cg_dir));
        if (rc == ANCO_OK && !dry_run) {
            if (do_thaw) {
                char lease_p[W45_PATH_MAX];
                (void)w45_join_root(lease_p, sizeof(lease_p), sysroot, W46_THAW_LEASE_FILE);
                (void)unlink(lease_p);
            }
            rc = w45_freezer_set_state(fk, cg_dir, do_freeze);
        }
        printf("{\"ok\":%s,\"action\":\"%s\",\"freezer_kind\":%d,\"cgroup_dir\":\"%s\"}\n",
               (rc == ANCO_OK) ? "true" : "false",
               do_freeze ? "freeze" : "thaw", (int)fk, cg_dir);
        return (rc == ANCO_OK) ? 0 : 1;
    }

    if (do_stop) {
        cleanup_host_runtime(&cfg, sysroot, dry_run);
        printf("{\"ok\":true,\"action\":\"stop\",\"dry_run\":%s}\n", dry_run ? "true" : "false");
        return 0;
    }

    if (do_status || (!do_prepare && !do_start)) {
        char state_p[W45_PATH_MAX], sbuf[2560] = {0};
        (void)w45_join_root(state_p, sizeof(state_p), sysroot, W45_NS_STATE_JSON);
        if (w45_read_text_bounded(state_p, sbuf, sizeof(sbuf), NULL) == ANCO_OK && sbuf[0]) {
            fputs(sbuf, stdout);
            return 0;
        }
        printf("{\"ok\":true,\"status\":\"idle\",\"version\":\"%s\",\"super_bytes_added\":0}\n",
               W45_ANCO_VERSION);
        return 0;
    }

    w45_ns_boot_report_t rep;
    char json[2560] = {0};
    int rc = w45_ns_prepare_host(&cfg, &rep, json, sizeof(json));
    if (rc != ANCO_OK) {
        printf("{\"ok\":false,\"rc\":%d}\n", rc);
        return 1;
    }

    if (!do_start || dry_run) {
        fputs(json, stdout);
        return 0;
    }

    size_t stack_sz = 1024u * 1024u;
    char *child_stack = (char *)malloc(stack_sz);
    if (!child_stack) return 1;

    ns_child_arg_t carg;
    memset(&carg, 0, sizeof(carg));
    carg.cfg = cfg;
    carg.rep = rep;
    carg.diag_fd = -1;
    if (pipe2(carg.sync_pipe, O_CLOEXEC) != 0) {
        free(child_stack);
        return 1;
    }

    char diag_p[W45_PATH_MAX];
    snprintf(diag_p, sizeof(diag_p), "%s/init_boot_diag.log", cfg.log_dir);
    carg.diag_fd = open(diag_p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);

    int cflags = CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWNET | SIGCHLD;
    pid_t cpid = clone(container_pid1_entry, child_stack + stack_sz, cflags, &carg);
    close(carg.sync_pipe[0]);
    if (carg.diag_fd >= 0) close(carg.diag_fd);
    if (cpid < 0) {
        int e = errno;
        close(carg.sync_pipe[1]);
        free(child_stack);
        printf("{\"ok\":false,\"err\":\"clone_failed\",\"errno\":%d}\n", e);
        return 1;
    }

    if (rep.freezer_kind != W45_FREEZER_NONE && rep.active_cgroup_dir[0]) {
        (void)w45_freezer_attach_pid(rep.freezer_kind, rep.active_cgroup_dir, cpid);
    }

    char pid_str[32];
    snprintf(pid_str, sizeof(pid_str), "%d", (int)cpid);
    pid_t ip_pid = fork();
    if (ip_pid == 0) {
        char *mv_argv[] = {
            "ip", "link", "set", W45_VETH_CONT_TEMP_NAME,
            "netns", pid_str, "name", W45_VETH_CONT_NAME, NULL
        };
        execv("/system/bin/ip", mv_argv);
        execv("/bin/ip", mv_argv);
        _exit(127);
    }
    if (ip_pid > 0) (void)w45_waitpid_retry(ip_pid, NULL, 0);

    char pid_p[W45_PATH_MAX];
    (void)w45_join_root(pid_p, sizeof(pid_p), sysroot, W45_NS_PID_FILE);
    int pn = snprintf(pid_str, sizeof(pid_str), "%d\n", (int)cpid);
    if (pn > 0) (void)w45_write_file_atomic(pid_p, pid_str, (size_t)pn, 0644);
    mirror_sidecar_pid_file(sysroot, cpid);

    ssize_t wr = write(carg.sync_pipe[1], "1", 1);
    (void)wr;
    close(carg.sync_pipe[1]);

    printf("{\"ok\":true,\"action\":\"start\",\"container_pid\":%d,"
           "\"freezer_kind\":%d,\"ipc_run\":\"%s\",\"sec_mux_dir\":\"%s\"}\n",
           (int)cpid, (int)rep.freezer_kind, cfg.ipc_run_dir, cfg.sec_mux_dir);
    free(child_stack);
    return 0;
}
