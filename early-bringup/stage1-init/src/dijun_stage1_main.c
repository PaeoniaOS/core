/* SPDX-License-Identifier: Apache-2.0
 * dijun_stage1_main.c - Entrypoint for init_boot_b /init (dijun-stage1-init)
 * Supports both real PID 1 boot routing and offline CLI dry-run inspection.
 */
#define _GNU_SOURCE
#include "stage1_router.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static void kmsg_log(const char *msg) {
    int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return;
    char line[256];
    int n = snprintf(line, sizeof(line), "<6>dijun-stage1-init: %s\n", msg);
    if (n > 0 && (size_t)n < sizeof(line)) {
        ssize_t wr = write(fd, line, (size_t)n);
        (void)wr;
    }
    close(fd);
}

static void read_proc_text(const char *path, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    size_t got = 0U;
    while (got < cap - 1U) {
        ssize_t n = read(fd, out + got, cap - 1U - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    out[got] = '\0';
}

static int poll_volumeup_500ms(void) {
    for (int tick = 0; tick < 25; ++tick) {
        DIR *d = opendir("/dev/input");
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strncmp(de->d_name, "event", 5) != 0) continue;
                char p[128];
                snprintf(p, sizeof(p), "/dev/input/%s", de->d_name);
                int fd = open(p, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
                if (fd < 0) continue;
                unsigned char keystate[KEY_MAX / 8 + 1];
                memset(keystate, 0, sizeof(keystate));
                if (ioctl(fd, EVIOCGKEY(sizeof(keystate)), keystate) >= 0) {
                    unsigned int byte_idx = KEY_VOLUMEUP / 8U;
                    unsigned int bit_idx = KEY_VOLUMEUP % 8U;
                    if ((keystate[byte_idx] >> bit_idx) & 1U) {
                        close(fd);
                        closedir(d);
                        return 1;
                    }
                }
                close(fd);
            }
            closedir(d);
        }
        usleep(20000); /* 25 * 20ms = 500ms window */
    }
    return 0;
}

static void pet_watchdog_forever_pid1(const char *reason) {
    kmsg_log(reason);
    int wfd = open("/dev/watchdog", O_WRONLY | O_CLOEXEC);
    for (;;) {
        if (wfd >= 0) {
            ssize_t wr = write(wfd, "1", 1U);
            (void)wr;
        }
        sleep(5);
    }
}

int main(int argc, char **argv, char **envp) {
    /* Offline CLI self-check mode (safe on host or chroot when PID != 1) */
    if (argc >= 2 && strcmp(argv[1], "--version") == 0) {
        printf("dijun-stage1-init v2.1.0 (slot-b smart router, LZ4-legacy 02214c18)\n");
        return 0;
    }

    if (getpid() != 1) {
        printf("dijun-stage1-init: non-PID1 invocation, exiting cleanly.\n");
        return 0;
    }

    umask(0022);
    (void)mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755");
    (void)mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    (void)mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    (void)stage1_prepare_early_devfs("/");

    char cmdline[4096], bootconfig[8192];
    read_proc_text("/proc/cmdline", cmdline, sizeof(cmdline));
    read_proc_text("/proc/bootconfig", bootconfig, sizeof(bootconfig));

    char slot_suffix[4] = "_b";
    int slot_fallback_warn = 0;
    stage1_slot_t slot = stage1_resolve_slot_suffix(cmdline, bootconfig,
                                                    slot_suffix, &slot_fallback_warn);
    if (slot == STAGE1_SLOT_UNKNOWN) {
        pet_watchdog_forever_pid1("FAIL_CLOSED: conflicting slot_suffix in cmdline/bootconfig");
    }
    if (slot_fallback_warn) {
        kmsg_log("WARN: missing/invalid androidboot.slot_suffix, safe fallback to _b");
    }

    int has_hmos_probe = (access("/dijun-compat-v1/hmos-probe", X_OK) == 0);
    int usb_attached = stage1_is_typec_partner_attached("/sys");
    int volup = poll_volumeup_500ms();

    stage1_route_plan_t plan;
    (void)stage1_decide_route("/dev/block/by-name/misc", volup,
                              cmdline, bootconfig, usb_attached, &plan);

    /* Bug-Hunt #10: When handing off directly to vendor_boot hmos-probe (STAGE1_ROUTE_HMOS_MAIN),
     * do NOT pre-load kernel modules in stage1-init so hmos-probe owns the frozen 23+6 WDT/USB
     * closure and full bootconfig hwid parameters with zero preexisting-module race.
     * Only load stage1 early modules when entering Recovery/Fastbootd or when hmos-probe is absent. */
    if (plan.route != STAGE1_ROUTE_HMOS_MAIN || !has_hmos_probe) {
        stage1_mod_stats_t mstats;
        (void)stage1_load_early_modules("/lib/modules", "O1_dijun", NULL, NULL, &mstats);
        if (!plan.djbc_consumed && access("/dev/block/by-name/misc", R_OK) == 0) {
            (void)stage1_decide_route("/dev/block/by-name/misc", volup,
                                      cmdline, bootconfig, usb_attached, &plan);
        }
    }
    kmsg_log(plan.reason);

    if (plan.route == STAGE1_ROUTE_RECOVERY_UI ||
        plan.route == STAGE1_ROUTE_RECOVERY_AUTO_OTA ||
        plan.route == STAGE1_ROUTE_FASTBOOTD ||
        plan.route == STAGE1_ROUTE_CHARGER_UI) {
        (void)mkdir("/newroot_rec", 0755);
        (void)chmod("/newroot_rec", 0755);
        (void)mount("tmpfs", "/newroot_rec", "tmpfs", 0, "size=128M,mode=0755");
        char rec_part[32] = "recovery_b";
        char rec_dev[128];
        if (stage1_format_slot_partition("recovery", plan.slot_suffix,
                                         rec_part, sizeof(rec_part)) != 0) {
            snprintf(rec_part, sizeof(rec_part), "recovery_b");
        }
        snprintf(rec_dev, sizeof(rec_dev), "/dev/block/by-name/%s", rec_part);
        char err[128] = "";
        (void)stage1_prepare_recovery_or_fallback(
            rec_dev, "/newroot_rec", &plan, err, sizeof(err));
        if (plan.route != STAGE1_ROUTE_HMOS_MAIN) {
            /* Move pseudo-filesystems and pivot into unpacked recovery root */
            (void)mkdir("/newroot_rec/dev", 0755);
            (void)mkdir("/newroot_rec/proc", 0755);
            (void)mkdir("/newroot_rec/sys", 0755);
            (void)mount("/dev", "/newroot_rec/dev", NULL, MS_MOVE, NULL);
            (void)mount("/proc", "/newroot_rec/proc", NULL, MS_MOVE, NULL);
            (void)mount("/sys", "/newroot_rec/sys", NULL, MS_MOVE, NULL);
            if (chdir("/newroot_rec") == 0 &&
                mount("/newroot_rec", "/", NULL, MS_MOVE, NULL) == 0 &&
                chroot(".") == 0 && chdir("/") == 0) {
                if (plan.route == STAGE1_ROUTE_CHARGER_UI) {
                    char *chg_argv[] = { "/init", "--mode=charger", NULL };
                    execve("/init", chg_argv, envp);
                } else {
                    char *rec_argv[] = { "/init", NULL };
                    execve("/init", rec_argv, envp);
                }
            }
            kmsg_log("recovery execve failed, falling back to HarmonyOS main");
        }
    }

    /* Default & fallback path: HarmonyOS NEXT 7.0 Stage-2 entry.
     * Bug-Hunt #10: NEVER delete /dev/kmsg on devtmpfs/rootfs (hmos-probe needs /dev/kmsg
     * for early kmsg replay & WDT feed proof, and handles OHOS EarlyLogInit on DIJUN_NEWROOT);
     * detach temporary /sys and /proc mounts cleanly before execve. */
    (void)umount2("/sys", MNT_DETACH);
    (void)umount2("/proc", MNT_DETACH);
    static const char *const kHmosEntries[] = {
        "/dijun-compat-v1/hmos-probe",
        "/init.hmos.stage2",
        "/bin/init"
    };
    for (size_t i = 0; i < sizeof(kHmosEntries) / sizeof(kHmosEntries[0]); ++i) {
        if (access(kHmosEntries[i], X_OK) == 0) {
            char *hargv[] = { (char *)kHmosEntries[i], NULL };
            execve(kHmosEntries[i], hargv, envp);
        }
    }
    if (slot == STAGE1_SLOT_A) {
        (void)umount2("/dev", MNT_DETACH);
        char *stock_argv[] = { "/system/bin/init", "first_stage", NULL };
        execve("/system/bin/init", stock_argv, envp);
    }

    /* PID 1 MUST NEVER return */
    pet_watchdog_forever_pid1("FATAL: no stage2 entry found, holding watchdog");
    return 0;
}
