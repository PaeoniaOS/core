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
#include <linux/reboot.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

typedef enum {
    STAGE1_PIVOT_PHASE_PRE_MOVE   = 0,
    STAGE1_PIVOT_PHASE_ROOT_MOVED = 1,
    STAGE1_PIVOT_PHASE_SWITCHED   = 2
} stage1_pivot_phase_t;

enum {
    STAGE1_PIVOT_OK                           =  0,
    STAGE1_PIVOT_ERR_PRECHECK                 = -1,
    STAGE1_PIVOT_ERR_ROLLBACK_OK              = -2,
    STAGE1_PIVOT_ERR_ROOT_MOVED_UNRECOVERABLE = -3,
    STAGE1_PIVOT_ERR_SWITCHED_FAILED          = -4,
    STAGE1_PIVOT_ERR_NO_FALLBACK              = -5,
    STAGE1_PIVOT_ERR_ROLLBACK_FAILED          = -6
};

static int stage1_pivot_can_fallback_hmos(int tx_rc) {
    return (tx_rc == STAGE1_PIVOT_ERR_PRECHECK ||
            tx_rc == STAGE1_PIVOT_ERR_ROLLBACK_OK ||
            tx_rc == STAGE1_PIVOT_ERR_NO_FALLBACK) ? 1 : 0;
}

typedef struct {
    void *ctx;
    int (*verify_init)(const char *root, char *err_buf, size_t err_cap, void *ctx);
    int (*mkdir_p)(const char *path, mode_t mode, void *ctx);
    int (*mount_move)(const char *src, const char *dst, void *ctx);
    int (*chdir_fn)(const char *path, void *ctx);
    int (*chroot_fn)(const char *path, void *ctx);
    int (*open_dir_ro)(const char *path, void *ctx);
    int (*open_exec_ro)(const char *path, void *ctx);
    int (*fchdir_fn)(int fd, void *ctx);
    int (*close_fn)(int fd, void *ctx);
    int (*execve_fn)(const char *path, char *const argv[], char *const envp[], void *ctx);
    int (*fexecve_fn)(int fd, char *const argv[], char *const envp[], void *ctx);
    int (*umount_detach)(const char *path, void *ctx);
    int (*open_wdt)(const char *path, void *ctx);
    int (*pet_wdt)(int fd, void *ctx);
    void (*sync_fn)(void *ctx);
    int (*reboot_cmd)(const char *arg, void *ctx);
    void (*sleep_sec)(unsigned int sec, void *ctx);
    void (*log_fn)(const char *msg, void *ctx);
} stage1_pivot_ops_t;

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

#ifndef DIJUN_STAGE1_MAIN_UNIT_TEST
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
#endif

static int sys_verify_init(const char *root, char *err_buf, size_t err_cap, void *ctx) {
    (void)ctx;
    return stage1_verify_recovery_init(root, err_buf, err_cap);
}

static int sys_mkdir_dir(const char *path, mode_t mode, void *ctx) {
    (void)ctx;
    if (mkdir(path, mode) != 0 && errno != EEXIST) return -1;
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode)) return -1;
    return 0;
}

static int sys_mount_move(const char *src, const char *dst, void *ctx) {
    (void)ctx;
    return mount(src, dst, NULL, MS_MOVE, NULL);
}

static int sys_chdir(const char *path, void *ctx) {
    (void)ctx;
    return chdir(path);
}

static int sys_chroot(const char *path, void *ctx) {
    (void)ctx;
    return chroot(path);
}

static int sys_open_dir_ro(const char *path, void *ctx) {
    (void)ctx;
    return open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
}

static int sys_open_exec_ro(const char *path, void *ctx) {
    (void)ctx;
    if (access(path, X_OK) != 0) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0111) == 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int sys_fchdir(int fd, void *ctx) {
    (void)ctx;
    return fchdir(fd);
}

static int sys_close_fd(int fd, void *ctx) {
    (void)ctx;
    return close(fd);
}

static int sys_execve(const char *path, char *const argv[], char *const envp[], void *ctx) {
    (void)ctx;
    return execve(path, argv, envp);
}

static int sys_fexecve(int fd, char *const argv[], char *const envp[], void *ctx) {
    (void)ctx;
    return fexecve(fd, argv, envp);
}

static int sys_umount_detach(const char *path, void *ctx) {
    (void)ctx;
    return umount2(path, MNT_DETACH);
}

static int sys_open_wdt(const char *path, void *ctx) {
    (void)ctx;
    return open(path, O_WRONLY | O_CLOEXEC);
}

static int sys_pet_wdt(int fd, void *ctx) {
    (void)ctx;
    ssize_t wr = write(fd, "1", 1U);
    return (wr == 1) ? 0 : -1;
}

static void sys_sync(void *ctx) {
    (void)ctx;
    sync();
}

static int sys_reboot_cmd(const char *arg, void *ctx) {
    (void)ctx;
    if (arg && arg[0] != '\0') {
#ifdef __NR_reboot
        long rc = syscall(__NR_reboot,
                          (long)LINUX_REBOOT_MAGIC1,
                          (long)LINUX_REBOOT_MAGIC2,
                          (long)LINUX_REBOOT_CMD_RESTART2,
                          (long)(uintptr_t)arg);
        if (rc == 0) return 0;
#endif
    }
    return reboot(RB_AUTOBOOT);
}

static void sys_sleep_sec(unsigned int sec, void *ctx) {
    (void)ctx;
    sleep(sec);
}

static void sys_kmsg(const char *msg, void *ctx) {
    (void)ctx;
    kmsg_log(msg);
}

static const stage1_pivot_ops_t kSysPivotOps = {
    .ctx = NULL,
    .verify_init = sys_verify_init,
    .mkdir_p = sys_mkdir_dir,
    .mount_move = sys_mount_move,
    .chdir_fn = sys_chdir,
    .chroot_fn = sys_chroot,
    .open_dir_ro = sys_open_dir_ro,
    .open_exec_ro = sys_open_exec_ro,
    .fchdir_fn = sys_fchdir,
    .close_fn = sys_close_fd,
    .execve_fn = sys_execve,
    .fexecve_fn = sys_fexecve,
    .umount_detach = sys_umount_detach,
    .open_wdt = sys_open_wdt,
    .pet_wdt = sys_pet_wdt,
    .sync_fn = sys_sync,
    .reboot_cmd = sys_reboot_cmd,
    .sleep_sec = sys_sleep_sec,
    .log_fn = sys_kmsg,
};

/* P1-01: Bounded PID 1 fatal recovery (replaces infinite watchdog petting hang).
 * Flushes logs for a bounded grace window, syncs, stops petting watchdog, and requests
 * bootloader/normal reboot so the device always recovers cleanly.
 */
int stage1_bounded_recovery(const char *reason, unsigned int max_grace_sec,
                            const stage1_pivot_ops_t *ops) {
    if (!ops) ops = &kSysPivotOps;
    if (ops->log_fn) ops->log_fn(reason ? reason : "FATAL: stage1 bounded recovery", ops->ctx);

    int wfd = ops->open_wdt ? ops->open_wdt("/dev/watchdog", ops->ctx) : -1;
    unsigned int grace = (max_grace_sec > 15U) ? 15U : max_grace_sec;
    for (unsigned int i = 0U; i < grace; ++i) {
        if (wfd >= 0 && ops->pet_wdt) {
            (void)ops->pet_wdt(wfd, ops->ctx);
        }
        if (ops->sleep_sec) ops->sleep_sec(1U, ops->ctx);
    }
    if (ops->sync_fn) ops->sync_fn(ops->ctx);

    /* Stop petting WDT before requesting reboot so hardware WDT acts as hard fallback */
    if (wfd >= 0 && ops->close_fn) {
        (void)ops->close_fn(wfd, ops->ctx);
        wfd = -1;
    }

    if (ops->reboot_cmd) {
        if (ops->reboot_cmd("bootloader", ops->ctx) == 0) return 0;
        if (ops->reboot_cmd(NULL, ops->ctx) == 0) return 0;
    }

    /* Bounded final settle window without petting WDT (hardware WDT reset fallback) */
    for (unsigned int i = 0U; i < 3U; ++i) {
        if (ops->sleep_sec) ops->sleep_sec(1U, ops->ctx);
    }
    return -1;
}

static int stage1_rollback_pseudo_mounts_checked(const char *const pseudo_src[3],
                                                 char pseudo_dst[3][160],
                                                 int moved_cnt,
                                                 const stage1_pivot_ops_t *ops) {
    if (moved_cnt <= 0) return 0;
    if (!ops || !ops->mount_move) return -1;
    for (int i = moved_cnt - 1; i >= 0; --i) {
        if (ops->mount_move(pseudo_dst[i], pseudo_src[i], ops->ctx) != 0) {
            return -1;
        }
    }
    return 0;
}

static int stage1_restore_oldroot_and_mounts_checked(int oldroot_fd,
                                                     const char *newroot,
                                                     const char *const pseudo_src[3],
                                                     char pseudo_dst[3][160],
                                                     int moved_cnt,
                                                     const stage1_pivot_ops_t *ops) {
    if (oldroot_fd < 0 || !newroot || !ops) return -1;
    if (!ops->fchdir_fn || ops->fchdir_fn(oldroot_fd, ops->ctx) != 0) return -1;
    if (!ops->chroot_fn || ops->chroot_fn(".", ops->ctx) != 0) return -1;
    if (!ops->chdir_fn || ops->chdir_fn("/", ops->ctx) != 0) return -1;
    if (!ops->mount_move || ops->mount_move("/", newroot, ops->ctx) != 0) return -1;
    if (stage1_rollback_pseudo_mounts_checked(pseudo_src, pseudo_dst, moved_cnt, ops) != 0) {
        return -1;
    }
    return 0;
}

/* P1-01: Checked 3-phase (PRE_MOVE / ROOT_MOVED / SWITCHED) recovery root-switch
 * transaction. Refuses to commit root switch if old root handle or executable fallback
 * cannot be preserved. Every rollback step is checked; incomplete rollback never detaches
 * newroot or pretends old root is intact, routing instead to bounded recovery/reboot.
 */
int stage1_pivot_to_recovery_tx_ex(const char *newroot, int is_charger_mode,
                                   stage1_slot_t slot, char *const envp[],
                                   const stage1_pivot_ops_t *ops,
                                   stage1_pivot_phase_t *out_phase) {
    stage1_pivot_phase_t phase = STAGE1_PIVOT_PHASE_PRE_MOVE;
    if (out_phase) *out_phase = phase;
    if (!ops) ops = &kSysPivotOps;
    if (!newroot || newroot[0] != '/') return STAGE1_PIVOT_ERR_PRECHECK;

    char ierr[128] = "";
    if (!ops->verify_init || ops->verify_init(newroot, ierr, sizeof(ierr), ops->ctx) != 0) {
        if (ops->log_fn) {
            char msg[192];
            snprintf(msg, sizeof(msg), "recovery /init precheck failed: %s",
                     ierr[0] ? ierr : "invalid");
            ops->log_fn(msg, ops->ctx);
        }
        if (ops->umount_detach) (void)ops->umount_detach(newroot, ops->ctx);
        return STAGE1_PIVOT_ERR_PRECHECK;
    }

    /* PRE_MOVE gate: preserve old root fd and an executable fallback fd BEFORE any MS_MOVE */
    if (!ops->open_dir_ro || !ops->open_exec_ro || !ops->fchdir_fn ||
        !ops->chroot_fn || !ops->chdir_fn || !ops->mount_move || !ops->fexecve_fn) {
        if (ops->log_fn) ops->log_fn("recovery pivot aborted in PRE_MOVE: missing required pivot ops", ops->ctx);
        if (ops->umount_detach) (void)ops->umount_detach(newroot, ops->ctx);
        return STAGE1_PIVOT_ERR_NO_FALLBACK;
    }

    int oldroot_fd = ops->open_dir_ro("/", ops->ctx);
    if (oldroot_fd < 0) {
        if (ops->log_fn) ops->log_fn("recovery pivot aborted in PRE_MOVE: failed saving old root fd", ops->ctx);
        if (ops->umount_detach) (void)ops->umount_detach(newroot, ops->ctx);
        return STAGE1_PIVOT_ERR_NO_FALLBACK;
    }

    int fallback_fd = -1;
    const char *fallback_name = NULL;
    static const char *const kFallbackEntries[] = {
        "/dijun-compat-v1/hmos-probe",
        "/init.hmos.stage2",
        "/bin/init"
    };
    for (size_t i = 0U; i < sizeof(kFallbackEntries) / sizeof(kFallbackEntries[0]); ++i) {
        int ffd = ops->open_exec_ro(kFallbackEntries[i], ops->ctx);
        if (ffd >= 0) {
            fallback_fd = ffd;
            fallback_name = kFallbackEntries[i];
            break;
        }
    }
    if (fallback_fd < 0 && slot == STAGE1_SLOT_A) {
        int ffd = ops->open_exec_ro("/system/bin/init", ops->ctx);
        if (ffd >= 0) {
            fallback_fd = ffd;
            fallback_name = "/system/bin/init";
        }
    }
    if (fallback_fd < 0 || !fallback_name) {
        if (ops->log_fn) {
            ops->log_fn("recovery pivot aborted in PRE_MOVE: no executable fallback entry preserved", ops->ctx);
        }
        if (ops->close_fn) (void)ops->close_fn(oldroot_fd, ops->ctx);
        if (ops->umount_detach) (void)ops->umount_detach(newroot, ops->ctx);
        return STAGE1_PIVOT_ERR_NO_FALLBACK;
    }

    static const char *const kPseudoSrc[3] = { "/dev", "/proc", "/sys" };
    char pseudo_dst[3][160];
    int moved_cnt = 0;

    for (int i = 0; i < 3; ++i) {
        snprintf(pseudo_dst[i], sizeof(pseudo_dst[i]), "%s%s", newroot, kPseudoSrc[i]);
        if (!ops->mkdir_p || ops->mkdir_p(pseudo_dst[i], 0755, ops->ctx) != 0) {
            if (ops->log_fn) ops->log_fn("recovery mkdir pseudo-fs target failed in PRE_MOVE", ops->ctx);
            goto rollback_pre_move;
        }
    }

    for (int i = 0; i < 3; ++i) {
        if (ops->mount_move(kPseudoSrc[i], pseudo_dst[i], ops->ctx) != 0) {
            if (ops->log_fn) ops->log_fn("recovery pseudo-fs MS_MOVE failed in PRE_MOVE, restoring mounts", ops->ctx);
            goto rollback_pre_move;
        }
        moved_cnt = i + 1;
    }

    if (ops->chdir_fn(newroot, ops->ctx) != 0) {
        if (ops->log_fn) ops->log_fn("recovery chdir(newroot) failed in PRE_MOVE, restoring mounts", ops->ctx);
        goto rollback_pre_move;
    }

    if (ops->mount_move(newroot, "/", ops->ctx) != 0) {
        if (ops->log_fn) ops->log_fn("recovery MS_MOVE(newroot, /) failed in PRE_MOVE, restoring mounts", ops->ctx);
        if (ops->fchdir_fn(oldroot_fd, ops->ctx) != 0 || ops->chdir_fn("/", ops->ctx) != 0) {
            if (ops->log_fn) ops->log_fn("FATAL: PRE_MOVE cwd restore failed; refusing umount_detach", ops->ctx);
            if (ops->close_fn) {
                (void)ops->close_fn(fallback_fd, ops->ctx);
                (void)ops->close_fn(oldroot_fd, ops->ctx);
            }
            return STAGE1_PIVOT_ERR_ROLLBACK_FAILED;
        }
        goto rollback_pre_move;
    }

    /* Phase transition: newroot is now mounted onto "/" */
    phase = STAGE1_PIVOT_PHASE_ROOT_MOVED;
    if (out_phase) *out_phase = phase;

    if (ops->chroot_fn(".", ops->ctx) != 0 || ops->chdir_fn("/", ops->ctx) != 0) {
        if (ops->log_fn) ops->log_fn("recovery chroot/chdir failed in ROOT_MOVED, verifying full rollback", ops->ctx);
        int restore_rc = stage1_restore_oldroot_and_mounts_checked(
            oldroot_fd, newroot, kPseudoSrc, pseudo_dst, moved_cnt, ops);
        if (ops->close_fn) {
            (void)ops->close_fn(fallback_fd, ops->ctx);
            (void)ops->close_fn(oldroot_fd, ops->ctx);
        }
        if (restore_rc != 0) {
            if (ops->log_fn) {
                ops->log_fn("FATAL: ROOT_MOVED rollback incomplete; refusing umount_detach and entering bounded recovery", ops->ctx);
            }
            return STAGE1_PIVOT_ERR_ROOT_MOVED_UNRECOVERABLE;
        }
        if (ops->umount_detach && ops->umount_detach(newroot, ops->ctx) != 0) {
            if (ops->log_fn) {
                ops->log_fn("FATAL: ROOT_MOVED umount_detach failed after restore; entering bounded recovery", ops->ctx);
            }
            return STAGE1_PIVOT_ERR_ROOT_MOVED_UNRECOVERABLE;
        }
        return STAGE1_PIVOT_ERR_ROLLBACK_OK;
    }

    /* Phase transition: chroot(".") and chdir("/") both succeeded */
    phase = STAGE1_PIVOT_PHASE_SWITCHED;
    if (out_phase) *out_phase = phase;

    if (ops->execve_fn) {
        if (is_charger_mode) {
            char *chg_argv[] = { (char *)"/init", (char *)"--mode=charger", NULL };
            (void)ops->execve_fn("/init", chg_argv, envp, ops->ctx);
        } else {
            char *rec_argv[] = { (char *)"/init", NULL };
            (void)ops->execve_fn("/init", rec_argv, envp, ops->ctx);
        }
    }

    if (ops->log_fn) ops->log_fn("recovery /init execve failed in SWITCHED, verifying old root restore before fallback", ops->ctx);

    /* Only invoke preserved fallback_fd if old root + mounts + detach are fully verified restored */
    if (stage1_restore_oldroot_and_mounts_checked(
            oldroot_fd, newroot, kPseudoSrc, pseudo_dst, moved_cnt, ops) == 0) {
        if (!ops->umount_detach || ops->umount_detach(newroot, ops->ctx) == 0) {
            if (strcmp(fallback_name, "/system/bin/init") == 0) {
                char *stock_argv[] = { (char *)"/system/bin/init", (char *)"first_stage", NULL };
                (void)ops->fexecve_fn(fallback_fd, stock_argv, envp, ops->ctx);
            } else {
                char *fb_argv[] = { (char *)fallback_name, NULL };
                (void)ops->fexecve_fn(fallback_fd, fb_argv, envp, ops->ctx);
            }
        }
    } else if (ops->log_fn) {
        ops->log_fn("FATAL: SWITCHED old root restore failed; skipping fallback fexecve for bounded recovery", ops->ctx);
    }

    if (ops->close_fn) {
        (void)ops->close_fn(fallback_fd, ops->ctx);
        (void)ops->close_fn(oldroot_fd, ops->ctx);
    }
    return STAGE1_PIVOT_ERR_SWITCHED_FAILED;

rollback_pre_move:
    if (ops->close_fn) {
        (void)ops->close_fn(fallback_fd, ops->ctx);
        (void)ops->close_fn(oldroot_fd, ops->ctx);
    }
    if (stage1_rollback_pseudo_mounts_checked(kPseudoSrc, pseudo_dst, moved_cnt, ops) != 0) {
        if (ops->log_fn) {
            ops->log_fn("FATAL: PRE_MOVE pseudo-fs rollback failed; refusing umount_detach", ops->ctx);
        }
        return STAGE1_PIVOT_ERR_ROLLBACK_FAILED;
    }
    if (ops->umount_detach && ops->umount_detach(newroot, ops->ctx) != 0) {
        if (ops->log_fn) {
            ops->log_fn("FATAL: PRE_MOVE umount_detach failed after rollback", ops->ctx);
        }
        return STAGE1_PIVOT_ERR_ROLLBACK_FAILED;
    }
    return STAGE1_PIVOT_ERR_ROLLBACK_OK;
}

int stage1_pivot_to_recovery_tx(const char *newroot, int is_charger_mode,
                                stage1_slot_t slot, char *const envp[],
                                const stage1_pivot_ops_t *ops) {
    return stage1_pivot_to_recovery_tx_ex(newroot, is_charger_mode, slot, envp, ops, NULL);
}

#ifndef DIJUN_STAGE1_MAIN_UNIT_TEST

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
    if (mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755") != 0 && errno != EBUSY) {
        kmsg_log("WARN: mount devtmpfs /dev failed");
    }
    if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0 && errno != EBUSY) {
        kmsg_log("WARN: mount proc /proc failed");
    }
    if (mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0 && errno != EBUSY) {
        kmsg_log("WARN: mount sysfs /sys failed");
    }
    if (stage1_prepare_early_devfs("/") != 0) {
        kmsg_log("WARN: stage1_prepare_early_devfs failed");
    }

    char cmdline[4096], bootconfig[8192];
    read_proc_text("/proc/cmdline", cmdline, sizeof(cmdline));
    read_proc_text("/proc/bootconfig", bootconfig, sizeof(bootconfig));

    char slot_suffix[4] = "_b";
    int slot_fallback_warn = 0;
    stage1_slot_t slot = stage1_resolve_slot_suffix(cmdline, bootconfig,
                                                    slot_suffix, &slot_fallback_warn);
    if (slot == STAGE1_SLOT_UNKNOWN) {
        (void)stage1_bounded_recovery(
            "FAIL_CLOSED: conflicting slot_suffix in cmdline/bootconfig; bounded recovery reboot",
            5U, &kSysPivotOps);
        return 1;
    }
    if (slot_fallback_warn) {
        kmsg_log("WARN: missing/invalid androidboot.slot_suffix, safe fallback to _b");
    }

    int has_hmos_probe = (access("/dijun-compat-v1/hmos-probe", X_OK) == 0);
    int usb_attached = stage1_is_typec_partner_attached("/sys");
    int volup = poll_volumeup_500ms();

    stage1_route_plan_t plan;
    if (stage1_decide_route("/dev/block/by-name/misc", volup,
                            cmdline, bootconfig, usb_attached, &plan) != 0) {
        kmsg_log("WARN: stage1_decide_route error, falling back to HMOS_MAIN");
        memset(&plan, 0, sizeof(plan));
        plan.active_slot = slot;
        plan.route = STAGE1_ROUTE_HMOS_MAIN;
        snprintf(plan.slot_suffix, sizeof(plan.slot_suffix), "%s", slot_suffix);
    }

    /* Bug-Hunt #10: When handing off directly to vendor_boot hmos-probe (STAGE1_ROUTE_HMOS_MAIN),
     * do NOT pre-load kernel modules in stage1-init so hmos-probe owns the frozen 23+6 WDT/USB
     * closure and full bootconfig hwid parameters with zero preexisting-module race.
     * Only load stage1 early modules when entering Recovery/Fastbootd or when hmos-probe is absent. */
    if (plan.route != STAGE1_ROUTE_HMOS_MAIN || !has_hmos_probe) {
        stage1_mod_stats_t mstats;
        if (stage1_load_early_modules("/lib/modules", "O1_dijun", NULL, NULL, &mstats) != 0) {
            kmsg_log("WARN: stage1_load_early_modules returned error");
        }
        if (!plan.djbc_consumed && access("/dev/block/by-name/misc", R_OK) == 0) {
            if (stage1_decide_route("/dev/block/by-name/misc", volup,
                                    cmdline, bootconfig, usb_attached, &plan) != 0) {
                kmsg_log("WARN: second stage1_decide_route failed, keeping previous plan");
            }
        }
    }
    kmsg_log(plan.reason);

    if (plan.route == STAGE1_ROUTE_RECOVERY_UI ||
        plan.route == STAGE1_ROUTE_RECOVERY_AUTO_OTA ||
        plan.route == STAGE1_ROUTE_FASTBOOTD ||
        plan.route == STAGE1_ROUTE_CHARGER_UI) {
        int rec_mount_ok = 0;
        if ((mkdir("/newroot_rec", 0755) == 0 || errno == EEXIST) &&
            chmod("/newroot_rec", 0755) == 0 &&
            mount("tmpfs", "/newroot_rec", "tmpfs", 0, "size=128M,mode=0755") == 0) {
            rec_mount_ok = 1;
        } else {
            kmsg_log("recovery tmpfs mount failed, falling back to HarmonyOS main");
            plan.route = STAGE1_ROUTE_HMOS_MAIN;
        }
        if (rec_mount_ok) {
            char rec_part[32] = "recovery_b";
            char rec_dev[128];
            if (stage1_format_slot_partition("recovery", plan.slot_suffix,
                                             rec_part, sizeof(rec_part)) != 0) {
                snprintf(rec_part, sizeof(rec_part), "recovery_b");
            }
            snprintf(rec_dev, sizeof(rec_dev), "/dev/block/by-name/%s", rec_part);
            char err[128] = "";
            int prc = stage1_prepare_recovery_or_fallback(
                rec_dev, "/newroot_rec", &plan, err, sizeof(err));
            if (prc == 0 && plan.route != STAGE1_ROUTE_HMOS_MAIN) {
                stage1_pivot_phase_t pivot_phase = STAGE1_PIVOT_PHASE_PRE_MOVE;
                int tx_rc = stage1_pivot_to_recovery_tx_ex(
                    "/newroot_rec",
                    (plan.route == STAGE1_ROUTE_CHARGER_UI) ? 1 : 0,
                    slot, envp, &kSysPivotOps, &pivot_phase);
                if (!stage1_pivot_can_fallback_hmos(tx_rc)) {
                    /* Unverified rollback or post-move/post-switch failure -> bounded recovery */
                    (void)stage1_bounded_recovery(
                        "FATAL: recovery pivot failed without verified full rollback",
                        5U, &kSysPivotOps);
                    return 1;
                }
                kmsg_log("recovery pivot aborted with verified clean rollback, falling back to HarmonyOS main");
            } else {
                (void)umount2("/newroot_rec", MNT_DETACH);
            }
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

    /* P1-01: Bounded fatal recovery instead of infinite watchdog petting hang */
    (void)stage1_bounded_recovery(
        "FATAL: no stage2 entry found, triggering bounded recovery reboot",
        5U, &kSysPivotOps);
    return 1;
}
#endif /* !DIJUN_STAGE1_MAIN_UNIT_TEST */
