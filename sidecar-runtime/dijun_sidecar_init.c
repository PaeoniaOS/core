/* SPDX-License-Identifier: Apache-2.0
 * dijun_sidecar_init.c — Deterministic 10-step bootstrapper for dijun Bionic Sidecar.
 * Target: /vendor/bin/dijun_sidecar_init (static AArch64 ELF, domain dijun_sidecar_init).
 *
 * Architectural invariants (方案-dijun通用Bionic_Sidecar底座-20261118.md §1.2 & §4.1):
 *   1. Shares init_user_ns + init_net + init_pid_ns (NEVER CLONE_NEWUSER/NEWNET/NEWPID).
 *   2. Enrolls in host v1 /dev/frz/dijun_sidecar & /dev/pids/dijun_sidecar (pids.max=2048, cam_provider=640).
 *   3. unshare(CLONE_NEWNS) + MS_REC|MS_SLAVE + private cgroup2 + BPF_CGROUP_DEVICE
 *      (hard-blocking /dev/dri/card0 226:0 and dangerous GPT partitions).
 *   4. Unattended fast-charge guard: batterysecret (W2) is NEVER started unless
 *      --allow-fastcharge-auth is explicitly passed on argv.
 */
#define _GNU_SOURCE
#include "dijun_bpf_devcg.h"
#include "dijun_prop_area.h"
#include "dijun_seaaudio_protocol.h"
#include "dijun_sidecar_mounts.h"
#include "dijun_sidecar_protocol.h"
#include "dijun_sidecar_vpu_reap.h"
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
#include "../camera-daemon/src/cam_provider_sidecar_ctrl.h"
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/loop.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define SIDECAR_BUILD_ID "dijun-sidecar-init-20261216-r5 (compat:dijun-sidecar-init-20261208-r3p3 dijun-sidecar-init-20261206-mod08 dijun-sidecar-init-20261130-w49f dijun-sidecar-init-20261129-w49b dijun-sidecar-init-20261128-postw48 dijun-sidecar-init-20261127-wave4.6 dijun-sidecar-init-20261126-wave4.3 dijun-sidecar-init-20261124-wave3.7 dijun-sidecar-init-20261120-wave3.3)"

#define SIDECAR_EARLY_DEV_WAIT_MAX_MS  1500u
#define SIDECAR_EARLY_DEV_POLL_STEP_MS 25u
#define SIDECAR_KEYMINT_SOCK_PATH      DIJUN_SC_SOCK_DIR "/keymint.v1"
#define SIDECAR_MISA_PROBE_BIN         "/vendor/bin/dijun_misa_probe"
#define SIDECAR_MISA_TA_PATH           "/odm/mitee/ta/a3ba6512-6e0e-4065-93165e4a7d04ca08.ta"
#define SIDECAR_MISA_CONF_PATH         "/vendor/etc/face_auth/misa_sidecar.conf"
#define SIDECAR_MISA_SOCK_PATH         DIJUN_SC_SOCK_DIR "/face_misa.v1"
#define SIDECAR_MISA_FACE_AUTH_GID     1114u
#define SIDECAR_MISA_LISTEN_FD_ENV     "DIJUN_MISA_LISTEN_FD"
#define SIDECAR_MISA_BACKOFF_BASE_MS   200ULL
#define SIDECAR_MISA_BACKOFF_MAX_MS    5000ULL
#define SIDECAR_MISA_PROBE_SECON       "u:r:dijun_sidecar_bridge:s0"
#define SIDECAR_MISA_PROBE_UID         0u
#define SIDECAR_MISA_PROBE_GID         1000u
#define SIDECAR_MISA_PROBE_CAPS        ((1ull << CAP_CHOWN) | (1ull << CAP_SYS_NICE))
#define SIDECAR_OCR_WORKER_BIN         "/vendor/bin/dijun_ocr_bionic_worker"
#define SIDECAR_OCR_API_LIB_PATH       "/odm/lib64/libocr_api.so"
#define SIDECAR_OCR_MODEL_PRIMARY      "/odm/etc/camera/ocr_aio"
#define SIDECAR_OCR_MODEL_VENDOR       "/vendor/etc/dijun_ocr/models/ocr_aio"
#define SIDECAR_OCR_MODEL_SHARED       "/data/vendor/dijun/ocr_models/ocr_aio"
#define SIDECAR_OCR_CACHE_DIR          "/data/vendor/dijun/ocr_cache"
#define SIDECAR_OCR_SOCK_PATH          DIJUN_SC_SOCK_DIR "/ocr.v1"
#define SIDECAR_OCR_LISTEN_FD_ENV      "DIJUN_OCR_LISTEN_FD"
#define SIDECAR_OCR_IDLE_MS_STR        "15000"
#define SIDECAR_OCR_WORKER_SECON       "u:r:dijun_sidecar_bridge:s0"
#define SIDECAR_OCR_WORKER_UID         0u
#define SIDECAR_OCR_WORKER_GID         1000u
#define SIDECAR_OCR_WORKER_CAPS        (1ull << CAP_SYS_NICE)
#define DIJUN_SIDECAR_SELINUX_SHIM_SO  "/system/lib64/libsidecar_selinux_shim.so"
#define DIJUN_SIDECAR_NOTRACE_SHIM_SYS "/system/lib64/libdijun_sidecar_notrace_shim.so"
#define DIJUN_SIDECAR_NOTRACE_SHIM_VND "/vendor/lib64/libdijun_sidecar_notrace_shim.so"

static uint64_t sc_monotonic_ms(void);

#define STAGE_S0    DIJUN_STAGE_S0
#define STAGE_S1    DIJUN_STAGE_S1
#define STAGE_W3    DIJUN_STAGE_W3
#define STAGE_TIER1 DIJUN_STAGE_TIER1
#define STAGE_TIER2 DIJUN_STAGE_TIER2

/* OS4.0.5.0 /vendor/etc/fstab.O1_asic fallback for libnvram.so::NVM_Init()/ReadDefaultFstab() */
static const char k_fstab_o1_asic[] =
    "# Android fstab file (OS4.0.5.0 O1_asic runtime fallback)\n"
    "system /system erofs ro wait,slotselect,avb=vbmeta_system,logical,first_stage_mount\n"
    "system_ext /system_ext erofs ro wait,slotselect,avb=vbmeta_system,logical,first_stage_mount\n"
    "vendor /vendor erofs ro wait,slotselect,avb=vbmeta_vendor,logical,first_stage_mount\n"
    "product /product erofs ro wait,slotselect,avb=vbmeta,logical,first_stage_mount\n"
    "odm /odm erofs ro wait,slotselect,avb=vbmeta_vendor,logical,first_stage_mount\n"
    "/dev/block/by-name/misc /misc emmc defaults defaults\n"
    "/dev/block/by-name/metadata /metadata f2fs noatime,nosuid,nodev,discard wait,check,first_stage_mount\n"
    "/dev/block/by-name/persist /mnt/vendor/persist ext4 noatime,nosuid,nodev,barrier=1 wait,check\n"
    "/dev/block/by-name/nvram /nvram emmc defaults defaults\n"
    "/dev/block/by-name/proinfo /proinfo emmc defaults defaults\n"
    "/dev/block/by-name/protect_f /mnt/vendor/protect_f ext4 noatime,nosuid,nodev,noauto_da_alloc,commit=1,nodelalloc wait,check,formattable\n"
    "/dev/block/by-name/protect_s /mnt/vendor/protect_s ext4 noatime,nosuid,nodev,noauto_da_alloc,commit=1,nodelalloc wait,check,formattable\n"
    "/dev/block/by-name/nvdata /mnt/vendor/nvdata ext4 noatime,nosuid,nodev,noauto_da_alloc,commit=1,nodelalloc wait,check,formattable\n"
    "/dev/block/by-name/nvcfg /mnt/vendor/nvcfg ext4 noatime,nosuid,nodev,noauto_da_alloc,commit=1,nodelalloc wait,check,formattable\n";

/* Exact /linkerconfig/ld.config.txt (§3.4: SDK 37 [system] <-> SDK 35 [vendor] isolation) */
static const char k_ld_config_txt[] =
    "dir.vendor = /vendor/bin/\n"
    "dir.vendor = /odm/bin/\n"
    "dir.system = /system/bin/\n"
    "dir.system = /system_ext/bin/\n"
    "dir.system = /apex/com.android.runtime/bin/\n"
    "\n"
    "[vendor]\n"
    "additional.namespaces = system\n"
    "namespace.default.isolated = true\n"
    "namespace.default.visible = true\n"
    "namespace.default.search.paths = /odm/lib64:/odm/lib64/hw:/odm/lib64/camera:/odm/lib64/camera/suite:/odm/lib64/camera/node:/odm/lib64/camera/plugins:/odm/lib64/camera/plugins/common:/odm/lib64/camera/zsl:/vendor/lib64:/vendor/lib64/hw:/vendor/lib64/camera:/vendor/lib64/camera/suite:/vendor/lib64/camera/node:/vendor/lib64/egl:/vendor/lib64/mali_hybris:/vendor/lib64/soundfx:/vendor/lib64/vndk\n"
    "namespace.default.permitted.paths = /odm:/vendor:/system/vendor:/data/vendor:/mnt/vendor\n"
    "namespace.default.links = system\n"
    "namespace.default.link.system.shared_libs = libc.so:libm.so:libdl.so:libdl_android.so:liblog.so:libbinder_ndk.so:libvendorsupport.so:libvndksupport.so:libapexsupport.so:libnativewindow.so:libsync.so:libEGL.so:libGLESv1_CM.so:libGLESv2.so:libGLESv3.so:libvulkan.so:libcamera_metadata.so:libmediandk.so:libselinux.so:libcgrouprc.so:libandroid_net.so:libft2.so:libnpumanager.so:libwrapfd.so:libandroidicu.so:libstdc++.so:liblhdcv5.so\n"
    "\n"
    "namespace.system.isolated = true\n"
    "namespace.system.search.paths = /apex/com.android.runtime/lib64/bionic:/apex/com.android.i18n/lib64:/system/lib64:/system_ext/lib64\n"
    "namespace.system.permitted.paths = /system:/system_ext:/apex\n"
    "namespace.system.links = default\n"
    "namespace.system.link.default.shared_libs = libc.so:libm.so:libdl.so\n"
    "\n"
    "[system]\n"
    "additional.namespaces = sphal\n"
    "namespace.default.isolated = true\n"
    "namespace.default.search.paths = /apex/com.android.runtime/lib64/bionic:/apex/com.android.i18n/lib64:/system/lib64:/system_ext/lib64\n"
    "namespace.default.permitted.paths = /system:/system_ext:/apex:/data\n"
    "namespace.default.links = sphal\n"
    "namespace.default.link.sphal.shared_libs = libc.so:libm.so:libdl.so\n"
    "\n"
    "namespace.sphal.isolated = true\n"
    "namespace.sphal.visible = true\n"
    "namespace.sphal.search.paths = /odm/lib64:/odm/lib64/hw:/vendor/lib64:/vendor/lib64/hw:/vendor/lib64/egl:/vendor/lib64/mali_hybris\n"
    "namespace.sphal.permitted.paths = /odm:/vendor:/system/vendor\n"
    "namespace.sphal.links = default\n"
    "namespace.sphal.link.default.shared_libs = libc.so:libm.so:libdl.so:libdl_android.so:liblog.so:libvndksupport.so:libnativewindow.so:libsync.so\n";

/* Legacy fallback ld.config.txt used ONLY when camera_os4050_assets_mivi.erofs is NOT mounted
 * (so /system/lib64/{libhidlbase,libaconfig_storage_read_api_cc}.so are absent for libEGL). */
static const char k_ld_config_txt_legacy_sys_fallback[] =
    "dir.vendor = /vendor/bin/\n"
    "dir.vendor = /odm/bin/\n"
    "dir.system = /system/bin/\n"
    "dir.system = /system_ext/bin/\n"
    "dir.system = /apex/com.android.runtime/bin/\n"
    "\n"
    "[vendor]\n"
    "additional.namespaces = system\n"
    "namespace.default.isolated = true\n"
    "namespace.default.visible = true\n"
    "namespace.default.search.paths = /odm/lib64:/odm/lib64/hw:/odm/lib64/camera:/odm/lib64/camera/suite:/odm/lib64/camera/node:/odm/lib64/camera/plugins:/odm/lib64/camera/plugins/common:/odm/lib64/camera/zsl:/vendor/lib64:/vendor/lib64/hw:/vendor/lib64/camera:/vendor/lib64/camera/suite:/vendor/lib64/camera/node:/vendor/lib64/egl:/vendor/lib64/mali_hybris:/vendor/lib64/soundfx:/vendor/lib64/vndk\n"
    "namespace.default.permitted.paths = /odm:/vendor:/system/vendor:/data/vendor:/mnt/vendor\n"
    "namespace.default.links = system\n"
    "namespace.default.link.system.shared_libs = libc.so:libm.so:libdl.so:libdl_android.so:liblog.so:libbinder_ndk.so:libvendorsupport.so:libvndksupport.so:libapexsupport.so:libnativewindow.so:libsync.so:libEGL.so:libGLESv1_CM.so:libGLESv2.so:libGLESv3.so:libvulkan.so:libcamera_metadata.so:libmediandk.so:libselinux.so:libcgrouprc.so:libandroid_net.so:libft2.so:libnpumanager.so:libwrapfd.so:libandroidicu.so:libstdc++.so:liblhdcv5.so\n"
    "\n"
    "namespace.system.isolated = true\n"
    "namespace.system.search.paths = /apex/com.android.runtime/lib64/bionic:/apex/com.android.i18n/lib64:/system/lib64:/system_ext/lib64\n"
    "namespace.system.permitted.paths = /system:/system_ext:/apex\n"
    "namespace.system.links = default\n"
    "namespace.system.link.default.shared_libs = libc.so:libm.so:libdl.so:"
    "libhidlbase.so:libaconfig_storage_read_api_cc.so\n"
    "\n"
    "[system]\n"
    "additional.namespaces = sphal\n"
    "namespace.default.isolated = true\n"
    "namespace.default.search.paths = /apex/com.android.runtime/lib64/bionic:/apex/com.android.i18n/lib64:/system/lib64:/system_ext/lib64\n"
    "namespace.default.permitted.paths = /system:/system_ext:/apex:/data\n"
    "namespace.default.links = sphal\n"
    "namespace.default.link.sphal.shared_libs = libc.so:libm.so:libdl.so\n"
    "\n"
    "namespace.sphal.isolated = true\n"
    "namespace.sphal.visible = true\n"
    "namespace.sphal.search.paths = /odm/lib64:/odm/lib64/hw:/vendor/lib64:/vendor/lib64/hw:/vendor/lib64/egl:/vendor/lib64/mali_hybris\n"
    "namespace.sphal.permitted.paths = /odm:/vendor:/system/vendor\n"
    "namespace.sphal.links = default\n"
    "namespace.sphal.link.default.shared_libs = libc.so:libm.so:libdl.so:libdl_android.so:liblog.so:libvndksupport.so:libnativewindow.so:libsync.so\n";

static volatile sig_atomic_t g_stop = 0;
static bool g_userauth_ro_mounted = false;
static bool g_chipset_stage_mounted = false;
static int g_diag_bytes = 0;

static void sig_handler(int sig) {
    (void)sig;
    g_stop = 1;
}

static void sc_log(const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(msg, sizeof(msg) - 2, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n > sizeof(msg) - 2) n = (int)(sizeof(msg) - 2);
    msg[n++] = '\n';
    msg[n] = '\0';

    (void)write(STDERR_FILENO, msg, (size_t)n);

    int kfd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (kfd >= 0) {
        char kbuf[560];
        int kn = snprintf(kbuf, sizeof(kbuf), "<6>dijun_sidecar: %s", msg);
        if (kn > 0) (void)write(kfd, kbuf, (size_t)kn);
        close(kfd);
    }

    if (g_diag_bytes < 65536) {
        int dfd = open("/data/vendor/sidecar_diag.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (dfd >= 0) {
            ssize_t w = write(dfd, msg, (size_t)n);
            if (w > 0) g_diag_bytes += (int)w;
            close(dfd);
        }
    }
}

static int mkdir_p(const char *path, mode_t mode) {
    char tmp[384];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -ENAMETOOLONG;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -errno;
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -errno;
    return 0;
}

static int write_text_file(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    size_t len = strlen(s);
    ssize_t w = write(fd, s, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -EIO;
}

/* Write to an already-existing kernel pseudofile (cgroup.procs, pids.max, /proc, /sys)
 * WITHOUT O_CREAT and WITHOUT O_TRUNC: under Enforcing=1, O_CREAT on cgroupfs triggers
 * cgroup/cgroup2:file {create} DENY and O_TRUNC triggers {setattr} DENY. */
static int write_existing_pseudo_file(const char *path, const char *s) {
    if (!path || !path[0] || !s) return -EINVAL;
    int fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t len = strlen(s);
    size_t off = 0u;
    int rc = 0;
    while (off < len) {
        ssize_t w = write(fd, s + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (w == 0) {
            rc = -EIO;
            break;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0 && rc == 0) {
        rc = -errno;
    }
    return rc;
}

static int write_existing_pseudo_file_at(int dirfd, const char *rel_name, const char *s) {
    if (dirfd < 0 || !rel_name || !rel_name[0] || !s) return -EINVAL;
    int fd = openat(dirfd, rel_name, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t len = strlen(s);
    size_t off = 0u;
    int rc = 0;
    while (off < len) {
        ssize_t w = write(fd, s + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (w == 0) {
            rc = -EIO;
            break;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0 && rc == 0) {
        rc = -errno;
    }
    return rc;
}

static int write_pidfile_atomic_0644(const char *dir, const char *name, pid_t pid) {
    if (!dir || !dir[0] || !name || !name[0] || pid <= 1) return -EINVAL;
    char dst[384], tmp[448], buf[32];
    int dn = snprintf(dst, sizeof(dst), "%s/%s", dir, name);
    if (dn <= 0 || (size_t)dn >= sizeof(dst)) return -ENAMETOOLONG;

    struct stat dst_st;
    if (lstat(dst, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        return -EPERM;
    }

    static unsigned s_pid_seq = 0u;
    unsigned seq = __atomic_add_fetch(&s_pid_seq, 1u, __ATOMIC_RELAXED);
    int tn = snprintf(tmp, sizeof(tmp), "%s/.%s.tmp.%ld.%u", dir, name, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) return -ENAMETOOLONG;
    (void)unlink(tmp);

    int n = snprintf(buf, sizeof(buf), "%d\n", (int)pid);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return -EINVAL;

    mode_t old_um = umask(0022);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    int oerr = (fd < 0) ? errno : 0;
    (void)umask(old_um);
    if (fd < 0) return -oerr;

    int werr = 0;
    size_t off = 0u;
    while (off < (size_t)n) {
        ssize_t w = write(fd, buf + off, (size_t)n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            werr = -errno;
            break;
        }
        if (w == 0) {
            werr = -EIO;
            break;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0 && werr == 0) werr = -errno;
    if (werr != 0) {
        (void)unlink(tmp);
        return werr;
    }
    if (lstat(dst, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        (void)unlink(tmp);
        return -EPERM;
    }
    if (rename(tmp, dst) != 0) {
        int rerr = -errno;
        (void)unlink(tmp);
        return rerr;
    }
    return 0;
}

static void publish_sidecar_pidfile(const char *name, pid_t pid) {
    if (!name || !name[0] || pid <= 1) return;
    /* Publish to controlled runtime/shared dirs (tmpfs socket dir is fresh every boot;
     * /data/vendor/dijun mirrors to host /data/dijun-sidecar/data_vendor/dijun). */
    (void)write_pidfile_atomic_0644("/dev/dijun_sidecar_runtime", name, pid);
    (void)write_pidfile_atomic_0644("/dev/unix/socket/dijun", name, pid);
    (void)write_pidfile_atomic_0644("/data/vendor/dijun", name, pid);
}

static void clear_sidecar_pidfile(const char *name) {
    if (!name || !name[0]) return;
    static const char *const dirs[] = {
        "/dev/dijun_sidecar_runtime",
        "/dev/unix/socket/dijun",
        "/data/vendor/dijun",
    };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        char p[256];
        int n = snprintf(p, sizeof(p), "%s/%s", dirs[i], name);
        if (n > 0 && (size_t)n < sizeof(p)) {
            (void)unlink(p);
        }
    }
}

static unsigned wait_early_core_devs_in(const char *dev_root, unsigned max_wait_ms) {
    if (!dev_root || !dev_root[0]) dev_root = "/dev";
    /* Wait boundedly ONLY for non-directory-hotplug core nodes needed before
     * step2_cgroup2_bpf_guard(). /dev/snd/{controlC0,pcmC0D*} are decoupled because
     * /dev/snd is directory-level MS_BIND mounted and late ALSA probes are hot-synced
     * by sync_dynamic_audio_nodes() in the main epoll loop. */
    static const char *const k_early_nodes[] = {
        "app_router_hal",
        "direct_channel",
        "xring_audio_cal",
        "xring_audio_tool",
        "tee0",
        "teepriv0",
    };
    const uint64_t t0 = sc_monotonic_ms();
    unsigned waited_ms = 0u;
    for (;;) {
        bool all_ready = true;
        for (size_t i = 0; i < sizeof(k_early_nodes) / sizeof(k_early_nodes[0]); i++) {
            char p[320];
            int n = snprintf(p, sizeof(p), "%s/%s", dev_root, k_early_nodes[i]);
            if (n <= 0 || (size_t)n >= sizeof(p) || access(p, F_OK) != 0) {
                all_ready = false;
                break;
            }
        }
        uint64_t now = sc_monotonic_ms();
        waited_ms = (now >= t0) ? (unsigned)(now - t0) : waited_ms;
        if (all_ready || waited_ms >= max_wait_ms) {
            break;
        }
        unsigned rem = max_wait_ms - waited_ms;
        unsigned step = (rem < SIDECAR_EARLY_DEV_POLL_STEP_MS) ? rem : SIDECAR_EARLY_DEV_POLL_STEP_MS;
        if (step == 0u) break;
        usleep((useconds_t)step * 1000u);
        waited_ms += step;
    }
    uint64_t tend = sc_monotonic_ms();
    if (tend >= t0) waited_ms = (unsigned)(tend - t0);
    return waited_ms;
}

#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
int dijun_sidecar_write_existing_pseudo_file_for_test(const char *path, const char *s) {
    return write_existing_pseudo_file(path, s);
}

int dijun_sidecar_write_pidfile_atomic_for_test(const char *dir, const char *name, pid_t pid) {
    return write_pidfile_atomic_0644(dir, name, pid);
}

unsigned dijun_sidecar_wait_early_core_devs_for_test(const char *dev_root, unsigned max_wait_ms) {
    return wait_early_core_devs_in(dev_root, max_wait_ms);
}

const char *dijun_sidecar_keymint_sock_path_for_test(void) {
    return SIDECAR_KEYMINT_SOCK_PATH;
}
#endif

/* Verify architectural redlines 1-3: MUST share init_user_ns, init_net, init_pid_ns */
static int verify_shared_init_namespaces(void) {
    static const char *const ns_names[] = { "user", "net", "pid" };
    for (size_t i = 0; i < 3; i++) {
        char p_self[64], p_init[64];
        struct stat st_self, st_init;
        snprintf(p_self, sizeof(p_self), "/proc/self/ns/%s", ns_names[i]);
        snprintf(p_init, sizeof(p_init), "/proc/1/ns/%s", ns_names[i]);
        if (stat(p_self, &st_self) == 0 && stat(p_init, &st_init) == 0) {
            if (st_self.st_ino != st_init.st_ino) {
                sc_log("FATAL: %s namespace differs from PID 1 (%lu != %lu)!",
                       ns_names[i], (unsigned long)st_self.st_ino, (unsigned long)st_init.st_ino);
                return -EPERM;
            }
        }
    }
    return 0;
}

static void detect_slot_suffix(char *out, size_t cap) {
    snprintf(out, cap, "_b");
    int fd = open("/proc/bootconfig", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        char buf[4096];
        ssize_t n = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
                        ? read(fd, buf, sizeof(buf) - 1)
                        : -1;
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            const char *p = strstr(buf, "androidboot.slot_suffix");
            if (p) {
                if (strstr(p, "\"_a\"") || strstr(p, "= _a") || strstr(p, "=_a"))
                    snprintf(out, cap, "_a");
                else if (strstr(p, "\"_b\"") || strstr(p, "= _b") || strstr(p, "=_b"))
                    snprintf(out, cap, "_b");
            }
        }
    }
}

#define SIDECAR_PIDS_CGROUP_DIR      "/dev/pids/dijun_sidecar"
#define SIDECAR_PIDS_MAX_DEFAULT     2048u
#define SIDECAR_PIDS_MAX_STR         "2048\n"
#define SIDECAR_CAM_PIDS_CGROUP_DIR  "/dev/pids/dijun_sidecar/cam_provider"
#define SIDECAR_CAM_PIDS_MAX_DEFAULT 640u
#define SIDECAR_CAM_PIDS_MAX_STR     "640\n"
#define SIDECAR_CAM_PIDS_PROCS_PATH  "/dev/pids/dijun_sidecar/cam_provider/cgroup.procs"

static int g_cam_prov_cgroup_dirfd = -1;
static uint64_t g_cam_prov_cgroup_enroll_err_count = 0ULL;

static int setup_sidecar_pids_cgroups_with_dirfd(const char *pids_root,
                                                 pid_t self_pid,
                                                 int *out_cam_dirfd) {
    if (!pids_root || !pids_root[0] || self_pid <= 0) return -EINVAL;
    char pid_str[32];
    snprintf(pid_str, sizeof(pid_str), "%d\n", (int)self_pid);

    int ret = 0;
    if (mkdir(pids_root, 0755) == 0 || errno == EEXIST) {
        char max_p[320], procs_p[320], cam_dir[320], cam_max_p[352];
        int n1 = snprintf(max_p, sizeof(max_p), "%s/pids.max", pids_root);
        int n2 = snprintf(procs_p, sizeof(procs_p), "%s/cgroup.procs", pids_root);
        int n3 = snprintf(cam_dir, sizeof(cam_dir), "%s/cam_provider", pids_root);
        int n4 = snprintf(cam_max_p, sizeof(cam_max_p), "%s/cam_provider/pids.max", pids_root);
        if (n1 <= 0 || (size_t)n1 >= sizeof(max_p) ||
            n2 <= 0 || (size_t)n2 >= sizeof(procs_p) ||
            n3 <= 0 || (size_t)n3 >= sizeof(cam_dir) ||
            n4 <= 0 || (size_t)n4 >= sizeof(cam_max_p)) {
            return -ENAMETOOLONG;
        }
        int mrc = write_existing_pseudo_file(max_p, SIDECAR_PIDS_MAX_STR);
        if (mrc != 0) {
            sc_log("step1: set %s failed rc=%d", max_p, mrc);
            ret = mrc;
        }
        int prc = write_existing_pseudo_file(procs_p, pid_str);
        if (prc != 0) {
            sc_log("step1: enroll %s failed rc=%d", procs_p, prc);
            if (ret == 0) ret = prc;
        }
        if (mkdir(cam_dir, 0755) == 0 || errno == EEXIST) {
            int cmrc = write_existing_pseudo_file(cam_max_p, SIDECAR_CAM_PIDS_MAX_STR);
            if (cmrc != 0) {
                sc_log("step1: set %s failed rc=%d", cam_max_p, cmrc);
                if (ret == 0) ret = cmrc;
            }
            if (out_cam_dirfd) {
                int cdir_fd = open(cam_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (cdir_fd < 0) {
                    int oerr = -errno;
                    sc_log("step1: ERROR pin dirfd %s failed rc=%d", cam_dir, oerr);
                    if (ret == 0) ret = oerr;
                } else {
                    if (*out_cam_dirfd >= 0) close(*out_cam_dirfd);
                    *out_cam_dirfd = cdir_fd;
                    sc_log("step1: pinned cam_provider cgroup dirfd=%d (%s)", cdir_fd, cam_dir);
                }
            }
        } else {
            int cerr = -errno;
            sc_log("step1: mkdir %s failed rc=%d", cam_dir, cerr);
            if (ret == 0) ret = cerr;
        }
    } else {
        ret = -errno;
    }
    return ret;
}

static int setup_sidecar_pids_cgroups_in(const char *pids_root, pid_t self_pid) {
    return setup_sidecar_pids_cgroups_with_dirfd(pids_root, self_pid, NULL);
}

static int enroll_cam_provider_cgroup_pid(int dirfd,
                                          const char *procs_path,
                                          pid_t pid,
                                          bool track_err) {
    if (pid <= 1) return -EINVAL;
    char pid_str[32];
    snprintf(pid_str, sizeof(pid_str), "%d\n", (int)pid);
    int rc = -ENOENT;
    if (dirfd >= 0) {
        rc = write_existing_pseudo_file_at(dirfd, "cgroup.procs", pid_str);
    } else if (procs_path && procs_path[0]) {
        rc = write_existing_pseudo_file(procs_path, pid_str);
    }
    if (rc != 0 && rc != -ESRCH) {
        if (track_err) {
            uint64_t errs = __atomic_add_fetch(&g_cam_prov_cgroup_enroll_err_count, 1ULL, __ATOMIC_RELAXED);
            sc_log("cam_s1: ERROR enroll cam_provider cgroup.procs pid=%d failed rc=%d dirfd=%d path=%s (enroll_errs=%llu)",
                   (int)pid, rc, dirfd,
                   (procs_path && procs_path[0]) ? procs_path : "(none)",
                   (unsigned long long)errs);
        } else {
            sc_log("cam_s1: ERROR child enroll cam_provider cgroup.procs pid=%d failed rc=%d dirfd=%d path=%s",
                   (int)pid, rc, dirfd,
                   (procs_path && procs_path[0]) ? procs_path : "(none)");
        }
    }
    return rc;
}

/* Step 1: Host v1 cgroups (/dev/frz & /dev/pids) + unshare(CLONE_NEWNS) + MS_SLAVE */
static int step1_cgroup_v1_and_mount_ns(void) {
    char pid_str[32];
    snprintf(pid_str, sizeof(pid_str), "%d\n", (int)getpid());

    if (mkdir("/dev/frz/dijun_sidecar", 0755) == 0 || errno == EEXIST) {
        int frc = write_existing_pseudo_file("/dev/frz/dijun_sidecar/cgroup.procs", pid_str);
        if (frc != 0) {
            sc_log("step1: enroll /dev/frz/dijun_sidecar/cgroup.procs failed rc=%d", frc);
        }
    }
    (void)setup_sidecar_pids_cgroups_with_dirfd(SIDECAR_PIDS_CGROUP_DIR, getpid(),
                                                &g_cam_prov_cgroup_dirfd);

    if (unshare(CLONE_NEWNS) != 0) {
        sc_log("step1: unshare(CLONE_NEWNS) failed errno=%d", errno);
        return -errno;
    }
    if (mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL) != 0) {
        sc_log("step1: MS_REC|MS_SLAVE failed errno=%d", errno);
        return -errno;
    }
    return 0;
}

static bool is_forbidden_dev_path(const char *path) {
    return dijun_is_forbidden_dev_path(path);
}

static bool is_allowed_sidecar_part(const char *part_base) {
    if (!part_base) return false;
    return dijun_is_ufs_baseband_part(part_base) ||
           strcmp(part_base, "nvram") == 0 ||
           strcmp(part_base, "proinfo") == 0;
}

/* Prefer XRING UFS by-name path before generic /dev/block/by-name (strict whitelist only). */
static bool resolve_sidecar_ro_block_dev(const char *part_base, const char *slot_suffix,
                                         char *out, size_t cap) {
    if (!is_allowed_sidecar_part(part_base)) return false;
    const char *sfx = (slot_suffix && slot_suffix[0]) ? slot_suffix : "";
    char cand1[256], cand2[256];
    snprintf(cand1, sizeof(cand1),
             "/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/%s%s", part_base, sfx);
    snprintf(cand2, sizeof(cand2),
             "/dev/block/by-name/%s%s", part_base, sfx);
    if (is_forbidden_dev_path(cand1) || is_forbidden_dev_path(cand2)) return false;
    if (access(cand1, F_OK) == 0) {
        snprintf(out, cap, "%s", cand1);
        return true;
    }
    if (access(cand2, F_OK) == 0) {
        snprintf(out, cap, "%s", cand2);
        return true;
    }
    snprintf(out, cap, "%s", cand2);
    return false;
}

static bool probe_dev_pair(const char *path, struct dijun_dev_pair *out) {
    if (is_forbidden_dev_path(path)) return false;
    struct stat st;
    if (stat(path, &st) != 0) return false;
    if (!S_ISCHR(st.st_mode) && !S_ISBLK(st.st_mode)) return false;
    out->major = major(st.st_rdev);
    out->minor = minor(st.st_rdev);
    return out->major != 0;
}

static void add_char_pair_if_present_cfg(struct dijun_bpf_devcg_cfg *cfg, const char *path) {
    if (is_forbidden_dev_path(path)) return;
    if (cfg->allow_char_pair_cnt >= DIJUN_BPF_MAX_CHAR_PAIRS) return;
    struct dijun_dev_pair p = {0, 0};
    if (probe_dev_pair(path, &p)) {
        if (p.major == 226 && p.minor == 0) return; /* NEVER allow /dev/dri/card0 */
        for (size_t i = 0; i < cfg->allow_char_pair_cnt; i++) {
            if (cfg->allow_char_pairs[i].major == p.major &&
                cfg->allow_char_pairs[i].minor == p.minor) return;
        }
        cfg->allow_char_pairs[cfg->allow_char_pair_cnt++] = p;
    }
}

static void add_char_major_unique(struct dijun_bpf_devcg_cfg *cfg, uint32_t maj) {
    if (maj == 0 || maj == 226 || cfg->allow_char_major_cnt >= DIJUN_BPF_MAX_CHAR_MAJ) return;
    for (size_t i = 0; i < cfg->allow_char_major_cnt; i++) {
        if (cfg->allow_char_majors[i] == maj) return;
    }
    cfg->allow_char_majors[cfg->allow_char_major_cnt++] = maj;
}

static bool sc_contains_icase(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p != '\0'; p++) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0') {
            unsigned char a = (unsigned char)p[i];
            unsigned char b = (unsigned char)needle[i];
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (unsigned char)(b - 'A' + 'a');
            if (a != b) break;
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

static int sc_touchscreen_name_prio(const char *name) {
    if (!name || !name[0]) return 0;
    if (sc_contains_icase(name, "synaptics")) return 4;
    if (sc_contains_icase(name, "Xiaomi_Touch")) return 3;
    if (sc_contains_icase(name, "fts_ts") ||
        sc_contains_icase(name, "goodix") ||
        sc_contains_icase(name, "xiaomi_ts") ||
        sc_contains_icase(name, "Touchscreen")) {
        return 1;
    }
    return 0;
}

/* Discover the primary touchscreen /dev/input/eventN via sysfs device/name without opening
 * unrelated host input devices (power button, volume keys, haptics). */
static bool find_touchscreen_evdev_in_sysfs(const char *sys_input_dir, char *out_dev, size_t out_cap) {
    if (!out_dev || out_cap < 20u) return false;
    out_dev[0] = '\0';
    const char *dirp = (sys_input_dir && sys_input_dir[0]) ? sys_input_dir : "/sys/class/input";
    DIR *d = opendir(dirp);
    if (!d) return false;

    int best_prio = 0;
    unsigned long best_ev_num = ~0ul;
    char best_name[32];
    best_name[0] = '\0';
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "event", 5) != 0 || de->d_name[5] < '0' || de->d_name[5] > '9') {
            continue;
        }
        bool digits_ok = true;
        for (const char *c = de->d_name + 5; *c != '\0'; c++) {
            if (*c < '0' || *c > '9') { digits_ok = false; break; }
        }
        if (!digits_ok || strlen(de->d_name + 5) > 6u || strlen(de->d_name) >= sizeof(best_name)) continue;
        unsigned long ev_num = strtoul(de->d_name + 5, NULL, 10);

        char np[256];
        int nn = snprintf(np, sizeof(np), "%s/%s/device/name", dirp, de->d_name);
        if (nn <= 0 || (size_t)nn >= sizeof(np)) continue;
        int fd = open(np, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) continue;
        char buf[128];
        ssize_t r = read(fd, buf, sizeof(buf) - 1u);
        close(fd);
        if (r <= 0) continue;
        buf[r] = '\0';
        int prio = sc_touchscreen_name_prio(buf);
        if (prio > best_prio || (prio > 0 && prio == best_prio && ev_num < best_ev_num)) {
            best_prio = prio;
            best_ev_num = ev_num;
            snprintf(best_name, sizeof(best_name), "%s", de->d_name);
        }
    }
    closedir(d);
    if (best_prio <= 0 || !best_name[0]) return false;
    int dn = snprintf(out_dev, out_cap, "/dev/input/%s", best_name);
    return (dn > 0 && (size_t)dn < out_cap);
}

#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
bool dijun_test_find_touchscreen_evdev(const char *sys_input_dir, char *out_dev, size_t out_cap) {
    return find_touchscreen_evdev_in_sysfs(sys_input_dir, out_dev, out_cap);
}
#endif

/* Step 2: Explicit private cgroup2 mount & BPF_CGROUP_DEVICE enforcement */
static int step2_cgroup2_bpf_guard(uint32_t binderfs_major, bool enable_nfc_bridge) {
    struct dijun_bpf_devcg_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));

    /* Deny host HMOS binder char nodes if present */
    static const char *const host_binders[] = { "/dev/binder", "/dev/hwbinder", "/dev/vndbinder" };
    for (size_t i = 0; i < 3; i++) {
        struct dijun_dev_pair p = {0, 0};
        if (probe_dev_pair(host_binders[i], &p))
            cfg.deny_host_binder[cfg.deny_host_binder_cnt++] = p;
    }

    /* HARD REDLINE: Allow ZERO raw UFS block partitions in BPF (nvram/proinfo run on isolated tmpfs/loop 7:*) */

    if (binderfs_major != 0) add_char_major_unique(&cfg, binderfs_major);

    /* Probe dynamic majors/minors for §4.2 whitelist (STRICTLY NEVER rpmb0 or dri/card0) */
    static const char *const exact_chars[] = {
        "/dev/ashmem", "/dev/hwrng", "/dev/uhid", "/dev/uinput",
        "/dev/app_router_hal", "/dev/direct_channel",
        "/dev/tee0", "/dev/teepriv0", "/dev/ufs-bsg0", "/dev/timestamp",
        "/dev/xring_audio_cal", "/dev/xring_audio_tool",
        "/dev/vi530x", "/dev/stmvl53l8", "/dev/camlog", "/dev/cameralog", "/dev/ois",
        "/dev/xrisp-manager", "/dev/xrisp-reg", "/dev/xrisp-rproc", "/dev/xrisp_ramlog",
        "/dev/xvp_queue", "/dev/xvp",
        "/dev/graphics/dpu_iommu", "/dev/graphics/dpu_iommu_dev",
        "/dev/graphics/gcb_wb", "/dev/graphics/cmdlist",
        "/dev/dpu_iommu_dev", "/dev/gcb_wb", "/dev/cmdlist",
        "/dev/wwan_pwrctl", "/dev/wwanD0AUD", "/dev/wwanD0Speech", "/dev/wwanD0MIPC6",
        "/dev/gps2scp",
        "/dev/xiaomi-fp", "/dev/mifp_id", "/dev/mi_display/disp_feature", "/dev/xiaomi-touch",
        "/dev/mali0", "/dev/xr_dmabuf_helper", "/dev/xr_meminfo",
        "/dev/xring_vdec", "/dev/xring_venc", "/dev/xring_vpu_memmap", "/dev/memalloc",
        "/dev/hpc-cdev", "/dev/hpc-aon", "/dev/hpc-heap", "/dev/hpc-rpmsg",
        "/dev/hpc-mdr", "/dev/hpc-mitee-crypto", "/dev/ocm-buf",
        "/dev/npu_freq_qos_min", "/dev/npu_freq_qos_max",
        "/dev/xiaomi-nfcese", "/dev/sr200"
    };
    for (size_t i = 0; i < sizeof(exact_chars) / sizeof(exact_chars[0]); i++) {
        add_char_pair_if_present_cfg(&cfg, exact_chars[i]);
    }
    if (enable_nfc_bridge) {
        add_char_pair_if_present_cfg(&cfg, "/dev/nxp-nci");
    }
    struct dijun_dev_pair sr200_dp = {0, 0};
    if (probe_dev_pair("/dev/sr200", &sr200_dp)) {
        add_char_pair_if_present_cfg(&cfg, "/dev/sr200");
        sc_log("step2: BPF allow /dev/sr200 char %u:%u", sr200_dp.major, sr200_dp.minor);
    }
    {
        char ts_evdev[64];
        if (find_touchscreen_evdev_in_sysfs("/sys/class/input", ts_evdev, sizeof(ts_evdev))) {
            struct dijun_dev_pair ts_dp = {0, 0};
            if (probe_dev_pair(ts_evdev, &ts_dp)) {
                add_char_pair_if_present_cfg(&cfg, ts_evdev);
                sc_log("step2: BPF allow touchscreen %s char %u:%u", ts_evdev, ts_dp.major, ts_dp.minor);
            }
        }
    }

    /* Dynamic major families for dma_heap, wwan*, xring_audio_*, v4l2/media if present.
     * Pre-authorize Linux standard VIDEO_MAJOR (81) unconditionally so async xr_isp/sensor
     * probes appearing after Step 2 (/dev/video*, /dev/v4l-subdev*) are never blocked by BPF. */
    add_char_major_unique(&cfg, 81u);
    struct dijun_dev_pair dp = {0, 0};
    if (probe_dev_pair("/dev/dma_heap/system", &dp)) add_char_major_unique(&cfg, dp.major);
    if (probe_dev_pair("/dev/wwanD0MIPC2", &dp)) add_char_major_unique(&cfg, dp.major);
    if (probe_dev_pair("/dev/video0", &dp)) add_char_major_unique(&cfg, dp.major);
    if (probe_dev_pair("/dev/media0", &dp)) add_char_major_unique(&cfg, dp.major);
    DIR *dh_scan = opendir("/dev/dma_heap");
    if (dh_scan) {
        struct dirent *de;
        while ((de = readdir(dh_scan)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char dpath[280];
            snprintf(dpath, sizeof(dpath), "/dev/dma_heap/%s", de->d_name);
            if (probe_dev_pair(dpath, &dp)) add_char_major_unique(&cfg, dp.major);
        }
        closedir(dh_scan);
    }
    DIR *dev_scan = opendir("/dev");
    if (dev_scan) {
        struct dirent *de;
        while ((de = readdir(dev_scan)) != NULL) {
            if (strncmp(de->d_name, "wwan", 4) == 0 ||
                strncmp(de->d_name, "video", 5) == 0 ||
                strncmp(de->d_name, "v4l-subdev", 10) == 0 ||
                strncmp(de->d_name, "media", 5) == 0 ||
                strncmp(de->d_name, "xrisp", 5) == 0 ||
                strncmp(de->d_name, "xring_audio_", 12) == 0 ||
                strncmp(de->d_name, "hpc-", 4) == 0) {
                char dpath[280];
                snprintf(dpath, sizeof(dpath), "/dev/%s", de->d_name);
                add_char_pair_if_present_cfg(&cfg, dpath);
                if (probe_dev_pair(dpath, &dp)) add_char_major_unique(&cfg, dp.major);
            }
        }
        closedir(dev_scan);
    }

    /* Pre-authorize ccci_port / wwan char major from /proc/devices BEFORE T800 PCIe enumerates /dev/wwanD0* */
    int pdev_fd = open("/proc/devices", O_RDONLY | O_CLOEXEC);
    if (pdev_fd >= 0) {
        char pdev_buf[8192];
        ssize_t nread = read(pdev_fd, pdev_buf, sizeof(pdev_buf) - 1);
        close(pdev_fd);
        if (nread > 0) {
            pdev_buf[nread] = '\0';
            uint32_t ccci_maj = 0;
            if (dijun_parse_proc_devices_major(pdev_buf, "ccci_port", &ccci_maj) == 0) {
                add_char_major_unique(&cfg, ccci_maj);
                sc_log("step2: BPF allow ccci_port char major=%u", ccci_maj);
            } else if (dijun_parse_proc_devices_major(pdev_buf, "wwan", &ccci_maj) == 0) {
                add_char_major_unique(&cfg, ccci_maj);
                sc_log("step2: BPF allow wwan char major=%u", ccci_maj);
            }
            static const char *const cam_drv_names[] = { "media", "video4linux", "camlog", "xrisp" };
            for (size_t k = 0; k < sizeof(cam_drv_names) / sizeof(cam_drv_names[0]); k++) {
                uint32_t dmaj = 0;
                if (dijun_parse_proc_devices_major(pdev_buf, cam_drv_names[k], &dmaj) == 0) {
                    add_char_major_unique(&cfg, dmaj);
                    sc_log("step2: BPF allow %s char major=%u", cam_drv_names[k], dmaj);
                }
            }
            /* Pre-authorize dedicated SensorHub app_router and GNSS gps_scp char majors
             * (NEVER misc major 10 or DRM 226) so late-probing nodes hot-synced after Step 2
             * are never blocked by BPF. */
            static const char *const shub_drv_names[] = {
                "app_router_hal", "shub_app_router", "gps_scp", "gps2scp"
            };
            for (size_t k = 0; k < sizeof(shub_drv_names) / sizeof(shub_drv_names[0]); k++) {
                uint32_t smaj = 0;
                if (dijun_parse_proc_devices_major(pdev_buf, shub_drv_names[k], &smaj) == 0 &&
                    smaj != 0u && smaj != 10u && smaj != 226u) {
                    add_char_major_unique(&cfg, smaj);
                    sc_log("step2: BPF allow %s char major=%u", shub_drv_names[k], smaj);
                }
            }
        }
    }

    struct bpf_insn insns[DIJUN_BPF_MAX_INSNS];
    size_t insn_cnt = dijun_bpf_devcg_build(&cfg, insns, DIJUN_BPF_MAX_INSNS);
    if (insn_cnt == 0) return -EINVAL;

    /* Self-check in-process before kernel load: card0 (226:0) MUST return 0! */
    if (dijun_bpf_devcg_eval(insns, insn_cnt, BPF_DEVCG_DEV_CHAR, 226, 0, 2) != 0) {
        sc_log("FATAL: BPF self-test failed to block /dev/dri/card0!");
        return -EPERM;
    }

    if (mkdir_p("/tmp/.sidecar_cg2", 0755) != 0) return -errno;
    if (mount("cgroup2", "/tmp/.sidecar_cg2", "cgroup2",
              MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0) {
        sc_log("step2: mount cgroup2 failed errno=%d", errno);
        return -errno;
    }
    if (mkdir("/tmp/.sidecar_cg2/dijun_sidecar", 0755) != 0 && errno != EEXIST)
        return -errno;

    union bpf_attr load_attr;
    memset(&load_attr, 0, sizeof(load_attr));
    load_attr.prog_type = BPF_PROG_TYPE_CGROUP_DEVICE;
    load_attr.insn_cnt = (uint32_t)insn_cnt;
    load_attr.insns = (uint64_t)(uintptr_t)insns;
    load_attr.license = (uint64_t)(uintptr_t)"GPL";

    int prog_fd = (int)syscall((long)SYS_bpf, (long)BPF_PROG_LOAD,
                               (long)(uintptr_t)&load_attr, (long)sizeof(load_attr));
    if (prog_fd < 0) {
        sc_log("step2: BPF_PROG_LOAD failed errno=%d", errno);
        return -errno;
    }

    int cg_fd = open("/tmp/.sidecar_cg2/dijun_sidecar", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cg_fd < 0) {
        int e = -errno;
        close(prog_fd);
        return e;
    }

    union bpf_attr att_attr;
    memset(&att_attr, 0, sizeof(att_attr));
    att_attr.target_fd = (uint32_t)cg_fd;
    att_attr.attach_bpf_fd = (uint32_t)prog_fd;
    att_attr.attach_type = BPF_CGROUP_DEVICE;

    int rc = (int)syscall((long)SYS_bpf, (long)BPF_PROG_ATTACH,
                          (long)(uintptr_t)&att_attr, (long)sizeof(att_attr));
    int saved_err = errno;
    close(cg_fd);
    close(prog_fd);
    if (rc != 0) {
        sc_log("step2: BPF_PROG_ATTACH failed errno=%d", saved_err);
        return -saved_err;
    }

    char pid_str[32];
    snprintf(pid_str, sizeof(pid_str), "%d\n", (int)getpid());
    int cg2_rc = write_existing_pseudo_file("/tmp/.sidecar_cg2/dijun_sidecar/cgroup.procs", pid_str);
    if (cg2_rc != 0) {
        sc_log("step2: enroll /tmp/.sidecar_cg2/dijun_sidecar/cgroup.procs failed rc=%d", cg2_rc);
    }
    return cg2_rc;
}

static dev_t read_loop_block_rdev(int nr) {
    char sp[96], buf[64];
    snprintf(sp, sizeof(sp), "/sys/block/loop%d/dev", nr);
    int fd = open(sp, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            uint32_t maj = 0, min = 0;
            if (dijun_parse_sys_dev_major_minor(buf, &maj, &min) == 0 && maj > 0) {
                return makedev(maj, min);
            }
        }
    }
    return makedev(7, (unsigned)nr);
}

static void label_sidecar_loop_node_best_effort(const char *path);

static int mount_erofs_ro(const char *img_path, const char *target, const char *mnt_opts) {
    struct stat st;
    if (stat(img_path, &st) != 0) return -errno;
    if (S_ISBLK(st.st_mode)) {
        int mrc = mount(img_path, target, "erofs", MS_RDONLY | MS_NODEV, mnt_opts);
        if (mrc != 0 && mnt_opts != NULL) {
            mrc = mount(img_path, target, "erofs", MS_RDONLY | MS_NODEV, NULL);
        }
        return (mrc == 0) ? 0 : -errno;
    }

    /* Linux 6.18 primary path: native file-backed EROFS mount (0 loop devices, Enforcing-clean) */
    if (S_ISREG(st.st_mode)) {
        int fb_rc = mount(img_path, target, "erofs", MS_RDONLY | MS_NODEV, mnt_opts);
        if (fb_rc != 0 && mnt_opts != NULL && errno != ENOTBLK) {
            fb_rc = mount(img_path, target, "erofs", MS_RDONLY | MS_NODEV, NULL);
        }
        if (fb_rc == 0) {
            return 0;
        }
    }

    int ctl = open("/dev/loop-control", O_RDWR | O_CLOEXEC);
    if (ctl < 0) return -errno;
    int nr = ioctl(ctl, LOOP_CTL_GET_FREE);
    close(ctl);
    if (nr < 0) return -errno;

    char ldev[96];
    bool created_priv_loop = false;
    snprintf(ldev, sizeof(ldev), "/dev/block/loop%d", nr);
    int lfd = open(ldev, O_RDWR | O_CLOEXEC);
    if (lfd < 0) {
        snprintf(ldev, sizeof(ldev), "/tmp/.sidecar_ro_loop%d", nr);
        (void)unlink(ldev);
        if (mknod(ldev, S_IFBLK | 0600, read_loop_block_rdev(nr)) == 0) {
            created_priv_loop = true;
            label_sidecar_loop_node_best_effort(ldev);
            lfd = open(ldev, O_RDWR | O_CLOEXEC);
        }
    }
    if (lfd < 0) {
        int e = -errno;
        if (created_priv_loop) (void)unlink(ldev);
        return e;
    }

    int ifd = open(img_path, O_RDONLY | O_CLOEXEC);
    if (ifd < 0) {
        int e = -errno;
        close(lfd);
        if (created_priv_loop) (void)unlink(ldev);
        return e;
    }
    if (ioctl(lfd, LOOP_SET_FD, ifd) != 0) {
        int e = -errno;
        close(lfd);
        close(ifd);
        if (created_priv_loop) (void)unlink(ldev);
        return e;
    }
    struct loop_info64 li;
    memset(&li, 0, sizeof(li));
    li.lo_flags = LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR;
    (void)ioctl(lfd, LOOP_SET_STATUS64, &li);
    close(ifd);
    int mrc = mount(ldev, target, "erofs", MS_RDONLY | MS_NODEV, mnt_opts);
    int merr = errno;
    if (mrc != 0 && mnt_opts != NULL) {
        sc_log("mount_erofs_ro(%s) with opts=%s failed errno=%d, retrying NULL", img_path, mnt_opts, merr);
        mrc = mount(ldev, target, "erofs", MS_RDONLY | MS_NODEV, NULL);
        merr = errno;
    }
    close(lfd);
    if (created_priv_loop) (void)unlink(ldev);
    return (mrc == 0) ? 0 : -merr;
}

static void bind_dev_node_alias_if_safe(const char *host_path, const char *guest_path,
                                        const char *root_dir, mode_t fallback_mode,
                                        uid_t uid, gid_t gid) {
    /* HARD REDLINE (§4.2): NEVER materialize /dev/dri/card0, /dev/rpmb0, or dangerous GPT block nodes */
    if (!host_path || !guest_path || !root_dir || guest_path[0] != '/') return;
    if (is_forbidden_dev_path(host_path) || is_forbidden_dev_path(guest_path)) return;
    if (strstr(guest_path, "..") != NULL) return;
    if (strcmp(host_path, "/dev/ptmx") == 0 || strcmp(guest_path, "/dev/ptmx") == 0) return;

    struct stat st;
    if (stat(host_path, &st) != 0) return;
    if (S_ISCHR(st.st_mode) && major(st.st_rdev) == 226 && minor(st.st_rdev) == 0) return;
    if (!S_ISCHR(st.st_mode) && !S_ISBLK(st.st_mode)) return;

    char dst[384];
    int dn = snprintf(dst, sizeof(dst), "%s%s", root_dir, guest_path);
    if (dn <= 0 || (size_t)dn >= sizeof(dst)) return;
    char parent[384];
    snprintf(parent, sizeof(parent), "%s", dst);
    char *slash = strrchr(parent, '/');
    if (slash) {
        *slash = '\0';
        (void)mkdir_p(parent, 0755);
    }

    struct stat dst_st;
    if (lstat(dst, &dst_st) == 0) {
        /* Already populated during this container boot */
        return;
    }

    int ph_fd = open(dst, O_CREAT | O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (ph_fd >= 0) {
        close(ph_fd);
        if (mount(host_path, dst, NULL, MS_BIND, NULL) == 0) {
            return;
        }
        (void)unlink(dst);
    }

    if (mknod(dst, (st.st_mode & S_IFMT) | fallback_mode, st.st_rdev) == 0 || errno == EEXIST) {
        (void)chown(dst, uid, gid);
        (void)chmod(dst, fallback_mode);
    }
}

static void bind_dev_node_if_safe(const char *host_path, const char *root_dir,
                                  mode_t fallback_mode, uid_t uid, gid_t gid) {
    bind_dev_node_alias_if_safe(host_path, host_path, root_dir, fallback_mode, uid, gid);
}

struct sidecar_ptmx_ops {
    int (*lstat_fn)(const char *path, struct stat *st);
    int (*open_create_fn)(const char *path, mode_t mode);
    int (*mount_bind_fn)(const char *src, const char *dst);
    int (*unlink_fn)(const char *path);
    int (*symlink_fn)(const char *target, const char *linkpath);
};

static int sc_ptmx_open_create_default(const char *path, mode_t mode) {
    int fd = open(path, O_CREAT | O_RDONLY | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    close(fd);
    return 0;
}

static int sc_ptmx_mount_bind_default(const char *src, const char *dst) {
    return mount(src, dst, NULL, MS_BIND, NULL);
}

/* Wire R/dev/ptmx from Sidecar's own private devpts mount (R/dev/pts/ptmx).
 * Single-file MS_BIND of host tmpfs /dev/ptmx fails devpts_acquire()->path_pts()
 * on Linux 6.18.67 with -ENOENT, whereas binding R/dev/pts/ptmx keeps
 * s_magic == DEVPTS_SUPER_MAGIC (skips path_pts in devpts_acquire, follow_up
 * resolves R/dev/pts in devpts_mntget) and stays devpts:chr_file (has_x=0,
 * TIOCGPTN 0x5430 & TIOCSPTLCK 0x5431 allowed for all dijun_sidecar_domain).
 * Falls back to symlink("pts/ptmx", R/dev/ptmx) only if MS_BIND fails
 * (dijun_sidecar_tmpfs:lnk_file -> devpts:chr_file, also allowed).
 * Returns: 0 = bind ok or valid c 5:2 reused; 1 = symlink fallback; <0 = -errno. */
static int setup_sidecar_ptmx_ops(const char *root_dir, int devpts_mounted,
                                  const struct sidecar_ptmx_ops *ops) {
    static const struct sidecar_ptmx_ops k_default_ops = {
        .lstat_fn = lstat,
        .open_create_fn = sc_ptmx_open_create_default,
        .mount_bind_fn = sc_ptmx_mount_bind_default,
        .unlink_fn = unlink,
        .symlink_fn = symlink,
    };
    const struct sidecar_ptmx_ops *op = ops ? ops : &k_default_ops;
    char pts_ptmx[384], dst[384];
    struct stat pst, dst_st;

    if (!root_dir || !root_dir[0]) return -EINVAL;
    if (!devpts_mounted) {
        sc_log("step4: sidecar ptmx skipped: private devpts not mounted");
        return -ENODEV;
    }
    if (snprintf(pts_ptmx, sizeof(pts_ptmx), "%s/dev/pts/ptmx", root_dir) >= (int)sizeof(pts_ptmx) ||
        snprintf(dst, sizeof(dst), "%s/dev/ptmx", root_dir) >= (int)sizeof(dst)) {
        return -ENAMETOOLONG;
    }
    errno = 0;
    if (op->lstat_fn(pts_ptmx, &pst) != 0) {
        int err = errno ? errno : ENOENT;
        sc_log("step4: sidecar ptmx source %s missing errno=%d", pts_ptmx, err);
        return -err;
    }
    if (!S_ISCHR(pst.st_mode) || major(pst.st_rdev) != 5 || minor(pst.st_rdev) != 2) {
        sc_log("step4: sidecar ptmx source %s invalid mode=0%o dev=%u:%u",
               pts_ptmx, (unsigned)pst.st_mode,
               (unsigned)major(pst.st_rdev), (unsigned)minor(pst.st_rdev));
        return -ENODEV;
    }
    errno = 0;
    if (op->lstat_fn(dst, &dst_st) == 0) {
        if (S_ISCHR(dst_st.st_mode) && major(dst_st.st_rdev) == 5 && minor(dst_st.st_rdev) == 2) {
            return 0;
        }
        errno = 0;
        if (op->unlink_fn(dst) != 0) {
            int uerr = errno ? errno : EIO;
            sc_log("step4: sidecar ptmx unlink stale %s failed errno=%d", dst, uerr);
            return -uerr;
        }
    } else if (errno != ENOENT) {
        int lerr = errno;
        sc_log("step4: sidecar ptmx lstat %s failed errno=%d", dst, lerr);
        return -lerr;
    }

    errno = 0;
    if (op->open_create_fn(dst, 0600) == 0) {
        errno = 0;
        if (op->mount_bind_fn(pts_ptmx, dst) == 0) {
            sc_log("step4: sidecar ptmx MS_BIND %s -> %s ok (private devpts)", pts_ptmx, dst);
            return 0;
        }
        int berr = errno;
        (void)op->unlink_fn(dst);
        errno = 0;
        if (op->symlink_fn("pts/ptmx", dst) == 0) {
            sc_log("step4: sidecar ptmx MS_BIND failed errno=%d, symlink pts/ptmx fallback ok", berr);
            return 1;
        }
        int serr = errno ? errno : berr;
        sc_log("step4: sidecar ptmx bind=%d symlink=%d failed", berr, serr);
        return -serr;
    }
    int oerr = errno ? errno : EIO;
    errno = 0;
    if (op->symlink_fn("pts/ptmx", dst) == 0) {
        sc_log("step4: sidecar ptmx placeholder open failed errno=%d, symlink pts/ptmx fallback ok", oerr);
        return 1;
    }
    int serr = errno ? errno : oerr;
    sc_log("step4: sidecar ptmx placeholder=%d symlink=%d failed", oerr, serr);
    return -serr;
}

#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
int dijun_sidecar_setup_ptmx_for_test(const char *root_dir, int devpts_mounted,
                                      const struct sidecar_ptmx_ops *ops) {
    return setup_sidecar_ptmx_ops(root_dir, devpts_mounted, ops);
}
void dijun_sidecar_bind_dev_node_for_test(const char *host_path, const char *root_dir,
                                          mode_t fallback_mode, uid_t uid, gid_t gid) {
    bind_dev_node_if_safe(host_path, root_dir, fallback_mode, uid, gid);
}
#endif

static void create_empty_file_p(const char *path, mode_t mode) {
    char parent[384];
    snprintf(parent, sizeof(parent), "%s", path);
    char *slash = strrchr(parent, '/');
    if (slash) {
        *slash = '\0';
        (void)mkdir_p(parent, 0755);
    }
    int fd = open(path, O_CREAT | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd >= 0) close(fd);
}

static bool dir_exists(const char *path) {
    struct stat st;
    return path && stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool file_readable(const char *path) {
    struct stat st;
    return path && stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, R_OK) == 0;
}

static bool reg_file_readable_nofollow(const char *path) {
    struct stat st;
    return path && lstat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 &&
           access(path, R_OK) == 0;
}

static bool path_is_safe_abs_root(const char *path) {
    if (!path || path[0] != '/') return false;
    const char *p = path;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *seg = p;
        while (*p && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        if (slen == 2u && seg[0] == '.' && seg[1] == '.') {
            return false;
        }
    }
    return true;
}

static int open_subdir_nofollow_ro(const char *root_path, const char *const *comps, size_t ncomps) {
    if (!path_is_safe_abs_root(root_path)) return -EINVAL;
    int fd = open(root_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int e = -errno;
        struct stat rst;
        if (e == -ENOTDIR && lstat(root_path, &rst) == 0 && S_ISLNK(rst.st_mode)) {
            return -ELOOP;
        }
        return e;
    }
    for (size_t i = 0u; i < ncomps; ++i) {
        int next_fd = openat(fd, comps[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0) {
            int e = -errno;
            struct stat cst;
            if (e == -ENOTDIR && fstatat(fd, comps[i], &cst, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(cst.st_mode)) {
                e = -ELOOP;
            }
            close(fd);
            return e;
        }
        close(fd);
        fd = next_fd;
    }
    return fd;
}

static int ensure_dir_mode_nofollow_verified(int parent_fd, const char *comp_name, int dir_fd, mode_t mode) {
    mode_t want = mode & 0777;
    struct stat st;
    if (fstat(dir_fd, &st) != 0) {
        return -errno;
    }
    if (!S_ISDIR(st.st_mode)) {
        return -ENOTDIR;
    }
    if ((st.st_mode & 0777) == want) {
        return 0;
    }

    struct stat pst;
    if (fstatat(parent_fd, comp_name, &pst, AT_SYMLINK_NOFOLLOW) != 0) {
        return -errno;
    }
    if (S_ISLNK(pst.st_mode)) {
        return -ELOOP;
    }
    if (!S_ISDIR(pst.st_mode) || pst.st_dev != st.st_dev || pst.st_ino != st.st_ino) {
        return -EPERM;
    }

    if (fchmodat(parent_fd, comp_name, want, AT_SYMLINK_NOFOLLOW) != 0) {
        int e = errno;
        if (e == EOPNOTSUPP || e == ENOTSUP || e == ENOSYS || e == EINVAL) {
            if (fstatat(parent_fd, comp_name, &pst, AT_SYMLINK_NOFOLLOW) != 0) {
                return -errno;
            }
            if (S_ISLNK(pst.st_mode)) {
                return -ELOOP;
            }
            if (!S_ISDIR(pst.st_mode) || pst.st_dev != st.st_dev || pst.st_ino != st.st_ino) {
                return -EPERM;
            }
            if (fchmodat(parent_fd, comp_name, want, 0) != 0) {
                return -errno;
            }
        } else {
            return -e;
        }
    }

    struct stat st2;
    if (fstat(dir_fd, &st2) != 0) {
        return -errno;
    }
    if (!S_ISDIR(st2.st_mode) || (st2.st_mode & 0777) != want) {
        return -EPERM;
    }
    return 0;
}

static int ensure_subdir_nofollow_rw(const char *root_path, const char *const *comps, size_t ncomps, mode_t mode) {
    if (!path_is_safe_abs_root(root_path)) return -EINVAL;
    mode_t saved_umask = umask(0022);
    if (mkdir(root_path, mode) != 0 && errno != EEXIST) {
        int e = -errno;
        (void)umask(saved_umask);
        return e;
    }
    int fd = open(root_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int e = -errno;
        struct stat rst;
        if (e == -ENOTDIR && lstat(root_path, &rst) == 0 && S_ISLNK(rst.st_mode)) {
            e = -ELOOP;
        }
        (void)umask(saved_umask);
        return e;
    }
    int mrc = ensure_dir_mode_nofollow_verified(AT_FDCWD, root_path, fd, mode);
    if (mrc != 0) {
        close(fd);
        (void)umask(saved_umask);
        return mrc;
    }
    for (size_t i = 0u; i < ncomps; ++i) {
        if (mkdirat(fd, comps[i], mode) != 0 && errno != EEXIST) {
            int e = -errno;
            close(fd);
            (void)umask(saved_umask);
            return e;
        }
        int next_fd = openat(fd, comps[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0) {
            int e = -errno;
            struct stat cst;
            if (e == -ENOTDIR && fstatat(fd, comps[i], &cst, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(cst.st_mode)) {
                e = -ELOOP;
            }
            close(fd);
            (void)umask(saved_umask);
            return e;
        }
        mrc = ensure_dir_mode_nofollow_verified(fd, comps[i], next_fd, mode);
        if (mrc != 0) {
            close(next_fd);
            close(fd);
            (void)umask(saved_umask);
            return mrc;
        }
        close(fd);
        fd = next_fd;
    }
    (void)umask(saved_umask);
    return fd;
}

static int check_existing_reg_file_at_nofollow(int dirfd, const char *name, bool *out_exists) {
    if (out_exists) *out_exists = false;
    if (dirfd < 0) return 0;
    struct stat st;
    if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) return 0;
        return -errno;
    }
    if (S_ISLNK(st.st_mode)) {
        return -ELOOP;
    }
    if (!S_ISREG(st.st_mode)) {
        return -EPERM;
    }
    /* Any existing regular file (including 0-byte) MUST NOT be overridden by w3_odm_shim. */
    if (out_exists) *out_exists = true;
    return 0;
}

static int open_dst_reg_file_at_nofollow(int dst_dirfd, const char *dst_name) {
    mode_t saved_umask = umask(0022);
    int fd = openat(dst_dirfd, dst_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0 && errno == EEXIST) {
        struct stat st;
        if (fstatat(dst_dirfd, dst_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            int e = -errno;
            (void)umask(saved_umask);
            return e;
        }
        if (S_ISLNK(st.st_mode)) {
            (void)umask(saved_umask);
            return -ELOOP;
        }
        if (!S_ISREG(st.st_mode)) {
            (void)umask(saved_umask);
            return -EPERM;
        }
        if ((st.st_mode & 0777) != 0644) {
            if (unlinkat(dst_dirfd, dst_name, 0) != 0) {
                int e = -errno;
                (void)umask(saved_umask);
                return e;
            }
            fd = openat(dst_dirfd, dst_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        } else {
            fd = openat(dst_dirfd, dst_name, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
        }
    }
    if (fd < 0) {
        int e = -errno;
        (void)umask(saved_umask);
        return e;
    }
    (void)umask(saved_umask);
    struct stat fst;
    if (fstat(fd, &fst) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    if (!S_ISREG(fst.st_mode) || (fst.st_mode & 0777) != 0644) {
        close(fd);
        return -EPERM;
    }
    return fd;
}

static int write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (w == 0) return -EIO;
        off += (size_t)w;
    }
    return 0;
}

static int write_text_file_at_nofollow(int dst_dirfd, const char *dst_name, const char *text) {
    if (dst_dirfd < 0 || !dst_name || !text) return -EINVAL;
    int fd = open_dst_reg_file_at_nofollow(dst_dirfd, dst_name);
    if (fd < 0) return fd;
    int rc = write_all_fd(fd, text, strlen(text));
    if (close(fd) != 0 && rc == 0) {
        rc = -errno;
    }
    if (rc != 0) {
        (void)unlinkat(dst_dirfd, dst_name, 0);
    }
    return rc;
}

static int copy_reg_file_at_nofollow(int src_dirfd, const char *src_name,
                                     int dst_dirfd, const char *dst_name) {
    if (src_dirfd < 0 || dst_dirfd < 0 || !src_name || !dst_name) return -EINVAL;
    int sfd = openat(src_dirfd, src_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) return -errno;
    struct stat sst;
    if (fstat(sfd, &sst) != 0) {
        int e = -errno;
        close(sfd);
        return e;
    }
    if (!S_ISREG(sst.st_mode) || sst.st_size <= 0 || sst.st_size > (4 * 1024 * 1024)) {
        close(sfd);
        return -EINVAL;
    }
    int dfd = open_dst_reg_file_at_nofollow(dst_dirfd, dst_name);
    if (dfd < 0) {
        close(sfd);
        return dfd;
    }

    uint8_t buf[8192];
    size_t total = 0u;
    int rc = 0;
    for (;;) {
        ssize_t r = read(sfd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (r == 0) break;
        total += (size_t)r;
        if (total > (4u * 1024u * 1024u)) {
            rc = -EFBIG;
            break;
        }
        rc = write_all_fd(dfd, buf, (size_t)r);
        if (rc != 0) break;
    }
    close(sfd);
    if (rc == 0 && total == 0u) {
        rc = -EINVAL;
    }
    if (close(dfd) != 0 && rc == 0) {
        rc = -errno;
    }
    if (rc != 0) {
        (void)unlinkat(dst_dirfd, dst_name, 0);
    }
    return rc;
}

/* b000034 D1 runtime read-only overlay fallback for /odm/etc/camera/xiaomi JSON files:
 * Ensures MIVI / MiSensorPolicyUtils can open ecoenginevendorstreamconfig.json,
 * satsettings.json and misensormodesettings.json even if --super-only updates
 * binaries without repacking camera_os4050_assets.erofs.
 * Strict invariants:
 *   - Never overrides existing regular files in core_root or cam_root.
 *   - Strictly O_NOFOLLOW across every directory and file component (zero symlink
 *     following or host path escape).
 *   - Regular 0644 files only inside shim_root/odm/etc/camera/xiaomi/. */
static int prepare_w3_odm_xiaomi_cam_json_shim(const char *core_root,
                                               const char *cam_root,
                                               bool cam_mounted,
                                               const char *shim_root,
                                               bool *out_injected) {
    if (out_injected) *out_injected = false;
    if (!path_is_safe_abs_root(core_root) || !path_is_safe_abs_root(shim_root)) {
        return -EINVAL;
    }
    if (cam_mounted && !path_is_safe_abs_root(cam_root)) {
        return -EINVAL;
    }

    static const char *const k_comps[4] = { "odm", "etc", "camera", "xiaomi" };
    int core_xdir_fd = open_subdir_nofollow_ro(core_root, k_comps, 4u);
    if (core_xdir_fd < 0 && core_xdir_fd != -ENOENT) {
        return core_xdir_fd;
    }
    int cam_xdir_fd = -1;
    if (cam_mounted) {
        cam_xdir_fd = open_subdir_nofollow_ro(cam_root, k_comps, 4u);
        if (cam_xdir_fd < 0 && cam_xdir_fd != -ENOENT) {
            if (core_xdir_fd >= 0) close(core_xdir_fd);
            return cam_xdir_fd;
        }
    }

    static const struct {
        const char *dst_name;
        const char *copy_src_name;
        const char *fallback_json;
    } k_specs[3] = {
        {
            "ecoenginevendorstreamconfig.json",
            "ecovendorstreamconfig.json",
            "{\"ModeList\":{\"Mode\":[]}}\n",
        },
        {
            "satsettings.json",
            NULL,
            "{}\n",
        },
        {
            "misensormodesettings.json",
            NULL,
            "{\"supportSensorModeUp\":false,\"supportSensorlist\":[]}\n",
        },
    };

    int shim_xdir_fd = -1;
    bool injected = false;
    int rc = 0;

    for (size_t i = 0u; i < 3u; ++i) {
        bool in_core = false;
        bool in_cam = false;
        rc = check_existing_reg_file_at_nofollow(core_xdir_fd, k_specs[i].dst_name, &in_core);
        if (rc != 0) break;
        if (cam_mounted) {
            rc = check_existing_reg_file_at_nofollow(cam_xdir_fd, k_specs[i].dst_name, &in_cam);
            if (rc != 0) break;
        }
        if (in_core || in_cam) {
            continue;
        }

        if (shim_xdir_fd < 0) {
            shim_xdir_fd = ensure_subdir_nofollow_rw(shim_root, k_comps, 4u, 0755);
            if (shim_xdir_fd < 0) {
                rc = shim_xdir_fd;
                break;
            }
        }

        bool copied = false;
        if (k_specs[i].copy_src_name != NULL) {
            int cands[2] = { cam_mounted ? cam_xdir_fd : -1, core_xdir_fd };
            for (size_t ci = 0u; ci < 2u; ++ci) {
                if (cands[ci] < 0) continue;
                int crc = copy_reg_file_at_nofollow(
                    cands[ci], k_specs[i].copy_src_name, shim_xdir_fd, k_specs[i].dst_name);
                if (crc == 0) {
                    copied = true;
                    break;
                }
                if (crc == -ELOOP) {
                    /* Refuse symlink source (never follow outside root); continue to fallback */
                    struct stat dst_st;
                    if (fstatat(shim_xdir_fd, k_specs[i].dst_name, &dst_st, AT_SYMLINK_NOFOLLOW) == 0 &&
                        S_ISLNK(dst_st.st_mode)) {
                        rc = -ELOOP;
                        break;
                    }
                    sc_log("step3: warn ignoring symlink source /odm/etc/camera/xiaomi/%s (Fail-Closed)",
                           k_specs[i].copy_src_name);
                } else if (crc != -ENOENT && crc != -EINVAL) {
                    rc = crc;
                    break;
                }
            }
            if (rc != 0) break;
        }

        if (!copied) {
            rc = write_text_file_at_nofollow(shim_xdir_fd, k_specs[i].dst_name, k_specs[i].fallback_json);
            if (rc != 0) break;
        }
        injected = true;
    }

    if (shim_xdir_fd >= 0) close(shim_xdir_fd);
    if (cam_xdir_fd >= 0) close(cam_xdir_fd);
    if (core_xdir_fd >= 0) close(core_xdir_fd);
    if (rc == 0 && out_injected) {
        *out_injected = injected;
    }
    return rc;
}

#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
int dijun_sidecar_prepare_w3_odm_xiaomi_cam_json_shim_for_test(
    const char *core_root,
    const char *cam_root,
    bool cam_mounted,
    const char *shim_root,
    bool *out_injected) {
    return prepare_w3_odm_xiaomi_cam_json_shim(core_root, cam_root, cam_mounted, shim_root, out_injected);
}
#endif

static const char *find_host_cam_host_bin(void) {
    static const char *const cands[] = {
        "/vendor/bin/xring_cam_host",
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (access(cands[i], X_OK) == 0) return cands[i];
    }
    return NULL;
}

static const char *const k_host_notrace_shim_vendor_cands[] = {
    "/vendor/etc/sidecar/libdijun_sidecar_notrace_shim.so",
    "/vendor/lib64/libdijun_sidecar_notrace_shim.so",
};

static const char *const k_host_notrace_shim_system_cands[] = {
    "/vendor/etc/sidecar/libdijun_sidecar_notrace_shim_sys.so",
    "/vendor/lib64/sidecar/libdijun_sidecar_notrace_shim_sys.so",
    "/vendor/lib64/libdijun_sidecar_notrace_shim_sys.so",
};

static const char *find_first_readable_notrace_so(const char *const *cands, size_t n) {
    if (!cands) return NULL;
    for (size_t i = 0; i < n; i++) {
        if (cands[i] && reg_file_readable_nofollow(cands[i])) return cands[i];
    }
    return NULL;
}

/* Wave R3 (P0-1): Host-side discovery of Bionic API 35 (vendor) & API 37 (system)
 * libdijun_sidecar_notrace_shim.so with strict Fail-Closed no-symlink check.
 * Symmetric order places /vendor/etc/sidecar/ (dijun_sidecar_file:s0) first. */
static const char *find_host_notrace_shim_vendor_so(void) {
    return find_first_readable_notrace_so(
        k_host_notrace_shim_vendor_cands,
        sizeof(k_host_notrace_shim_vendor_cands) / sizeof(k_host_notrace_shim_vendor_cands[0]));
}

static const char *find_host_notrace_shim_system_so(void) {
    return find_first_readable_notrace_so(
        k_host_notrace_shim_system_cands,
        sizeof(k_host_notrace_shim_system_cands) / sizeof(k_host_notrace_shim_system_cands[0]));
}

/* Enforce /linkerconfig/ld.config.txt [vendor] <-> [system] namespace whitelist:
 * vendor processes strictly forbid /system/lib64 fallback; system processes forbid /vendor/lib64. */
static bool sidecar_ld_preload_matches_ns(bool is_vendor_ns, const char *ld_preload) {
    if (!ld_preload || ld_preload[0] == '\0') return true;
    const char *p = ld_preload;
    while (*p != '\0') {
        const char *colon = strchr(p, ':');
        size_t len = colon ? (size_t)(colon - p) : strlen(p);
        if (len == 0u) return false;
        if (is_vendor_ns) {
            bool is_sys_vendor = (len >= 15u && strncmp(p, "/system/vendor/", 15u) == 0);
            if (!is_sys_vendor &&
                ((len >= 8u && strncmp(p, "/system/", 8u) == 0) ||
                 (len >= 12u && strncmp(p, "/system_ext/", 12u) == 0) ||
                 (len >= 6u && strncmp(p, "/apex/", 6u) == 0))) {
                return false;
            }
        } else {
            if ((len >= 8u && strncmp(p, "/vendor/", 8u) == 0) ||
                (len >= 5u && strncmp(p, "/odm/", 5u) == 0)) {
                return false;
            }
        }
        if (!colon) break;
        p = colon + 1;
    }
    return true;
}

static int sidecar_compose_notrace_preload(bool is_vendor_ns,
                                           const char *base_preload,
                                           const char *notrace_so,
                                           char *out_buf,
                                           size_t out_cap) {
    if (!out_buf || out_cap == 0u) return -EINVAL;
    out_buf[0] = '\0';
    if (base_preload && base_preload[0] != '\0' &&
        !sidecar_ld_preload_matches_ns(is_vendor_ns, base_preload)) {
        return -EPERM;
    }
    const char *extra = NULL;
    if (notrace_so && notrace_so[0] != '\0') {
        if (!sidecar_ld_preload_matches_ns(is_vendor_ns, notrace_so)) {
            return -EPERM;
        }
        if (reg_file_readable_nofollow(notrace_so)) {
            extra = notrace_so;
        }
    }
    const bool has_base = (base_preload && base_preload[0] != '\0');
    int n = 0;
    if (has_base && extra) {
        n = snprintf(out_buf, out_cap, "%s:%s", base_preload, extra);
    } else if (has_base) {
        n = snprintf(out_buf, out_cap, "%s", base_preload);
    } else if (extra) {
        n = snprintf(out_buf, out_cap, "%s", extra);
    } else {
        return 0;
    }
    if (n < 0 || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return -ENOSPC;
    }
    return 0;
}

static void sidecar_prepare_notrace_shim_mounts(const char *core_root,
                                                const char *shim_root,
                                                const char *host_sys_so,
                                                const char *host_vnd_so,
                                                bool *out_bind_sys,
                                                bool *out_bind_vnd,
                                                bool *out_shim_sys,
                                                bool *out_shim_vnd) {
    if (out_bind_sys) *out_bind_sys = false;
    if (out_bind_vnd) *out_bind_vnd = false;
    if (out_shim_sys) *out_shim_sys = false;
    if (out_shim_vnd) *out_shim_vnd = false;
    if (!core_root || !shim_root) return;

    char core_probe[384], shim_dst[384];
    if (host_sys_so && reg_file_readable_nofollow(host_sys_so)) {
        int cn = snprintf(core_probe, sizeof(core_probe), "%s%s", core_root, DIJUN_SIDECAR_NOTRACE_SHIM_SYS);
        bool in_core = (cn > 0 && (size_t)cn < sizeof(core_probe) && access(core_probe, F_OK) == 0);
        if (!in_core) {
            int sn = snprintf(shim_dst, sizeof(shim_dst), "%s%s", shim_root, DIJUN_SIDECAR_NOTRACE_SHIM_SYS);
            if (sn > 0 && (size_t)sn < sizeof(shim_dst)) {
                create_empty_file_p(shim_dst, 0644);
                if (out_shim_sys) *out_shim_sys = true;
            }
        }
        if (out_bind_sys) *out_bind_sys = true;
    }
    if (host_vnd_so && reg_file_readable_nofollow(host_vnd_so)) {
        int cn = snprintf(core_probe, sizeof(core_probe), "%s%s", core_root, DIJUN_SIDECAR_NOTRACE_SHIM_VND);
        bool in_core = (cn > 0 && (size_t)cn < sizeof(core_probe) && access(core_probe, F_OK) == 0);
        if (!in_core) {
            int sn = snprintf(shim_dst, sizeof(shim_dst), "%s%s", shim_root, DIJUN_SIDECAR_NOTRACE_SHIM_VND);
            if (sn > 0 && (size_t)sn < sizeof(shim_dst)) {
                create_empty_file_p(shim_dst, 0644);
                if (out_shim_vnd) *out_shim_vnd = true;
            }
        }
        if (out_bind_vnd) *out_bind_vnd = true;
    }
}

#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
const char *const *dijun_test_host_notrace_shim_vendor_cands(size_t *out_count) {
    if (out_count) {
        *out_count = sizeof(k_host_notrace_shim_vendor_cands) /
                     sizeof(k_host_notrace_shim_vendor_cands[0]);
    }
    return k_host_notrace_shim_vendor_cands;
}
const char *const *dijun_test_host_notrace_shim_system_cands(size_t *out_count) {
    if (out_count) {
        *out_count = sizeof(k_host_notrace_shim_system_cands) /
                     sizeof(k_host_notrace_shim_system_cands[0]);
    }
    return k_host_notrace_shim_system_cands;
}
const char *dijun_test_find_first_readable_notrace_so(const char *const *cands, size_t n) {
    return find_first_readable_notrace_so(cands, n);
}
const char *dijun_test_sidecar_ld_config_txt(void) {
    return k_ld_config_txt;
}
bool dijun_test_sidecar_ld_preload_matches_ns(bool is_vendor_ns, const char *ld_preload) {
    return sidecar_ld_preload_matches_ns(is_vendor_ns, ld_preload);
}
int dijun_test_sidecar_compose_notrace_preload(bool is_vendor_ns,
                                               const char *base_preload,
                                               const char *notrace_so,
                                               char *out_buf,
                                               size_t out_cap) {
    return sidecar_compose_notrace_preload(is_vendor_ns, base_preload, notrace_so, out_buf, out_cap);
}
void dijun_test_sidecar_prepare_notrace_mounts(const char *core_root,
                                               const char *shim_root,
                                               const char *host_sys_so,
                                               const char *host_vnd_so,
                                               bool *out_bind_sys,
                                               bool *out_bind_vnd,
                                               bool *out_shim_sys,
                                               bool *out_shim_vnd) {
    sidecar_prepare_notrace_shim_mounts(core_root, shim_root, host_sys_so, host_vnd_so,
                                        out_bind_sys, out_bind_vnd, out_shim_sys, out_shim_vnd);
}
#endif

static const char *find_host_thermal_stub_bin(void) {
    static const char *const cands[] = {
        "/vendor/bin/dijun_sidecar_thermal_stub",
        "/data/dijun-sidecar/bin/dijun_sidecar_thermal_stub",
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (access(cands[i], X_OK) == 0) return cands[i];
    }
    return NULL;
}

static const char *find_host_suspend_stub_bin(void) {
    static const char *const cands[] = {
        "/vendor/bin/dijun_suspend_stub",
        "/data/dijun-sidecar/bin/dijun_suspend_stub",
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (access(cands[i], X_OK) == 0) return cands[i];
    }
    return NULL;
}

static const char *find_host_vpu_bridge_bin(void) {
    static const char *const cands[] = {
        "/vendor/bin/dijun_vpu_bridge",
        "/data/dijun-sidecar/bin/dijun_vpu_bridge",
        "/vendor/etc/sidecar/dijun_vpu_bridge",
        "/data/local/tmp/wave3_m7/dijun_vpu_bridge",
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (access(cands[i], X_OK) == 0) return cands[i];
    }
    return NULL;
}

static const char *find_host_sec_fp_bridge_bin(void) {
    static const char *const cands[] = {
        "/data/dijun-sidecar/bin/dijun_sec_fp_bridge",
        "/vendor/etc/sidecar/dijun_sec_fp_bridge",
        "/data/local/tmp/wave3_m7/dijun_sec_fp_bridge",
        "/vendor/bin/dijun_sec_fp_bridge",
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (access(cands[i], X_OK) == 0) return cands[i];
    }
    return NULL;
}

static const char *find_host_spatializer_worker_bin(void) {
    static const char *const cands[] = {
        DIJUN_HOST_SPATIALIZER_WORKER_BIN,
        "/data/dijun-sidecar/bin/dijun_spatializer_worker",
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (access(cands[i], X_OK) == 0) return cands[i];
    }
    return NULL;
}

static const char *find_host_ht_daemon_bin(void) {
    static const char *const cands[] = {
        DIJUN_HOST_HT_DAEMON_BIN,
        "/data/dijun-sidecar/bin/dijun_ht_daemon",
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (access(cands[i], X_OK) == 0) return cands[i];
    }
    return NULL;
}

static const char *find_host_seaaudio_worker_bin(void) {
    static const char *const cands[] = {
        DIJUN_SEAAUDIO_WORKER_BIN,
        "/data/dijun-sidecar/bin/dijun_seaaudio_worker",
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (access(cands[i], X_OK) == 0) return cands[i];
    }
    return NULL;
}

static const char *find_host_spatializer_xml(void) {
    static const char *const cands[] = {
        DIJUN_SIDECAR_SPATIALIZER_XML,
        "/vendor/etc/spatial_dap/dax-default-spatializer.xml",
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (file_readable(cands[i])) return cands[i];
    }
    return NULL;
}

static void label_sidecar_loop_node_best_effort(const char *path) {
    static const char k_loop_ctx[] = "u:object_r:dijun_sidecar_loop_dev:s0";
    if (!path || !path[0]) return;
    if (setxattr(path, "security.selinux", k_loop_ctx, sizeof(k_loop_ctx), 0) != 0) {
        sc_log("step4: setxattr(%s, %s) best-effort skipped errno=%d", path, k_loop_ctx, errno);
    } else {
        sc_log("step4: setxattr(%s, %s) ok", path, k_loop_ctx);
    }
}

static void log_nvdata_key_files(const char *tag, const char *root_prefix) {
    char p_all[384], p_cali[384];
    const char *pfx = root_prefix ? root_prefix : "";
    snprintf(p_all, sizeof(p_all), "%s/mnt/vendor/nvdata/AllFile", pfx);
    snprintf(p_cali, sizeof(p_cali), "%s/mnt/vendor/nvdata/md/NVRAM/CALIBRAT/CALI_MERGE", pfx);
    struct stat st_all, st_cali;
    int ex_all = (stat(p_all, &st_all) == 0 && S_ISREG(st_all.st_mode)) ? 1 : 0;
    int ex_cali = (stat(p_cali, &st_cali) == 0 && S_ISREG(st_cali.st_mode)) ? 1 : 0;
    long long sz_all = ex_all ? (long long)st_all.st_size : -1LL;
    long long sz_cali = ex_cali ? (long long)st_cali.st_size : -1LL;
    sc_log("%s: nvdata_key_files AllFile(exists=%d,bytes=%lld) CALI_MERGE(exists=%d,bytes=%lld)",
           tag, ex_all, sz_all, ex_cali, sz_cali);
}

static int attach_writable_loop_for_file(const char *backing_path, char *out_ldev, size_t out_ldev_sz,
                                         dev_t *out_rdev) {
    if (out_ldev && out_ldev_sz > 0) out_ldev[0] = '\0';
    if (out_rdev) *out_rdev = 0;
    int ctl = open("/dev/loop-control", O_RDWR | O_CLOEXEC);
    if (ctl < 0) return -errno;
    int nr = ioctl(ctl, LOOP_CTL_GET_FREE);
    close(ctl);
    if (nr < 0) return -errno;

    /* Create private loop block node in tmpfs (auto-labeled dijun_sidecar_loop_dev via
     * typetransition) instead of opening host /dev/block/loop%d (dev_block_file MUST_DENY). */
    char ldev[96];
    dev_t loop_rdev = read_loop_block_rdev(nr);
    bool created_priv_loop = false;
    snprintf(ldev, sizeof(ldev), "/tmp/.sidecar_rw_loop%d", nr);
    (void)unlink(ldev);
    if (mknod(ldev, S_IFBLK | 0600, loop_rdev) == 0) {
        created_priv_loop = true;
        label_sidecar_loop_node_best_effort(ldev);
    } else {
        snprintf(ldev, sizeof(ldev), "/dev/block/loop%d", nr);
        if (access(ldev, F_OK) != 0) {
            snprintf(ldev, sizeof(ldev), "/dev/loop%d", nr);
            if (access(ldev, F_OK) != 0) {
                (void)mknod(ldev, S_IFBLK | 0600, loop_rdev);
            }
        }
    }

    int bfd = open(backing_path, O_RDWR | O_CLOEXEC);
    if (bfd < 0) {
        int e = -errno;
        if (created_priv_loop) (void)unlink(ldev);
        return e;
    }
    int lfd = open(ldev, O_RDWR | O_CLOEXEC);
    if (lfd < 0) {
        int e = -errno;
        close(bfd);
        if (created_priv_loop) (void)unlink(ldev);
        return e;
    }
    if (ioctl(lfd, LOOP_SET_FD, bfd) != 0) {
        int e = -errno;
        close(lfd);
        close(bfd);
        if (created_priv_loop) (void)unlink(ldev);
        return e;
    }
    struct loop_info64 li;
    memset(&li, 0, sizeof(li));
    /* Deliberately NO LO_FLAGS_READ_ONLY (backed by private tmpfs) & NO AUTOCLEAR so device persists after close */
    (void)ioctl(lfd, LOOP_SET_STATUS64, &li);
    if (out_rdev) {
        struct stat lst;
        if (stat(ldev, &lst) == 0 && S_ISBLK(lst.st_mode)) {
            *out_rdev = lst.st_rdev;
        } else {
            *out_rdev = loop_rdev;
        }
    }
    close(bfd);
    close(lfd);
    if (created_priv_loop) (void)unlink(ldev);
    if (out_ldev && out_ldev_sz > 0) {
        snprintf(out_ldev, out_ldev_sz, "%s", created_priv_loop ? "private_tmpfs_loop" : ldev);
    }
    return nr;
}

static int write_all_fd_nointr(int fd, const char *buf, size_t len) {
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (w == 0) return -EIO;
        off += (size_t)w;
    }
    return 0;
}

static int ensure_gnss_screen_brightness_file(const char *sb_path, uid_t uid, gid_t gid) {
    static const char k_seed[] = "255\n";
    if (!sb_path || !sb_path[0]) return -EINVAL;

    struct stat st;
    int lrc = lstat(sb_path, &st);
    if (lrc != 0 && errno == ENOENT) {
        mode_t old_um = umask(0002);
        int fd = open(sb_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0664);
        int oerr = (fd < 0) ? errno : 0;
        (void)umask(old_um);
        if (fd >= 0) {
            int wrc = write_all_fd_nointr(fd, k_seed, sizeof(k_seed) - 1u);
            if (close(fd) != 0 && wrc == 0) wrc = -errno;
            if (wrc != 0) return wrc;
            (void)chown(sb_path, uid, gid);
            (void)chmod(sb_path, 0664);
            return 0;
        }
        if (oerr != EEXIST) return -oerr;
        lrc = lstat(sb_path, &st);
    }
    if (lrc != 0) return -errno;
    if (!S_ISREG(st.st_mode)) return -EPERM;

    if (st.st_size == 0) {
        /* Empty regular file: seed initial value in-place to preserve inode for inotify */
        int fd = open(sb_path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return -errno;
        int wrc = write_all_fd_nointr(fd, k_seed, sizeof(k_seed) - 1u);
        if (close(fd) != 0 && wrc == 0) wrc = -errno;
        if (wrc != 0) return wrc;
    }
    if (st.st_uid != uid || st.st_gid != gid) {
        (void)chown(sb_path, uid, gid);
    }
    if ((st.st_mode & 07777) != 0664) {
        (void)chmod(sb_path, 0664);
    }
    return 0;
}

struct gnss_bl_mount_ops {
    int (*mount_fn)(const char *src, const char *tgt, const char *fstype,
                    unsigned long flags, const void *data, void *ctx);
    int (*umount2_fn)(const char *tgt, int flags, void *ctx);
    void *ctx;
};

static int sc_gnss_bl_mount(const char *src, const char *tgt, const char *fstype,
                            unsigned long flags, const void *data, void *ctx) {
    (void)ctx;
    return mount(src, tgt, fstype, flags, data);
}

static int sc_gnss_bl_umount2(const char *tgt, int flags, void *ctx) {
    (void)ctx;
    return umount2(tgt, flags);
}

static int setup_sidecar_gnss_backlight_node_ops(const char *root,
                                                 const char *host_sb_path,
                                                 uid_t uid, gid_t gid,
                                                 const struct gnss_bl_mount_ops *ops) {
    if (!root || !root[0] || !host_sb_path || !host_sb_path[0]) return -EINVAL;
    int (*mfn)(const char *, const char *, const char *, unsigned long, const void *, void *) =
        (ops && ops->mount_fn) ? ops->mount_fn : sc_gnss_bl_mount;
    int (*ufn)(const char *, int, void *) =
        (ops && ops->umount2_fn) ? ops->umount2_fn : sc_gnss_bl_umount2;
    void *ctx = ops ? ops->ctx : NULL;

    int sb_rc = ensure_gnss_screen_brightness_file(host_sb_path, uid, gid);
    if (sb_rc != 0) {
        sc_log("step3: warn gnss screen_brightness init failed (%s) rc=%d", host_sb_path, sb_rc);
        return sb_rc;
    }

    char leds_mp[448], bl_dir[480], bl_file[512];
    int n1 = snprintf(leds_mp, sizeof(leds_mp), "%s/sys/class/leds", root);
    int n2 = snprintf(bl_dir, sizeof(bl_dir), "%s/sys/class/leds/lcd-backlight", root);
    int n3 = snprintf(bl_file, sizeof(bl_file), "%s/sys/class/leds/lcd-backlight/brightness", root);
    if (n1 <= 0 || (size_t)n1 >= sizeof(leds_mp) ||
        n2 <= 0 || (size_t)n2 >= sizeof(bl_dir) ||
        n3 <= 0 || (size_t)n3 >= sizeof(bl_file)) {
        return -ENAMETOOLONG;
    }

    struct stat lst;
    if (lstat(leds_mp, &lst) != 0 || !S_ISDIR(lst.st_mode)) {
        sc_log("step3: warn %s absent (errno=%d); skip gnss lcd-backlight tmpfs", leds_mp, errno);
        return -ENOENT;
    }
    if (mfn("tmpfs", leds_mp, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=64k,mode=0755", ctx) != 0) {
        int merr = errno ? errno : EIO;
        sc_log("step3: warn mount 64k tmpfs on %s failed errno=%d", leds_mp, merr);
        return -merr;
    }
    int drc = mkdir_p(bl_dir, 0755);
    if (drc != 0) {
        (void)ufn(leds_mp, MNT_DETACH, ctx);
        sc_log("step3: warn mkdir %s failed rc=%d", bl_dir, drc);
        return drc;
    }
    (void)chmod(bl_dir, 0755);

    int tfd = open(bl_file, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (tfd >= 0) {
        (void)close(tfd);
    } else if (errno == EEXIST) {
        struct stat bst;
        if (lstat(bl_file, &bst) != 0 || !S_ISREG(bst.st_mode)) {
            (void)ufn(leds_mp, MNT_DETACH, ctx);
            sc_log("step3: warn %s is not a regular file", bl_file);
            return -EPERM;
        }
    } else {
        int ferr = errno ? errno : EIO;
        (void)ufn(leds_mp, MNT_DETACH, ctx);
        sc_log("step3: warn create %s failed errno=%d", bl_file, ferr);
        return -ferr;
    }

    if (mfn(host_sb_path, bl_file, NULL, MS_BIND, NULL, ctx) != 0) {
        int berr = errno ? errno : EIO;
        (void)ufn(leds_mp, MNT_DETACH, ctx);
        sc_log("step3: warn bind-mount %s -> %s failed errno=%d", host_sb_path, bl_file, berr);
        return -berr;
    }
    sc_log("step3: gnss backlight tmpfs mounted (%s -> %s)", host_sb_path, bl_file);
    return 0;
}

#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
int dijun_test_ensure_gnss_screen_brightness_file(const char *sb_path, uid_t uid, gid_t gid) {
    return ensure_gnss_screen_brightness_file(sb_path, uid, gid);
}

int dijun_test_setup_sidecar_gnss_backlight_node(
    const char *root,
    const char *host_sb_path,
    uid_t uid, gid_t gid,
    int (*mount_fn)(const char *, const char *, const char *, unsigned long, const void *, void *),
    int (*umount2_fn)(const char *, int, void *),
    void *ctx) {
    struct gnss_bl_mount_ops ops = {
        .mount_fn = mount_fn,
        .umount2_fn = umount2_fn,
        .ctx = ctx,
    };
    return setup_sidecar_gnss_backlight_node_ops(root, host_sb_path, uid, gid, &ops);
}
#endif

/* Step 3–5: Assemble Sidecar rootfs, /linkerconfig, /dev whitelist, and private binderfs */
static int step3_to_5_assemble_rootfs(const struct dijun_init_opts *opts, const char *slot_suffix,
                                      uint32_t *out_binderfs_major, bool *out_nvram_tmpfs_ready) {
    if (out_nvram_tmpfs_ready) *out_nvram_tmpfs_ready = false;
    const char *CORE = "/tmp/.sidecar_core";
    const char *R = "/tmp/.sidecar_root";
    if (mkdir_p(CORE, 0755) != 0) return -errno;
    if (mkdir_p(R, 0755) != 0) return -errno;

    int rc = mount_erofs_ro(opts->core_erofs, CORE, NULL);
    if (rc != 0) {
        sc_log("step3: mount_erofs_ro(%s) failed rc=%d", opts->core_erofs, rc);
        return rc;
    }

    /* Writable root tmpfs allows /etc -> /system/etc symlink even on unmodified RO core EROFS */
    if (mount("tmpfs", R, "tmpfs", MS_NOSUID | MS_NODEV, "size=8M,mode=0755") != 0) {
        return -errno;
    }
    (void)chmod(R, 0755);

    DIR *core_root = opendir(CORE);
    if (!core_root) return -errno;
    struct dirent *cde;
    while ((cde = readdir(core_root)) != NULL) {
        if (strcmp(cde->d_name, ".") == 0 || strcmp(cde->d_name, "..") == 0) continue;
        char sp[256], dp[256];
        snprintf(sp, sizeof(sp), "%s/%s", CORE, cde->d_name);
        snprintf(dp, sizeof(dp), "%s/%s", R, cde->d_name);
        struct stat cst;
        if (lstat(sp, &cst) != 0) continue;
        if (S_ISLNK(cst.st_mode)) {
            char lbuf[256];
            ssize_t ln = readlink(sp, lbuf, sizeof(lbuf) - 1);
            if (ln > 0) {
                lbuf[ln] = '\0';
                (void)symlink(lbuf, dp);
            }
        } else if (S_ISDIR(cst.st_mode)) {
            (void)mkdir_p(dp, cst.st_mode & 0777);
            if (strcmp(cde->d_name, "system") != 0 &&
                strcmp(cde->d_name, "system_ext") != 0 &&
                strcmp(cde->d_name, "vendor") != 0 &&
                strcmp(cde->d_name, "odm") != 0 &&
                strcmp(cde->d_name, "data") != 0 &&
                strcmp(cde->d_name, "dev") != 0 &&
                strcmp(cde->d_name, "mnt") != 0 &&
                strcmp(cde->d_name, "proc") != 0 &&
                strcmp(cde->d_name, "sys") != 0 &&
                strcmp(cde->d_name, "tmp") != 0 &&
                strcmp(cde->d_name, "linkerconfig") != 0) {
                (void)mount(sp, dp, NULL, MS_BIND | MS_REC, NULL);
            }
        } else if (S_ISREG(cst.st_mode)) {
            create_empty_file_p(dp, cst.st_mode & 0777);
            (void)mount(sp, dp, NULL, MS_BIND, NULL);
        }
    }
    closedir(core_root);

    {
        char tmp_p[256];
        snprintf(tmp_p, sizeof(tmp_p), "%s/tmp", R);
        (void)mkdir_p(tmp_p, 01777);
        (void)chmod(tmp_p, 01777);
    }

    {
        char etc_p[256];
        struct stat est;
        snprintf(etc_p, sizeof(etc_p), "%s/etc", R);
        if (lstat(etc_p, &est) != 0) {
            (void)symlink("/system/etc", etc_p);
            sc_log("step3: injected /etc -> /system/etc symlink");
        }
    }

    const char *cam_img = dijun_resolve_cam_erofs_path(opts->cam_erofs, NULL);
    if (opts->cam_erofs && opts->cam_erofs[0] != '\0' && strcmp(opts->cam_erofs, "none") != 0) {
        if (!cam_img) {
            sc_log("step3: optional cam erofs skipped (absent across all fallbacks): %s", opts->cam_erofs);
        } else if (strcmp(cam_img, opts->cam_erofs) != 0) {
            sc_log("step3: resolved cam erofs %s -> %s", opts->cam_erofs, cam_img);
        }
    }

    bool cam_mounted = false;
    if (cam_img) {
        if (mkdir_p("/tmp/.sidecar_cam", 0755) == 0 &&
            mount_erofs_ro(cam_img, "/tmp/.sidecar_cam", "defcontext=u:object_r:dijun_sidecar_file:s0") == 0) {
            cam_mounted = true;
            sc_log("step3: mounted cam erofs ro (labeled): %s", cam_img);
        } else {
            sc_log("step3: optional cam erofs mount failed (continuing): %s", cam_img);
        }
    }

    const char *modem_img = opts->modem_erofs;
    if (modem_img && !file_readable(modem_img)) {
        sc_log("step3: optional modem erofs skipped (absent): %s", modem_img);
        modem_img = NULL;
    }

    bool modem_mounted = false;
    if (modem_img) {
        if (mkdir_p("/tmp/.sidecar_modem", 0755) == 0 &&
            mount_erofs_ro(modem_img, "/tmp/.sidecar_modem", "defcontext=u:object_r:dijun_sidecar_file:s0") == 0) {
            modem_mounted = true;
            sc_log("step3: mounted modem erofs ro (labeled): %s", modem_img);
        } else {
            sc_log("step3: optional modem erofs mount failed (continuing): %s", modem_img);
        }
    }

    /* #00-B3a Built-in NPU Runtime EROFS (/vendor/etc/sidecar/npu_runtime.erofs -> /mnt/vendor/npu_runtime,
     * zero /data/dijun-ext dependency; joined into /vendor + /odm read-only overlayfs) */
    const char *npu_img = dijun_resolve_npu_erofs_path(opts->npu_erofs, NULL);
    if (opts->npu_erofs && opts->npu_erofs[0] != '\0' && strcmp(opts->npu_erofs, "none") != 0) {
        if (!npu_img) {
            sc_log("step3: optional npu_runtime erofs skipped (absent): %s", opts->npu_erofs);
        } else if (strcmp(npu_img, opts->npu_erofs) != 0) {
            sc_log("step3: resolved npu_runtime erofs %s -> %s", opts->npu_erofs, npu_img);
        }
    }

    bool npu_mounted = false;
    char npu_mp[384];
    snprintf(npu_mp, sizeof(npu_mp), "%s%s", R, DIJUN_SIDECAR_NPU_MOUNTPOINT);
    (void)mkdir_p(npu_mp, 0755);
    if (npu_img) {
        int nrc = mount_erofs_ro(npu_img, npu_mp, "defcontext=u:object_r:dijun_sidecar_file:s0");
        if (nrc == 0) {
            npu_mounted = true;
            sc_log("step3: mounted npu_runtime erofs ro at %s: %s", DIJUN_SIDECAR_NPU_MOUNTPOINT, npu_img);
        } else {
            sc_log("step3: optional npu_runtime erofs mount failed rc=%d (degrading gracefully): %s",
                   nrc, npu_img);
        }
    }

    /* #00-B3a Built-in UWB Firmware EROFS (/vendor/etc/sidecar/uwb_fw.erofs -> /mnt/vendor/uwb_fw,
     * zero /data/dijun-ext dependency; joined into /odm read-only overlayfs so /odm/firmware/uwb/libsr200t_fw.so
     * and /odm/etc/libuwb-{nxp,uci}.conf are natively visible inside Sidecar at cold boot) */
    const char *uwb_img = dijun_resolve_uwb_erofs_path(opts->uwb_erofs, NULL);
    if (opts->uwb_erofs && opts->uwb_erofs[0] != '\0' && strcmp(opts->uwb_erofs, "none") != 0) {
        if (!uwb_img) {
            sc_log("step3: optional uwb_fw erofs skipped (absent): %s", opts->uwb_erofs);
        } else if (strcmp(uwb_img, opts->uwb_erofs) != 0) {
            sc_log("step3: resolved uwb_fw erofs %s -> %s", opts->uwb_erofs, uwb_img);
        }
    }

    bool uwb_mounted = false;
    char uwb_mp[384];
    snprintf(uwb_mp, sizeof(uwb_mp), "%s%s", R, DIJUN_SIDECAR_UWB_MOUNTPOINT);
    (void)mkdir_p(uwb_mp, 0755);
    if (uwb_img) {
        int urc = mount_erofs_ro(uwb_img, uwb_mp, "defcontext=u:object_r:dijun_sidecar_file:s0");
        if (urc == 0) {
            uwb_mounted = true;
            sc_log("step3: mounted uwb_fw erofs ro at %s: %s", DIJUN_SIDECAR_UWB_MOUNTPOINT, uwb_img);
        } else {
            sc_log("step3: optional uwb_fw erofs mount failed rc=%d (degrading gracefully): %s",
                   urc, uwb_img);
        }
    }

    /* Stage S4-W1: Optional MiTEE payment read-only Sidecar assets EROFS (5 /odm/bin + 15 .so + 3 .ta).
     * Safely skipped when absent without impacting regular Sidecar startup; joined into /odm + /vendor
     * read-only overlay lowerdir strictly AFTER CORE. */
    const char *mpay_img = dijun_resolve_mitee_pay_erofs_path(opts->mitee_pay_erofs, NULL);
    bool mpay_mounted = false;
    char mpay_mp[384];
    snprintf(mpay_mp, sizeof(mpay_mp), "%s%s", R, DIJUN_SIDECAR_MITEE_PAY_MOUNTPOINT);
    if (mpay_img) {
        (void)mkdir_p(mpay_mp, 0755);
        int mrc = mount_erofs_ro(mpay_img, mpay_mp, "defcontext=u:object_r:dijun_sidecar_file:s0");
        if (mrc == 0) {
            mpay_mounted = true;
            sc_log("step3: mounted mitee_pay_sidecar_assets erofs ro at %s: %s",
                   DIJUN_SIDECAR_MITEE_PAY_MOUNTPOINT, mpay_img);
        } else {
            sc_log("step3: optional mitee_pay_sidecar_assets erofs mount failed rc=%d (skipping safely): %s",
                   mrc, mpay_img);
        }
    }

    /* compatibility shim for missing fstab.O1_asic, /vendor/etc/mdota, /vendor/etc/md, /vendor/firmware */
    bool w3_vendor_shim = false;
    bool w3_odm_shim = false;
    if (!file_readable("/tmp/.sidecar_core/vendor/etc/fstab.O1_asic")) {
        if (mkdir_p("/tmp/.sidecar_w3_shim/vendor/etc", 0755) == 0 &&
            write_text_file("/tmp/.sidecar_w3_shim/vendor/etc/fstab.O1_asic", k_fstab_o1_asic) == 0) {
            (void)chmod("/tmp/.sidecar_w3_shim/vendor/etc/fstab.O1_asic", 0644);
            w3_vendor_shim = true;
            sc_log("step3: injected /vendor/etc/fstab.O1_asic fallback");
        }
    }
    {
        struct stat mst;
        if (lstat("/tmp/.sidecar_core/vendor/etc/mdota", &mst) != 0) {
            (void)mkdir_p("/tmp/.sidecar_w3_shim/vendor/etc", 0755);
            (void)symlink("/mnt/vendor/mdota", "/tmp/.sidecar_w3_shim/vendor/etc/mdota");
            w3_vendor_shim = true;
        }
        if (!dir_exists("/tmp/.sidecar_core/vendor/etc/md")) {
            (void)mkdir_p("/tmp/.sidecar_w3_shim/vendor/etc/md", 0755);
            w3_vendor_shim = true;
        }
        if (!dir_exists("/tmp/.sidecar_core/vendor/firmware")) {
            (void)mkdir_p("/tmp/.sidecar_w3_shim/vendor/firmware", 0755);
            w3_vendor_shim = true;
        }
        /* b000028-T2: Satisfy libbinder ProcessState::isVndservicemanagerEnabled()
         * access("/vendor/bin/vndservicemanager", R_OK) == 0 when OS4 vendor image
         * omits /vendor/bin/vndservicemanager (eliminates "vndservicemanager is not
         * started on this device" warning; spawn callers still pass "/dev/vndbinder"). */
        if (lstat("/tmp/.sidecar_core/vendor/bin/vndservicemanager", &mst) != 0 &&
            !(cam_mounted && lstat("/tmp/.sidecar_cam/vendor/bin/vndservicemanager", &mst) == 0) &&
            access("/tmp/.sidecar_core/system/bin/servicemanager", X_OK) == 0) {
            if (mkdir_p("/tmp/.sidecar_w3_shim/vendor/bin", 0755) == 0 &&
                symlink("/system/bin/servicemanager",
                        "/tmp/.sidecar_w3_shim/vendor/bin/vndservicemanager") == 0) {
                w3_vendor_shim = true;
                sc_log("step3: injected /vendor/bin/vndservicemanager -> /system/bin/servicemanager shim");
            }
        }
        if (!file_readable("/tmp/.sidecar_core/odm/lib64/libcustom_nvram.so") &&
            !(cam_mounted && file_readable("/tmp/.sidecar_cam/odm/lib64/libcustom_nvram.so")) &&
            file_readable("/tmp/.sidecar_core/vendor/lib64/libcustom_nvram.so")) {
            if (mkdir_p("/tmp/.sidecar_w3_shim/odm/lib64", 0755) == 0 &&
                symlink("/vendor/lib64/libcustom_nvram.so",
                        "/tmp/.sidecar_w3_shim/odm/lib64/libcustom_nvram.so") == 0) {
                w3_odm_shim = true;
            }
        }
        {
            bool xiaomi_json_injected = false;
            int xj_rc = prepare_w3_odm_xiaomi_cam_json_shim(
                CORE, "/tmp/.sidecar_cam", cam_mounted,
                "/tmp/.sidecar_w3_shim", &xiaomi_json_injected);
            if (xj_rc == 0 && xiaomi_json_injected) {
                w3_odm_shim = true;
                sc_log("step3: injected /odm/etc/camera/xiaomi fallback json(s) via w3_odm_shim");
            } else if (xj_rc != 0) {
                sc_log("step3: warn w3_odm_shim /odm/etc/camera/xiaomi json fallback failed rc=%d", xj_rc);
            }
        }
    }

    /* Optional staged extras (libmtkmipc-rilop.so) if missing from core/modem EROFS */
    const char *extra_rilop = NULL;
    if (!file_readable("/tmp/.sidecar_core/vendor/lib64/libmtkmipc-rilop.so") &&
        !(modem_mounted && file_readable("/tmp/.sidecar_modem/vendor/lib64/libmtkmipc-rilop.so"))) {
        if (file_readable("/vendor/etc/sidecar/libmtkmipc-rilop.so")) {
            extra_rilop = "/vendor/etc/sidecar/libmtkmipc-rilop.so";
            create_empty_file_p("/tmp/.sidecar_w3_shim/vendor/lib64/libmtkmipc-rilop.so", 0755);
            w3_vendor_shim = true;
        }
    }

    /* Placeholder shim layer in case xring_cam_host, thermal_stub, or M6 dijun_ril_bridge needs bind into R/vendor */
    const char *host_cam_host = find_host_cam_host_bin();
    bool has_cam_host_in_layers = file_readable("/tmp/.sidecar_cam/vendor/bin/xring_cam_host") ||
                                  access("/tmp/.sidecar_core/vendor/bin/xring_cam_host", F_OK) == 0;
    bool bind_host_cam_host = (host_cam_host != NULL && !has_cam_host_in_layers);
    const char *host_thermal_stub = find_host_thermal_stub_bin();
    bool has_thermal_in_root = access("/tmp/.sidecar_core/vendor/bin/dijun_sidecar_thermal_stub", F_OK) == 0;
    bool bind_host_thermal_stub = (host_thermal_stub != NULL && !has_thermal_in_root);
    const char *host_suspend_stub = find_host_suspend_stub_bin();
    bool has_suspend_in_root = access("/tmp/.sidecar_core/vendor/bin/dijun_suspend_stub", F_OK) == 0;
    bool bind_host_suspend_stub = (host_suspend_stub != NULL && !has_suspend_in_root);
    bool has_ril_bridge_in_root = access("/tmp/.sidecar_core/vendor/bin/dijun_ril_bridge", F_OK) == 0;
    bool has_ril_bridge_in_modem = (modem_mounted && file_readable("/tmp/.sidecar_modem/bin/dijun_ril_bridge"));
    bool bind_modem_ril_bridge = dijun_should_bind_modem_ril_bridge(has_ril_bridge_in_root, has_ril_bridge_in_modem);
    const char *host_vpu_bridge = find_host_vpu_bridge_bin();
    bool has_vpu_in_root = access("/tmp/.sidecar_core/vendor/bin/dijun_vpu_bridge", F_OK) == 0;
    bool bind_host_vpu_bridge = (host_vpu_bridge != NULL && !has_vpu_in_root);
    const char *host_sec_fp_bridge = find_host_sec_fp_bridge_bin();
    bool has_sec_fp_in_root = access("/tmp/.sidecar_core/vendor/bin/dijun_sec_fp_bridge", F_OK) == 0;
    bool bind_host_mali_hybris = dir_exists(DIJUN_HOST_MALI_HYBRIS_DIR) &&
                                 !dir_exists("/tmp/.sidecar_core/vendor/lib64/mali_hybris");
    bool bind_host_mali_cl_bin = (access(DIJUN_HOST_MALI_CL_DAEMON_BIN, X_OK) == 0) &&
                                 (access("/tmp/.sidecar_core/vendor/bin/dijun_mali_cl_daemon", F_OK) != 0);
    bool bind_host_lhdcv5_so = file_readable(DIJUN_HOST_LHDCV5_LIB_PATH) &&
                               !file_readable("/tmp/.sidecar_core/vendor/etc/sidecar/bt-codecs/liblhdcv5.so");
    bool bind_host_mpay_adapter = (access(DIJUN_HOST_MITEE_PAY_ADAPTER_BIN, X_OK) == 0) &&
                                  (access("/tmp/.sidecar_core/vendor/bin/dijun_mitee_pay_sidecar_adapter", F_OK) != 0);
    const char *host_spat_worker = find_host_spatializer_worker_bin();
    bool bind_host_spat_worker = (host_spat_worker != NULL) &&
                                 (access("/tmp/.sidecar_core/vendor/bin/dijun_spatializer_worker", F_OK) != 0);
    const char *host_ht_daemon = find_host_ht_daemon_bin();
    bool bind_host_ht_daemon = (host_ht_daemon != NULL) &&
                               (access("/tmp/.sidecar_core/vendor/bin/dijun_ht_daemon", F_OK) != 0);
    const char *host_sea_worker = find_host_seaaudio_worker_bin();
    bool bind_host_sea_worker = (host_sea_worker != NULL) &&
                                (access("/tmp/.sidecar_core/vendor/bin/dijun_seaaudio_worker", F_OK) != 0);
    const char *host_spat_xml = find_host_spatializer_xml();
    bool bind_host_spat_xml = (host_spat_xml != NULL) &&
                              !file_readable("/tmp/.sidecar_core/odm/etc/spatial_dap/dax-default-spatializer.xml");
    const char *host_cam_prov_conf = "/vendor/etc/dijun/camera_provider.conf";
    bool has_cam_prov_conf_in_core =
        (access("/tmp/.sidecar_core/vendor/etc/dijun/camera_provider.conf", F_OK) == 0);
    struct stat cpc_dir_st;
    bool host_cam_prov_dir_safe =
        (lstat("/vendor/etc/dijun", &cpc_dir_st) == 0 && S_ISDIR(cpc_dir_st.st_mode));
    bool bind_host_cam_prov_conf =
        host_cam_prov_dir_safe && reg_file_readable_nofollow(host_cam_prov_conf);
    if (!bind_host_cam_prov_conf) {
        struct stat cpc_st;
        if (lstat("/vendor/etc/dijun", &cpc_st) == 0 && S_ISLNK(cpc_st.st_mode)) {
            sc_log("step3: warn ignoring symlink dir /vendor/etc/dijun (Fail-Closed)");
        } else if (lstat(host_cam_prov_conf, &cpc_st) == 0) {
            if (S_ISLNK(cpc_st.st_mode)) {
                sc_log("step3: warn ignoring symlink %s (Fail-Closed)", host_cam_prov_conf);
            } else if (!S_ISREG(cpc_st.st_mode) || cpc_st.st_size <= 0) {
                sc_log("step3: warn ignoring empty/non-regular %s (Fail-Closed)", host_cam_prov_conf);
            }
        }
    }

    bool shim_vendor = false;
    bool shim_system = false;
    const char *host_notrace_sys_so = find_host_notrace_shim_system_so();
    const char *host_notrace_vnd_so = find_host_notrace_shim_vendor_so();
    bool bind_host_notrace_sys = false;
    bool bind_host_notrace_vnd = false;
    {
        bool notrace_shim_sys = false;
        bool notrace_shim_vnd = false;
        sidecar_prepare_notrace_shim_mounts(CORE, "/tmp/.sidecar_shim",
                                            host_notrace_sys_so, host_notrace_vnd_so,
                                            &bind_host_notrace_sys, &bind_host_notrace_vnd,
                                            &notrace_shim_sys, &notrace_shim_vnd);
        if (notrace_shim_sys) shim_system = true;
        if (notrace_shim_vnd) shim_vendor = true;
    }
    if (bind_host_spat_xml) {
        create_empty_file_p("/tmp/.sidecar_w3_shim/odm/etc/spatial_dap/dax-default-spatializer.xml", 0644);
        w3_odm_shim = true;
    }
    if (bind_host_cam_prov_conf && !has_cam_prov_conf_in_core) {
        create_empty_file_p("/tmp/.sidecar_shim/vendor/etc/dijun/camera_provider.conf", 0644);
        shim_vendor = true;
    }
    if (bind_host_cam_host) {
        create_empty_file_p("/tmp/.sidecar_shim/vendor/bin/xring_cam_host", 0755);
        shim_vendor = true;
    }
    if (bind_host_thermal_stub) {
        create_empty_file_p("/tmp/.sidecar_shim/vendor/bin/dijun_sidecar_thermal_stub", 0755);
        shim_vendor = true;
    }
    if (bind_host_suspend_stub) {
        create_empty_file_p("/tmp/.sidecar_shim/vendor/bin/dijun_suspend_stub", 0755);
        shim_vendor = true;
    }
    if (bind_modem_ril_bridge) {
        create_empty_file_p("/tmp/.sidecar_shim/vendor/bin/dijun_ril_bridge", 0755);
        shim_vendor = true;
    }
    if (bind_host_vpu_bridge) {
        create_empty_file_p("/tmp/.sidecar_shim/vendor/bin/dijun_vpu_bridge", 0755);
        shim_vendor = true;
    }
    if (host_sec_fp_bridge != NULL && !has_sec_fp_in_root) {
        create_empty_file_p("/tmp/.sidecar_shim/vendor/bin/dijun_sec_fp_bridge", 0755);
        shim_vendor = true;
    }
    if (bind_host_mali_hybris) {
        (void)mkdir_p("/tmp/.sidecar_shim/vendor/lib64/mali_hybris", 0755);
        shim_vendor = true;
    }
    if (bind_host_mali_cl_bin) {
        create_empty_file_p("/tmp/.sidecar_shim/vendor/bin/dijun_mali_cl_daemon", 0755);
        shim_vendor = true;
    }
    if (bind_host_lhdcv5_so) {
        create_empty_file_p("/tmp/.sidecar_shim/vendor/etc/sidecar/bt-codecs/liblhdcv5.so", 0644);
        shim_vendor = true;
    }
    if (bind_host_mpay_adapter) {
        create_empty_file_p("/tmp/.sidecar_shim/vendor/bin/dijun_mitee_pay_sidecar_adapter", 0755);
        shim_vendor = true;
    }
    if (bind_host_spat_worker) {
        create_empty_file_p("/tmp/.sidecar_shim/vendor/bin/dijun_spatializer_worker", 0755);
        shim_vendor = true;
    }
    if (bind_host_ht_daemon) {
        create_empty_file_p("/tmp/.sidecar_shim/vendor/bin/dijun_ht_daemon", 0755);
        shim_vendor = true;
    }
    if (bind_host_sea_worker) {
        create_empty_file_p("/tmp/.sidecar_shim/vendor/bin/dijun_seaaudio_worker", 0755);
        shim_vendor = true;
    }

    /* CORE/%s MUST be FIRST in lowerdir so labeled core dirs (e.g. /odm/etc, /vendor/etc) never degrade */
    static const char *const ov_dirs[] = { "system", "system_ext", "vendor", "odm" };
    for (size_t i = 0; i < 4; i++) {
        const char *d = ov_dirs[i];
        char core_dir[256], base_dir[256], modem_sub[192], cam_sub[192], npu_sub[448], uwb_sub[448], mpay_sub[448];
        snprintf(core_dir, sizeof(core_dir), "%s/%s", CORE, d);
        snprintf(base_dir, sizeof(base_dir), "%s/%s", R, d);
        if (!dir_exists(core_dir)) continue;
        (void)mkdir_p(base_dir, 0755);

        const char *cands[12];
        size_t ncand = 0;
        cands[ncand++] = core_dir;
        if (w3_vendor_shim && strcmp(d, "vendor") == 0) {
            cands[ncand++] = "/tmp/.sidecar_w3_shim/vendor";
        }
        if (w3_odm_shim && strcmp(d, "odm") == 0) {
            cands[ncand++] = "/tmp/.sidecar_w3_shim/odm";
        }
        if (shim_system && strcmp(d, "system") == 0) {
            cands[ncand++] = "/tmp/.sidecar_shim/system";
        }
        if (shim_vendor && strcmp(d, "vendor") == 0) {
            cands[ncand++] = "/tmp/.sidecar_shim/vendor";
        }
        if (modem_mounted) {
            snprintf(modem_sub, sizeof(modem_sub), "/tmp/.sidecar_modem/%s", d);
            cands[ncand++] = modem_sub;
        }
        if (cam_mounted) {
            snprintf(cam_sub, sizeof(cam_sub), "/tmp/.sidecar_cam/%s", d);
            cands[ncand++] = cam_sub;
        }
        if (npu_mounted) {
            snprintf(npu_sub, sizeof(npu_sub), "%s/%s", npu_mp, d);
            cands[ncand++] = npu_sub;
        }
        if (uwb_mounted) {
            snprintf(uwb_sub, sizeof(uwb_sub), "%s/%s", uwb_mp, d);
            cands[ncand++] = uwb_sub;
        }
        if (mpay_mounted && (strcmp(d, "vendor") == 0 || strcmp(d, "odm") == 0)) {
            snprintf(mpay_sub, sizeof(mpay_sub), "%s/%s", mpay_mp, d);
            cands[ncand++] = mpay_sub;
        }

        size_t used_layers = 0;
        int ov_rc = dijun_mount_readonly_overlay_or_bind(cands, ncand, base_dir, NULL, &used_layers);
        if (ov_rc != 0) {
            sc_log("step3: overlay_or_bind(%s) failed rc=%d", base_dir, ov_rc);
        } else if (used_layers > 1) {
            sc_log("step3: mounted ro overlay(%s) layers=%zu npu_layer=%d uwb_layer=%d",
                   base_dir, used_layers,
                   (npu_mounted && dir_exists(npu_sub)) ? 1 : 0,
                   (uwb_mounted && dir_exists(uwb_sub)) ? 1 : 0);
        }
    }

    if (extra_rilop) {
        char dst_ro[384];
        snprintf(dst_ro, sizeof(dst_ro), "%s/vendor/lib64/libmtkmipc-rilop.so", R);
        if (mount(extra_rilop, dst_ro, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, dst_ro, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
            sc_log("step3: MS_BIND libmtkmipc-rilop.so from %s", extra_rilop);
        }
    }

    if (bind_host_cam_host) {
        char dst_cam[384];
        snprintf(dst_cam, sizeof(dst_cam), "%s/vendor/bin/xring_cam_host", R);
        if (mount(host_cam_host, dst_cam, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, dst_cam, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
            sc_log("step3: MS_BIND xring_cam_host from %s", host_cam_host);
        }
    }
    if (bind_host_thermal_stub) {
        char dst_th[384];
        snprintf(dst_th, sizeof(dst_th), "%s/vendor/bin/dijun_sidecar_thermal_stub", R);
        if (mount(host_thermal_stub, dst_th, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, dst_th, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
            sc_log("step3: MS_BIND dijun_sidecar_thermal_stub from %s", host_thermal_stub);
        }
    }
    if (bind_host_suspend_stub) {
        char dst_su[384];
        snprintf(dst_su, sizeof(dst_su), "%s/vendor/bin/dijun_suspend_stub", R);
        if (mount(host_suspend_stub, dst_su, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, dst_su, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
            sc_log("step3: MS_BIND dijun_suspend_stub from %s", host_suspend_stub);
        }
    }
    if (bind_modem_ril_bridge) {
        char dst_ril[384];
        snprintf(dst_ril, sizeof(dst_ril), "%s/vendor/bin/dijun_ril_bridge", R);
        if (mount("/tmp/.sidecar_modem/bin/dijun_ril_bridge", dst_ril, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, dst_ril, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
            sc_log("step3: MS_BIND M6 dijun_ril_bridge into /vendor/bin/dijun_ril_bridge");
        }
    } else if (has_ril_bridge_in_root) {
        sc_log("step3: keep builtin labeled /vendor/bin/dijun_ril_bridge (skip unlabeled MS_BIND)");
    }
    if (bind_host_vpu_bridge) {
        char dst_vpu[384];
        snprintf(dst_vpu, sizeof(dst_vpu), "%s/vendor/bin/dijun_vpu_bridge", R);
        if (mount(host_vpu_bridge, dst_vpu, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, dst_vpu, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
            sc_log("step3: MS_BIND dijun_vpu_bridge from %s", host_vpu_bridge);
        }
    }
    if (host_sec_fp_bridge != NULL && !has_sec_fp_in_root) {
        char dst_sec[384];
        snprintf(dst_sec, sizeof(dst_sec), "%s/vendor/bin/dijun_sec_fp_bridge", R);
        if (mount(host_sec_fp_bridge, dst_sec, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, dst_sec, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
            sc_log("step3: MS_BIND dijun_sec_fp_bridge from %s", host_sec_fp_bridge);
        }
    }
    if (bind_host_mali_cl_bin) {
        char dst_mcl[384];
        snprintf(dst_mcl, sizeof(dst_mcl), "%s/vendor/bin/dijun_mali_cl_daemon", R);
        if (mount(DIJUN_HOST_MALI_CL_DAEMON_BIN, dst_mcl, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, dst_mcl, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID, NULL);
            sc_log("step3: MS_BIND dijun_mali_cl_daemon from %s", DIJUN_HOST_MALI_CL_DAEMON_BIN);
        }
    }
    if (bind_host_lhdcv5_so) {
        char dst_lhdc[384];
        snprintf(dst_lhdc, sizeof(dst_lhdc), "%s/vendor/etc/sidecar/bt-codecs/liblhdcv5.so", R);
        if (mount(DIJUN_HOST_LHDCV5_LIB_PATH, dst_lhdc, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, dst_lhdc, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL);
            sc_log("step3: MS_BIND liblhdcv5.so ro from %s", DIJUN_HOST_LHDCV5_LIB_PATH);
        }
    }
    if (bind_host_mpay_adapter) {
        char dst_mpay[384];
        snprintf(dst_mpay, sizeof(dst_mpay), "%s/vendor/bin/dijun_mitee_pay_sidecar_adapter", R);
        if (mount(DIJUN_HOST_MITEE_PAY_ADAPTER_BIN, dst_mpay, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, dst_mpay, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID, NULL);
            sc_log("step3: MS_BIND dijun_mitee_pay_sidecar_adapter ro from %s",
                   DIJUN_HOST_MITEE_PAY_ADAPTER_BIN);
        }
    }
    if (bind_host_spat_worker) {
        char dst_sp[384];
        snprintf(dst_sp, sizeof(dst_sp), "%s/vendor/bin/dijun_spatializer_worker", R);
        if (mount(host_spat_worker, dst_sp, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, dst_sp, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID, NULL);
            sc_log("step3: MS_BIND dijun_spatializer_worker ro from %s", host_spat_worker);
        }
    }
    if (bind_host_ht_daemon) {
        char dst_ht[384];
        snprintf(dst_ht, sizeof(dst_ht), "%s/vendor/bin/dijun_ht_daemon", R);
        if (mount(host_ht_daemon, dst_ht, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, dst_ht, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID, NULL);
            sc_log("step3: MS_BIND dijun_ht_daemon ro from %s", host_ht_daemon);
        }
    }
    if (bind_host_sea_worker) {
        char dst_sw[384];
        snprintf(dst_sw, sizeof(dst_sw), "%s/vendor/bin/dijun_seaaudio_worker", R);
        if (mount(host_sea_worker, dst_sw, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, dst_sw, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID, NULL);
            sc_log("step3: MS_BIND dijun_seaaudio_worker ro from %s", host_sea_worker);
        }
    }
    if (bind_host_spat_xml) {
        char dst_sxml[384];
        snprintf(dst_sxml, sizeof(dst_sxml), "%s%s", R, DIJUN_SIDECAR_SPATIALIZER_XML);
        if (mount(host_spat_xml, dst_sxml, NULL, MS_BIND, NULL) == 0) {
            (void)mount(NULL, dst_sxml, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL);
            sc_log("step3: MS_BIND dax-default-spatializer.xml ro from %s", host_spat_xml);
        }
    }
    if (bind_host_notrace_sys && host_notrace_sys_so) {
        char dst_nts[384];
        snprintf(dst_nts, sizeof(dst_nts), "%s%s", R, DIJUN_SIDECAR_NOTRACE_SHIM_SYS);
        if (mount(host_notrace_sys_so, dst_nts, NULL, MS_BIND, NULL) == 0) {
            if (mount(NULL, dst_nts, NULL,
                      MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0 &&
                mount(NULL, dst_nts, NULL,
                      MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) != 0) {
                int re_err = errno;
                (void)umount2(dst_nts, MNT_DETACH);
                sc_log("step3: FAIL-CLOSED detached system notrace shim (RO remount errno=%d)", re_err);
            } else {
                sc_log("step3: MS_BIND system notrace shim ro from %s", host_notrace_sys_so);
            }
        } else {
            sc_log("step3: warn MS_BIND system notrace shim failed errno=%d", errno);
        }
    }
    if (bind_host_notrace_vnd && host_notrace_vnd_so) {
        char dst_ntv[384];
        snprintf(dst_ntv, sizeof(dst_ntv), "%s%s", R, DIJUN_SIDECAR_NOTRACE_SHIM_VND);
        if (mount(host_notrace_vnd_so, dst_ntv, NULL, MS_BIND, NULL) == 0) {
            if (mount(NULL, dst_ntv, NULL,
                      MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0 &&
                mount(NULL, dst_ntv, NULL,
                      MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) != 0) {
                int re_err = errno;
                (void)umount2(dst_ntv, MNT_DETACH);
                sc_log("step3: FAIL-CLOSED detached vendor notrace shim (RO remount errno=%d)", re_err);
            } else {
                sc_log("step3: MS_BIND vendor notrace shim ro from %s", host_notrace_vnd_so);
            }
        } else {
            sc_log("step3: warn MS_BIND vendor notrace shim failed errno=%d", errno);
        }
    }
    if (bind_host_cam_prov_conf) {
        char dst_cpc[384];
        snprintf(dst_cpc, sizeof(dst_cpc), "%s%s", R, host_cam_prov_conf);
        if (mount(host_cam_prov_conf, dst_cpc, NULL, MS_BIND, NULL) == 0) {
            if (mount(NULL, dst_cpc, NULL,
                      MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0 &&
                mount(NULL, dst_cpc, NULL,
                      MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) != 0) {
                int re_err = errno;
                (void)umount2(dst_cpc, MNT_DETACH);
                sc_log("step3: FAIL-CLOSED detached camera_provider.conf bind (RO remount errno=%d)", re_err);
            } else {
                sc_log("step3: MS_BIND camera_provider.conf ro from %s", host_cam_prov_conf);
            }
        } else {
            sc_log("step3: warn MS_BIND camera_provider.conf failed errno=%d", errno);
        }
    }

    /* /linkerconfig/ld.config.txt -> MS_RDONLY
     * Use strict clean SDK 37/35 isolated ld.config.txt whenever SDK 37 /system/lib64
     * libraries (e.g. libstagefright_foundation.so / libhidlbase.so from camera EROFS)
     * are present; fall back to legacy libhidlbase/libaconfig link only when absent. */
    char pbuf[384];
    char sys_sdk37_probe[384];
    snprintf(sys_sdk37_probe, sizeof(sys_sdk37_probe), "%s/system/lib64/libhidlbase.so", R);
    const char *selected_ld_cfg = (access(sys_sdk37_probe, F_OK) == 0)
                                      ? k_ld_config_txt
                                      : k_ld_config_txt_legacy_sys_fallback;
    snprintf(pbuf, sizeof(pbuf), "%s/linkerconfig", R);
    if (mount("tmpfs", pbuf, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=1M,mode=0755") != 0)
        return -errno;
    snprintf(pbuf, sizeof(pbuf), "%s/linkerconfig/ld.config.txt", R);
    rc = write_text_file(pbuf, selected_ld_cfg);
    if (rc != 0) return rc;
    sc_log("step3: wrote /linkerconfig/ld.config.txt mode=%s",
           (selected_ld_cfg == k_ld_config_txt) ? "strict_sdk37_clean" : "legacy_no_cam_erofs");
    snprintf(pbuf, sizeof(pbuf), "%s/linkerconfig", R);
    (void)mount(NULL, pbuf, NULL, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);

    /* /proc, /sys, /data (tmpfs base -> /data/vendor + optional /data/hmos_cam/captures) */
    snprintf(pbuf, sizeof(pbuf), "%s/proc", R);
    (void)mount("proc", pbuf, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    snprintf(pbuf, sizeof(pbuf), "%s/sys", R);
    (void)mount("/sys", pbuf, NULL, MS_BIND | MS_REC, NULL);

    snprintf(pbuf, sizeof(pbuf), "%s/data", R);
    (void)mount("tmpfs", pbuf, "tmpfs", MS_NOSUID | MS_NODEV, "size=2M,mode=0755");

    static const struct {
        const char *rel;
        uid_t uid;
        gid_t gid;
        mode_t mode;
    } dv_specs[] = {
        { "mitee",              1000, 1000, 0775 },
        { "mitee/sfs_data",     1000, 1000, 0770 },
        { "mitee/persist_data", 1000, 1000, 0770 },
        { "face",               1000, 1000, 0775 },
        { "audio",              1041, 1041, 0775 },
        { "audio_dsp",       1041, 1041, 0775 },
        { "radio",           1001, 1001, 0771 },
        { "thinmd",          1000, 1000, 0775 },
        { "thinmd/aee_exp",  1000, 1000, 0775 },
        { "thinmd/tmp",      1000, 1000, 0775 },
        { "mse",             1001, 1000, 0776 },
        { "ramdump",         2000, 1007, 0775 },
        { "md_rfs",          1000, 1000, 0755 },
        { "mdlpm",           1000, 1000, 0775 },
        { "etc",             1000, 1000, 0775 },
        { "etc/md",          1000, 1000, 0775 },
        { "md3",                0, 1000, 0770 },
        { "sap",             1000, 1000, 0775 },
        { "sap_config",      1000, 1000, 0775 },
        { "connsyslog",      2000, 1000, 0775 },
        { "connsyslog/gps",  2000, 1007, 0775 },
        { "connsyslog/fw",   2000, 1000, 0775 },
        { "agps_supl",       1000, 1021, 02770 },
        { "gnss",            1022, 1021, 02770 },
        { "log",             1021, 1000, 0770 },
        { "log/gnss",        1021, 1000, 0770 },
        { "netlog",          1000, 1000, 0775 },
        { "misc",            1000, 1000, 0775 },
        { "misc/mi_fp",      1000, 1000, 0775 },
        { "goodix",          1000, 1000, 0775 },
        { "fingerprint",     1000, 1000, 0775 },
        { "camera",          1006, 1006, 0775 },
        { "sec_bridge",         0,    0, 0700 },
        { "dijun-sidecar/sec", 0,     0, 0770 },
    };
    (void)mkdir_p("/data/dijun-sidecar/data_vendor", 0775);
    (void)chown("/data/dijun-sidecar/data_vendor", 1000, 1000);
    (void)chmod("/data/dijun-sidecar/data_vendor", 0775);
    for (size_t i = 0; i < sizeof(dv_specs) / sizeof(dv_specs[0]); i++) {
        char sub[256];
        snprintf(sub, sizeof(sub), "/data/dijun-sidecar/data_vendor/%s", dv_specs[i].rel);
        (void)mkdir_p(sub, dv_specs[i].mode);
        (void)chown(sub, dv_specs[i].uid, dv_specs[i].gid);
        (void)chmod(sub, dv_specs[i].mode);
    }
    /* b000030 Track 1A (F5): Seed host screen_brightness (0664 1022:1021, "255\n") and
     * mount a 64 KiB tmpfs at <R>/sys/class/leds with lcd-backlight/brightness bind-mounted
     * from it so gnss_daemon inotify(IN_MODIFY) stays armed instead of sending cmd=13. */
    (void)setup_sidecar_gnss_backlight_node_ops(
        R, "/data/dijun-sidecar/data_vendor/gnss/screen_brightness", 1022, 1021, NULL);
    /* Normalize pre-existing files in thinmd/md_rfs/mse so uid=1000/1001 daemons have RW access */
    static const struct { const char *rel; uid_t uid; gid_t gid; } fix_dirs[] = {
        { "thinmd",     1000, 1000 },
        { "md_rfs",     1000, 1000 },
        { "mdlpm",      1000, 1000 },
        { "etc/md",     1000, 1000 },
        { "sap_config", 1000, 1000 },
        { "mse",        1001, 1000 },
    };
    for (size_t i = 0; i < sizeof(fix_dirs) / sizeof(fix_dirs[0]); i++) {
        char dpath[256];
        snprintf(dpath, sizeof(dpath), "/data/dijun-sidecar/data_vendor/%s", fix_dirs[i].rel);
        DIR *fdp = opendir(dpath);
        if (!fdp) continue;
        struct dirent *fde;
        while ((fde = readdir(fdp)) != NULL) {
            if (fde->d_name[0] == '.') continue;
            char fp[320];
            snprintf(fp, sizeof(fp), "%s/%s", dpath, fde->d_name);
            struct stat fst;
            if (lstat(fp, &fst) == 0 && S_ISREG(fst.st_mode)) {
                (void)chown(fp, fix_dirs[i].uid, fix_dirs[i].gid);
                (void)chmod(fp, (fst.st_mode & 0777) | 0660);
            }
        }
        closedir(fdp);
    }
    snprintf(pbuf, sizeof(pbuf), "%s/data/vendor", R);
    (void)mkdir_p(pbuf, 0775);
    (void)mount("/data/dijun-sidecar/data_vendor", pbuf, NULL, MS_BIND, NULL);

    /* Post-W48 R2 P1-CAM-SIDECAR-DV-SPLIT fix: share host /data/vendor/dijun into Sidecar */
    (void)mkdir_p("/data/vendor/dijun", 0775);
    snprintf(pbuf, sizeof(pbuf), "%s/data/vendor/dijun", R);
    if (mkdir_p(pbuf, 0775) == 0) {
        (void)mount("/data/vendor/dijun", pbuf, NULL, MS_BIND, NULL);
    }

    /* Stage S4-W1 + [XVER-P0-1]: Share host /data/vendor/dijun_mitee_pay (0751 system:system,
     * NEVER pre-creating state/ or pin_state/ here) into Sidecar so dijun_fp_sidecar_bridge and
     * dijun_mitee_pay_sidecar_adapter share host_ctl.sock, upstream.sock, state/, and pin_state/.
     * dijun_publish_mpay_boot_id() runs in u:r:dijun_sidecar_init:s0 (ALLOW on proc_boot_id &
     * data_vendor dir/file/sock_file) and atomically sweeps cross-reboot stale state/ files,
     * pin_state/last_unlock_ms, and sockets ONLY on boot_id change (zero I/O and zero live kill
     * on same-boot restart). */
    {
        struct stat mp_st;
        if (lstat(DIJUN_HOST_MITEE_PAY_SHARED_DIR, &mp_st) != 0) {
            if (mkdir_p(DIJUN_HOST_MITEE_PAY_SHARED_DIR, 0751) == 0) {
                (void)chown(DIJUN_HOST_MITEE_PAY_SHARED_DIR, 1000, 1000);
            }
        }
        if (dir_exists(DIJUN_HOST_MITEE_PAY_SHARED_DIR)) {
            (void)dijun_publish_mpay_boot_id(DIJUN_HOST_MITEE_PAY_SHARED_DIR, NULL);
        }
        snprintf(pbuf, sizeof(pbuf), "%s%s", R, DIJUN_HOST_MITEE_PAY_SHARED_DIR);
        if (dir_exists(DIJUN_HOST_MITEE_PAY_SHARED_DIR) && mkdir_p(pbuf, 0751) == 0) {
            (void)mount(DIJUN_HOST_MITEE_PAY_SHARED_DIR, pbuf, NULL, MS_BIND, NULL);
        }
    }

    (void)mkdir_p("/data/hmos_cam/captures", 0775);
    (void)chown("/data/hmos_cam", 1000, 1006);
    (void)chmod("/data/hmos_cam", 0775);
    (void)chown("/data/hmos_cam/captures", 1000, 1006);
    (void)chmod("/data/hmos_cam/captures", 0775);
    if (dir_exists("/data/hmos_cam/captures")) {
        snprintf(pbuf, sizeof(pbuf), "%s/data/hmos_cam/captures", R);
        if (mkdir_p(pbuf, 0775) == 0) {
            (void)mount("/data/hmos_cam/captures", pbuf, NULL, MS_BIND, NULL);
        }
    }

    /* #08 HUKS 140B "DJTK" HMAC key read-only transport (Day-0 fscrypt-safe):
     *   - Normal boot (/data/chipset/el1/userauth exists): bind strictly RO directly.
     *   - Day-0 clean format (fs runs before storage_daemon installs EL1 fscrypt on /data/chipset/el1):
     *     never touch /data/chipset/el1 in fs; stage /data/chipset strictly RO on 0700 root-only
     *     /mnt/.dijun_chipset_stage and promote /data/chipset/el1/userauth RO + detach stage the
     *     instant post-fs-data creates /data/chipset/el1/userauth. */
    {
        struct stat uast;
        snprintf(pbuf, sizeof(pbuf), "%s/data/chipset/el1/userauth", R);
        (void)mkdir_p(pbuf, 0750);
        if (lstat("/data/chipset/el1/userauth", &uast) == 0 && S_ISDIR(uast.st_mode)) {
            if (mount("/data/chipset/el1/userauth", pbuf, NULL, MS_BIND, NULL) == 0) {
                if (mount(NULL, pbuf, NULL,
                          MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
                          NULL) != 0) {
                    int re_err = errno;
                    (void)umount2(pbuf, MNT_DETACH);
                    sc_log("step3: FAIL-CLOSED detached userauth bind (RO remount errno=%d)", re_err);
                } else {
                    g_userauth_ro_mounted = true;
                    sc_log("step3: MS_BIND RO /data/chipset/el1/userauth -> %s", pbuf);
                }
            } else {
                sc_log("step3: bind userauth skipped errno=%d", errno);
            }
        } else if (lstat("/data/chipset", &uast) == 0 && S_ISDIR(uast.st_mode)) {
            char stg[256];
            snprintf(stg, sizeof(stg), "%s/mnt/.dijun_chipset_stage", R);
            if (mkdir_p(stg, 0700) == 0) {
                (void)chmod(stg, 0700);
                if (mount("/data/chipset", stg, NULL, MS_BIND, NULL) == 0) {
                    if (mount(NULL, stg, NULL,
                              MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
                              NULL) != 0) {
                        int re_err = errno;
                        (void)umount2(stg, MNT_DETACH);
                        (void)rmdir(stg);
                        sc_log("step3: FAIL-CLOSED detached chipset stage (RO remount errno=%d)", re_err);
                    } else {
                        g_chipset_stage_mounted = true;
                        sc_log("step3: Day-0 staged RO /data/chipset -> %s (awaiting post-fs-data el1/userauth)", stg);
                    }
                } else {
                    int m_err = errno;
                    (void)rmdir(stg);
                    sc_log("step3: Day-0 chipset stage skipped errno=%d", m_err);
                }
            }
        } else {
            sc_log("step3: /data/chipset absent; skipping userauth RO bind");
        }
    }

    /* HARD REDLINE: UFS firmware & baseband/NVRAM partitions MUST mount MS_RDONLY|MS_NOSUID|MS_NODEV (+noload) */
    struct { const char *part; const char *mp; bool slot; } gpt_ro[] = {
        { "sap",     "mnt/vendor/firmware/sap", true },
        { "modem",   "mnt/vendor/firmware/md",  true },
        { "mcf_ota", "mnt/vendor/mdota",        true },
        { "persist", "mnt/vendor/persist",      false },
    };
    for (size_t i = 0; i < sizeof(gpt_ro) / sizeof(gpt_ro[0]); i++) {
        char devp[256], mpp[384];
        if (resolve_sidecar_ro_block_dev(gpt_ro[i].part,
                                         gpt_ro[i].slot ? slot_suffix : "",
                                         devp, sizeof(devp)) &&
            access(devp, R_OK) == 0) {
            snprintf(mpp, sizeof(mpp), "%s/%s", R, gpt_ro[i].mp);
            (void)mkdir_p(mpp, 0755);
            if (strcmp(gpt_ro[i].part, "persist") == 0) {
                /* baseline-T4: Mount factory persist RO with SELinux context=u:object_r:dijun_sidecar_file:s0
                 * so Android xattrs on /mnt/vendor/persist/{audio,camera} never map to unlabeled under Enforcing=1.
                 * b000046-r5 Track 2A: Keep raw UFS persist 100% MS_RDONLY, and bind persistent RW
                 * /data/dijun-sidecar/data_vendor/mitee/persist_data (dijun_sidecar_data_file:s0) onto
                 * /mnt/vendor/persist/data so tee-supplicant REE FS storage_type=1 writes succeed without EROFS. */
                int prc = dijun_mount_persist_ro_labeled(devp, mpp, "ext4", NULL);
                if (prc != 0) {
                    prc = dijun_mount_persist_ro_labeled(devp, mpp, "f2fs", NULL);
                }
                if (prc == 0) {
                    int sfs_rc = dijun_setup_persist_sfs_data_rw_bind(
                        mpp,
                        DIJUN_SIDECAR_MITEE_PERSIST_DATA_HOST_DIR,
                        DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
                        DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
                        NULL);
                    sc_log("step3: persist SFS data RW bind rc=%d", sfs_rc);
                }
                continue;
            }
            const char *fw_ctx = "context=u:object_r:dijun_modem_fw_file:s0";
            int fw_rc = dijun_mount_ufs_ro_checked(devp, mpp, gpt_ro[i].part, "erofs", fw_ctx, NULL);
            if (fw_rc == -EINVAL) {
                fw_rc = dijun_mount_ufs_ro_checked(devp, mpp, gpt_ro[i].part, "erofs", NULL, NULL);
            }
            if (fw_rc == 0) {
                continue;
            }
            fw_rc = dijun_mount_ufs_ro_checked(devp, mpp, gpt_ro[i].part, "ext4", fw_ctx, NULL);
            if (fw_rc == -EINVAL) {
                fw_rc = dijun_mount_ufs_ro_checked(devp, mpp, gpt_ro[i].part, "ext4", NULL, NULL);
            }
            if (fw_rc != 0) {
                fw_rc = dijun_mount_ufs_ro_checked(devp, mpp, gpt_ro[i].part, "f2fs", fw_ctx, NULL);
                if (fw_rc == -EINVAL) {
                    (void)dijun_mount_ufs_ro_checked(devp, mpp, gpt_ro[i].part, "f2fs", NULL, NULL);
                }
            }
        }
    }

    /* NVRAM partitions: mount RO under .ro_<part>, expose isolated tmpfs at /mnt/vendor/<part> */
    static const struct {
        const char *part;
        const char *tmpfs_opts;
        size_t max_total;
        size_t max_file;
        uid_t uid;
        gid_t gid;
        mode_t mode;
    } nv_parts[] = {
        { "nvdata",    "size=128M,mode=0771", 112U * 1024U * 1024U, 64U * 1024U * 1024U,    0, 1000, 0771 },
        { "nvcfg",     "size=48M,mode=0771",   40U * 1024U * 1024U, 32U * 1024U * 1024U, 1000, 1000, 0771 },
        { "protect_f", "size=16M,mode=0770",   14U * 1024U * 1024U, 12U * 1024U * 1024U, 1000, 1000, 0770 },
        { "protect_s", "size=16M,mode=0770",   14U * 1024U * 1024U, 12U * 1024U * 1024U, 1000, 1000, 0770 },
    };
    for (size_t i = 0; i < sizeof(nv_parts) / sizeof(nv_parts[0]); i++) {
        const char *part = nv_parts[i].part;
        char devp[256], ro_mp[384], rw_mp[384];
        snprintf(ro_mp, sizeof(ro_mp), "%s/mnt/vendor/.ro_%s", R, part);
        snprintf(rw_mp, sizeof(rw_mp), "%s/mnt/vendor/%s", R, part);
        (void)mkdir_p(rw_mp, nv_parts[i].mode);
        /* Writable workspace MUST be an isolated tmpfs, NEVER the raw UFS block device */
        if (mount("tmpfs", rw_mp, "tmpfs", MS_NOSUID | MS_NODEV, nv_parts[i].tmpfs_opts) == 0) {
            (void)chown(rw_mp, nv_parts[i].uid, nv_parts[i].gid);
            (void)chmod(rw_mp, nv_parts[i].mode);
            if (strcmp(part, "nvdata") == 0 && out_nvram_tmpfs_ready) {
                *out_nvram_tmpfs_ready = true;
            }
        }

        if (resolve_sidecar_ro_block_dev(part, "", devp, sizeof(devp)) && access(devp, R_OK) == 0) {
            (void)mkdir_p(ro_mp, 0755);
            const char *nv_ctx = "context=u:object_r:dijun_nvdata_file:s0";
            int mrc = dijun_mount_ufs_ro_checked(devp, ro_mp, part, "ext4", nv_ctx, NULL);
            if (mrc == -EINVAL) {
                mrc = dijun_mount_ufs_ro_checked(devp, ro_mp, part, "ext4", NULL, NULL);
            }
            if (mrc != 0) {
                mrc = dijun_mount_ufs_ro_checked(devp, ro_mp, part, "f2fs", nv_ctx, NULL);
                if (mrc == -EINVAL) {
                    mrc = dijun_mount_ufs_ro_checked(devp, ro_mp, part, "f2fs", NULL, NULL);
                }
            }
            if (mrc == 0) {
                int crc = dijun_copy_tree_bounded(ro_mp, rw_mp,
                                                  nv_parts[i].max_total,
                                                  nv_parts[i].max_file);
                if (crc != 0) {
                    sc_log("step3: copy_tree(%s) rc=%d (max_total=%zu max_file=%zu)",
                           part, crc, nv_parts[i].max_total, nv_parts[i].max_file);
                }
                (void)chown(rw_mp, nv_parts[i].uid, nv_parts[i].gid);
                (void)chmod(rw_mp, nv_parts[i].mode);
                if (strcmp(part, "nvdata") == 0) {
                    if (out_nvram_tmpfs_ready) *out_nvram_tmpfs_ready = true;
                    log_nvdata_key_files("step3: post_nvdata_copy", R);
                }
            } else {
                sc_log("step3: RO mount %s (%s) skipped rc=%d (tmpfs-only active)", part, devp, mrc);
            }
        }
    }
    static const struct {
        const char *rel;
        uid_t uid;
        gid_t gid;
        mode_t mode;
    } nv_subdirs[] = {
        { "mnt/vendor/nvdata/md",         0, 1000, 0770 },
        { "mnt/vendor/nvdata/md3",        0, 1000, 0770 },
        { "mnt/vendor/nvdata/md_cmn",  1000, 1001, 0770 },
        { "mnt/vendor/protect_f/md",   1000, 1001, 0770 },
        { "mnt/vendor/protect_f/md_rfs", 1000, 1001, 0770 },
        { "mnt/vendor/protect_s/md",   1000, 1001, 0770 },
        { "mnt/vendor/firmware",          0, 1000, 0770 },
        { "mnt/vendor/firmware/sap",      0, 1000, 0770 },
        { "mnt/vendor/firmware/md",       0, 1000, 0770 },
        { "mnt/vendor/mdota",             0, 1000, 0755 },
        { "mnt/vendor/npu_runtime",       0,    0, 0755 },
        { "mnt/vendor/uwb_fw",            0,    0, 0755 },
        { "mnt/mali_drv",                 0,    0, 0755 },
    };
    for (size_t i = 0; i < sizeof(nv_subdirs) / sizeof(nv_subdirs[0]); i++) {
        snprintf(pbuf, sizeof(pbuf), "%s/%s", R, nv_subdirs[i].rel);
        if (!dir_exists(pbuf)) {
            if (mkdir_p(pbuf, nv_subdirs[i].mode) == 0) {
                (void)chown(pbuf, nv_subdirs[i].uid, nv_subdirs[i].gid);
                (void)chmod(pbuf, nv_subdirs[i].mode);
            }
        }
    }

    /* #00-B3a: Bind host /vendor/lib64/mali_hybris strictly read-only into Sidecar so OpenCL
     * (dijun_mali_cl_daemon) runs self-contained from /vendor EROFS (dead mali_drv.erofs purged). */
    if (bind_host_mali_hybris) {
        int mh_rc = dijun_bind_host_mali_hybris_ro(DIJUN_HOST_MALI_HYBRIS_DIR, R, true, NULL);
        sc_log("step3: MS_BIND|MS_RDONLY %s -> Sidecar mali_hybris (compat_mali_drv=1) rc=%d",
               DIJUN_HOST_MALI_HYBRIS_DIR, mh_rc);
    } else {
        sc_log("step3: host %s absent or already built into Sidecar root (skipped)",
               DIJUN_HOST_MALI_HYBRIS_DIR);
    }

    /* Step 4: Private /dev tmpfs + /dev/unix/socket/dijun hole + §4.2 whitelist */
    snprintf(pbuf, sizeof(pbuf), "%s/dev", R);
    if (mount("tmpfs", pbuf, "tmpfs", MS_NOSUID, "size=16M,mode=0755") != 0)
        return -errno;
    snprintf(pbuf, sizeof(pbuf), "%s/dev/pts", R);
    (void)mkdir_p(pbuf, 0755);
    int devpts_mounted = 0;
    if (mount("devpts", pbuf, "devpts", MS_NOSUID | MS_NOEXEC, "mode=0620,ptmxmode=0666") == 0) {
        devpts_mounted = 1;
    } else {
        sc_log("step4: mount devpts %s failed errno=%d", pbuf, errno);
    }
    snprintf(pbuf, sizeof(pbuf), "%s/dev/socket", R);
    (void)mkdir_p(pbuf, 0755);
    snprintf(pbuf, sizeof(pbuf), "%s/dev/shm", R);
    (void)mkdir_p(pbuf, 01777);

    /* Cross-runtime IPC bridge directory */
    (void)mkdir_p(DIJUN_SC_SOCK_DIR, 0775);
    (void)chmod("/dev/unix", 0755);
    (void)chmod("/dev/unix/socket", 0755);
    (void)chmod(DIJUN_SC_SOCK_DIR, 0775);
    (void)chown(DIJUN_SC_SOCK_DIR, 0, 1000);
    snprintf(pbuf, sizeof(pbuf), "%s%s", R, DIJUN_SC_SOCK_DIR);
    (void)mkdir_p(pbuf, 0775);
    {
        char up1[384], up2[384];
        snprintf(up1, sizeof(up1), "%s/dev/unix", R);
        snprintf(up2, sizeof(up2), "%s/dev/unix/socket", R);
        (void)chmod(up1, 0755);
        (void)chmod(up2, 0755);
        (void)chmod(pbuf, 0775);
    }
    (void)mount(DIJUN_SC_SOCK_DIR, pbuf, NULL, MS_BIND, NULL);
    {
        /* Expose host dijun_gnss_bridge embedded bionic_dnsproxyd via relative symlink
         * into the shared MS_BIND /dev/unix/socket/dijun directory (immune to restart inode drift). */
        int dns_rc = dijun_wire_sidecar_dnsproxyd_symlink(R, NULL);
        sc_log("step4: wire %s -> %s (host %s) rc=%d",
               DIJUN_SIDECAR_DNSPROXYD_SOCK,
               DIJUN_SIDECAR_DNSPROXYD_REL_TARGET,
               DIJUN_HOST_BIONIC_DNSPROXYD_SOCK,
               dns_rc);
    }

    /* Standard W0 pseudo devices */
    bind_dev_node_if_safe("/dev/null",    R, 0666, 0, 0);
    bind_dev_node_if_safe("/dev/zero",    R, 0666, 0, 0);
    bind_dev_node_if_safe("/dev/full",    R, 0666, 0, 0);
    bind_dev_node_if_safe("/dev/random",  R, 0666, 0, 0);
    bind_dev_node_if_safe("/dev/urandom", R, 0666, 0, 0);
    bind_dev_node_if_safe("/dev/hwrng",   R, 0440, 1000, 1000);
    (void)setup_sidecar_ptmx_ops(R, devpts_mounted, NULL);
    bind_dev_node_if_safe("/dev/tty",     R, 0666, 0, 0);
    bind_dev_node_if_safe("/dev/kmsg",    R, 0622, 0, 1000);
    bind_dev_node_if_safe("/dev/ashmem",  R, 0666, 0, 0);

    /* R5 Day-0 fix: bounded early poll ONLY for non-directory-hotplug core nodes
     * (app_router_hal / direct_channel / xring_audio_{cal,tool} / tee0 / teepriv0).
     * /dev/snd/{controlC0,pcmC0D*} are decoupled (dir-level MS_BIND + sync_dynamic_audio_nodes())
     * so deferred ALSA card0 probing on 6.18.67-4k NEVER stalls TEE bring-up by 5000ms. */
    {
        unsigned dev_waited_ms = wait_early_core_devs_in("/dev", SIDECAR_EARLY_DEV_WAIT_MAX_MS);
        sc_log("step3: shub devs ready waited_ms=%u app_router_hal=%d direct_channel=%d tee0=%d teepriv0=%d",
               dev_waited_ms,
               access("/dev/app_router_hal", F_OK) == 0 ? 1 : 0,
               access("/dev/direct_channel", F_OK) == 0 ? 1 : 0,
               access("/dev/tee0", F_OK) == 0 ? 1 : 0,
               access("/dev/teepriv0", F_OK) == 0 ? 1 : 0);
        sc_log("step3: /dev/snd decoupled waited_ms=%u ctrl0=%d pcm0d1p=%d pcm0d2c=%d pcm0d1c=%d audio_cal=%d audio_tool=%d",
               dev_waited_ms,
               access("/dev/snd/controlC0", F_OK) == 0 ? 1 : 0,
               access("/dev/snd/pcmC0D1p", F_OK) == 0 ? 1 : 0,
               access("/dev/snd/pcmC0D2c", F_OK) == 0 ? 1 : 0,
               access("/dev/snd/pcmC0D1c", F_OK) == 0 ? 1 : 0,
               access("/dev/xring_audio_cal", F_OK) == 0 ? 1 : 0,
               access("/dev/xring_audio_tool", F_OK) == 0 ? 1 : 0);
    }
    bind_dev_node_if_safe("/dev/app_router_hal", R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/direct_channel", R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/tee0",           R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/teepriv0",       R, 0600, 1000, 1000);
    bind_dev_node_if_safe("/dev/ufs-bsg0",       R, 0600, 1000, 1000);
    bind_dev_node_if_safe("/dev/timestamp",      R, 0444, 0, 0);

    /* GAP-L3-P0-1: Directory-level MS_BIND of /dev/snd so hot-plugged USB Audio
     * card1+ nodes (/dev/snd/pcmC1D0p, pcmC1D0c, controlC1) appear live inside Sidecar
     * without reboot. Fall back to static per-node bind only if dir MS_BIND fails. */
    snprintf(pbuf, sizeof(pbuf), "%s/dev/snd", R);
    (void)mkdir_p(pbuf, 0755);
    if (mount("/dev/snd", pbuf, NULL, MS_BIND, NULL) == 0) {
        sc_log("step3: /dev/snd dir MS_BIND ok (USB audio hotplug live)");
    } else {
        int snd_bind_err = errno;
        sc_log("step3: /dev/snd dir MS_BIND failed errno=%d, falling back to static snapshot",
               snd_bind_err);
        DIR *snd_dir = opendir("/dev/snd");
        if (snd_dir) {
            struct dirent *de;
            while ((de = readdir(snd_dir)) != NULL) {
                if (de->d_name[0] == '.') continue;
                char sp[128];
                snprintf(sp, sizeof(sp), "/dev/snd/%s", de->d_name);
                bind_dev_node_if_safe(sp, R, 0660, 1000, 1041);
            }
            closedir(snd_dir);
        }
    }
    bind_dev_node_if_safe("/dev/xring_audio_cal",  R, 0660, 1000, 1041);
    bind_dev_node_if_safe("/dev/xring_audio_tool", R, 0660, 1000, 1041);
    bind_dev_node_if_safe("/dev/wwan_pwrctl",      R, 0660, 1000, 1001);
    bind_dev_node_if_safe("/dev/wwanD0AUD",        R, 0660, 1000, 1041);
    bind_dev_node_if_safe("/dev/wwanD0Speech",     R, 0660, 1000, 1041);
    bind_dev_node_if_safe("/dev/wwanD0MIPC6",      R, 0660, 1000, 1041);
    bind_dev_node_if_safe("/dev/gps2scp",          R, 0660, 1022, 1021);
    /* W6 Camera/ISP, DMA-HEAP, Graphics IOMMU, WWAN, and Audio selective binds */
    bind_dev_node_if_safe("/dev/vi530x",           R, 0660, 1000, 1006);
    bind_dev_node_if_safe("/dev/stmvl53l8",        R, 0660, 1000, 1006);
    bind_dev_node_if_safe("/dev/camlog",           R, 0666, 1000, 1006);
    bind_dev_node_if_safe("/dev/cameralog",        R, 0666, 1000, 1006);
    bind_dev_node_if_safe("/dev/ois",              R, 0660, 1000, 1006);
    bind_dev_node_if_safe("/dev/xr_dmabuf_helper", R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/xring_vdec",       R, 0660, 0, 1000);
    bind_dev_node_if_safe("/dev/xring_venc",       R, 0660, 0, 1000);
    bind_dev_node_if_safe("/dev/xring_vpu_memmap", R, 0660, 0, 1000);
    bind_dev_node_if_safe("/dev/memalloc",         R, 0660, 0, 1000);
    bind_dev_node_if_safe("/dev/xrisp-reg",        R, 0660, 1000, 1006);
    bind_dev_node_if_safe("/dev/xrisp-rproc",      R, 0660, 1000, 1006);
    bind_dev_node_if_safe("/dev/xrisp_ramlog",     R, 0660, 1000, 1006);
    bind_dev_node_if_safe("/dev/xvp_queue",        R, 0660, 1000, 1006);
    bind_dev_node_if_safe("/dev/xvp",              R, 0660, 1000, 1006);
    bind_dev_node_if_safe("/dev/mali0",            R, 0666, 1000, 1000);
    bind_dev_node_if_safe("/dev/xr_meminfo",       R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/graphics/dpu_iommu", R, 0660, 1000, 1003);
    /* Linux 6.18.67-4k dksm_chrdev.c registers class "graphic" with no .devnode callback,
     * exporting /dev/dpu_iommu_dev and /dev/cmdlist directly under /dev/ (while stock OS4
     * exports /dev/graphics/{dpu_iommu,gcb_wb,cmdlist}); alias both safely when absent. */
    bind_dev_node_alias_if_safe("/dev/graphics/dpu_iommu_dev", "/dev/graphics/dpu_iommu", R, 0660, 1000, 1003);
    bind_dev_node_alias_if_safe("/dev/dpu_iommu_dev",          "/dev/graphics/dpu_iommu", R, 0660, 1000, 1003);
    bind_dev_node_if_safe("/dev/graphics/gcb_wb",              R, 0660, 1000, 1000);
    bind_dev_node_alias_if_safe("/dev/gcb_wb",                 "/dev/graphics/gcb_wb",    R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/graphics/cmdlist",             R, 0660, 1000, 1003);
    bind_dev_node_alias_if_safe("/dev/cmdlist",                "/dev/graphics/cmdlist",   R, 0660, 1000, 1003);
    /* W38 NPU/HPC VIP9000 + eSE + UWB selective binds (0 card0, 0 rpmb0) */
    bind_dev_node_if_safe("/dev/hpc-cdev",         R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/hpc-aon",          R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/hpc-heap",         R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/hpc-rpmsg",        R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/hpc-mdr",          R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/hpc-mitee-crypto", R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/ocm-buf",          R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/npu_freq_qos_min", R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/npu_freq_qos_max", R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/xiaomi-nfcese",    R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/sr200",            R, 0660, 1000, 1000);

    DIR *dh_root = opendir("/dev/dma_heap");
    if (dh_root) {
        struct dirent *de;
        while ((de = readdir(dh_root)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char dp_buf[280];
            snprintf(dp_buf, sizeof(dp_buf), "/dev/dma_heap/%s", de->d_name);
            bind_dev_node_if_safe(dp_buf, R, 0666, 1000, 1000);
        }
        closedir(dh_root);
    }

    DIR *dev_root = opendir("/dev");
    if (dev_root) {
        struct dirent *de;
        while ((de = readdir(dev_root)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char dp_buf[280];
            snprintf(dp_buf, sizeof(dp_buf), "/dev/%s", de->d_name);
            if (strncmp(de->d_name, "xring_audio_", 12) == 0) {
                bind_dev_node_if_safe(dp_buf, R, 0660, 1000, 1041);
            } else if (strncmp(de->d_name, "wwan", 4) == 0) {
                gid_t g = (strstr(de->d_name, "AUD") || strstr(de->d_name, "Speech")) ? 1041u : 1001u;
                bind_dev_node_if_safe(dp_buf, R, 0660, 1000, g);
            } else if (dijun_is_cam_modem_bind_candidate(dp_buf)) {
                bind_dev_node_if_safe(dp_buf, R, 0660, 1000, 1006);
            }
        }
        closedir(dev_root);
    }

    /* W4 NVRAM/proinfo isolated sparse tmpfs/loop mirror (ZERO real UFS writes, ZERO raw UFS block exposure!) */
    static const struct { const char *name; size_t max_bytes; } cal_parts[] = {
        { "nvram",   72U * 1024U * 1024U },
        { "proinfo",  8U * 1024U * 1024U },
    };
    (void)mkdir_p("/tmp/.sidecar_cal", 0700);
    (void)mount("tmpfs", "/tmp/.sidecar_cal", "tmpfs", MS_NOSUID | MS_NODEV, "size=84M,mode=0700");
    snprintf(pbuf, sizeof(pbuf), "%s/dev/block/platform/soc/e1a40000.dwc_ufs/by-name", R);
    (void)mkdir_p(pbuf, 0755);
    snprintf(pbuf, sizeof(pbuf), "%s/dev/block/by-name", R);
    (void)mkdir_p(pbuf, 0755);
    for (size_t i = 0; i < 2; i++) {
        char devp[256], cal_img[256], plat_dst[384], flat_dst[384];
        char target_link[256];
        snprintf(cal_img, sizeof(cal_img), "/tmp/.sidecar_cal/%s", cal_parts[i].name);
        snprintf(plat_dst, sizeof(plat_dst),
                 "%s/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/%s",
                 R, cal_parts[i].name);
        snprintf(flat_dst, sizeof(flat_dst), "%s/dev/block/by-name/%s", R, cal_parts[i].name);
        snprintf(target_link, sizeof(target_link),
                 "/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/%s", cal_parts[i].name);

        if (resolve_sidecar_ro_block_dev(cal_parts[i].name, "", devp, sizeof(devp))) {
            uint64_t copied_sz = 0;
            int crc = dijun_copy_ro_block_to_sparse_file(devp, cal_img, cal_parts[i].max_bytes, &copied_sz);
            if (crc == 0) {
                char ldev_path[64];
                dev_t actual_rdev = 0;
                int lnr = attach_writable_loop_for_file(cal_img, ldev_path, sizeof(ldev_path), &actual_rdev);
                if (lnr >= 0) {
                    if (actual_rdev == 0) actual_rdev = read_loop_block_rdev(lnr);
                    if (mknod(plat_dst, S_IFBLK | 0660, actual_rdev) == 0 || errno == EEXIST) {
                        (void)chown(plat_dst, 0, 1000);
                        (void)chmod(plat_dst, 0660);
                        label_sidecar_loop_node_best_effort(plat_dst);
                        (void)unlink(cal_img); /* kernel loop fd keeps sparse tmpfs inode alive */
                        sc_log("step4: isolated %s (%llu B) -> loop%d (%s rdev=%u:%u)",
                               cal_parts[i].name, (unsigned long long)copied_sz, lnr, ldev_path,
                               (unsigned)major(actual_rdev), (unsigned)minor(actual_rdev));
                    }
                } else {
                    create_empty_file_p(plat_dst, 0660);
                    (void)chown(plat_dst, 0, 1000);
                    (void)chmod(plat_dst, 0660);
                    (void)mount(cal_img, plat_dst, NULL, MS_BIND, NULL);
                    sc_log("step4: isolated %s (%llu B) -> sparse tmpfs bind (loop_rc=%d)",
                           cal_parts[i].name, (unsigned long long)copied_sz, lnr);
                }
                (void)symlink(target_link, flat_dst);
            } else {
                sc_log("step4: sparse RO copy %s failed rc=%d", cal_parts[i].name, crc);
            }
        }
    }
    snprintf(pbuf, sizeof(pbuf), "%s/dev/block/bootdevice", R);
    (void)mkdir_p(pbuf, 0755);
    snprintf(pbuf, sizeof(pbuf), "%s/dev/block/bootdevice/by-name", R);
    (void)symlink("/dev/block/by-name", pbuf);
    if (opts->enable_nfc_bridge) {
        bind_dev_node_if_safe("/dev/nxp-nci", R, 0660, 1000, 1000);
    }

    /* W5 Fingerprint */
    bind_dev_node_if_safe("/dev/xiaomi-fp",               R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/mifp_id",                 R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/mi_display/disp_feature", R, 0660, 1000, 1000);
    bind_dev_node_if_safe("/dev/xiaomi-touch",            R, 0660, 1000, 1000);
    {
        char ts_evdev[64];
        if (find_touchscreen_evdev_in_sysfs("/sys/class/input", ts_evdev, sizeof(ts_evdev))) {
            bind_dev_node_if_safe(ts_evdev, R, 0660, 1000, 6696);
        }
    }
    bind_dev_node_if_safe("/dev/uhid",                    R, 0660, 1000, 3011);
    bind_dev_node_if_safe("/dev/uinput",                  R, 0660, 1000, 6696);

    /* W6 xrisp-manager dynamic symlink scan */
    DIR *v4l = opendir("/sys/class/video4linux");
    if (v4l) {
        struct dirent *de;
        while ((de = readdir(v4l)) != NULL) {
            if (strncmp(de->d_name, "video", 5) != 0) continue;
            char np[128], nbuf[64];
            snprintf(np, sizeof(np), "/sys/class/video4linux/%s/name", de->d_name);
            int fd = open(np, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                ssize_t n = read(fd, nbuf, sizeof(nbuf) - 1);
                close(fd);
                if (n > 0) {
                    nbuf[n] = '\0';
                    if (strstr(nbuf, "xrisp-manager")) {
                        char target[64], lnk[384];
                        snprintf(target, sizeof(target), "/dev/%s", de->d_name);
                        bind_dev_node_if_safe(target, R, 0660, 1000, 1006);
                        snprintf(lnk, sizeof(lnk), "%s/dev/xrisp-manager", R);
                        (void)symlink(target, lnk);
                    }
                }
            }
        }
        closedir(v4l);
    }

    /* Step 5: Private binderfs mount */
    snprintf(pbuf, sizeof(pbuf), "%s/dev/binderfs", R);
    if (mkdir_p(pbuf, 0755) != 0) return -errno;
    if (mount("binder", pbuf, "binder", 0, "stats=global") != 0) {
        sc_log("step5: mount binderfs failed errno=%d", errno);
        return -errno;
    }
    static const char *const bnames[] = { "binder", "hwbinder", "vndbinder" };
    for (size_t i = 0; i < 3; i++) {
        char bp[384], lp[384], rel[64];
        snprintf(bp, sizeof(bp), "%s/dev/binderfs/%s", R, bnames[i]);
        (void)chmod(bp, 0666);
        struct stat bst;
        if (i == 0 && stat(bp, &bst) == 0 && out_binderfs_major)
            *out_binderfs_major = major(bst.st_rdev);
        snprintf(lp, sizeof(lp), "%s/dev/%s", R, bnames[i]);
        snprintf(rel, sizeof(rel), "/dev/binderfs/%s", bnames[i]);
        (void)symlink(rel, lp);
    }
    snprintf(pbuf, sizeof(pbuf), "%s/dev/binderfs/binder-control", R);
    (void)chmod(pbuf, 0600);
    return 0;
}

/* Step 6: Atomic pivot_root */
static int step6_pivot_root(void) {
    (void)mkdir_p("/tmp/.sidecar_root/mnt/.oldroot", 0700);
    if (chdir("/tmp/.sidecar_root") != 0) return -errno;
    if (syscall((long)SYS_pivot_root, (long)(uintptr_t)".",
                (long)(uintptr_t)"mnt/.oldroot") != 0) {
        sc_log("step6: pivot_root failed errno=%d", errno);
        return -errno;
    }
    if (chdir("/") != 0) return -errno;
    (void)umount2("/mnt/.oldroot", MNT_DETACH);
    (void)rmdir("/mnt/.oldroot");
    setenv("PATH", "/system/bin:/vendor/bin:/odm/bin", 1);
    setenv("MEMTAG_OPTIONS", "off", 1);
    return 0;
}

static void read_boot_kv_from_buf_or_default(const char *buf, const char *key,
                                             const char *defval, char *out, size_t cap) {
    snprintf(out, cap, "%s", defval);
    if (!buf || !key || !key[0] || !out || cap < 2) return;
    size_t klen = strlen(key);
    const char *scan = buf;
    while ((scan = strstr(scan, key)) != NULL) {
        if (scan != buf) {
            char prev = scan[-1];
            if (prev != ' ' && prev != '\t' && prev != '\n' && prev != '\r') {
                scan += klen;
                continue;
            }
        }
        const char *p = scan + klen;
        if (*p == '=') {
            p++;
            if (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\0') {
                scan = p;
                continue;
            }
        } else {
            while (*p == ' ' || *p == '\t') p++;
            if (*p != '=') {
                scan = p;
                continue;
            }
            p++;
            while (*p == ' ' || *p == '\t') p++;
        }
        bool quoted = (*p == '"');
        if (quoted) p++;
        size_t j = 0;
        while (*p != '\0' && j + 1 < cap) {
            if (quoted ? (*p == '"') : (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) break;
            out[j++] = *p++;
        }
        if (j > 0) {
            out[j] = '\0';
            return;
        }
        scan = p;
    }
}

static void read_boot_kv_or_default(const char *key, const char *defval, char *out, size_t cap) {
    snprintf(out, cap, "%s", defval);
    if (!key || !key[0] || !out || cap < 2) return;
    static const char *const srcs[] = { "/proc/bootconfig", "/proc/cmdline" };
    for (size_t s = 0; s < 2; s++) {
        int fd = open(srcs[s], O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) continue;
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            continue;
        }
        char buf[8192];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        char tmp[128];
        size_t tcap = (cap < sizeof(tmp)) ? cap : sizeof(tmp);
        read_boot_kv_from_buf_or_default(buf, key, "", tmp, tcap);
        if (tmp[0] != '\0') {
            snprintf(out, cap, "%s", tmp);
            return;
        }
    }
}

#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
void dijun_sidecar_read_boot_kv_from_buf_for_test(const char *buf, const char *key,
                                                  const char *defval, char *out, size_t cap) {
    read_boot_kv_from_buf_or_default(buf, key, defval, out, cap);
}

int dijun_sidecar_apply_boot_hwproductname_for_test(struct dijun_prop_ctx *pctx,
                                                    const char *cmdline_buf) {
    if (!pctx) return -EINVAL;
    char hwproductname[32];
    read_boot_kv_from_buf_or_default(cmdline_buf, "androidboot.hwproductname",
                                     "dijun", hwproductname, sizeof(hwproductname));
    return dijun_prop_set(pctx, "ro.boot.hwproductname", hwproductname);
}
#endif

/* Shared hwservicemanager lookup used identically by step7_properties_init() and Step 8
 * so property state (hwservicemanager.disabled / init.svc.hwservicemanager) strictly
 * matches whether a real regular hwservicemanager executable is spawned. */
static const char *find_sidecar_hwservicemanager_bin(void) {
    static const char *const cands[] = {
        "/vendor/bin/hwservicemanager",
        "/system/bin/hwservicemanager",
        "/system_ext/bin/hwservicemanager",
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        struct stat st;
        if (lstat(cands[i], &st) == 0 && S_ISREG(st.st_mode) && access(cands[i], X_OK) == 0) {
            return cands[i];
        }
    }
    return NULL;
}

/* Step 7: Initialize /dev/__properties__, ingest 3 build.prop files, open dual sockets */
static int step7_properties_init(struct dijun_prop_ctx *pctx, const char *slot_suffix,
                                 bool nvram_tmpfs_ready) {
    int rc = dijun_prop_init(pctx, "/dev/__properties__");
    if (rc != 0) return rc;

    char hwlevel[32], hwc[32], hwproductname[32];
    read_boot_kv_or_default("androidboot.hwlevel", "MP", hwlevel, sizeof(hwlevel));
    read_boot_kv_or_default("androidboot.hwc", "CN", hwc, sizeof(hwc));
    read_boot_kv_or_default("androidboot.hwproductname", "dijun", hwproductname, sizeof(hwproductname));

    /* Mandatory runtime overrides first so build.prop cannot clobber ro.* keys */
    (void)dijun_prop_set(pctx, "ro.property_service.version", "2");
    (void)dijun_prop_set(pctx, "ro.boot.slot_suffix", slot_suffix);
    (void)dijun_prop_set(pctx, "ro.boot.fstab_suffix", "O1_asic");
    (void)dijun_prop_set(pctx, "ro.boot.hardware", "O1_asic");
    (void)dijun_prop_set(pctx, "ro.boot.hardware.platform", "O1_asic");
    (void)dijun_prop_set(pctx, "ro.hardware", "O1_asic");
    (void)dijun_prop_set(pctx, "ro.hardware.egl", "mali");
    (void)dijun_prop_set(pctx, "ro.hardware.vulkan", "mali");
    (void)dijun_prop_set(pctx, "ro.hardware.gatekeeper", "mitee");
    (void)dijun_prop_set(pctx, "ro.boot.fake_battery", "0");
    (void)dijun_prop_set(pctx, "ro.boot.hwlevel", hwlevel);
    (void)dijun_prop_set(pctx, "ro.boot.hwc", hwc);
    /* b000039: libmodel_zoo.so AISFNREngine::preload (0x52888..0x529ac) aborts with rc=4
     * if ro.boot.hwproductname is missing ("dijun" selects platform "o2s"). */
    (void)dijun_prop_set(pctx, "ro.boot.hwproductname", hwproductname);
    (void)dijun_prop_set(pctx, "ro.vendor.md.state.path1",
                         "/sys/devices/platform/soc/cd800000.pcie/pci0000:00/0000:00:00.0/0000:01:00.0/fsm_state");
    (void)dijun_prop_set(pctx, "ro.vendor.mtk_telephony_add_on_policy", "0");
    (void)dijun_prop_set(pctx, "ro.vendor.mtk_mipc_support", "1");
    (void)dijun_prop_set(pctx, "ro.vendor.mtk_ril_mode", "c6m_1rild");
    /* Stage S4-W1: Physical ultrasonic FOD geometry properties for Sidecar payment daemons */
    (void)dijun_prop_set(pctx, "ro.hardware.fp.fod", "true");

    (void)dijun_prop_load_file(pctx, "/system/build.prop", false);
    (void)dijun_prop_load_file(pctx, "/vendor/build.prop", false);
    (void)dijun_prop_load_file(pctx, "/odm/etc/build.prop", false);

    (void)dijun_prop_set(pctx, "persist.vendor.sys.fp.vendor", "goodix");
    (void)dijun_prop_set(pctx, "persist.vendor.sys.fp.fod.location.X_Y", "628,2410");
    (void)dijun_prop_set(pctx, "persist.vendor.sys.fp.fod.size.width_height", "184,184");

    (void)dijun_prop_set(pctx, "vendor.teefs_state", "ready");
    (void)dijun_prop_set(pctx, "vold.post_fs_data_done", "1");
    (void)dijun_prop_set(pctx, "bpf.progs_loaded", "1");
    (void)dijun_prop_set(pctx, "vendor.ril.mtk", "1");
    /* b000028-T2: Publish Binder service manager readiness & stock OS4 camera MIVI
     * flags so libbinder/libhidlbase/vendor.xring.camera.provider-service see exact
     * runtime service states without stalling on absent hwservicemanager. */
    (void)dijun_prop_set(pctx, "init.svc.servicemanager", "running");
    (void)dijun_prop_set(pctx, "init.svc.vndservicemanager", "running");
    (void)dijun_prop_set(pctx, "vendor.camera.support.mivi", "true");
    {
        bool has_hwsm = (find_sidecar_hwservicemanager_bin() != NULL);
        if (has_hwsm) {
            (void)dijun_prop_set(pctx, "hwservicemanager.disabled", "false");
            (void)dijun_prop_set(pctx, "hwservicemanager.ready", "true");
            (void)dijun_prop_set(pctx, "init.svc.hwservicemanager", "running");
        } else {
            (void)dijun_prop_set(pctx, "hwservicemanager.disabled", "true");
            (void)dijun_prop_set(pctx, "init.svc.hwservicemanager", "stopped");
        }
    }
    if (access("/vendor/bin/nvram_daemon", X_OK) == 0) {
        /* Let real nvram_daemon run NVM_Init() and promote vendor.service.nvram_init -> Ready */
        (void)dijun_prop_set(pctx, "vendor.service.nvram_init", "0");
        sc_log("step7: O1_asic props set (hwlevel=%s hwc=%s hwproductname=%s); waiting for real nvram_daemon", hwlevel, hwc, hwproductname);
    } else if (nvram_tmpfs_ready) {
        (void)dijun_prop_set(pctx, "vendor.service.nvram_init", "Ready");
        (void)dijun_prop_set(pctx, "vendor.service.nvram_load", "Ready");
        sc_log("step7: NVRAM fallback tmpfs ready (hwlevel=%s hwc=%s hwproductname=%s -> Ready)", hwlevel, hwc, hwproductname);
    }

    return dijun_prop_open_sockets(pctx,
                                   "/dev/socket/property_service",
                                   "/dev/socket/property_service_for_system");
}

struct daemon_spec {
    const char *name;
    const char *secon;
    const char *fallback_secon;
    uid_t uid;
    gid_t gid;
    const gid_t *extra_gids;
    size_t extra_gid_cnt;
    uint64_t caps_mask;
    const char *ld_preload;
    const char *ld_library_path;
    const char *tz;
    int pass_sock_fd;
    const char *pass_sock_env;
    char *const *argv;
    bool own_pgrp;
    bool enforce_root_cwd;
    bool redirect_stdio_to_fd;
    int stdio_pipe_wr_fd;
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
    const char *isolated_binderfs_dir;
    bool has_cgroup_dirfd;
    int cgroup_dirfd;
    const char *cgroup_procs_path;
    bool strict_secon;
#endif
};

static void append_gid_unique(gid_t *gids, size_t *ng, size_t max_ng, gid_t g) {
    for (size_t i = 0; i < *ng; i++) {
        if (gids[i] == g) return;
    }
    if (*ng < max_ng) {
        gids[(*ng)++] = g;
    }
}

static void sc_child_log_errno_stderr(const char *what, int err) {
    char buf[160];
    size_t pos = 0u;
    static const char prefix[] = "dijun_sidecar: ERROR spawn_sidecar_daemon ";
    static const char mid[] = " failed errno=";
    size_t plen = sizeof(prefix) - 1u;
    size_t mlen = sizeof(mid) - 1u;
    if (plen < sizeof(buf)) {
        memcpy(buf + pos, prefix, plen);
        pos += plen;
    }
    if (what) {
        size_t wlen = strlen(what);
        if (pos + wlen + mlen + 16u < sizeof(buf)) {
            memcpy(buf + pos, what, wlen);
            pos += wlen;
        }
    }
    if (pos + mlen + 16u < sizeof(buf)) {
        memcpy(buf + pos, mid, mlen);
        pos += mlen;
    }
    int v = (err < 0) ? -err : err;
    char digits[16];
    size_t dlen = 0u;
    if (v == 0) {
        digits[dlen++] = '0';
    } else {
        while (v > 0 && dlen < sizeof(digits)) {
            digits[dlen++] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    while (dlen > 0u && pos + 2u < sizeof(buf)) {
        buf[pos++] = digits[--dlen];
    }
    if (pos + 1u < sizeof(buf)) {
        buf[pos++] = '\n';
    }
    ssize_t wr = write(STDERR_FILENO, buf, pos);
    (void)wr;
}

static pid_t spawn_sidecar_daemon(const struct daemon_spec *sp) {
    const pid_t orig_ppid = getpid();
    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid > 0) {
        if (sp->own_pgrp) {
            (void)setpgid(pid, pid);
        }
        sc_log("spawned %s pid=%d uid=%u gid=%u secon=%s",
               sp->name, (int)pid, (unsigned)sp->uid, (unsigned)sp->gid,
               sp->secon ? sp->secon : "-");
        return pid;
    }

    if (sp->own_pgrp) {
        (void)setpgid(0, 0);
    }
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
    if (sp->has_cgroup_dirfd || (sp->cgroup_procs_path && sp->cgroup_procs_path[0])) {
        (void)enroll_cam_provider_cgroup_pid(sp->has_cgroup_dirfd ? sp->cgroup_dirfd : -1,
                                             sp->cgroup_procs_path,
                                             getpid(), false);
    }
#endif
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
    if (sp->isolated_binderfs_dir && sp->isolated_binderfs_dir[0]) {
        if (cam_prov_enter_isolated_binderfs_mount_ns(sp->isolated_binderfs_dir, "/dev/binderfs") != 0) {
            _exit(125);
        }
    }
#endif

    /* Merge primary gid, daemon extra_gids, and HMOS hardware groups (deduplicated) */
    static const gid_t hmos_hw_gids[] = { 1000, 1001, 1005, 1006, 1041, 6696, 3070, 3090, 3011, 3010 };
    gid_t gids[32];
    size_t ng = 0;
    append_gid_unique(gids, &ng, 32, sp->gid);
    for (size_t i = 0; i < sp->extra_gid_cnt; i++) {
        append_gid_unique(gids, &ng, 32, sp->extra_gids[i]);
    }
    for (size_t i = 0; i < sizeof(hmos_hw_gids) / sizeof(hmos_hw_gids[0]); i++) {
        append_gid_unique(gids, &ng, 32, hmos_hw_gids[i]);
    }
    (void)setgroups(ng, gids);

    if (sp->secon) {
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
        if (sp->strict_secon) {
            if (cam_prov_is_selinux_active()) {
                int src = cam_prov_write_exec_secon("/proc/thread-self/attr/exec", sp->secon);
                if (src == -ENOENT) {
                    src = cam_prov_write_exec_secon("/proc/self/attr/exec", sp->secon);
                }
                if (src != 0) {
                    _exit(126);
                }
            }
        } else
#endif
        {
            int afd = open("/proc/thread-self/attr/exec", O_WRONLY | O_CLOEXEC);
            if (afd >= 0) {
                ssize_t wr = write(afd, sp->secon, strlen(sp->secon));
                close(afd);
                if (wr < 0 && sp->fallback_secon) {
                    afd = open("/proc/thread-self/attr/exec", O_WRONLY | O_CLOEXEC);
                    if (afd >= 0) {
                        (void)write(afd, sp->fallback_secon, strlen(sp->fallback_secon));
                        close(afd);
                    }
                }
            }
        }
    }

    if (sp->caps_mask != 0 && sp->uid != 0) {
        (void)prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0);
    }
#ifndef DIJUN_SIDECAR_INIT_HOST_TEST
    if (sp->gid != 0 && setresgid(sp->gid, sp->gid, sp->gid) != 0) _exit(126);
    if (sp->uid != 0 && setresuid(sp->uid, sp->uid, sp->uid) != 0) _exit(126);
#endif

    if (sp->caps_mask != 0 && sp->uid != 0) {
        struct __user_cap_header_struct ch = { _LINUX_CAPABILITY_VERSION_3, 0 };
        struct __user_cap_data_struct cd[2];
        memset(cd, 0, sizeof(cd));
        cd[0].effective = cd[0].permitted = cd[0].inheritable = (uint32_t)(sp->caps_mask & 0xffffffffu);
        cd[1].effective = cd[1].permitted = cd[1].inheritable = (uint32_t)(sp->caps_mask >> 32);
        (void)syscall((long)SYS_capset, (long)(uintptr_t)&ch, (long)(uintptr_t)cd);
        for (int c = 0; c < 40; c++) {
            if ((sp->caps_mask >> c) & 1ull)
                (void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, c, 0, 0);
        }
    }

    if (sp->ld_preload) setenv("LD_PRELOAD", sp->ld_preload, 1);
    else unsetenv("LD_PRELOAD");
    if (sp->ld_library_path) setenv("LD_LIBRARY_PATH", sp->ld_library_path, 1);
    if (sp->tz && sp->tz[0]) setenv("TZ", sp->tz, 1);

    if (sp->pass_sock_fd >= 0 && sp->pass_sock_env) {
        int dup_fd = fcntl(sp->pass_sock_fd, F_DUPFD, 3);
        if (dup_fd >= 0) {
            char fdbuf[16];
            snprintf(fdbuf, sizeof(fdbuf), "%d", dup_fd);
            setenv(sp->pass_sock_env, fdbuf, 1);
        }
    }

    if (sp->redirect_stdio_to_fd && sp->stdio_pipe_wr_fd >= 0) {
        if (sp->stdio_pipe_wr_fd == STDOUT_FILENO) {
            int f = fcntl(STDOUT_FILENO, F_GETFD, 0);
            if (f >= 0) (void)fcntl(STDOUT_FILENO, F_SETFD, f & ~FD_CLOEXEC);
        } else {
            (void)dup2(sp->stdio_pipe_wr_fd, STDOUT_FILENO);
        }
        if (sp->stdio_pipe_wr_fd == STDERR_FILENO) {
            int f = fcntl(STDERR_FILENO, F_GETFD, 0);
            if (f >= 0) (void)fcntl(STDERR_FILENO, F_SETFD, f & ~FD_CLOEXEC);
        } else {
            (void)dup2(sp->stdio_pipe_wr_fd, STDERR_FILENO);
        }
        if (sp->stdio_pipe_wr_fd != STDOUT_FILENO && sp->stdio_pipe_wr_fd != STDERR_FILENO) {
            close(sp->stdio_pipe_wr_fd);
        }
    }

    /* Zero RLIMIT_CORE (inherited across execve) and clear dumpable (guards the
     * fork-to-execve window) strictly AFTER setresgid/setresuid/capset/ambient
     * and after redirect_stdio_to_fd so errors reach the slot log pipe. Note:
     * on Linux 6.18, fs/exec.c begin_new_exec() resets dumpable=1 for readable
     * non-suid ELF binaries and vfs_coredump() calls coredump_wait() before
     * checking cprm.limit in coredump_file(). Kernel/driver follow-up tracks both. */
    struct rlimit rl_core;
    rl_core.rlim_cur = 0;
    rl_core.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &rl_core) != 0) {
        sc_child_log_errno_stderr("setrlimit(RLIMIT_CORE,0)", errno);
    }
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        sc_child_log_errno_stderr("prctl(PR_SET_DUMPABLE,0)", errno);
    }

    /* Arm PR_SET_PDEATHSIG unconditionally AFTER setresgid/setresuid/capset/ambient
     * (Linux commit_creds clears pdeath_signal on credential changes) and verify
     * orig_ppid immediately before execve to close the fork-vs-parent-death race. */
    if (prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0) != 0) {
        sc_child_log_errno_stderr("prctl(PR_SET_PDEATHSIG,SIGTERM)", errno);
    }
    if (getppid() != orig_ppid) {
        _exit(125);
    }

    if (sp->enforce_root_cwd) {
        if (chdir("/") != 0) {
            _exit(125);
        }
    }

    execve(sp->argv[0], sp->argv, environ);
    _exit(127);
}

static bool normalize_dir_no_slash(const char *path, char *out, size_t cap) {
    if (!path || !path[0] || !out || cap < 2u) return false;
    size_t len = strlen(path);
    while (len > 1u && path[len - 1u] == '/') len--;
    if (len >= cap) return false;
    memcpy(out, path, len);
    out[len] = '\0';
    return true;
}

static void ensure_dir_mode(const char *path, mode_t want_mode) {
    char norm[256];
    if (!normalize_dir_no_slash(path, norm, sizeof(norm))) return;
    struct stat st;
    if (lstat(norm, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 0777) != want_mode) {
        (void)chmod(norm, want_mode);
    }
}

/* Security-critical biometric/TEE IPC sockets MUST remain strictly 0660
 * (zero world access):
 *   - fp.v1         -> 0:1115 (root + fingerprint_auth_host + dijun_fod_touch_bridge)
 *   - face_misa.v1  -> 0:1114 (root + face_auth_host [gid=1114])
 *   - keymint.v1    -> 0:3510 (root storage_daemon + huks_server [gid=3510])
 *   - gatekeeper.v1 -> 0:1113 (root + pin_auth_host [gid=1113])
 */
static bool is_restricted_sec_socket_name(const char *name) {
    if (!name) return false;
    return strcmp(name, "fp.v1") == 0 ||
           strcmp(name, "face_misa.v1") == 0 ||
           strcmp(name, "cam_provider.v1") == 0 ||
           strcmp(name, "keymint.v1") == 0 ||
           strcmp(name, "gatekeeper.v1") == 0 ||
           strcmp(name, "anco_s4b_uwb_ese.v1") == 0;
}

static bool misa_probe_should_spawn_paths(const char *bin_path,
                                          const char *ta_path,
                                          const char *sock_dir) {
    if (!bin_path || !bin_path[0] || !ta_path || !ta_path[0] || !sock_dir || !sock_dir[0]) {
        return false;
    }
    struct stat bin_st;
    if (lstat(bin_path, &bin_st) != 0 || !S_ISREG(bin_st.st_mode) || access(bin_path, X_OK) != 0) {
        return false;
    }
    struct stat ta_st;
    if (lstat(ta_path, &ta_st) != 0 || !S_ISREG(ta_st.st_mode) || ta_st.st_size <= 0 ||
        access(ta_path, R_OK) != 0) {
        return false;
    }
    struct stat dir_st;
    if (lstat(sock_dir, &dir_st) != 0 || !S_ISDIR(dir_st.st_mode)) {
        return false;
    }
    return true;
}

static char *misa_trim_ws(char *s) {
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    size_t len = strlen(s);
    while (len > 0u && (s[len - 1u] == ' ' || s[len - 1u] == '\t' ||
                        s[len - 1u] == '\r' || s[len - 1u] == '\n')) {
        s[--len] = '\0';
    }
    return s;
}

/* R8-r10 Stage 1B (P1-2): Conditional Track A private config gate.
 * Returns true ONLY when conf_path is a non-symlink regular file enforcing
 * require_hw_tee=1, software_fallback=0, atl_clamp=10000, esl_clamp=1.
 * Absent/default CLEAN builds return false with zero side effects. */
static bool misa_track_a_conf_enabled_path(const char *conf_path) {
    if (!conf_path || conf_path[0] != '/' || strstr(conf_path, "..") != NULL) {
        return false;
    }
    int fd = open(conf_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size >= 4096) {
        close(fd);
        return false;
    }
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return false;
    buf[(size_t)n] = '\0';

    bool seen_req_tee = false;
    bool seen_sw_fb = false;
    bool seen_atl = false;
    bool seen_esl = false;
    char *p = buf;
    while (*p != '\0') {
        char *eol = strchr(p, '\n');
        if (eol) *eol = '\0';
        char *line = misa_trim_ws(p);
        if (line[0] != '\0' && line[0] != '#') {
            char *eq = strchr(line, '=');
            if (eq) {
                *eq = '\0';
                char *key = misa_trim_ws(line);
                char *val = misa_trim_ws(eq + 1);
                for (size_t i = 0; val[i] != '\0'; i++) {
                    if (val[i] == '#' && (i == 0 || val[i - 1] == ' ' || val[i - 1] == '\t')) {
                        val[i] = '\0';
                        val = misa_trim_ws(val);
                        break;
                    }
                }
                if (strcmp(key, "require_hw_tee") == 0) {
                    if (strcmp(val, "1") != 0) return false;
                    seen_req_tee = true;
                } else if (strcmp(key, "software_fallback") == 0) {
                    if (strcmp(val, "0") != 0) return false;
                    seen_sw_fb = true;
                } else if (strcmp(key, "atl_clamp") == 0) {
                    if (strcmp(val, "10000") != 0) return false;
                    seen_atl = true;
                } else if (strcmp(key, "esl_clamp") == 0) {
                    if (strcmp(val, "1") != 0) return false;
                    seen_esl = true;
                }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return seen_req_tee && seen_sw_fb && seen_atl && seen_esl;
}

/* Bind & listen SOCK_SEQPACKET on face_misa.v1 with strict 0660 root:1114 permissions */
static int misa_open_listen_socket_at(const char *sock_path, bool chown_face_auth) {
    if (!sock_path || sock_path[0] != '/' || strstr(sock_path, "..") != NULL) {
        return -EINVAL;
    }
    size_t slen = strlen(sock_path);
    struct sockaddr_un addr;
    if (slen == 0u || slen >= sizeof(addr.sun_path)) {
        return -ENAMETOOLONG;
    }
    (void)unlink(sock_path);
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        return -errno;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, slen + 1u);

    mode_t prev_umask = umask(0117);
    int brc = bind(lfd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    (void)umask(prev_umask);
    if (brc != 0) {
        int err = -errno;
        close(lfd);
        return err;
    }
    struct stat st;
    if (lstat(sock_path, &st) != 0 || !S_ISSOCK(st.st_mode) || ((st.st_mode & 0777) != 0660)) {
        close(lfd);
        (void)unlink(sock_path);
        return -EPERM;
    }
    if (chown_face_auth && geteuid() == 0u) {
        if (lchown(sock_path, (uid_t)0, (gid_t)SIDECAR_MISA_FACE_AUTH_GID) != 0) {
            int err = -errno;
            close(lfd);
            (void)unlink(sock_path);
            return err;
        }
    }
    if (listen(lfd, 32) != 0) {
        int err = -errno;
        close(lfd);
        (void)unlink(sock_path);
        return err;
    }
    return lfd;
}

static bool ocr_is_regular_readable(const char *path) {
    if (!path || path[0] != '/' || strstr(path, "..") != NULL) {
        return false;
    }
    struct stat st;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
           st.st_size > 0 && access(path, R_OK) == 0;
}

static const char *ocr_resolve_model_path(const char *primary,
                                          const char *vendor_p,
                                          const char *shared_p) {
    if (ocr_is_regular_readable(primary)) return primary;
    if (ocr_is_regular_readable(vendor_p)) return vendor_p;
    if (ocr_is_regular_readable(shared_p)) return shared_p;
    return NULL;
}

static bool ocr_worker_should_arm_paths(const char *bin_path,
                                        const char *api_lib_path,
                                        const char *model_path,
                                        const char *sock_dir) {
    if (!bin_path || !bin_path[0] || !api_lib_path || !api_lib_path[0] ||
        !model_path || !model_path[0] || !sock_dir || !sock_dir[0]) {
        return false;
    }
    struct stat bin_st;
    if (lstat(bin_path, &bin_st) != 0 || !S_ISREG(bin_st.st_mode) ||
        access(bin_path, X_OK) != 0) {
        return false;
    }
    if (!ocr_is_regular_readable(api_lib_path) || !ocr_is_regular_readable(model_path)) {
        return false;
    }
    struct stat dir_st;
    if (lstat(sock_dir, &dir_st) != 0 || !S_ISDIR(dir_st.st_mode)) {
        return false;
    }
    return true;
}

/* Bind & listen SOCK_SEQPACKET on ocr.v1 (0666; gated by SELinux + worker SO_PEERCRED UID allowlist) */
static int ocr_open_listen_socket_at(const char *sock_path) {
    if (!sock_path || sock_path[0] != '/' || strstr(sock_path, "..") != NULL) {
        return -EINVAL;
    }
    size_t slen = strlen(sock_path);
    struct sockaddr_un addr;
    if (slen == 0u || slen >= sizeof(addr.sun_path)) {
        return -ENAMETOOLONG;
    }
    (void)unlink(sock_path);
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        return -errno;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, slen + 1u);

    mode_t prev_umask = umask(0111);
    int brc = bind(lfd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    (void)umask(prev_umask);
    if (brc != 0) {
        int err = -errno;
        close(lfd);
        return err;
    }
    struct stat st;
    if (lstat(sock_path, &st) != 0 || !S_ISSOCK(st.st_mode) || ((st.st_mode & 0777) != 0666)) {
        close(lfd);
        (void)unlink(sock_path);
        return -EPERM;
    }
    if (listen(lfd, 16) != 0) {
        int err = -errno;
        close(lfd);
        (void)unlink(sock_path);
        return err;
    }
    return lfd;
}

static void ensure_dijun_socket_perms_in_dir(const char *sock_dir) {
    char norm[256];
    if (!normalize_dir_no_slash(sock_dir, norm, sizeof(norm))) return;
    struct stat dst;
    if (lstat(norm, &dst) != 0 || !S_ISDIR(dst.st_mode)) return;
    if ((dst.st_mode & 0777) != 0775) {
        (void)chmod(norm, 0775);
    }

    DIR *d = opendir(norm);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        /* Stage 5A R5 [P0-2]: Skip non-Sidecar broker-managed socket (type dijun_s4b_uwb_ese_sock)
         * BEFORE lstat() to prevent 10Hz Enforcing=1 AVC denials and unintended chmod mutations. */
        if (strcmp(de->d_name, "anco_s4b_uwb_ese.v1") == 0) continue;
        /* b000046-r2: Skip dijun_ota_daemon-managed socket (type dijun_ota_socket)
         * BEFORE lstat() to clear dijun_sidecar_init getattr AVC denials with zero CIL rules. */
        if (strcmp(de->d_name, "ota.v1") == 0) continue;
        size_t nlen = strlen(de->d_name);
        if ((nlen >= 3 && strcmp(de->d_name + nlen - 3, ".v1") == 0) ||
            (nlen >= 5 && strcmp(de->d_name + nlen - 5, ".sock") == 0)) {
            char spath[280];
            int sn = snprintf(spath, sizeof(spath), "%s/%s", norm, de->d_name);
            if (sn > 0 && (size_t)sn < sizeof(spath)) {
                struct stat st;
                if (lstat(spath, &st) == 0 && S_ISSOCK(st.st_mode)) {
                    if (is_restricted_sec_socket_name(de->d_name)) {
                        if ((st.st_mode & 07117) != 0) {
                            mode_t safe_mode = (st.st_mode & 0660) ? (st.st_mode & 0660) : 0660;
                            (void)chmod(spath, safe_mode);
                        }
                    } else if ((st.st_mode & 0777) != 0666) {
                        (void)chmod(spath, 0666);
                    }
                }
            }
        }
    }
    closedir(d);
}

static void ensure_dijun_socket_perms(void) {
    ensure_dir_mode("/dev/unix", 0755);
    ensure_dir_mode("/dev/unix/socket", 0755);
    ensure_dijun_socket_perms_in_dir(DIJUN_SC_SOCK_DIR);
}

#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
const char *dijun_sidecar_ld_config_for_test(void) {
    return k_ld_config_txt;
}

void dijun_test_ensure_socket_perms_in_dir(const char *sock_dir) {
    ensure_dijun_socket_perms_in_dir(sock_dir);
}

bool dijun_sidecar_is_restricted_sec_socket_for_test(const char *name) {
    return is_restricted_sec_socket_name(name);
}

bool dijun_sidecar_misa_probe_should_spawn_for_test(const char *bin_path,
                                                    const char *ta_path,
                                                    const char *sock_dir) {
    return misa_probe_should_spawn_paths(bin_path, ta_path, sock_dir);
}

void dijun_sidecar_misa_probe_spec_for_test(const char **out_bin,
                                            const char **out_ta,
                                            const char **out_sock_dir,
                                            const char **out_secon,
                                            uid_t *out_uid,
                                            gid_t *out_gid,
                                            uint64_t *out_caps) {
    if (out_bin) *out_bin = SIDECAR_MISA_PROBE_BIN;
    if (out_ta) *out_ta = SIDECAR_MISA_TA_PATH;
    if (out_sock_dir) *out_sock_dir = DIJUN_SC_SOCK_DIR;
    if (out_secon) *out_secon = SIDECAR_MISA_PROBE_SECON;
    if (out_uid) *out_uid = (uid_t)SIDECAR_MISA_PROBE_UID;
    if (out_gid) *out_gid = (gid_t)SIDECAR_MISA_PROBE_GID;
    if (out_caps) *out_caps = (uint64_t)SIDECAR_MISA_PROBE_CAPS;
}
#endif

static bool has_wwan_modem_node(void) {
    if (access("/dev/wwan_pwrctl", F_OK) == 0) return true;
    DIR *d = opendir("/dev");
    if (!d) return false;
    struct dirent *de;
    bool found = false;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "wwanD0", 6) == 0 || strncmp(de->d_name, "wwan", 4) == 0) {
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

/* Mirror newly hotplugged T800 /sys/class/{ccci,wwan}/wwan* char nodes into Sidecar private /dev tmpfs */
static void sync_dynamic_wwan_in_class(const char *cls_dir) {
    DIR *d = opendir(cls_dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "wwan", 4) != 0) continue;
        if (strchr(de->d_name, '/') != NULL || strstr(de->d_name, "..") != NULL) continue;

        char dev_node[280], sys_dev_path[320], buf[64];
        snprintf(dev_node, sizeof(dev_node), "/dev/%s", de->d_name);
        if (is_forbidden_dev_path(dev_node)) continue;

        snprintf(sys_dev_path, sizeof(sys_dev_path), "%s/%s/dev", cls_dir, de->d_name);
        int sfd = open(sys_dev_path, O_RDONLY | O_CLOEXEC);
        if (sfd < 0) continue;
        ssize_t n = read(sfd, buf, sizeof(buf) - 1);
        close(sfd);
        if (n <= 0) continue;
        buf[n] = '\0';

        uint32_t maj = 0, min = 0;
        if (dijun_parse_sys_dev_major_minor(buf, &maj, &min) != 0 || maj == 0 || maj == 226) {
            continue;
        }

        dev_t want = makedev(maj, min);
        struct stat st;
        gid_t g = (strstr(de->d_name, "AUD") || strstr(de->d_name, "Speech")) ? 1041u : 1001u;
        if (stat(dev_node, &st) == 0) {
            if (S_ISCHR(st.st_mode) && st.st_rdev == want) continue;
            (void)unlink(dev_node);
        }
        if (mknod(dev_node, S_IFCHR | 0660, want) == 0 || errno == EEXIST) {
            (void)chown(dev_node, 1000u, g);
            (void)chmod(dev_node, 0660);
            sc_log("sync_dynamic_wwan_nodes: created %s (%u:%u gid=%u)",
                   dev_node, maj, min, (unsigned)g);
        }
    }
    closedir(d);
}

static void prune_stale_wwan_nodes(void) {
    DIR *d = opendir("/dev");
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "wwanD0", 6) != 0) continue;
        if (strchr(de->d_name, '/') != NULL || strstr(de->d_name, "..") != NULL) continue;

        char dev_node[280], p_ccci[320], p_wwan[320];
        snprintf(dev_node, sizeof(dev_node), "/dev/%s", de->d_name);
        if (is_forbidden_dev_path(dev_node)) continue;

        struct stat st;
        if (lstat(dev_node, &st) != 0 || !S_ISCHR(st.st_mode)) continue;

        snprintf(p_ccci, sizeof(p_ccci), "/sys/class/ccci/%s/dev", de->d_name);
        snprintf(p_wwan, sizeof(p_wwan), "/sys/class/wwan/%s/dev", de->d_name);
        if (access(p_ccci, F_OK) != 0 && access(p_wwan, F_OK) != 0) {
            if (unlink(dev_node) == 0) {
                sc_log("prune_stale_wwan_nodes: unlinked stale %s", dev_node);
            }
        }
    }
    closedir(d);
}

static void sync_dynamic_wwan_nodes(void) {
    sync_dynamic_wwan_in_class("/sys/class/ccci");
    sync_dynamic_wwan_in_class("/sys/class/wwan");
    prune_stale_wwan_nodes();
}

/* Mirror asynchronously probed V4L2/Media/ISP char nodes (/dev/video*, /dev/v4l-subdev*,
 * /dev/media*, and /dev/xrisp-manager symlink) into Sidecar private /dev tmpfs after pivot_root. */
static void sync_dynamic_cam_in_sysfs(const char *sys_dir, bool check_xrisp_mgr) {
    DIR *d = opendir(sys_dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (strchr(de->d_name, '/') != NULL || strstr(de->d_name, "..") != NULL) continue;

        char dev_node[280];
        snprintf(dev_node, sizeof(dev_node), "/dev/%s", de->d_name);
        if (!dijun_is_cam_modem_bind_candidate(dev_node)) continue;

        char sys_dev_path[340], buf[64];
        snprintf(sys_dev_path, sizeof(sys_dev_path), "%s/%s/dev", sys_dir, de->d_name);
        int sfd = open(sys_dev_path, O_RDONLY | O_CLOEXEC);
        if (sfd < 0) continue;
        ssize_t n = read(sfd, buf, sizeof(buf) - 1);
        close(sfd);
        if (n <= 0) continue;
        buf[n] = '\0';

        uint32_t maj = 0, min = 0;
        if (dijun_parse_sys_dev_major_minor(buf, &maj, &min) != 0 || maj == 0 || maj == 226) {
            continue;
        }

        dev_t want = makedev(maj, min);
        struct stat st;
        bool created = false;
        if (stat(dev_node, &st) == 0) {
            if (!S_ISCHR(st.st_mode) || st.st_rdev != want) {
                (void)unlink(dev_node);
            } else {
                created = true;
            }
        }
        if (!created) {
            int mk_rc = mknod(dev_node, S_IFCHR | 0660, want);
            if (mk_rc == 0 || errno == EEXIST) {
                (void)chown(dev_node, 1000u, 1006u);
                (void)chmod(dev_node, 0660);
                if (mk_rc == 0) {
                    sc_log("sync_dynamic_cam_v4l_nodes: created %s (%u:%u)", dev_node, maj, min);
                }
            }
        }

        if (check_xrisp_mgr && strncmp(de->d_name, "video", 5) == 0) {
            struct stat lst;
            if (lstat("/dev/xrisp-manager", &lst) != 0) {
                char np[340], nbuf[64];
                snprintf(np, sizeof(np), "%s/%s/name", sys_dir, de->d_name);
                int nfd = open(np, O_RDONLY | O_CLOEXEC);
                if (nfd >= 0) {
                    ssize_t nr = read(nfd, nbuf, sizeof(nbuf) - 1);
                    close(nfd);
                    if (nr > 0) {
                        nbuf[nr] = '\0';
                        if (strstr(nbuf, "xrisp-manager") != NULL) {
                            (void)symlink(dev_node, "/dev/xrisp-manager");
                        }
                    }
                }
            }
        }
    }
    closedir(d);
}

static void sync_dynamic_cam_v4l_nodes(void) {
    sync_dynamic_cam_in_sysfs("/sys/class/video4linux", true);
    sync_dynamic_cam_in_sysfs("/sys/bus/media/devices", false);
}

/* Helper: read a single sysfs ".../dev" major:minor file and materialize char node under dev_root */
static bool sync_single_chrdev_from_sysfs(const char *sys_dev_path, const char *dev_node,
                                          uid_t uid, gid_t gid, mode_t mode, const char *tag) {
    if (!sys_dev_path || !dev_node || is_forbidden_dev_path(dev_node)) return false;
    int sfd = open(sys_dev_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) return false;
    char buf[64];
    ssize_t n = read(sfd, buf, sizeof(buf) - 1);
    close(sfd);
    if (n <= 0) return false;
    buf[n] = '\0';

    uint32_t maj = 0, min = 0;
    if (dijun_parse_sys_dev_major_minor(buf, &maj, &min) != 0 || maj == 0u || maj == 226u) {
        return false;
    }

    dev_t want = makedev(maj, min);
    struct stat st;
    if (lstat(dev_node, &st) == 0) {
        if (S_ISCHR(st.st_mode) && st.st_rdev == want) return true;
        (void)unlink(dev_node);
    }
    int mk_rc = mknod(dev_node, S_IFCHR | (mode & 0777), want);
    if (mk_rc == 0 || errno == EEXIST) {
        (void)chown(dev_node, uid, gid);
        (void)chmod(dev_node, mode & 0777);
        if (mk_rc == 0) {
            sc_log("%s: created %s (%u:%u)", tag ? tag : "sync_chrdev", dev_node, maj, min);
        }
        return true;
    }
    return false;
}

/* Hot-sync late-probing SensorHub char nodes (/dev/direct_channel & /dev/app_router_hal)
 * into Sidecar private /dev tmpfs after pivot_root (testable with custom sys_root/dev_root). */
static void sync_dynamic_shub_nodes_in(const char *sys_root, const char *dev_root) {
    char dc_dev[320], ar_dev[320], sp[384];
    snprintf(dc_dev, sizeof(dc_dev), "%s/direct_channel", dev_root);
    snprintf(ar_dev, sizeof(ar_dev), "%s/app_router_hal", dev_root);

    struct stat st;
    if (lstat(dc_dev, &st) != 0 || !S_ISCHR(st.st_mode)) {
        snprintf(sp, sizeof(sp), "%s/class/misc/direct_channel/dev", sys_root);
        (void)sync_single_chrdev_from_sysfs(sp, dc_dev, 1000u, 1000u, 0660, "sync_dynamic_shub_nodes");
    }
    if (lstat(ar_dev, &st) != 0 || !S_ISCHR(st.st_mode)) {
        static const char *const ar_classes[] = { "app_router_hal", "shub_app_router", "misc" };
        bool synced = false;
        for (size_t i = 0; i < sizeof(ar_classes) / sizeof(ar_classes[0]) && !synced; i++) {
            snprintf(sp, sizeof(sp), "%s/class/%s/app_router_hal/dev", sys_root, ar_classes[i]);
            synced = sync_single_chrdev_from_sysfs(sp, ar_dev, 1000u, 1000u, 0660,
                                                   "sync_dynamic_shub_nodes");
        }
        if (!synced) {
            char cls_root[320];
            snprintf(cls_root, sizeof(cls_root), "%s/class", sys_root);
            DIR *cd = opendir(cls_root);
            if (cd) {
                struct dirent *ce;
                while ((ce = readdir(cd)) != NULL && !synced) {
                    if (ce->d_name[0] == '.' || strchr(ce->d_name, '/') != NULL) continue;
                    snprintf(sp, sizeof(sp), "%s/%s/app_router_hal/dev", cls_root, ce->d_name);
                    synced = sync_single_chrdev_from_sysfs(sp, ar_dev, 1000u, 1000u, 0660,
                                                           "sync_dynamic_shub_nodes");
                }
                closedir(cd);
            }
        }
    }
}

static void sync_dynamic_shub_nodes(void) {
    sync_dynamic_shub_nodes_in("/sys", "/dev");
}

static bool is_safe_alsa_dev_name(const char *name) {
    if (!name || name[0] == '\0' || name[0] == '.') return false;
    if (strchr(name, '/') != NULL || strstr(name, "..") != NULL) return false;
    return (strncmp(name, "controlC", 8) == 0 ||
            strncmp(name, "pcmC", 4) == 0 ||
            strncmp(name, "comprC", 6) == 0 ||
            strncmp(name, "hwC", 3) == 0 ||
            strcmp(name, "timer") == 0);
}

/* Hot-sync late-probing ALSA /dev/snd nodes (major 116, unconditionally allowed in BPF) and
 * /dev/xring_audio_{cal,tool} into Sidecar private /dev tmpfs after pivot_root. */
static uint64_t sc_monotonic_ms(void);
static void sync_dynamic_audio_nodes_in(const char *sys_root, const char *dev_root) {
    char snd_dir[320], cal_dev[320], tool_dev[320], sp[384];
    snprintf(snd_dir, sizeof(snd_dir), "%s/snd", dev_root);
    snprintf(cal_dev, sizeof(cal_dev), "%s/xring_audio_cal", dev_root);
    snprintf(tool_dev, sizeof(tool_dev), "%s/xring_audio_tool", dev_root);

    struct stat st;
    if (lstat(cal_dev, &st) != 0 || !S_ISCHR(st.st_mode)) {
        snprintf(sp, sizeof(sp), "%s/class/misc/xring_audio_cal/dev", sys_root);
        (void)sync_single_chrdev_from_sysfs(sp, cal_dev, 1000u, 1041u, 0660, "sync_dynamic_audio_nodes");
    }
    if (lstat(tool_dev, &st) != 0 || !S_ISCHR(st.st_mode)) {
        snprintf(sp, sizeof(sp), "%s/class/misc/xring_audio_tool/dev", sys_root);
        (void)sync_single_chrdev_from_sysfs(sp, tool_dev, 1000u, 1041u, 0660, "sync_dynamic_audio_nodes");
    }

    char cls_sound[320];
    snprintf(cls_sound, sizeof(cls_sound), "%s/class/sound", sys_root);
    DIR *sd = opendir(cls_sound);
    if (!sd) return;
    (void)mkdir(snd_dir, 0755);
    struct dirent *de;
    while ((de = readdir(sd)) != NULL) {
        if (!is_safe_alsa_dev_name(de->d_name)) continue;
        char dnode[384];
        snprintf(dnode, sizeof(dnode), "%s/%s", snd_dir, de->d_name);
        snprintf(sp, sizeof(sp), "%s/%s/dev", cls_sound, de->d_name);
        (void)sync_single_chrdev_from_sysfs(sp, dnode, 1000u, 1041u, 0660, "sync_dynamic_audio_nodes");
    }
    closedir(sd);
}

static void sync_dynamic_audio_nodes(void) {
    static uint64_t s_last_full_scan_ms = 0;
    struct stat st;
    bool core_missing = (lstat("/dev/snd/pcmC0D2c", &st) != 0 ||
                         lstat("/dev/snd/pcmC0D1c", &st) != 0 ||
                         lstat("/dev/xring_audio_cal", &st) != 0 ||
                         lstat("/dev/xring_audio_tool", &st) != 0);
    uint64_t now_ms = sc_monotonic_ms();
    if (!core_missing && s_last_full_scan_ms != 0 &&
        now_ms >= s_last_full_scan_ms && (now_ms - s_last_full_scan_ms) < 1000ULL) {
        return;
    }
    s_last_full_scan_ms = now_ms;
    sync_dynamic_audio_nodes_in("/sys", "/dev");
}

static void maybe_promote_userauth_ro_bind(void) {
    if (g_userauth_ro_mounted || !g_chipset_stage_mounted) return;
    static uint64_t s_last_try_ms = 0;
    uint64_t now_ms = sc_monotonic_ms();
    if (s_last_try_ms != 0 && now_ms >= s_last_try_ms && (now_ms - s_last_try_ms) < 250ULL) {
        return;
    }
    s_last_try_ms = now_ms;
    struct stat uast;
    if (lstat("/mnt/.dijun_chipset_stage/el1/userauth", &uast) != 0 || !S_ISDIR(uast.st_mode)) {
        return;
    }
    if (mkdir_p("/data/chipset/el1/userauth", 0750) != 0) return;
    if (mount("/mnt/.dijun_chipset_stage/el1/userauth", "/data/chipset/el1/userauth",
              NULL, MS_BIND, NULL) != 0) {
        static int s_last_bind_err = 0;
        int b_err = errno;
        if (b_err != s_last_bind_err) {
            s_last_bind_err = b_err;
            sc_log("userauth: Day-0 promote bind failed errno=%d", b_err);
        }
        return;
    }
    if (mount(NULL, "/data/chipset/el1/userauth", NULL,
              MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
              NULL) != 0) {
        int re_err = errno;
        (void)umount2("/data/chipset/el1/userauth", MNT_DETACH);
        sc_log("userauth: FAIL-CLOSED detached promoted bind (RO remount errno=%d)", re_err);
        return;
    }
    g_userauth_ro_mounted = true;
    (void)umount2("/mnt/.dijun_chipset_stage", MNT_DETACH);
    (void)rmdir("/mnt/.dijun_chipset_stage");
    g_chipset_stage_mounted = false;
    sc_log("userauth: promoted Day-0 RO bind /data/chipset/el1/userauth and detached chipset stage");
}

struct loop_state;
static void on_prop_changed(const char *key, const char *val, void *user);

static uint64_t sc_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
static bool cam_prov_hook_handle_epoll_fd(struct loop_state *lst, int fd);
static void cam_prov_pipe_drain_all(struct loop_state *lst);
#endif

static bool drain_prop_socket_only_nonblock(struct dijun_prop_ctx *pctx, int lfd,
                                            struct loop_state *lst) {
    if (!pctx || lfd < 0 || (lfd != pctx->sock_std && lfd != pctx->sock_sys)) {
        return false;
    }
    bool handled = false;
    for (int accepted = 0; accepted < 32; accepted++) {
        int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) break;
        (void)dijun_prop_handle_client(pctx, cfd, on_prop_changed, lst);
        close(cfd);
        handled = true;
    }
    return handled;
}

static void drain_prop_listener_nonblock(struct dijun_prop_ctx *pctx, int lfd,
                                         struct loop_state *lst) {
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
    if (cam_prov_hook_handle_epoll_fd(lst, lfd)) {
        return;
    }
#endif
    (void)drain_prop_socket_only_nonblock(pctx, lfd, lst);
}

static int wait_brief_with_props(struct dijun_prop_ctx *pctx, pid_t pid,
                                 unsigned int max_ms, struct loop_state *lst) {
    if (pid <= 0) return -1;
    uint64_t start_ms = sc_monotonic_ms();
    uint64_t deadline_ms = start_ms + (uint64_t)max_ms;
    int exit_rc = -ETIMEDOUT;
    for (;;) {
        int status = 0;
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            exit_rc = WIFEXITED(status) ? WEXITSTATUS(status) : -EINTR;
            break;
        }
        if (r < 0) {
            exit_rc = -errno;
            break;
        }
        uint64_t now_ms = sc_monotonic_ms();
        if (now_ms >= deadline_ms) break;
        uint64_t rem_ms = deadline_ms - now_ms;
        int slice_ms = (int)((rem_ms > 20ULL) ? 20ULL : rem_ms);
        if (pctx) {
            struct pollfd pfds[2];
            nfds_t np = 0;
            if (pctx->sock_std >= 0) {
                pfds[np].fd = pctx->sock_std;
                pfds[np].events = POLLIN;
                pfds[np].revents = 0;
                np++;
            }
            if (pctx->sock_sys >= 0) {
                pfds[np].fd = pctx->sock_sys;
                pfds[np].events = POLLIN;
                pfds[np].revents = 0;
                np++;
            }
            if (np > 0) {
                if (poll(pfds, np, slice_ms) > 0) {
                    for (nfds_t k = 0; k < np; k++) {
                        if (pfds[k].revents & POLLIN) {
                            drain_prop_listener_nonblock(pctx, pfds[k].fd, lst);
                        }
                    }
                }
            } else {
                usleep((useconds_t)slice_ms * 1000u);
            }
        } else {
            usleep((useconds_t)slice_ms * 1000u);
        }
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
        cam_prov_pipe_drain_all(lst);
#endif
    }
    return exit_rc;
}

#define SIDECAR_SUSPEND_READY_FILE "/data/vendor/dijun_suspend_stub.ready"
#define SIDECAR_CAM_SOCK_PATH      "/dev/unix/socket/dijun/cam.v1"
#define SIDECAR_CAM_LOCK_PATH      "/dev/unix/socket/dijun/cam.v1.lock"
#define SIDECAR_VPU_SOCK_PATH      "/dev/unix/socket/dijun/vpu.v1"
#define SIDECAR_VPU_LOCK_PATH      "/dev/unix/socket/dijun/vpu.v1.lock"
#define SIDECAR_CAM_MAX_RESTARTS   5
#define SIDECAR_CAM_STABLE_MS      60000ULL
#define SIDECAR_VPU_MAX_RESTARTS   8
#define SIDECAR_VPU_STABLE_MS      60000ULL
#define SIDECAR_GNSS_MAX_RESTARTS   5
#define SIDECAR_SUSP_MAX_RESTARTS   5
#define SIDECAR_SENSOR_MAX_RESTARTS 12
#define SIDECAR_SENSOR_STABLE_MS    60000ULL
#define SIDECAR_SENSOR_FAST_FAIL_MS 500ULL
#define SIDECAR_SENSOR_SIGILL_WARN_STREAK 3
#define SIDECAR_SENSOR_STATUS_PATH  "/data/vendor/dijun/sensor_bridge_supervisor.status"
#define SIDECAR_NETDAGENT_MAX_RESTARTS 5
#define SIDECAR_MPAY_MAX_RESTARTS   5
#define SIDECAR_SPAT_MAX_RESTARTS   5
#define SIDECAR_HT_MAX_RESTARTS     5
#define SIDECAR_SEA_MAX_RESTARTS    8

struct loop_state {
    const struct dijun_init_opts *opts;
    struct dijun_prop_ctx *pctx;
    int ep_fd;
    bool bridge_started;
    bool workloads_started;
    bool workloads_done;
    bool w3_started;
    bool mdl_started;
    uint64_t sm_ready_prop_seq;
    bool npu_probe_pending;
    uint64_t npu_probe_deadline_ms;
    bool thin_modem_pending;
    bool nvram_exited;
    int nvram_exit_rc;
    pid_t nvram_pid;
    uint64_t nvram_deadline_ms;
    uint64_t audio_spawn_ms;
    uint64_t sock_perm_burst_until_ms;
    uint64_t last_periodic_dev_sync_ms;
    uint64_t last_periodic_sock_perm_ms;
    bool suspend_stub_started;
    pid_t suspend_stub_pid;
    int suspend_stub_restarts;
    uint64_t suspend_stub_last_exit_ms;
    pid_t rild_pid;
    int rild_restarts;
    uint64_t rild_last_exit_ms;
    pid_t netdagent_pid;
    int netdagent_restarts;
    uint64_t netdagent_last_exit_ms;
    pid_t cam_pid;
    int cam_restarts;
    uint64_t cam_start_ms;
    uint64_t cam_last_exit_ms;
    /* CAM-S1 (R10-P1-6): Modular Layer-4 isolated binderfs camera provider hook */
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
    int cam_prov_ep_fd;
    struct cam_prov_ctrl cam_prov_ctrl;
    struct cam_prov_sock_server cam_prov_srv;
    bool cam_prov_armed;
    bool cam_prov_pipes_inited;
    uint32_t cam_prov_wait_depth;
    int cam_prov_active_ep_fd;
    uint32_t cam_prov_pre_peer_mask;
    uint64_t cam_prov_wait_prop_pumps;
    uint64_t cam_prov_wait_acq_pumps;
    struct {
        int rd_fd;
        pid_t owner_pid;
        char slot_tag[40];
        char line_buf[384];
        size_t line_len;
        uint64_t rate_window_ms;
        uint32_t rate_window_lines;
        uint32_t suppressed_lines;
    } cam_prov_log_pipes[CAM_SLOT_COUNT];
#endif
    pid_t vpu_pid;
    int vpu_restarts;
    uint64_t vpu_start_ms;
    uint64_t vpu_last_exit_ms;
    bool sensor_calib_launched;
    pid_t sensor_calib_pid;
    bool sensor_bridge_started;
    bool sensor_bridge_pending_restart;
    pid_t sensor_bridge_pid;
    int sensor_bridge_restarts;
    int sensor_bridge_total_restarts;
    uint64_t sensor_bridge_start_ms;
    uint64_t sensor_bridge_last_exit_ms;
    int sensor_bridge_last_exit_code;
    int sensor_bridge_last_term_sig;
    uint64_t sensor_bridge_last_uptime_ms;
    int sensor_bridge_sigill_streak;
    pid_t gnss_pid;
    int gnss_restarts;
    uint64_t gnss_last_exit_ms;
    pid_t mpay_adapter_pid;
    int mpay_adapter_restarts;
    uint64_t mpay_adapter_last_exit_ms;
    bool mpay_adapter_last_exit_abnormal;
    bool mpay_boot_id_post_fs_verified;
    struct dijun_sock_ident mpay_ctl_sock;
    struct dijun_sock_ident mpay_dead_sock;
    /* W6 P0-02: Post-pivot_root Bionic PIE supervisor slots for spatializer_worker + ht_daemon */
    bool spatializer_desired;
    bool spatializer_asset_warned;
    pid_t spat_worker_pid;
    int spat_worker_restarts;
    uint64_t spat_worker_last_exit_ms;
    pid_t ht_daemon_pid;
    int ht_daemon_restarts;
    uint64_t ht_daemon_last_exit_ms;
    /* Wave H4 B-11: Isolated seaaudio.v1 worker supervisor (reuses dijun_sidecar_bridge domain) */
    bool seaaudio_desired;
    bool seaaudio_asset_warned;
    pid_t sea_worker_pid;
    int sea_worker_restarts;
    uint64_t sea_worker_last_exit_ms;
    uint64_t sea_worker_backoff_ms;
    /* R8-r10 Stage 1B (P1-2): Layer-4 zero-resident socket activation for face_misa.v1 */
    bool misa_track_a_armed;
    bool misa_ep_registered;
    int misa_listen_fd;
    pid_t misa_worker_pid;
    uint32_t misa_consec_crashes;
    uint64_t misa_last_exit_ms;
    uint64_t misa_backoff_until_ms;
    const char *misa_bin_override;
    const char *misa_ta_override;
    const char *misa_conf_override;
    const char *misa_sdir_override;
    /* Wave B-13 Plan 1: Layer-4 zero-resident socket activation for ocr.v1 */
    bool ocr_armed;
    bool ocr_ep_registered;
    int ocr_listen_fd;
    pid_t ocr_worker_pid;
    uint32_t ocr_consec_crashes;
    uint64_t ocr_last_exit_ms;
    uint64_t ocr_backoff_until_ms;
    const char *ocr_bin_override;
    const char *ocr_lib_override;
    const char *ocr_model_override;
    const char *ocr_cache_override;
    const char *ocr_idle_ms_override;
    const char *ocr_sdir_override;
};

static void misa_arm_listen_epoll(struct loop_state *lst) {
    if (!lst || lst->ep_fd < 0 || lst->misa_listen_fd < 0 || lst->misa_ep_registered) return;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = lst->misa_listen_fd;
    if (epoll_ctl(lst->ep_fd, EPOLL_CTL_ADD, lst->misa_listen_fd, &ev) == 0 || errno == EEXIST) {
        lst->misa_ep_registered = true;
    }
}

static void misa_disarm_listen_epoll(struct loop_state *lst) {
    if (!lst || lst->ep_fd < 0 || lst->misa_listen_fd < 0 || !lst->misa_ep_registered) return;
    (void)epoll_ctl(lst->ep_fd, EPOLL_CTL_DEL, lst->misa_listen_fd, NULL);
    lst->misa_ep_registered = false;
}

static void misa_drain_reject_pending_peers(int listen_fd) {
    if (listen_fd < 0) return;
    for (int i = 0; i < 16; i++) {
        struct pollfd pfd;
        pfd.fd = listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, 0) <= 0 || (pfd.revents & POLLIN) == 0) break;
        int cfd = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) break;
        close(cfd);
    }
}

static uint64_t misa_saturating_backoff_ms(uint32_t crashes) {
    if (crashes == 0u) return 0ULL;
    uint64_t d = SIDECAR_MISA_BACKOFF_BASE_MS * (uint64_t)crashes;
    if (d / SIDECAR_MISA_BACKOFF_BASE_MS != (uint64_t)crashes || d > SIDECAR_MISA_BACKOFF_MAX_MS) {
        return SIDECAR_MISA_BACKOFF_MAX_MS;
    }
    return d;
}

static void misa_activate_worker_on_demand(struct loop_state *lst) {
    if (!lst || !lst->misa_track_a_armed || lst->misa_listen_fd < 0 || lst->misa_worker_pid > 0) {
        return;
    }
    uint64_t now_ms = sc_monotonic_ms();
    if (now_ms < lst->misa_backoff_until_ms) {
        misa_disarm_listen_epoll(lst);
        return;
    }
    const char *bin_p  = lst->misa_bin_override  ? lst->misa_bin_override  : SIDECAR_MISA_PROBE_BIN;
    const char *ta_p   = lst->misa_ta_override   ? lst->misa_ta_override   : SIDECAR_MISA_TA_PATH;
    const char *conf_p = lst->misa_conf_override ? lst->misa_conf_override : SIDECAR_MISA_CONF_PATH;
    const char *sdir_p = lst->misa_sdir_override ? lst->misa_sdir_override : DIJUN_SC_SOCK_DIR;

    if (!misa_probe_should_spawn_paths(bin_p, ta_p, sdir_p) ||
        !misa_track_a_conf_enabled_path(conf_p)) {
        sc_log("layer4: Track A preflight failed (TA/config absent); rejecting peer Fail-Closed");
        misa_drain_reject_pending_peers(lst->misa_listen_fd);
        return;
    }

    /* Disarm listening fd while worker owns accept() to guarantee zero epoll busy-loop */
    misa_disarm_listen_epoll(lst);

    char *const misa_argv[] = {
        (char *)bin_p,
        "--serve",
        "--adopt-fd",
        "--idle-exit",
        "--config",
        (char *)conf_p,
        NULL,
    };
    struct daemon_spec msp = {
        .name = "dijun_misa_probe",
        .secon = SIDECAR_MISA_PROBE_SECON,
        .uid = (uid_t)SIDECAR_MISA_PROBE_UID,
        .gid = (gid_t)SIDECAR_MISA_PROBE_GID,
        .caps_mask = (uint64_t)SIDECAR_MISA_PROBE_CAPS,
        .pass_sock_fd = lst->misa_listen_fd,
        .pass_sock_env = SIDECAR_MISA_LISTEN_FD_ENV,
        .argv = misa_argv,
    };
    pid_t mp_pid = spawn_sidecar_daemon(&msp);
    if (mp_pid > 1) {
        lst->misa_worker_pid = mp_pid;
        publish_sidecar_pidfile("misa_probe.pid", mp_pid);
        sc_log("layer4: activated dijun_misa_probe pid=%d secon=%s fd=%d",
               (int)mp_pid, SIDECAR_MISA_PROBE_SECON, lst->misa_listen_fd);
    } else {
        if (lst->misa_consec_crashes < 1000u) lst->misa_consec_crashes++;
        lst->misa_backoff_until_ms = now_ms + misa_saturating_backoff_ms(lst->misa_consec_crashes);
        misa_drain_reject_pending_peers(lst->misa_listen_fd);
        sc_log("layer4: warn dijun_misa_probe on-demand spawn failed rc=%d (continuing)",
               (int)mp_pid);
    }
}

static void maybe_manage_misa_activation(struct loop_state *lst) {
    if (!lst || !lst->misa_track_a_armed || lst->misa_listen_fd < 0) return;
    if (lst->misa_worker_pid <= 0 && !lst->misa_ep_registered) {
        if (sc_monotonic_ms() >= lst->misa_backoff_until_ms) {
            misa_arm_listen_epoll(lst);
        }
    }
}

static void ocr_arm_listen_epoll(struct loop_state *lst) {
    if (!lst || lst->ep_fd < 0 || lst->ocr_listen_fd < 0 || lst->ocr_ep_registered) return;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = lst->ocr_listen_fd;
    if (epoll_ctl(lst->ep_fd, EPOLL_CTL_ADD, lst->ocr_listen_fd, &ev) == 0 || errno == EEXIST) {
        lst->ocr_ep_registered = true;
    }
}

static void ocr_disarm_listen_epoll(struct loop_state *lst) {
    if (!lst || lst->ep_fd < 0 || lst->ocr_listen_fd < 0 || !lst->ocr_ep_registered) return;
    (void)epoll_ctl(lst->ep_fd, EPOLL_CTL_DEL, lst->ocr_listen_fd, NULL);
    lst->ocr_ep_registered = false;
}

static void ocr_activate_worker_on_demand(struct loop_state *lst) {
    if (!lst || !lst->ocr_armed || lst->ocr_listen_fd < 0 || lst->ocr_worker_pid > 0) {
        return;
    }
    uint64_t now_ms = sc_monotonic_ms();
    if (now_ms < lst->ocr_backoff_until_ms) {
        ocr_disarm_listen_epoll(lst);
        return;
    }
    const char *bin_p   = lst->ocr_bin_override ? lst->ocr_bin_override : SIDECAR_OCR_WORKER_BIN;
    const char *lib_p   = lst->ocr_lib_override ? lst->ocr_lib_override : SIDECAR_OCR_API_LIB_PATH;
    const char *model_p = lst->ocr_model_override
                              ? lst->ocr_model_override
                              : ocr_resolve_model_path(SIDECAR_OCR_MODEL_PRIMARY,
                                                       SIDECAR_OCR_MODEL_VENDOR,
                                                       SIDECAR_OCR_MODEL_SHARED);
    const char *cache_p = lst->ocr_cache_override ? lst->ocr_cache_override : SIDECAR_OCR_CACHE_DIR;
    const char *idle_p  = lst->ocr_idle_ms_override ? lst->ocr_idle_ms_override : SIDECAR_OCR_IDLE_MS_STR;
    const char *sdir_p  = lst->ocr_sdir_override ? lst->ocr_sdir_override : DIJUN_SC_SOCK_DIR;

    if (!model_p || !ocr_worker_should_arm_paths(bin_p, lib_p, model_p, sdir_p)) {
        sc_log("layer4: OCR preflight failed (worker/libocr_api/ocr_aio absent); rejecting peer Fail-Closed");
        misa_drain_reject_pending_peers(lst->ocr_listen_fd);
        return;
    }

    ocr_disarm_listen_epoll(lst);

    char *const ocr_argv[] = {
        (char *)bin_p,
        "--serve",
        "--adopt-fd",
        "--idle-exit",
        "--idle-ms",
        (char *)idle_p,
        "--lib",
        (char *)lib_p,
        "--model",
        (char *)model_p,
        "--cache-dir",
        (char *)cache_p,
        NULL,
    };
    struct daemon_spec osp = {
        .name = "dijun_ocr_bionic_worker",
        .secon = SIDECAR_OCR_WORKER_SECON,
        .uid = (uid_t)SIDECAR_OCR_WORKER_UID,
        .gid = (gid_t)SIDECAR_OCR_WORKER_GID,
        .caps_mask = (uint64_t)SIDECAR_OCR_WORKER_CAPS,
        .pass_sock_fd = lst->ocr_listen_fd,
        .pass_sock_env = SIDECAR_OCR_LISTEN_FD_ENV,
        .argv = ocr_argv,
    };
    pid_t op_pid = spawn_sidecar_daemon(&osp);
    if (op_pid > 1) {
        lst->ocr_worker_pid = op_pid;
        publish_sidecar_pidfile("ocr_worker.pid", op_pid);
        sc_log("layer4: activated dijun_ocr_bionic_worker pid=%d secon=%s fd=%d model=%s",
               (int)op_pid, SIDECAR_OCR_WORKER_SECON, lst->ocr_listen_fd, model_p);
    } else {
        if (lst->ocr_consec_crashes < 1000u) lst->ocr_consec_crashes++;
        lst->ocr_backoff_until_ms = now_ms + misa_saturating_backoff_ms(lst->ocr_consec_crashes);
        misa_drain_reject_pending_peers(lst->ocr_listen_fd);
        sc_log("layer4: warn dijun_ocr_bionic_worker on-demand spawn failed rc=%d (continuing)",
               (int)op_pid);
    }
}

static void maybe_manage_ocr_activation(struct loop_state *lst) {
    if (!lst || !lst->ocr_armed || lst->ocr_listen_fd < 0) return;
    if (lst->ocr_worker_pid <= 0 && !lst->ocr_ep_registered) {
        if (sc_monotonic_ms() >= lst->ocr_backoff_until_ms) {
            ocr_arm_listen_epoll(lst);
        }
    }
}

static void format_wait_status(int wstatus, char *buf, size_t cap) {
    if (!buf || cap == 0) return;
    if (WIFEXITED(wstatus)) {
        snprintf(buf, cap, "WIFEXITED=1 WIFSIGNALED=0 exit_code=%d raw=0x%x",
                 WEXITSTATUS(wstatus), wstatus);
    } else if (WIFSIGNALED(wstatus)) {
        snprintf(buf, cap, "WIFEXITED=0 WIFSIGNALED=1 term_sig=%d raw=0x%x",
                 WTERMSIG(wstatus), wstatus);
    } else {
        snprintf(buf, cap, "WIFEXITED=0 WIFSIGNALED=0 raw=0x%x", wstatus);
    }
}

static int wait_file_ready_with_props(struct dijun_prop_ctx *pctx, const char *ready_path,
                                      pid_t watch_pid, unsigned int max_ms,
                                      struct loop_state *lst, unsigned int *out_elapsed_ms) {
    uint64_t start_ms = sc_monotonic_ms();
    uint64_t deadline_ms = start_ms + (uint64_t)max_ms;
    int rc = -ETIMEDOUT;
    for (;;) {
        if (ready_path && access(ready_path, F_OK) == 0) {
            rc = 0;
            break;
        }
        if (watch_pid > 0) {
            int st = 0;
            pid_t r = waitpid(watch_pid, &st, WNOHANG);
            if (r == watch_pid) {
                char sbuf[96];
                format_wait_status(st, sbuf, sizeof(sbuf));
                sc_log("W3.3: dijun_suspend_stub pid=%d exited before ready (%s)",
                       (int)watch_pid, sbuf);
                if (lst && lst->suspend_stub_pid == watch_pid) {
                    lst->suspend_stub_pid = -1;
                    lst->suspend_stub_last_exit_ms = sc_monotonic_ms();
                }
                rc = -ECHILD;
                break;
            }
        }
        uint64_t now_ms = sc_monotonic_ms();
        if (now_ms >= deadline_ms) break;
        uint64_t rem_ms = deadline_ms - now_ms;
        int slice_ms = (int)((rem_ms > 20ULL) ? 20ULL : rem_ms);
        if (pctx) {
            struct pollfd pfds[2];
            nfds_t np = 0;
            if (pctx->sock_std >= 0) {
                pfds[np].fd = pctx->sock_std;
                pfds[np].events = POLLIN;
                pfds[np].revents = 0;
                np++;
            }
            if (pctx->sock_sys >= 0) {
                pfds[np].fd = pctx->sock_sys;
                pfds[np].events = POLLIN;
                pfds[np].revents = 0;
                np++;
            }
            if (np > 0) {
                if (poll(pfds, np, slice_ms) > 0) {
                    for (nfds_t k = 0; k < np; k++) {
                        if (pfds[k].revents & POLLIN) {
                            drain_prop_listener_nonblock(pctx, pfds[k].fd, lst);
                        }
                    }
                }
            } else {
                usleep((useconds_t)slice_ms * 1000u);
            }
        } else {
            usleep((useconds_t)slice_ms * 1000u);
        }
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
        cam_prov_pipe_drain_all(lst);
#endif
    }
    if (out_elapsed_ms) {
        uint64_t end_ms = sc_monotonic_ms();
        *out_elapsed_ms = (end_ms >= start_ms) ? (unsigned int)(end_ms - start_ms) : 0u;
    }
    return rc;
}

#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
int dijun_sidecar_wait_brief_with_props_for_test(struct dijun_prop_ctx *pctx, pid_t pid,
                                                 unsigned int max_ms) {
    return wait_brief_with_props(pctx, pid, max_ms, NULL);
}

int dijun_sidecar_wait_file_ready_with_props_for_test(struct dijun_prop_ctx *pctx,
                                                      const char *ready_path,
                                                      pid_t watch_pid,
                                                      unsigned int max_ms,
                                                      unsigned int *out_elapsed_ms) {
    return wait_file_ready_with_props(pctx, ready_path, watch_pid, max_ms, NULL, out_elapsed_ms);
}
#endif

static void launch_suspend_stub_and_wait(struct dijun_prop_ctx *pctx, struct loop_state *lst) {
    if (!lst || lst->suspend_stub_pid > 0) return;
    if (access("/vendor/bin/dijun_suspend_stub", X_OK) != 0) {
        sc_log("W3.3: /vendor/bin/dijun_suspend_stub absent; skipping suspend stub");
        return;
    }
    (void)unlink(SIDECAR_SUSPEND_READY_FILE);
    char *const susp_argv[] = {
        "/vendor/bin/dijun_suspend_stub",
        "--ready-file", SIDECAR_SUSPEND_READY_FILE,
        NULL
    };
    struct daemon_spec ssp = {
        .name = "dijun_suspend_stub",
        .secon = "u:r:dijun_sidecar_bridge:s0",
        .uid = 0, .gid = 1000,
        .caps_mask = 0,
        .pass_sock_fd = -1,
        .argv = susp_argv,
    };
    pid_t pid = spawn_sidecar_daemon(&ssp);
    lst->suspend_stub_started = true;
    if (pid <= 0) {
        sc_log("W3.3: failed to spawn dijun_suspend_stub rc=%d", (int)pid);
        return;
    }
    lst->suspend_stub_pid = pid;
    unsigned int waited_ms = 0;
    int wrc = wait_file_ready_with_props(pctx, SIDECAR_SUSPEND_READY_FILE, pid, 2000u, lst, &waited_ms);
    sc_log("W3.3: dijun_suspend_stub pid=%d ready=%d rc=%d waited_ms=%u",
           (int)pid, (wrc == 0) ? 1 : 0, wrc, waited_ms);
}

static void maybe_restart_suspend_stub(struct loop_state *lst) {
    if (!lst || !lst->workloads_started || !lst->suspend_stub_started) return;
    if (lst->suspend_stub_pid > 0 || lst->suspend_stub_restarts >= SIDECAR_SUSP_MAX_RESTARTS) return;
    if (access("/vendor/bin/dijun_suspend_stub", X_OK) != 0) return;
    uint64_t now = sc_monotonic_ms();
    if (lst->suspend_stub_last_exit_ms != 0 && now >= lst->suspend_stub_last_exit_ms &&
        (now - lst->suspend_stub_last_exit_ms) < 2000ULL) {
        return;
    }
    (void)unlink(SIDECAR_SUSPEND_READY_FILE);
    char *const susp_argv[] = {
        "/vendor/bin/dijun_suspend_stub",
        "--ready-file", SIDECAR_SUSPEND_READY_FILE,
        NULL
    };
    struct daemon_spec ssp = {
        .name = "dijun_suspend_stub",
        .secon = "u:r:dijun_sidecar_bridge:s0",
        .uid = 0, .gid = 1000,
        .caps_mask = 0,
        .pass_sock_fd = -1,
        .argv = susp_argv,
    };
    pid_t pid = spawn_sidecar_daemon(&ssp);
    if (pid > 0) {
        lst->suspend_stub_pid = pid;
        lst->suspend_stub_restarts++;
        sc_log("W3.3: restarted dijun_suspend_stub pid=%d attempt=%d/%d",
               (int)pid, lst->suspend_stub_restarts, SIDECAR_SUSP_MAX_RESTARTS);
    }
}

#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
#define CAM_PROV_PIPE_RATE_WINDOW_MS 1000ULL
#define CAM_PROV_PIPE_MAX_LINES_WIN  24u
#define CAM_PROV_PIPE_MAX_DRAIN_BURST 262144u

static struct loop_state *g_active_cam_prov_lst = NULL;
static const char *g_cam_prov_cgroup_procs_path = SIDECAR_CAM_PIDS_PROCS_PATH;
#ifdef DIJUN_CAM_PROV_HOOK_TEST
static void (*g_cam_prov_pipe_test_cb)(const char *slot_tag, const char *line, void *ctx) = NULL;
static void *g_cam_prov_pipe_test_ctx = NULL;
static const char *g_cam_prov_test_sdsr_src = NULL;
static const char *g_cam_prov_test_sdsr_dst = NULL;
static const char *g_cam_prov_test_etc_tz = NULL;
#endif

static void cam_prov_pipes_init(struct loop_state *lst) {
    if (!lst) return;
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        lst->cam_prov_log_pipes[i].rd_fd = -1;
        lst->cam_prov_log_pipes[i].owner_pid = -1;
        lst->cam_prov_log_pipes[i].slot_tag[0] = '\0';
        lst->cam_prov_log_pipes[i].line_len = 0u;
        lst->cam_prov_log_pipes[i].rate_window_ms = 0ULL;
        lst->cam_prov_log_pipes[i].rate_window_lines = 0u;
        lst->cam_prov_log_pipes[i].suppressed_lines = 0u;
    }
    lst->cam_prov_pipes_inited = true;
}

static void cam_prov_pipe_emit_line(struct loop_state *lst, int idx, const char *line) {
    if (!lst || !lst->cam_prov_pipes_inited || idx < 0 || idx >= CAM_SLOT_COUNT || !line || !line[0]) {
        return;
    }
    uint64_t now = sc_monotonic_ms();
    if (lst->cam_prov_log_pipes[idx].rate_window_ms == 0ULL ||
        now < lst->cam_prov_log_pipes[idx].rate_window_ms ||
        (now - lst->cam_prov_log_pipes[idx].rate_window_ms) >= CAM_PROV_PIPE_RATE_WINDOW_MS) {
        if (lst->cam_prov_log_pipes[idx].suppressed_lines > 0u) {
            char sup[96];
            snprintf(sup, sizeof(sup), "(rate-limited %u stdio lines)",
                     lst->cam_prov_log_pipes[idx].suppressed_lines);
            sc_log("cam_s1[%s]: %s", lst->cam_prov_log_pipes[idx].slot_tag, sup);
#ifdef DIJUN_CAM_PROV_HOOK_TEST
            if (g_cam_prov_pipe_test_cb) {
                g_cam_prov_pipe_test_cb(lst->cam_prov_log_pipes[idx].slot_tag, sup, g_cam_prov_pipe_test_ctx);
            }
#endif
            lst->cam_prov_log_pipes[idx].suppressed_lines = 0u;
        }
        lst->cam_prov_log_pipes[idx].rate_window_ms = now;
        lst->cam_prov_log_pipes[idx].rate_window_lines = 0u;
    }
    if (lst->cam_prov_log_pipes[idx].rate_window_lines >= CAM_PROV_PIPE_MAX_LINES_WIN) {
        if (lst->cam_prov_log_pipes[idx].suppressed_lines < UINT32_MAX) {
            lst->cam_prov_log_pipes[idx].suppressed_lines++;
        }
        return;
    }
    lst->cam_prov_log_pipes[idx].rate_window_lines++;
    sc_log("cam_s1[%s]: %s", lst->cam_prov_log_pipes[idx].slot_tag, line);
#ifdef DIJUN_CAM_PROV_HOOK_TEST
    if (g_cam_prov_pipe_test_cb) {
        g_cam_prov_pipe_test_cb(lst->cam_prov_log_pipes[idx].slot_tag, line, g_cam_prov_pipe_test_ctx);
    }
#endif
}

static void cam_prov_pipe_flush_summary_and_close(struct loop_state *lst, int idx) {
    if (!lst || !lst->cam_prov_pipes_inited || idx < 0 || idx >= CAM_SLOT_COUNT) return;
    if (lst->cam_prov_log_pipes[idx].line_len > 0u) {
        lst->cam_prov_log_pipes[idx].line_buf[lst->cam_prov_log_pipes[idx].line_len] = '\0';
        cam_prov_pipe_emit_line(lst, idx, lst->cam_prov_log_pipes[idx].line_buf);
        lst->cam_prov_log_pipes[idx].line_len = 0u;
    }
    if (lst->cam_prov_log_pipes[idx].suppressed_lines > 0u) {
        char sup[96];
        snprintf(sup, sizeof(sup), "(rate-limited %u stdio lines)",
                 lst->cam_prov_log_pipes[idx].suppressed_lines);
        sc_log("cam_s1[%s]: %s", lst->cam_prov_log_pipes[idx].slot_tag, sup);
#ifdef DIJUN_CAM_PROV_HOOK_TEST
        if (g_cam_prov_pipe_test_cb) {
            g_cam_prov_pipe_test_cb(lst->cam_prov_log_pipes[idx].slot_tag, sup, g_cam_prov_pipe_test_ctx);
        }
#endif
        lst->cam_prov_log_pipes[idx].suppressed_lines = 0u;
    }
    int fd = lst->cam_prov_log_pipes[idx].rd_fd;
    if (fd >= 0) {
        if (lst->cam_prov_ep_fd >= 0) {
            (void)epoll_ctl(lst->cam_prov_ep_fd, EPOLL_CTL_DEL, fd, NULL);
        }
        close(fd);
        lst->cam_prov_log_pipes[idx].rd_fd = -1;
    }
    lst->cam_prov_log_pipes[idx].owner_pid = -1;
}

static void cam_prov_pipe_drain_slot(struct loop_state *lst, int idx) {
    if (!lst || !lst->cam_prov_pipes_inited || idx < 0 || idx >= CAM_SLOT_COUNT) return;
    int fd = lst->cam_prov_log_pipes[idx].rd_fd;
    if (fd < 0) return;

    /* Always drain pipe until EAGAIN/EOF (rate-limiting only suppresses sc_log emission)
     * so a chatty provider can NEVER fill the 64 KiB kernel pipe buffer and block on write(). */
    size_t total_read = 0u;
    char rbuf[1024];
    while (total_read < CAM_PROV_PIPE_MAX_DRAIN_BURST) {
        ssize_t n = read(fd, rbuf, sizeof(rbuf));
        if (n > 0) {
            total_read += (size_t)n;
            for (ssize_t k = 0; k < n; k++) {
                char c = rbuf[k];
                if (c == '\r') continue;
                if (c == '\n') {
                    lst->cam_prov_log_pipes[idx].line_buf[lst->cam_prov_log_pipes[idx].line_len] = '\0';
                    if (lst->cam_prov_log_pipes[idx].line_len > 0u) {
                        cam_prov_pipe_emit_line(lst, idx, lst->cam_prov_log_pipes[idx].line_buf);
                    }
                    lst->cam_prov_log_pipes[idx].line_len = 0u;
                } else {
                    unsigned char uc = (unsigned char)c;
                    char safe_c = (uc >= 0x20u && uc < 0x7fu) ? c : '?';
                    if (lst->cam_prov_log_pipes[idx].line_len + 1u < sizeof(lst->cam_prov_log_pipes[idx].line_buf)) {
                        lst->cam_prov_log_pipes[idx].line_buf[lst->cam_prov_log_pipes[idx].line_len++] = safe_c;
                    } else {
                        lst->cam_prov_log_pipes[idx].line_buf[lst->cam_prov_log_pipes[idx].line_len] = '\0';
                        cam_prov_pipe_emit_line(lst, idx, lst->cam_prov_log_pipes[idx].line_buf);
                        lst->cam_prov_log_pipes[idx].line_len = 0u;
                        lst->cam_prov_log_pipes[idx].line_buf[lst->cam_prov_log_pipes[idx].line_len++] = safe_c;
                    }
                }
            }
            continue;
        }
        if (n == 0) {
            cam_prov_pipe_flush_summary_and_close(lst, idx);
            return;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return;
        cam_prov_pipe_flush_summary_and_close(lst, idx);
        return;
    }
}

static void cam_prov_pipe_drain_all(struct loop_state *lst) {
    if (!lst || !lst->cam_prov_pipes_inited) return;
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        if (lst->cam_prov_log_pipes[i].rd_fd >= 0) {
            cam_prov_pipe_drain_slot(lst, i);
        }
    }
}

static void cam_prov_pipe_close_all(struct loop_state *lst) {
    if (!lst || !lst->cam_prov_pipes_inited) return;
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        if (lst->cam_prov_log_pipes[i].rd_fd >= 0) {
            cam_prov_pipe_drain_slot(lst, i);
            cam_prov_pipe_flush_summary_and_close(lst, i);
        }
    }
}

static bool cam_prov_pipe_handle_epoll_fd(struct loop_state *lst, int fd) {
    if (!lst || !lst->cam_prov_pipes_inited || fd < 0) return false;
    for (int i = 0; i < CAM_SLOT_COUNT; i++) {
        if (lst->cam_prov_log_pipes[i].rd_fd == fd) {
            cam_prov_pipe_drain_slot(lst, i);
            return true;
        }
    }
    return false;
}

static pid_t cam_prov_sidecar_spawn_adapter(const struct cam_prov_spawn_req *req, void *ctx) {
    (void)ctx;
    if (!req || !req->bin_path || !req->bin_path[0]) return -EINVAL;
    static const gid_t cam_prov_gids[] = {
        1000, /* system */
        1003, /* graphics (/dev/graphics/{cmdlist,dpu_iommu} 0660 system:graphics; card0 stays triple-blocked) */
        1004, /* input */
        1005, /* audio */
        1006, /* camera */
        1007, /* log */
        1013, /* media */
        1026, /* drmrpc */
        1047, /* cameraserver */
        3010, /* wakelock */
        3012, /* readtracefs */
        3028, /* camera_host */
        3090, /* dev_camera */
    };
    char *argv_exec[3];
    argv_exec[0] = (char *)req->bin_path;
    argv_exec[1] = (char *)req->arg1;
    argv_exec[2] = NULL;
    if (req->binderfs_dir && req->binderfs_dir[0]) {
        setenv(CAM_PROV_BINDERFS_ENV, req->binderfs_dir, 1);
    }
    if (req->binder_dev_path && req->binder_dev_path[0]) {
        setenv("BINDER_DEVICE", req->binder_dev_path, 1);
    }
    struct daemon_spec sp;
    memset(&sp, 0, sizeof(sp));
    sp.name = req->name ? req->name : "cam_provider";
    sp.secon = req->secon ? req->secon : "u:r:dijun_sidecar_cam:s0";
    /* Strict domain isolation: never downgrade camera/SM slots to dijun_sidecar_bridge */
    sp.fallback_secon = NULL;
    sp.uid = req->uid;
    sp.gid = req->gid;
    if (req->slot != CAM_SLOT_SERVICEMANAGER && req->slot != CAM_SLOT_VNDSERVICEMANAGER) {
        sp.extra_gids = cam_prov_gids;
        sp.extra_gid_cnt = sizeof(cam_prov_gids) / sizeof(cam_prov_gids[0]);
    }
    sp.caps_mask = req->caps_mask;
    sp.ld_preload = req->ld_preload;
    sp.ld_library_path = req->ld_library_path;
    char tz_buf[64];
    const char *tz_path = (req->etc_timezone_path && req->etc_timezone_path[0])
                              ? req->etc_timezone_path
                              : "/etc/timezone";
#ifdef DIJUN_CAM_PROV_HOOK_TEST
    if ((!req->etc_timezone_path || !req->etc_timezone_path[0]) &&
        g_cam_prov_test_etc_tz && g_cam_prov_test_etc_tz[0]) {
        tz_path = g_cam_prov_test_etc_tz;
    }
#endif
    {
        /* Stat-validated per-thread TZ cache avoids 5x redundant /etc/timezone opens
         * per camera cold-start while reacting immediately to any env or file change. */
        static __thread bool s_tz_valid = false;
        static __thread bool s_tz_had_env = false;
        static __thread char s_tz_env[64];
        static __thread char s_tz_path[192];
        static __thread bool s_tz_st_ok = false;
        static __thread dev_t s_tz_dev = 0;
        static __thread ino_t s_tz_ino = 0;
        static __thread off_t s_tz_size = 0;
        static __thread struct timespec s_tz_mtim = { 0, 0 };
        static __thread char s_tz_val[64];
        const char *env_tz = getenv("TZ");
        bool has_env = (env_tz != NULL && env_tz[0] != '\0');
        struct stat tst;
        bool st_ok = (!has_env && stat(tz_path, &tst) == 0);
        bool hit = s_tz_valid && (s_tz_had_env == has_env) &&
                   (has_env ? (strcmp(s_tz_env, env_tz) == 0)
                            : (strcmp(s_tz_path, tz_path) == 0 && s_tz_st_ok == st_ok &&
                               (!st_ok || (s_tz_dev == tst.st_dev && s_tz_ino == tst.st_ino &&
                                           s_tz_size == tst.st_size &&
                                           s_tz_mtim.tv_sec == tst.st_mtim.tv_sec &&
                                           s_tz_mtim.tv_nsec == tst.st_mtim.tv_nsec))));
        if (hit) {
            snprintf(tz_buf, sizeof(tz_buf), "%s", s_tz_val);
            sp.tz = tz_buf;
        } else if (cam_prov_resolve_effective_tz(env_tz, tz_path, tz_buf, sizeof(tz_buf)) == 0) {
            sp.tz = tz_buf;
            s_tz_valid = true;
            s_tz_had_env = has_env;
            snprintf(s_tz_env, sizeof(s_tz_env), "%s", has_env ? env_tz : "");
            snprintf(s_tz_path, sizeof(s_tz_path), "%s", tz_path);
            s_tz_st_ok = st_ok;
            if (st_ok) {
                s_tz_dev = tst.st_dev;
                s_tz_ino = tst.st_ino;
                s_tz_size = tst.st_size;
                s_tz_mtim = tst.st_mtim;
            }
            snprintf(s_tz_val, sizeof(s_tz_val), "%s", tz_buf);
        }
    }
    /* cam_provider_sidecar_ctrl.c already syncs sdsr_version.txt immediately before invoking
     * ops.spawn_service(&pr_req, ops_ctx); only sync here for direct/standalone adapter calls. */
    if (req->slot == CAM_SLOT_PROVIDER &&
        (ctx == NULL || ctx != (void *)g_active_cam_prov_lst)) {
        const char *sdsr_src = (req->sdsr_ver_src && req->sdsr_ver_src[0])
                                   ? req->sdsr_ver_src
                                   : CAM_PROV_DEFAULT_SDSR_VER_SRC;
        const char *sdsr_dst = (req->sdsr_ver_dst && req->sdsr_ver_dst[0])
                                   ? req->sdsr_ver_dst
                                   : CAM_PROV_DEFAULT_SDSR_VER_DST;
#ifdef DIJUN_CAM_PROV_HOOK_TEST
        if ((!req->sdsr_ver_src || !req->sdsr_ver_src[0]) &&
            g_cam_prov_test_sdsr_src && g_cam_prov_test_sdsr_src[0]) {
            sdsr_src = g_cam_prov_test_sdsr_src;
        }
        if ((!req->sdsr_ver_dst || !req->sdsr_ver_dst[0]) &&
            g_cam_prov_test_sdsr_dst && g_cam_prov_test_sdsr_dst[0]) {
            sdsr_dst = g_cam_prov_test_sdsr_dst;
        }
#endif
        int sdsr_rc = cam_prov_sync_sdsr_version_file(
            sdsr_src, sdsr_dst,
            1047u, /* cameraserver */
            1006u  /* camera */);
        if (sdsr_rc != 0 && sdsr_rc != -ENOENT) {
            sc_log("cam_s1: warn sdsr_version sync failed src=%s dst=%s rc=%d",
                   sdsr_src, sdsr_dst, sdsr_rc);
        }
    }
    sp.pass_sock_fd = -1;
    sp.argv = argv_exec;
    sp.own_pgrp = true;
    sp.enforce_root_cwd = true;
    sp.redirect_stdio_to_fd = false;
    sp.stdio_pipe_wr_fd = -1;
    sp.isolated_binderfs_dir = (req->isolate_mount_ns && req->binderfs_dir && req->binderfs_dir[0])
                                   ? req->binderfs_dir
                                   : NULL;
    sp.has_cgroup_dirfd = (g_cam_prov_cgroup_dirfd >= 0);
    sp.cgroup_dirfd = g_cam_prov_cgroup_dirfd;
    sp.cgroup_procs_path = g_cam_prov_cgroup_procs_path;
    sp.strict_secon = true;

    /* b000028-T2: Attach an async non-blocking pipe to forward slot stdout/stderr
     * directly to sc_log (rate-limited) so linker64 / stock provider errors are
     * immediately visible instead of disappearing silently on premature exit. */
    struct loop_state *lst = g_active_cam_prov_lst;
    int slot_idx = (int)req->slot;
    int log_pipe[2] = { -1, -1 };
    if (lst && lst->cam_prov_pipes_inited && slot_idx >= 0 && slot_idx < CAM_SLOT_COUNT) {
        if (lst->cam_prov_log_pipes[slot_idx].rd_fd >= 0) {
            cam_prov_pipe_drain_slot(lst, slot_idx);
            cam_prov_pipe_flush_summary_and_close(lst, slot_idx);
        }
        if (pipe2(log_pipe, O_CLOEXEC) == 0) {
            int fl0 = fcntl(log_pipe[0], F_GETFL, 0);
            if (fl0 >= 0) {
                (void)fcntl(log_pipe[0], F_SETFL, fl0 | O_NONBLOCK);
            }
            /* Also set write end O_NONBLOCK so even during a synchronous parent pause
             * a bursty stock provider can NEVER deadlock waiting on a full 64 KiB pipe. */
            int fl1 = fcntl(log_pipe[1], F_GETFL, 0);
            if (fl1 >= 0) {
                (void)fcntl(log_pipe[1], F_SETFL, fl1 | O_NONBLOCK);
            }
            sp.redirect_stdio_to_fd = true;
            sp.stdio_pipe_wr_fd = log_pipe[1];
        } else {
            log_pipe[0] = -1;
            log_pipe[1] = -1;
        }
    }

    /* P0-2: Ensure spawn_sidecar_daemon never inherits host LD_LIBRARY_PATH when
     * req->ld_library_path == NULL (preserving Bionic GRF SDK 35/37 isolation). */
    bool scrubbed_ld = false;
    char saved_ld[512];
    if (!req->ld_library_path || !req->ld_library_path[0]) {
        const char *cur_ld = getenv("LD_LIBRARY_PATH");
        if (cur_ld && cur_ld[0]) {
            snprintf(saved_ld, sizeof(saved_ld), "%s", cur_ld);
            unsetenv("LD_LIBRARY_PATH");
            scrubbed_ld = true;
        }
    }
    pid_t pid = spawn_sidecar_daemon(&sp);
    if (pid > 1) {
        int erc = enroll_cam_provider_cgroup_pid(g_cam_prov_cgroup_dirfd,
                                                 g_cam_prov_cgroup_procs_path,
                                                 pid, true);
        if (erc != 0 && erc != -ESRCH && lst && lst->cam_prov_armed) {
            cam_prov_ctrl_note_cgroup_io_err(&lst->cam_prov_ctrl);
        }
    }
    if (log_pipe[1] >= 0) {
        close(log_pipe[1]);
        log_pipe[1] = -1;
    }
    if (log_pipe[0] >= 0) {
        if (pid > 1 && lst && lst->cam_prov_pipes_inited && slot_idx >= 0 && slot_idx < CAM_SLOT_COUNT) {
            lst->cam_prov_log_pipes[slot_idx].rd_fd = log_pipe[0];
            lst->cam_prov_log_pipes[slot_idx].owner_pid = pid;
            snprintf(lst->cam_prov_log_pipes[slot_idx].slot_tag,
                     sizeof(lst->cam_prov_log_pipes[slot_idx].slot_tag),
                     "%s", sp.name);
            lst->cam_prov_log_pipes[slot_idx].line_len = 0u;
            lst->cam_prov_log_pipes[slot_idx].rate_window_ms = 0ULL;
            lst->cam_prov_log_pipes[slot_idx].rate_window_lines = 0u;
            lst->cam_prov_log_pipes[slot_idx].suppressed_lines = 0u;
            if (lst->cam_prov_ep_fd >= 0) {
                struct epoll_event pev;
                memset(&pev, 0, sizeof(pev));
                pev.events = EPOLLIN;
                pev.data.fd = log_pipe[0];
                (void)epoll_ctl(lst->cam_prov_ep_fd, EPOLL_CTL_ADD, log_pipe[0], &pev);
            }
        } else {
            close(log_pipe[0]);
        }
    }
    if (scrubbed_ld) {
        setenv("LD_LIBRARY_PATH", saved_ld, 1);
    }
    /* Always scrub per-spawn isolated binderfs env vars so non-camera Sidecar
     * daemons (RIL/audio/sensor/VPU) never inherit /dev/cam_binderfs. */
    unsetenv(CAM_PROV_BINDERFS_ENV);
    unsetenv("BINDER_DEVICE");
    return pid;
}

static void cam_prov_sidecar_log_adapter(const char *msg, void *ctx) {
    (void)ctx;
    if (msg) sc_log("cam_s1: %s", msg);
}

static int cam_prov_sidecar_probe_adapter(const char *binderfs_dir,
                                          const char *aidl_name,
                                          void *ctx) {
    (void)ctx;
    return cam_prov_probe_aidl_service_timeout(binderfs_dir, aidl_name, 25u);
}

/* R11-FaceT748: Non-blocking property_service + pipe pump used during
 * wait_sm_ready_locked() so T748 never deadlocks against cam_servicemanager /
 * cam_vndservicemanager calling SetProperty("servicemanager.ready", "true"). */
static bool cam_prov_pump_props_and_pipes_nb(struct loop_state *lst) {
    if (!lst) return false;
    bool served = false;
    if (lst->pctx) {
        struct pollfd pfds[2];
        nfds_t np = 0;
        if (lst->pctx->sock_std >= 0) {
            pfds[np].fd = lst->pctx->sock_std;
            pfds[np].events = POLLIN;
            pfds[np].revents = 0;
            np++;
        }
        if (lst->pctx->sock_sys >= 0) {
            pfds[np].fd = lst->pctx->sock_sys;
            pfds[np].events = POLLIN;
            pfds[np].revents = 0;
            np++;
        }
        if (np > 0 && poll(pfds, np, 0) > 0) {
            for (nfds_t k = 0; k < np; k++) {
                if ((pfds[k].revents & POLLIN) != 0) {
                    if (drain_prop_socket_only_nonblock(lst->pctx, pfds[k].fd, lst)) {
                        lst->cam_prov_wait_prop_pumps++;
                        served = true;
                    }
                }
            }
        }
    }
    cam_prov_pipe_drain_all(lst);
    return served;
}

static int cam_prov_sidecar_probe_sm_ready_adapter(const char *binderfs_dir,
                                                   const char *binder_dev_name,
                                                   void *ctx) {
    (void)ctx;
    struct loop_state *lst = g_active_cam_prov_lst;
    (void)cam_prov_pump_props_and_pipes_nb(lst);
    /* Tight 4ms probe cap (>10x local binder PING RTT) so even if a newly spawned
     * servicemanager enters SetProperty mid-probe, T748 services it within <=4ms. */
    int rc = cam_prov_probe_binder_ctx_mgr_ready(binderfs_dir, binder_dev_name, 4u);
    if (rc != 0) {
        (void)cam_prov_pump_props_and_pipes_nb(lst);
    }
    return rc;
}

/* R11-FaceT748: Event-driven sleep adapter for cam_prov_ctrl (ctrl->mu is always
 * unlocked by cam_provider_sidecar_ctrl.c around ops.sleep_ms). Multiplexes
 * property_service sockets, slot stdio pipes, and safe sibling cam_provider.v1
 * requests (e.g. concurrent formal ACQUIRE coalescing PREWARM or RECLAIM FORCE)
 * so wait_sm_ready_locked() NEVER stalls T748's epoll_wait responsibilities. */
static void cam_prov_sidecar_sleep_ms_adapter(uint32_t ms, void *ctx) {
    (void)ctx;
    struct loop_state *lst = g_active_cam_prov_lst;
    if (!lst) {
        if (ms > 0u) {
            struct timespec ts;
            ts.tv_sec = (time_t)(ms / 1000u);
            ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
            (void)nanosleep(&ts, NULL);
        }
        return;
    }
    if (ms == 0u) {
        (void)cam_prov_pump_props_and_pipes_nb(lst);
        return;
    }

    const uint64_t start_ms = sc_monotonic_ms();
    const uint64_t deadline_ms = start_ms + (uint64_t)ms;
    const uint64_t sm_seq0 = lst->sm_ready_prop_seq;

    enum {
        CAM_PUMP_KIND_PROP = 1,
        CAM_PUMP_KIND_PIPE = 2,
        CAM_PUMP_KIND_CAM_LISTEN = 3,
        CAM_PUMP_KIND_CAM_PEER = 4,
    };

    for (;;) {
        struct pollfd pfds[2u + CAM_SLOT_COUNT + 1u + CAM_PROV_MAX_PEERS];
        uint8_t kinds[2u + CAM_SLOT_COUNT + 1u + CAM_PROV_MAX_PEERS];
        nfds_t np = 0u;

        if (lst->pctx) {
            if (lst->pctx->sock_std >= 0) {
                pfds[np].fd = lst->pctx->sock_std;
                pfds[np].events = POLLIN;
                pfds[np].revents = 0;
                kinds[np++] = CAM_PUMP_KIND_PROP;
            }
            if (lst->pctx->sock_sys >= 0) {
                pfds[np].fd = lst->pctx->sock_sys;
                pfds[np].events = POLLIN;
                pfds[np].revents = 0;
                kinds[np++] = CAM_PUMP_KIND_PROP;
            }
        }
        if (lst->cam_prov_pipes_inited) {
            for (int i = 0; i < CAM_SLOT_COUNT; i++) {
                if (lst->cam_prov_log_pipes[i].rd_fd >= 0) {
                    pfds[np].fd = lst->cam_prov_log_pipes[i].rd_fd;
                    pfds[np].events = POLLIN;
                    pfds[np].revents = 0;
                    kinds[np++] = CAM_PUMP_KIND_PIPE;
                }
            }
        }

        bool pump_cam = (lst->cam_prov_wait_depth == 0u &&
                         lst->cam_prov_armed &&
                         lst->cam_prov_srv.listen_fd >= 0);
        if (pump_cam) {
            struct cam_prov_snapshot snap;
            memset(&snap, 0, sizeof(snap));
            cam_prov_ctrl_get_snapshot(&lst->cam_prov_ctrl, &snap);
            if (snap.state != CAM_PROV_STATE_STARTING) {
                pump_cam = false;
            }
        }
        if (pump_cam) {
            pfds[np].fd = lst->cam_prov_srv.listen_fd;
            pfds[np].events = POLLIN;
            pfds[np].revents = 0;
            kinds[np++] = CAM_PUMP_KIND_CAM_LISTEN;

            const bool active_is_listen =
                (lst->cam_prov_active_ep_fd == lst->cam_prov_srv.listen_fd);
            for (size_t pi = 0u; pi < CAM_PROV_MAX_PEERS && pi < 32u; pi++) {
                int pfd = lst->cam_prov_srv.peers[pi].fd;
                if (pfd < 0) continue;
                /* Strictly skip whichever peer slot is currently executing on the call stack */
                if (active_is_listen) {
                    if ((lst->cam_prov_pre_peer_mask & (1u << pi)) == 0u) continue;
                } else if (pfd == lst->cam_prov_active_ep_fd) {
                    continue;
                }
                pfds[np].fd = pfd;
                pfds[np].events = POLLIN;
                pfds[np].revents = 0;
                kinds[np++] = CAM_PUMP_KIND_CAM_PEER;
            }
        }

        uint64_t now_ms = sc_monotonic_ms();
        if (now_ms >= deadline_ms) {
            /* Do one final zero-timeout prop/pipe check before returning */
            (void)cam_prov_pump_props_and_pipes_nb(lst);
            break;
        }
        uint64_t rem_ms = deadline_ms - now_ms;
        int slice_ms = (int)((rem_ms > 10ULL) ? 10ULL : rem_ms);
        if (slice_ms < 1) slice_ms = 1;

        if (np == 0u) {
            struct timespec ts;
            ts.tv_sec = 0;
            ts.tv_nsec = (long)slice_ms * 1000000L;
            (void)nanosleep(&ts, NULL);
            continue;
        }

        int prc = poll(pfds, np, slice_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) {
            continue;
        }

        bool state_left_starting = false;
        /* Pass 1: Always service property_service sockets & slot log pipes first so
         * servicemanager.ready=true is never delayed behind camera client I/O. */
        for (nfds_t k = 0u; k < np; k++) {
            if ((pfds[k].revents & (POLLIN | POLLERR | POLLHUP)) == 0) continue;
            if (kinds[k] == CAM_PUMP_KIND_PROP) {
                if ((pfds[k].revents & POLLIN) != 0 &&
                    drain_prop_socket_only_nonblock(lst->pctx, pfds[k].fd, lst)) {
                    lst->cam_prov_wait_prop_pumps++;
                }
            } else if (kinds[k] == CAM_PUMP_KIND_PIPE) {
                cam_prov_pipe_drain_all(lst);
            }
        }
        /* Pass 2: Handle at most ONE sibling camera server fd per poll round, updating
         * cam_prov_pre_peer_mask so newly accepted peers whose send() arrives >0ms after
         * connect() are polled immediately on the next iteration (never starved!), while
         * strictly keeping the executing call-stack peer excluded. */
        for (nfds_t k = 0u; k < np; k++) {
            if ((pfds[k].revents & (POLLIN | POLLERR | POLLHUP)) == 0) continue;
            if ((kinds[k] == CAM_PUMP_KIND_CAM_LISTEN ||
                 kinds[k] == CAM_PUMP_KIND_CAM_PEER) &&
                lst->cam_prov_wait_depth == 0u) {
                struct cam_prov_snapshot snap;
                memset(&snap, 0, sizeof(snap));
                cam_prov_ctrl_get_snapshot(&lst->cam_prov_ctrl, &snap);
                if (snap.state != CAM_PROV_STATE_STARTING) {
                    state_left_starting = true;
                    break;
                }
                const uint64_t start0 = snap.start_count;
                const uint64_t recl0 = snap.reclaim_count;
                uint32_t before_occ = 0u;
                for (size_t pi = 0u; pi < CAM_PROV_MAX_PEERS && pi < 32u; pi++) {
                    if (lst->cam_prov_srv.peers[pi].fd >= 0) {
                        before_occ |= (1u << pi);
                    }
                }
                lst->cam_prov_wait_depth++;
                (void)cam_prov_sock_server_handle_fd(&lst->cam_prov_srv, pfds[k].fd);
                lst->cam_prov_wait_depth--;
                lst->cam_prov_wait_acq_pumps++;
                uint32_t after_occ = 0u;
                for (size_t pi = 0u; pi < CAM_PROV_MAX_PEERS && pi < 32u; pi++) {
                    if (lst->cam_prov_srv.peers[pi].fd >= 0) {
                        after_occ |= (1u << pi);
                    }
                }
                uint32_t newly_added = after_occ & ~before_occ;
                uint32_t newly_closed = before_occ & ~after_occ;
                lst->cam_prov_pre_peer_mask =
                    (lst->cam_prov_pre_peer_mask | newly_added) & ~newly_closed;

                cam_prov_ctrl_get_snapshot(&lst->cam_prov_ctrl, &snap);
                if (snap.state != CAM_PROV_STATE_STARTING ||
                    snap.start_count != start0 ||
                    snap.reclaim_count != recl0) {
                    state_left_starting = true;
                }
                /* Rebuild pfds[] fresh so newly accepted peers are polled immediately
                 * and any closed peer fds from this batch are never touched stale. */
                break;
            }
        }
        if (state_left_starting) {
            break;
        }
        if (lst->sm_ready_prop_seq != sm_seq0) {
            /* servicemanager.ready=true just acknowledged: drain any companion prop
             * request (e.g. vndservicemanager) and yield immediately so wait_sm_ready
             * probes binder context manager with sub-millisecond latency. */
            (void)cam_prov_pump_props_and_pipes_nb(lst);
            break;
        }
    }
}

static int cam_prov_hook_epoll_timeout_ms(struct loop_state *lst) {
    if (!lst || !lst->cam_prov_armed) return 100;
    return cam_prov_ctrl_recommended_epoll_timeout_ms(&lst->cam_prov_ctrl);
}

static void cam_prov_hook_arm_if_enabled(struct loop_state *lst, const char *conf_path) {
    if (!lst || lst->cam_prov_armed) return;
    struct cam_prov_config cfg;
    const char *used_path = NULL;
    int lrc = 0;
    if (!conf_path || strcmp(conf_path, CAM_PROV_DEFAULT_CONF_PATH) == 0) {
        lrc = cam_prov_config_load_with_override(CAM_PROV_OVERRIDE_CONF_PATH,
                                                 CAM_PROV_DEFAULT_CONF_PATH,
                                                 &cfg, &used_path);
    } else {
        used_path = conf_path;
        lrc = cam_prov_config_load_file(conf_path, &cfg);
    }
    if (lrc != 0) {
        if (lrc != -ENOENT) {
            sc_log("cam_s1: warn camera_provider.conf load/parse failed path=%s rc=%d (Fail-Closed)",
                   used_path ? used_path : "(null)", lrc);
        }
        return; /* Absent or invalid config -> Fail-Closed zero side effects */
    }
    if (!cfg.enable) {
        return; /* Dual-switch coexistence default: keep legacy os4_hal_bridge only */
    }
    struct cam_prov_sys_ops ops;
    cam_prov_default_sys_ops(&ops);
    ops.spawn_service = cam_prov_sidecar_spawn_adapter;
    ops.probe_aidl_service = cam_prov_sidecar_probe_adapter;
    ops.probe_sm_ready = cam_prov_sidecar_probe_sm_ready_adapter;
    ops.sleep_ms = cam_prov_sidecar_sleep_ms_adapter;
    ops.log_line = cam_prov_sidecar_log_adapter;
    if (cam_prov_ctrl_init(&lst->cam_prov_ctrl, &cfg, &ops, lst) != 0) {
        return;
    }
#ifdef DIJUN_CAM_PROV_HOOK_TEST
    if (g_cam_prov_test_sdsr_src && g_cam_prov_test_sdsr_src[0]) {
        lst->cam_prov_ctrl.sdsr_ver_src = g_cam_prov_test_sdsr_src;
    }
    if (g_cam_prov_test_sdsr_dst && g_cam_prov_test_sdsr_dst[0]) {
        lst->cam_prov_ctrl.sdsr_ver_dst = g_cam_prov_test_sdsr_dst;
    }
    if (g_cam_prov_test_etc_tz && g_cam_prov_test_etc_tz[0]) {
        lst->cam_prov_ctrl.etc_timezone_path = g_cam_prov_test_etc_tz;
    }
#endif
    if (g_cam_prov_cgroup_dirfd >= 0) {
        int drc = cam_prov_ctrl_set_cgroup_dirfd(&lst->cam_prov_ctrl, g_cam_prov_cgroup_dirfd);
        if (drc != 0) {
            sc_log("cam_s1: ERROR arm cam_provider cgroup dirfd=%d failed rc=%d",
                   g_cam_prov_cgroup_dirfd, drc);
            cam_prov_ctrl_note_cgroup_io_err(&lst->cam_prov_ctrl);
        }
    } else if (g_cam_prov_cgroup_procs_path && g_cam_prov_cgroup_procs_path[0]) {
        cam_prov_ctrl_set_cgroup_procs_path(&lst->cam_prov_ctrl, g_cam_prov_cgroup_procs_path);
        sc_log("cam_s1: WARN cam_provider cgroup dirfd not pinned; armed with path=%s",
               g_cam_prov_cgroup_procs_path);
    } else {
        sc_log("cam_s1: ERROR cam_provider cgroup dirfd and path both absent while armed");
        cam_prov_ctrl_note_cgroup_io_err(&lst->cam_prov_ctrl);
    }
    int lock_fd = -1;
    int lfd = cam_prov_open_listen_socket_locked(cfg.control_sock_path, true, &lock_fd);
    if (lfd < 0) {
        sc_log("cam_s1: warn cam_provider.v1 bind failed rc=%d (continuing)", lfd);
        cam_prov_ctrl_destroy(&lst->cam_prov_ctrl);
        return;
    }
    if (cam_prov_sock_server_init_locked(&lst->cam_prov_srv, &lst->cam_prov_ctrl,
                                         lfd, true, lock_fd, cfg.control_sock_path) != 0) {
        close(lfd);
        if (lock_fd >= 0) close(lock_fd);
        (void)unlink(cfg.control_sock_path);
        cam_prov_ctrl_destroy(&lst->cam_prov_ctrl);
        return;
    }
    if (lst->cam_prov_ep_fd >= 0) {
        if (cam_prov_sock_server_attach_epoll(&lst->cam_prov_srv, lst->cam_prov_ep_fd) != 0) {
            sc_log("cam_s1: warn attach cam_provider.v1 listen_fd=%d to epoll failed", lfd);
        }
    }
    cam_prov_pipes_init(lst);
    lst->cam_prov_wait_depth = 0u;
    lst->cam_prov_active_ep_fd = -1;
    lst->cam_prov_pre_peer_mask = 0u;
    lst->cam_prov_wait_prop_pumps = 0ULL;
    lst->cam_prov_wait_acq_pumps = 0ULL;
    g_active_cam_prov_lst = lst;
    lst->cam_prov_armed = true;
    sc_log("cam_s1: Layer-4 isolated binderfs camera provider armed conf=%s sock=%s binderfs=%s mount_ns=%d epoll=%d (0 resident)",
           used_path ? used_path : CAM_PROV_DEFAULT_CONF_PATH,
           cfg.control_sock_path, cfg.binderfs_mount_dir,
           cfg.isolate_mount_ns ? 1 : 0,
           (lst->cam_prov_srv.ep_fd >= 0) ? 1 : 0);
}

static bool cam_prov_hook_handle_epoll_fd(struct loop_state *lst, int fd) {
    if (!lst || !lst->cam_prov_armed) {
        return false;
    }
    if (cam_prov_pipe_handle_epoll_fd(lst, fd)) {
        return true;
    }
    /* Snapshot currently occupied peer slots and active fd so cam_prov_sidecar_sleep_ms_adapter
     * can safely service sibling peers / new listen_fd connections without ever re-entering
     * the active slot currently executing on the stack. */
    uint32_t prev_mask = lst->cam_prov_pre_peer_mask;
    int prev_active_fd = lst->cam_prov_active_ep_fd;
    uint32_t cur_mask = 0u;
    for (size_t pi = 0u; pi < CAM_PROV_MAX_PEERS && pi < 32u; pi++) {
        if (lst->cam_prov_srv.peers[pi].fd >= 0) {
            cur_mask |= (1u << pi);
        }
    }
    lst->cam_prov_pre_peer_mask = cur_mask;
    lst->cam_prov_active_ep_fd = fd;
    /* Handle strictly this single epoll-ready fd (listen or one peer) without
     * closing sibling peer fds in the same epoll_wait batch or ticking N+1 times. */
    bool handled = cam_prov_sock_server_handle_fd(&lst->cam_prov_srv, fd);
    lst->cam_prov_pre_peer_mask = prev_mask;
    lst->cam_prov_active_ep_fd = prev_active_fd;
    return handled;
}

static bool sidecar_periodic_sync_due(uint64_t now_ms, uint64_t *last_ms,
                                      uint64_t interval_ms, bool defer_for_cam) {
    if (defer_for_cam) return false;
    if (*last_ms != 0ULL && now_ms >= *last_ms && (now_ms - *last_ms) < interval_ms) {
        return false;
    }
    *last_ms = now_ms;
    return true;
}

#ifdef DIJUN_CAM_PROV_HOOK_TEST
bool dijun_test_sidecar_periodic_sync_due(uint64_t now_ms, uint64_t *last_ms,
                                          uint64_t interval_ms, bool defer_for_cam) {
    return sidecar_periodic_sync_due(now_ms, last_ms, interval_ms, defer_for_cam);
}
#endif

static void cam_prov_hook_tick(struct loop_state *lst) {
    if (!lst || !lst->cam_prov_armed) return;
    cam_prov_pipe_drain_all(lst);
    (void)cam_prov_sock_server_poll_once(&lst->cam_prov_srv, 0);
    cam_prov_pipe_drain_all(lst);
}

static void cam_prov_hook_shutdown(struct loop_state *lst) {
    if (!lst || !lst->cam_prov_armed) return;
    cam_prov_sock_server_close(&lst->cam_prov_srv);
    cam_prov_ctrl_destroy(&lst->cam_prov_ctrl);
    cam_prov_pipe_close_all(lst);
    if (g_active_cam_prov_lst == lst) {
        g_active_cam_prov_lst = NULL;
    }
    lst->cam_prov_armed = false;
}

#ifdef DIJUN_CAM_PROV_HOOK_TEST
void dijun_test_cam_prov_hook_set_paths(const char *sdsr_src,
                                        const char *sdsr_dst,
                                        const char *etc_tz_path) {
    g_cam_prov_test_sdsr_src = sdsr_src;
    g_cam_prov_test_sdsr_dst = sdsr_dst;
    g_cam_prov_test_etc_tz = etc_tz_path;
}

pid_t dijun_test_cam_prov_spawn_adapter_direct(const struct cam_prov_spawn_req *req) {
    return cam_prov_sidecar_spawn_adapter(req, NULL);
}

int dijun_sidecar_setup_pids_cgroups_for_test(const char *pids_root, pid_t self_pid) {
    return setup_sidecar_pids_cgroups_in(pids_root, self_pid);
}

int dijun_sidecar_setup_pids_cgroups_with_dirfd_for_test(const char *pids_root,
                                                         pid_t self_pid,
                                                         int *out_cam_dirfd) {
    return setup_sidecar_pids_cgroups_with_dirfd(pids_root, self_pid, out_cam_dirfd);
}

unsigned dijun_sidecar_pids_max_default_for_test(void) {
    return SIDECAR_PIDS_MAX_DEFAULT;
}

unsigned dijun_sidecar_cam_pids_max_default_for_test(void) {
    return SIDECAR_CAM_PIDS_MAX_DEFAULT;
}

void dijun_test_cam_prov_set_cgroup_procs_path(const char *path) {
    g_cam_prov_cgroup_procs_path = (path && path[0]) ? path : SIDECAR_CAM_PIDS_PROCS_PATH;
}

int dijun_test_cam_prov_set_cgroup_dirfd(int dirfd) {
    int dup_fd = -1;
    if (dirfd >= 0) {
        struct stat st;
        if (fstat(dirfd, &st) != 0) return -errno;
        if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
        dup_fd = fcntl(dirfd, F_DUPFD_CLOEXEC, 3);
        if (dup_fd < 0) return -errno;
    }
    if (g_cam_prov_cgroup_dirfd >= 0) {
        close(g_cam_prov_cgroup_dirfd);
        g_cam_prov_cgroup_dirfd = -1;
    }
    g_cam_prov_cgroup_dirfd = dup_fd;
    return 0;
}

uint64_t dijun_test_cam_prov_get_cgroup_enroll_err_count(void) {
    return __atomic_load_n(&g_cam_prov_cgroup_enroll_err_count, __ATOMIC_RELAXED);
}

void dijun_test_cam_prov_reset_cgroup_enroll_err_count(void) {
    __atomic_store_n(&g_cam_prov_cgroup_enroll_err_count, 0ULL, __ATOMIC_RELAXED);
}

pid_t dijun_test_spawn_sidecar_pdeathsig_probe_ex(const char *bin_path,
                                                  const char *arg1,
                                                  uint64_t caps_mask) {
    if (!bin_path || !bin_path[0]) return -EINVAL;
    char *argv_exec[3];
    argv_exec[0] = (char *)bin_path;
    argv_exec[1] = (char *)arg1;
    argv_exec[2] = NULL;
    struct daemon_spec sp;
    memset(&sp, 0, sizeof(sp));
    sp.name = "pdeathsig_probe";
    sp.uid = (caps_mask != 0ULL) ? geteuid() : 0u;
    sp.caps_mask = caps_mask;
    sp.pass_sock_fd = -1;
    sp.argv = argv_exec;
    sp.own_pgrp = true;
    sp.stdio_pipe_wr_fd = -1;
    return spawn_sidecar_daemon(&sp);
}

pid_t dijun_test_spawn_sidecar_pdeathsig_probe(const char *bin_path, const char *arg1) {
    return dijun_test_spawn_sidecar_pdeathsig_probe_ex(bin_path, arg1, 0ULL);
}

void dijun_test_cam_prov_set_pipe_log_cb(void (*cb)(const char *slot_tag, const char *line, void *ctx),
                                         void *ctx) {
    g_cam_prov_pipe_test_cb = cb;
    g_cam_prov_pipe_test_ctx = ctx;
}

int dijun_test_cam_prov_hook_run_premature_exit(const char *conf_path,
                                                const struct cam_prov_sys_ops *override_ops,
                                                void *ops_ctx,
                                                struct cam_prov_snapshot *out_snap) {
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return -errno;
    struct loop_state lst;
    memset(&lst, 0, sizeof(lst));
    lst.cam_prov_ep_fd = ep;
    cam_prov_hook_arm_if_enabled(&lst, conf_path);
    if (!lst.cam_prov_armed) {
        close(ep);
        return -EPERM;
    }
    if (override_ops) {
        if (override_ops->now_ms) lst.cam_prov_ctrl.ops.now_ms = override_ops->now_ms;
        if (override_ops->sleep_ms) lst.cam_prov_ctrl.ops.sleep_ms = override_ops->sleep_ms;
        if (override_ops->mount_binderfs) lst.cam_prov_ctrl.ops.mount_binderfs = override_ops->mount_binderfs;
        if (override_ops->umount_binderfs) lst.cam_prov_ctrl.ops.umount_binderfs = override_ops->umount_binderfs;
        if (override_ops->probe_aidl_service) lst.cam_prov_ctrl.ops.probe_aidl_service = override_ops->probe_aidl_service;
        if (override_ops->log_line) lst.cam_prov_ctrl.ops.log_line = override_ops->log_line;
        lst.cam_prov_ctrl.ops_ctx = ops_ctx;
    }
    uint64_t lid = 0ULL;
    bool pending = false;
    int rc = cam_prov_ctrl_begin_acquire_nb(&lst.cam_prov_ctrl, "pipe_test", false, &lid, &pending, NULL);
    if (rc == 0 && pending) {
        struct epoll_event evs[8];
        uint64_t deadline = sc_monotonic_ms() + 1500ULL;
        while (sc_monotonic_ms() < deadline) {
            int en = epoll_wait(ep, evs, 8, 15);
            for (int i = 0; i < en; i++) {
                (void)cam_prov_hook_handle_epoll_fd(&lst, evs[i].data.fd);
            }
            cam_prov_hook_tick(&lst);
            struct cam_prov_snapshot s;
            cam_prov_ctrl_get_snapshot(&lst.cam_prov_ctrl, &s);
            if ((s.state == CAM_PROV_STATE_BACKOFF || s.state == CAM_PROV_STATE_IDLE) &&
                s.resident_procs == 0u) {
                break;
            }
        }
    }
    cam_prov_pipe_drain_all(&lst);
    if (out_snap) cam_prov_ctrl_get_snapshot(&lst.cam_prov_ctrl, out_snap);
    cam_prov_hook_shutdown(&lst);
    close(ep);
    return 0;
}
#endif

#ifdef DIJUN_CAM_PROV_HOOK_TEST
int dijun_test_cam_prov_hook_arm_and_run(const char *conf_path,
                                         const struct cam_prov_sys_ops *override_ops,
                                         void *ops_ctx,
                                         struct cam_prov_snapshot *out_after_arm,
                                         struct cam_prov_snapshot *out_after_reclaim) {
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return -errno;

    struct loop_state lst;
    memset(&lst, 0, sizeof(lst));
    lst.cam_prov_ep_fd = ep;
    cam_prov_hook_arm_if_enabled(&lst, conf_path);
    if (!lst.cam_prov_armed) {
        close(ep);
        return -EPERM;
    }
    if (lst.cam_prov_srv.ep_fd != ep || cam_prov_hook_epoll_timeout_ms(&lst) != 100) {
        cam_prov_hook_shutdown(&lst);
        close(ep);
        return -EINVAL;
    }
    if (override_ops) {
        if (override_ops->now_ms) lst.cam_prov_ctrl.ops.now_ms = override_ops->now_ms;
        if (override_ops->sleep_ms) lst.cam_prov_ctrl.ops.sleep_ms = override_ops->sleep_ms;
        if (override_ops->mount_binderfs) lst.cam_prov_ctrl.ops.mount_binderfs = override_ops->mount_binderfs;
        if (override_ops->umount_binderfs) lst.cam_prov_ctrl.ops.umount_binderfs = override_ops->umount_binderfs;
        if (override_ops->spawn_service) lst.cam_prov_ctrl.ops.spawn_service = override_ops->spawn_service;
        if (override_ops->probe_aidl_service) lst.cam_prov_ctrl.ops.probe_aidl_service = override_ops->probe_aidl_service;
        if (override_ops->send_signal) lst.cam_prov_ctrl.ops.send_signal = override_ops->send_signal;
        if (override_ops->waitpid_nb) lst.cam_prov_ctrl.ops.waitpid_nb = override_ops->waitpid_nb;
        if (override_ops->log_line) lst.cam_prov_ctrl.ops.log_line = override_ops->log_line;
        lst.cam_prov_ctrl.ops_ctx = ops_ctx;
    }
    if (out_after_arm) cam_prov_ctrl_get_snapshot(&lst.cam_prov_ctrl, out_after_arm);
    cam_prov_hook_tick(&lst);
    int cfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (cfd < 0) {
        cam_prov_hook_shutdown(&lst);
        close(ep);
        return -errno;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t slen = strlen(lst.cam_prov_srv.sock_path);
    if (slen >= sizeof(addr.sun_path)) {
        close(cfd);
        cam_prov_hook_shutdown(&lst);
        close(ep);
        return -ENAMETOOLONG;
    }
    memcpy(addr.sun_path, lst.cam_prov_srv.sock_path, slen + 1u);
    if (connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(cfd);
        cam_prov_hook_shutdown(&lst);
        close(ep);
        return e;
    }
    const char *req = "ACQUIRE hook_e2e";
    if (send(cfd, req, strlen(req), MSG_NOSIGNAL) != (ssize_t)strlen(req)) {
        close(cfd);
        cam_prov_hook_shutdown(&lst);
        close(ep);
        return -EIO;
    }
    /* Verify real epoll_wait wakes IMMEDIATELY on listen_fd and immediate recv starts STARTING */
    struct epoll_event evs[4];
    int en = epoll_wait(ep, evs, 4, 200);
    if (en <= 0 || evs[0].data.fd != lst.cam_prov_srv.listen_fd) {
        close(cfd);
        cam_prov_hook_shutdown(&lst);
        close(ep);
        return -ETIMEDOUT;
    }
    drain_prop_listener_nonblock(NULL, evs[0].data.fd, &lst);
    /* Verify tightened epoll timeout during STARTING */
    if (cam_prov_hook_epoll_timeout_ms(&lst) > 25) {
        close(cfd);
        cam_prov_hook_shutdown(&lst);
        close(ep);
        return -ERANGE;
    }
    /* Drive non-blocking ticks until async reply arrives (proves zero blocking in tick!) */
    char resp[256];
    memset(resp, 0, sizeof(resp));
    ssize_t rn = -1;
    for (int iter = 0; iter < 50; iter++) {
        rn = recv(cfd, resp, sizeof(resp) - 1u, MSG_DONTWAIT);
        if (rn > 0) break;
        int to_ms = cam_prov_hook_epoll_timeout_ms(&lst);
        (void)epoll_wait(ep, evs, 4, to_ms);
        cam_prov_hook_tick(&lst);
    }
    if (rn <= 0 || strncmp(resp, "OK READY ", 9) != 0) {
        close(cfd);
        cam_prov_hook_shutdown(&lst);
        close(ep);
        return -ETIMEDOUT;
    }
    /* Once READY, epoll timeout MUST relax back to 100 ms (zero extra wakeups) */
    if (cam_prov_hook_epoll_timeout_ms(&lst) != 100) {
        close(cfd);
        cam_prov_hook_shutdown(&lst);
        close(ep);
        return -ERANGE;
    }
    /* Exercise multi-peer simultaneous epoll batch + stale closed fd safety in
     * drain_prop_listener_nonblock(NULL, fd, &lst): sibling peer MUST NOT be
     * invalidated or fall through to property_service accept4(). */
    int c2 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    int c3 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (c2 < 0 || c3 < 0 ||
        connect(c2, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        connect(c3, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        if (c2 >= 0) close(c2);
        if (c3 >= 0) close(c3);
        close(cfd);
        cam_prov_hook_shutdown(&lst);
        close(ep);
        return -EIO;
    }
    en = epoll_wait(ep, evs, 4, 200);
    for (int i = 0; i < en; i++) {
        drain_prop_listener_nonblock(NULL, evs[i].data.fd, &lst);
    }
    (void)send(c2, "STATUS", 6, MSG_NOSIGNAL);
    (void)send(c3, "STATUS", 6, MSG_NOSIGNAL);
    close(c2); /* c2 disconnects immediately while c3 stays open expecting STATUS reply */
    en = epoll_wait(ep, evs, 4, 200);
    for (int i = 0; i < en; i++) {
        drain_prop_listener_nonblock(NULL, evs[i].data.fd, &lst);
    }
    /* Also explicitly pass an unowned/stale fd to drain_prop_listener_nonblock(NULL, ...) */
    drain_prop_listener_nonblock(NULL, 9999, &lst);
    char sresp[256];
    memset(sresp, 0, sizeof(sresp));
    ssize_t srn = recv(c3, sresp, sizeof(sresp) - 1u, MSG_DONTWAIT);
    close(c3);
    en = epoll_wait(ep, evs, 4, 200);
    for (int i = 0; i < en; i++) {
        drain_prop_listener_nonblock(NULL, evs[i].data.fd, &lst);
    }
    if (srn <= 0 || strncmp(sresp, "OK STATE=READY ", 15) != 0) {
        close(cfd);
        cam_prov_hook_shutdown(&lst);
        close(ep);
        return -EPROTO;
    }
    /* Disconnect client -> epoll wakes immediately on peer close -> auto-release + idle reclaim */
    close(cfd);
    en = epoll_wait(ep, evs, 4, 200);
    if (en > 0) {
        drain_prop_listener_nonblock(NULL, evs[0].data.fd, &lst);
    }
    for (int iter = 0; iter < 100; iter++) {
        cam_prov_hook_tick(&lst);
        struct cam_prov_snapshot s;
        cam_prov_ctrl_get_snapshot(&lst.cam_prov_ctrl, &s);
        if (s.state == CAM_PROV_STATE_IDLE && s.resident_procs == 0u && s.reclaim_count >= 1ULL) {
            if (out_after_reclaim) *out_after_reclaim = s;
            cam_prov_hook_shutdown(&lst);
            close(ep);
            return 0;
        }
        usleep(10000);
    }
    if (out_after_reclaim) cam_prov_ctrl_get_snapshot(&lst.cam_prov_ctrl, out_after_reclaim);
    cam_prov_hook_shutdown(&lst);
    close(ep);
    return -ETIME;
}

/* R11-FaceT748 deterministic interlock test harness:
 * Wires real dijun_prop_ctx dual property_service sockets + real epoll_wait T748 loop +
 * cam_prov_hook_arm_if_enabled (keeping production cam_prov_sidecar_sleep_ms_adapter!),
 * driving PREWARM, concurrent formal ACQUIRE coalescing during wait_sm_ready_locked,
 * PREWARM->TTL expiry during wait_sm_ready_locked, and RECLAIM FORCE cancellation. */
struct dijun_test_t748_interlock_result {
    uint64_t prewarm_barrier_elapsed_ms;
    uint64_t prop_pumps_during_wait;
    uint64_t acq_pumps_during_wait;
    uint64_t sm_ready_prop_seq;
    bool     prop_val_is_true;
    bool     coalesce_during_wait_ok;
    bool     acquire_ready_ok;
    bool     a10_reclaim_ok;
    bool     prewarm_ttl_abort_ok;
    bool     reclaim_force_cancel_ok;
    uint32_t cap_250ms_warn_count;
};

int dijun_test_cam_prov_t748_interlock_e2e(
    const char *conf_path,
    const char *prop_dir,
    const char *sock_std_path,
    const char *sock_sys_path,
    const struct cam_prov_sys_ops *override_ops,
    void *ops_ctx,
    int mode, /* 0=interlock+coalesce+reclaim, 1=prewarm_ttl_abort, 2=reclaim_force_cancel */
    void (*on_entering_prewarm_bg)(const char *cam_sock_path, void *bg_ctx),
    void *bg_ctx,
    struct dijun_test_t748_interlock_result *out_res)
{
    if (!conf_path || !prop_dir || !sock_std_path || !sock_sys_path || !out_res) {
        return -EINVAL;
    }
    memset(out_res, 0, sizeof(*out_res));

    struct dijun_prop_ctx pctx;
    int prc = dijun_prop_init(&pctx, prop_dir);
    if (prc != 0) return prc;
    prc = dijun_prop_open_sockets(&pctx, sock_std_path, sock_sys_path);
    if (prc != 0) {
        dijun_prop_close(&pctx);
        return prc;
    }

    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) {
        int e = -errno;
        dijun_prop_close(&pctx);
        return e;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = pctx.sock_std;
    (void)epoll_ctl(ep, EPOLL_CTL_ADD, pctx.sock_std, &ev);
    ev.data.fd = pctx.sock_sys;
    (void)epoll_ctl(ep, EPOLL_CTL_ADD, pctx.sock_sys, &ev);

    struct loop_state lst;
    memset(&lst, 0, sizeof(lst));
    lst.pctx = &pctx;
    lst.ep_fd = ep;
    lst.workloads_started = true;
    lst.workloads_done = true;
    lst.bridge_started = true;
    lst.cam_prov_ep_fd = ep;
    lst.cam_prov_active_ep_fd = -1;

    cam_prov_hook_arm_if_enabled(&lst, conf_path);
    if (!lst.cam_prov_armed) {
        close(ep);
        dijun_prop_close(&pctx);
        return -EPERM;
    }
    if (override_ops) {
        if (override_ops->now_ms) lst.cam_prov_ctrl.ops.now_ms = override_ops->now_ms;
        if (override_ops->sleep_ms) lst.cam_prov_ctrl.ops.sleep_ms = override_ops->sleep_ms;
        if (override_ops->mount_binderfs) lst.cam_prov_ctrl.ops.mount_binderfs = override_ops->mount_binderfs;
        if (override_ops->umount_binderfs) lst.cam_prov_ctrl.ops.umount_binderfs = override_ops->umount_binderfs;
        if (override_ops->spawn_service) lst.cam_prov_ctrl.ops.spawn_service = override_ops->spawn_service;
        if (override_ops->probe_aidl_service) lst.cam_prov_ctrl.ops.probe_aidl_service = override_ops->probe_aidl_service;
        if (override_ops->probe_sm_ready) lst.cam_prov_ctrl.ops.probe_sm_ready = override_ops->probe_sm_ready;
        if (override_ops->send_signal) lst.cam_prov_ctrl.ops.send_signal = override_ops->send_signal;
        if (override_ops->waitpid_nb) lst.cam_prov_ctrl.ops.waitpid_nb = override_ops->waitpid_nb;
        if (override_ops->log_line) lst.cam_prov_ctrl.ops.log_line = override_ops->log_line;
        lst.cam_prov_ctrl.ops_ctx = ops_ctx;
    }

    int cfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (cfd < 0) {
        int e = -errno;
        lst.pctx = NULL;
        cam_prov_hook_shutdown(&lst);
        close(ep);
        dijun_prop_close(&pctx);
        return e;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t slen = strlen(lst.cam_prov_srv.sock_path);
    if (slen >= sizeof(addr.sun_path)) {
        close(cfd);
        lst.pctx = NULL;
        cam_prov_hook_shutdown(&lst);
        close(ep);
        dijun_prop_close(&pctx);
        return -ENAMETOOLONG;
    }
    memcpy(addr.sun_path, lst.cam_prov_srv.sock_path, slen + 1u);
    if (connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(cfd);
        lst.pctx = NULL;
        cam_prov_hook_shutdown(&lst);
        close(ep);
        dijun_prop_close(&pctx);
        return e;
    }

    if (on_entering_prewarm_bg) {
        on_entering_prewarm_bg(lst.cam_prov_srv.sock_path, bg_ctx);
    }

    const char *req = (mode == 1) ? "PREWARM 200 face_pickup" : "PREWARM 1500 face_pickup";
    if (send(cfd, req, strlen(req), MSG_NOSIGNAL) != (ssize_t)strlen(req)) {
        close(cfd);
        lst.pctx = NULL;
        cam_prov_hook_shutdown(&lst);
        close(ep);
        dijun_prop_close(&pctx);
        return -EIO;
    }

    uint64_t t0 = sc_monotonic_ms();
    struct epoll_event evs[8];
    int en = epoll_wait(ep, evs, 8, 200);
    for (int i = 0; i < en; i++) {
        drain_prop_listener_nonblock(&pctx, evs[i].data.fd, &lst);
    }
    uint64_t t1 = sc_monotonic_ms();
    out_res->prewarm_barrier_elapsed_ms = (t1 >= t0) ? (t1 - t0) : 0ULL;
    out_res->prop_pumps_during_wait = lst.cam_prov_wait_prop_pumps;
    out_res->acq_pumps_during_wait = lst.cam_prov_wait_acq_pumps;
    out_res->sm_ready_prop_seq = lst.sm_ready_prop_seq;

    char pval[64];
    memset(pval, 0, sizeof(pval));
    if (dijun_prop_get(&pctx, "servicemanager.ready", pval, sizeof(pval)) >= 0 &&
        strcmp(pval, "true") == 0) {
        out_res->prop_val_is_true = true;
    }

    char resp[256];
    memset(resp, 0, sizeof(resp));
    ssize_t rn = recv(cfd, resp, sizeof(resp) - 1u, MSG_DONTWAIT);
    if (mode == 0) {
        /* Drive event loop until READY and pending coalesced ACQUIRE receives OK READY */
        struct cam_prov_snapshot snap;
        cam_prov_ctrl_get_snapshot(&lst.cam_prov_ctrl, &snap);
        if (snap.singleflight_coalesced_count >= 1ULL && !snap.prewarm_active) {
            out_res->coalesce_during_wait_ok = true;
        }
        uint64_t dl = sc_monotonic_ms() + 1500ULL;
        while (sc_monotonic_ms() < dl) {
            int to_ms = cam_prov_hook_epoll_timeout_ms(&lst);
            int n2 = epoll_wait(ep, evs, 8, to_ms > 20 ? 20 : to_ms);
            for (int i = 0; i < n2; i++) {
                drain_prop_listener_nonblock(&pctx, evs[i].data.fd, &lst);
            }
            cam_prov_hook_tick(&lst);
            cam_prov_ctrl_get_snapshot(&lst.cam_prov_ctrl, &snap);
            if (snap.state == CAM_PROV_STATE_READY || snap.state == CAM_PROV_STATE_DRAINING) {
                out_res->acquire_ready_ok = true;
            }
            if (out_res->acquire_ready_ok &&
                snap.state == CAM_PROV_STATE_IDLE &&
                snap.resident_procs == 0u &&
                !snap.binderfs_mounted &&
                snap.reclaim_count >= 1ULL) {
                out_res->a10_reclaim_ok = true;
                break;
            }
        }
    } else if (mode == 1) {
        /* PREWARM -> TTL expired during wait_sm_ready_locked: verify -ETIMEDOUT + clean A10 reclaim */
        bool got_to_err = (rn > 0 && strstr(resp, "ERR -110") != NULL);
        uint64_t dl = sc_monotonic_ms() + 1000ULL;
        while (sc_monotonic_ms() < dl) {
            int n2 = epoll_wait(ep, evs, 8, 15);
            for (int i = 0; i < n2; i++) {
                drain_prop_listener_nonblock(&pctx, evs[i].data.fd, &lst);
            }
            cam_prov_hook_tick(&lst);
            struct cam_prov_snapshot snap;
            cam_prov_ctrl_get_snapshot(&lst.cam_prov_ctrl, &snap);
            if (snap.state == CAM_PROV_STATE_IDLE &&
                snap.resident_procs == 0u &&
                !snap.binderfs_mounted &&
                snap.prewarm_expired_reclaim_count >= 1ULL) {
                out_res->prewarm_ttl_abort_ok = got_to_err;
                out_res->a10_reclaim_ok = true;
                break;
            }
        }
    } else if (mode == 2) {
        /* RECLAIM FORCE during wait_sm_ready_locked: verify -ECANCELED + clean A10 reclaim */
        bool got_cancel_err = (rn > 0 && strstr(resp, "ERR -125") != NULL);
        uint64_t dl = sc_monotonic_ms() + 1000ULL;
        while (sc_monotonic_ms() < dl) {
            int n2 = epoll_wait(ep, evs, 8, 15);
            for (int i = 0; i < n2; i++) {
                drain_prop_listener_nonblock(&pctx, evs[i].data.fd, &lst);
            }
            cam_prov_hook_tick(&lst);
            struct cam_prov_snapshot snap;
            cam_prov_ctrl_get_snapshot(&lst.cam_prov_ctrl, &snap);
            if (snap.state == CAM_PROV_STATE_IDLE &&
                snap.resident_procs == 0u &&
                !snap.binderfs_mounted) {
                out_res->reclaim_force_cancel_ok = got_cancel_err;
                out_res->a10_reclaim_ok = true;
                break;
            }
        }
    }

    close(cfd);
    lst.pctx = NULL;
    lst.cam_prov_srv.ep_fd = -1;
    lst.cam_prov_ep_fd = -1;
    cam_prov_hook_shutdown(&lst);
    close(ep);
    dijun_prop_close(&pctx);
    return 0;
}
#endif
#endif

static void launch_xring_cam_host(struct loop_state *lst, bool is_restart) {
    if (!lst || access("/vendor/bin/xring_cam_host", X_OK) != 0) return;
    if (dijun_sidecar_vpu_lock_is_held(SIDECAR_CAM_LOCK_PATH)) {
        sc_log("PostW48-R2: active owner holds %s; skipping unlink and %s xring_cam_host",
               SIDECAR_CAM_LOCK_PATH, is_restart ? "restarting" : "starting");
        return;
    }
    /* Remove stale socket only when no live owner holds cam.v1.lock */
    if (unlink(SIDECAR_CAM_SOCK_PATH) == 0) {
        sc_log("M5: cleaned stale %s before %s xring_cam_host",
               SIDECAR_CAM_SOCK_PATH, is_restart ? "restarting" : "starting");
    }
    bool has_cap_dir = dir_exists("/data/hmos_cam/captures");
    char *const cam_argv_cap[] = {
        "/vendor/bin/xring_cam_host",
        "--socket", SIDECAR_CAM_SOCK_PATH,
        "--jpeg-dir", "/data/hmos_cam/captures",
        NULL
    };
    char *const cam_argv_nocap[] = {
        "/vendor/bin/xring_cam_host",
        "--socket", SIDECAR_CAM_SOCK_PATH,
        NULL
    };
    static const gid_t cam_gids[] = {
        1000, /* system */
        1004, /* input */
        1005, /* audio */
        1006, /* camera */
        1007, /* log */
        1013, /* media */
        1026, /* drmrpc */
        1047, /* cameraserver */
        3010, /* wakelock */
        3012, /* readtracefs */
        3028, /* camera_host (OHOS /dev/video* & /dev/ois* DAC group; zero CAP_DAC_OVERRIDE) */
        3090, /* dev_camera (OHOS /dev/xrisp* & /dev/xvp* & /dev/video* DAC group) */
    };
    char cam_notrace_preload[256];
    (void)sidecar_compose_notrace_preload(true, NULL, DIJUN_SIDECAR_NOTRACE_SHIM_VND,
                                          cam_notrace_preload, sizeof(cam_notrace_preload));
    struct daemon_spec sp = {
        .name = "xring_cam_host",
        .secon = "u:r:dijun_sidecar_cam:s0",
        .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
        .uid = 0, .gid = 1000,
        .extra_gids = cam_gids,
        .extra_gid_cnt = sizeof(cam_gids) / sizeof(cam_gids[0]),
        .caps_mask = (1ull << CAP_SYS_NICE),
        .ld_preload = cam_notrace_preload[0] ? cam_notrace_preload : NULL,
        .pass_sock_fd = -1,
        .argv = has_cap_dir ? cam_argv_cap : cam_argv_nocap,
    };
    pid_t pid = spawn_sidecar_daemon(&sp);
    if (pid > 0) {
        lst->cam_pid = pid;
        lst->cam_start_ms = sc_monotonic_ms();
        if (is_restart) {
            lst->cam_restarts++;
            sc_log("M5: restarted xring_cam_host pid=%d attempt=%d/%d",
                   (int)pid, lst->cam_restarts, SIDECAR_CAM_MAX_RESTARTS);
        }
    }
}

static void maybe_restart_xring_cam_host(struct loop_state *lst) {
    if (!lst || !lst->opts || !lst->workloads_started) return;
    if (!(lst->opts->stage == STAGE_TIER1 || lst->opts->stage == STAGE_TIER2)) return;
    if (lst->cam_pid > 0 || lst->cam_last_exit_ms == 0) return;
    if (lst->cam_restarts >= SIDECAR_CAM_MAX_RESTARTS) return;
    if (access("/vendor/bin/xring_cam_host", X_OK) != 0) return;
    /* Exponential backoff: 2s, 4s, 8s */
    unsigned int shift = (lst->cam_restarts > 2) ? 2u : (unsigned int)lst->cam_restarts;
    uint64_t backoff_ms = 2000ULL << shift;
    uint64_t now = sc_monotonic_ms();
    if (now >= lst->cam_last_exit_ms && (now - lst->cam_last_exit_ms) < backoff_ms) {
        return;
    }
    launch_xring_cam_host(lst, true);
}

static void launch_dijun_vpu_bridge(struct loop_state *lst, bool is_restart) {
    if (!lst || access("/vendor/bin/dijun_vpu_bridge", X_OK) != 0) return;
    /* R2-Bug #2 FIX: Never unlink vpu.v1 or spawn duplicate bridge while an active
     * daemon holds flock(LOCK_EX) on SIDECAR_VPU_LOCK_PATH! */
    if (dijun_sidecar_vpu_lock_is_held(SIDECAR_VPU_LOCK_PATH)) {
        sc_log("W4.3: active owner holds %s; skipping unlink and %s dijun_vpu_bridge",
               SIDECAR_VPU_LOCK_PATH, is_restart ? "restarting" : "starting");
        return;
    }
    /* Remove stale dead vpu.v1 inode only when no live daemon holds vpu.v1.lock */
    if (unlink(SIDECAR_VPU_SOCK_PATH) == 0) {
        sc_log("W4.3: cleaned stale %s before %s dijun_vpu_bridge",
               SIDECAR_VPU_SOCK_PATH, is_restart ? "restarting" : "starting");
    }
    char *const vpu_argv[] = {
        "/vendor/bin/dijun_vpu_bridge",
        "--socket", SIDECAR_VPU_SOCK_PATH,
        "--diag-log", "/data/vendor/vpu_bridge_diag.log",
        NULL
    };
    struct daemon_spec vsp = {
        .name = "dijun_vpu_bridge",
        .secon = "u:r:dijun_sidecar_bridge:s0",
        .uid = 0, .gid = 1000,
        .caps_mask = (1ull << CAP_SYS_NICE),
        .pass_sock_fd = -1,
        .argv = vpu_argv,
    };
    pid_t pid = spawn_sidecar_daemon(&vsp);
    if (pid > 0) {
        lst->vpu_pid = pid;
        lst->vpu_start_ms = sc_monotonic_ms();
        if (is_restart) {
            lst->vpu_restarts++;
            sc_log("W4.3: restarted dijun_vpu_bridge pid=%d attempt=%d/%d",
                   (int)pid, lst->vpu_restarts, SIDECAR_VPU_MAX_RESTARTS);
        } else {
            sc_log("W4.3: spawned supervised dijun_vpu_bridge pid=%d", (int)pid);
        }
        if (is_restart) {
            for (int w = 0; w < 50; w++) {
                if (access(SIDECAR_VPU_SOCK_PATH, F_OK) == 0) break;
                usleep(20000);
            }
            ensure_dijun_socket_perms();
        } else {
            /* Cold-boot parallelization: avoid 140..1000ms serial poll blocking camera/face/sensor */
            lst->sock_perm_burst_until_ms = sc_monotonic_ms() + 2500ULL;
        }
    } else {
        sc_log("W4.3: failed to spawn dijun_vpu_bridge rc=%d", (int)pid);
    }
}

static void maybe_restart_dijun_vpu_bridge(struct loop_state *lst) {
    if (!lst || !lst->opts || !lst->workloads_started) return;
    if (!(lst->opts->stage == STAGE_TIER1 || lst->opts->stage == STAGE_TIER2)) return;
    if (lst->vpu_pid > 0 || lst->vpu_last_exit_ms == 0) return;
    if (lst->vpu_restarts >= SIDECAR_VPU_MAX_RESTARTS) return;
    if (access("/vendor/bin/dijun_vpu_bridge", X_OK) != 0) return;
    /* Exponential backoff: 1s, 2s, 4s, 8s (capped at 8s) */
    unsigned int shift = (lst->vpu_restarts > 3) ? 3u : (unsigned int)lst->vpu_restarts;
    uint64_t backoff_ms = 1000ULL << shift;
    uint64_t now = sc_monotonic_ms();
    if (now >= lst->vpu_last_exit_ms && (now - lst->vpu_last_exit_ms) < backoff_ms) {
        return;
    }
    if (dijun_sidecar_vpu_lock_is_held(SIDECAR_VPU_LOCK_PATH)) {
        lst->vpu_last_exit_ms = now;
        return;
    }
    launch_dijun_vpu_bridge(lst, true);
}

static unsigned int resolve_sensor_calib_wait_ms(void) {
    const char *env = getenv("DIJUN_SENSOR_CALIB_WAIT_MS");
    if (env && env[0]) {
        unsigned long v = strtoul(env, NULL, 10);
        if (v >= 100UL && v <= 30000UL) {
            return (unsigned int)v;
        }
    }
    /* W49C (FINDING-W49B-LIVE-01): dijun_sensor_calib_runner forks an xr_calibration.so
     * worker child whose normal SensorHub coldboot calibration takes ~8.4..8.7s and has
     * an internal 16.5s watchdog. Waiting 17000ms (with dedicated pgrp reap) prevents
     * killing the wrapper early at 3.5s and orphaning the worker child to PPID=1. */
    return 17000u;
}

static int write_sensor_bridge_supervisor_status(const struct loop_state *lst, const char *state);

/* W49B-T3 / W49C Fix: Strictly serialize one-shot dijun_sensor_calib_runner in its own
 * process group BEFORE spawning dijun_sensor_bridge, and unconditionally reap -cpid so
 * zero worker child ever leaks to PPID=1 or contends over /dev/app_router_hal! */
static void launch_sensor_calib_and_bridge(struct dijun_prop_ctx *pctx, struct loop_state *lst) {
#ifndef DIJUN_SIDECAR_INIT_HOST_TEST
    sync_dynamic_shub_nodes();
#endif
    const char *calib_bin = "/vendor/bin/dijun_sensor_calib_runner";
    const char *bridge_bin = "/vendor/bin/dijun_sensor_bridge";
#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
    const char *env_cal = getenv("DIJUN_TEST_SENSOR_CALIB_BIN");
    const char *env_br  = getenv("DIJUN_TEST_SENSOR_BRIDGE_BIN");
    if (env_cal && env_cal[0]) calib_bin = env_cal;
    if (env_br && env_br[0])   bridge_bin = env_br;
#endif
    if (lst && !lst->sensor_calib_launched &&
        access(calib_bin, X_OK) == 0) {
        lst->sensor_calib_launched = true;
        char *const cal_argv[] = { (char *)calib_bin, NULL };
        struct daemon_spec csp = {
            .name = "dijun_sensor_calib_runner",
            .secon = "u:r:dijun_sidecar_bridge:s0",
            .uid = 0, .gid = 1000,
            .caps_mask = (1ull << CAP_SYS_NICE),
            .pass_sock_fd = -1,
            .argv = cal_argv,
            .own_pgrp = true,
        };
        pid_t cpid = spawn_sidecar_daemon(&csp);
        if (cpid > 0) {
            unsigned int wait_ms = resolve_sensor_calib_wait_ms();
            lst->sensor_calib_pid = cpid;
            sc_log("W4.9C: spawned one-shot dijun_sensor_calib_runner pid=%d pgrp=%d (serial wait <=%ums)",
                   (int)cpid, (int)cpid, wait_ms);
            int crc = wait_brief_with_props(pctx, cpid, wait_ms, lst);
            if (crc == -ETIMEDOUT) {
                sc_log("W4.9C: dijun_sensor_calib_runner pid=%d timed out after %ums, reaping pgrp before sensor_bridge",
                       (int)cpid, wait_ms);
                (void)kill(-cpid, SIGTERM);
                (void)kill(cpid, SIGTERM);
                if (wait_brief_with_props(pctx, cpid, 200u, lst) == -ETIMEDOUT) {
                    int kst = 0;
                    (void)kill(-cpid, SIGKILL);
                    (void)kill(cpid, SIGKILL);
                    (void)waitpid(cpid, &kst, 0);
                }
            } else {
                sc_log("W4.9C: dijun_sensor_calib_runner pid=%d completed rc=%d before sensor_bridge",
                       (int)cpid, crc);
            }
            /* Reap any residual worker grandchild in -cpid so zero PPID=1 orphan can survive */
            (void)kill(-cpid, SIGKILL);
            lst->sensor_calib_pid = -1;
        }
    }

    if (access(bridge_bin, X_OK) == 0) {
        char *const sens_argv[] = { (char *)bridge_bin, "--backend=auto", NULL };
        struct daemon_spec sp = {
            .name = "dijun_sensor_bridge",
            .secon = "u:r:dijun_sidecar_bridge:s0",
            .uid = 0, .gid = 1000,
            .caps_mask = (1ull << CAP_SYS_NICE),
            .pass_sock_fd = -1,
            .argv = sens_argv,
        };
        pid_t spid = spawn_sidecar_daemon(&sp);
        if (spid > 0 && lst) {
            lst->sensor_bridge_started = true;
            lst->sensor_bridge_pending_restart = false;
            lst->sensor_bridge_pid = spid;
            lst->sensor_bridge_start_ms = sc_monotonic_ms();
            sc_log("W4.9B: spawned supervised dijun_sensor_bridge pid=%d (serial after calib)", (int)spid);
            ensure_dijun_socket_perms();
            (void)write_sensor_bridge_supervisor_status(lst, "running");
        } else if (lst) {
            lst->sensor_bridge_started = true;
            lst->sensor_bridge_pending_restart = true;
            lst->sensor_bridge_pid = -1;
            lst->sensor_bridge_last_exit_ms = sc_monotonic_ms();
            sc_log("W4.9B: initial spawn of dijun_sensor_bridge failed, arming supervisor backoff");
            (void)write_sensor_bridge_supervisor_status(lst, "spawn_failed");
        }
    } else if (lst) {
        lst->sensor_bridge_started = true;
        lst->sensor_bridge_pending_restart = true;
        lst->sensor_bridge_pid = -1;
        lst->sensor_bridge_last_exit_ms = sc_monotonic_ms();
        sc_log("W4.9B: dijun_sensor_bridge binary not executable at %s, arming retry", bridge_bin);
        (void)write_sensor_bridge_supervisor_status(lst, "missing_binary");
    }
}

static uint64_t sensor_bridge_backoff_ms(int restarts) {
#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
    static const uint64_t k_backoff[] = { 80ULL, 160ULL, 320ULL, 640ULL, 1200ULL };
#else
    static const uint64_t k_backoff[] = { 1500ULL, 3000ULL, 6000ULL, 12000ULL, 30000ULL };
#endif
    size_t idx = 0u;
    size_t max_idx = (sizeof(k_backoff) / sizeof(k_backoff[0])) - 1u;
    if (restarts > 0) {
        idx = ((size_t)restarts > max_idx) ? max_idx : (size_t)restarts;
    }
    return k_backoff[idx];
}

static int write_sensor_bridge_supervisor_status(const struct loop_state *lst, const char *state) {
    if (!lst || !state || !state[0]) return -EINVAL;
    const char *dst = SIDECAR_SENSOR_STATUS_PATH;
#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
    const char *env_dst = getenv("DIJUN_TEST_SENSOR_STATUS_PATH");
    if (env_dst && env_dst[0]) dst = env_dst;
#endif
    struct stat dst_st;
    if (lstat(dst, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        return -EPERM;
    }

    static unsigned s_seq = 0u;
    unsigned seq = __atomic_add_fetch(&s_seq, 1u, __ATOMIC_RELAXED);
    char tmp[640];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld.%u", dst, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) return -ENAMETOOLONG;
    (void)unlink(tmp);

    uint64_t next_backoff = (lst->sensor_bridge_restarts >= SIDECAR_SENSOR_MAX_RESTARTS)
                                ? 0ULL
                                : sensor_bridge_backoff_ms(lst->sensor_bridge_restarts);
    char buf[512];
    int n = snprintf(buf, sizeof(buf),
                     "state=%s\n"
                     "pid=%d\n"
                     "restarts=%d/%d\n"
                     "total_restarts=%d\n"
                     "last_exit_code=%d\n"
                     "last_term_sig=%d\n"
                     "last_uptime_ms=%llu\n"
                     "sigill_streak=%d\n"
                     "next_backoff_ms=%llu\n",
                     state,
                     (int)lst->sensor_bridge_pid,
                     lst->sensor_bridge_restarts,
                     SIDECAR_SENSOR_MAX_RESTARTS,
                     lst->sensor_bridge_total_restarts,
                     lst->sensor_bridge_last_exit_code,
                     lst->sensor_bridge_last_term_sig,
                     (unsigned long long)lst->sensor_bridge_last_uptime_ms,
                     lst->sensor_bridge_sigill_streak,
                     (unsigned long long)next_backoff);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return -EINVAL;

    mode_t old_um = umask(0022);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    int oerr = (fd < 0) ? errno : 0;
    (void)umask(old_um);
    if (fd < 0) return -oerr;

    int werr = 0;
    size_t off = 0u;
    while (off < (size_t)n) {
        ssize_t w = write(fd, buf + off, (size_t)n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            werr = -errno;
            break;
        }
        if (w == 0) {
            werr = -EIO;
            break;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0 && werr == 0) werr = -errno;
    if (werr != 0) {
        (void)unlink(tmp);
        return werr;
    }
    if (lstat(dst, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        (void)unlink(tmp);
        return -EPERM;
    }
    if (rename(tmp, dst) != 0) {
        int rerr = -errno;
        (void)unlink(tmp);
        return rerr;
    }
    return 0;
}

static int reap_sensor_bridge_exit(struct loop_state *lst, pid_t reaped,
                                   int wstatus, uint64_t now_ms) {
    if (!lst) return -EINVAL;
    char sbuf[96];
    format_wait_status(wstatus, sbuf, sizeof(sbuf));

    uint64_t up_ms = (lst->sensor_bridge_start_ms > 0ULL && now_ms >= lst->sensor_bridge_start_ms)
                         ? (now_ms - lst->sensor_bridge_start_ms)
                         : 0ULL;
    int exit_code = WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;
    int term_sig = WIFSIGNALED(wstatus) ? WTERMSIG(wstatus) : 0;
    bool stable_reset = false;

    if (up_ms >= SIDECAR_SENSOR_STABLE_MS) {
        lst->sensor_bridge_restarts = 0;
        lst->sensor_bridge_sigill_streak = 0;
        stable_reset = true;
    } else if ((term_sig == SIGILL || exit_code == 126 || exit_code == 127) &&
               up_ms < SIDECAR_SENSOR_FAST_FAIL_MS) {
        lst->sensor_bridge_sigill_streak++;
    } else {
        lst->sensor_bridge_sigill_streak = 0;
    }

    lst->sensor_bridge_pid = -1;
    lst->sensor_bridge_pending_restart = true;
    lst->sensor_bridge_last_exit_ms = now_ms;
    lst->sensor_bridge_last_exit_code = exit_code;
    lst->sensor_bridge_last_term_sig = term_sig;
    lst->sensor_bridge_last_uptime_ms = up_ms;

    const char *status_label = "backoff_wait";
    if (lst->sensor_bridge_restarts >= SIDECAR_SENSOR_MAX_RESTARTS) {
        status_label = "budget_exhausted";
    } else if (lst->sensor_bridge_sigill_streak >= SIDECAR_SENSOR_SIGILL_WARN_STREAK) {
        status_label = "fast_exec_fault";
    }

    sc_log("W4.9B: dijun_sensor_bridge pid=%d exited (%s) uptime_ms=%llu restarts=%d/%d total=%d stable_reset=%d sigill_streak=%d state=%s",
           (int)reaped, sbuf, (unsigned long long)up_ms,
           lst->sensor_bridge_restarts, SIDECAR_SENSOR_MAX_RESTARTS,
           lst->sensor_bridge_total_restarts,
           stable_reset ? 1 : 0, lst->sensor_bridge_sigill_streak, status_label);
    if (lst->sensor_bridge_sigill_streak >= SIDECAR_SENSOR_SIGILL_WARN_STREAK) {
        sc_log("W4.9B: ALERT rapid SIGILL/exec fault on dijun_sensor_bridge (streak=%d term_sig=%d exit=%d up=%llums); verify DT_AARCH64_PAC_PLT==0 and linker64 ABI",
               lst->sensor_bridge_sigill_streak, term_sig, exit_code, (unsigned long long)up_ms);
    }
    return write_sensor_bridge_supervisor_status(lst, status_label);
}

/* Pure deterministic restart-eligibility gate shared by production & host tests:
 * uses explicit pending_restart flag (no last_exit_ms==0 deadlock) and clamps
 * monotonic clock regressions so backoff can never be bypassed. */
static int sensor_bridge_restart_gate(struct loop_state *lst, uint64_t now_ms,
                                      int bin_exec_ok, uint64_t *out_cooldown_ms) {
    if (!lst || !lst->opts || !lst->workloads_started || !lst->sensor_bridge_started) return 0;
    if (!(lst->opts->stage == STAGE_TIER1 || lst->opts->stage == STAGE_TIER2)) return 0;
    if (lst->sensor_bridge_pid > 0 || !lst->sensor_bridge_pending_restart) return 0;
    if (lst->sensor_bridge_restarts >= SIDECAR_SENSOR_MAX_RESTARTS) return 0;
    if (!bin_exec_ok) return 0;

    uint64_t cooldown_ms = sensor_bridge_backoff_ms(lst->sensor_bridge_restarts);
    if (out_cooldown_ms) *out_cooldown_ms = cooldown_ms;

    if (now_ms < lst->sensor_bridge_last_exit_ms) {
        /* Clock anomaly/wrap: re-anchor wait baseline rather than bypassing backoff */
        lst->sensor_bridge_last_exit_ms = now_ms;
        return 0;
    }
    if ((now_ms - lst->sensor_bridge_last_exit_ms) < cooldown_ms) {
        return 0;
    }
    return 1;
}

#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
uint64_t dijun_sidecar_sensor_backoff_ms_for_test(int restarts) {
    return sensor_bridge_backoff_ms(restarts);
}

int dijun_sidecar_sensor_reap_for_test(int wstatus, uint64_t start_ms, uint64_t now_ms,
                                       int *io_restarts, int *io_total_restarts,
                                       int *io_sigill_streak,
                                       int *out_exit_code, int *out_term_sig,
                                       uint64_t *out_uptime_ms) {
    struct loop_state lst;
    memset(&lst, 0, sizeof(lst));
    lst.sensor_bridge_started = true;
    lst.sensor_bridge_pid = 4242;
    lst.sensor_bridge_start_ms = start_ms;
    lst.sensor_bridge_restarts = io_restarts ? *io_restarts : 0;
    lst.sensor_bridge_total_restarts = io_total_restarts ? *io_total_restarts : 0;
    lst.sensor_bridge_sigill_streak = io_sigill_streak ? *io_sigill_streak : 0;
    lst.sensor_bridge_last_exit_code = -1;
    int rc = reap_sensor_bridge_exit(&lst, 4242, wstatus, now_ms);
    if (io_restarts) *io_restarts = lst.sensor_bridge_restarts;
    if (io_total_restarts) *io_total_restarts = lst.sensor_bridge_total_restarts;
    if (io_sigill_streak) *io_sigill_streak = lst.sensor_bridge_sigill_streak;
    if (out_exit_code) *out_exit_code = lst.sensor_bridge_last_exit_code;
    if (out_term_sig) *out_term_sig = lst.sensor_bridge_last_term_sig;
    if (out_uptime_ms) *out_uptime_ms = lst.sensor_bridge_last_uptime_ms;
    return rc;
}

int dijun_sidecar_sensor_restart_gate_for_test(int stage, int workloads_started,
                                               int bridge_started, int pending_restart,
                                               int bridge_pid, int restarts,
                                               uint64_t *io_last_exit_ms, uint64_t now_ms,
                                               int bin_exec_ok, uint64_t *out_cooldown_ms) {
    struct dijun_init_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.stage = (enum dijun_sidecar_stage)stage;
    struct loop_state lst;
    memset(&lst, 0, sizeof(lst));
    lst.opts = &opts;
    lst.workloads_started = (workloads_started != 0);
    lst.sensor_bridge_started = (bridge_started != 0);
    lst.sensor_bridge_pending_restart = (pending_restart != 0);
    lst.sensor_bridge_pid = (pid_t)bridge_pid;
    lst.sensor_bridge_restarts = restarts;
    lst.sensor_bridge_last_exit_ms = io_last_exit_ms ? *io_last_exit_ms : 0ULL;
    int ok = sensor_bridge_restart_gate(&lst, now_ms, bin_exec_ok, out_cooldown_ms);
    if (io_last_exit_ms) *io_last_exit_ms = lst.sensor_bridge_last_exit_ms;
    return ok;
}
#endif

static void maybe_restart_sensor_bridge(struct loop_state *lst) {
    const char *bridge_bin = "/vendor/bin/dijun_sensor_bridge";
#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
    const char *env_br = getenv("DIJUN_TEST_SENSOR_BRIDGE_BIN");
    if (env_br && env_br[0]) bridge_bin = env_br;
#endif
    uint64_t now = sc_monotonic_ms();
    uint64_t cooldown_ms = 0ULL;
    int bin_exec_ok = (access(bridge_bin, X_OK) == 0) ? 1 : 0;
    if (!sensor_bridge_restart_gate(lst, now, bin_exec_ok, &cooldown_ms)) {
        return;
    }

    char *const sens_argv[] = { (char *)bridge_bin, "--backend=auto", NULL };
    struct daemon_spec sp = {
        .name = "dijun_sensor_bridge",
        .secon = "u:r:dijun_sidecar_bridge:s0",
        .uid = 0, .gid = 1000,
        .caps_mask = (1ull << CAP_SYS_NICE),
        .pass_sock_fd = -1,
        .argv = sens_argv,
    };
    pid_t spid = spawn_sidecar_daemon(&sp);
    if (spid > 0) {
        lst->sensor_bridge_pid = spid;
        lst->sensor_bridge_pending_restart = false;
        lst->sensor_bridge_start_ms = now;
        lst->sensor_bridge_restarts++;
        lst->sensor_bridge_total_restarts++;
        sc_log("W4.9B: restarted dijun_sensor_bridge pid=%d attempt=%d/%d total=%d backoff_ms=%llu",
               (int)spid, lst->sensor_bridge_restarts, SIDECAR_SENSOR_MAX_RESTARTS,
               lst->sensor_bridge_total_restarts, (unsigned long long)cooldown_ms);
        ensure_dijun_socket_perms();
        (void)write_sensor_bridge_supervisor_status(lst, "running");
    } else {
        lst->sensor_bridge_pending_restart = true;
        lst->sensor_bridge_last_exit_ms = now;
        lst->sensor_bridge_restarts++;
        lst->sensor_bridge_total_restarts++;
        sc_log("W4.9B: restart spawn failed for dijun_sensor_bridge attempt=%d/%d",
               lst->sensor_bridge_restarts, SIDECAR_SENSOR_MAX_RESTARTS);
        (void)write_sensor_bridge_supervisor_status(lst,
            (lst->sensor_bridge_restarts >= SIDECAR_SENSOR_MAX_RESTARTS) ? "budget_exhausted" : "spawn_failed");
    }
}

static void maybe_launch_gnss_runner(struct loop_state *lst) {
    if (!lst || !lst->opts || !lst->workloads_started) return;
    if (!(lst->opts->stage == STAGE_TIER1 || lst->opts->stage == STAGE_TIER2)) return;
    if (lst->gnss_pid > 0 || lst->gnss_restarts >= SIDECAR_GNSS_MAX_RESTARTS) return;
    if (access("/vendor/bin/dijun_gnss_sidecar_runner", X_OK) != 0) return;
    if (access("/dev/wwanD0GCCI0", F_OK) != 0) return;

    uint64_t now = sc_monotonic_ms();
    if (lst->gnss_last_exit_ms != 0 && now >= lst->gnss_last_exit_ms &&
        (now - lst->gnss_last_exit_ms) < 3000ULL) {
        return;
    }

    {
        int dns_rc = dijun_wire_sidecar_dnsproxyd_symlink("/", NULL);
        if (dns_rc != 0) {
            sc_log("W3.3: refresh %s -> %s rc=%d",
                   DIJUN_SIDECAR_DNSPROXYD_SOCK,
                   DIJUN_SIDECAR_DNSPROXYD_REL_TARGET,
                   dns_rc);
        }
    }

    static const gid_t gnss_gids[] = { 1001, 1000, 1021, 1007, 3003, 3005, 3010 };
    char *const gnss_argv[] = { "/vendor/bin/dijun_gnss_sidecar_runner", NULL };
    struct daemon_spec sp = {
        .name = "dijun_gnss_sidecar_runner",
        .secon = "u:r:dijun_sidecar_ril:s0",
        .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
        .uid = 0, .gid = 1001,
        .extra_gids = gnss_gids,
        .extra_gid_cnt = sizeof(gnss_gids) / sizeof(gnss_gids[0]),
        .caps_mask = (1ull << CAP_BLOCK_SUSPEND) | (1ull << CAP_WAKE_ALARM) |
                     (1ull << CAP_SYS_NICE) | (1ull << CAP_NET_BIND_SERVICE),
        .pass_sock_fd = -1,
        .argv = gnss_argv,
    };
    pid_t pid = spawn_sidecar_daemon(&sp);
    if (pid > 0) {
        lst->gnss_pid = pid;
        lst->gnss_restarts++;
        sc_log("W3.3: spawned dijun_gnss_sidecar_runner pid=%d attempt=%d/%d (wwanD0GCCI0 ready)",
               (int)pid, lst->gnss_restarts, SIDECAR_GNSS_MAX_RESTARTS);
        ensure_dijun_socket_perms();
    }
}

static void prepare_md_rfs_nvram_state(void) {
    const char *preload = "/data/vendor/md_rfs/nv_preload.fw";
    struct stat st_pre, st_cali;
    if (stat(preload, &st_pre) == 0 && S_ISREG(st_pre.st_mode)) {
        off_t cali_sz = 0;
        if (stat("/mnt/vendor/nvdata/md/NVRAM/CALIBRAT/CALI_MERGE", &st_cali) == 0 && S_ISREG(st_cali.st_mode)) {
            cali_sz = st_cali.st_size;
        }
        const off_t min_pre = (off_t)(20ULL * 1024ULL * 1024ULL);
        if (st_pre.st_size < min_pre || (cali_sz > 0 && st_pre.st_size < cali_sz)) {
            if (unlink(preload) == 0) {
                sc_log("M6: unlinked stale nv_preload.fw (size=%lld cali=%lld)",
                       (long long)st_pre.st_size, (long long)cali_sz);
            }
        }
    }
    const char *apcfg = "/mnt/vendor/nvdata/APCFG";
    const char *aprdeb = "/mnt/vendor/nvdata/APCFG/APRDEB";
    (void)chown(apcfg, (uid_t)-1, 1001u);
    (void)chmod(apcfg, 0770);
    (void)chown(aprdeb, (uid_t)-1, 1001u);
    (void)chmod(aprdeb, 0770);
    DIR *ad = opendir(aprdeb);
    if (ad) {
        struct dirent *de;
        while ((de = readdir(ad)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char fpath[320];
            snprintf(fpath, sizeof(fpath), "%s/%s", aprdeb, de->d_name);
            struct stat fst;
            if (lstat(fpath, &fst) == 0) {
                (void)chown(fpath, (uid_t)-1, 1001u);
                if (S_ISDIR(fst.st_mode)) {
                    (void)chmod(fpath, 0770);
                } else if (S_ISREG(fst.st_mode)) {
                    (void)chmod(fpath, 0660);
                }
            }
        }
        closedir(ad);
    }
}

static bool t800_fsm_is_state6(void) {
    const char *p = "/sys/devices/platform/soc/cd800000.pcie/pci0000:00/0000:00:00.0/0000:01:00.0/fsm_state";
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[128];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    return strstr(buf, "state=6") != NULL;
}

static int netdagent_should_spawn_decision(int stage, int workloads_started,
                                           int netdagent_pid, int netdagent_restarts,
                                           uint64_t now_ms, uint64_t last_exit_ms,
                                           int bin_exec_ok) {
    if (!workloads_started) return 0;
    if (!(stage == (int)STAGE_W3 || stage == (int)STAGE_TIER1 || stage == (int)STAGE_TIER2)) return 0;
    if (netdagent_pid > 0 || netdagent_restarts >= SIDECAR_NETDAGENT_MAX_RESTARTS) return 0;
    if (!bin_exec_ok) return 0;
    if (last_exit_ms != 0ULL && now_ms >= last_exit_ms && (now_ms - last_exit_ms) < 3000ULL) {
        return 0;
    }
    return 1;
}

/* OS4 netdagent.rc contract: system(1000), groups inet(3003)/net_raw(3004)/net_admin(3005)/system(1000)/9998.
 * GID 3003 (AID_INET) is mandatory for netdagent's socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, 0)! */
static const gid_t k_netdagent_gids[] = { 3003, 3005, 3004, 1000, 9998 };
static const uint64_t k_netdagent_caps = (1ull << CAP_NET_ADMIN) | (1ull << CAP_NET_RAW);

#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
int dijun_sidecar_netdagent_should_spawn_for_test(int stage, int workloads_started,
                                                  int netdagent_pid, int netdagent_restarts,
                                                  uint64_t now_ms, uint64_t last_exit_ms,
                                                  int bin_exec_ok) {
    return netdagent_should_spawn_decision(stage, workloads_started, netdagent_pid,
                                           netdagent_restarts, now_ms, last_exit_ms,
                                           bin_exec_ok);
}

void dijun_sidecar_netdagent_spec_for_test(uid_t *out_uid, gid_t *out_gid,
                                           gid_t *out_gids, size_t gids_cap,
                                           size_t *out_gid_cnt, uint64_t *out_caps) {
    if (out_uid) *out_uid = 1000;
    if (out_gid) *out_gid = 1000;
    size_t n = sizeof(k_netdagent_gids) / sizeof(k_netdagent_gids[0]);
    if (out_gid_cnt) *out_gid_cnt = n;
    if (out_gids && gids_cap > 0u) {
        size_t cp = (n < gids_cap) ? n : gids_cap;
        memcpy(out_gids, k_netdagent_gids, cp * sizeof(gid_t));
    }
    if (out_caps) *out_caps = k_netdagent_caps;
}
#endif

static void maybe_launch_netdagent(struct loop_state *lst) {
    if (!lst || !lst->opts) return;
    uint64_t now = sc_monotonic_ms();
    int exec_ok = (access("/vendor/bin/netdagent", X_OK) == 0) ? 1 : 0;
    if (!netdagent_should_spawn_decision((int)lst->opts->stage, lst->workloads_started ? 1 : 0,
                                         (int)lst->netdagent_pid, lst->netdagent_restarts,
                                         now, lst->netdagent_last_exit_ms, exec_ok)) {
        return;
    }
    char *const netda_argv[] = { "/vendor/bin/netdagent", NULL };
    struct daemon_spec sp = {
        .name = "netdagent",
        .secon = "u:r:dijun_sidecar_ril:s0",
        .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
        .uid = 1000, .gid = 1000,
        .extra_gids = k_netdagent_gids,
        .extra_gid_cnt = sizeof(k_netdagent_gids) / sizeof(k_netdagent_gids[0]),
        .caps_mask = k_netdagent_caps,
        .pass_sock_fd = -1,
        .argv = netda_argv,
    };
    pid_t pid = spawn_sidecar_daemon(&sp);
    if (pid > 0) {
        lst->netdagent_pid = pid;
        lst->netdagent_restarts++;
        sc_log("M6: spawned netdagent pid=%d attempt=%d/%d (INetdagents AIDL)",
               (int)pid, lst->netdagent_restarts, SIDECAR_NETDAGENT_MAX_RESTARTS);
    }
}

static void maybe_launch_mtkfusionrild(struct loop_state *lst) {
    if (!lst || !lst->opts || !lst->workloads_started) return;
    if (!(lst->opts->stage == STAGE_W3 || lst->opts->stage == STAGE_TIER1 || lst->opts->stage == STAGE_TIER2)) return;
    if (lst->rild_pid > 0 || lst->rild_restarts >= 5) return;
    if (access("/vendor/bin/hw/mtkfusionrild", X_OK) != 0) return;
    if (access("/dev/wwanD0MIPC2", F_OK) != 0) return;
    if (!t800_fsm_is_state6()) return;

    uint64_t now = sc_monotonic_ms();
    if (lst->rild_last_exit_ms != 0 && now >= lst->rild_last_exit_ms &&
        (now - lst->rild_last_exit_ms) < 3000ULL) {
        return;
    }

    static const gid_t rild_gids[] = {
        1001, 3005, 3004, 2001, 3003, 9998, 1005, 1007, 3009, 3010, 1028, 1015, 1000
    };
    char *const fril_argv[] = {
        "/vendor/bin/hw/mtkfusionrild", "-l", "libmtk-ril.so", NULL
    };
    struct daemon_spec sp = {
        .name = "mtkfusionrild",
        .secon = "u:r:dijun_sidecar_ril:s0",
        .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
        .uid = 1001, .gid = 1001,
        .extra_gids = rild_gids,
        .extra_gid_cnt = sizeof(rild_gids) / sizeof(rild_gids[0]),
        .caps_mask = (1ull << CAP_BLOCK_SUSPEND) | (1ull << CAP_NET_ADMIN) |
                     (1ull << CAP_NET_RAW) | (1ull << CAP_WAKE_ALARM),
        .pass_sock_fd = -1,
        .argv = fril_argv,
    };
    pid_t pid = spawn_sidecar_daemon(&sp);
    if (pid > 0) {
        lst->rild_pid = pid;
        lst->rild_restarts++;
        sc_log("M6: spawned gated mtkfusionrild pid=%d attempt=%d/5 (state=6+wwanD0MIPC2)",
               (int)pid, lst->rild_restarts);
    }
}

static const char *dijun_fastcharge_auth_tag(bool allow_fastcharge_auth) {
    return allow_fastcharge_auth
        ? "SIDECAR_FASTCHARGE_AUTH=retired_native_open_batterysecret"
        : "SIDECAR_FASTCHARGE_GUARD=blocked_500ma_safe";
}

#ifdef DIJUN_SIDECAR_INIT_HOST_TEST
const char *dijun_test_fastcharge_auth_tag(bool allow_fastcharge_auth) {
    return dijun_fastcharge_auth_tag(allow_fastcharge_auth);
}
#endif

static void maybe_launch_npu_runtime_probe(struct loop_state *lst) {
    if (!lst || !lst->npu_probe_pending) return;
    uint64_t now = sc_monotonic_ms();
    if (access("/dev/unix/socket/dijun/npu.v1", F_OK) != 0 && now < lst->npu_probe_deadline_ms) {
        return;
    }
    lst->npu_probe_pending = false;
    if (access("/vendor/bin/dijun_npu_RuntimeProbe", X_OK) == 0) {
        char *const npr_argv[] = {
            "/vendor/bin/dijun_npu_RuntimeProbe",
            "--socket", "/dev/unix/socket/dijun/npu.v1",
            NULL
        };
        struct daemon_spec nprsp = {
            .name = "dijun_npu_RuntimeProbe",
            .secon = "u:r:dijun_sidecar_bridge:s0",
            .uid = 0, .gid = 1000,
            .caps_mask = (1ull << CAP_SYS_NICE),
            .pass_sock_fd = -1,
            .argv = npr_argv,
        };
        (void)spawn_sidecar_daemon(&nprsp);
    }
}

static void maybe_finish_thin_modem_stage(struct dijun_prop_ctx *pctx, struct loop_state *lst) {
    if (!lst || !lst->thin_modem_pending) return;
    bool ready = lst->nvram_exited;
    int nv_rc = lst->nvram_exit_rc;
    if (!ready && pctx) {
        char vbuf[32] = { 0 };
        if (dijun_prop_get(pctx, "vendor.service.nvram_init", vbuf, sizeof(vbuf)) > 0 &&
            strcmp(vbuf, "Ready") == 0) {
            ready = true;
            nv_rc = 0;
        }
    }
    if (!ready && sc_monotonic_ms() >= lst->nvram_deadline_ms) {
        ready = true;
        nv_rc = -ETIMEDOUT;
    }
    if (!ready) return;

    lst->thin_modem_pending = false;
    if (lst->nvram_pid > 0 || lst->nvram_exited) {
        sc_log("M6: nvram_daemon rc=%d (async)", nv_rc);
        log_nvdata_key_files("M6: post_nvram_daemon", "");
    }
    if (access("/vendor/bin/hw/vendor.mediatek.hardware.nvram-service", X_OK) == 0) {
        static const gid_t nvsvc_gids[] = { 1000, 1002, 1013, 1005, 1001 };
        char *const nvsvc_argv[] = { "/vendor/bin/hw/vendor.mediatek.hardware.nvram-service", NULL };
        struct daemon_spec sp = {
            .name = "nvram-aidl",
            .secon = "u:r:dijun_sidecar_ril:s0",
            .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
            .uid = 0, .gid = 1000,
            .extra_gids = nvsvc_gids,
            .extra_gid_cnt = sizeof(nvsvc_gids) / sizeof(nvsvc_gids[0]),
            .pass_sock_fd = -1,
            .argv = nvsvc_argv,
        };
        (void)spawn_sidecar_daemon(&sp);
    }
    if (access("/vendor/bin/md_rfs", X_OK) == 0) {
        prepare_md_rfs_nvram_state();
        static const gid_t rfs_gids[] = { 1001, 1000, 1002, 1010, 1005, 1013, 3010 };
        char *const rfs_argv[] = { "/vendor/bin/md_rfs", NULL };
        struct daemon_spec sp = {
            .name = "md_rfs",
            .secon = "u:r:dijun_sidecar_ril:s0",
            .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
            .uid = 1000, .gid = 1001,
            .extra_gids = rfs_gids,
            .extra_gid_cnt = sizeof(rfs_gids) / sizeof(rfs_gids[0]),
            .caps_mask = (1ull << CAP_BLOCK_SUSPEND) | (1ull << CAP_SYS_ADMIN) |
                         (1ull << CAP_SYS_NICE) | (1ull << CAP_DAC_OVERRIDE),
            .pass_sock_fd = -1,
            .argv = rfs_argv,
        };
        (void)spawn_sidecar_daemon(&sp);
    }
    if (access("/vendor/bin/mtk_thinmd", X_OK) == 0) {
        static const gid_t tmd_gids[] = { 1001, 1000, 1007, 0, 3005 };
        char *const th_argv[] = { "/vendor/bin/mtk_thinmd", NULL };
        struct daemon_spec sp = {
            .name = "mtk_thinmd",
            .secon = "u:r:dijun_sidecar_ril:s0",
            .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
            .uid = 1000, .gid = 1001,
            .extra_gids = tmd_gids,
            .extra_gid_cnt = sizeof(tmd_gids) / sizeof(tmd_gids[0]),
            .caps_mask = (1ull << CAP_NET_ADMIN) | (1ull << CAP_SYS_ADMIN) |
                         (1ull << CAP_SYS_NICE) | (1ull << CAP_DAC_OVERRIDE),
            .pass_sock_fd = -1,
            .argv = th_argv,
        };
        (void)spawn_sidecar_daemon(&sp);
    }
    if (access("/vendor/bin/mtk_remotefsd", X_OK) == 0) {
        static const gid_t rem_gids[] = { 1000, 1021, 2000, 1007 };
        char *const rem_argv[] = { "/vendor/bin/mtk_remotefsd", NULL };
        struct daemon_spec sp = {
            .name = "mtk_remotefsd",
            .secon = "u:r:dijun_sidecar_ril:s0",
            .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
            .uid = 1000, .gid = 1000,
            .extra_gids = rem_gids,
            .extra_gid_cnt = sizeof(rem_gids) / sizeof(rem_gids[0]),
            .pass_sock_fd = -1,
            .argv = rem_argv,
        };
        (void)spawn_sidecar_daemon(&sp);
    }
}

static void launch_stage_workloads(const struct dijun_init_opts *opts, bool *w3_started,
                                   struct dijun_prop_ctx *pctx, struct loop_state *lst) {
    if (opts->stage == STAGE_S1 || opts->stage == STAGE_TIER1 || opts->stage == STAGE_TIER2) {
        /* b000032 final policy: stock sidecar batterysecret is permanently retired;
         * native OHOS /vendor/bin/open-batterysecret owns fast-charge auth. */
        if (!opts->allow_fastcharge_auth) {
            sc_log("%s (stage=%d, missing --allow-fastcharge-auth)",
                   dijun_fastcharge_auth_tag(false), (int)opts->stage);
        } else {
            sc_log("%s (stage=%d)", dijun_fastcharge_auth_tag(true), (int)opts->stage);
        }
    }

    /* R5 Day-0 fix: launch tee-supplicant + dijun_sec_fp_bridge IMMEDIATELY after
     * servicemanager is ready and BEFORE suspend_stub/thermal_stub/audio.service-aidl so
     * MiTEE + keymint.v1/gatekeeper.v1 initialize in parallel with suspend_stub (preserving
     * suspend_stub -> thermal_stub -> audio.service-aidl order untouched). */
    bool sec_fp_bridge_launched = false;
    if (opts->stage == STAGE_TIER1 || opts->stage == STAGE_TIER2) {
        if (access("/vendor/bin/tee-supplicant", X_OK) == 0) {
            char *const tee_argv[] = { "/vendor/bin/tee-supplicant", NULL };
            struct daemon_spec sp = {
                .name = "tee-supplicant",
                .secon = "u:r:dijun_sidecar_tee:s0",
                .uid = 0, .gid = 0,
                .caps_mask = (1ull << CAP_SYS_RAWIO) | (1ull << CAP_SYS_NICE),
                .pass_sock_fd = -1,
                .argv = tee_argv,
            };
            pid_t ts_pid = spawn_sidecar_daemon(&sp);
            if (ts_pid > 1) {
                publish_sidecar_pidfile("tee_supplicant.pid", ts_pid);
            }
        }
        if (access("/vendor/bin/dijun_sec_fp_bridge", X_OK) == 0) {
            char *const sec_argv[] = {
                "/vendor/bin/dijun_sec_fp_bridge",
                "--state-dir=/data/vendor/sec_bridge",
                "--no-fp",
                NULL
            };
            static const gid_t sec_fp_gids[] = {
                1112, /* user_auth_host group: RO access to 0640 hmac.key (userauth_db.bin stays 0600) */
            };
            struct daemon_spec sp = {
                .name = "dijun_sec_fp_bridge",
                .secon = "u:r:dijun_sidecar_bridge:s0",
                .uid = 0, .gid = 0,
                .extra_gids = sec_fp_gids,
                .extra_gid_cnt = sizeof(sec_fp_gids) / sizeof(sec_fp_gids[0]),
                .caps_mask = (1ull << CAP_SYS_NICE),
                .pass_sock_fd = -1,
                .argv = sec_argv,
            };
            pid_t sec_pid = spawn_sidecar_daemon(&sp);
            if (sec_pid > 1) {
                publish_sidecar_pidfile("sec_fp_bridge.pid", sec_pid);
                sec_fp_bridge_launched = true;
            }
        }
    }

    if ((opts->stage == STAGE_W3 || opts->stage == STAGE_TIER1 || opts->stage == STAGE_TIER2) &&
        w3_started && !*w3_started) {
        *w3_started = true;
        /* (a) Launch ISystemSuspend/default stub FIRST and wait up to 2s for servicemanager registration */
        launch_suspend_stub_and_wait(pctx, lst);
        /* Launch read-only virtual IThermal/default BEFORE audio.service-aidl & xring_cam_host */
        if (access("/vendor/bin/dijun_sidecar_thermal_stub", X_OK) == 0) {
            char *const th_stub_argv[] = { "/vendor/bin/dijun_sidecar_thermal_stub", NULL };
            struct daemon_spec tsp = {
                .name = "dijun_sidecar_thermal_stub",
                .secon = "u:r:dijun_sidecar_thermal:s0",
                .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
                .uid = 1000, .gid = 1000,
                .caps_mask = 0,
                .pass_sock_fd = -1,
                .argv = th_stub_argv,
            };
            (void)spawn_sidecar_daemon(&tsp);
            usleep(20000);
        }
        int vib_sock = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (vib_sock >= 0) {
            struct sockaddr_un va;
            memset(&va, 0, sizeof(va));
            va.sun_family = AF_UNIX;
            (void)unlink("/dev/socket/vibrator_audio_socket_0");
            snprintf(va.sun_path, sizeof(va.sun_path), "/dev/socket/vibrator_audio_socket_0");
            (void)bind(vib_sock, (struct sockaddr *)&va, sizeof(va));
            (void)chmod("/dev/socket/vibrator_audio_socket_0", 0666);
        }
        if (access("/vendor/bin/hw/android.hardware.audio.service-aidl", X_OK) == 0) {
            char *const aud_argv[] = { "/vendor/bin/hw/android.hardware.audio.service-aidl", NULL };
            struct daemon_spec sp = {
                .name = "audio.service-aidl",
                .secon = "u:r:dijun_sidecar_audio:s0",
                .uid = 1041, .gid = 1041,
                .caps_mask = (1ull << CAP_SYS_NICE) | (1ull << CAP_BLOCK_SUSPEND),
                .pass_sock_fd = vib_sock,
                .pass_sock_env = "ANDROID_SOCKET_vibrator_audio_socket_0",
                .argv = aud_argv,
            };
            (void)spawn_sidecar_daemon(&sp);
            if (lst) lst->audio_spawn_ms = sc_monotonic_ms();
        }
        if (vib_sock >= 0) close(vib_sock);
    }

    if (opts->stage == STAGE_TIER1 || opts->stage == STAGE_TIER2) {
        /* R14: launch_sensor_calib_and_bridge() is deferred until AFTER fast core bridges +
         * spawn_bridge_once() so its <=17s one-shot calibration wait never starves keymint.v1 /
         * gatekeeper.v1 / fp.v1 / vpu.v1 / audio.v1 / huks_service / bootevent.boot.completed! */
        if (sec_fp_bridge_launched) {
            /* Deterministic fp.v1 handoff: wait up to 400ms (while servicing property_service)
             * for keymint.v1 so unified sec_fp_bridge finishes binding keymint.v1+gatekeeper.v1+fp.v1
             * BEFORE dijun_fp_sidecar_bridge takes over fp.v1. */
            unsigned int km_wait_ms = 0u;
            (void)wait_file_ready_with_props(pctx, SIDECAR_KEYMINT_SOCK_PATH, 0, 400u, lst, &km_wait_ms);
            sc_log("tier1: keymint.v1 handoff ready=%d waited_ms=%u",
                   access(SIDECAR_KEYMINT_SOCK_PATH, F_OK) == 0 ? 1 : 0, km_wait_ms);
        }
        if (access("/vendor/bin/dijun_fp_sidecar_bridge", X_OK) == 0) {
            char *const fpb_argv[] = {
                "/vendor/bin/dijun_fp_sidecar_bridge",
                "--state-dir", "/data/vendor/sec_bridge",
                NULL
            };
            struct daemon_spec fpsp = {
                .name = "dijun_fp_sidecar_bridge",
                .secon = "u:r:dijun_sidecar_fp:s0",
                .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
                .uid = 0, .gid = 1000,
                .caps_mask = (1ull << CAP_SYS_NICE),
                .pass_sock_fd = -1,
                .argv = fpb_argv,
            };
            pid_t fpb_pid = spawn_sidecar_daemon(&fpsp);
            if (fpb_pid > 1) {
                publish_sidecar_pidfile("fp_sidecar_bridge.pid", fpb_pid);
            }
        }
        if (access("/vendor/bin/dijun_npu_bridge", X_OK) == 0) {
            char *const npu_argv[] = {
                "/vendor/bin/dijun_npu_bridge",
                "--socket", "/dev/unix/socket/dijun/npu.v1",
                "--npu-root", "/vendor/etc/npu",
                NULL
            };
            struct daemon_spec npusp = {
                .name = "dijun_npu_bridge",
                .secon = "u:r:dijun_sidecar_bridge:s0",
                .uid = 0, .gid = 1000,
                .caps_mask = (1ull << CAP_SYS_NICE),
                .pass_sock_fd = -1,
                .argv = npu_argv,
            };
            (void)spawn_sidecar_daemon(&npusp);
            if (lst && access("/vendor/bin/dijun_npu_RuntimeProbe", X_OK) == 0) {
                /* Launch dijun_npu_RuntimeProbe async once npu.v1 appears (eliminates 120..300ms serial poll) */
                lst->npu_probe_pending = true;
                lst->npu_probe_deadline_ms = sc_monotonic_ms() + 300ULL;
            }
        }
        if (access("/vendor/bin/dijun_ese_bridge", X_OK) == 0) {
            char *const ese_argv[] = { "/vendor/bin/dijun_ese_bridge", NULL };
            struct daemon_spec esesp = {
                .name = "dijun_ese_bridge",
                .secon = "u:r:dijun_sidecar_bridge:s0",
                .uid = 0, .gid = 1000,
                .caps_mask = (1ull << CAP_SYS_NICE),
                .pass_sock_fd = -1,
                .argv = ese_argv,
            };
            (void)spawn_sidecar_daemon(&esesp);
        }
        if (access("/vendor/bin/dijun_euicc_bridge", X_OK) == 0) {
            char *const eu_argv[] = { "/vendor/bin/dijun_euicc_bridge", NULL };
            struct daemon_spec eusp = {
                .name = "dijun_euicc_bridge",
                .secon = "u:r:dijun_sidecar_ril:s0",
                .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
                .uid = 0, .gid = 1001,
                .caps_mask = (1ull << CAP_SYS_NICE),
                .pass_sock_fd = -1,
                .argv = eu_argv,
            };
            (void)spawn_sidecar_daemon(&eusp);
        }
        if (access("/vendor/bin/dijun_uwb_bridge", X_OK) == 0 &&
            access("/dev/sr200", F_OK) == 0) {
            char *const uwb_argv[] = { "/vendor/bin/dijun_uwb_bridge", "--daemon", NULL };
            struct daemon_spec uwbsp = {
                .name = "dijun_uwb_bridge",
                .secon = "u:r:dijun_sidecar_bridge:s0",
                .uid = 0, .gid = 1000,
                .caps_mask = (1ull << CAP_SYS_NICE),
                .pass_sock_fd = -1,
                .argv = uwb_argv,
            };
            (void)spawn_sidecar_daemon(&uwbsp);
        }
        /* Tier 2 NLP Assist Bridge (read-only container Xiaomi NLP -> 4096 cache) */
        if (access("/vendor/bin/dijun_nlp_assist_bridge", X_OK) == 0) {
            char *const nlpa_argv[] = { "/vendor/bin/dijun_nlp_assist_bridge", NULL };
            struct daemon_spec nlpasp = {
                .name = "dijun_nlp_assist_bridge",
                .secon = "u:r:dijun_sidecar_bridge:s0",
                .uid = 0, .gid = 1000,
                .caps_mask = (1ull << CAP_SYS_NICE),
                .pass_sock_fd = -1,
                .argv = nlpa_argv,
            };
            (void)spawn_sidecar_daemon(&nlpasp);
        }
        /* baseline-T4: Prefer self-contained /vendor/lib64/mali_hybris/libGLES_mali.so bound RO from
         * host /vendor EROFS (zero /data/dijun-ext/mali_drv.erofs dependency), with legacy fallback. */
        {
            const char *mcl_blob = NULL;
            if (access("/vendor/lib64/mali_hybris/libGLES_mali.so", R_OK) == 0) {
                mcl_blob = "/vendor/lib64/mali_hybris/libGLES_mali.so";
            } else if (access("/mnt/mali_drv/lib64/egl/libGLES_mali.so", R_OK) == 0) {
                mcl_blob = "/mnt/mali_drv/lib64/egl/libGLES_mali.so";
            } else if (access("/vendor/lib64/egl/libGLES_mali.so", R_OK) == 0) {
                mcl_blob = "/vendor/lib64/egl/libGLES_mali.so";
            }
            const char *mcl_bin = NULL;
            if (access("/vendor/bin/dijun_mali_cl_daemon", X_OK) == 0) {
                mcl_bin = "/vendor/bin/dijun_mali_cl_daemon";
            } else if (access("/mnt/mali_drv/bin/dijun_mali_cl_daemon", X_OK) == 0) {
                mcl_bin = "/mnt/mali_drv/bin/dijun_mali_cl_daemon";
            }
            if (mcl_blob && mcl_bin) {
                char *const mcl_argv[] = {
                    (char *)mcl_bin,
                    "--socket", "/dev/unix/socket/dijun/mali_cl.sock",
                    "--blob", (char *)mcl_blob,
                    NULL
                };
                struct daemon_spec mclsp = {
                    .name = "dijun_mali_cl_daemon",
                    .secon = "u:r:dijun_sidecar_bridge:s0",
                    .uid = 0, .gid = 1000,
                    .caps_mask = (1ull << CAP_SYS_NICE),
                    .ld_library_path = "/vendor/lib64/mali_hybris:/mnt/mali_drv/lib64:/vendor/lib64:/system/lib64",
                    .pass_sock_fd = -1,
                    .argv = mcl_argv,
                };
                (void)spawn_sidecar_daemon(&mclsp);
            }
        }
        /* M7/W4.3 VPU Hantro VCMD/OS4 bridge inside container (tracked for crash log, stale sock cleanup & auto-restart) */
        if (lst && access("/vendor/bin/dijun_vpu_bridge", X_OK) == 0) {
            launch_dijun_vpu_bridge(lst, false);
        }
        /* M5 Graphics Allocator V2 AIDL service (required by camera provider) */
        if (access("/vendor/bin/hw/android.hardware.graphics.allocator-V2-service", X_OK) == 0) {
            char *const alloc_argv[] = {
                "/vendor/bin/hw/android.hardware.graphics.allocator-V2-service",
                NULL
            };
            char alloc_notrace_preload[256];
            (void)sidecar_compose_notrace_preload(true, NULL, DIJUN_SIDECAR_NOTRACE_SHIM_VND,
                                                  alloc_notrace_preload, sizeof(alloc_notrace_preload));
            struct daemon_spec asp = {
                .name = "allocator-V2",
                .secon = "u:r:dijun_sidecar_cam:s0",
                .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
                .uid = 1000, .gid = 1000,
                .caps_mask = 0,
                .ld_preload = alloc_notrace_preload[0] ? alloc_notrace_preload : NULL,
                .pass_sock_fd = -1,
                .argv = alloc_argv,
            };
            (void)spawn_sidecar_daemon(&asp);
        }
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
        /* CAM-S1/S2: Arm Layer-4 isolated binderfs camera provider control socket
         * BEFORE launching xring_cam_host so cam_provider.v1 is immediately ready
         * with zero cold-boot race when enable=1 / backend_mode=aidl_dual. */
        cam_prov_hook_arm_if_enabled(lst, CAM_PROV_DEFAULT_CONF_PATH);
#endif
        /* M5 Camera/ISP host inside container (non-blocking if binary absent; tracked for crash log & restart) */
        if (lst && access("/vendor/bin/xring_cam_host", X_OK) == 0) {
            launch_xring_cam_host(lst, false);
        }

        /* Optional controlled NFC bridge (non-blocking if enabled, binary present & /dev/nxp-nci ready) */
        if (opts->enable_nfc_bridge &&
            access("/vendor/bin/dijun_nfc_bridge", X_OK) == 0 &&
            access("/dev/nxp-nci", F_OK) == 0) {
            char *const nfc_argv[] = {
                "/vendor/bin/dijun_nfc_bridge",
                "--socket", "/dev/unix/socket/dijun/nfc.v1",
                "--dev", "/dev/nxp-nci",
                NULL
            };
            struct daemon_spec nsp = {
                .name = "dijun_nfc_bridge",
                .secon = "u:r:dijun_sidecar_bridge:s0",
                .uid = 0, .gid = 1000,
                .caps_mask = (1ull << CAP_SYS_NICE),
                .pass_sock_fd = -1,
                .argv = nfc_argv,
            };
            (void)spawn_sidecar_daemon(&nsp);
        }

        /* M6 Thin-Modem sequence: spawn nvram_daemon non-blocking and let maybe_finish_thin_modem_stage()
         * launch modem dependents on exit / Ready / 6s deadline without stalling face_misa.v1,
         * dijun_sidecar_bridge (audio.v1), or dijun_sensor_bridge (sensor.v1 PICKUP) by 6000ms! */
        if (has_wwan_modem_node()) {
            if (access("/vendor/bin/nvram_daemon", X_OK) == 0) {
                static const gid_t nv_gids[] = { 1000, 1001, 1010, 1005, 1002, 1013 };
                char *const nv_argv[] = { "/vendor/bin/nvram_daemon", NULL };
                struct daemon_spec sp = {
                    .name = "nvram_daemon",
                    .secon = "u:r:dijun_sidecar_ril:s0",
                    .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
                    .uid = 0, .gid = 1000,
                    .extra_gids = nv_gids,
                    .extra_gid_cnt = sizeof(nv_gids) / sizeof(nv_gids[0]),
                    .pass_sock_fd = -1,
                    .argv = nv_argv,
                };
                pid_t nv_pid = spawn_sidecar_daemon(&sp);
                if (lst) {
                    lst->nvram_pid = nv_pid;
                    lst->nvram_exited = (nv_pid <= 0);
                    lst->nvram_exit_rc = (nv_pid > 0) ? 0 : (int)nv_pid;
                    lst->nvram_deadline_ms = sc_monotonic_ms() + 6000ULL;
                    lst->thin_modem_pending = true;
                }
            } else if (lst) {
                lst->nvram_exited = true;
                lst->thin_modem_pending = true;
                maybe_finish_thin_modem_stage(pctx, lst);
            }
            /* mtkfusionrild is launched lazily by maybe_launch_mtkfusionrild() once state=6 + wwanD0MIPC2 are ready */
        } else {
            sc_log("tier1: /dev/wwan* absent; Thin-Modem daemons skipped, keeping dijun_ril_bridge fallback");
        }

        /* Always keep dijun_ril_bridge running (degrades gracefully to DIJUN_BACKEND_UNAVAILABLE) */
        if (access("/vendor/bin/dijun_ril_bridge", X_OK) == 0) {
            char *const ril_argv[] = { "/vendor/bin/dijun_ril_bridge", NULL };
            struct daemon_spec sp = {
                .name = "dijun_ril_bridge",
                .secon = "u:r:dijun_ril_bridge:s0",
                .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
                .uid = 0, .gid = 0,
                .caps_mask = (1ull << CAP_NET_ADMIN) | (1ull << CAP_NET_RAW) | (1ull << CAP_SYS_NICE),
                .pass_sock_fd = -1,
                .argv = ril_argv,
            };
            (void)spawn_sidecar_daemon(&sp);
        }

        /* R8-r10 Stage 1B (P1-2): Conditional Layer-4 zero-resident socket activation for
         * Track A Face2D Misa TA (/dev/unix/socket/dijun/face_misa.v1, 0660 root:1114).
         * When private Track A config (/vendor/etc/face_auth/misa_sidecar.conf) and TA/binary
         * are present, dijun_sidecar_init pre-binds & listens on face_misa.v1 and spawns
         * dijun_misa_probe --serve --adopt-fd --idle-exit ONLY on client connect() (0 resident
         * worker & 0 wakeups when idle). Absent private config -> zero socket, zero side effects. */
        if (misa_probe_should_spawn_paths(SIDECAR_MISA_PROBE_BIN,
                                          SIDECAR_MISA_TA_PATH,
                                          DIJUN_SC_SOCK_DIR) &&
            misa_track_a_conf_enabled_path(SIDECAR_MISA_CONF_PATH)) {
            int mfd = misa_open_listen_socket_at(SIDECAR_MISA_SOCK_PATH, true);
            if (mfd >= 0 && lst) {
                lst->misa_listen_fd = mfd;
                lst->misa_track_a_armed = true;
                misa_arm_listen_epoll(lst);
                sc_log("tier1: Layer-4 socket-activation armed sock=%s fd=%d (0 resident worker)",
                       SIDECAR_MISA_SOCK_PATH, mfd);
            } else {
                if (mfd >= 0) close(mfd);
                sc_log("tier1: warn Layer-4 face_misa.v1 bind failed rc=%d (continuing)", mfd);
            }
        }

        /* Wave B-13 Plan 1: Conditional Layer-4 zero-resident socket activation for
         * offline OCR (/dev/unix/socket/dijun/ocr.v1). Pre-binds & listens ONLY when
         * Bionic worker, /odm/lib64/libocr_api.so, and plaintext ocr_aio are present.
         * Absent ocr_aio (CLEAN builds) -> zero socket, zero worker, zero side effects. */
        {
            const char *ocr_model = ocr_resolve_model_path(SIDECAR_OCR_MODEL_PRIMARY,
                                                           SIDECAR_OCR_MODEL_VENDOR,
                                                           SIDECAR_OCR_MODEL_SHARED);
            if (ocr_model &&
                ocr_worker_should_arm_paths(SIDECAR_OCR_WORKER_BIN,
                                            SIDECAR_OCR_API_LIB_PATH,
                                            ocr_model,
                                            DIJUN_SC_SOCK_DIR)) {
                int ofd = ocr_open_listen_socket_at(SIDECAR_OCR_SOCK_PATH);
                if (ofd >= 0 && lst) {
                    lst->ocr_listen_fd = ofd;
                    lst->ocr_armed = true;
                    ocr_arm_listen_epoll(lst);
                    sc_log("tier1: Layer-4 OCR socket-activation armed sock=%s fd=%d model=%s",
                           SIDECAR_OCR_SOCK_PATH, ofd, ocr_model);
                } else {
                    if (ofd >= 0) close(ofd);
                    sc_log("tier1: warn Layer-4 ocr.v1 bind failed rc=%d (continuing)", ofd);
                }
            }
        }
    }

    ensure_dijun_socket_perms();
}

/* Stage S4-W1: Manage on-demand Sidecar adapter strictly via lstat() (ZERO connect()
 * from dijun_sidecar_init domain, avoiding (dijun_sidecar_init, dijun_anco_freezer_daemon,
 * unix_stream_socket, connectto) SELinux DENY under Enforcing=1). Tracks full (dev, ino, ctime)
 * socket identity so F2FS/ext4/tmpfs inode reuse on broker restart NEVER triggers permanent blackout,
 * and skips crash-backoff when clean exit(0) is followed by a brand-new host_ctl.sock identity.
 * Also performs one-shot post-fs-data boot_id verification once pin_state appears (zero ongoing I/O). */
static void maybe_manage_mitee_pay_adapter(struct loop_state *lst) {
    if (!lst) return;
    if (!lst->mpay_boot_id_post_fs_verified) {
        struct stat pst;
        if (lstat(DIJUN_HOST_MITEE_PAY_PIN_STATE_DIR, &pst) == 0 && S_ISDIR(pst.st_mode)) {
            if (dijun_publish_mpay_boot_id(DIJUN_HOST_MITEE_PAY_SHARED_DIR, NULL) == 0) {
                lst->mpay_boot_id_post_fs_verified = true;
            }
        }
    }
    if (!lst->workloads_done) return;
    struct stat st;
    struct dijun_sock_ident cur_id;
    bool sock_present = (lstat(DIJUN_HOST_MITEE_PAY_CTL_SOCK, &st) == 0 &&
                         dijun_mpay_sock_ident_from_stat(&st, &cur_id));
    if (!sock_present) {
        if (lst->mpay_adapter_pid > 0) {
            (void)kill(lst->mpay_adapter_pid, SIGTERM);
        }
        lst->mpay_adapter_restarts = 0;
        lst->mpay_adapter_last_exit_abnormal = false;
        memset(&lst->mpay_ctl_sock, 0, sizeof(lst->mpay_ctl_sock));
        memset(&lst->mpay_dead_sock, 0, sizeof(lst->mpay_dead_sock));
        return;
    }
    if (dijun_mpay_sock_ident_equal(&cur_id, &lst->mpay_dead_sock)) {
        return;
    }
    if (lst->mpay_adapter_pid > 0) return;
    bool fresh_sock_ident = !dijun_mpay_sock_ident_equal(&cur_id, &lst->mpay_ctl_sock);
    if (fresh_sock_ident) {
        lst->mpay_adapter_restarts = 0;
        lst->mpay_adapter_last_exit_abnormal = false;
    }
    if (lst->mpay_adapter_restarts >= SIDECAR_MPAY_MAX_RESTARTS) return;
    if (access(DIJUN_HOST_MITEE_PAY_ADAPTER_BIN, X_OK) != 0) return;
    uint64_t now = sc_monotonic_ms();
    if ((!fresh_sock_ident || lst->mpay_adapter_last_exit_abnormal) &&
        lst->mpay_adapter_last_exit_ms > 0 && now >= lst->mpay_adapter_last_exit_ms &&
        (now - lst->mpay_adapter_last_exit_ms) < 2000ULL) {
        return;
    }
    char *const mp_argv[] = {
        DIJUN_HOST_MITEE_PAY_ADAPTER_BIN,
        "--socket", DIJUN_HOST_MITEE_PAY_UPSTREAM_SOCK,
        "--odm-bin-dir", "/odm/bin",
        "--watch-host-ctl", DIJUN_HOST_MITEE_PAY_CTL_SOCK,
        "--state-dir", "/data/vendor/dijun_mitee_pay/state",
        "--idle-reap-ms", "60000",
        NULL
    };
    struct daemon_spec msp = {
        .name = "dijun_mitee_pay_sidecar_adapter",
        .secon = "u:r:dijun_sidecar_bridge:s0",
        .uid = 0, .gid = 1000,
        .caps_mask = 0,
        .pass_sock_fd = -1,
        .argv = mp_argv,
        .own_pgrp = true,
    };
    pid_t pid = spawn_sidecar_daemon(&msp);
    if (pid > 0) {
        lst->mpay_adapter_pid = pid;
        lst->mpay_ctl_sock = cur_id;
        memset(&lst->mpay_dead_sock, 0, sizeof(lst->mpay_dead_sock));
        sc_log("S4-W1: spawned on-demand dijun_mitee_pay_sidecar_adapter pid=%d", (int)pid);
    }
}

/* W6 P0-02: Supervise Bionic PIE dijun_spatializer_worker and dijun_ht_daemon strictly inside
 * Sidecar AFTER step6_pivot_root() where /system/bin/linker64, /vendor/lib64/soundfx/libswspatializeraidl.so,
 * and /odm/etc/spatial_dap/dax-default-spatializer.xml are natively visible. */
static bool sidecar_bionic_spatializer_assets_ready(void) {
    bool has_linker = (access("/system/bin/linker64", X_OK) == 0) ||
                      (access("/apex/com.android.runtime/bin/linker64", X_OK) == 0);
    bool has_lib = (access(DIJUN_SIDECAR_SPATIALIZER_LIB, R_OK) == 0);
    bool has_xml = (access(DIJUN_SIDECAR_SPATIALIZER_XML, R_OK) == 0) ||
                   (access("/vendor/etc/spatial_dap/dax-default-spatializer.xml", R_OK) == 0);
    return has_linker && has_lib && has_xml;
}

static void maybe_manage_spatializer_and_ht(struct loop_state *lst) {
    if (!lst || !lst->workloads_done || !lst->bridge_started) return;

    if (!lst->spatializer_desired) {
        if (lst->ht_daemon_pid > 0) {
            (void)kill(lst->ht_daemon_pid, SIGTERM);
        }
        if (lst->spat_worker_pid > 0) {
            (void)kill(lst->spat_worker_pid, SIGTERM);
        }
        return;
    }

    if (!sidecar_bionic_spatializer_assets_ready()) {
        if (!lst->spatializer_asset_warned) {
            lst->spatializer_asset_warned = true;
            sc_log("W6-P0-02: Bionic spatializer runtime assets incomplete (linker/lib/xml); skipping launch");
        }
        return;
    }

    uint64_t now = sc_monotonic_ms();
    if (lst->spat_worker_pid <= 0 &&
        lst->spat_worker_restarts < SIDECAR_SPAT_MAX_RESTARTS &&
        access("/vendor/bin/dijun_spatializer_worker", X_OK) == 0) {
        if (lst->spat_worker_last_exit_ms == 0ULL ||
            (now >= lst->spat_worker_last_exit_ms && (now - lst->spat_worker_last_exit_ms) >= 2000ULL)) {
            const char *xml_arg = (access(DIJUN_SIDECAR_SPATIALIZER_XML, R_OK) == 0)
                                      ? DIJUN_SIDECAR_SPATIALIZER_XML
                                      : "/vendor/etc/spatial_dap/dax-default-spatializer.xml";
            char *const sp_argv[] = {
                "/vendor/bin/dijun_spatializer_worker",
                "--sock", DIJUN_SIDECAR_SPATIALIZER_SOCK,
                "--audio-sock", DIJUN_SC_SOCK_DIR "/audio.v1",
                "--lib", DIJUN_SIDECAR_SPATIALIZER_LIB,
                "--xml", (char *)xml_arg,
                NULL
            };
            struct daemon_spec sp = {
                .name = "dijun_spatializer_worker",
                .secon = "u:r:dijun_sidecar_bridge:s0",
                .uid = 0, .gid = 1000,
                .caps_mask = (1ull << CAP_SYS_NICE),
                .pass_sock_fd = -1,
                .argv = sp_argv,
            };
            pid_t pid = spawn_sidecar_daemon(&sp);
            if (pid > 0) {
                lst->spat_worker_pid = pid;
                sc_log("W6-P0-02: spawned post-pivot Bionic dijun_spatializer_worker pid=%d", (int)pid);
                ensure_dijun_socket_perms();
            }
        }
    }

    if (lst->spat_worker_pid > 0 &&
        lst->ht_daemon_pid <= 0 &&
        lst->ht_daemon_restarts < SIDECAR_HT_MAX_RESTARTS &&
        access("/vendor/bin/dijun_ht_daemon", X_OK) == 0) {
        if (lst->ht_daemon_last_exit_ms == 0ULL ||
            (now >= lst->ht_daemon_last_exit_ms && (now - lst->ht_daemon_last_exit_ms) >= 2000ULL)) {
            char *const ht_argv[] = {
                "/vendor/bin/dijun_ht_daemon",
                "--sock", DIJUN_SIDECAR_HT_SOCK,
                "--spat-sock", DIJUN_SIDECAR_SPATIALIZER_SOCK,
                NULL
            };
            struct daemon_spec hsp = {
                .name = "dijun_ht_daemon",
                .secon = "u:r:dijun_sidecar_bridge:s0",
                .uid = 0, .gid = 1000,
                .caps_mask = (1ull << CAP_SYS_NICE),
                .pass_sock_fd = -1,
                .argv = ht_argv,
            };
            pid_t pid = spawn_sidecar_daemon(&hsp);
            if (pid > 0) {
                lst->ht_daemon_pid = pid;
                sc_log("W6-P0-02: spawned post-pivot Bionic dijun_ht_daemon pid=%d", (int)pid);
                ensure_dijun_socket_perms();
            }
        }
    }
}

/* Wave H4 B-11: Supervise isolated Bionic PIE dijun_seaaudio_worker inside Sidecar.
 * Reuses u:r:dijun_sidecar_bridge:s0 (zero new SELinux domain, zero neverallow delta).
 * Uses exponential backoff capped at 2500 ms so kill -9 recovers inside the 3 s SLA. */
static void maybe_manage_seaaudio_worker(struct loop_state *lst) {
    if (!lst || !lst->workloads_done || !lst->bridge_started) return;
    if (!lst->seaaudio_desired) {
        if (lst->sea_worker_pid > 0) {
            (void)kill(lst->sea_worker_pid, SIGTERM);
        }
        return;
    }
    bool has_linker = (access("/system/bin/linker64", X_OK) == 0) ||
                      (access("/apex/com.android.runtime/bin/linker64", X_OK) == 0);
    bool has_bin = (access(DIJUN_SEAAUDIO_WORKER_BIN, X_OK) == 0);
    bool has_lib = (access(DIJUN_SEAAUDIO_LIB_DEFAULT, R_OK) == 0);
    if (!has_linker || !has_bin || !has_lib) {
        if (!lst->seaaudio_asset_warned) {
            lst->seaaudio_asset_warned = true;
            sc_log("B11: seaaudio runtime assets incomplete (linker/bin/lib); Track A fallback stays active");
        }
        return;
    }
    if (lst->sea_worker_pid > 0 || lst->sea_worker_restarts >= SIDECAR_SEA_MAX_RESTARTS) return;
    uint64_t now = sc_monotonic_ms();
    uint64_t backoff = lst->sea_worker_backoff_ms ? lst->sea_worker_backoff_ms : 200ULL;
    if (lst->sea_worker_last_exit_ms != 0ULL && now >= lst->sea_worker_last_exit_ms &&
        (now - lst->sea_worker_last_exit_ms) < backoff) {
        return;
    }
    char *const sea_argv[] = {
        DIJUN_SEAAUDIO_WORKER_BIN,
        "--sock", DIJUN_SEAAUDIO_SOCK_PATH,
        "--lib", DIJUN_SEAAUDIO_LIB_DEFAULT,
        "--model", DIJUN_SEAAUDIO_MODEL_DEFAULT,
        NULL
    };
    struct daemon_spec sp = {
        .name = "dijun_seaaudio_worker",
        .secon = "u:r:dijun_sidecar_bridge:s0",
        .uid = 0, .gid = 1000,
        .caps_mask = 0ULL,
        .pass_sock_fd = -1,
        .argv = sea_argv,
    };
    pid_t pid = spawn_sidecar_daemon(&sp);
    if (pid > 0) {
        lst->sea_worker_pid = pid;
        sc_log("B11: spawned isolated dijun_seaaudio_worker pid=%d", (int)pid);
        ensure_dijun_socket_perms();
    }
}

static void spawn_bridge_once(struct loop_state *st) {
    if (!st || st->bridge_started) return;
    char stage_arg[32];
    snprintf(stage_arg, sizeof(stage_arg), "--stage=%d", (int)st->opts->stage);
    bool audio_only = (st->opts->stage == STAGE_TIER1 || st->opts->stage == STAGE_TIER2);
    char *const br_argv[] = {
        "/vendor/bin/dijun_sidecar_bridge",
        stage_arg,
        audio_only ? "--audio-only" : NULL,
        NULL
    };
    struct daemon_spec br = {
        .name = "dijun_sidecar_bridge",
        .secon = "u:r:dijun_sidecar_bridge:s0",
        .uid = 0, .gid = 1000,
        .pass_sock_fd = -1,
        .argv = br_argv,
    };
    st->bridge_started = true;
    (void)spawn_sidecar_daemon(&br);
    ensure_dijun_socket_perms();
}

static void on_prop_changed(const char *key, const char *val, void *user) {
    struct loop_state *st = (struct loop_state *)user;
    sc_log("prop_set: %s=%s", key, val);
    if (strcmp(key, "servicemanager.ready") == 0 && strcmp(val, "true") == 0) {
        if (st) st->sm_ready_prop_seq++;
        if (st && !st->workloads_started) {
            st->workloads_started = true;
            launch_stage_workloads(st->opts, &st->w3_started, st->pctx, st);
            st->workloads_done = true;
        }
        /* R15: Guard bridge_started with workloads_done so re-entrant servicemanager.ready
         * from vndbinder inside launch_suspend_stub_and_wait() NEVER jumps ahead of core
         * bridges, and defer launch_sensor_calib_and_bridge() strictly to top-level epoll loop! */
        if (st && st->workloads_done && !st->bridge_started) {
            if (st->w3_started) {
                /* Wait only remaining delta up to 250ms since audio.service-aidl spawn */
                uint64_t now_ms = sc_monotonic_ms();
                uint64_t elapsed = (st->audio_spawn_ms > 0ULL && now_ms >= st->audio_spawn_ms)
                                       ? (now_ms - st->audio_spawn_ms) : 0ULL;
                if (elapsed < 250ULL) {
                    usleep((useconds_t)((250ULL - elapsed) * 1000ULL));
                }
            }
            spawn_bridge_once(st);
        }
    } else if (strcmp(key, "vendor.modem.fw.loaded") == 0 && strcmp(val, "1") == 0) {
        if (st && !st->mdl_started) {
            st->mdl_started = true;
            if (access("/vendor/bin/mdl_coll", X_OK) == 0) {
                static const gid_t mdl_gids[] = { 1000, 1007, 1001 };
                char *const mdl_argv[] = { "/vendor/bin/mdl_coll", NULL };
                struct daemon_spec sp = {
                    .name = "mdl_coll",
                    .secon = "u:r:dijun_sidecar_ril:s0",
                    .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
                    .uid = 1000, .gid = 1007,
                    .extra_gids = mdl_gids,
                    .extra_gid_cnt = sizeof(mdl_gids) / sizeof(mdl_gids[0]),
                    .pass_sock_fd = -1,
                    .argv = mdl_argv,
                };
                (void)spawn_sidecar_daemon(&sp);
            }
            if (access("/vendor/bin/sap_log", X_OK) == 0) {
                static const gid_t sap_gids[] = { 1000, 1007 };
                char *const sap_argv[] = { "/vendor/bin/sap_log", NULL };
                struct daemon_spec sp = {
                    .name = "sap_log",
                    .secon = "u:r:dijun_sidecar_ril:s0",
                    .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
                    .uid = 1000, .gid = 1007,
                    .extra_gids = sap_gids,
                    .extra_gid_cnt = sizeof(sap_gids) / sizeof(sap_gids[0]),
                    .pass_sock_fd = -1,
                    .argv = sap_argv,
                };
                (void)spawn_sidecar_daemon(&sp);
            }
        }
    } else if (strcmp(key, "vendor.ril.me_nv_recovery") == 0 && strcmp(val, "1") == 0) {
        if (has_wwan_modem_node()) {
            if (access("/vendor/bin/nvram_daemon", X_OK) == 0) {
                static const gid_t nv_gids[] = { 1000, 1001, 1010, 1005, 1002, 1013 };
                char *const nvr_argv[] = { "/vendor/bin/nvram_daemon", "-recovery", "1", NULL };
                struct daemon_spec sp = {
                    .name = "nvram_restore",
                    .secon = "u:r:dijun_sidecar_ril:s0",
                    .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
                    .uid = 0, .gid = 1000,
                    .extra_gids = nv_gids,
                    .extra_gid_cnt = sizeof(nv_gids) / sizeof(nv_gids[0]),
                    .pass_sock_fd = -1,
                    .argv = nvr_argv,
                };
                (void)spawn_sidecar_daemon(&sp);
            }
            if (access("/vendor/bin/md_rfs", X_OK) == 0) {
                prepare_md_rfs_nvram_state();
                static const gid_t rfs_gids[] = { 1001, 1000, 1002, 1010, 1005, 1013, 3010 };
                char *const rfsr_argv[] = { "/vendor/bin/md_rfs", "-recovery", "1", NULL };
                struct daemon_spec sp = {
                    .name = "md_rfs_recovery",
                    .secon = "u:r:dijun_sidecar_ril:s0",
                    .fallback_secon = "u:r:dijun_sidecar_bridge:s0",
                    .uid = 1000, .gid = 1001,
                    .extra_gids = rfs_gids,
                    .extra_gid_cnt = sizeof(rfs_gids) / sizeof(rfs_gids[0]),
                    .caps_mask = (1ull << CAP_BLOCK_SUSPEND) | (1ull << CAP_SYS_ADMIN) |
                                 (1ull << CAP_SYS_NICE) | (1ull << CAP_DAC_OVERRIDE),
                    .pass_sock_fd = -1,
                    .argv = rfsr_argv,
                };
                (void)spawn_sidecar_daemon(&sp);
            }
        }
    } else if (strcmp(key, DIJUN_SPATIALIZER_ENABLE_PROP) == 0) {
        if (st) {
            bool want = (strcmp(val, "0") != 0 && strcmp(val, "false") != 0);
            st->spatializer_desired = want;
            if (want) {
                st->spat_worker_restarts = 0;
                st->ht_daemon_restarts = 0;
                st->spatializer_asset_warned = false;
            }
        }
    }
}

static int parse_args(int argc, char **argv, struct dijun_init_opts *opts) {
    return dijun_parse_init_args(argc, argv, opts);
}

#ifndef DIJUN_SIDECAR_INIT_HOST_TEST
int main(int argc, char **argv) {
    umask(0022);
    struct dijun_init_opts opts;
    if (parse_args(argc, argv, &opts) != 0) {
        fprintf(stderr, "Usage: %s [--stage=s0|s1|w3|tier1|tier2] [--erofs=PATH] [--cam-erofs=PATH] [--modem-erofs=PATH] [--npu-erofs=PATH] [--uwb-erofs=PATH] [--allow-fastcharge-auth] [--enable-nfc-bridge] [--dry-run] [--version]\n",
                argv[0]);
        return 2;
    }
    if (opts.show_version) {
        printf("%s\n", SIDECAR_BUILD_ID);
        return 0;
    }

    signal(SIGTERM, sig_handler);
    signal(SIGINT, sig_handler);
    signal(SIGPIPE, SIG_IGN);

    char slot_suffix[16];
    detect_slot_suffix(slot_suffix, sizeof(slot_suffix));
    sc_log("booting %s stage=%d slot=%s fastcharge_auth=%d dry_run=%d",
           SIDECAR_BUILD_ID, (int)opts.stage, slot_suffix,
           (int)opts.allow_fastcharge_auth, (int)opts.dry_run);

    if (opts.dry_run) {
        struct bpf_insn insns[DIJUN_BPF_MAX_INSNS];
        size_t cnt = dijun_bpf_devcg_build(NULL, insns, DIJUN_BPF_MAX_INSNS);
        int card0_res = dijun_bpf_devcg_eval(insns, cnt, BPF_DEVCG_DEV_CHAR, 226, 0, 2);
        int snd_res   = dijun_bpf_devcg_eval(insns, cnt, BPF_DEVCG_DEV_CHAR, 116, 16, 2);
        printf("DRY_RUN_OK build=%s stage=%d fastcharge_guard=%s bpf_insns=%zu card0_allow=%d snd_allow=%d\n",
               SIDECAR_BUILD_ID, (int)opts.stage,
               opts.allow_fastcharge_auth ? "ENABLED" : "BLOCKED_500MA_SAFE",
               cnt, card0_res, snd_res);
        return (card0_res == 0 && snd_res == 1) ? 0 : 1;
    }

    int rc = verify_shared_init_namespaces();
    if (rc != 0) return 10;

    rc = step1_cgroup_v1_and_mount_ns();
    if (rc != 0) return 11;

    uint32_t binderfs_major = 0;
    bool nvram_tmpfs_ready = false;
    rc = step3_to_5_assemble_rootfs(&opts, slot_suffix, &binderfs_major, &nvram_tmpfs_ready);
    if (rc != 0) return 12;

    rc = step2_cgroup2_bpf_guard(binderfs_major, opts.enable_nfc_bridge);
    if (rc != 0) return 13;

    rc = step6_pivot_root();
    if (rc != 0) return 14;
    publish_sidecar_pidfile("sidecar_init.pid", getpid());

    struct dijun_prop_ctx pctx;
    rc = step7_properties_init(&pctx, slot_suffix, nvram_tmpfs_ready);
    if (rc != 0) return 15;

    /* Step 8: Dual servicemanager/vndservicemanager + optional hwservicemanager */
    char *const sm1_argv[] = { "/system/bin/servicemanager", NULL };
    char *const vnd_argv_native[] = { "/vendor/bin/vndservicemanager", "/dev/vndbinder", NULL };
    char *const vnd_argv_sm[] = { "/system/bin/servicemanager", "/dev/vndbinder", NULL };
    char sm_sys_preload[384];
    char sm_vnd_preload[256];
    (void)sidecar_compose_notrace_preload(false, DIJUN_SIDECAR_SELINUX_SHIM_SO,
                                          DIJUN_SIDECAR_NOTRACE_SHIM_SYS,
                                          sm_sys_preload, sizeof(sm_sys_preload));
    (void)sidecar_compose_notrace_preload(true, NULL, DIJUN_SIDECAR_NOTRACE_SHIM_VND,
                                          sm_vnd_preload, sizeof(sm_vnd_preload));
    struct daemon_spec sm1 = {
        .name = "servicemanager(binder)",
        .secon = "u:r:dijun_sidecar_sm:s0",
        .uid = 1000, .gid = 1000,
        .caps_mask = (1ull << CAP_SYS_NICE),
        .ld_preload = sm_sys_preload[0] ? sm_sys_preload : DIJUN_SIDECAR_SELINUX_SHIM_SO,
        .pass_sock_fd = -1,
        .argv = sm1_argv,
    };
    struct daemon_spec sm2 = sm1;
    sm2.name = "vndservicemanager";
    {
        struct stat vst;
        bool has_reg_vndsm = (lstat("/vendor/bin/vndservicemanager", &vst) == 0 &&
                              S_ISREG(vst.st_mode) &&
                              access("/vendor/bin/vndservicemanager", X_OK) == 0);
        sm2.argv = has_reg_vndsm ? vnd_argv_native : vnd_argv_sm;
        if (has_reg_vndsm) {
            sm2.ld_preload = sm_vnd_preload[0] ? sm_vnd_preload : NULL;
        }
    }
    (void)spawn_sidecar_daemon(&sm1);
    (void)spawn_sidecar_daemon(&sm2);
    {
        const char *hwsm_bin = find_sidecar_hwservicemanager_bin();
        if (hwsm_bin != NULL) {
            char *const hwsm_argv[] = { (char *)hwsm_bin, NULL };
            struct daemon_spec sm3 = sm1;
            sm3.name = "hwservicemanager";
            sm3.argv = hwsm_argv;
            if (strncmp(hwsm_bin, "/vendor/", 8u) == 0 || strncmp(hwsm_bin, "/odm/", 5u) == 0) {
                sm3.ld_preload = sm_vnd_preload[0] ? sm_vnd_preload : NULL;
            }
            (void)spawn_sidecar_daemon(&sm3);
        }
    }

    ensure_dijun_socket_perms();

    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return 16;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = pctx.sock_std;
    (void)epoll_ctl(ep, EPOLL_CTL_ADD, pctx.sock_std, &ev);
    ev.data.fd = pctx.sock_sys;
    (void)epoll_ctl(ep, EPOLL_CTL_ADD, pctx.sock_sys, &ev);

    /* Start dijun_sidecar_bridge after workloads/audio.service-aidl for audio-enabled stages */
    struct loop_state lst = {
        .opts = &opts,
        .pctx = &pctx,
        .ep_fd = ep,
        .bridge_started = false,
        .workloads_started = false,
        .workloads_done = false,
        .w3_started = false,
        .mdl_started = false,
        .npu_probe_pending = false,
        .npu_probe_deadline_ms = 0,
        .thin_modem_pending = false,
        .nvram_exited = false,
        .nvram_exit_rc = 0,
        .nvram_pid = -1,
        .nvram_deadline_ms = 0,
        .audio_spawn_ms = 0,
        .sock_perm_burst_until_ms = 0,
        .last_periodic_dev_sync_ms = 0,
        .last_periodic_sock_perm_ms = 0,
        .suspend_stub_started = false,
        .suspend_stub_pid = -1,
        .suspend_stub_restarts = 0,
        .suspend_stub_last_exit_ms = 0,
        .rild_pid = -1,
        .rild_restarts = 0,
        .rild_last_exit_ms = 0,
        .netdagent_pid = -1,
        .netdagent_restarts = 0,
        .netdagent_last_exit_ms = 0,
        .cam_pid = -1,
        .cam_restarts = 0,
        .cam_last_exit_ms = 0,
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
        .cam_prov_ep_fd = ep,
        .cam_prov_active_ep_fd = -1,
#endif
        .vpu_pid = -1,
        .vpu_restarts = 0,
        .vpu_start_ms = 0,
        .vpu_last_exit_ms = 0,
        .sensor_calib_launched = false,
        .sensor_calib_pid = -1,
        .sensor_bridge_started = false,
        .sensor_bridge_pending_restart = false,
        .sensor_bridge_pid = -1,
        .sensor_bridge_restarts = 0,
        .sensor_bridge_total_restarts = 0,
        .sensor_bridge_start_ms = 0,
        .sensor_bridge_last_exit_ms = 0,
        .sensor_bridge_last_exit_code = -1,
        .sensor_bridge_last_term_sig = 0,
        .sensor_bridge_last_uptime_ms = 0,
        .sensor_bridge_sigill_streak = 0,
        .gnss_pid = -1,
        .gnss_restarts = 0,
        .gnss_last_exit_ms = 0,
        .mpay_adapter_pid = -1,
        .mpay_adapter_restarts = 0,
        .mpay_adapter_last_exit_ms = 0,
        .mpay_adapter_last_exit_abnormal = false,
        .mpay_boot_id_post_fs_verified = false,
        .mpay_ctl_sock = { 0 },
        .mpay_dead_sock = { 0 },
        .spatializer_desired = true,
        .spatializer_asset_warned = false,
        .spat_worker_pid = -1,
        .spat_worker_restarts = 0,
        .spat_worker_last_exit_ms = 0,
        .ht_daemon_pid = -1,
        .ht_daemon_restarts = 0,
        .ht_daemon_last_exit_ms = 0,
        .seaaudio_desired = true,
        .seaaudio_asset_warned = false,
        .sea_worker_pid = -1,
        .sea_worker_restarts = 0,
        .sea_worker_last_exit_ms = 0,
        .sea_worker_backoff_ms = 200ULL,
        .misa_track_a_armed = false,
        .misa_ep_registered = false,
        .misa_listen_fd = -1,
        .misa_worker_pid = -1,
        .misa_consec_crashes = 0,
        .misa_last_exit_ms = 0,
        .misa_backoff_until_ms = 0,
        .ocr_armed = false,
        .ocr_ep_registered = false,
        .ocr_listen_fd = -1,
        .ocr_worker_pid = -1,
        .ocr_consec_crashes = 0,
        .ocr_last_exit_ms = 0,
        .ocr_backoff_until_ms = 0,
    };
    if (opts.stage == STAGE_S1) {
        spawn_bridge_once(&lst);
    }
    sc_log("SIDECAR_INIT_READY=1 pid=%d stage=%d", (int)getpid(), (int)opts.stage);

    unsigned idle_ticks = 0;
    while (!g_stop) {
        struct epoll_event events[8];
        int ep_timeout_ms = 100;
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
        ep_timeout_ms = cam_prov_hook_epoll_timeout_ms(&lst);
#endif
        int n = epoll_wait(ep, events, 8, ep_timeout_ms);
        if (n < 0) {
            if (errno != EINTR) {
                sc_log("epoll_wait error errno=%d, backing off", errno);
                usleep(100000);
            }
            n = 0;
        }
        for (int i = 0; i < n; i++) {
            int lfd = events[i].data.fd;
            if (lst.misa_track_a_armed && lst.misa_listen_fd >= 0 && lfd == lst.misa_listen_fd) {
                misa_activate_worker_on_demand(&lst);
            } else if (lst.ocr_armed && lst.ocr_listen_fd >= 0 && lfd == lst.ocr_listen_fd) {
                ocr_activate_worker_on_demand(&lst);
            } else {
                drain_prop_listener_nonblock(&pctx, lfd, &lst);
            }
        }
        if (!lst.workloads_started &&
            (opts.stage == STAGE_W3 || opts.stage == STAGE_TIER1 || opts.stage == STAGE_TIER2)) {
            idle_ticks++;
            if (idle_ticks >= 3u) {
                sc_log("SIDECAR_WORKLOAD_FALLBACK_START=1 stage=%d", (int)opts.stage);
                lst.workloads_started = true;
                launch_stage_workloads(&opts, &lst.w3_started, &pctx, &lst);
                lst.workloads_done = true;
                if (!lst.bridge_started) {
                    if (lst.w3_started) usleep(300000);
                    spawn_bridge_once(&lst);
                }
            }
        } else if (!lst.bridge_started && lst.workloads_done) {
            idle_ticks++;
            if (idle_ticks >= 3u) {
                spawn_bridge_once(&lst);
            }
        }
        /* R15: Run one-shot sensor calib + sensor_bridge strictly at top-level AFTER all fast
         * core bridges (audio/keymint/gatekeeper/fp/vpu/cam/ril) are already live! */
        if (lst.workloads_done && lst.bridge_started && !lst.sensor_bridge_started &&
            (opts.stage == STAGE_TIER1 || opts.stage == STAGE_TIER2)) {
            launch_sensor_calib_and_bridge(&pctx, &lst);
        }
        /* Service camera provider state machine FIRST so 10ms STARTING/PREWARM ticks
         * are never jittered by periodic /sys + /dev housekeeping rescans. */
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
        cam_prov_hook_tick(&lst);
        bool cam_fast_trans = (lst.cam_prov_armed && ep_timeout_ms < 50);
#else
        bool cam_fast_trans = false;
#endif
        maybe_launch_npu_runtime_probe(&lst);
        maybe_finish_thin_modem_stage(&pctx, &lst);
        uint64_t loop_now_ms = sc_monotonic_ms();
        if (sidecar_periodic_sync_due(loop_now_ms, &lst.last_periodic_dev_sync_ms, 1000ULL, cam_fast_trans)) {
            sync_dynamic_wwan_nodes();
            sync_dynamic_cam_v4l_nodes();
            sync_dynamic_shub_nodes();
        }
        if (!cam_fast_trans) {
            sync_dynamic_audio_nodes();
        }
        maybe_promote_userauth_ro_bind();
        maybe_restart_suspend_stub(&lst);
        maybe_launch_netdagent(&lst);
        maybe_launch_mtkfusionrild(&lst);
        maybe_restart_xring_cam_host(&lst);
        maybe_restart_dijun_vpu_bridge(&lst);
        maybe_launch_gnss_runner(&lst);
        maybe_restart_sensor_bridge(&lst);
        maybe_manage_mitee_pay_adapter(&lst);
        maybe_manage_spatializer_and_ht(&lst);
        maybe_manage_seaaudio_worker(&lst);
        maybe_manage_misa_activation(&lst);
        maybe_manage_ocr_activation(&lst);
        uint64_t perm_iv = (loop_now_ms < lst.sock_perm_burst_until_ms) ? 100ULL : 1000ULL;
        if (sidecar_periodic_sync_due(loop_now_ms, &lst.last_periodic_sock_perm_ms, perm_iv, cam_fast_trans)) {
            ensure_dijun_socket_perms();
        }
        int wstatus = 0;
        pid_t reaped = 0;
        while ((reaped = waitpid(-1, &wstatus, WNOHANG)) > 0) {
            char sbuf[96];
            format_wait_status(wstatus, sbuf, sizeof(sbuf));
            if (lst.suspend_stub_pid > 0 && reaped == lst.suspend_stub_pid) {
                sc_log("W3.3: dijun_suspend_stub pid=%d exited (%s) restarts=%d/%d",
                       (int)reaped, sbuf, lst.suspend_stub_restarts, SIDECAR_SUSP_MAX_RESTARTS);
                lst.suspend_stub_pid = -1;
                lst.suspend_stub_last_exit_ms = sc_monotonic_ms();
                (void)unlink(SIDECAR_SUSPEND_READY_FILE);
            } else if (lst.nvram_pid > 0 && reaped == lst.nvram_pid) {
                lst.nvram_pid = -1;
                lst.nvram_exited = true;
                lst.nvram_exit_rc = WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;
                maybe_finish_thin_modem_stage(&pctx, &lst);
            } else if (lst.rild_pid > 0 && reaped == lst.rild_pid) {
                sc_log("M6: mtkfusionrild pid=%d exited (%s) restarts=%d/5",
                       (int)reaped, sbuf, lst.rild_restarts);
                lst.rild_pid = -1;
                lst.rild_last_exit_ms = sc_monotonic_ms();
            } else if (lst.netdagent_pid > 0 && reaped == lst.netdagent_pid) {
                sc_log("M6: netdagent pid=%d exited (%s) restarts=%d/%d",
                       (int)reaped, sbuf, lst.netdagent_restarts, SIDECAR_NETDAGENT_MAX_RESTARTS);
                lst.netdagent_pid = -1;
                lst.netdagent_last_exit_ms = sc_monotonic_ms();
            } else if (lst.cam_pid > 0 && reaped == lst.cam_pid) {
                uint64_t now_ms = sc_monotonic_ms();
                uint64_t up_ms = (lst.cam_start_ms > 0 && now_ms >= lst.cam_start_ms)
                                     ? (now_ms - lst.cam_start_ms)
                                     : 0ULL;
                bool should_unlink = false;
                bool clean_exit = false;
                bool lock_held = false;
                dijun_sidecar_vpu_reap_decide(wstatus, SIDECAR_CAM_LOCK_PATH,
                                              &lst.cam_restarts, up_ms,
                                              SIDECAR_CAM_STABLE_MS,
                                              &should_unlink, &clean_exit, &lock_held);
                sc_log("M5: xring_cam_host pid=%d exited (%s) uptime_ms=%llu restarts=%d/%d clean=%d lock_held=%d unlink=%d",
                       (int)reaped, sbuf, (unsigned long long)up_ms,
                       lst.cam_restarts, SIDECAR_CAM_MAX_RESTARTS,
                       clean_exit ? 1 : 0, lock_held ? 1 : 0, should_unlink ? 1 : 0);
                lst.cam_pid = -1;
                lst.cam_last_exit_ms = now_ms;
                if (should_unlink) {
                    (void)unlink(SIDECAR_CAM_SOCK_PATH);
                }
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
            } else if (lst.cam_prov_armed &&
                       cam_prov_ctrl_on_child_reaped(&lst.cam_prov_ctrl, reaped, wstatus)) {
                cam_prov_pipe_drain_all(&lst);
                cam_prov_sock_server_flush_pending(&lst.cam_prov_srv);
                sc_log("cam_s1: reaped camera provider managed pid=%d (%s)", (int)reaped, sbuf);
#endif
            } else if (lst.vpu_pid > 0 && reaped == lst.vpu_pid) {
                uint64_t now_ms = sc_monotonic_ms();
                uint64_t up_ms = (lst.vpu_start_ms > 0 && now_ms >= lst.vpu_start_ms)
                                     ? (now_ms - lst.vpu_start_ms)
                                     : 0ULL;
                bool should_unlink = false;
                bool clean_exit = false;
                bool lock_held = false;
                /* R2-Bug #2 FIX: Never unlink vpu.v1 on clean exit 0 (instance_locked)
                 * or while flock(LOCK_EX|LOCK_NB) on vpu.v1.lock is held by a live owner,
                 * and refund restart budget on clean exit 0! */
                dijun_sidecar_vpu_reap_decide(wstatus, SIDECAR_VPU_LOCK_PATH,
                                              &lst.vpu_restarts, up_ms,
                                              SIDECAR_VPU_STABLE_MS,
                                              &should_unlink, &clean_exit, &lock_held);
                sc_log("W4.3: dijun_vpu_bridge pid=%d exited (%s) uptime_ms=%llu restarts=%d/%d clean=%d lock_held=%d unlink=%d",
                       (int)reaped, sbuf, (unsigned long long)up_ms,
                       lst.vpu_restarts, SIDECAR_VPU_MAX_RESTARTS,
                       clean_exit ? 1 : 0, lock_held ? 1 : 0, should_unlink ? 1 : 0);
                lst.vpu_pid = -1;
                lst.vpu_last_exit_ms = now_ms;
                if (should_unlink) {
                    (void)unlink(SIDECAR_VPU_SOCK_PATH);
                }
            } else if (lst.sensor_calib_pid > 0 && reaped == lst.sensor_calib_pid) {
                sc_log("W3.3: dijun_sensor_calib_runner pid=%d finished (%s)",
                       (int)reaped, sbuf);
                lst.sensor_calib_pid = -1;
            } else if (lst.sensor_bridge_pid > 0 && reaped == lst.sensor_bridge_pid) {
                (void)reap_sensor_bridge_exit(&lst, reaped, wstatus, sc_monotonic_ms());
            } else if (lst.gnss_pid > 0 && reaped == lst.gnss_pid) {
                sc_log("W3.3: dijun_gnss_sidecar_runner pid=%d exited (%s) restarts=%d/%d",
                       (int)reaped, sbuf, lst.gnss_restarts, SIDECAR_GNSS_MAX_RESTARTS);
                lst.gnss_pid = -1;
                lst.gnss_last_exit_ms = sc_monotonic_ms();
            } else if (lst.mpay_adapter_pid > 0 && reaped == lst.mpay_adapter_pid) {
                sc_log("S4-W1: dijun_mitee_pay_sidecar_adapter pid=%d exited (%s) restarts=%d/%d",
                       (int)reaped, sbuf, lst.mpay_adapter_restarts, SIDECAR_MPAY_MAX_RESTARTS);
                lst.mpay_adapter_pid = -1;
                lst.mpay_adapter_last_exit_ms = sc_monotonic_ms();
                if (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
                    lst.mpay_adapter_restarts++;
                    lst.mpay_adapter_last_exit_abnormal = true;
                } else {
                    lst.mpay_adapter_last_exit_abnormal = false;
                    struct stat cst;
                    struct dijun_sock_ident cur_id;
                    if (lst.mpay_ctl_sock.valid &&
                        lstat(DIJUN_HOST_MITEE_PAY_CTL_SOCK, &cst) == 0 &&
                        dijun_mpay_sock_ident_from_stat(&cst, &cur_id) &&
                        dijun_mpay_sock_ident_equal(&cur_id, &lst.mpay_ctl_sock)) {
                        lst.mpay_dead_sock = lst.mpay_ctl_sock;
                    }
                }
            } else if (lst.spat_worker_pid > 0 && reaped == lst.spat_worker_pid) {
                sc_log("W6-P0-02: dijun_spatializer_worker pid=%d exited (%s) restarts=%d/%d",
                       (int)reaped, sbuf, lst.spat_worker_restarts, SIDECAR_SPAT_MAX_RESTARTS);
                lst.spat_worker_pid = -1;
                lst.spat_worker_last_exit_ms = sc_monotonic_ms();
                (void)unlink(DIJUN_SIDECAR_SPATIALIZER_SOCK);
                if (lst.spatializer_desired && (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0)) {
                    lst.spat_worker_restarts++;
                }
            } else if (lst.ht_daemon_pid > 0 && reaped == lst.ht_daemon_pid) {
                sc_log("W6-P0-02: dijun_ht_daemon pid=%d exited (%s) restarts=%d/%d",
                       (int)reaped, sbuf, lst.ht_daemon_restarts, SIDECAR_HT_MAX_RESTARTS);
                lst.ht_daemon_pid = -1;
                lst.ht_daemon_last_exit_ms = sc_monotonic_ms();
                (void)unlink(DIJUN_SIDECAR_HT_SOCK);
                if (lst.spatializer_desired && (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0)) {
                    lst.ht_daemon_restarts++;
                }
            } else if (lst.sea_worker_pid > 0 && reaped == lst.sea_worker_pid) {
                sc_log("B11: dijun_seaaudio_worker pid=%d exited (%s) restarts=%d/%d",
                       (int)reaped, sbuf, lst.sea_worker_restarts, SIDECAR_SEA_MAX_RESTARTS);
                lst.sea_worker_pid = -1;
                lst.sea_worker_last_exit_ms = sc_monotonic_ms();
                (void)unlink(DIJUN_SEAAUDIO_SOCK_PATH);
                if (lst.seaaudio_desired && (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0)) {
                    lst.sea_worker_restarts++;
                    uint64_t next_bo = lst.sea_worker_backoff_ms ? (lst.sea_worker_backoff_ms * 2ULL) : 200ULL;
                    if (next_bo > 2500ULL) next_bo = 2500ULL;
                    lst.sea_worker_backoff_ms = next_bo;
                } else {
                    lst.sea_worker_backoff_ms = 200ULL;
                }
            } else if (lst.misa_worker_pid > 0 && reaped == lst.misa_worker_pid) {
                bool clean = WIFEXITED(wstatus) && (WEXITSTATUS(wstatus) == 0);
                sc_log("layer4: dijun_misa_probe pid=%d exited (%s) clean=%d",
                       (int)reaped, sbuf, clean ? 1 : 0);
                lst.misa_worker_pid = -1;
                lst.misa_last_exit_ms = sc_monotonic_ms();
                clear_sidecar_pidfile("misa_probe.pid");
                if (clean) {
                    lst.misa_consec_crashes = 0u;
                    lst.misa_backoff_until_ms = 0ULL;
                    misa_arm_listen_epoll(&lst);
                } else {
                    if (lst.misa_consec_crashes < 1000u) lst.misa_consec_crashes++;
                    lst.misa_backoff_until_ms = lst.misa_last_exit_ms +
                        misa_saturating_backoff_ms(lst.misa_consec_crashes);
                }
            } else if (lst.ocr_worker_pid > 0 && reaped == lst.ocr_worker_pid) {
                bool clean = WIFEXITED(wstatus) && (WEXITSTATUS(wstatus) == 0);
                sc_log("layer4: dijun_ocr_bionic_worker pid=%d exited (%s) clean=%d",
                       (int)reaped, sbuf, clean ? 1 : 0);
                lst.ocr_worker_pid = -1;
                lst.ocr_last_exit_ms = sc_monotonic_ms();
                clear_sidecar_pidfile("ocr_worker.pid");
                if (clean) {
                    lst.ocr_consec_crashes = 0u;
                    lst.ocr_backoff_until_ms = 0ULL;
                    ocr_arm_listen_epoll(&lst);
                } else {
                    if (lst.ocr_consec_crashes < 1000u) lst.ocr_consec_crashes++;
                    lst.ocr_backoff_until_ms = lst.ocr_last_exit_ms +
                        misa_saturating_backoff_ms(lst.ocr_consec_crashes);
                }
            }
        }
    }

    if (lst.misa_worker_pid > 0) {
        (void)kill(lst.misa_worker_pid, SIGTERM);
    }
    if (lst.ocr_worker_pid > 0) {
        (void)kill(lst.ocr_worker_pid, SIGTERM);
    }
    if (lst.ht_daemon_pid > 0) {
        (void)kill(lst.ht_daemon_pid, SIGTERM);
    }
    if (lst.spat_worker_pid > 0) {
        (void)kill(lst.spat_worker_pid, SIGTERM);
    }
    if (lst.sea_worker_pid > 0) {
        (void)kill(lst.sea_worker_pid, SIGTERM);
    }
    if (lst.ht_daemon_pid > 0 || lst.spat_worker_pid > 0 || lst.sea_worker_pid > 0 ||
        lst.misa_worker_pid > 0 || lst.ocr_worker_pid > 0) {
        uint64_t stop_end = sc_monotonic_ms() + 300ULL;
        while ((lst.ht_daemon_pid > 0 || lst.spat_worker_pid > 0 || lst.sea_worker_pid > 0 ||
                lst.misa_worker_pid > 0 || lst.ocr_worker_pid > 0) &&
               sc_monotonic_ms() < stop_end) {
            int wst = 0;
            pid_t r = waitpid(-1, &wst, WNOHANG);
            if (r <= 0) {
                usleep(10000);
                continue;
            }
            if (r == lst.ht_daemon_pid) {
                lst.ht_daemon_pid = -1;
                (void)unlink(DIJUN_SIDECAR_HT_SOCK);
            } else if (r == lst.spat_worker_pid) {
                lst.spat_worker_pid = -1;
                (void)unlink(DIJUN_SIDECAR_SPATIALIZER_SOCK);
            } else if (r == lst.sea_worker_pid) {
                lst.sea_worker_pid = -1;
                (void)unlink(DIJUN_SEAAUDIO_SOCK_PATH);
            } else if (r == lst.misa_worker_pid) {
                lst.misa_worker_pid = -1;
                clear_sidecar_pidfile("misa_probe.pid");
            } else if (r == lst.ocr_worker_pid) {
                lst.ocr_worker_pid = -1;
                clear_sidecar_pidfile("ocr_worker.pid");
            }
        }
        if (lst.misa_worker_pid > 0) {
            (void)kill(lst.misa_worker_pid, SIGKILL);
            (void)waitpid(lst.misa_worker_pid, NULL, 0);
            lst.misa_worker_pid = -1;
            clear_sidecar_pidfile("misa_probe.pid");
        }
        if (lst.ocr_worker_pid > 0) {
            (void)kill(lst.ocr_worker_pid, SIGKILL);
            (void)waitpid(lst.ocr_worker_pid, NULL, 0);
            lst.ocr_worker_pid = -1;
            clear_sidecar_pidfile("ocr_worker.pid");
        }
    }
    if (lst.misa_listen_fd >= 0) {
        misa_disarm_listen_epoll(&lst);
        close(lst.misa_listen_fd);
        lst.misa_listen_fd = -1;
        (void)unlink(SIDECAR_MISA_SOCK_PATH);
    }
    if (lst.ocr_listen_fd >= 0) {
        ocr_disarm_listen_epoll(&lst);
        close(lst.ocr_listen_fd);
        lst.ocr_listen_fd = -1;
        (void)unlink(SIDECAR_OCR_SOCK_PATH);
    }

    close(ep);
    dijun_prop_close(&pctx);
    lst.pctx = NULL;
#if !defined(DIJUN_SIDECAR_INIT_HOST_TEST) || defined(DIJUN_CAM_PROV_HOOK_TEST)
    lst.cam_prov_srv.ep_fd = -1;
    lst.cam_prov_ep_fd = -1;
    cam_prov_hook_shutdown(&lst);
#endif
    if (g_cam_prov_cgroup_dirfd >= 0) {
        close(g_cam_prov_cgroup_dirfd);
        g_cam_prov_cgroup_dirfd = -1;
    }
    return 0;
}
#else /* DIJUN_SIDECAR_INIT_HOST_TEST */
bool dijun_sidecar_misa_track_a_conf_enabled_for_test(const char *conf_path) {
    return misa_track_a_conf_enabled_path(conf_path);
}

int dijun_sidecar_misa_open_listen_socket_for_test(const char *sock_path) {
    return misa_open_listen_socket_at(sock_path, false);
}

/* Exercises real epoll socket activation + spawn_sidecar_daemon(DIJUN_MISA_LISTEN_FD)
 * + clean reap + epoll re-arm + TA-missing rejection without spawning. */
int dijun_sidecar_misa_activation_e2e_for_test(const char *worker_bin,
                                               const char *ta_path,
                                               const char *conf_path,
                                               const char *sock_dir,
                                               const char *sock_path,
                                               int cycles,
                                               int *out_spawns) {
    if (out_spawns) *out_spawns = 0;
    if (!worker_bin || !ta_path || !conf_path || !sock_dir || !sock_path || cycles <= 0) {
        return -EINVAL;
    }
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return -errno;
    int lfd = misa_open_listen_socket_at(sock_path, false);
    if (lfd < 0) {
        close(ep);
        return lfd;
    }

    struct loop_state lst;
    memset(&lst, 0, sizeof(lst));
    lst.ep_fd = ep;
    lst.misa_track_a_armed = true;
    lst.misa_listen_fd = lfd;
    lst.misa_worker_pid = -1;
    lst.misa_bin_override = worker_bin;
    lst.misa_ta_override = ta_path;
    lst.misa_conf_override = conf_path;
    lst.misa_sdir_override = sock_dir;
    misa_arm_listen_epoll(&lst);

    int spawns = 0;
    int rc = 0;
    for (int c = 0; c < cycles; c++) {
        /* Idle check: before connect, 0 worker resident & epoll returns 0 immediately */
        if (lst.misa_worker_pid > 0) { rc = -EEXIST; break; }
        struct epoll_event evs[4];
        if (epoll_wait(ep, evs, 4, 0) != 0) { rc = -EBUSY; break; }

        int cfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (cfd < 0) { rc = -errno; break; }
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
        if (connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            rc = -errno;
            close(cfd);
            break;
        }
        const char ping[] = "PING";
        if (send(cfd, ping, sizeof(ping) - 1u, MSG_NOSIGNAL) != 4) {
            rc = -EIO;
            close(cfd);
            break;
        }

        int n = epoll_wait(ep, evs, 4, 1000);
        if (n <= 0 || evs[0].data.fd != lst.misa_listen_fd) {
            rc = -ETIMEDOUT;
            close(cfd);
            break;
        }
        misa_activate_worker_on_demand(&lst);
        if (lst.misa_worker_pid <= 1) {
            rc = -ECHILD;
            close(cfd);
            break;
        }
        spawns++;

        struct timeval tv = { 2, 0 };
        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        char rbuf[16] = { 0 };
        ssize_t rn = recv(cfd, rbuf, sizeof(rbuf) - 1u, 0);
        close(cfd);
        if (rn != 4 || memcmp(rbuf, "PONG", 4) != 0) {
            rc = -EPROTO;
        }

        /* Reap worker cleanly and verify epoll re-arm */
        int wst = 0;
        pid_t r = waitpid(lst.misa_worker_pid, &wst, 0);
        lst.misa_worker_pid = -1;
        clear_sidecar_pidfile("misa_probe.pid");
        if (r <= 0 || !WIFEXITED(wst) || WEXITSTATUS(wst) != 0) {
            rc = -ECHILD;
            break;
        }
        lst.misa_consec_crashes = 0u;
        lst.misa_backoff_until_ms = 0ULL;
        maybe_manage_misa_activation(&lst);
        if (!lst.misa_ep_registered) {
            rc = -EINVAL;
            break;
        }
        if (rc != 0) break;
    }

    if (rc == 0) {
        /* Negative check: remove TA -> connect is rejected Fail-Closed with ZERO spawn */
        (void)unlink(ta_path);
        int cfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (cfd >= 0) {
            struct sockaddr_un addr;
            memset(&addr, 0, sizeof(addr));
            addr.sun_family = AF_UNIX;
            snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
            if (connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                struct epoll_event evs[4];
                if (epoll_wait(ep, evs, 4, 1000) > 0) {
                    misa_activate_worker_on_demand(&lst);
                }
                if (lst.misa_worker_pid > 0) {
                    rc = -EPERM;
                }
            }
            close(cfd);
        }
    }

    if (lst.misa_worker_pid > 0) {
        (void)kill(lst.misa_worker_pid, SIGKILL);
        (void)waitpid(lst.misa_worker_pid, NULL, 0);
        lst.misa_worker_pid = -1;
    }
    misa_disarm_listen_epoll(&lst);
    close(lfd);
    close(ep);
    (void)unlink(sock_path);
    if (out_spawns) *out_spawns = spawns;
    return rc;
}

const char *dijun_sidecar_ocr_resolve_model_for_test(const char *primary,
                                                     const char *vendor_p,
                                                     const char *shared_p) {
    return ocr_resolve_model_path(primary, vendor_p, shared_p);
}

bool dijun_sidecar_ocr_worker_should_arm_for_test(const char *bin_path,
                                                  const char *api_lib_path,
                                                  const char *model_path,
                                                  const char *sock_dir) {
    return ocr_worker_should_arm_paths(bin_path, api_lib_path, model_path, sock_dir);
}

int dijun_sidecar_ocr_open_listen_socket_for_test(const char *sock_path) {
    return ocr_open_listen_socket_at(sock_path);
}

/* Wave B-13 Plan 1: Exercises real epoll socket activation + spawn_sidecar_daemon(DIJUN_OCR_LISTEN_FD)
 * + real dijun_ocr_bionic_worker --serve --adopt-fd --idle-exit + idle exit without unlinking socket
 * + clean reap + epoll re-arm + 2nd reconnect cycle + model-removed Fail-Closed rejection (0 spawn). */
int dijun_sidecar_ocr_activation_e2e_for_test(const char *worker_bin,
                                              const char *api_lib_path,
                                              const char *model_path,
                                              const char *cache_dir,
                                              const char *sock_dir,
                                              const char *sock_path,
                                              const char *idle_ms_str,
                                              int cycles,
                                              int *out_spawns) {
    if (out_spawns) *out_spawns = 0;
    if (!worker_bin || !api_lib_path || !model_path || !cache_dir ||
        !sock_dir || !sock_path || !idle_ms_str || cycles <= 0) {
        return -EINVAL;
    }
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return -errno;
    int lfd = ocr_open_listen_socket_at(sock_path);
    if (lfd < 0) {
        close(ep);
        return lfd;
    }

    struct loop_state lst;
    memset(&lst, 0, sizeof(lst));
    lst.ep_fd = ep;
    lst.ocr_armed = true;
    lst.ocr_listen_fd = lfd;
    lst.ocr_worker_pid = -1;
    lst.ocr_bin_override = worker_bin;
    lst.ocr_lib_override = api_lib_path;
    lst.ocr_model_override = model_path;
    lst.ocr_cache_override = cache_dir;
    lst.ocr_idle_ms_override = idle_ms_str;
    lst.ocr_sdir_override = sock_dir;
    ocr_arm_listen_epoll(&lst);

    int spawns = 0;
    int rc = 0;
    for (int c = 0; c < cycles; c++) {
        if (lst.ocr_worker_pid > 0) { rc = -EEXIST; break; }
        struct epoll_event evs[4];
        if (epoll_wait(ep, evs, 4, 0) != 0) { rc = -EBUSY; break; }

        int cfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (cfd < 0) { rc = -errno; break; }
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
        if (connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            rc = -errno;
            close(cfd);
            break;
        }

        /* Wire DIJUN_OCR_MSG_PING (32 bytes): magic=0x52434F44, version=1, msg_type=1 */
        uint32_t ping_pkt[8];
        memset(ping_pkt, 0, sizeof(ping_pkt));
        ping_pkt[0] = 0x52434F44U;
        ping_pkt[1] = (1U) | (1U << 16U);
        if (send(cfd, ping_pkt, sizeof(ping_pkt), MSG_EOR | MSG_NOSIGNAL) != (ssize_t)sizeof(ping_pkt)) {
            rc = -EIO;
            close(cfd);
            break;
        }

        int n = epoll_wait(ep, evs, 4, 1000);
        if (n <= 0 || evs[0].data.fd != lst.ocr_listen_fd) {
            rc = -ETIMEDOUT;
            close(cfd);
            break;
        }
        ocr_activate_worker_on_demand(&lst);
        if (lst.ocr_worker_pid <= 1) {
            rc = -ECHILD;
            close(cfd);
            break;
        }
        spawns++;

        struct timeval tv = { 3, 0 };
        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        uint32_t pong_pkt[24];
        memset(pong_pkt, 0, sizeof(pong_pkt));
        ssize_t rn = recv(cfd, pong_pkt, sizeof(pong_pkt), 0);
        close(cfd);
        /* DIJUN_OCR_MSG_PONG=2, status_code=0, resp_hdr=96 bytes */
        if (rn != (ssize_t)sizeof(pong_pkt) || pong_pkt[0] != 0x52434F44U ||
            (pong_pkt[1] & 0xFFFFU) != 1U || ((pong_pkt[1] >> 16U) & 0xFFFFU) != 2U ||
            (int32_t)pong_pkt[2] != 0) {
            rc = -EPROTO;
        }

        /* Reap worker after idle_ms auto-exit and verify socket was NOT unlinked */
        int wst = 0;
        pid_t r = waitpid(lst.ocr_worker_pid, &wst, 0);
        lst.ocr_worker_pid = -1;
        clear_sidecar_pidfile("ocr_worker.pid");
        if (r <= 0 || !WIFEXITED(wst) || WEXITSTATUS(wst) != 0) {
            rc = -ECHILD;
            break;
        }
        struct stat sst;
        if (lstat(sock_path, &sst) != 0 || !S_ISSOCK(sst.st_mode)) {
            rc = -ENOENT;
            break;
        }
        lst.ocr_consec_crashes = 0u;
        lst.ocr_backoff_until_ms = 0ULL;
        maybe_manage_ocr_activation(&lst);
        if (!lst.ocr_ep_registered) {
            rc = -EINVAL;
            break;
        }
        if (rc != 0) break;
    }

    if (rc == 0) {
        /* Negative check: remove model -> connect rejected Fail-Closed with ZERO worker spawn */
        (void)unlink(model_path);
        int cfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (cfd >= 0) {
            struct sockaddr_un addr;
            memset(&addr, 0, sizeof(addr));
            addr.sun_family = AF_UNIX;
            snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
            if (connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                struct epoll_event evs[4];
                if (epoll_wait(ep, evs, 4, 1000) > 0) {
                    ocr_activate_worker_on_demand(&lst);
                }
                if (lst.ocr_worker_pid > 0) {
                    rc = -EPERM;
                }
            }
            close(cfd);
        }
    }

    if (lst.ocr_worker_pid > 0) {
        (void)kill(lst.ocr_worker_pid, SIGKILL);
        (void)waitpid(lst.ocr_worker_pid, NULL, 0);
        lst.ocr_worker_pid = -1;
    }
    ocr_disarm_listen_epoll(&lst);
    close(lfd);
    close(ep);
    (void)unlink(sock_path);
    if (out_spawns) *out_spawns = spawns;
    return rc;
}
#endif
