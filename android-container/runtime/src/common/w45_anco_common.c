/* SPDX-License-Identifier: Apache-2.0
 * w45_anco_common.c - Safe path guardrails, monotonic clocks, atomic file writes,
 * no-O_CREAT kernel sysfs/cgroup writes, DAC-aligned UDS socket binding (zero fchmod),
 * 56-byte OHOS BufferHandle ('DJMD' modifier) packing, lock-free 8.26ms VSync phase SHM,
 * multiline clipboard escaping, FIPS 180-4 SHA-256, safe mkdtemp/cleanup, and binderfs.
 *
 * Strictly zero fchmod/fchmodat/abort/__assert_fail/system/popen.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct w45_binderfs_device_uapi {
    char name[256];
    uint32_t major;
    uint32_t minor;
};
#define W45_BINDER_CTL_ADD _IOWR('b', 1, struct w45_binderfs_device_uapi)

static pthread_mutex_t g_umask_bind_mu = PTHREAD_MUTEX_INITIALIZER;

uint64_t w48_mono_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

uint64_t w45_mono_us(void) {
    return w48_mono_ns() / 1000ull;
}

uint64_t w45_mono_ms(void) {
    return w48_mono_ns() / 1000000ull;
}

void w45_str_copy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < cap && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

void w45_json_escape(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return;
    size_t di = 0;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    for (size_t si = 0; src[si] != '\0' && di + 2 < cap; ++si) {
        unsigned char c = (unsigned char)src[si];
        if (c == '"' || c == '\\') {
            if (di + 3 >= cap) break;
            dst[di++] = '\\';
            dst[di++] = (char)c;
        } else if (c == '\n') {
            if (di + 3 >= cap) break;
            dst[di++] = '\\';
            dst[di++] = 'n';
        } else if (c == '\r') {
            if (di + 3 >= cap) break;
            dst[di++] = '\\';
            dst[di++] = 'r';
        } else if (c == '\t') {
            if (di + 3 >= cap) break;
            dst[di++] = '\\';
            dst[di++] = 't';
        } else if (c >= 0x20u) {
            dst[di++] = (char)c;
        }
    }
    dst[di] = '\0';
}

void w48_clip_escape_newlines(const char *raw, char *out_esc, size_t cap) {
    if (!out_esc || cap == 0) return;
    out_esc[0] = '\0';
    if (!raw) return;
    size_t di = 0;
    for (size_t si = 0; raw[si] != '\0' && di + 2 < cap; ++si) {
        char c = raw[si];
        if (c == '\\') {
            if (di + 3 >= cap) break;
            out_esc[di++] = '\\';
            out_esc[di++] = '\\';
        } else if (c == '\n') {
            if (di + 3 >= cap) break;
            out_esc[di++] = '\\';
            out_esc[di++] = 'n';
        } else if (c == '\r') {
            if (di + 3 >= cap) break;
            out_esc[di++] = '\\';
            out_esc[di++] = 'r';
        } else {
            out_esc[di++] = c;
        }
    }
    out_esc[di] = '\0';
}

void w48_clip_unescape_newlines(const char *esc, char *out_raw, size_t cap) {
    if (!out_raw || cap == 0) return;
    out_raw[0] = '\0';
    if (!esc) return;
    size_t di = 0;
    for (size_t si = 0; esc[si] != '\0' && di + 1 < cap; ++si) {
        if (esc[si] == '\\' && esc[si + 1] != '\0') {
            char nx = esc[si + 1];
            if (nx == 'n') {
                out_raw[di++] = '\n';
                ++si;
                continue;
            }
            if (nx == 'r') {
                out_raw[di++] = '\r';
                ++si;
                continue;
            }
            if (nx == '\\') {
                out_raw[di++] = '\\';
                ++si;
                continue;
            }
        }
        out_raw[di++] = esc[si];
    }
    out_raw[di] = '\0';
}

/* ---------------- 56B OHOS BufferHandle & 'DJMD' Modifier + 8.26ms VSync SHM ---------------- */

bool anco_is_os4_dpu_mod_allowed(uint64_t drm_modifier) {
    if (drm_modifier == ANCO_DRM_MOD_LINEAR) {
        return true;
    }
    static const uint64_t kAllowedAfbc[] = {
        ANCO_DRM_MOD_AFBC_BASE | ANCO_AFBC_BLOCK_16x16 | ANCO_AFBC_YTR | ANCO_AFBC_SPLIT | ANCO_AFBC_SPARSE, /* 0x08..071 */
        ANCO_DRM_MOD_AFBC_BASE | ANCO_AFBC_BLOCK_16x16 | ANCO_AFBC_SPLIT | ANCO_AFBC_SPARSE,                  /* 0x08..061 */
        ANCO_DRM_MOD_AFBC_BASE | ANCO_AFBC_BLOCK_16x16 | ANCO_AFBC_YTR | ANCO_AFBC_SPLIT,                     /* 0x08..031 */
        ANCO_DRM_MOD_AFBC_BASE | ANCO_AFBC_BLOCK_16x16 | ANCO_AFBC_SPLIT,                                     /* 0x08..021 */
        ANCO_DRM_MOD_AFBC_BASE | ANCO_AFBC_BLOCK_16x16 | ANCO_AFBC_SPARSE,                                    /* 0x08..041 */
        ANCO_DRM_MOD_AFBC_BASE | ANCO_AFBC_BLOCK_16x16 | ANCO_AFBC_YTR | ANCO_AFBC_SPARSE,                    /* 0x08..051 */
        ANCO_DRM_MOD_AFBC_BASE | ANCO_AFBC_BLOCK_16x16 | ANCO_AFBC_YTR | ANCO_AFBC_SPLIT | ANCO_AFBC_SPARSE | ANCO_AFBC_SC,
        ANCO_DRM_MOD_AFBC_BASE | ANCO_AFBC_BLOCK_16x16 | ANCO_AFBC_YTR | ANCO_AFBC_SPLIT | ANCO_AFBC_SC,
    };
    for (size_t i = 0; i < sizeof(kAllowedAfbc) / sizeof(kAllowedAfbc[0]); ++i) {
        if (drm_modifier == kAllowedAfbc[i]) return true;
    }
    return false;
}

bool anco_bh_pack_djmd_56b(anco_ohos_bh_with_djmd_t *out_bh, int dmabuf_fd,
                           uint32_t width, uint32_t height, uint32_t stride,
                           int32_t ohos_fmt, uint64_t ohos_usage, uint64_t drm_modifier) {
    if (!out_bh || width == 0 || height == 0 || stride < width * 4u ||
        (stride % ANCO_VP_STRIDE_ALIGN_BYTES) != 0u ||
        !anco_is_os4_dpu_mod_allowed(drm_modifier)) {
        return false;
    }
    uint64_t total_sz = (uint64_t)stride * (uint64_t)height;
    if (total_sz > 0x7fffffffULL) return false;

    memset(out_bh, 0, sizeof(*out_bh));
    out_bh->hdr.fd = dmabuf_fd;
    out_bh->hdr.width = (int32_t)width;
    out_bh->hdr.stride = (int32_t)stride;
    out_bh->hdr.height = (int32_t)height;
    out_bh->hdr.size = (int32_t)total_sz;
    out_bh->hdr.format = ohos_fmt;
    out_bh->hdr.usage = ohos_usage;
    out_bh->hdr.virAddr = NULL;
    out_bh->hdr.phyAddr = 0ULL;
    out_bh->hdr.reserveFds = 0u;
    out_bh->hdr.reserveInts = 3u;
    out_bh->reserve_storage[0] = (int32_t)ANCO_BH_RESERVE_MOD_MAGIC_DJMD;
    out_bh->reserve_storage[1] = (int32_t)(drm_modifier & 0xffffffffULL);
    out_bh->reserve_storage[2] = (int32_t)((drm_modifier >> 32) & 0xffffffffULL);
    return true;
}

uint64_t anco_bh_extract_djmd_modifier(const anco_ohos_buffer_handle_56b_t *bh, bool *out_valid_magic) {
    if (out_valid_magic) *out_valid_magic = false;
    if (!bh || bh->reserveFds > 16u || bh->reserveInts < 3u) {
        return ANCO_DRM_MOD_LINEAR;
    }
    uint32_t base = bh->reserveFds;
    if ((uint32_t)bh->reserve[base + 0u] != ANCO_BH_RESERVE_MOD_MAGIC_DJMD) {
        return ANCO_DRM_MOD_LINEAR;
    }
    uint64_t lo = (uint64_t)(uint32_t)bh->reserve[base + 1u];
    uint64_t hi = (uint64_t)(uint32_t)bh->reserve[base + 2u];
    uint64_t mod = (hi << 32) | lo;
    if (!anco_is_os4_dpu_mod_allowed(mod)) {
        return ANCO_DRM_MOD_LINEAR;
    }
    if (out_valid_magic) *out_valid_magic = true;
    return mod;
}

void anco_vsync_shm_init(anco_vsync_shm_t *shm, uint64_t period_ns) {
    if (!shm) return;
    memset(shm, 0, sizeof(*shm));
    shm->magic = ANCO_VSYNC_SHM_MAGIC;
    shm->version = 1u;
    atomic_init(&shm->seq, 0ull);
    atomic_init(&shm->hw_vsync_ts_ns, w48_mono_ns());
    atomic_init(&shm->period_ns, period_ns ? period_ns : W48_HOST_HW_VSYNC_PERIOD_NS);
    atomic_init(&shm->host_publish_cnt, 0ull);
}

void anco_vsync_shm_publish(anco_vsync_shm_t *shm, uint64_t hw_ts_ns, uint64_t period_ns) {
    if (!shm || shm->magic != ANCO_VSYNC_SHM_MAGIC) return;
    uint64_t per = period_ns ? period_ns : W48_HOST_HW_VSYNC_PERIOD_NS;
    uint64_t s = atomic_load_explicit(&shm->seq, memory_order_relaxed);
    atomic_store_explicit(&shm->seq, s + 1ull, memory_order_release);
    atomic_store_explicit(&shm->hw_vsync_ts_ns, hw_ts_ns, memory_order_relaxed);
    atomic_store_explicit(&shm->period_ns, per, memory_order_relaxed);
    atomic_fetch_add_explicit(&shm->host_publish_cnt, 1ull, memory_order_relaxed);
    atomic_store_explicit(&shm->seq, s + 2ull, memory_order_release);
}

bool anco_vsync_shm_read_phase(const anco_vsync_shm_t *shm, uint64_t now_ns,
                               uint64_t *out_next_vsync_ns, uint64_t *out_period_ns) {
    if (!shm || shm->magic != ANCO_VSYNC_SHM_MAGIC) return false;
    for (int retry = 0; retry < 8; ++retry) {
        uint64_t s1 = atomic_load_explicit(&shm->seq, memory_order_acquire);
        if ((s1 & 1ull) != 0ull) continue;
        uint64_t ts = atomic_load_explicit(&shm->hw_vsync_ts_ns, memory_order_relaxed);
        uint64_t per = atomic_load_explicit(&shm->period_ns, memory_order_relaxed);
        uint64_t s2 = atomic_load_explicit(&shm->seq, memory_order_acquire);
        if (s1 != s2) continue;
        if (per < 4000000ull || per > 34000000ull || ts == 0ull) return false;
        uint64_t next_ns = ts;
        if (next_ns <= now_ns) {
            uint64_t steps = ((now_ns - ts) / per) + 1ull;
            next_ns = ts + steps * per;
        }
        if (out_next_vsync_ns) *out_next_vsync_ns = next_ns;
        if (out_period_ns) *out_period_ns = per;
        return true;
    }
    return false;
}

/* ---------------- Safe Path & Whitelist Helpers ---------------- */

int w45_join_root(char *out, size_t cap, const char *sysroot, const char *rel_path) {
    if (!out || cap < 4 || !rel_path) return ANCO_ERR_ARG;
    const char *root = (sysroot && sysroot[0] != '\0') ? sysroot : "/";
    while (*rel_path == '/') ++rel_path;
    int n;
    if (strcmp(root, "/") == 0) {
        n = snprintf(out, cap, "/%s", rel_path);
    } else {
        size_t rlen = strlen(root);
        while (rlen > 1 && root[rlen - 1] == '/') --rlen;
        n = snprintf(out, cap, "%.*s/%s", (int)rlen, root, rel_path);
    }
    if (n <= 0 || (size_t)n >= cap) return ANCO_ERR_NAMETOOLONG;
    return ANCO_OK;
}

static bool has_dotdot_seg(const char *p) {
    const char *cur = p;
    while (*cur != '\0') {
        if (cur[0] == '.' && cur[1] == '.' &&
            (cur == p || cur[-1] == '/') &&
            (cur[2] == '/' || cur[2] == '\0')) {
            return true;
        }
        ++cur;
    }
    return false;
}

int w45_validate_safe_path(const char *path, const char *required_prefix,
                           char *err_buf, size_t err_cap) {
    if (!path || path[0] != '/') {
        w45_str_copy(err_buf, err_cap, "path_not_absolute");
        return ANCO_ERR_ARG;
    }
    if (strlen(path) >= W45_PATH_MAX) {
        w45_str_copy(err_buf, err_cap, "path_too_long");
        return ANCO_ERR_NAMETOOLONG;
    }
    for (size_t i = 0; path[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == '\\') {
            w45_str_copy(err_buf, err_cap, "invalid_char");
            return ANCO_ERR_TRAVERSAL;
        }
    }
    if (has_dotdot_seg(path)) {
        w45_str_copy(err_buf, err_cap, "dotdot_blocked");
        return ANCO_ERR_TRAVERSAL;
    }

    static const char *const kRedlines[] = {
        "/dev/block/sd",
        "/dev/block/by-name",
        "/dev/sd",
        "/dev/snd",
        "boot_a",
        "init_boot_a",
        "vendor_boot_a",
        "system_a",
        "vendor_a",
        "xloader",
        "xrse",
        "xhee",
        "xspm",
        "xsps",
        "uefi",
        "rpmb",
        "nvdata",
        "nvcfg",
        "protect_f",
        "protect_s",
        "persist",
        "mcf_ota",
        "userauth_db.bin",
        "SceneBoard.hap",
        "WORKFLOW-STATE.md",
        "container_vendor/vendor/bin/CameraDaemon",
        "xring_cpa",
        "/dev/dri/card0",
        "max_brightness",
        "bl_power",
        "android_usb",
        "usb_gadget",
        "usb-ffs",
        "ttyACM",
        "/dev/tee",
        "/dev/nq-nci"
    };
    for (size_t i = 0; i < sizeof(kRedlines) / sizeof(kRedlines[0]); ++i) {
        if (strstr(path, kRedlines[i]) != NULL) {
            w45_str_copy(err_buf, err_cap, "redline_blocked");
            return ANCO_ERR_REDLINE_PATH;
        }
    }

    if (required_prefix && required_prefix[0] != '\0' && strcmp(required_prefix, "/") != 0) {
        size_t plen = strlen(required_prefix);
        while (plen > 1 && required_prefix[plen - 1] == '/') --plen;
        if (strncmp(path, required_prefix, plen) != 0 ||
            (path[plen] != '\0' && path[plen] != '/')) {
            w45_str_copy(err_buf, err_cap, "outside_allowed_prefix");
            return ANCO_ERR_REDLINE_PATH;
        }
    }
    return ANCO_OK;
}

bool w45_is_allowed_container_dev(const char *rel_dev) {
    if (!rel_dev || !rel_dev[0] || rel_dev[0] == '/' || has_dotdot_seg(rel_dev)) {
        return false;
    }
    static const char *const kAllow[] = {
        "null",
        "zero",
        "full",
        "random",
        "urandom",
        "mali0",
        "dri/renderD128",
        "dma_heap/system",
        "dma_heap/system-uncached",
        "xr_dmabuf_helper",
        "graphics/dpu_iommu",
        "uinput"
    };
    for (size_t i = 0; i < sizeof(kAllow) / sizeof(kAllow[0]); ++i) {
        if (strcmp(rel_dev, kAllow[i]) == 0) return true;
    }
    return false;
}

bool w48_is_allowed_container_dev_ext(const char *rel_dev, bool allow_mitee_drm) {
    if (!rel_dev || !rel_dev[0] || rel_dev[0] == '/' || has_dotdot_seg(rel_dev)) {
        return false;
    }
    if (w45_is_allowed_container_dev(rel_dev)) {
        return true;
    }
    if (strcmp(rel_dev, "fuse") == 0) {
        return true;
    }
    if (allow_mitee_drm) {
        /* Controlled MiTEE Widevine/ChinaDRM client nodes ONLY.
         * Explicitly NEVER allows teepriv, rpmb, block-dev, dri/card0, snd, xrisp, or usb-ffs. */
        if (strcmp(rel_dev, "tee0") == 0 ||
            strcmp(rel_dev, "dma_heap/xring_cpa") == 0) {
            return true;
        }
    }
    return false;
}

int w45_mkdir_p(const char *path, unsigned int mode) {
    if (!path || path[0] != '/') return ANCO_ERR_ARG;
    char tmp[W45_PATH_MAX];
    if (strlen(path) >= sizeof(tmp)) return ANCO_ERR_NAMETOOLONG;
    w45_str_copy(tmp, sizeof(tmp), path);
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) return -errno;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) return -errno;
    return ANCO_OK;
}

int w45_write_file_atomic(const char *path, const void *data, size_t len, unsigned int mode) {
    if (!path || (!data && len > 0)) return ANCO_ERR_ARG;
    const char *slash = strrchr(path, '/');
    if (slash && slash > path) {
        char parent[W45_PATH_MAX];
        size_t plen = (size_t)(slash - path);
        if (plen >= sizeof(parent)) return ANCO_ERR_NAMETOOLONG;
        memcpy(parent, path, plen);
        parent[plen] = '\0';
        (void)w45_mkdir_p(parent, 0755);
    }
    char tmp_path[W45_PATH_MAX + 16];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", path, (int)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp_path)) return ANCO_ERR_NAMETOOLONG;

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)mode);
    if (fd < 0) return -errno;
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            (void)unlink(tmp_path);
            return e;
        }
        off += (size_t)w;
    }
    close(fd);
    if (rename(tmp_path, path) != 0) {
        int e = -errno;
        (void)unlink(tmp_path);
        return e;
    }
    return ANCO_OK;
}

int w45_write_existing_no_creat(const char *path, const void *data, size_t len) {
    if (!path || !data || len == 0) return ANCO_ERR_ARG;
    struct stat st;
    if (lstat(path, &st) != 0) {
        return -errno;
    }
    if (!S_ISREG(st.st_mode)) {
        return ANCO_ERR_ARG;
    }
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        off += (size_t)w;
    }
    close(fd);
    return ANCO_OK;
}

int w45_read_text_bounded(const char *path, char *buf, size_t cap, size_t *out_len) {
    if (!path || !buf || cap < 2) return ANCO_ERR_ARG;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t got = 0;
    while (got + 1 < cap) {
        ssize_t r = read(fd, buf + got, cap - 1 - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = '\0';
    if (out_len) *out_len = got;
    return ANCO_OK;
}

pid_t w45_waitpid_retry(pid_t pid, int *status, int options) {
    pid_t r;
    do {
        r = waitpid(pid, status, options);
    } while (r < 0 && errno == EINTR);
    return r;
}

int w47_bind_unix_dac_dirmode(const char *sock_path, int sock_type, uid_t uid, gid_t gid,
                              unsigned int dir_mode, unsigned int sock_mode, int backlog) {
    if (!sock_path || !sock_path[0] ||
        strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return ANCO_ERR_ARG;
    }
    const char *sl = strrchr(sock_path, '/');
    if (sl && sl > sock_path) {
        char dir[W45_PATH_MAX];
        size_t dl = (size_t)(sl - sock_path);
        if (dl >= sizeof(dir)) return ANCO_ERR_NAMETOOLONG;
        memcpy(dir, sock_path, dl);
        dir[dl] = '\0';
        int mrc = w45_mkdir_p(dir, dir_mode);
        if (mrc != ANCO_OK) return mrc;
        (void)chown(dir, uid, gid);
        (void)chmod(dir, (mode_t)dir_mode);
    }

    int lfd = socket(AF_UNIX, sock_type | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -errno;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    w45_str_copy(addr.sun_path, sizeof(addr.sun_path), sock_path);

    pthread_mutex_lock(&g_umask_bind_mu);
    mode_t old_mask = umask(0077);
    (void)unlink(sock_path);
    int brc = bind(lfd, (const struct sockaddr *)&addr, sizeof(addr));
    int saved_err = errno;
    (void)umask(old_mask);
    pthread_mutex_unlock(&g_umask_bind_mu);

    if (brc != 0) {
        close(lfd);
        return -saved_err;
    }

    (void)chown(sock_path, uid, gid);
    if (chmod(sock_path, (mode_t)sock_mode) != 0) {
        int e = -errno;
        close(lfd);
        (void)unlink(sock_path);
        return e;
    }
    if (listen(lfd, (backlog > 0) ? backlog : 8) != 0) {
        int e = -errno;
        close(lfd);
        (void)unlink(sock_path);
        return e;
    }
    return lfd;
}

int w45_bind_unix_dac(const char *sock_path, int sock_type, uid_t uid, gid_t gid,
                      unsigned int mode, int backlog) {
    return w47_bind_unix_dac_dirmode(sock_path, sock_type, uid, gid, 0755u, mode, backlog);
}

int w47_mkdtemp_safe(const char *prefix, char *out_dir, size_t cap) {
    if (!prefix || !out_dir || cap < 32) return ANCO_ERR_ARG;
    const char *env_tmp = getenv("TMPDIR");
    const char *bases[3] = { env_tmp, "/data/local/tmp", "/tmp" };
    for (int i = 0; i < 3; ++i) {
        if (!bases[i] || bases[i][0] != '/') continue;
        struct stat st;
        if (stat(bases[i], &st) != 0 || !S_ISDIR(st.st_mode)) continue;
        int n = snprintf(out_dir, cap, "%s/%s_XXXXXX", bases[i], prefix);
        if (n <= 0 || (size_t)n >= cap) continue;
        if (mkdtemp(out_dir) != NULL) return ANCO_OK;
    }
    return ANCO_ERR_IO;
}

void w47_remove_tree_bounded(const char *root_dir, int max_depth) {
    if (!root_dir || root_dir[0] != '/' || max_depth < 0) return;
    if (strcmp(root_dir, "/") == 0 || strcmp(root_dir, "/tmp") == 0 ||
        strcmp(root_dir, "/data") == 0 || strcmp(root_dir, "/data/local/tmp") == 0) {
        return;
    }
    DIR *dp = opendir(root_dir);
    if (!dp) {
        (void)unlink(root_dir);
        return;
    }
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[W45_PATH_MAX];
        int n = snprintf(child, sizeof(child), "%s/%s", root_dir, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) continue;
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            if (max_depth > 0) w47_remove_tree_bounded(child, max_depth - 1);
            (void)rmdir(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(dp);
    (void)rmdir(root_dir);
}

int w45_binderfs_setup(const char *binderfs_dir, const char *dev_dir,
                       bool dry_run, uint32_t *out_created) {
    if (out_created) *out_created = 0;
    if (!binderfs_dir || binderfs_dir[0] != '/' || !dev_dir || dev_dir[0] != '/') {
        return ANCO_ERR_ARG;
    }
    static const char *const kNodes[3] = { "binder", "hwbinder", "vndbinder" };
    if (dry_run) {
        int rc_d = w45_mkdir_p(binderfs_dir, 0755);
        if (rc_d == ANCO_OK) {
            for (size_t i = 0; i < 3; ++i) {
                char link_p[W45_PATH_MAX], rel_tgt[64];
                snprintf(rel_tgt, sizeof(rel_tgt), "binderfs/%s", kNodes[i]);
                snprintf(link_p, sizeof(link_p), "%s/%s", dev_dir, kNodes[i]);
                (void)unlink(link_p);
                (void)symlink(rel_tgt, link_p);
            }
        }
        if (out_created) *out_created = 3u;
        return ANCO_OK;
    }
    int rc = w45_mkdir_p(binderfs_dir, 0755);
    if (rc != ANCO_OK) return rc;
    if (mount("binder", binderfs_dir, "binder", MS_NOSUID | MS_NOEXEC, "stats=global") != 0 &&
        errno != EBUSY) {
        return -errno;
    }
    char ctl_path[W45_PATH_MAX];
    int n = snprintf(ctl_path, sizeof(ctl_path), "%s/binder-control", binderfs_dir);
    if (n <= 0 || (size_t)n >= sizeof(ctl_path)) return ANCO_ERR_NAMETOOLONG;

    int fd = open(ctl_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;

    uint32_t created = 0;
    for (size_t i = 0; i < 3; ++i) {
        struct w45_binderfs_device_uapi dev;
        memset(&dev, 0, sizeof(dev));
        w45_str_copy(dev.name, sizeof(dev.name), kNodes[i]);
        if (ioctl(fd, W45_BINDER_CTL_ADD, &dev) == 0 || errno == EEXIST) {
            char node_p[W45_PATH_MAX], link_p[W45_PATH_MAX], rel_tgt[64];
            snprintf(node_p, sizeof(node_p), "%s/%s", binderfs_dir, kNodes[i]);
            (void)chmod(node_p, 0666);
            snprintf(rel_tgt, sizeof(rel_tgt), "binderfs/%s", kNodes[i]);
            snprintf(link_p, sizeof(link_p), "%s/%s", dev_dir, kNodes[i]);
            (void)unlink(link_p);
            (void)symlink(rel_tgt, link_p);
            created++;
        }
    }
    close(fd);
    if (out_created) *out_created = created;
    return (created == 3u) ? ANCO_OK : ANCO_ERR_IO;
}

static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    static const uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void w45_sha256_bytes(const uint8_t *data, size_t len, uint8_t out_digest[32]) {
    uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    size_t off = 0;
    while (off + 64 <= len) {
        sha256_transform(state, data + off);
        off += 64;
    }
    uint8_t pad[128];
    memset(pad, 0, sizeof(pad));
    size_t rem = len - off;
    if (rem > 0) memcpy(pad, data + off, rem);
    pad[rem] = 0x80u;
    size_t total_pad = (rem < 56) ? 64u : 128u;
    uint64_t bit_len = (uint64_t)len * 8ull;
    for (int i = 0; i < 8; ++i) {
        pad[total_pad - 1 - i] = (uint8_t)((bit_len >> (i * 8)) & 0xffu);
    }
    sha256_transform(state, pad);
    if (total_pad == 128u) sha256_transform(state, pad + 64);
    for (int i = 0; i < 8; ++i) {
        out_digest[i * 4]     = (uint8_t)((state[i] >> 24) & 0xffu);
        out_digest[i * 4 + 1] = (uint8_t)((state[i] >> 16) & 0xffu);
        out_digest[i * 4 + 2] = (uint8_t)((state[i] >> 8) & 0xffu);
        out_digest[i * 4 + 3] = (uint8_t)(state[i] & 0xffu);
    }
}

void w45_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    static const char hex[] = "0123456789abcdef";
    uint8_t dig[32];
    w45_sha256_bytes(data, len, dig);
    for (int i = 0; i < 32; ++i) {
        out_hex[i * 2]     = hex[(dig[i] >> 4) & 0xfu];
        out_hex[i * 2 + 1] = hex[dig[i] & 0xfu];
    }
    out_hex[64] = '\0';
}
