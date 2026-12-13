/* SPDX-License-Identifier: Apache-2.0
 * anco_r5_common.c - Safe path guardrails, monotonic clocks, bounded file I/O,
 * FIPS 180-4 SHA-256, EINTR-safe waitpid, LOOP_CTL_GET_FREE + lo_offset APEX slice
 * read-only mounter, and Android binderfs BINDER_CTL_ADD helper.
 *
 * Strictly zero fchmod/fchmodat/abort/__assert_fail/system/popen.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "anco_r5_common.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/ioctl.h>
#include <linux/loop.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef LOOP_CTL_GET_FREE
#define LOOP_CTL_GET_FREE 0x4C82
#endif
#ifndef LO_FLAGS_READ_ONLY
#define LO_FLAGS_READ_ONLY 1
#endif
#ifndef LO_FLAGS_AUTOCLEAR
#define LO_FLAGS_AUTOCLEAR 4
#endif

/* Linux UAPI struct binderfs_device & BINDER_CTL_ADD (no external kernel header dependency) */
struct anco_binderfs_device_uapi {
    char name[256];
    uint32_t major;
    uint32_t minor;
};
#define ANCO_BINDER_CTL_ADD _IOWR('b', 1, struct anco_binderfs_device_uapi)

uint64_t anco_mono_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)(ts.tv_nsec / 1000L);
}

uint64_t anco_mono_ms(void) {
    return anco_mono_us() / 1000ull;
}

void anco_str_copy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) {
        return;
    }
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

void anco_json_escape(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) {
        return;
    }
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

int anco_join_root(char *out, size_t cap, const char *sysroot, const char *rel_path) {
    if (!out || cap < 4 || !rel_path) {
        return ANCO_ERR_ARG;
    }
    const char *root = (sysroot && sysroot[0] != '\0') ? sysroot : "/";
    while (*rel_path == '/') {
        ++rel_path;
    }
    int n;
    if (strcmp(root, "/") == 0) {
        n = snprintf(out, cap, "/%s", rel_path);
    } else {
        size_t rlen = strlen(root);
        while (rlen > 1 && root[rlen - 1] == '/') {
            --rlen;
        }
        n = snprintf(out, cap, "%.*s/%s", (int)rlen, root, rel_path);
    }
    if (n <= 0 || (size_t)n >= cap) {
        return ANCO_ERR_NAMETOOLONG;
    }
    return ANCO_OK;
}

static bool has_dotdot_segment(const char *p) {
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

int anco_validate_safe_path(const char *path, const char *required_prefix,
                            char *err_buf, size_t err_cap) {
    if (!path || path[0] != '/') {
        anco_str_copy(err_buf, err_cap, "path_not_absolute");
        return ANCO_ERR_ARG;
    }
    if (strlen(path) >= ANCO_R5_PATH_MAX) {
        anco_str_copy(err_buf, err_cap, "path_too_long");
        return ANCO_ERR_NAMETOOLONG;
    }
    for (size_t i = 0; path[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == '\\') {
            anco_str_copy(err_buf, err_cap, "control_or_backslash_forbidden");
            return ANCO_ERR_TRAVERSAL;
        }
    }
    if (has_dotdot_segment(path)) {
        anco_str_copy(err_buf, err_cap, "dotdot_traversal_blocked");
        return ANCO_ERR_TRAVERSAL;
    }

    /* Hard storage, security, and hardware redlines: NEVER touch physical UFS LUNs, GPT,
     * _a slot, L2 bootchain, 8 baseband calibration partitions, card0, userauth_db.bin,
     * container_vendor/vendor/bin/CameraDaemon, raw /dev/snd, xring_cpa, or USB gadget/ACM! */
    static const char *const kForbiddenTokens[] = {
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
        "container_vendor/vendor/bin/CameraDaemon",
        "xring_cpa",
        "/dev/dri/card0",
        "max_brightness",
        "bl_power",
        "android_usb",
        "usb_gadget",
        "usb-ffs",
        "ttyACM"
    };
    for (size_t i = 0; i < sizeof(kForbiddenTokens) / sizeof(kForbiddenTokens[0]); ++i) {
        if (strstr(path, kForbiddenTokens[i]) != NULL) {
            anco_str_copy(err_buf, err_cap, "redline_partition_or_device_blocked");
            return ANCO_ERR_REDLINE_PATH;
        }
    }

    if (required_prefix && required_prefix[0] != '\0' && strcmp(required_prefix, "/") != 0) {
        size_t plen = strlen(required_prefix);
        while (plen > 1 && required_prefix[plen - 1] == '/') {
            --plen;
        }
        if (strncmp(path, required_prefix, plen) != 0 ||
            (path[plen] != '\0' && path[plen] != '/')) {
            anco_str_copy(err_buf, err_cap, "outside_allowed_prefix");
            return ANCO_ERR_REDLINE_PATH;
        }
    }
    return ANCO_OK;
}

int anco_mkdir_p(const char *path, unsigned int mode) {
    if (!path || path[0] != '/') {
        return ANCO_ERR_ARG;
    }
    char tmp[ANCO_R5_PATH_MAX];
    if (strlen(path) >= sizeof(tmp)) {
        return ANCO_ERR_NAMETOOLONG;
    }
    anco_str_copy(tmp, sizeof(tmp), path);
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') {
        tmp[--len] = '\0';
    }
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) {
                return -errno;
            }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) {
        return -errno;
    }
    return ANCO_OK;
}

int anco_write_text_direct(const char *path, const char *data, size_t len) {
    if (!path || (!data && len > 0)) {
        return ANCO_ERR_ARG;
    }
    const char *slash = strrchr(path, '/');
    if (slash && slash > path) {
        char parent[ANCO_R5_PATH_MAX];
        size_t plen = (size_t)(slash - path);
        if (plen < sizeof(parent)) {
            memcpy(parent, path, plen);
            parent[plen] = '\0';
            (void)anco_mkdir_p(parent, 0755);
        }
    }
    /* Strictly NO fchmod() to remain 100% Seccomp-safe everywhere */
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -errno;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int err = -errno;
            close(fd);
            return err;
        }
        off += (size_t)w;
    }
    close(fd);
    return ANCO_OK;
}

int anco_read_text_bounded(const char *path, char *buf, size_t cap, size_t *out_len) {
    if (!path || !buf || cap < 2) {
        return ANCO_ERR_ARG;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    size_t got = 0;
    while (got + 1 < cap) {
        ssize_t r = read(fd, buf + got, cap - 1 - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            int err = -errno;
            close(fd);
            return err;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = '\0';
    if (out_len) {
        *out_len = got;
    }
    return ANCO_OK;
}

pid_t anco_waitpid_retry(pid_t pid, int *status, int options) {
    pid_t r;
    do {
        r = waitpid(pid, status, options);
    } while (r < 0 && errno == EINTR);
    return r;
}

int anco_mount_loop_slice_ro(const char *img_path, uint64_t offset, uint64_t sizelimit,
                             const char *mnt_point, const char *fstype,
                             bool dry_run, char *out_loop, size_t loop_cap) {
    if (!img_path || !mnt_point || !fstype) {
        return ANCO_ERR_ARG;
    }
    if (out_loop && loop_cap > 0) {
        out_loop[0] = '\0';
    }
    if ((offset % 4096ull) != 0ull) {
        return ANCO_ERR_PROTO;
    }
    if (dry_run) {
        if (out_loop && loop_cap > 0) {
            anco_str_copy(out_loop, loop_cap, "/dev/block/loop-dryrun");
        }
        return ANCO_OK;
    }
    int rc = anco_mkdir_p(mnt_point, 0755);
    if (rc != ANCO_OK) return rc;

    int img_fd = open(img_path, O_RDONLY | O_CLOEXEC);
    if (img_fd < 0) return -errno;

    int ctl_fd = open("/dev/loop-control", O_RDWR | O_CLOEXEC);
    if (ctl_fd < 0) {
        int e = -errno;
        close(img_fd);
        return e;
    }
    int lnum = ioctl(ctl_fd, LOOP_CTL_GET_FREE);
    close(ctl_fd);
    if (lnum < 0) {
        int e = -errno;
        close(img_fd);
        return e;
    }

    char loop_path[64];
    snprintf(loop_path, sizeof(loop_path), "/dev/block/loop%d", lnum);
    int lfd = open(loop_path, O_RDONLY | O_CLOEXEC);
    if (lfd < 0) {
        snprintf(loop_path, sizeof(loop_path), "/dev/loop%d", lnum);
        lfd = open(loop_path, O_RDONLY | O_CLOEXEC);
    }
    if (lfd < 0) {
        int e = -errno;
        close(img_fd);
        return e;
    }

    if (ioctl(lfd, LOOP_SET_FD, img_fd) != 0) {
        int e = -errno;
        close(lfd);
        close(img_fd);
        return e;
    }

    struct loop_info64 li;
    memset(&li, 0, sizeof(li));
    li.lo_offset = offset;
    li.lo_sizelimit = sizelimit;
    li.lo_flags = LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR;
    if (ioctl(lfd, LOOP_SET_STATUS64, &li) != 0) {
        int e = -errno;
        (void)ioctl(lfd, LOOP_CLR_FD, 0);
        close(lfd);
        close(img_fd);
        return e;
    }

    int mrc = mount(loop_path, mnt_point, fstype, MS_RDONLY | MS_NODEV | MS_NOSUID, NULL);
    if (mrc != 0) {
        int e = -errno;
        (void)ioctl(lfd, LOOP_CLR_FD, 0);
        close(lfd);
        close(img_fd);
        return e;
    }

    /* Keep LO_FLAGS_AUTOCLEAR active so closing lfd preserves mount and auto-frees on umount */
    close(lfd);
    close(img_fd);
    if (out_loop && loop_cap > 0) {
        anco_str_copy(out_loop, loop_cap, loop_path);
    }
    return ANCO_OK;
}

int anco_binderfs_create_nodes(const char *binderfs_dir, uint32_t *out_created) {
    if (out_created) *out_created = 0;
    if (!binderfs_dir || binderfs_dir[0] != '/') {
        return ANCO_ERR_ARG;
    }
    char ctl_path[ANCO_R5_PATH_MAX];
    int n = snprintf(ctl_path, sizeof(ctl_path), "%s/binder-control", binderfs_dir);
    if (n <= 0 || (size_t)n >= sizeof(ctl_path)) return ANCO_ERR_NAMETOOLONG;

    int fd = open(ctl_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;

    static const char *const kNodes[3] = { "binder", "hwbinder", "vndbinder" };
    uint32_t created = 0;
    for (size_t i = 0; i < 3; ++i) {
        struct anco_binderfs_device_uapi dev;
        memset(&dev, 0, sizeof(dev));
        anco_str_copy(dev.name, sizeof(dev.name), kNodes[i]);
        if (ioctl(fd, ANCO_BINDER_CTL_ADD, &dev) == 0 || errno == EEXIST) {
            created++;
        }
    }
    close(fd);
    if (out_created) *out_created = created;
    return (created == 3u) ? ANCO_OK : ANCO_ERR_IO;
}

/* ---------------- FIPS 180-4 SHA-256 ---------------- */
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
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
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

void anco_sha256_bytes(const uint8_t *data, size_t len, uint8_t out_digest[32]) {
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
    if (rem > 0) {
        memcpy(pad, data + off, rem);
    }
    pad[rem] = 0x80u;
    size_t total_pad = (rem < 56) ? 64u : 128u;
    uint64_t bit_len = (uint64_t)len * 8ull;
    for (int i = 0; i < 8; ++i) {
        pad[total_pad - 1 - i] = (uint8_t)((bit_len >> (i * 8)) & 0xffu);
    }
    sha256_transform(state, pad);
    if (total_pad == 128u) {
        sha256_transform(state, pad + 64);
    }
    for (int i = 0; i < 8; ++i) {
        out_digest[i * 4]     = (uint8_t)((state[i] >> 24) & 0xffu);
        out_digest[i * 4 + 1] = (uint8_t)((state[i] >> 16) & 0xffu);
        out_digest[i * 4 + 2] = (uint8_t)((state[i] >> 8) & 0xffu);
        out_digest[i * 4 + 3] = (uint8_t)(state[i] & 0xffu);
    }
}

void anco_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    static const char hex[] = "0123456789abcdef";
    uint8_t dig[32];
    anco_sha256_bytes(data, len, dig);
    for (int i = 0; i < 32; ++i) {
        out_hex[i * 2]     = hex[(dig[i] >> 4) & 0xfu];
        out_hex[i * 2 + 1] = hex[dig[i] & 0xfu];
    }
    out_hex[64] = '\0';
}
