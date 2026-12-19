/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "../include/dijun_sidecar_mounts.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static bool has_prefix(const char *s, const char *pfx)
{
    return s && pfx && strncmp(s, pfx, strlen(pfx)) == 0;
}

static bool is_digits_only(const char *s)
{
    if (!s || !*s) return false;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return false;
    }
    return true;
}

int dijun_parse_init_args(int argc, char **argv, struct dijun_init_opts *opts)
{
    if (!opts) return -EINVAL;
    opts->stage = DIJUN_STAGE_S0;
    opts->core_erofs = "/vendor/etc/sidecar/sidecar_m4_unified.erofs";
    opts->cam_erofs = DIJUN_BUILTIN_CAM_EROFS_PATH;
    opts->modem_erofs = NULL;
    opts->npu_erofs = DIJUN_DEFAULT_NPU_EROFS_PATH;
    opts->uwb_erofs = DIJUN_DEFAULT_UWB_EROFS_PATH;
    opts->mitee_pay_erofs = DIJUN_DEFAULT_MITEE_PAY_EROFS_PATH;
    opts->allow_fastcharge_auth = false;
    opts->enable_nfc_bridge = false;
    opts->dry_run = false;
    opts->show_version = false;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (!arg) continue;
        if (strncmp(arg, "--stage=", 8) == 0) {
            const char *s = arg + 8;
            if (strcmp(s, "s0") == 0) opts->stage = DIJUN_STAGE_S0;
            else if (strcmp(s, "s1") == 0) opts->stage = DIJUN_STAGE_S1;
            else if (strcmp(s, "w3") == 0) opts->stage = DIJUN_STAGE_W3;
            else if (strcmp(s, "tier1") == 0) opts->stage = DIJUN_STAGE_TIER1;
            else if (strcmp(s, "tier2") == 0) opts->stage = DIJUN_STAGE_TIER2;
            else return -EINVAL;
        } else if (strncmp(arg, "--erofs=", 8) == 0) {
            opts->core_erofs = arg + 8;
        } else if (strncmp(arg, "--cam-erofs=", 12) == 0) {
            const char *v = arg + 12;
            opts->cam_erofs = (v[0] == '\0' || strcmp(v, "none") == 0) ? NULL : v;
        } else if (strncmp(arg, "--modem-erofs=", 14) == 0) {
            const char *v = arg + 14;
            opts->modem_erofs = (v[0] == '\0' || strcmp(v, "none") == 0) ? NULL : v;
        } else if (strncmp(arg, "--npu-erofs=", 12) == 0) {
            const char *v = arg + 12;
            opts->npu_erofs = (v[0] == '\0' || strcmp(v, "none") == 0) ? NULL : v;
        } else if (strncmp(arg, "--uwb-erofs=", 12) == 0) {
            const char *v = arg + 12;
            opts->uwb_erofs = (v[0] == '\0' || strcmp(v, "none") == 0) ? NULL : v;
        } else if (strncmp(arg, "--mitee-pay-erofs=", 18) == 0) {
            const char *v = arg + 18;
            opts->mitee_pay_erofs = (v[0] == '\0' || strcmp(v, "none") == 0) ? NULL : v;
        } else if (strcmp(arg, "--allow-fastcharge-auth") == 0) {
            opts->allow_fastcharge_auth = true;
        } else if (strcmp(arg, "--enable-nfc-bridge") == 0) {
            opts->enable_nfc_bridge = true;
        } else if (strcmp(arg, "--dry-run") == 0) {
            opts->dry_run = true;
        } else if (strcmp(arg, "--version") == 0) {
            opts->show_version = true;
        } else {
            return -EINVAL;
        }
    }
    return 0;
}

bool dijun_is_forbidden_dev_path(const char *path)
{
    if (!path || path[0] == '\0') return true;
    if (strstr(path, "/dri/card0") != NULL) return true;
    if (strcmp(path, "/dev/dri") == 0 || has_prefix(path, "/dev/dri/")) return true;
    if (strstr(path, "/rpmb0") != NULL || strstr(path, "rpmb") != NULL) return true;
    if (strcmp(path, "/dev/mem") == 0 || strcmp(path, "/dev/kmem") == 0) return true;
    return false;
}

bool dijun_is_cam_modem_bind_candidate(const char *host_path)
{
    if (dijun_is_forbidden_dev_path(host_path)) return false;
    if (!has_prefix(host_path, "/dev/")) return false;
    const char *base = host_path + 5;

    if (has_prefix(base, "video") && is_digits_only(base + 5)) return true;
    if (has_prefix(base, "v4l-subdev") && is_digits_only(base + 10)) return true;
    if (has_prefix(base, "media") && is_digits_only(base + 5)) return true;
    if (strcmp(base, "camlog") == 0 || strcmp(base, "cameralog") == 0) return true;
    if (strcmp(base, "ois") == 0 || (has_prefix(base, "ois") && is_digits_only(base + 3))) return true;
    if (strcmp(base, "vi530x") == 0) return true;
    if (strcmp(base, "stmvl53l8") == 0) return true;
    if (strcmp(base, "xr_dmabuf_helper") == 0) return true;
    if (strcmp(base, "xring_vdec") == 0) return true;
    if (strcmp(base, "xring_venc") == 0) return true;
    if (strcmp(base, "xring_vpu_memmap") == 0) return true;
    if (strcmp(base, "memalloc") == 0) return true;
    if (strcmp(base, "xrisp-manager") == 0) return true;
    if (strcmp(base, "xrisp-reg") == 0) return true;
    if (strcmp(base, "xrisp-rproc") == 0) return true;
    if (strcmp(base, "xrisp_ramlog") == 0) return true;
    if (has_prefix(base, "xrisp") && base[5] != '\0' && strchr(base + 5, '/') == NULL) return true;
    if (strcmp(base, "xvp_queue") == 0) return true;
    if (strcmp(base, "xvp") == 0) return true;
    if (strcmp(base, "mali0") == 0) return true;
    if (has_prefix(base, "hpc-") && base[4] != '\0' && strchr(base + 4, '/') == NULL) return true;
    if (strcmp(base, "ocm-buf") == 0) return true;
    if (strcmp(base, "npu_freq_qos_min") == 0) return true;
    if (strcmp(base, "npu_freq_qos_max") == 0) return true;
    if (strcmp(base, "xiaomi-nfcese") == 0) return true;
    if (strcmp(base, "sr200") == 0) return true;
    if (strcmp(base, "xr_meminfo") == 0) return true;
    if (strcmp(base, "graphics/dpu_iommu") == 0) return true;
    if (has_prefix(base, "dma_heap/") && base[9] != '\0' && strchr(base + 9, '/') == NULL) {
        return true;
    }
    if (strcmp(base, "wwan_pwrctl") == 0) return true;
    if (has_prefix(base, "wwanD0") && strchr(base, '/') == NULL) return true;
    if (has_prefix(base, "wwan") && strchr(base, '/') == NULL) return true;
    return false;
}

static void normalize_part_name(const char *part_or_path, char *out, size_t cap)
{
    if (!part_or_path || cap == 0) {
        if (cap > 0) out[0] = '\0';
        return;
    }
    const char *slash = strrchr(part_or_path, '/');
    const char *base = slash ? slash + 1 : part_or_path;
    snprintf(out, cap, "%s", base);
    size_t len = strlen(out);
    if (len > 2 && (strcmp(out + len - 2, "_a") == 0 || strcmp(out + len - 2, "_b") == 0)) {
        out[len - 2] = '\0';
    }
}

bool dijun_is_ufs_baseband_part(const char *part_or_path)
{
    static const char *const protected_parts[] = {
        "nvdata", "nvcfg", "protect_f", "protect_s",
        "persist", "modem", "sap", "mcf_ota"
    };
    char norm[64];
    normalize_part_name(part_or_path, norm, sizeof(norm));
    for (size_t i = 0; i < sizeof(protected_parts) / sizeof(protected_parts[0]); i++) {
        if (strcmp(norm, protected_parts[i]) == 0) return true;
    }
    return false;
}

static bool mount_opts_contain_token(const char *opts, const char *token)
{
    if (!opts || !token) return false;
    size_t tlen = strlen(token);
    const char *p = opts;
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t flen = comma ? (size_t)(comma - p) : strlen(p);
        if (flen == tlen && strncmp(p, token, tlen) == 0) return true;
        if (!comma) break;
        p = comma + 1;
    }
    return false;
}

static bool fs_requires_noload(const char *fstype)
{
    if (!fstype) return false;
    return strcmp(fstype, "ext4") == 0 || strcmp(fstype, "f2fs") == 0;
}

int dijun_validate_ufs_mount_request(const char *part_or_path, const char *fstype,
                                     unsigned long flags, const void *data)
{
    if (!dijun_is_ufs_baseband_part(part_or_path)) return 0;

    const unsigned long req = MS_RDONLY | MS_NOSUID | MS_NODEV;
    if ((flags & req) != req) {
        return -EPERM;
    }
    if (fs_requires_noload(fstype)) {
        const char *opt_str = (const char *)data;
        if (!mount_opts_contain_token(opt_str, "noload")) {
            return -EINVAL;
        }
    }
    return 0;
}

int dijun_checked_mount_raw(const char *src_dev, const char *target_dir,
                            const char *part_name, const char *fstype,
                            unsigned long flags, const void *data,
                            dijun_mount_fn_t mount_fn)
{
    if (!src_dev || !target_dir || !fstype) return -EINVAL;
    int vrc = dijun_validate_ufs_mount_request(part_name ? part_name : src_dev, fstype, flags, data);
    if (vrc != 0) return vrc;

    dijun_mount_fn_t fn = mount_fn ? mount_fn : mount;
    if (fn(src_dev, target_dir, fstype, flags, data) != 0) {
        return -errno;
    }
    return 0;
}

int dijun_mount_ufs_ro_checked(const char *src_dev, const char *target_dir,
                               const char *part_name, const char *fstype,
                               const char *extra_data, dijun_mount_fn_t mount_fn)
{
    if (!src_dev || !target_dir || !fstype) return -EINVAL;
    unsigned long safe_flags = MS_RDONLY | MS_NOSUID | MS_NODEV;
    char opt_buf[256];
    const void *data_arg = extra_data;

    if (fs_requires_noload(fstype)) {
        if (extra_data && extra_data[0] != '\0') {
            if (mount_opts_contain_token(extra_data, "noload")) {
                snprintf(opt_buf, sizeof(opt_buf), "%s", extra_data);
            } else {
                snprintf(opt_buf, sizeof(opt_buf), "noload,%s", extra_data);
            }
        } else {
            snprintf(opt_buf, sizeof(opt_buf), "noload");
        }
        data_arg = opt_buf;
    }

    return dijun_checked_mount_raw(src_dev, target_dir, part_name, fstype,
                                   safe_flags, data_arg, mount_fn);
}

static int mkdir_single(const char *path, mode_t mode)
{
    if (mkdir(path, mode) != 0 && errno != EEXIST) return -errno;
    return 0;
}

static void apply_owner_and_mode_path(const char *path, uid_t uid, gid_t gid, mode_t mode, bool follow)
{
    if (follow) {
        if (chown(path, uid, gid) != 0) {
            /* Ignore EPERM under unprivileged host tests. */
        }
        (void)chmod(path, mode & 07777);
    } else {
        if (lchown(path, uid, gid) != 0) {
            /* Ignore EPERM under unprivileged host tests. */
        }
    }
}

static int copy_one_reg_file(const char *src, const char *dst, const struct stat *st,
                             size_t max_file_bytes, size_t *rem_total)
{
    if (!S_ISREG(st->st_mode)) return 0;
    if (st->st_size < 0 || (size_t)st->st_size > max_file_bytes) return -EFBIG;
    if ((size_t)st->st_size > *rem_total) return -ENOSPC;

    int in_fd = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (in_fd < 0) return -errno;
    int out_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (out_fd < 0) {
        int err = -errno;
        close(in_fd);
        return err;
    }

    char buf[16384];
    ssize_t n;
    int rc = 0;
    while ((n = read(in_fd, buf, sizeof(buf))) > 0) {
        size_t off = 0;
        while (off < (size_t)n) {
            ssize_t w = write(out_fd, buf + off, (size_t)n - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                rc = -errno;
                break;
            }
            off += (size_t)w;
        }
        if (rc != 0) break;
        *rem_total -= (size_t)n;
    }
    if (n < 0 && rc == 0) rc = -errno;
    close(out_fd);
    close(in_fd);
    if (rc == 0) {
        apply_owner_and_mode_path(dst, st->st_uid, st->st_gid, st->st_mode, true);
    }
    return rc;
}

static int copy_one_symlink(const char *src, const char *dst, const struct stat *st)
{
    char target[1024];
    ssize_t tlen = readlink(src, target, sizeof(target) - 1);
    if (tlen < 0) return -errno;
    target[tlen] = '\0';
    (void)unlink(dst);
    if (symlink(target, dst) != 0) return -errno;
    apply_owner_and_mode_path(dst, st->st_uid, st->st_gid, st->st_mode, false);
    return 0;
}

static void mounts_diag_emit(const char *msg)
{
    if (!msg) return;
    size_t len = strlen(msg);
    if (len == 0) return;
    (void)write(STDERR_FILENO, msg, len);
    int kfd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (kfd >= 0) {
        char kbuf[560];
        int kn = snprintf(kbuf, sizeof(kbuf), "<4>dijun_sidecar_mounts: %s", msg);
        if (kn > 0) {
            size_t klen = ((size_t)kn < sizeof(kbuf)) ? (size_t)kn : (sizeof(kbuf) - 1);
            (void)write(kfd, kbuf, klen);
        }
        close(kfd);
    }
}

static int copy_tree_rec(const char *src_dir, const char *dst_dir, int depth,
                         size_t max_file_bytes, size_t *rem_total)
{
    if (depth > 24) return -ELOOP;
    DIR *d = opendir(src_dir);
    if (!d) return -errno;

    struct stat dir_st;
    bool have_dir_st = (lstat(src_dir, &dir_st) == 0 && S_ISDIR(dir_st.st_mode));

    int rc = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
            strcmp(de->d_name, "lost+found") == 0) {
            continue;
        }
        char sp[1024], dp[1024];
        int sn = snprintf(sp, sizeof(sp), "%s/%s", src_dir, de->d_name);
        int dn = snprintf(dp, sizeof(dp), "%s/%s", dst_dir, de->d_name);
        if (sn < 0 || (size_t)sn >= sizeof(sp) || dn < 0 || (size_t)dn >= sizeof(dp)) {
            rc = -ENAMETOOLONG;
            continue;
        }
        struct stat st;
        if (lstat(sp, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (mkdir_single(dp, 0700) == 0) {
                int sub_rc = copy_tree_rec(sp, dp, depth + 1, max_file_bytes, rem_total);
                if (sub_rc != 0 && rc == 0) rc = sub_rc;
                apply_owner_and_mode_path(dp, st.st_uid, st.st_gid, st.st_mode, true);
            }
        } else if (S_ISLNK(st.st_mode)) {
            int lrc = copy_one_symlink(sp, dp, &st);
            if (lrc != 0 && rc == 0) rc = lrc;
        } else if (S_ISREG(st.st_mode)) {
            int frc = copy_one_reg_file(sp, dp, &st, max_file_bytes, rem_total);
            if (frc == -ENOSPC) {
                char dmsg[512];
                (void)snprintf(dmsg, sizeof(dmsg),
                               "copy_tree_rec ENOSPC path=%s size=%lld rem_total=%zu\n",
                               sp, (long long)st.st_size, *rem_total);
                mounts_diag_emit(dmsg);
                rc = frc;
                break;
            }
            if (frc != 0) {
                char dmsg[512];
                if (frc == -EFBIG) {
                    (void)snprintf(dmsg, sizeof(dmsg),
                                   "copy_tree_rec EFBIG path=%s size=%lld max_file=%zu (propagating -EFBIG)\n",
                                   sp, (long long)st.st_size, max_file_bytes);
                } else {
                    (void)snprintf(dmsg, sizeof(dmsg),
                                   "copy_tree_rec err path=%s size=%lld rc=%d\n",
                                   sp, (long long)st.st_size, frc);
                }
                mounts_diag_emit(dmsg);
                if (rc == 0) rc = frc;
            }
        }
    }
    closedir(d);
    if (have_dir_st && depth == 0) {
        apply_owner_and_mode_path(dst_dir, dir_st.st_uid, dir_st.st_gid, dir_st.st_mode, true);
    }
    return rc;
}

static bool is_buf_all_zero(const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0) return false;
    }
    return true;
}

int dijun_copy_ro_block_to_sparse_file(const char *src_path, const char *dst_path,
                                       size_t max_bytes, uint64_t *out_bytes)
{
    if (!src_path || !dst_path || max_bytes == 0) return -EINVAL;
    if (out_bytes) *out_bytes = 0;

    int in_fd = open(src_path, O_RDONLY | O_CLOEXEC);
    if (in_fd < 0) return -errno;

    struct stat st;
    if (fstat(in_fd, &st) != 0) {
        int err = -errno;
        close(in_fd);
        return err;
    }

    uint64_t total_size = 0;
    if (S_ISBLK(st.st_mode)) {
        /* Prefer lseek(SEEK_END) before BLKGETSIZE64 so Enforcing=1 never needs
         * dev_block_file:blk_file {ioctl} on raw UFS block nodes. */
        off_t end_off = lseek(in_fd, 0, SEEK_END);
        if (end_off > 0) {
            (void)lseek(in_fd, 0, SEEK_SET);
            total_size = (uint64_t)end_off;
        } else if (ioctl(in_fd, BLKGETSIZE64, &total_size) != 0) {
            int err = (end_off < 0) ? -errno : -EINVAL;
            close(in_fd);
            return err;
        }
    } else if (S_ISREG(st.st_mode)) {
        if (st.st_size < 0) {
            close(in_fd);
            return -EINVAL;
        }
        total_size = (uint64_t)st.st_size;
    } else {
        close(in_fd);
        return -EINVAL;
    }

    if (total_size == 0 || total_size > (uint64_t)max_bytes) {
        close(in_fd);
        return (total_size == 0) ? -EINVAL : -EFBIG;
    }

    int out_fd = open(dst_path, O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (out_fd < 0) {
        int err = -errno;
        close(in_fd);
        return err;
    }

    uint8_t page[4096];
    uint64_t off = 0;
    int rc = 0;
    while (off < total_size) {
        size_t chunk = (size_t)((total_size - off > sizeof(page)) ? sizeof(page) : (total_size - off));
        ssize_t nr = pread(in_fd, page, chunk, (off_t)off);
        if (nr < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (nr == 0) break;
        if (!is_buf_all_zero(page, (size_t)nr)) {
            size_t woff = 0;
            while (woff < (size_t)nr) {
                ssize_t nw = pwrite(out_fd, page + woff, (size_t)nr - woff, (off_t)(off + woff));
                if (nw < 0) {
                    if (errno == EINTR) continue;
                    rc = -errno;
                    break;
                }
                woff += (size_t)nw;
            }
            if (rc != 0) break;
        }
        off += (uint64_t)nr;
    }

    if (rc == 0 && ftruncate(out_fd, (off_t)total_size) != 0) {
        rc = -errno;
    }
    close(out_fd);
    close(in_fd);
    if (rc == 0) {
        (void)chmod(dst_path, 0660);
        if (out_bytes) *out_bytes = total_size;
    }
    if (rc != 0) (void)unlink(dst_path);
    return rc;
}

int dijun_copy_tree_bounded(const char *src_dir, const char *dst_dir,
                            size_t max_total_bytes, size_t max_file_bytes)
{
    if (!src_dir || !dst_dir) return -EINVAL;
    size_t rem = max_total_bytes;
    (void)mkdir_single(dst_dir, 0771);
    return copy_tree_rec(src_dir, dst_dir, 0, max_file_bytes, &rem);
}

int dijun_parse_proc_devices_major(const char *proc_devices_text,
                                   const char *driver_name,
                                   uint32_t *out_major)
{
    if (!proc_devices_text || !driver_name || !driver_name[0] || !out_major) {
        return -EINVAL;
    }
    *out_major = 0;
    size_t dlen = strlen(driver_name);
    bool in_char_section = false;
    const char *p = proc_devices_text;

    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        while (len > 0 && (p[len - 1] == '\r' || p[len - 1] == ' ' || p[len - 1] == '\t')) {
            len--;
        }
        if (len >= 18 && strncmp(p, "Character devices:", 18) == 0) {
            in_char_section = true;
        } else if (len >= 14 && strncmp(p, "Block devices:", 14) == 0) {
            in_char_section = false;
        } else if (in_char_section && len > 0) {
            size_t i = 0;
            while (i < len && (p[i] == ' ' || p[i] == '\t')) i++;
            if (i < len && p[i] >= '0' && p[i] <= '9') {
                unsigned long maj = 0;
                while (i < len && p[i] >= '0' && p[i] <= '9') {
                    maj = maj * 10ul + (unsigned long)(p[i] - '0');
                    if (maj > 65535ul) break;
                    i++;
                }
                if (maj > 0ul && maj <= 65535ul && i < len && (p[i] == ' ' || p[i] == '\t')) {
                    while (i < len && (p[i] == ' ' || p[i] == '\t')) i++;
                    if (len - i == dlen && memcmp(p + i, driver_name, dlen) == 0) {
                        *out_major = (uint32_t)maj;
                        return 0;
                    }
                }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return -ENOENT;
}

int dijun_parse_sys_dev_major_minor(const char *sys_dev_text,
                                    uint32_t *out_major,
                                    uint32_t *out_minor)
{
    if (!sys_dev_text || !out_major || !out_minor) {
        return -EINVAL;
    }
    *out_major = 0;
    *out_minor = 0;

    const char *p = sys_dev_text;
    while (*p == ' ' || *p == '\t') p++;
    if (*p < '0' || *p > '9') return -EINVAL;

    char *end1 = NULL;
    unsigned long maj = strtoul(p, &end1, 10);
    if (!end1 || end1 == p || *end1 != ':' || maj == 0ul || maj > 65535ul) {
        return -EINVAL;
    }

    const char *q = end1 + 1;
    if (*q < '0' || *q > '9') return -EINVAL;
    char *end2 = NULL;
    unsigned long min = strtoul(q, &end2, 10);
    if (!end2 || end2 == q || min > 1048575ul) {
        return -EINVAL;
    }
    while (*end2 == ' ' || *end2 == '\t' || *end2 == '\r' || *end2 == '\n') {
        end2++;
    }
    if (*end2 != '\0') return -EINVAL;

    *out_major = (uint32_t)maj;
    *out_minor = (uint32_t)min;
    return 0;
}

bool dijun_should_bind_modem_ril_bridge(bool has_in_sidecar_root, bool has_in_modem_erofs)
{
    return has_in_modem_erofs && !has_in_sidecar_root;
}

int dijun_build_overlay_lowerdir_opts(const char *const *candidate_dirs, size_t candidate_cnt,
                                      char *out_opts, size_t out_cap, size_t *out_layer_cnt)
{
    if (out_layer_cnt) *out_layer_cnt = 0;
    if (!candidate_dirs || candidate_cnt == 0 || !out_opts || out_cap < 16) {
        return -EINVAL;
    }
    out_opts[0] = '\0';

    const char *core_dir = candidate_dirs[0];
    struct stat core_st;
    if (!core_dir || !core_dir[0] || stat(core_dir, &core_st) != 0 || !S_ISDIR(core_st.st_mode)) {
        return -ENOENT;
    }

    const char *accepted[12];
    size_t nl = 0;
    for (size_t i = 0; i < candidate_cnt && nl < 12; i++) {
        const char *cand = candidate_dirs[i];
        if (!cand || cand[0] == '\0') continue;
        if (strchr(cand, ':') != NULL || strchr(cand, ',') != NULL) {
            return -EINVAL;
        }
        struct stat st;
        if (stat(cand, &st) != 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }
        bool dup = false;
        for (size_t k = 0; k < nl; k++) {
            if (strcmp(accepted[k], cand) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            accepted[nl++] = cand;
        }
    }
    if (nl == 0) return -ENOENT;

    int n0 = snprintf(out_opts, out_cap, "lowerdir=");
    if (n0 < 0 || (size_t)n0 >= out_cap) return -ENOSPC;
    size_t pos = (size_t)n0;
    for (size_t j = 0; j < nl; j++) {
        int nw = snprintf(out_opts + pos, out_cap - pos, "%s%s",
                          accepted[j], (j + 1 < nl) ? ":" : "");
        if (nw < 0 || (size_t)nw >= (out_cap - pos)) {
            out_opts[0] = '\0';
            return -ENOSPC;
        }
        pos += (size_t)nw;
    }
    if (out_layer_cnt) *out_layer_cnt = nl;
    return 0;
}

int dijun_mount_readonly_overlay_or_bind(const char *const *candidate_dirs, size_t candidate_cnt,
                                         const char *target_dir, dijun_mount_fn_t mount_fn,
                                         size_t *out_layer_cnt)
{
    if (out_layer_cnt) *out_layer_cnt = 0;
    if (!candidate_dirs || candidate_cnt == 0 || !target_dir || !target_dir[0]) {
        return -EINVAL;
    }
    char opts_str[1536];
    size_t nl = 0;
    int brc = dijun_build_overlay_lowerdir_opts(candidate_dirs, candidate_cnt,
                                                opts_str, sizeof(opts_str), &nl);
    if (brc != 0) return brc;

    dijun_mount_fn_t fn = mount_fn ? mount_fn : mount;
    const char *core_dir = candidate_dirs[0];
    if (nl == 1) {
        if (fn(core_dir, target_dir, NULL, MS_BIND | MS_REC, NULL) != 0) {
            return -errno;
        }
        if (out_layer_cnt) *out_layer_cnt = 1;
        return 0;
    }

    if (fn("overlay", target_dir, "overlay", MS_RDONLY | MS_NODEV, opts_str) == 0) {
        if (out_layer_cnt) *out_layer_cnt = nl;
        return 0;
    }

    /* Graceful fallback to core MS_BIND|MS_REC if kernel overlayfs mount is unavailable */
    if (fn(core_dir, target_dir, NULL, MS_BIND | MS_REC, NULL) == 0) {
        if (out_layer_cnt) *out_layer_cnt = 1;
        return 0;
    }
    return -errno;
}

static int mkdir_tree_local(const char *path, mode_t mode)
{
    if (!path || path[0] == '\0') return -EINVAL;
    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) return -ENAMETOOLONG;
    for (char *p = tmp + 1; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -errno;
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -errno;
    return 0;
}

int dijun_mount_persist_ro_labeled(const char *src_dev, const char *target_dir,
                                   const char *fstype, dijun_mount_fn_t mount_fn)
{
    if (!src_dev || !target_dir || !fstype) return -EINVAL;
    int rc = dijun_mount_ufs_ro_checked(src_dev, target_dir, "persist", fstype,
                                        DIJUN_PERSIST_SELINUX_CONTEXT_OPT, mount_fn);
    if (rc == -EINVAL) {
        /* Fallback only if host/kernel filesystem lacks SELinux context= mount support */
        rc = dijun_mount_ufs_ro_checked(src_dev, target_dir, "persist", fstype,
                                        NULL, mount_fn);
    }
    return rc;
}

static int bind_dir_readonly(const char *src_dir, const char *dst_dir, dijun_mount_fn_t fn)
{
    if (fn(src_dir, dst_dir, NULL, MS_BIND, NULL) != 0) {
        return -errno;
    }
    unsigned long ro_flags = MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV;
    if (fn(NULL, dst_dir, NULL, ro_flags, NULL) != 0) {
        /* Preserve at least MS_REMOUNT|MS_BIND|MS_RDONLY if kernel rejects stricter flags */
        if (fn(NULL, dst_dir, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) != 0) {
            return -errno;
        }
    }
    return 0;
}

int dijun_bind_host_mali_hybris_ro(const char *host_mali_dir, const char *sidecar_root,
                                   bool bind_mali_drv_compat, dijun_mount_fn_t mount_fn)
{
    if (!host_mali_dir || !host_mali_dir[0] || !sidecar_root || !sidecar_root[0]) {
        return -EINVAL;
    }
    struct stat st;
    if (stat(host_mali_dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return -ENOENT;
    }

    dijun_mount_fn_t fn = mount_fn ? mount_fn : mount;
    char dst_vendor[512];
    int n1 = snprintf(dst_vendor, sizeof(dst_vendor), "%s/vendor/lib64/mali_hybris", sidecar_root);
    if (n1 < 0 || (size_t)n1 >= sizeof(dst_vendor)) return -ENAMETOOLONG;

    /* Note: when sidecar_root/vendor is already a read-only overlayfs, dst_vendor was pre-created
     * in /tmp/.sidecar_shim/vendor/lib64/mali_hybris; mkdir_tree_local is skipped if dir exists. */
    if (stat(dst_vendor, &st) != 0) {
        int mrc = mkdir_tree_local(dst_vendor, 0755);
        if (mrc != 0) return mrc;
    }
    int rc = bind_dir_readonly(host_mali_dir, dst_vendor, fn);
    if (rc != 0) return rc;

    if (bind_mali_drv_compat) {
        char dst_compat[512];
        int n2 = snprintf(dst_compat, sizeof(dst_compat), "%s/mnt/mali_drv/lib64/egl", sidecar_root);
        if (n2 < 0 || (size_t)n2 >= sizeof(dst_compat)) return -ENAMETOOLONG;
        if (stat(dst_compat, &st) != 0) {
            int mrc2 = mkdir_tree_local(dst_compat, 0755);
            if (mrc2 != 0) return mrc2;
        }
        int rc2 = bind_dir_readonly(host_mali_dir, dst_compat, fn);
        if (rc2 != 0) return rc2;
    }
    return 0;
}

static bool default_cam_erofs_readable(const char *path)
{
    struct stat st;
    if (!path || path[0] == '\0') return false;
    if (stat(path, &st) != 0) return false;
    if (!S_ISREG(st.st_mode) && !S_ISBLK(st.st_mode)) return false;
    return access(path, R_OK) == 0;
}

const char *dijun_resolve_cam_erofs_path(const char *requested_cam_erofs,
                                         bool (*readable_fn)(const char *))
{
    if (!requested_cam_erofs || requested_cam_erofs[0] == '\0' ||
        strcmp(requested_cam_erofs, "none") == 0) {
        return NULL;
    }
    bool (*chk)(const char *) = readable_fn ? readable_fn : default_cam_erofs_readable;
    static const char *const k_builtin_cam = DIJUN_BUILTIN_CAM_EROFS_PATH;
    static const char *const k_builtin_cam_core = "/vendor/etc/sidecar/camera_os4050_assets.core.erofs";

    bool is_legacy_ext = (strcmp(requested_cam_erofs, "/data/hmos_cam/camera_os4050_assets.erofs") == 0 ||
                          strcmp(requested_cam_erofs, "/data/hmos_cam/camera_os4050_assets.core.erofs") == 0 ||
                          strcmp(requested_cam_erofs, "/data/dijun-ext/camera_os4050_assets.erofs") == 0 ||
                          strcmp(requested_cam_erofs, "/data/dijun-ext/camera_os4050_assets.core.erofs") == 0);
    if (is_legacy_ext || strcmp(requested_cam_erofs, k_builtin_cam) == 0) {
        if (chk(k_builtin_cam)) return k_builtin_cam;
        if (chk(k_builtin_cam_core)) return k_builtin_cam_core;
        return NULL;
    }
    if (chk(requested_cam_erofs)) {
        return requested_cam_erofs;
    }
    if (chk(k_builtin_cam)) {
        return k_builtin_cam;
    }
    if (chk(k_builtin_cam_core)) {
        return k_builtin_cam_core;
    }
    return NULL;
}

const char *dijun_resolve_npu_erofs_path(const char *requested_npu_erofs,
                                         bool (*readable_fn)(const char *))
{
    if (!requested_npu_erofs || requested_npu_erofs[0] == '\0' ||
        strcmp(requested_npu_erofs, "none") == 0) {
        return NULL;
    }
    bool (*chk)(const char *) = readable_fn ? readable_fn : default_cam_erofs_readable;
    if (strcmp(requested_npu_erofs, DIJUN_BUILTIN_NPU_EROFS_PATH) == 0 ||
        strcmp(requested_npu_erofs, DIJUN_LEGACY_NPU_EROFS_PATH) == 0) {
        if (chk(DIJUN_BUILTIN_NPU_EROFS_PATH)) return DIJUN_BUILTIN_NPU_EROFS_PATH;
        if (chk(DIJUN_LEGACY_NPU_EROFS_PATH)) return DIJUN_LEGACY_NPU_EROFS_PATH;
        return NULL;
    }
    if (chk(requested_npu_erofs)) {
        return requested_npu_erofs;
    }
    if (chk(DIJUN_BUILTIN_NPU_EROFS_PATH)) {
        return DIJUN_BUILTIN_NPU_EROFS_PATH;
    }
    return NULL;
}

const char *dijun_resolve_uwb_erofs_path(const char *requested_uwb_erofs,
                                         bool (*readable_fn)(const char *))
{
    if (!requested_uwb_erofs || requested_uwb_erofs[0] == '\0' ||
        strcmp(requested_uwb_erofs, "none") == 0) {
        return NULL;
    }
    bool (*chk)(const char *) = readable_fn ? readable_fn : default_cam_erofs_readable;
    if (strcmp(requested_uwb_erofs, DIJUN_BUILTIN_UWB_EROFS_PATH) == 0 ||
        strcmp(requested_uwb_erofs, DIJUN_LEGACY_UWB_EROFS_PATH) == 0) {
        if (chk(DIJUN_BUILTIN_UWB_EROFS_PATH)) return DIJUN_BUILTIN_UWB_EROFS_PATH;
        if (chk(DIJUN_LEGACY_UWB_EROFS_PATH)) return DIJUN_LEGACY_UWB_EROFS_PATH;
        return NULL;
    }
    if (chk(requested_uwb_erofs)) {
        return requested_uwb_erofs;
    }
    if (chk(DIJUN_BUILTIN_UWB_EROFS_PATH)) {
        return DIJUN_BUILTIN_UWB_EROFS_PATH;
    }
    return NULL;
}

const char *dijun_resolve_mitee_pay_erofs_path(const char *requested_mpay_erofs,
                                               bool (*readable_fn)(const char *))
{
    if (!requested_mpay_erofs || requested_mpay_erofs[0] == '\0' ||
        strcmp(requested_mpay_erofs, "none") == 0) {
        return NULL;
    }
    bool (*chk)(const char *) = readable_fn ? readable_fn : default_cam_erofs_readable;
    if (strcmp(requested_mpay_erofs, DIJUN_BUILTIN_MITEE_PAY_EROFS_PATH) == 0 ||
        strcmp(requested_mpay_erofs, DIJUN_LEGACY_MITEE_PAY_EROFS_PATH) == 0) {
        if (chk(DIJUN_BUILTIN_MITEE_PAY_EROFS_PATH)) return DIJUN_BUILTIN_MITEE_PAY_EROFS_PATH;
        if (chk(DIJUN_LEGACY_MITEE_PAY_EROFS_PATH)) return DIJUN_LEGACY_MITEE_PAY_EROFS_PATH;
        return NULL;
    }
    if (chk(requested_mpay_erofs)) {
        return requested_mpay_erofs;
    }
    if (chk(DIJUN_BUILTIN_MITEE_PAY_EROFS_PATH)) {
        return DIJUN_BUILTIN_MITEE_PAY_EROFS_PATH;
    }
    return NULL;
}

const char *dijun_resolve_sidecar_micro_erofs(const char *name_or_path,
                                              bool (*readable_fn)(const char *))
{
    if (!name_or_path || name_or_path[0] == '\0' || strcmp(name_or_path, "none") == 0) {
        return NULL;
    }
    bool (*chk)(const char *) = readable_fn ? readable_fn : default_cam_erofs_readable;
    const char *slash = strrchr(name_or_path, '/');
    const char *bn = slash ? (slash + 1) : name_or_path;

    static const struct {
        const char *bn;
        const char *builtin_path;
        const char *legacy_ext;
    } k_micro_map[] = {
        { "npu_runtime.erofs",    DIJUN_BUILTIN_NPU_EROFS_PATH,          DIJUN_LEGACY_NPU_EROFS_PATH },
        { "uwb_fw.erofs",         DIJUN_BUILTIN_UWB_EROFS_PATH,          DIJUN_LEGACY_UWB_EROFS_PATH },
        { "mitee_pay_sidecar_assets.erofs", DIJUN_BUILTIN_MITEE_PAY_EROFS_PATH, DIJUN_LEGACY_MITEE_PAY_EROFS_PATH },
        { "hyper_fusion.erofs",   DIJUN_BUILTIN_HYPER_FUSION_EROFS_PATH, "/data/dijun-ext/hyper_fusion.erofs" },
        { "anco_engine_r5.erofs", DIJUN_BUILTIN_ANCO_ENGINE_EROFS_PATH,  "/data/dijun-ext/anco_engine_r5.erofs" },
    };
    for (size_t i = 0; i < sizeof(k_micro_map) / sizeof(k_micro_map[0]); i++) {
        if (strcmp(bn, k_micro_map[i].bn) == 0) {
            if (chk(k_micro_map[i].builtin_path)) {
                return k_micro_map[i].builtin_path;
            }
            if (strcmp(name_or_path, k_micro_map[i].builtin_path) != 0 &&
                strcmp(name_or_path, k_micro_map[i].legacy_ext) != 0 &&
                chk(name_or_path)) {
                return name_or_path;
            }
            if (chk(k_micro_map[i].legacy_ext)) {
                return k_micro_map[i].legacy_ext;
            }
            return NULL;
        }
    }
    if (strcmp(bn, "anco_os4_gms_rootfs.erofs") == 0) {
        if (chk(name_or_path)) return name_or_path;
        if (chk(DIJUN_OPTIONAL_ANCO_ROOTFS_EROFS_PATH)) return DIJUN_OPTIONAL_ANCO_ROOTFS_EROFS_PATH;
        return NULL;
    }
    return chk(name_or_path) ? name_or_path : NULL;
}

bool dijun_mpay_sock_ident_from_stat(const struct stat *st, struct dijun_sock_ident *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!st || !S_ISSOCK(st->st_mode)) {
        return false;
    }
    out->valid = true;
    out->dev = st->st_dev;
    out->ino = st->st_ino;
    out->ctime_sec = (int64_t)st->st_ctim.tv_sec;
    out->ctime_nsec = (int64_t)st->st_ctim.tv_nsec;
    return true;
}

bool dijun_mpay_sock_ident_equal(const struct dijun_sock_ident *a, const struct dijun_sock_ident *b)
{
    if (!a || !b || !a->valid || !b->valid) {
        return false;
    }
    return a->dev == b->dev &&
           a->ino == b->ino &&
           a->ctime_sec == b->ctime_sec &&
           a->ctime_nsec == b->ctime_nsec;
}

static void dijun_mpay_unlink_if_type(int dirfd, const char *name, bool expect_sock)
{
    struct stat st;
    if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return;
    }
    if (expect_sock ? S_ISSOCK(st.st_mode) : S_ISREG(st.st_mode)) {
        (void)unlinkat(dirfd, name, 0);
    }
}

/* [XVER-P0-1] Executed strictly inside u:r:dijun_sidecar_init:s0 (ALLOW on data_vendor
 * dir/file/sock_file remove_name+unlink; zero chipset_init rm) ONLY when boot_id changes
 * or is missing on a fresh boot, BEFORE atomically publishing the new boot_id. */
static void dijun_mpay_cleanup_stale_cross_reboot(int base_dfd)
{
    static const char *const k_stale_state_files[] = {
        "host_unlocked",
        "host_fp_busy",
        "enroll_active",
        "anco_fg_active",
        "lease_active",
        "active_soter_session",
        "last_screen_off_ms",
        "pay_auth_active",
        "s4_enabled",
        "authwidget_fg",
    };

    int state_dfd = openat(base_dfd, "state", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (state_dfd >= 0) {
        for (size_t i = 0; i < sizeof(k_stale_state_files) / sizeof(k_stale_state_files[0]); ++i) {
            dijun_mpay_unlink_if_type(state_dfd, k_stale_state_files[i], false);
        }
        close(state_dfd);
    }

    int pin_dfd = openat(base_dfd, "pin_state", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (pin_dfd >= 0) {
        dijun_mpay_unlink_if_type(pin_dfd, "last_unlock_ms", false);
        close(pin_dfd);
    }

    dijun_mpay_unlink_if_type(base_dfd, "host_ctl.sock", true);
    dijun_mpay_unlink_if_type(base_dfd, "upstream.sock", true);
}

static pthread_mutex_t g_mpay_bid_umask_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_mpay_bid_tmp_seq = 0u;

int dijun_publish_mpay_boot_id(const char *shared_dir, const char *proc_boot_id_path)
{
    if (!shared_dir || !shared_dir[0]) {
        return -EINVAL;
    }
    const char *src_path = (proc_boot_id_path && proc_boot_id_path[0])
                               ? proc_boot_id_path
                               : "/proc/sys/kernel/random/boot_id";
    int bfd = open(src_path, O_RDONLY | O_CLOEXEC);
    if (bfd < 0) {
        return -errno;
    }
    char raw[48];
    ssize_t rn = read(bfd, raw, sizeof(raw) - 1u);
    close(bfd);
    if (rn < 36) {
        return -EIO;
    }
    raw[rn] = '\0';
    char bid[40];
    for (size_t i = 0; i < 36u; ++i) {
        char c = raw[i];
        bool okc = ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                    (c >= 'A' && c <= 'F') || c == '-');
        if (!okc) {
            return -EINVAL;
        }
        bid[i] = c;
    }
    bid[36] = '\n';

    int base_dfd = open(shared_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (base_dfd < 0) {
        return (errno == ELOOP) ? -EPERM : -errno;
    }

    bool boot_id_matches = false;
    struct stat est;
    if (fstatat(base_dfd, "boot_id", &est, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(est.st_mode)) {
            close(base_dfd);
            return -EPERM;
        }
        int efd = openat(base_dfd, "boot_id", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (efd >= 0) {
            char cur[48];
            ssize_t cn = read(efd, cur, sizeof(cur) - 1u);
            close(efd);
            if (cn > 0) {
                while (cn > 0 && (cur[cn - 1] == '\n' || cur[cn - 1] == '\r')) {
                    cn--;
                }
                if (cn == 36 && memcmp(cur, bid, 36u) == 0) {
                    boot_id_matches = true;
                    if ((est.st_mode & 0444) == 0444) {
                        close(base_dfd);
                        return 0;
                    }
                }
            }
        }
    } else if (errno != ENOENT) {
        int se = errno;
        close(base_dfd);
        return -(se ? se : EIO);
    }

    /* Sweep cross-reboot stale state/pin_state/sockets ONLY on new boot generation
     * (never on same-boot mode repair or repeated verification calls). */
    if (!boot_id_matches) {
        dijun_mpay_cleanup_stale_cross_reboot(base_dfd);
    }

    char tmp_name[64];
    uint32_t seq = __atomic_add_fetch(&g_mpay_bid_tmp_seq, 1u, __ATOMIC_RELAXED);
    int tn = snprintf(tmp_name, sizeof(tmp_name), ".boot_id.%ld.%u.tmp", (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) {
        close(base_dfd);
        return -ENAMETOOLONG;
    }
    dijun_mpay_unlink_if_type(base_dfd, tmp_name, false);
    pthread_mutex_lock(&g_mpay_bid_umask_mu);
    mode_t old_um = umask(0022);
    int fd = openat(base_dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, (mode_t)0644);
    int oerr = errno;
    (void)umask(old_um);
    pthread_mutex_unlock(&g_mpay_bid_umask_mu);
    if (fd < 0) {
        close(base_dfd);
        return -(oerr ? oerr : EIO);
    }
    size_t off = 0u;
    bool ok = true;
    while (off < 37u) {
        ssize_t w;
        do {
            w = write(fd, bid + off, 37u - off);
        } while (w < 0 && errno == EINTR);
        if (w <= 0) {
            ok = false;
            break;
        }
        off += (size_t)w;
    }
    close(fd);
    if (!ok || renameat(base_dfd, tmp_name, base_dfd, "boot_id") != 0) {
        int rerr = errno;
        (void)unlinkat(base_dfd, tmp_name, 0);
        close(base_dfd);
        return -(rerr ? rerr : EIO);
    }
    close(base_dfd);
    return 0;
}

static bool root_has_dotdot_segment(const char *p)
{
    const char *cur = p;
    while (*cur) {
        while (*cur == '/') cur++;
        if (!*cur) break;
        const char *seg = cur;
        while (*cur && *cur != '/') cur++;
        size_t len = (size_t)(cur - seg);
        if (len == 2u && seg[0] == '.' && seg[1] == '.') {
            return true;
        }
    }
    return false;
}

static bool has_ctrl_char(const char *s)
{
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20u || *p == 0x7fu) return true;
    }
    return false;
}

static bool symlinkat_matches_target(int dirfd, const char *name, const char *target, size_t tlen)
{
    char cur[512];
    if (tlen >= sizeof(cur)) return false;
    ssize_t rl = readlinkat(dirfd, name, cur, sizeof(cur));
    return (rl >= 0 && (size_t)rl == tlen && memcmp(cur, target, tlen) == 0);
}

int dijun_wire_sidecar_dnsproxyd_symlink(const char *sidecar_root, const char *target_override)
{
    if (!sidecar_root || sidecar_root[0] != '/') return -EINVAL;
    if (has_ctrl_char(sidecar_root) || root_has_dotdot_segment(sidecar_root)) return -EINVAL;

    const char *target = target_override ? target_override : DIJUN_SIDECAR_DNSPROXYD_REL_TARGET;
    size_t tlen = strlen(target);
    if (tlen == 0u || tlen >= 256u || has_ctrl_char(target)) return -EINVAL;

    size_t rlen = strlen(sidecar_root);
    while (rlen > 0u && sidecar_root[rlen - 1u] == '/') {
        rlen--;
    }

    char dev_dir[512];
    if (rlen >= sizeof(dev_dir) - sizeof("/dev/socket/dnsproxyd")) {
        return -ENAMETOOLONG;
    }
    int n_dev = snprintf(dev_dir, sizeof(dev_dir), "%.*s/dev", (int)rlen, sidecar_root);
    if (n_dev < 0 || (size_t)n_dev >= sizeof(dev_dir)) return -ENAMETOOLONG;

    /* Anchor on O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC dirfds to eliminate TOCTOU symlink races. */
    int dev_fd = open(dev_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dev_fd < 0) {
        return (errno == ELOOP) ? -ENOTDIR : -errno;
    }

    int sock_fd = openat(dev_fd, "socket", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sock_fd < 0) {
        int saved = errno;
        if (saved != ENOENT) {
            close(dev_fd);
            return (saved == ELOOP) ? -ENOTDIR : -saved;
        }
        if (mkdirat(dev_fd, "socket", 0755) != 0 && errno != EEXIST) {
            int me = errno;
            close(dev_fd);
            return -me;
        }
        sock_fd = openat(dev_fd, "socket", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (sock_fd < 0) {
            int oe = errno;
            close(dev_fd);
            return (oe == ELOOP) ? -ENOTDIR : -oe;
        }
    }
    close(dev_fd);

    static const char k_name[] = "dnsproxyd";
    struct stat st;
    if (fstatat(sock_fd, k_name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISDIR(st.st_mode)) {
            close(sock_fd);
            return -EISDIR;
        }
        if (S_ISLNK(st.st_mode) && symlinkat_matches_target(sock_fd, k_name, target, tlen)) {
            close(sock_fd);
            return 0;
        }
        if (unlinkat(sock_fd, k_name, 0) != 0 && errno != ENOENT) {
            int ue = errno;
            close(sock_fd);
            return -ue;
        }
    } else if (errno != ENOENT) {
        int se = errno;
        close(sock_fd);
        return -se;
    }

    if (symlinkat(target, sock_fd, k_name) != 0) {
        int saved = errno;
        if (saved == EEXIST &&
            fstatat(sock_fd, k_name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISLNK(st.st_mode) &&
            symlinkat_matches_target(sock_fd, k_name, target, tlen)) {
            close(sock_fd);
            return 0;
        }
        close(sock_fd);
        return -saved;
    }
    close(sock_fd);
    return 0;
}
