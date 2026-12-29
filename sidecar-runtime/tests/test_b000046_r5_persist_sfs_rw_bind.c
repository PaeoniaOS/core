/* SPDX-License-Identifier: Apache-2.0
 * test_b000046_r5_persist_sfs_rw_bind.c - b000046-r5 Track 2A Sidecar SFS Persistence Regression Gate
 *
 * Verifies:
 *   1. Standard factory RO persist (/mnt/vendor/persist/data exists):
 *      - One-time bounded transactional seed copies factory dirf.db & widevine tree into persistent RW backing_dir
 *      - Writes .seeded_from_ro_persist marker atomically (with fsync), removes .seed_in_progress & .seed_staging,
 *        and MS_BINDs backing_dir -> <ro_persist>/data (RW)
 *      - Subsequent boot NEVER clobbers enrolled face templates or mutated dirf.db in backing_dir
 *      - Raw UFS persist partition policy strictly rejects any RW mount (-EPERM)
 *   2. Defensive fallback (factory RO persist lacks data/ subdir):
 *      - MS_MOVE -> .ro_persist + 4M tmpfs + sibling symlinks (audio/camera) + mkdir data + MS_BIND RW
 *   3. Fail-Closed validation on invalid/traversal/file/zero-budget inputs
 *   4. Static source wiring audit on dijun_sidecar_init.c (mitee/sfs_data, mitee/persist_data,
 *      face pre-created; ZERO /data/user/0; RO persist preserved; SFS RW bind invoked)
 *   5. P1-1 crash/power-loss & partial-copy recovery:
 *      - Boot 1 mid-copy -EFBIG (-27) failure leaves .seed_in_progress, ZERO marker, ZERO partial files in backing_dir;
 *        Boot 2 automatically recovers, seeds f1+f2+widevine+marker; Boot 3 preserves user-enrolled template
 *      - Simulated mid-commit power loss (partial f1 + 0555 subdir + .seed_in_progress + .seed_staging, no marker):
 *        Boot 2 purges partial residue and re-seeds complete tree; Boot 3 preserves user-enrolled template
 *      - Post-marker/pre-unlink crash (both regular marker and regular .seed_in_progress present):
 *        cleans stale sentinel without overwriting user templates
 *   6. P1-2 fallback failure rollback (symlink / mkdir EACCES / data non-dir / marker write / MS_BIND failures):
 *      - Automatically runs umount2(ro_dir, MNT_DETACH) then MS_MOVE(.ro_persist -> ro_dir), restores original RO
 *        persist tree intact with ZERO leftover tmpfs/symlinks/data/.ro_persist, and returns real negative errno
 *   7. P1-2 Fail-Closed lstat checks on ro_moved (symlink/reg) and marker/sentinel/staging (symlink/dir/EACCES)
 *   8. Zero leaked file descriptors (fd_delta == 0)
 */
#define _GNU_SOURCE
#include "dijun_sidecar_mounts.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK_R5(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "[R5_SFS_FAIL] line=%d: %s\n", __LINE__, (msg)); g_fail++; } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

static bool write_str_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    size_t len = strlen(text);
    ssize_t w = write(fd, text, len);
    close(fd);
    return w == (ssize_t)len;
}

static bool write_repeated_file(const char *path, char ch, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    char *buf = (char *)malloc(len);
    if (!buf) {
        close(fd);
        return false;
    }
    memset(buf, ch, len);
    ssize_t w = write(fd, buf, len);
    free(buf);
    close(fd);
    return w == (ssize_t)len;
}

static bool read_str_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n < 0) return false;
    buf[n] = '\0';
    return true;
}

static char *read_whole_file(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    rewind(fp);
    char *buf = (char *)calloc(1u, (size_t)sz + 1u);
    if (!buf) { fclose(fp); return NULL; }
    if (sz > 0 && fread(buf, 1u, (size_t)sz, fp) != (size_t)sz) {
        free(buf);
        fclose(fp);
        return NULL;
    }
    fclose(fp);
    return buf;
}

static bool path_exists_lstat(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0;
}

static void empty_dir_contents_recursive(const char *dir_path, int depth)
{
    if (depth > 16) return;
    (void)chmod(dir_path, 0755);
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[512];
        int cn = snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
        if (cn <= 0 || (size_t)cn >= sizeof(child)) continue;
        struct stat st;
        if (lstat(child, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            empty_dir_contents_recursive(child, depth + 1);
            (void)rmdir(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
}

typedef enum {
    OP_MOUNT = 1,
    OP_UMOUNT2 = 2,
} OpKind;

typedef struct {
    OpKind kind;
    char src[256];
    char dst[256];
    char fstype[32];
    unsigned long flags;
    int umount_flags;
    char data[128];
} OpCall;

typedef struct {
    char src[256];
    char dst[256];
    char fstype[32];
    unsigned long flags;
    char data[128];
} MountCall;

typedef enum {
    TMPFS_FAULT_NONE = 0,
    TMPFS_FAULT_SYMLINK_CONFLICT = 1,
    TMPFS_FAULT_MKDIR_EACCES = 2,
    TMPFS_FAULT_DATA_NOTDIR = 3,
} TmpfsFaultMode;

static OpCall g_ops[32];
static size_t g_op_cnt = 0;
static MountCall g_mcalls[16];
static size_t g_mcall_cnt = 0;
static bool g_sim_move_fs = false;
static int g_fail_bind_errno = 0;
static TmpfsFaultMode g_tmpfs_fault = TMPFS_FAULT_NONE;
static char g_sim_tmpfs_dir[256];

static void reset_mcalls_ex(bool sim_move, int fail_bind_errno, TmpfsFaultMode tmpfs_fault)
{
    memset(g_ops, 0, sizeof(g_ops));
    g_op_cnt = 0;
    memset(g_mcalls, 0, sizeof(g_mcalls));
    g_mcall_cnt = 0;
    g_sim_move_fs = sim_move;
    g_fail_bind_errno = fail_bind_errno;
    g_tmpfs_fault = tmpfs_fault;
    g_sim_tmpfs_dir[0] = '\0';
}

static void reset_mcalls(bool sim_move)
{
    reset_mcalls_ex(sim_move, 0, TMPFS_FAULT_NONE);
}

/* Host-test ELF interposition of libc umount2() so production dijun_sidecar_mounts.c
 * calls real umount2(ro_dir, MNT_DETACH) with zero #ifdef hooks or test exports. */
int umount2(const char *target, int flags)
{
    if (g_op_cnt < 32u) {
        OpCall *op = &g_ops[g_op_cnt++];
        op->kind = OP_UMOUNT2;
        snprintf(op->dst, sizeof(op->dst), "%s", target ? target : "");
        op->umount_flags = flags;
    }
    if (target && g_sim_tmpfs_dir[0] != '\0' && strcmp(target, g_sim_tmpfs_dir) == 0) {
        /* Simulate kernel detaching the tmpfs: discard all ephemeral symlinks/dirs in target */
        empty_dir_contents_recursive(target, 0);
        g_sim_tmpfs_dir[0] = '\0';
    }
    return 0;
}

static int mock_mount_fn(const char *source, const char *target,
                         const char *filesystemtype,
                         unsigned long mountflags, const void *data)
{
    if (g_op_cnt < 32u) {
        OpCall *op = &g_ops[g_op_cnt++];
        op->kind = OP_MOUNT;
        snprintf(op->src, sizeof(op->src), "%s", source ? source : "");
        snprintf(op->dst, sizeof(op->dst), "%s", target ? target : "");
        snprintf(op->fstype, sizeof(op->fstype), "%s", filesystemtype ? filesystemtype : "");
        op->flags = mountflags;
        snprintf(op->data, sizeof(op->data), "%s", data ? (const char *)data : "");
    }
    if (g_mcall_cnt < 16u) {
        MountCall *c = &g_mcalls[g_mcall_cnt++];
        snprintf(c->src, sizeof(c->src), "%s", source ? source : "");
        snprintf(c->dst, sizeof(c->dst), "%s", target ? target : "");
        snprintf(c->fstype, sizeof(c->fstype), "%s", filesystemtype ? filesystemtype : "");
        c->flags = mountflags;
        snprintf(c->data, sizeof(c->data), "%s", data ? (const char *)data : "");
    }
    if (g_fail_bind_errno != 0 && (mountflags & MS_BIND) != 0ul) {
        errno = g_fail_bind_errno;
        return -1;
    }
    if (g_sim_move_fs && (mountflags & MS_MOVE) != 0ul && source && target) {
        /* Simulate kernel MS_MOVE: target must be an empty mountpoint directory */
        if (rmdir(target) != 0) {
            return -1;
        }
        if (rename(source, target) != 0) {
            return -1;
        }
        if (mkdir(source, 0755) != 0) {
            return -1;
        }
    }
    if (filesystemtype && strcmp(filesystemtype, "tmpfs") == 0 && target) {
        snprintf(g_sim_tmpfs_dir, sizeof(g_sim_tmpfs_dir), "%s", target);
        if (g_tmpfs_fault == TMPFS_FAULT_SYMLINK_CONFLICT) {
            char conflict[384];
            snprintf(conflict, sizeof(conflict), "%s/camera", target);
            if (!write_str_file(conflict, "BLOCK_SYMLINK")) {
                errno = EIO;
                return -1;
            }
        } else if (g_tmpfs_fault == TMPFS_FAULT_MKDIR_EACCES) {
            if (chmod(target, 0555) != 0) {
                return -1;
            }
        } else if (g_tmpfs_fault == TMPFS_FAULT_DATA_NOTDIR) {
            char conflict[384];
            snprintf(conflict, sizeof(conflict), "%s/data", target);
            if (!write_str_file(conflict, "NOT_A_DIR")) {
                errno = EIO;
                return -1;
            }
        }
    }
    return 0;
}

static void test_case1_existing_ro_persist_data_seed_and_reboot(const char *tmp)
{
    char ro_dir[320], ro_data[352], ro_wv[384], f_dirf[416], f_wv[416];
    char bk_dir[320], bk_dirf[416], bk_wv[416], bk_tpl[416], bk_mark[416], bk_ip[416], bk_stg[416];
    snprintf(ro_dir, sizeof(ro_dir), "%s/c1_ro_persist", tmp);
    snprintf(ro_data, sizeof(ro_data), "%s/data", ro_dir);
    snprintf(ro_wv, sizeof(ro_wv), "%s/widevine", ro_data);
    snprintf(f_dirf, sizeof(f_dirf), "%s/dirf.db", ro_data);
    snprintf(f_wv, sizeof(f_wv), "%s/wv.bin", ro_wv);
    snprintf(bk_dir, sizeof(bk_dir), "%s/c1_backing_persist_data", tmp);
    snprintf(bk_dirf, sizeof(bk_dirf), "%s/dirf.db", bk_dir);
    snprintf(bk_wv, sizeof(bk_wv), "%s/widevine/wv.bin", bk_dir);
    snprintf(bk_tpl, sizeof(bk_tpl), "%s/0", bk_dir);
    snprintf(bk_mark, sizeof(bk_mark), "%s/%s", bk_dir, DIJUN_SIDECAR_PERSIST_SFS_SEED_MARKER);
    snprintf(bk_ip, sizeof(bk_ip), "%s/.seed_in_progress", bk_dir);
    snprintf(bk_stg, sizeof(bk_stg), "%s/.seed_staging", bk_dir);

    CHECK_R5(mkdir(ro_dir, 0755) == 0 && mkdir(ro_data, 0755) == 0 && mkdir(ro_wv, 0755) == 0,
             "C1: create mock RO persist/data tree");
    CHECK_R5(write_str_file(f_dirf, "FACTORY_DIRF_V1") &&
             write_str_file(f_wv, "FACTORY_WIDEVINE_KEYBOX"),
             "C1: seed factory persist/data files");

    /* Boot 1: Seeds factory files once and MS_BINDs RW backing_dir onto <ro_persist>/data */
    reset_mcalls(false);
    int rc1 = dijun_setup_persist_sfs_data_rw_bind(
        ro_dir, bk_dir,
        DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
        DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
        mock_mount_fn);
    char buf[128];
    struct stat mst;
    CHECK_R5(rc1 == 0 &&
             g_mcall_cnt == 1u &&
             strcmp(g_mcalls[0].src, bk_dir) == 0 &&
             strcmp(g_mcalls[0].dst, ro_data) == 0 &&
             g_mcalls[0].flags == MS_BIND &&
             (g_mcalls[0].flags & MS_RDONLY) == 0ul,
             "C1: Boot 1 binds persistent RW backing_dir onto <ro_persist>/data");
    CHECK_R5(read_str_file(bk_dirf, buf, sizeof(buf)) && strcmp(buf, "FACTORY_DIRF_V1") == 0 &&
             read_str_file(bk_wv, buf, sizeof(buf)) && strcmp(buf, "FACTORY_WIDEVINE_KEYBOX") == 0 &&
             lstat(bk_mark, &mst) == 0 && S_ISREG(mst.st_mode) &&
             !path_exists_lstat(bk_ip) && !path_exists_lstat(bk_stg),
             "C1: Boot 1 seeded factory dirf.db + widevine, created marker, cleaned sentinel & staging");

    /* Simulate 0x520b ENROLL_END persisting template "0" and updating dirf.db inside backing_dir */
    CHECK_R5(write_str_file(bk_tpl, "ENROLLED_FACE_TEMPLATE_00410064") &&
             write_str_file(bk_dirf, "UPDATED_DIRF_WITH_FACE_V2"),
             "C1: simulate tee-supplicant 0x520b SFS template persistence");

    /* Boot 2 (reboot): MUST NOT overwrite enrolled template or updated dirf.db! */
    reset_mcalls(false);
    int rc2 = dijun_setup_persist_sfs_data_rw_bind(
        ro_dir, bk_dir,
        DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
        DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
        mock_mount_fn);
    CHECK_R5(rc2 == 0 && g_mcall_cnt == 1u && g_mcalls[0].flags == MS_BIND,
             "C1: Boot 2 re-binds backing_dir cleanly");
    CHECK_R5(read_str_file(bk_dirf, buf, sizeof(buf)) && strcmp(buf, "UPDATED_DIRF_WITH_FACE_V2") == 0 &&
             read_str_file(bk_tpl, buf, sizeof(buf)) && strcmp(buf, "ENROLLED_FACE_TEMPLATE_00410064") == 0,
             "C1: Boot 2 preserves enrolled face template & updated dirf.db across reboot (no clobber)");

    /* Raw UFS persist MUST remain strictly MS_RDONLY enforced */
    CHECK_R5(dijun_validate_ufs_mount_request("persist", "ext4", MS_NOSUID | MS_NODEV, "noload") == -EPERM &&
             dijun_validate_ufs_mount_request("persist", "ext4", MS_RDONLY | MS_NOSUID | MS_NODEV, "noload") == 0,
             "C1: raw UFS persist RW mount strictly blocked (-EPERM), RO+noload allowed");
}

static void test_case2_missing_data_subdir_fallback(const char *tmp)
{
    char mnt_parent[288], ro_dir[320], ro_audio[352], ro_cam[352], bk_dir[320];
    snprintf(mnt_parent, sizeof(mnt_parent), "%s/c2_mnt_vendor", tmp);
    snprintf(ro_dir, sizeof(ro_dir), "%s/persist", mnt_parent);
    snprintf(ro_audio, sizeof(ro_audio), "%s/audio", ro_dir);
    snprintf(ro_cam, sizeof(ro_cam), "%s/camera", ro_dir);
    snprintf(bk_dir, sizeof(bk_dir), "%s/c2_backing_persist_data", tmp);

    CHECK_R5(mkdir(mnt_parent, 0755) == 0 && mkdir(ro_dir, 0755) == 0 &&
             mkdir(ro_audio, 0755) == 0 && mkdir(ro_cam, 0755) == 0,
             "C2: create RO persist lacking data/ subdir");

    reset_mcalls(true);
    int rc = dijun_setup_persist_sfs_data_rw_bind(
        ro_dir, bk_dir,
        DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
        DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
        mock_mount_fn);

    char link_audio[384], link_cam[384], tgt[256], data_dir[384], ro_moved[384];
    snprintf(link_audio, sizeof(link_audio), "%s/audio", ro_dir);
    snprintf(link_cam, sizeof(link_cam), "%s/camera", ro_dir);
    snprintf(data_dir, sizeof(data_dir), "%s/data", ro_dir);
    snprintf(ro_moved, sizeof(ro_moved), "%s/.ro_persist", mnt_parent);

    ssize_t la = readlink(link_audio, tgt, sizeof(tgt) - 1u);
    if (la >= 0) tgt[la] = '\0';
    bool audio_lnk_ok = (la > 0 && strcmp(tgt, "../.ro_persist/audio") == 0);
    ssize_t lc = readlink(link_cam, tgt, sizeof(tgt) - 1u);
    if (lc >= 0) tgt[lc] = '\0';
    bool cam_lnk_ok = (lc > 0 && strcmp(tgt, "../.ro_persist/camera") == 0);

    struct stat dst;
    CHECK_R5(rc == 0 && g_mcall_cnt == 3u &&
             g_mcalls[0].flags == MS_MOVE && strcmp(g_mcalls[0].dst, ro_moved) == 0 &&
             strcmp(g_mcalls[1].fstype, "tmpfs") == 0 && strcmp(g_mcalls[1].dst, ro_dir) == 0 &&
             g_mcalls[2].flags == MS_BIND && strcmp(g_mcalls[2].src, bk_dir) == 0 &&
             strcmp(g_mcalls[2].dst, data_dir) == 0,
             "C2: missing data/ fallback performs MS_MOVE -> .ro_persist + tmpfs + MS_BIND RW data/");
    CHECK_R5(audio_lnk_ok && cam_lnk_ok &&
             lstat(data_dir, &dst) == 0 && S_ISDIR(dst.st_mode),
             "C2: fallback preserves audio/camera RO symlinks and creates data/ mountpoint");
}

static void test_case3_fail_closed_validation(const char *tmp)
{
    char reg_file[320], bk_dir[320];
    snprintf(reg_file, sizeof(reg_file), "%s/c3_not_a_dir", tmp);
    snprintf(bk_dir, sizeof(bk_dir), "%s/c3_bk", tmp);
    CHECK_R5(write_str_file(reg_file, "x"), "C3: create regular file");

    CHECK_R5(dijun_setup_persist_sfs_data_rw_bind(NULL, bk_dir, 4096u, 4096u, mock_mount_fn) == -EINVAL &&
             dijun_setup_persist_sfs_data_rw_bind("relative/persist", bk_dir, 4096u, 4096u, mock_mount_fn) == -EINVAL &&
             dijun_setup_persist_sfs_data_rw_bind("/a/../b", bk_dir, 4096u, 4096u, mock_mount_fn) == -EINVAL &&
             dijun_setup_persist_sfs_data_rw_bind(reg_file, bk_dir, 0u, 4096u, mock_mount_fn) == -EINVAL &&
             dijun_setup_persist_sfs_data_rw_bind(reg_file, bk_dir, 4096u, 4096u, mock_mount_fn) == -ENOTDIR,
             "C3: rejects NULL, relative, traversal, zero-budget, and non-directory Fail-Closed");
}

static void test_case4_sidecar_init_source_contract(const char *bsp_root)
{
    char p_init[512];
    snprintf(p_init, sizeof(p_init), "%s/bsp/sidecar-init/dijun_sidecar_init.c", bsp_root);
    char *txt = read_whole_file(p_init);
    CHECK_R5(txt != NULL, "C4: read dijun_sidecar_init.c");
    if (txt) {
        CHECK_R5(strstr(txt, "\"mitee/sfs_data\"") != NULL &&
                 strstr(txt, "\"mitee/persist_data\"") != NULL &&
                 strstr(txt, "\"face\"") != NULL,
                 "C4: dv_specs pre-creates mitee/sfs_data, mitee/persist_data, and face");
        CHECK_R5(strstr(txt, "dijun_mount_persist_ro_labeled") != NULL &&
                 strstr(txt, "dijun_setup_persist_sfs_data_rw_bind") != NULL,
                 "C4: persist stays RO labeled and wires dijun_setup_persist_sfs_data_rw_bind");
        CHECK_R5(strstr(txt, "/data/user/0") == NULL,
                 "C4: NEVER creates /data/user/0 on 2M /data tmpfs (protects tee-supplicant 192MiB statfs skip)");
        free(txt);
    }
}

/* Case 5 (P1-1): Partial-copy -EFBIG failure, mid-commit power-loss recovery, and Boot 3 non-clobber */
static void test_case5_p1_1_partial_copy_and_power_loss_recovery(const char *tmp)
{
    /* 5A: Exact R1 PoC scenario: Boot 1 hits -EFBIG (-27) after f1 fits -> Boot 2 recovers f1+f2+marker -> Boot 3 preserves user template */
    {
        char ro_dir[320], ro_data[352], ro_wv[384], ro_f1[416], ro_f2[416], ro_wvf[416];
        char bk_dir[320], bk_f1[416], bk_f2[416], bk_wvf[416], bk_tpl[416], bk_mark[416], bk_ip[416], bk_stg[416];
        snprintf(ro_dir, sizeof(ro_dir), "%s/c5a_ro_persist", tmp);
        snprintf(ro_data, sizeof(ro_data), "%s/data", ro_dir);
        snprintf(ro_wv, sizeof(ro_wv), "%s/widevine", ro_data);
        snprintf(ro_f1, sizeof(ro_f1), "%s/f1.bin", ro_data);
        snprintf(ro_f2, sizeof(ro_f2), "%s/f2.bin", ro_data);
        snprintf(ro_wvf, sizeof(ro_wvf), "%s/wv.bin", ro_wv);
        snprintf(bk_dir, sizeof(bk_dir), "%s/c5a_backing", tmp);
        snprintf(bk_f1, sizeof(bk_f1), "%s/f1.bin", bk_dir);
        snprintf(bk_f2, sizeof(bk_f2), "%s/f2.bin", bk_dir);
        snprintf(bk_wvf, sizeof(bk_wvf), "%s/widevine/wv.bin", bk_dir);
        snprintf(bk_tpl, sizeof(bk_tpl), "%s/0", bk_dir);
        snprintf(bk_mark, sizeof(bk_mark), "%s/%s", bk_dir, DIJUN_SIDECAR_PERSIST_SFS_SEED_MARKER);
        snprintf(bk_ip, sizeof(bk_ip), "%s/.seed_in_progress", bk_dir);
        snprintf(bk_stg, sizeof(bk_stg), "%s/.seed_staging", bk_dir);

        CHECK_R5(mkdir(ro_dir, 0755) == 0 && mkdir(ro_data, 0755) == 0 && mkdir(ro_wv, 0755) == 0,
                 "C5A: create factory RO persist/data tree");
        CHECK_R5(write_str_file(ro_f1, "FACTORY_F1_SMALL") &&
                 write_repeated_file(ro_f2, 'Z', 512u) &&
                 write_str_file(ro_wvf, "FACTORY_WV_KEYBOX"),
                 "C5A: populate factory f1 (small) + f2 (512B) + widevine/wv.bin");

        /* Boot 1: max_file_bytes=64 causes f2.bin to fail with -EFBIG (-27) */
        reset_mcalls(false);
        int rc1 = dijun_setup_persist_sfs_data_rw_bind(ro_dir, bk_dir, 4096u, 64u, mock_mount_fn);
        CHECK_R5(rc1 == -EFBIG && g_mcall_cnt == 0u,
                 "C5A: Boot 1 fails with -EFBIG (-27) and does NOT MS_BIND incomplete backing_dir");
        CHECK_R5(!path_exists_lstat(bk_mark) && path_exists_lstat(bk_ip) &&
                 !path_exists_lstat(bk_f1) && !path_exists_lstat(bk_f2) &&
                 !path_exists_lstat(bk_stg),
                 "C5A: Boot 1 leaves .seed_in_progress, ZERO marker, ZERO partial files in backing_dir");

        /* Boot 2: Full budget recovers cleanly and seeds f1 + f2 + widevine + marker */
        reset_mcalls(false);
        int rc2 = dijun_setup_persist_sfs_data_rw_bind(
            ro_dir, bk_dir,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
            mock_mount_fn);
        char buf[640];
        struct stat st_f2, st_mark;
        CHECK_R5(rc2 == 0 && g_mcall_cnt == 1u && g_mcalls[0].flags == MS_BIND,
                 "C5A: Boot 2 succeeds and MS_BINDs backing_dir");
        CHECK_R5(read_str_file(bk_f1, buf, sizeof(buf)) && strcmp(buf, "FACTORY_F1_SMALL") == 0 &&
                 lstat(bk_f2, &st_f2) == 0 && st_f2.st_size == 512 &&
                 read_str_file(bk_wvf, buf, sizeof(buf)) && strcmp(buf, "FACTORY_WV_KEYBOX") == 0 &&
                 lstat(bk_mark, &st_mark) == 0 && S_ISREG(st_mark.st_mode) &&
                 !path_exists_lstat(bk_ip) && !path_exists_lstat(bk_stg),
                 "C5A: Boot 2 recovered complete f1+f2+widevine+marker and cleared sentinel/staging");

        /* Boot 3: User adds enrolled face template and modifies f1 -> Boot 3 MUST preserve both */
        CHECK_R5(write_str_file(bk_tpl, "USER_FACE_TEMPLATE_BOOT3") &&
                 write_str_file(bk_f1, "MUTATED_F1_AFTER_ENROLL"),
                 "C5A: enroll user face template after Boot 2");
        reset_mcalls(false);
        int rc3 = dijun_setup_persist_sfs_data_rw_bind(
            ro_dir, bk_dir,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
            mock_mount_fn);
        CHECK_R5(rc3 == 0 && g_mcall_cnt == 1u &&
                 read_str_file(bk_tpl, buf, sizeof(buf)) && strcmp(buf, "USER_FACE_TEMPLATE_BOOT3") == 0 &&
                 read_str_file(bk_f1, buf, sizeof(buf)) && strcmp(buf, "MUTATED_F1_AFTER_ENROLL") == 0,
                 "C5A: Boot 3 preserves user-enrolled face template and mutated f1 (no clobber)");
    }

    /* 5B: Simulated mid-commit power loss: back_dir ALREADY holds partial f1 + 0555 subdir + .seed_in_progress + .seed_staging (no marker) */
    {
        char ro_dir[320], ro_data[352], ro_rosub[384], ro_f1[416], ro_f2[416], ro_subf[416], ro_lnk[416];
        char bk_dir[320], bk_f1[416], bk_f2[416], bk_rosub[384], bk_subf[416], bk_lnk[416], bk_tpl[416];
        char bk_mark[416], bk_ip[416], bk_stg[416], bk_stg_f[448], bk_old_sub[384], bk_old_f[416];
        snprintf(ro_dir, sizeof(ro_dir), "%s/c5b_ro_persist", tmp);
        snprintf(ro_data, sizeof(ro_data), "%s/data", ro_dir);
        snprintf(ro_rosub, sizeof(ro_rosub), "%s/ro_sub", ro_data);
        snprintf(ro_f1, sizeof(ro_f1), "%s/f1.bin", ro_data);
        snprintf(ro_f2, sizeof(ro_f2), "%s/f2.bin", ro_data);
        snprintf(ro_subf, sizeof(ro_subf), "%s/cert.bin", ro_rosub);
        snprintf(ro_lnk, sizeof(ro_lnk), "%s/f1.lnk", ro_data);
        snprintf(bk_dir, sizeof(bk_dir), "%s/c5b_backing", tmp);
        snprintf(bk_f1, sizeof(bk_f1), "%s/f1.bin", bk_dir);
        snprintf(bk_f2, sizeof(bk_f2), "%s/f2.bin", bk_dir);
        snprintf(bk_rosub, sizeof(bk_rosub), "%s/ro_sub", bk_dir);
        snprintf(bk_subf, sizeof(bk_subf), "%s/cert.bin", bk_rosub);
        snprintf(bk_lnk, sizeof(bk_lnk), "%s/f1.lnk", bk_dir);
        snprintf(bk_tpl, sizeof(bk_tpl), "%s/0", bk_dir);
        snprintf(bk_mark, sizeof(bk_mark), "%s/%s", bk_dir, DIJUN_SIDECAR_PERSIST_SFS_SEED_MARKER);
        snprintf(bk_ip, sizeof(bk_ip), "%s/.seed_in_progress", bk_dir);
        snprintf(bk_stg, sizeof(bk_stg), "%s/.seed_staging", bk_dir);
        snprintf(bk_stg_f, sizeof(bk_stg_f), "%s/leftover.bin", bk_stg);
        snprintf(bk_old_sub, sizeof(bk_old_sub), "%s/stale_0555_dir", bk_dir);
        snprintf(bk_old_f, sizeof(bk_old_f), "%s/junk.bin", bk_old_sub);

        CHECK_R5(mkdir(ro_dir, 0755) == 0 && mkdir(ro_data, 0755) == 0 && mkdir(ro_rosub, 0755) == 0,
                 "C5B: create RO persist/data with nested dir & symlink");
        CHECK_R5(write_str_file(ro_f1, "CLEAN_F1") && write_str_file(ro_f2, "CLEAN_F2") &&
                 write_str_file(ro_subf, "CLEAN_CERT") && symlink("f1.bin", ro_lnk) == 0 &&
                 chmod(ro_rosub, 0555) == 0,
                 "C5B: populate RO persist/data incl. 0555 subdir and symlink");

        /* Plant mid-commit crash state: f1 already in back_dir (corrupted/partial), f2 missing, 0555 stale dir, sentinel & staging present */
        CHECK_R5(mkdir(bk_dir, 0770) == 0 &&
                 write_str_file(bk_f1, "TRUNCATED_F1") &&
                 mkdir(bk_old_sub, 0755) == 0 && write_str_file(bk_old_f, "STALE") && chmod(bk_old_sub, 0555) == 0 &&
                 mkdir(bk_stg, 0700) == 0 && write_str_file(bk_stg_f, "STAGING_REMNANT") &&
                 write_str_file(bk_ip, "seeding=1\n"),
                 "C5B: plant simulated mid-commit crash state (has_f1=1, has_f2=0, has_marker=0, sentinel+staging=1)");

        reset_mcalls(false);
        int rc = dijun_setup_persist_sfs_data_rw_bind(
            ro_dir, bk_dir,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
            mock_mount_fn);
        char buf[128], lbuf[128];
        ssize_t llen = readlink(bk_lnk, lbuf, sizeof(lbuf) - 1u);
        if (llen >= 0) lbuf[llen] = '\0';
        struct stat st_mark;
        CHECK_R5(rc == 0 && g_mcall_cnt == 1u && g_mcalls[0].flags == MS_BIND,
                 "C5B: Boot 2 recovers from mid-commit power loss and MS_BINDs");
        CHECK_R5(read_str_file(bk_f1, buf, sizeof(buf)) && strcmp(buf, "CLEAN_F1") == 0 &&
                 read_str_file(bk_f2, buf, sizeof(buf)) && strcmp(buf, "CLEAN_F2") == 0 &&
                 read_str_file(bk_subf, buf, sizeof(buf)) && strcmp(buf, "CLEAN_CERT") == 0 &&
                 llen > 0 && strcmp(lbuf, "f1.bin") == 0 &&
                 !path_exists_lstat(bk_old_sub) &&
                 lstat(bk_mark, &st_mark) == 0 && S_ISREG(st_mark.st_mode) &&
                 !path_exists_lstat(bk_ip) && !path_exists_lstat(bk_stg),
                 "C5B: Boot 2 purged partial/0555 residue and re-seeded complete f1+f2+0555subdir+symlink+marker");

        /* Restore 0755 on ro_rosub & bk_rosub so external cleanup never trips on 0555 */
        (void)chmod(ro_rosub, 0755);
        (void)chmod(bk_rosub, 0755);

        /* Boot 3: Enroll template and verify reboot preserves it */
        CHECK_R5(write_str_file(bk_tpl, "ENROLLED_AFTER_RECOVERY"), "C5B: enroll template post-recovery");
        reset_mcalls(false);
        int rc3 = dijun_setup_persist_sfs_data_rw_bind(
            ro_dir, bk_dir,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
            mock_mount_fn);
        CHECK_R5(rc3 == 0 && read_str_file(bk_tpl, buf, sizeof(buf)) &&
                 strcmp(buf, "ENROLLED_AFTER_RECOVERY") == 0,
                 "C5B: Boot 3 preserves user template after recovery");
    }

    /* 5C: Crash between atomic marker publish and sentinel unlink -> must clean sentinel WITHOUT overwriting templates */
    {
        char ro_dir[320], ro_data[352], ro_f1[416];
        char bk_dir[320], bk_f1[416], bk_tpl[416], bk_mark[416], bk_ip[416];
        snprintf(ro_dir, sizeof(ro_dir), "%s/c5c_ro_persist", tmp);
        snprintf(ro_data, sizeof(ro_data), "%s/data", ro_dir);
        snprintf(ro_f1, sizeof(ro_f1), "%s/dirf.db", ro_data);
        snprintf(bk_dir, sizeof(bk_dir), "%s/c5c_backing", tmp);
        snprintf(bk_f1, sizeof(bk_f1), "%s/dirf.db", bk_dir);
        snprintf(bk_tpl, sizeof(bk_tpl), "%s/0", bk_dir);
        snprintf(bk_mark, sizeof(bk_mark), "%s/%s", bk_dir, DIJUN_SIDECAR_PERSIST_SFS_SEED_MARKER);
        snprintf(bk_ip, sizeof(bk_ip), "%s/.seed_in_progress", bk_dir);

        CHECK_R5(mkdir(ro_dir, 0755) == 0 && mkdir(ro_data, 0755) == 0 &&
                 write_str_file(ro_f1, "FACTORY_DIRF") &&
                 mkdir(bk_dir, 0770) == 0 &&
                 write_str_file(bk_f1, "USER_DIRF_KEEP") &&
                 write_str_file(bk_tpl, "USER_TPL_KEEP") &&
                 write_str_file(bk_mark, "seeded=1\n") &&
                 write_str_file(bk_ip, "seeding=1\n"),
                 "C5C: plant post-marker/pre-unlink crash state");

        reset_mcalls(false);
        int rc = dijun_setup_persist_sfs_data_rw_bind(
            ro_dir, bk_dir,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
            mock_mount_fn);
        char buf[128];
        CHECK_R5(rc == 0 && !path_exists_lstat(bk_ip) &&
                 read_str_file(bk_f1, buf, sizeof(buf)) && strcmp(buf, "USER_DIRF_KEEP") == 0 &&
                 read_str_file(bk_tpl, buf, sizeof(buf)) && strcmp(buf, "USER_TPL_KEEP") == 0,
                 "C5C: cleans stale .seed_in_progress without overwriting user files when regular marker exists");
    }
}

static bool verify_ro_persist_restored_cleanly(const char *ro_dir, const char *ro_moved,
                                               bool check_siblings)
{
    struct stat st;
    if (lstat(ro_dir, &st) != 0 || !S_ISDIR(st.st_mode)) return false;
    if (path_exists_lstat(ro_moved)) return false;
    char data_p[384];
    snprintf(data_p, sizeof(data_p), "%s/data", ro_dir);
    if (path_exists_lstat(data_p)) return false;
    if (!check_siblings) return true;

    char aud_d[384], cam_d[384], aud_f[416], cam_f[416], buf[64];
    snprintf(aud_d, sizeof(aud_d), "%s/audio", ro_dir);
    snprintf(cam_d, sizeof(cam_d), "%s/camera", ro_dir);
    snprintf(aud_f, sizeof(aud_f), "%s/cal.bin", aud_d);
    snprintf(cam_f, sizeof(cam_f), "%s/otp.bin", cam_d);
    if (lstat(aud_d, &st) != 0 || !S_ISDIR(st.st_mode)) return false;
    if (lstat(cam_d, &st) != 0 || !S_ISDIR(st.st_mode)) return false;
    if (!read_str_file(aud_f, buf, sizeof(buf)) || strcmp(buf, "AUDIO_CAL_RO") != 0) return false;
    if (!read_str_file(cam_f, buf, sizeof(buf)) || strcmp(buf, "CAM_OTP_RO") != 0) return false;
    return true;
}

/* Case 6 (P1-2): Fallback failure rollback on symlink, mkdir_single, data non-dir, marker write, and MS_BIND failures */
static void test_case6_p1_2_fallback_failure_rollback(const char *tmp)
{
    /* 6A: symlink() failure injected (EEXIST conflict) -> umount2(MNT_DETACH) + MS_MOVE restores RO persist */
    {
        char mnt_parent[288], ro_dir[320], ro_moved[352], ro_aud[352], ro_cam[352], f_aud[384], f_cam[384], bk_dir[320];
        snprintf(mnt_parent, sizeof(mnt_parent), "%s/c6a_mnt", tmp);
        snprintf(ro_dir, sizeof(ro_dir), "%s/persist", mnt_parent);
        snprintf(ro_moved, sizeof(ro_moved), "%s/.ro_persist", mnt_parent);
        snprintf(ro_aud, sizeof(ro_aud), "%s/audio", ro_dir);
        snprintf(ro_cam, sizeof(ro_cam), "%s/camera", ro_dir);
        snprintf(f_aud, sizeof(f_aud), "%s/cal.bin", ro_aud);
        snprintf(f_cam, sizeof(f_cam), "%s/otp.bin", ro_cam);
        snprintf(bk_dir, sizeof(bk_dir), "%s/c6a_bk", tmp);

        CHECK_R5(mkdir(mnt_parent, 0755) == 0 && mkdir(ro_dir, 0755) == 0 &&
                 mkdir(ro_aud, 0755) == 0 && mkdir(ro_cam, 0755) == 0 &&
                 write_str_file(f_aud, "AUDIO_CAL_RO") && write_str_file(f_cam, "CAM_OTP_RO"),
                 "C6A: create RO persist tree lacking data/");

        reset_mcalls_ex(true, 0, TMPFS_FAULT_SYMLINK_CONFLICT);
        int rc = dijun_setup_persist_sfs_data_rw_bind(
            ro_dir, bk_dir,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
            mock_mount_fn);
        CHECK_R5(rc == -EEXIST, "C6A: symlink() error propagated (-EEXIST, not swallowed)");
        CHECK_R5(g_op_cnt == 4u &&
                 g_ops[0].kind == OP_MOUNT && g_ops[0].flags == MS_MOVE && strcmp(g_ops[0].dst, ro_moved) == 0 &&
                 g_ops[1].kind == OP_MOUNT && strcmp(g_ops[1].fstype, "tmpfs") == 0 && strcmp(g_ops[1].dst, ro_dir) == 0 &&
                 g_ops[2].kind == OP_UMOUNT2 && strcmp(g_ops[2].dst, ro_dir) == 0 && g_ops[2].umount_flags == MNT_DETACH &&
                 g_ops[3].kind == OP_MOUNT && g_ops[3].flags == MS_MOVE &&
                 strcmp(g_ops[3].src, ro_moved) == 0 && strcmp(g_ops[3].dst, ro_dir) == 0,
                 "C6A: symlink failure rolls back strictly via umount2(MNT_DETACH) then MS_MOVE(.ro_persist -> ro_dir)");
        CHECK_R5(verify_ro_persist_restored_cleanly(ro_dir, ro_moved, true),
                 "C6A: original RO persist restored intact (real audio/camera dirs, zero leftover tmpfs/symlinks/.ro_persist)");
    }

    /* 6B-1: mkdir_single(ro_data_dir) failure injected (EACCES on read-only tmpfs) -> full rollback */
    {
        char mnt_parent[288], ro_dir[320], ro_moved[352], bk_dir[320];
        snprintf(mnt_parent, sizeof(mnt_parent), "%s/c6b1_mnt", tmp);
        snprintf(ro_dir, sizeof(ro_dir), "%s/persist", mnt_parent);
        snprintf(ro_moved, sizeof(ro_moved), "%s/.ro_persist", mnt_parent);
        snprintf(bk_dir, sizeof(bk_dir), "%s/c6b1_bk", tmp);

        CHECK_R5(mkdir(mnt_parent, 0755) == 0 && mkdir(ro_dir, 0755) == 0,
                 "C6B1: create empty RO persist lacking data/");

        reset_mcalls_ex(true, 0, TMPFS_FAULT_MKDIR_EACCES);
        int rc = dijun_setup_persist_sfs_data_rw_bind(
            ro_dir, bk_dir,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
            mock_mount_fn);
        CHECK_R5(rc == -EACCES, "C6B1: mkdir_single(ro_data_dir) EACCES propagated");
        CHECK_R5(g_op_cnt == 4u &&
                 g_ops[0].kind == OP_MOUNT && g_ops[0].flags == MS_MOVE &&
                 g_ops[1].kind == OP_MOUNT && strcmp(g_ops[1].fstype, "tmpfs") == 0 &&
                 g_ops[2].kind == OP_UMOUNT2 && strcmp(g_ops[2].dst, ro_dir) == 0 && g_ops[2].umount_flags == MNT_DETACH &&
                 g_ops[3].kind == OP_MOUNT && g_ops[3].flags == MS_MOVE && strcmp(g_ops[3].dst, ro_dir) == 0,
                 "C6B1: mkdir_single failure rolls back via umount2(MNT_DETACH) + MS_MOVE");
        CHECK_R5(verify_ro_persist_restored_cleanly(ro_dir, ro_moved, false),
                 "C6B1: RO persist restored cleanly with zero leftover tmpfs/.ro_persist");
    }

    /* 6B-2: ro_data_dir collides with non-dir file inside tmpfs -> -ENOTDIR + full rollback */
    {
        char mnt_parent[288], ro_dir[320], ro_moved[352], ro_aud[352], ro_cam[352], f_aud[384], f_cam[384], bk_dir[320];
        snprintf(mnt_parent, sizeof(mnt_parent), "%s/c6b2_mnt", tmp);
        snprintf(ro_dir, sizeof(ro_dir), "%s/persist", mnt_parent);
        snprintf(ro_moved, sizeof(ro_moved), "%s/.ro_persist", mnt_parent);
        snprintf(ro_aud, sizeof(ro_aud), "%s/audio", ro_dir);
        snprintf(ro_cam, sizeof(ro_cam), "%s/camera", ro_dir);
        snprintf(f_aud, sizeof(f_aud), "%s/cal.bin", ro_aud);
        snprintf(f_cam, sizeof(f_cam), "%s/otp.bin", ro_cam);
        snprintf(bk_dir, sizeof(bk_dir), "%s/c6b2_bk", tmp);

        CHECK_R5(mkdir(mnt_parent, 0755) == 0 && mkdir(ro_dir, 0755) == 0 &&
                 mkdir(ro_aud, 0755) == 0 && mkdir(ro_cam, 0755) == 0 &&
                 write_str_file(f_aud, "AUDIO_CAL_RO") && write_str_file(f_cam, "CAM_OTP_RO"),
                 "C6B2: create RO persist tree lacking data/");

        reset_mcalls_ex(true, 0, TMPFS_FAULT_DATA_NOTDIR);
        int rc = dijun_setup_persist_sfs_data_rw_bind(
            ro_dir, bk_dir,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
            mock_mount_fn);
        CHECK_R5(rc == -ENOTDIR && g_op_cnt == 4u &&
                 g_ops[2].kind == OP_UMOUNT2 && g_ops[2].umount_flags == MNT_DETACH &&
                 g_ops[3].kind == OP_MOUNT && g_ops[3].flags == MS_MOVE && strcmp(g_ops[3].dst, ro_dir) == 0 &&
                 verify_ro_persist_restored_cleanly(ro_dir, ro_moved, true),
                 "C6B2: non-dir ro_data_dir conflict returns -ENOTDIR and fully rolls back");
    }

    /* 6C: MS_BIND failure injected (EBUSY) -> full rollback via umount2 + MS_MOVE */
    {
        char mnt_parent[288], ro_dir[320], ro_moved[352], ro_aud[352], ro_cam[352], f_aud[384], f_cam[384], bk_dir[320];
        snprintf(mnt_parent, sizeof(mnt_parent), "%s/c6c_mnt", tmp);
        snprintf(ro_dir, sizeof(ro_dir), "%s/persist", mnt_parent);
        snprintf(ro_moved, sizeof(ro_moved), "%s/.ro_persist", mnt_parent);
        snprintf(ro_aud, sizeof(ro_aud), "%s/audio", ro_dir);
        snprintf(ro_cam, sizeof(ro_cam), "%s/camera", ro_dir);
        snprintf(f_aud, sizeof(f_aud), "%s/cal.bin", ro_aud);
        snprintf(f_cam, sizeof(f_cam), "%s/otp.bin", ro_cam);
        snprintf(bk_dir, sizeof(bk_dir), "%s/c6c_bk", tmp);

        CHECK_R5(mkdir(mnt_parent, 0755) == 0 && mkdir(ro_dir, 0755) == 0 &&
                 mkdir(ro_aud, 0755) == 0 && mkdir(ro_cam, 0755) == 0 &&
                 write_str_file(f_aud, "AUDIO_CAL_RO") && write_str_file(f_cam, "CAM_OTP_RO"),
                 "C6C: create RO persist tree lacking data/");

        reset_mcalls_ex(true, EBUSY, TMPFS_FAULT_NONE);
        int rc = dijun_setup_persist_sfs_data_rw_bind(
            ro_dir, bk_dir,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
            mock_mount_fn);
        CHECK_R5(rc == -EBUSY, "C6C: MS_BIND failure returns real -EBUSY");
        CHECK_R5(g_op_cnt == 5u &&
                 g_ops[0].kind == OP_MOUNT && g_ops[0].flags == MS_MOVE && strcmp(g_ops[0].dst, ro_moved) == 0 &&
                 g_ops[1].kind == OP_MOUNT && strcmp(g_ops[1].fstype, "tmpfs") == 0 &&
                 g_ops[2].kind == OP_MOUNT && g_ops[2].flags == MS_BIND &&
                 g_ops[3].kind == OP_UMOUNT2 && strcmp(g_ops[3].dst, ro_dir) == 0 && g_ops[3].umount_flags == MNT_DETACH &&
                 g_ops[4].kind == OP_MOUNT && g_ops[4].flags == MS_MOVE &&
                 strcmp(g_ops[4].src, ro_moved) == 0 && strcmp(g_ops[4].dst, ro_dir) == 0,
                 "C6C: MS_BIND failure rolls back in strict order (umount2 MNT_DETACH -> MS_MOVE)");
        CHECK_R5(verify_ro_persist_restored_cleanly(ro_dir, ro_moved, true),
                 "C6C: MS_BIND rollback restores original RO persist with zero leftover tmpfs/symlinks/data");
    }

    /* 6D: write_persist_sfs_seed_marker failure on fallback (read-only back_dir 0555) -> full rollback */
    {
        char mnt_parent[288], ro_dir[320], ro_moved[352], ro_aud[352], ro_cam[352], f_aud[384], f_cam[384], bk_dir[320];
        snprintf(mnt_parent, sizeof(mnt_parent), "%s/c6d_mnt", tmp);
        snprintf(ro_dir, sizeof(ro_dir), "%s/persist", mnt_parent);
        snprintf(ro_moved, sizeof(ro_moved), "%s/.ro_persist", mnt_parent);
        snprintf(ro_aud, sizeof(ro_aud), "%s/audio", ro_dir);
        snprintf(ro_cam, sizeof(ro_cam), "%s/camera", ro_dir);
        snprintf(f_aud, sizeof(f_aud), "%s/cal.bin", ro_aud);
        snprintf(f_cam, sizeof(f_cam), "%s/otp.bin", ro_cam);
        snprintf(bk_dir, sizeof(bk_dir), "%s/c6d_bk", tmp);

        CHECK_R5(mkdir(mnt_parent, 0755) == 0 && mkdir(ro_dir, 0755) == 0 &&
                 mkdir(ro_aud, 0755) == 0 && mkdir(ro_cam, 0755) == 0 &&
                 write_str_file(f_aud, "AUDIO_CAL_RO") && write_str_file(f_cam, "CAM_OTP_RO") &&
                 mkdir(bk_dir, 0755) == 0 && chmod(bk_dir, 0555) == 0,
                 "C6D: create RO persist + read-only 0555 backing_dir");

        reset_mcalls_ex(true, 0, TMPFS_FAULT_NONE);
        int rc = dijun_setup_persist_sfs_data_rw_bind(
            ro_dir, bk_dir,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
            mock_mount_fn);
        (void)chmod(bk_dir, 0755);
        CHECK_R5(rc == -EACCES && g_op_cnt == 4u &&
                 g_ops[2].kind == OP_UMOUNT2 && g_ops[2].umount_flags == MNT_DETACH &&
                 g_ops[3].kind == OP_MOUNT && g_ops[3].flags == MS_MOVE && strcmp(g_ops[3].dst, ro_dir) == 0 &&
                 verify_ro_persist_restored_cleanly(ro_dir, ro_moved, true),
                 "C6D: marker write failure on fallback rolls back cleanly and returns -EACCES");
    }
}

/* Case 7 (P1-2): ro_moved symlink/file rejection & marker_path symlink/dir/EACCES Fail-Closed rejection */
static void test_case7_p1_2_ro_moved_and_marker_fail_closed(const char *tmp)
{
    /* 7A: ro_moved forged as symlink (-ELOOP) and as regular file (-ENOTDIR) -> rejected BEFORE any mount */
    {
        char mnt_parent[288], ro_dir[320], ro_moved[352], decoy_dir[352], bk_dir[320];
        snprintf(mnt_parent, sizeof(mnt_parent), "%s/c7a_mnt", tmp);
        snprintf(ro_dir, sizeof(ro_dir), "%s/persist", mnt_parent);
        snprintf(ro_moved, sizeof(ro_moved), "%s/.ro_persist", mnt_parent);
        snprintf(decoy_dir, sizeof(decoy_dir), "%s/decoy_target", mnt_parent);
        snprintf(bk_dir, sizeof(bk_dir), "%s/c7a_bk", tmp);

        CHECK_R5(mkdir(mnt_parent, 0755) == 0 && mkdir(ro_dir, 0755) == 0 &&
                 mkdir(decoy_dir, 0755) == 0 && symlink(decoy_dir, ro_moved) == 0,
                 "C7A: forge .ro_persist as symlink to decoy_target");

        reset_mcalls(true);
        int rc_sym = dijun_setup_persist_sfs_data_rw_bind(
            ro_dir, bk_dir,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
            mock_mount_fn);
        CHECK_R5(rc_sym == -ELOOP && g_op_cnt == 0u,
                 "C7A: forged symlink .ro_persist strictly rejected (-ELOOP) with 0 mounts");

        CHECK_R5(unlink(ro_moved) == 0 && write_str_file(ro_moved, "NOT_DIR"),
                 "C7A: replace .ro_persist with regular file");
        reset_mcalls(true);
        int rc_reg = dijun_setup_persist_sfs_data_rw_bind(
            ro_dir, bk_dir,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_TOTAL_BYTES,
            DIJUN_SIDECAR_PERSIST_SFS_MAX_FILE_BYTES,
            mock_mount_fn);
        CHECK_R5(rc_reg == -ENOTDIR && g_op_cnt == 0u,
                 "C7A: regular-file .ro_persist strictly rejected (-ENOTDIR) with 0 mounts");
    }

    /* 7B: marker_path symlink (-ELOOP), directory (-EISDIR), and EACCES (0000 back_dir) -> Fail-Closed on BOTH primary & fallback */
    {
        char ro_dir[320], ro_data[352], ro_f[384], ro_fb_parent[320], ro_fb[352];
        char bk_sym[320], bk_dirm[320], bk_eacces[320], bk_ip_sym[320], bk_stg_sym[320];
        char mark_p[416], decoy_f[352], ip_p[416], stg_p[416];
        snprintf(ro_dir, sizeof(ro_dir), "%s/c7b_ro_persist", tmp);
        snprintf(ro_data, sizeof(ro_data), "%s/data", ro_dir);
        snprintf(ro_f, sizeof(ro_f), "%s/dirf.db", ro_data);
        snprintf(ro_fb_parent, sizeof(ro_fb_parent), "%s/c7b_fb_parent", tmp);
        snprintf(ro_fb, sizeof(ro_fb), "%s/persist", ro_fb_parent);
        snprintf(decoy_f, sizeof(decoy_f), "%s/c7b_decoy_marker", tmp);
        snprintf(bk_sym, sizeof(bk_sym), "%s/c7b_bk_sym", tmp);
        snprintf(bk_dirm, sizeof(bk_dirm), "%s/c7b_bk_dirm", tmp);
        snprintf(bk_eacces, sizeof(bk_eacces), "%s/c7b_bk_eacces", tmp);
        snprintf(bk_ip_sym, sizeof(bk_ip_sym), "%s/c7b_bk_ip_sym", tmp);
        snprintf(bk_stg_sym, sizeof(bk_stg_sym), "%s/c7b_bk_stg_sym", tmp);

        CHECK_R5(mkdir(ro_dir, 0755) == 0 && mkdir(ro_data, 0755) == 0 &&
                 write_str_file(ro_f, "FACTORY_DIRF") &&
                 mkdir(ro_fb_parent, 0755) == 0 && mkdir(ro_fb, 0755) == 0 &&
                 write_str_file(decoy_f, "seeded=1\n"),
                 "C7B: create primary + fallback RO persist fixtures");

        /* Symlink marker -> -ELOOP on primary and fallback */
        snprintf(mark_p, sizeof(mark_p), "%s/%s", bk_sym, DIJUN_SIDECAR_PERSIST_SFS_SEED_MARKER);
        CHECK_R5(mkdir(bk_sym, 0770) == 0 && symlink(decoy_f, mark_p) == 0,
                 "C7B: forge symlink marker_path");
        reset_mcalls(false);
        int r1 = dijun_setup_persist_sfs_data_rw_bind(ro_dir, bk_sym, 4096u, 4096u, mock_mount_fn);
        int r1_fb = dijun_setup_persist_sfs_data_rw_bind(ro_fb, bk_sym, 4096u, 4096u, mock_mount_fn);
        CHECK_R5(r1 == -ELOOP && r1_fb == -ELOOP && g_op_cnt == 0u,
                 "C7B: symlink marker_path Fail-Closed (-ELOOP) with 0 mounts on primary & fallback");

        /* Directory marker -> -EISDIR on primary and fallback */
        snprintf(mark_p, sizeof(mark_p), "%s/%s", bk_dirm, DIJUN_SIDECAR_PERSIST_SFS_SEED_MARKER);
        CHECK_R5(mkdir(bk_dirm, 0770) == 0 && mkdir(mark_p, 0755) == 0,
                 "C7B: forge directory marker_path");
        reset_mcalls(false);
        int r2 = dijun_setup_persist_sfs_data_rw_bind(ro_dir, bk_dirm, 4096u, 4096u, mock_mount_fn);
        int r2_fb = dijun_setup_persist_sfs_data_rw_bind(ro_fb, bk_dirm, 4096u, 4096u, mock_mount_fn);
        CHECK_R5(r2 == -EISDIR && r2_fb == -EISDIR && g_op_cnt == 0u,
                 "C7B: directory marker_path Fail-Closed (-EISDIR) with 0 mounts on primary & fallback");

        /* EACCES on lstat(marker_path) via 0000 back_dir -> -EACCES on primary and fallback */
        CHECK_R5(mkdir(bk_eacces, 0770) == 0 && chmod(bk_eacces, 0000) == 0,
                 "C7B: chmod 0000 back_dir to trigger lstat(marker_path) EACCES");
        reset_mcalls(false);
        int r3 = dijun_setup_persist_sfs_data_rw_bind(ro_dir, bk_eacces, 4096u, 4096u, mock_mount_fn);
        int r3_fb = dijun_setup_persist_sfs_data_rw_bind(ro_fb, bk_eacces, 4096u, 4096u, mock_mount_fn);
        (void)chmod(bk_eacces, 0755);
        CHECK_R5(r3 == -EACCES && r3_fb == -EACCES && g_op_cnt == 0u,
                 "C7B: lstat(marker_path) EACCES Fail-Closed (-EACCES, not treated as ENOENT) with 0 mounts");

        /* Forged symlink .seed_in_progress & forged symlink .seed_staging -> -ELOOP */
        snprintf(ip_p, sizeof(ip_p), "%s/.seed_in_progress", bk_ip_sym);
        snprintf(stg_p, sizeof(stg_p), "%s/.seed_staging", bk_stg_sym);
        CHECK_R5(mkdir(bk_ip_sym, 0770) == 0 && symlink(decoy_f, ip_p) == 0 &&
                 mkdir(bk_stg_sym, 0770) == 0 && symlink(ro_dir, stg_p) == 0,
                 "C7B: forge symlink .seed_in_progress and symlink .seed_staging");
        reset_mcalls(false);
        int r4 = dijun_setup_persist_sfs_data_rw_bind(ro_dir, bk_ip_sym, 4096u, 4096u, mock_mount_fn);
        int r5 = dijun_setup_persist_sfs_data_rw_bind(ro_dir, bk_stg_sym, 4096u, 4096u, mock_mount_fn);
        CHECK_R5(r4 == -ELOOP && r5 == -ELOOP && g_op_cnt == 0u,
                 "C7B: forged symlink .seed_in_progress / .seed_staging rejected Fail-Closed (-ELOOP)");
    }
}

int main(int argc, char **argv)
{
    const char *tmpdir = (argc > 1 && argv[1][0]) ? argv[1] : getenv("DIJUN_TEST_TMPDIR");
    const char *bsp_root = (argc > 2 && argv[2][0]) ? argv[2] : ".";
    if (!tmpdir || !tmpdir[0]) {
        fprintf(stderr, "tmpdir arg or DIJUN_TEST_TMPDIR required\n");
        return 2;
    }
    int fd0 = count_open_fds();
    test_case1_existing_ro_persist_data_seed_and_reboot(tmpdir);
    test_case2_missing_data_subdir_fallback(tmpdir);
    test_case3_fail_closed_validation(tmpdir);
    test_case4_sidecar_init_source_contract(bsp_root);
    test_case5_p1_1_partial_copy_and_power_loss_recovery(tmpdir);
    test_case6_p1_2_fallback_failure_rollback(tmpdir);
    test_case7_p1_2_ro_moved_and_marker_fail_closed(tmpdir);
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    CHECK_R5(fd_delta == 0, "strict fd_delta == 0");
    printf("TEST_B000046_R5_PERSIST_SFS_RW_BIND pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
