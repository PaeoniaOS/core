/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * dijun_ddgr_cache_seed.c - Native C11 idempotent DDGR runtime cache directory
 * initializer, legacy 32-byte placeholder pruner, and empty PipelineCache creator.
 *
 * Verified against HarmonyOS 7.0.0.130 SP10 libddgr.z.so & stock reference baseline:
 *   1. stock reference baseline stock /chip_prod/etc/graphic/ has NO 32-byte ddgr_* placeholder files
 *      (it uses super_cache/ SUC$ native driver blobs). Synthesizing 32-byte empty
 *      DDGRK2HS/DDGRH2SS headers in /chip_prod/etc/graphic/ or runtime dir violates
 *      Stage 1E anti-fabrication rules; --preset is now fail-closed (exit 2).
 *   2. In .130 SP10 libddgr.z.so:
 *      - PipelineManagerBase::GetSpirvCacheRuntimePath (0x3cc144) returns
 *        "/data/service/el0/render_service/".
 *      - PipelineManagerBase::GetSpirvCachePresetPath (0x3cc1c8) returns
 *        "/chip_prod/etc/graphic/" (read-only fallback only).
 *      - PipelineManagerBase::GetPipelineCacheFileName (0x35cf90) returns
 *        "/data/service/el0/render_service/ShaderCache.ddgr".
 *      - PipelineManagerBase::LoadPipelineCache (0x35cc90) prints
 *        "PipelineManager::LoadPipelineCache Read file error in get pipeline cache"
 *        only when fopen(..., "rb") returns NULL. When a 0-byte regular file exists,
 *        ftell()==0 and fread(0)==0 succeed and DDGR passes initialDataSize=0 to
 *        vkCreatePipelineCache (valid empty Vulkan 1.3 pipeline cache, zero fake magic).
 *   3. Any pre-existing legacy 32-byte count==0 placeholder ddgr_{k2h,h2s}_cache_*
 *      file matching the exact old empty header is safely unlinked (populated files
 *      and unrelated 32-byte files are never touched).
 *
 * Security & idempotency guarantees:
 *   - Runs unprivileged as uid=graphics, gid=graphics (no root, no sh_exec, no CAP_CHOWN).
 *   - Uses dirfd + O_NOFOLLOW + atomic O_CREAT|O_EXCL temp file + renameat2(RENAME_NOREPLACE).
 *   - Never emits 32-byte ddgr_* placeholders and never overwrites real caches.
 *   - Zero link()/linkat()/chmod()/chown()/system()/popen()/execve()/abort() calls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1U << 0)
#endif

#define DDGR_K2H_MAGIC      0x5348324b52474444ULL /* "DDGRK2HS" */
#define DDGR_K2H_VERSION    0x0006545a564a9559ULL
#define DDGR_K2H_EMPTY_SUM  0x554d97c3efaba9b2ULL

#define DDGR_H2S_MAGIC      0x5353324852474444ULL /* "DDGRH2SS" */
#define DDGR_H2S_VERSION    5ULL
#define DDGR_H2S_EMPTY_SUM  0x08328307b4eb676eULL

#define DDGR_FNV1A64_BASIS  0xcbf29ce484222325ULL
#define DDGR_FNV1A64_PRIME  0x00000100000001b3ULL

#define DDGR_HDR_BYTES      32U

enum ddgr_entry_kind {
    ENTRY_KIND_K2H = 0,
    ENTRY_KIND_H2S = 1,
};

struct ddgr_legacy_spec {
    const char *filename;
    enum ddgr_entry_kind kind;
};

static const char k_pipeline_cache_name[] = "ShaderCache.ddgr";

static const struct ddgr_legacy_spec k_legacy_pc_specs[] = {
    { "ddgr_k2h_cache_render_service",      ENTRY_KIND_K2H },
    { "ddgr_h2s_cache_render_service",      ENTRY_KIND_H2S },
    { "ddgr_k2h_cache_com.ohos.sceneboard", ENTRY_KIND_K2H },
    { "ddgr_h2s_cache_com.ohos.sceneboard", ENTRY_KIND_H2S },
    { "ddgr_k2h_cache_common",              ENTRY_KIND_K2H },
    { "ddgr_h2s_cache_common",              ENTRY_KIND_H2S },
};

static uint64_t ddgr_fnv1a64_empty_hdr(uint64_t item_count, uint64_t version)
{
    uint64_t h = DDGR_FNV1A64_BASIS;
    h = (h ^ item_count) * DDGR_FNV1A64_PRIME;
    h = (h ^ version) * DDGR_FNV1A64_PRIME;
    return h;
}

static uint64_t get_le64(const uint8_t *src)
{
    uint64_t v = 0ULL;
    for (unsigned i = 0U; i < 8U; ++i) {
        v |= ((uint64_t)src[i]) << (i * 8U);
    }
    return v;
}

static int is_legacy_empty_pc_header(enum ddgr_entry_kind kind, const uint8_t buf[DDGR_HDR_BYTES])
{
    uint64_t exp_magic = (kind == ENTRY_KIND_K2H) ? DDGR_K2H_MAGIC : DDGR_H2S_MAGIC;
    uint64_t exp_ver   = (kind == ENTRY_KIND_K2H) ? DDGR_K2H_VERSION : DDGR_H2S_VERSION;
    uint64_t exp_sum   = ddgr_fnv1a64_empty_hdr(0ULL, exp_ver);
    uint64_t magic     = get_le64(buf + 0);
    uint64_t count     = get_le64(buf + 8);
    uint64_t ver       = get_le64(buf + 16);
    uint64_t sum       = get_le64(buf + 24);
    return (magic == exp_magic && count == 0ULL && ver == exp_ver && sum == exp_sum) ? 1 : 0;
}

static int read_exact_32_eof(int fd, uint8_t buf[DDGR_HDR_BYTES])
{
    uint8_t tmp[DDGR_HDR_BYTES + 1U];
    size_t got = 0U;
    for (;;) {
        size_t want = sizeof(tmp) - got;
        ssize_t rn = read(fd, tmp + got, want);
        if (rn < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (rn == 0) {
            break;
        }
        got += (size_t)rn;
        if (got > DDGR_HDR_BYTES) {
            /* File grew past 32 bytes concurrently: never treat as placeholder. */
            return -EFBIG;
        }
    }
    if (got != DDGR_HDR_BYTES) {
        return -EIO;
    }
    memcpy(buf, tmp, DDGR_HDR_BYTES);
    return 0;
}

static int prune_legacy_placeholder_at(int dirfd, const struct ddgr_legacy_spec *sp,
                                       int *out_pruned, int *out_kept)
{
    struct stat st;
    if (fstatat(dirfd, sp->filename, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) {
            return 0;
        }
        return -errno;
    }
    if (!S_ISREG(st.st_mode)) {
        /* Fail-closed: never unlink or follow symlinks, FIFOs, sockets, or dirs. */
        return -ELOOP;
    }
    if (st.st_size != (off_t)DDGR_HDR_BYTES) {
        if (out_kept) (*out_kept)++;
        return 0;
    }

    int rfd = openat(dirfd, sp->filename, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (rfd < 0) {
        if (errno == EACCES) {
            if (out_kept) (*out_kept)++;
            return 0;
        }
        if (errno == ELOOP) {
            return -ELOOP;
        }
        return -errno;
    }
    struct stat fst;
    if (fstat(rfd, &fst) != 0) {
        int ferr = -errno;
        close(rfd);
        return ferr;
    }
    if (!S_ISREG(fst.st_mode)) {
        close(rfd);
        return -ELOOP;
    }
    if (fst.st_dev != st.st_dev || fst.st_ino != st.st_ino ||
        fst.st_size != (off_t)DDGR_HDR_BYTES) {
        /* File was replaced or resized between fstatat and openat: keep untouched. */
        close(rfd);
        if (out_kept) (*out_kept)++;
        return 0;
    }
    uint8_t hdr[DDGR_HDR_BYTES];
    int rrc = read_exact_32_eof(rfd, hdr);
    close(rfd);
    if (rrc != 0) {
        if (out_kept) (*out_kept)++;
        return 0;
    }
    if (!is_legacy_empty_pc_header(sp->kind, hdr)) {
        /* Not a legacy 32-byte count==0 placeholder: leave intact. */
        if (out_kept) (*out_kept)++;
        return 0;
    }
    if (unlinkat(dirfd, sp->filename, 0) != 0) {
        if (errno == ENOENT) {
            return 0;
        }
        return -errno;
    }
    if (out_pruned) (*out_pruned)++;
    return 0;
}

static int ensure_empty_pipeline_cache_at(int dirfd, int *out_created, int *out_kept)
{
    struct stat st;
    if (fstatat(dirfd, k_pipeline_cache_name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(st.st_mode)) {
            /* Fail-closed: never overwrite symlinks, FIFOs, sockets, or dirs. */
            return -ELOOP;
        }
        /* Preserve any existing ShaderCache.ddgr (0-byte or populated Vulkan cache). */
        if (out_kept) (*out_kept)++;
        return 0;
    } else if (errno != ENOENT) {
        return -errno;
    }

    char tmp_name[128];
    unsigned pid_u = (unsigned)getpid();
    int tfd = -1;
    for (unsigned attempt = 0U; attempt < 32U; ++attempt) {
        int n = snprintf(tmp_name, sizeof(tmp_name), ".ddgr_seed_%u_%u.tmp", pid_u, attempt);
        if (n <= 0 || (size_t)n >= sizeof(tmp_name)) {
            return -ENAMETOOLONG;
        }
        tfd = openat(dirfd, tmp_name,
                     O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                     (mode_t)0644);
        if (tfd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            return -errno;
        }
    }
    if (tfd < 0) {
        return -EEXIST;
    }

    int rc = 0;
    if (fsync(tfd) != 0 && errno != EINVAL && errno != EROFS) {
        rc = -errno;
    }
    close(tfd);
    if (rc != 0) {
        (void)unlinkat(dirfd, tmp_name, 0);
        return rc;
    }

    /* Atomic non-clobbering move so concurrent render_service always wins safely
     * without requiring SELinux file:link permission. */
#ifdef SYS_renameat2
    if (syscall(SYS_renameat2, dirfd, tmp_name, dirfd, k_pipeline_cache_name,
                (unsigned int)RENAME_NOREPLACE) == 0) {
        if (fsync(dirfd) != 0 && errno != EINVAL && errno != EROFS) {
            return -errno;
        }
        if (out_created) (*out_created)++;
        return 0;
    }
    if (errno == EEXIST) {
        (void)unlinkat(dirfd, tmp_name, 0);
        if (fstatat(dirfd, k_pipeline_cache_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            return -errno;
        }
        if (!S_ISREG(st.st_mode)) {
            return -ELOOP;
        }
        if (out_kept) (*out_kept)++;
        return 0;
    }
    if (errno != ENOSYS && errno != EINVAL) {
        int rerr = -errno;
        (void)unlinkat(dirfd, tmp_name, 0);
        return rerr;
    }
#endif

    /* Fallback only when kernel lacks SYS_renameat2: re-check to avoid clobbering. */
    if (fstatat(dirfd, k_pipeline_cache_name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        (void)unlinkat(dirfd, tmp_name, 0);
        if (!S_ISREG(st.st_mode)) {
            return -ELOOP;
        }
        if (out_kept) (*out_kept)++;
        return 0;
    }
    if (renameat(dirfd, tmp_name, dirfd, k_pipeline_cache_name) != 0) {
        int rerr = -errno;
        (void)unlinkat(dirfd, tmp_name, 0);
        return rerr;
    }
    if (fsync(dirfd) != 0 && errno != EINVAL && errno != EROFS) {
        return -errno;
    }
    if (out_created) (*out_created)++;
    return 0;
}

static int verify_dir_at(int dirfd)
{
    struct stat st;
    if (fstatat(dirfd, k_pipeline_cache_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return -errno;
    }
    if (!S_ISREG(st.st_mode)) {
        return -EINVAL;
    }

    size_t count = sizeof(k_legacy_pc_specs) / sizeof(k_legacy_pc_specs[0]);
    for (size_t i = 0U; i < count; ++i) {
        const struct ddgr_legacy_spec *sp = &k_legacy_pc_specs[i];
        if (fstatat(dirfd, sp->filename, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) {
                continue;
            }
            return -errno;
        }
        if (!S_ISREG(st.st_mode)) {
            return -ELOOP;
        }
        if (st.st_size == (off_t)DDGR_HDR_BYTES) {
            int rfd = openat(dirfd, sp->filename, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            if (rfd < 0) {
                if (errno == EACCES) {
                    continue;
                }
                if (errno == ELOOP) {
                    return -ELOOP;
                }
                return -errno;
            }
            struct stat fst;
            if (fstat(rfd, &fst) != 0) {
                int ferr = -errno;
                close(rfd);
                return ferr;
            }
            if (!S_ISREG(fst.st_mode)) {
                close(rfd);
                return -ELOOP;
            }
            if (fst.st_dev != st.st_dev || fst.st_ino != st.st_ino ||
                fst.st_size != (off_t)DDGR_HDR_BYTES) {
                close(rfd);
                continue;
            }
            uint8_t hdr[DDGR_HDR_BYTES];
            int rrc = read_exact_32_eof(rfd, hdr);
            close(rfd);
            if (rrc == 0 && is_legacy_empty_pc_header(sp->kind, hdr)) {
                /* Reject leftover 32-byte empty placeholder headers. */
                return -EPROTO;
            }
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *target_dir = "/data/service/el0/render_service";
    int verify_only = 0;

    if (ddgr_fnv1a64_empty_hdr(0ULL, DDGR_K2H_VERSION) != DDGR_K2H_EMPTY_SUM ||
        ddgr_fnv1a64_empty_hdr(0ULL, DDGR_H2S_VERSION) != DDGR_H2S_EMPTY_SUM) {
        return 2;
    }

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
            target_dir = argv[++i];
        } else if (strcmp(argv[i], "--preset") == 0) {
            fprintf(stderr,
                    "dijun_ddgr_cache_seed: --preset is disabled: 32-byte ddgr_* "
                    "placeholder headers are forbidden (Stage 1E / stock reference baseline parity)\n");
            return 2;
        } else if (strcmp(argv[i], "--verify") == 0) {
            verify_only = 1;
        } else {
            fprintf(stderr, "Usage: %s [--dir PATH] [--verify]\n", argv[0]);
            return 2;
        }
    }

    umask(0022);
    if (!verify_only) {
        if (mkdir(target_dir, (mode_t)0711) != 0 && errno != EEXIST) {
            fprintf(stderr, "dijun_ddgr_cache_seed: mkdir(%s) failed: %s\n",
                    target_dir, strerror(errno));
            return 1;
        }
    }

    int dirfd = open(target_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) {
        fprintf(stderr, "dijun_ddgr_cache_seed: open(%s) failed: %s\n",
                target_dir, strerror(errno));
        return 1;
    }

    if (verify_only) {
        int vrc = verify_dir_at(dirfd);
        close(dirfd);
        if (vrc != 0) {
            fprintf(stderr, "dijun_ddgr_cache_seed: verify(%s) failed rc=%d\n",
                    target_dir, vrc);
            return 1;
        }
        return 0;
    }

    int created = 0;
    int kept = 0;
    int pruned = 0;
    int first_err = 0;

    int src = ensure_empty_pipeline_cache_at(dirfd, &created, &kept);
    if (src != 0 && first_err == 0) {
        fprintf(stderr, "dijun_ddgr_cache_seed: ensure %s failed rc=%d\n",
                k_pipeline_cache_name, src);
        first_err = src;
    }

    size_t count = sizeof(k_legacy_pc_specs) / sizeof(k_legacy_pc_specs[0]);
    for (size_t i = 0U; i < count; ++i) {
        const struct ddgr_legacy_spec *sp = &k_legacy_pc_specs[i];
        int rc = prune_legacy_placeholder_at(dirfd, sp, &pruned, &kept);
        if (rc != 0 && first_err == 0) {
            fprintf(stderr, "dijun_ddgr_cache_seed: prune %s failed rc=%d\n",
                    sp->filename, rc);
            first_err = rc;
        }
    }
    close(dirfd);
    if (first_err != 0) {
        return 1;
    }
    fprintf(stdout,
            "dijun_ddgr_cache_seed: ok dir=%s created=%d pruned=%d kept=%d\n",
            target_dir, created, pruned, kept);
    return 0;
}
