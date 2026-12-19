/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * dijun_ddgr_cache_seed.c - Native C11 idempotent DDGR shader/pipeline cache seeder.
 *
 * Root cause (R8-r9 live-verify 03_hilog_persisted.txt, 26 total failures):
 *   1. libddgr.z.so::SpirvCache::Init (0x3cc24c) tries runtimePath
 *      (/data/service/el0/render_service/ddgr_{k2h,h2s}_cache_<proc>) then falls back
 *      to presetPath (/chip_prod/etc/graphic/ddgr_{k2h,h2s}_cache_<proc>).
 *      SpirvCache::SaveIfNeeded has a 1,800,000 ms (30 min) save interval, so fresh
 *      boots emit 16x "PersistentCache Load: Open file failed" across render_service,
 *      com.ohos.sceneboard, and its "common" extension process.
 *   2. libddgr.z.so::PipelineManagerBase::LoadPipelineCache (0x35cc90) opens hardcoded
 *      /data/service/el0/render_service/ShaderCache.ddgr with fopen(..., "rb") (10x
 *      "PipelineManager::LoadPipelineCache Read file error in get pipeline cache").
 *      When a 0-byte ShaderCache.ddgr exists, DDGR passes initialDataSize=0 to
 *      vkCreatePipelineCache (valid empty Vulkan 1.3 pipeline cache, zero fake blobs).
 *
 * Exact 32-byte PersistentCache empty header verified from libddgr.z.so:
 *   LoadAndVerifyHeader @0x5ca84c, LoadFromFile @0x3cca94/0x3ccdb8,
 *   SpirvCache::SpirvCache @0x3c9984, Hash64State @0x4674bc (FNV-1a 64-bit).
 *   struct { uint64_t magic, item_count, version, checksum; } (little-endian):
 *     - k2h: magic="DDGRK2HS" (0x5348324b52474444), count=0,
 *            version=0x0006545a564a9559, checksum=0x554d97c3efaba9b2
 *     - h2s: magic="DDGRH2SS" (0x5353324852474444), count=0,
 *            version=5,                  checksum=0x08328307b4eb676e
 *
 * Security & idempotency guarantees:
 *   - Runs unprivileged as uid=graphics, gid=graphics (no root, no sh_exec, no CAP_CHOWN).
 *   - Uses dirfd + O_NOFOLLOW + atomic O_CREAT|O_EXCL temp file + renameat2(RENAME_NOREPLACE).
 *   - Never overwrites populated runtime shader or pipeline caches.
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

enum ddgr_seed_kind {
    SEED_KIND_K2H = 0,
    SEED_KIND_H2S = 1,
    SEED_KIND_PIPELINE_EMPTY = 2,
};

struct ddgr_seed_spec {
    const char *filename;
    enum ddgr_seed_kind kind;
    int include_in_preset;
};

static const struct ddgr_seed_spec k_seed_specs[] = {
    { "ddgr_k2h_cache_render_service",      SEED_KIND_K2H,            1 },
    { "ddgr_h2s_cache_render_service",      SEED_KIND_H2S,            1 },
    { "ddgr_k2h_cache_com.ohos.sceneboard", SEED_KIND_K2H,            1 },
    { "ddgr_h2s_cache_com.ohos.sceneboard", SEED_KIND_H2S,            1 },
    { "ddgr_k2h_cache_common",              SEED_KIND_K2H,            1 },
    { "ddgr_h2s_cache_common",              SEED_KIND_H2S,            1 },
    { "ShaderCache.ddgr",                   SEED_KIND_PIPELINE_EMPTY, 0 },
};

static uint64_t ddgr_fnv1a64_empty_hdr(uint64_t item_count, uint64_t version)
{
    uint64_t h = DDGR_FNV1A64_BASIS;
    h = (h ^ item_count) * DDGR_FNV1A64_PRIME;
    h = (h ^ version) * DDGR_FNV1A64_PRIME;
    return h;
}

static void put_le64(uint8_t *dst, uint64_t v)
{
    for (unsigned i = 0; i < 8U; ++i) {
        dst[i] = (uint8_t)((v >> (i * 8U)) & 0xFFU);
    }
}

static uint64_t get_le64(const uint8_t *src)
{
    uint64_t v = 0ULL;
    for (unsigned i = 0; i < 8U; ++i) {
        v |= ((uint64_t)src[i]) << (i * 8U);
    }
    return v;
}

static void build_empty_pc_header(enum ddgr_seed_kind kind, uint8_t out[DDGR_HDR_BYTES])
{
    uint64_t magic = (kind == SEED_KIND_K2H) ? DDGR_K2H_MAGIC : DDGR_H2S_MAGIC;
    uint64_t ver   = (kind == SEED_KIND_K2H) ? DDGR_K2H_VERSION : DDGR_H2S_VERSION;
    uint64_t sum   = ddgr_fnv1a64_empty_hdr(0ULL, ver);
    put_le64(out + 0,  magic);
    put_le64(out + 8,  0ULL);
    put_le64(out + 16, ver);
    put_le64(out + 24, sum);
}

static int verify_pc_header_bytes(enum ddgr_seed_kind kind, const uint8_t buf[DDGR_HDR_BYTES],
                                  uint64_t *out_count)
{
    uint64_t exp_magic = (kind == SEED_KIND_K2H) ? DDGR_K2H_MAGIC : DDGR_H2S_MAGIC;
    uint64_t exp_ver   = (kind == SEED_KIND_K2H) ? DDGR_K2H_VERSION : DDGR_H2S_VERSION;
    uint64_t magic     = get_le64(buf + 0);
    uint64_t count     = get_le64(buf + 8);
    uint64_t ver       = get_le64(buf + 16);
    uint64_t sum       = get_le64(buf + 24);
    if (magic != exp_magic || ver != exp_ver) {
        return -EINVAL;
    }
    if (count == 0ULL) {
        uint64_t exp_sum = ddgr_fnv1a64_empty_hdr(0ULL, exp_ver);
        if (sum != exp_sum) {
            return -EINVAL;
        }
    }
    if (out_count) {
        *out_count = count;
    }
    return 0;
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        off += (size_t)w;
    }
    return 0;
}

static int seed_one_file_at(int dirfd, const struct ddgr_seed_spec *sp,
                            int *out_created, int *out_kept)
{
    struct stat st;
    int exists = 0;
    if (fstatat(dirfd, sp->filename, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(st.st_mode)) {
            /* Fail-closed: never overwrite symlinks, FIFOs, sockets, or dirs. */
            return -ELOOP;
        }
        exists = 1;
        if (sp->kind == SEED_KIND_PIPELINE_EMPTY) {
            /* Preserve any existing ShaderCache.ddgr (0-byte or populated Vulkan cache). */
            if (out_kept) (*out_kept)++;
            return 0;
        }
        /* For k2h/h2s PersistentCache: preserve any valid >=32-byte file intact. */
        if (st.st_size >= (off_t)DDGR_HDR_BYTES) {
            int rfd = openat(dirfd, sp->filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (rfd >= 0) {
                uint8_t hdr[DDGR_HDR_BYTES];
                ssize_t rn = read(rfd, hdr, sizeof(hdr));
                close(rfd);
                if (rn == (ssize_t)DDGR_HDR_BYTES &&
                    verify_pc_header_bytes(sp->kind, hdr, NULL) == 0) {
                    if (out_kept) (*out_kept)++;
                    return 0;
                }
            } else if (errno == EACCES) {
                /* Runtime file already created with stricter mode (e.g. 0600 by render_service). */
                if (out_kept) (*out_kept)++;
                return 0;
            }
        }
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
    if (sp->kind != SEED_KIND_PIPELINE_EMPTY) {
        uint8_t hdr[DDGR_HDR_BYTES];
        build_empty_pc_header(sp->kind, hdr);
        rc = write_all_fd(tfd, hdr, sizeof(hdr));
    }
    if (rc == 0 && fsync(tfd) != 0 && errno != EINVAL && errno != EROFS) {
        rc = -errno;
    }
    close(tfd);

    if (rc != 0) {
        (void)unlinkat(dirfd, tmp_name, 0);
        return rc;
    }

    if (!exists) {
        /* Try atomic non-clobbering renameat2(RENAME_NOREPLACE) first so concurrent
         * render_service wins safely without needing SELinux file:link permission. */
#ifdef SYS_renameat2
        if (syscall(SYS_renameat2, dirfd, tmp_name, dirfd, sp->filename,
                    (unsigned int)RENAME_NOREPLACE) == 0) {
            if (out_created) (*out_created)++;
            return 0;
        }
        if (errno == EEXIST) {
            (void)unlinkat(dirfd, tmp_name, 0);
            if (out_kept) (*out_kept)++;
            return 0;
        }
        if (errno != ENOSYS && errno != EINVAL) {
            int rerr = -errno;
            (void)unlinkat(dirfd, tmp_name, 0);
            return rerr;
        }
#endif
    }

    /* Fallback (truncated/corrupt header repair or FS without RENAME_NOREPLACE): atomic renameat. */
    if (renameat(dirfd, tmp_name, dirfd, sp->filename) != 0) {
        int rerr = -errno;
        (void)unlinkat(dirfd, tmp_name, 0);
        return rerr;
    }
    if (out_created) (*out_created)++;
    return 0;
}

static int verify_dir_at(int dirfd, int preset_only)
{
    size_t count = sizeof(k_seed_specs) / sizeof(k_seed_specs[0]);
    for (size_t i = 0U; i < count; ++i) {
        const struct ddgr_seed_spec *sp = &k_seed_specs[i];
        if (preset_only && !sp->include_in_preset) {
            continue;
        }
        struct stat st;
        if (fstatat(dirfd, sp->filename, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            return -errno;
        }
        if (!S_ISREG(st.st_mode)) {
            return -EINVAL;
        }
        if (sp->kind == SEED_KIND_PIPELINE_EMPTY) {
            continue;
        }
        if (st.st_size < (off_t)DDGR_HDR_BYTES) {
            return -EINVAL;
        }
        int fd = openat(dirfd, sp->filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            return -errno;
        }
        uint8_t hdr[DDGR_HDR_BYTES];
        ssize_t rn = read(fd, hdr, sizeof(hdr));
        close(fd);
        if (rn != (ssize_t)DDGR_HDR_BYTES) {
            return -EIO;
        }
        if (verify_pc_header_bytes(sp->kind, hdr, NULL) != 0) {
            return -EINVAL;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *target_dir = "/data/service/el0/render_service";
    int preset_only = 0;
    int verify_only = 0;

    if (ddgr_fnv1a64_empty_hdr(0ULL, DDGR_K2H_VERSION) != DDGR_K2H_EMPTY_SUM ||
        ddgr_fnv1a64_empty_hdr(0ULL, DDGR_H2S_VERSION) != DDGR_H2S_EMPTY_SUM) {
        return 2;
    }

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
            target_dir = argv[++i];
        } else if (strcmp(argv[i], "--preset") == 0) {
            preset_only = 1;
        } else if (strcmp(argv[i], "--verify") == 0) {
            verify_only = 1;
        } else {
            fprintf(stderr, "Usage: %s [--dir PATH] [--preset] [--verify]\n", argv[0]);
            return 2;
        }
    }

    umask(0022);
    if (!verify_only) {
        if (mkdir(target_dir, (mode_t)(preset_only ? 0755 : 0711)) != 0 && errno != EEXIST) {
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
        int vrc = verify_dir_at(dirfd, preset_only);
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
    int first_err = 0;
    size_t count = sizeof(k_seed_specs) / sizeof(k_seed_specs[0]);
    for (size_t i = 0U; i < count; ++i) {
        const struct ddgr_seed_spec *sp = &k_seed_specs[i];
        if (preset_only && !sp->include_in_preset) {
            continue;
        }
        int rc = seed_one_file_at(dirfd, sp, &created, &kept);
        if (rc != 0 && first_err == 0) {
            fprintf(stderr, "dijun_ddgr_cache_seed: seed %s failed rc=%d\n",
                    sp->filename, rc);
            first_err = rc;
        }
    }
    close(dirfd);
    if (first_err != 0) {
        return 1;
    }
    fprintf(stdout, "dijun_ddgr_cache_seed: ok dir=%s created=%d kept=%d preset=%d\n",
            target_dir, created, kept, preset_only);
    return 0;
}
