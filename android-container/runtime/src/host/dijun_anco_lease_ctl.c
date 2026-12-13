/* SPDX-License-Identifier: Apache-2.0
 * dijun_anco_lease_ctl.c - Zero-Daemon Multi-Tenant flock Lease Manager for OS4 Android 17 Container.
 *
 * Strictly zero fchmod/fchmodat/abort/__assert_fail/system/popen/emutls.
 * Guaranteed fd_delta == 0 across all success, error, and timeout paths.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_anco_lease_ctl.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint64_t lease_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ull;
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static void lease_str_copy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static bool lease_is_safe_abs_path(const char *p) {
    if (!p || p[0] != '/') return false;
    size_t n = strlen(p);
    if (n == 0u || n >= ANCO_LEASE_PATH_MAX) return false;
    if (strstr(p, "/../") != NULL) return false;
    if (n >= 3u && strcmp(p + n - 3u, "/..") == 0) return false;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)p[i];
        if (c < 0x20u || c == 0x7Fu) return false;
    }
    return true;
}

bool anco_lease_is_valid_owner(const char *owner) {
    if (!owner || owner[0] == '\0') return false;
    size_t n = strlen(owner);
    if (n == 0u || n > ANCO_LEASE_OWNER_MAX) return false;
    if (!isalnum((unsigned char)owner[0])) return false;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)owner[i];
        if (!(isalnum(c) || c == '_' || c == '-')) return false;
    }
    return true;
}

void anco_lease_cfg_init_defaults(anco_lease_cfg_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    lease_str_copy(cfg->lease_dir, sizeof(cfg->lease_dir), ANCO_LEASE_DEFAULT_DIR);
    lease_str_copy(cfg->img_path, sizeof(cfg->img_path), ANCO_LEASE_DEFAULT_IMG);
    lease_str_copy(cfg->mnt_dir, sizeof(cfg->mnt_dir), ANCO_LEASE_DEFAULT_MNT);
    lease_str_copy(cfg->mounter_bin, sizeof(cfg->mounter_bin), ANCO_LEASE_DEFAULT_MOUNTER);
    cfg->lock_timeout_ms = ANCO_LEASE_LOCK_TIMEOUT_MS;
}

static pthread_mutex_t g_lease_umask_mu = PTHREAD_MUTEX_INITIALIZER;

static int lease_ensure_safe_dir(const char *path) {
    if (!lease_is_safe_abs_path(path)) return ANCO_LEASE_ERR_ARG;
    char tmp[ANCO_LEASE_PATH_MAX];
    lease_str_copy(tmp, sizeof(tmp), path);
    size_t len = strlen(tmp);
    while (len > 1u && tmp[len - 1u] == '/') {
        tmp[--len] = '\0';
    }
    pthread_mutex_lock(&g_lease_umask_mu);
    mode_t old_um = umask(0007);
    for (size_t i = 1u; i <= len; ++i) {
        if (tmp[i] == '/' || tmp[i] == '\0') {
            char saved = tmp[i];
            tmp[i] = '\0';
            struct stat st;
            if (lstat(tmp, &st) == 0) {
                if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
                    umask(old_um);
                    pthread_mutex_unlock(&g_lease_umask_mu);
                    return ANCO_LEASE_ERR_ACCESS;
                }
            } else {
                if (mkdir(tmp, 0770) != 0 && errno != EEXIST) {
                    int e = -errno;
                    umask(old_um);
                    pthread_mutex_unlock(&g_lease_umask_mu);
                    return e;
                }
                if (lstat(tmp, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
                    umask(old_um);
                    pthread_mutex_unlock(&g_lease_umask_mu);
                    return ANCO_LEASE_ERR_ACCESS;
                }
            }
            tmp[i] = saved;
        }
    }
    umask(old_um);
    pthread_mutex_unlock(&g_lease_umask_mu);
    return ANCO_LEASE_OK;
}

static int lease_acquire_master_lock(const anco_lease_cfg_t *cfg, int *out_dirfd, int *out_lockfd) {
    if (!cfg || !out_dirfd || !out_lockfd) return ANCO_LEASE_ERR_ARG;
    *out_dirfd = -1;
    *out_lockfd = -1;

    int rc = lease_ensure_safe_dir(cfg->lease_dir);
    if (rc != ANCO_LEASE_OK) return rc;

    int dfd = open(cfg->lease_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dfd < 0) return -errno;

    pthread_mutex_lock(&g_lease_umask_mu);
    mode_t old_um = umask(0007);
    int lfd = openat(dfd, ".master.lock", O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0660);
    int saved_err = errno;
    umask(old_um);
    pthread_mutex_unlock(&g_lease_umask_mu);
    if (lfd < 0) {
        close(dfd);
        return -saved_err;
    }

    uint32_t timeout_ms = cfg->lock_timeout_ms ? cfg->lock_timeout_ms : ANCO_LEASE_LOCK_TIMEOUT_MS;
    uint64_t deadline = lease_mono_ms() + (uint64_t)timeout_ms;
    for (;;) {
        if (flock(lfd, LOCK_EX | LOCK_NB) == 0) {
            *out_dirfd = dfd;
            *out_lockfd = lfd;
            return ANCO_LEASE_OK;
        }
        int e = errno;
        if (e == EINTR) continue;
        if (e != EWOULDBLOCK && e != EAGAIN) {
            close(lfd);
            close(dfd);
            return -e;
        }
        if (lease_mono_ms() >= deadline) {
            close(lfd);
            close(dfd);
            return ANCO_LEASE_ERR_TIMEOUT;
        }
        struct timespec slp = { .tv_sec = 0, .tv_nsec = 2000000L };
        (void)nanosleep(&slp, NULL);
    }
}

static void lease_release_master_lock(int dfd, int lfd) {
    if (lfd >= 0) {
        (void)flock(lfd, LOCK_UN);
        close(lfd);
    }
    if (dfd >= 0) {
        close(dfd);
    }
}

/* Parse Linux /proc/<pid>/stat field 3 (state) and field 22 (starttime in clock ticks).
 * Robust against comm names containing spaces or parentheses by scanning from last ')'. */
int anco_lease_read_proc_starttime(pid_t pid, uint64_t *out_ticks, char *out_state) {
    if (pid <= 0) return ANCO_LEASE_ERR_ARG;
    if (out_ticks) *out_ticks = 0ull;
    if (out_state) *out_state = '\0';

    char pbuf[64];
    int n = snprintf(pbuf, sizeof(pbuf), "/proc/%ld/stat", (long)pid);
    if (n <= 0 || (size_t)n >= sizeof(pbuf)) return ANCO_LEASE_ERR_ARG;

    int fd = open(pbuf, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;

    char buf[1024];
    ssize_t r = read(fd, buf, sizeof(buf) - 1u);
    int saved_err = errno;
    close(fd);
    if (r <= 0) return (r == 0) ? ANCO_LEASE_ERR_NOENT : -saved_err;
    buf[r] = '\0';

    const char *rparen = strrchr(buf, ')');
    if (!rparen || rparen[1] != ' ' || rparen[2] == '\0') return ANCO_LEASE_ERR_IO;

    char state = rparen[2];
    if (out_state) *out_state = state;

    /* Field 3 is state at rparen + 2. Field 22 is 19 space-separated tokens after state. */
    const char *cur = rparen + 2;
    int field = 3;
    while (*cur && field < 22) {
        while (*cur && *cur != ' ') cur++;
        while (*cur == ' ') cur++;
        field++;
    }
    if (field != 22 || !isdigit((unsigned char)*cur)) return ANCO_LEASE_ERR_IO;

    char *endp = NULL;
    unsigned long long ticks = strtoull(cur, &endp, 10);
    if (endp == cur) return ANCO_LEASE_ERR_IO;
    if (out_ticks) *out_ticks = (uint64_t)ticks;
    return ANCO_LEASE_OK;
}

static int parse_lease_file_fd(int fd, anco_lease_entry_t *out) {
    if (fd < 0 || !out) return ANCO_LEASE_ERR_ARG;
    memset(out, 0, sizeof(*out));

    char buf[512];
    ssize_t r = pread(fd, buf, sizeof(buf) - 1u, 0);
    if (r <= 0) return ANCO_LEASE_ERR_NOENT;
    buf[r] = '\0';

    char *saveptr = NULL;
    char *line = strtok_r(buf, "\n", &saveptr);
    while (line) {
        if (strncmp(line, "owner=", 6u) == 0) {
            lease_str_copy(out->owner, sizeof(out->owner), line + 6u);
        } else if (strncmp(line, "pid=", 4u) == 0) {
            out->pid = (pid_t)strtol(line + 4u, NULL, 10);
        } else if (strncmp(line, "start_ticks=", 12u) == 0) {
            out->start_ticks = (uint64_t)strtoull(line + 12u, NULL, 10);
        } else if (strncmp(line, "refcount=", 9u) == 0) {
            unsigned long rc_val = strtoul(line + 9u, NULL, 10);
            out->refcount = (rc_val > 0xFFFFu) ? 0xFFFFu : (uint32_t)rc_val;
        } else if (strncmp(line, "mode=", 5u) == 0) {
            out->mode = (strcmp(line + 5u, "flock") == 0)
                            ? ANCO_LEASE_MODE_FLOCK
                            : ANCO_LEASE_MODE_PID;
        } else if (strncmp(line, "acquired_ms=", 12u) == 0) {
            out->acquired_ms = (uint64_t)strtoull(line + 12u, NULL, 10);
        }
        line = strtok_r(NULL, "\n", &saveptr);
    }
    if (!anco_lease_is_valid_owner(out->owner) || out->refcount == 0u) {
        return ANCO_LEASE_ERR_IO;
    }
    return ANCO_LEASE_OK;
}

static int write_lease_payload_fd(int fd, const anco_lease_entry_t *ent) {
    if (fd < 0 || !ent) return ANCO_LEASE_ERR_ARG;
    char buf[512];
    int n = snprintf(buf, sizeof(buf),
                     "owner=%s\npid=%ld\nstart_ticks=%llu\nrefcount=%u\nmode=%s\nacquired_ms=%llu\n",
                     ent->owner,
                     (long)ent->pid,
                     (unsigned long long)ent->start_ticks,
                     (unsigned)ent->refcount,
                     (ent->mode == ANCO_LEASE_MODE_FLOCK) ? "flock" : "pid",
                     (unsigned long long)ent->acquired_ms);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return ANCO_LEASE_ERR_NAMETOOLONG;

    if (ftruncate(fd, 0) != 0) return -errno;
    size_t off = 0u;
    while (off < (size_t)n) {
        ssize_t w = pwrite(fd, buf + off, (size_t)n - off, (off_t)off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        off += (size_t)w;
    }
    (void)fsync(fd);
    return ANCO_LEASE_OK;
}

static bool entry_pid_is_alive(const anco_lease_entry_t *ent) {
    if (!ent || ent->pid <= 0) return false;
    if (kill(ent->pid, 0) != 0 && errno == ESRCH) return false;

    uint64_t cur_ticks = 0ull;
    char state = '\0';
    int rc = anco_lease_read_proc_starttime(ent->pid, &cur_ticks, &state);
    if (rc != ANCO_LEASE_OK) return false;
    if (state == 'Z' || state == 'X' || state == 'x') return false;
    if (ent->start_ticks != 0ull && cur_ticks != ent->start_ticks) return false;
    return true;
}

static bool lease_has_suffix(const char *name, const char *sfx) {
    size_t nl = strlen(name);
    size_t sl = strlen(sfx);
    return (nl > sl && strcmp(name + nl - sl, sfx) == 0);
}

static bool lease_is_mount_marker_present(int dfd) {
    struct stat st;
    return (fstatat(dfd, ".mounted.state", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode));
}

static void lease_set_mount_marker(int dfd, bool mounted, const char *mnt_dir) {
    if (!mounted) {
        (void)unlinkat(dfd, ".mounted.state", 0);
        return;
    }
    pthread_mutex_lock(&g_lease_umask_mu);
    mode_t old_um = umask(0007);
    int fd = openat(dfd, ".mounted.state", O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0660);
    umask(old_um);
    pthread_mutex_unlock(&g_lease_umask_mu);
    if (fd >= 0) {
        char buf[ANCO_LEASE_PATH_MAX + 64u];
        int n = snprintf(buf, sizeof(buf), "mounted=1\nmnt=%s\nts_ms=%llu\n",
                         mnt_dir ? mnt_dir : "", (unsigned long long)lease_mono_ms());
        if (n > 0 && (size_t)n < sizeof(buf)) {
            (void)write(fd, buf, (size_t)n);
            (void)fsync(fd);
        }
        close(fd);
    }
}

/* Must be called while holding .master.lock!
 * Scans all *.lease files, reclaims dead flock/PID orphans, and populates status. */
static int scan_and_gc_locked(int dfd, bool do_gc, anco_lease_status_t *out_st) {
    if (out_st) memset(out_st, 0, sizeof(*out_st));

    int dup_dfd = fcntl(dfd, F_DUPFD_CLOEXEC, 0);
    if (dup_dfd < 0) return -errno;
    DIR *dir = fdopendir(dup_dfd);
    if (!dir) {
        int e = -errno;
        close(dup_dfd);
        return e;
    }
    rewinddir(dir);

    struct dirent *de = NULL;
    while ((de = readdir(dir)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (!lease_has_suffix(de->d_name, ".lease")) continue;

        struct stat st;
        if (fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (!S_ISREG(st.st_mode)) continue;

        int lfd = openat(dfd, de->d_name, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        if (lfd < 0) continue;

        anco_lease_entry_t ent;
        int prc = parse_lease_file_fd(lfd, &ent);
        bool alive = false;
        if (prc == ANCO_LEASE_OK) {
            if (ent.mode == ANCO_LEASE_MODE_FLOCK) {
                /* Non-blocking probe: if we CAN acquire LOCK_EX, no live holder owns the flock! */
                if (flock(lfd, LOCK_EX | LOCK_NB) == 0) {
                    alive = false;
                    (void)flock(lfd, LOCK_UN);
                } else if (errno == EWOULDBLOCK || errno == EAGAIN) {
                    alive = true;
                } else {
                    alive = entry_pid_is_alive(&ent);
                }
            } else {
                alive = entry_pid_is_alive(&ent);
            }
        }
        close(lfd);

        if (!alive) {
            if (do_gc) {
                if (unlinkat(dfd, de->d_name, 0) == 0 && out_st) {
                    out_st->cleaned_stale++;
                }
            }
            continue;
        }

        if (out_st) {
            if (out_st->active_owners < ANCO_LEASE_MAX_OWNERS) {
                out_st->entries[out_st->active_owners] = ent;
            }
            out_st->active_owners++;
            out_st->total_refs += ent.refcount;
        }
    }

    closedir(dir); /* also closes dup_dfd */
    if (out_st) {
        out_st->container_mounted = lease_is_mount_marker_present(dfd);
    }
    return ANCO_LEASE_OK;
}

static int exec_bounded_cmd(const char *bin, char *const argv[], uint32_t timeout_ms, int *out_exit) {
    if (out_exit) *out_exit = -1;
    if (!bin || !lease_is_safe_abs_path(bin)) return ANCO_LEASE_ERR_ARG;

    struct stat st;
    if (lstat(bin, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode) || access(bin, X_OK) != 0) {
        return ANCO_LEASE_ERR_NOENT;
    }

    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        execv(bin, argv);
        _exit(127);
    }

    uint64_t deadline = lease_mono_ms() + (uint64_t)(timeout_ms ? timeout_ms : 10000u);
    int wstatus = 0;
    for (;;) {
        pid_t w = waitpid(pid, &wstatus, WNOHANG);
        if (w == pid) {
            int code = WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : (128 + WTERMSIG(wstatus));
            if (out_exit) *out_exit = code;
            return (code == 0) ? ANCO_LEASE_OK : ANCO_LEASE_ERR_MOUNT;
        }
        if (w < 0 && errno != EINTR) return -errno;
        if (lease_mono_ms() >= deadline) {
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {}
            return ANCO_LEASE_ERR_TIMEOUT;
        }
        struct timespec slp = { .tv_sec = 0, .tv_nsec = 5000000L };
        (void)nanosleep(&slp, NULL);
    }
}

static int invoke_mount_hook(const anco_lease_cfg_t *cfg) {
    if (cfg->dry_run || cfg->skip_mount_ops) return ANCO_LEASE_OK;
    if (cfg->ops.mount_container) {
        return cfg->ops.mount_container(cfg->ops.user_ctx, cfg->img_path, cfg->mnt_dir);
    }
    char *argv[6];
    argv[0] = (char *)cfg->mounter_bin;
    argv[1] = (char *)"--mount-erofs";
    argv[2] = (char *)cfg->img_path;
    argv[3] = (char *)"--erofs-target";
    argv[4] = (char *)cfg->mnt_dir;
    argv[5] = NULL;
    int ecode = 0;
    return exec_bounded_cmd(cfg->mounter_bin, argv, 10000u, &ecode);
}

static int invoke_umount_hook(const anco_lease_cfg_t *cfg) {
    if (cfg->dry_run || cfg->skip_mount_ops) return ANCO_LEASE_OK;
    if (cfg->ops.umount_container) {
        return cfg->ops.umount_container(cfg->ops.user_ctx, cfg->mnt_dir);
    }
    char *argv[5];
    argv[0] = (char *)cfg->mounter_bin;
    argv[1] = (char *)"--unmount";
    argv[2] = (char *)"--erofs-target";
    argv[3] = (char *)cfg->mnt_dir;
    argv[4] = NULL;
    int ecode = 0;
    return exec_bounded_cmd(cfg->mounter_bin, argv, 10000u, &ecode);
}

int anco_lease_acquire(const anco_lease_cfg_t *cfg,
                       const char *owner,
                       pid_t holder_pid,
                       anco_lease_mode_t mode,
                       int *out_held_fd,
                       anco_lease_status_t *out_status) {
    if (out_held_fd) *out_held_fd = -1;
    if (!cfg || !anco_lease_is_valid_owner(owner)) return ANCO_LEASE_ERR_ARG;
    if (mode == ANCO_LEASE_MODE_FLOCK && !out_held_fd) return ANCO_LEASE_ERR_ARG;

    pid_t eff_pid = (holder_pid > 0) ? holder_pid : getpid();
    uint64_t ticks = 0ull;
    char state = '\0';
    if (anco_lease_read_proc_starttime(eff_pid, &ticks, &state) != ANCO_LEASE_OK ||
        state == 'Z' || state == 'X' || state == 'x') {
        return ANCO_LEASE_ERR_NOENT;
    }

    int dfd = -1, mfd = -1;
    int rc = lease_acquire_master_lock(cfg, &dfd, &mfd);
    if (rc != ANCO_LEASE_OK) return rc;

    anco_lease_status_t pre_st;
    rc = scan_and_gc_locked(dfd, true, &pre_st);
    if (rc != ANCO_LEASE_OK) {
        lease_release_master_lock(dfd, mfd);
        return rc;
    }

    char fname[ANCO_LEASE_OWNER_MAX + 8u];
    snprintf(fname, sizeof(fname), "%s.lease", owner);

    pthread_mutex_lock(&g_lease_umask_mu);
    mode_t old_um = umask(0007);
    int ofd = openat(dfd, fname, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0660);
    int saved_err = errno;
    umask(old_um);
    pthread_mutex_unlock(&g_lease_umask_mu);
    if (ofd < 0) {
        lease_release_master_lock(dfd, mfd);
        return -saved_err;
    }

    anco_lease_entry_t existing;
    bool had_existing = (parse_lease_file_fd(ofd, &existing) == ANCO_LEASE_OK);
    bool created_new_owner = true;

    if (mode == ANCO_LEASE_MODE_FLOCK) {
        /* Try taking exclusive non-blocking flock on the owner lease file. */
        if (flock(ofd, LOCK_EX | LOCK_NB) != 0) {
            int e = errno;
            close(ofd);
            lease_release_master_lock(dfd, mfd);
            return (e == EWOULDBLOCK || e == EAGAIN) ? ANCO_LEASE_ERR_BUSY : -e;
        }
        /* Guard against MODE_FLOCK clobbering an active MODE_PID holder on the same owner. */
        if (had_existing && existing.mode == ANCO_LEASE_MODE_PID && entry_pid_is_alive(&existing)) {
            (void)flock(ofd, LOCK_UN);
            close(ofd);
            lease_release_master_lock(dfd, mfd);
            return ANCO_LEASE_ERR_BUSY;
        }
    } else if (had_existing && existing.mode == ANCO_LEASE_MODE_FLOCK) {
        /* Guard against MODE_PID clobbering an active FLOCK holder on the same owner. */
        if (flock(ofd, LOCK_EX | LOCK_NB) != 0) {
            int e = errno;
            close(ofd);
            lease_release_master_lock(dfd, mfd);
            return (e == EWOULDBLOCK || e == EAGAIN) ? ANCO_LEASE_ERR_BUSY : -e;
        }
        (void)flock(ofd, LOCK_UN);
    }

    anco_lease_entry_t next_ent;
    memset(&next_ent, 0, sizeof(next_ent));
    lease_str_copy(next_ent.owner, sizeof(next_ent.owner), owner);
    next_ent.pid = eff_pid;
    next_ent.start_ticks = ticks;
    next_ent.mode = mode;
    next_ent.acquired_ms = lease_mono_ms();
    next_ent.refcount = 1u;

    if (had_existing && mode == ANCO_LEASE_MODE_PID && existing.mode == ANCO_LEASE_MODE_PID &&
        entry_pid_is_alive(&existing)) {
        next_ent.refcount = (existing.refcount < 0xFFFFu) ? (existing.refcount + 1u) : 0xFFFFu;
        next_ent.acquired_ms = existing.acquired_ms;
        created_new_owner = false;
    }

    /* Only invoke mount when container is not already mounted (avoids double-mount/EBUSY
     * when a previous tenant crashed with SIGKILL leaving the container still mounted). */
    bool need_mount = !pre_st.container_mounted;
    bool did_mount = false;
    if (need_mount) {
        int mrc = invoke_mount_hook(cfg);
        if (mrc != ANCO_LEASE_OK) {
            if (created_new_owner) {
                (void)unlinkat(dfd, fname, 0);
            }
            if (mode == ANCO_LEASE_MODE_FLOCK) (void)flock(ofd, LOCK_UN);
            close(ofd);
            lease_release_master_lock(dfd, mfd);
            return mrc;
        }
        lease_set_mount_marker(dfd, true, cfg->mnt_dir);
        did_mount = true;
    }

    rc = write_lease_payload_fd(ofd, &next_ent);
    if (rc != ANCO_LEASE_OK) {
        if (created_new_owner) (void)unlinkat(dfd, fname, 0);
        if (did_mount) {
            (void)invoke_umount_hook(cfg);
            lease_set_mount_marker(dfd, false, cfg->mnt_dir);
        }
        if (mode == ANCO_LEASE_MODE_FLOCK) (void)flock(ofd, LOCK_UN);
        close(ofd);
        lease_release_master_lock(dfd, mfd);
        return rc;
    }

    if (mode == ANCO_LEASE_MODE_FLOCK) {
        *out_held_fd = ofd;
    } else {
        close(ofd);
    }

    anco_lease_status_t post_st;
    (void)scan_and_gc_locked(dfd, false, &post_st);
    post_st.cleaned_stale = pre_st.cleaned_stale;
    post_st.did_mount = did_mount;
    post_st.did_umount = false;
    if (out_status) *out_status = post_st;

    lease_release_master_lock(dfd, mfd);
    return ANCO_LEASE_OK;
}

int anco_lease_release(const anco_lease_cfg_t *cfg,
                       const char *owner,
                       pid_t holder_pid,
                       bool force_zero,
                       int held_fd,
                       anco_lease_status_t *out_status) {
    (void)holder_pid;
    if (!cfg || !anco_lease_is_valid_owner(owner)) {
        if (held_fd >= 0) close(held_fd);
        return ANCO_LEASE_ERR_ARG;
    }

    int dfd = -1, mfd = -1;
    int rc = lease_acquire_master_lock(cfg, &dfd, &mfd);
    if (rc != ANCO_LEASE_OK) {
        if (held_fd >= 0) {
            (void)flock(held_fd, LOCK_UN);
            close(held_fd);
        }
        return rc;
    }

    char fname[ANCO_LEASE_OWNER_MAX + 8u];
    snprintf(fname, sizeof(fname), "%s.lease", owner);

    if (held_fd >= 0) {
        /* Verify held_fd still matches the directory entry inode before unlinking. */
        struct stat fd_st, path_st;
        if (fstat(held_fd, &fd_st) == 0 &&
            fstatat(dfd, fname, &path_st, AT_SYMLINK_NOFOLLOW) == 0 &&
            fd_st.st_dev == path_st.st_dev && fd_st.st_ino == path_st.st_ino) {
            (void)unlinkat(dfd, fname, 0);
        }
        (void)flock(held_fd, LOCK_UN);
        close(held_fd);
    } else {
        int ofd = openat(dfd, fname, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        if (ofd >= 0) {
            anco_lease_entry_t ent;
            if (parse_lease_file_fd(ofd, &ent) == ANCO_LEASE_OK) {
                if (ent.mode == ANCO_LEASE_MODE_FLOCK && !force_zero) {
                    if (flock(ofd, LOCK_EX | LOCK_NB) != 0) {
                        int e = errno;
                        close(ofd);
                        lease_release_master_lock(dfd, mfd);
                        return (e == EWOULDBLOCK || e == EAGAIN) ? ANCO_LEASE_ERR_BUSY : -e;
                    }
                    (void)flock(ofd, LOCK_UN);
                    (void)unlinkat(dfd, fname, 0);
                } else if (!force_zero && ent.refcount > 1u && ent.mode == ANCO_LEASE_MODE_PID) {
                    ent.refcount--;
                    (void)write_lease_payload_fd(ofd, &ent);
                } else {
                    (void)unlinkat(dfd, fname, 0);
                }
            } else {
                (void)unlinkat(dfd, fname, 0);
            }
            close(ofd);
        }
    }

    anco_lease_status_t post_st;
    rc = scan_and_gc_locked(dfd, true, &post_st);
    if (rc != ANCO_LEASE_OK) {
        lease_release_master_lock(dfd, mfd);
        return rc;
    }

    int umount_rc = ANCO_LEASE_OK;
    if (post_st.active_owners == 0u && post_st.container_mounted) {
        umount_rc = invoke_umount_hook(cfg);
        if (umount_rc == ANCO_LEASE_OK) {
            lease_set_mount_marker(dfd, false, cfg->mnt_dir);
            post_st.container_mounted = false;
            post_st.did_umount = true;
        }
    }

    if (out_status) *out_status = post_st;
    lease_release_master_lock(dfd, mfd);
    return umount_rc;
}

int anco_lease_query_status(const anco_lease_cfg_t *cfg,
                            bool run_gc,
                            anco_lease_status_t *out_status) {
    if (!cfg || !out_status) return ANCO_LEASE_ERR_ARG;

    int dfd = -1, mfd = -1;
    int rc = lease_acquire_master_lock(cfg, &dfd, &mfd);
    if (rc != ANCO_LEASE_OK) return rc;

    anco_lease_status_t st;
    rc = scan_and_gc_locked(dfd, run_gc, &st);
    if (rc == ANCO_LEASE_OK && run_gc && st.active_owners == 0u && st.container_mounted) {
        if (invoke_umount_hook(cfg) == ANCO_LEASE_OK) {
            lease_set_mount_marker(dfd, false, cfg->mnt_dir);
            st.container_mounted = false;
            st.did_umount = true;
        }
    }
    *out_status = st;
    lease_release_master_lock(dfd, mfd);
    return rc;
}

int anco_lease_run_supervised(const anco_lease_cfg_t *cfg,
                              const char *owner,
                              char *const cmd_argv[],
                              int *out_child_exit_code,
                              anco_lease_status_t *out_final_status) {
    if (out_child_exit_code) *out_child_exit_code = -1;
    if (!cfg || !anco_lease_is_valid_owner(owner) || !cmd_argv || !cmd_argv[0]) {
        return ANCO_LEASE_ERR_ARG;
    }

    int held_fd = -1;
    anco_lease_status_t acq_st;
    int rc = anco_lease_acquire(cfg, owner, getpid(), ANCO_LEASE_MODE_FLOCK, &held_fd, &acq_st);
    if (rc != ANCO_LEASE_OK) return rc;

    pid_t pid = fork();
    if (pid < 0) {
        int e = -errno;
        (void)anco_lease_release(cfg, owner, getpid(), true, held_fd, out_final_status);
        return e;
    }
    if (pid == 0) {
        /* held_fd is O_CLOEXEC, so child does not inherit lease flock; supervisor owns flock. */
        execvp(cmd_argv[0], cmd_argv);
        _exit(127);
    }

    int wstatus = 0;
    while (waitpid(pid, &wstatus, 0) < 0) {
        if (errno != EINTR) break;
    }
    int child_code = WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : (128 + WTERMSIG(wstatus));
    if (out_child_exit_code) *out_child_exit_code = child_code;

    int rel_rc = anco_lease_release(cfg, owner, getpid(), true, held_fd, out_final_status);
    return (rel_rc != ANCO_LEASE_OK) ? rel_rc : ANCO_LEASE_OK;
}

int anco_lease_format_status_json(const anco_lease_status_t *st,
                                  const char *action,
                                  const char *owner,
                                  int rc,
                                  char *out_buf,
                                  size_t cap) {
    if (!st || !out_buf || cap < 128u) return ANCO_LEASE_ERR_ARG;

    char owners_buf[1024];
    size_t op = 0u;
    owners_buf[0] = '\0';
    uint32_t limit = (st->active_owners < ANCO_LEASE_MAX_OWNERS)
                         ? st->active_owners
                         : ANCO_LEASE_MAX_OWNERS;
    for (uint32_t i = 0; i < limit; ++i) {
        int wn = snprintf(owners_buf + op, sizeof(owners_buf) - op,
                          "%s{\"owner\":\"%s\",\"pid\":%ld,\"refcount\":%u,\"mode\":\"%s\"}",
                          (i > 0u) ? "," : "",
                          st->entries[i].owner,
                          (long)st->entries[i].pid,
                          (unsigned)st->entries[i].refcount,
                          (st->entries[i].mode == ANCO_LEASE_MODE_FLOCK) ? "flock" : "pid");
        if (wn <= 0 || op + (size_t)wn >= sizeof(owners_buf)) break;
        op += (size_t)wn;
    }

    int n = snprintf(out_buf, cap,
                     "{\"ok\":%s,\"rc\":%d,\"action\":\"%s\",\"owner\":\"%s\","
                     "\"active_owners\":%u,\"total_refs\":%u,\"cleaned_stale\":%u,"
                     "\"mounted\":%s,\"did_mount\":%s,\"did_umount\":%s,"
                     "\"zero_daemon\":true,\"leases\":[%s]}\n",
                     (rc == ANCO_LEASE_OK) ? "true" : "false",
                     rc,
                     action ? action : "status",
                     owner ? owner : "",
                     (unsigned)st->active_owners,
                     (unsigned)st->total_refs,
                     (unsigned)st->cleaned_stale,
                     st->container_mounted ? "true" : "false",
                     st->did_mount ? "true" : "false",
                     st->did_umount ? "true" : "false",
                     owners_buf);
    return (n > 0 && (size_t)n < cap) ? ANCO_LEASE_OK : ANCO_LEASE_ERR_NAMETOOLONG;
}
