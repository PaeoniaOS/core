/* SPDX-License-Identifier: Apache-2.0
 * dijun_log_agent_server.c - On-demand oneshot Unix Domain Socket agent.
 *
 * Zero 4Hz idle polling: blocks in poll() on (listen_fd, eventfd) with
 * single idle_timeout_ms (default 30s) and exits cleanly when idle.
 * Zero networking: AF_UNIX only.
 * Strictly read-only: rejects privileged write/reboot/install with -ENOTSUP.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_log_agent_server.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX_AGENT_WORKERS 8U
#define OHOS_USER_UID_SPAN 200000U
#define OHOS_APP_UID_MIN   10000U
#define OHOS_APP_UID_MAX   65535U

void dijun_peer_policy_defaults(dijun_peer_policy_t *pol) {
    if (!pol) return;
    memset(pol, 0, sizeof(*pol));
    snprintf(pol->proc_root, sizeof(pol->proc_root), "/proc");
    snprintf(pol->allowed_cmdline, sizeof(pol->allowed_cmdline), "org.paeoniaos.device.services");
    pol->allow_root_uid = 1;
    pol->require_cmdline_for_root = 0;
    pol->allow_ohos_app_uid_range = 1;
    pol->has_explicit_uid = 0;
    pol->require_cmdline_for_explicit = 1;
#if defined(__OHOS__) || defined(__ANDROID__)
    pol->require_peersec = 1;
    pol->require_peersec_for_root = 1;
#else
    struct stat sst;
    pol->require_peersec = (stat("/sys/fs/selinux/enforce", &sst) == 0) ? 1 : 0;
    pol->require_peersec_for_root = 0;
#endif
}

void dijun_agent_cfg_defaults(dijun_agent_cfg_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    dijun_collector_cfg_defaults(&cfg->collector);
    dijun_peer_policy_defaults(&cfg->policy);
    cfg->idle_timeout_ms = DIJUN_LOG_DEFAULT_IDLE_SEC * 1000U;
    cfg->io_timeout_ms = 15000U;
    cfg->max_workers = 4U;
}

static int fetch_peer_cred(int client_fd, const dijun_peer_policy_t *pol,
                           dijun_peer_cred_t *out) {
    if (pol && pol->peer_cred_fn) {
        return pol->peer_cred_fn(client_fd, out, pol->peer_cred_ctx);
    }
    struct ucred uc;
    memset(&uc, 0, sizeof(uc));
    socklen_t slen = (socklen_t)sizeof(uc);
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &uc, &slen) != 0 ||
        slen != (socklen_t)sizeof(uc)) {
        return -errno ? -errno : -EACCES;
    }
    out->pid = uc.pid;
    out->uid = uc.uid;
    out->gid = uc.gid;
    return 0;
}

static int fetch_peer_sec_log(int client_fd, const dijun_peer_policy_t *pol,
                              char *sec_out, size_t sec_cap) {
    if (!sec_out || sec_cap < 8U) return -EINVAL;
    sec_out[0] = '\0';
    if (pol && pol->peer_sec_fn) {
        return pol->peer_sec_fn(client_fd, sec_out, sec_cap, pol->peer_sec_ctx);
    }
    socklen_t slen = (socklen_t)(sec_cap - 1U);
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERSEC, sec_out, &slen) != 0) {
        return errno ? -errno : -EACCES;
    }
    if (slen == 0U || slen >= (socklen_t)sec_cap) return -EACCES;
    sec_out[slen] = '\0';
    size_t real_len = (size_t)slen;
    while (real_len > 0U && sec_out[real_len - 1U] == '\0') real_len--;
    if (real_len == 0U) return -EACCES;
    for (size_t i = 0U; i < real_len; ++i) {
        unsigned char c = (unsigned char)sec_out[i];
        if (c < 0x21U || c > 0x7EU) return -EACCES;
    }
    sec_out[real_len] = '\0';
    return 0;
}

static int parse_mls_cat_token_log(const char **pp, char *prefix_out, unsigned long *num_out) {
    const char *p = *pp;
    if (*p != 'c' && *p != 'x') return 0;
    char pfx = *p++;
    if (!(*p >= '0' && *p <= '9')) return 0;
    unsigned long v = 0UL;
    int digits = 0;
    while (*p >= '0' && *p <= '9') {
        v = v * 10UL + (unsigned long)(*p - '0');
        digits++;
        if (digits > 6) return 0;
        p++;
    }
    *pp = p;
    if (prefix_out) *prefix_out = pfx;
    if (num_out) *num_out = v;
    return 1;
}

/* Supports standard u:r: & OHOS 7.0 o:r: contexts and valid :c<num> / :x<num> MLS ranges */
static int peersec_matches_exact_or_mls_log(const char *sec, const char *role_type_s0) {
    if (!sec || !role_type_s0) return 0;
    if (!((sec[0] == 'u' || sec[0] == 'o') && sec[1] == ':' && sec[2] == 'r' && sec[3] == ':')) {
        return 0;
    }
    const char *rest = sec + 4;
    size_t blen = strlen(role_type_s0);
    size_t slen = strlen(rest);
    if (slen < blen || memcmp(rest, role_type_s0, blen) != 0) return 0;
    if (slen == blen) return 1;
    if (rest[blen] != ':' || blen + 2U >= slen) return 0;

    const char *p = rest + blen + 1U;
    while (*p) {
        char p1 = 0;
        unsigned long n1 = 0UL;
        if (!parse_mls_cat_token_log(&p, &p1, &n1)) return 0;
        if (*p == '.') {
            p++;
            char p2 = 0;
            unsigned long n2 = 0UL;
            if (!parse_mls_cat_token_log(&p, &p2, &n2)) return 0;
            if (p2 != p1 || n2 < n1) return 0;
        }
        if (*p == ',') {
            p++;
            if (*p == '\0') return 0;
        } else if (*p != '\0') {
            return 0;
        }
    }
    return 1;
}

static int peersec_is_authorized_log(const char *sec, int is_root_peer) {
    if (!sec || !sec[0]) return 0;
    if (peersec_matches_exact_or_mls_log(sec, "system_basic_hap:s0") ||
        peersec_matches_exact_or_mls_log(sec, "dijun_control_hap:s0")) {
        return 1;
    }
    if (is_root_peer) {
        if (peersec_matches_exact_or_mls_log(sec, "init:s0") ||
            peersec_matches_exact_or_mls_log(sec, "su:s0") ||
            peersec_matches_exact_or_mls_log(sec, "omnisu_root:s0") ||
            peersec_matches_exact_or_mls_log(sec, "dijun_log_agent:s0") ||
            peersec_matches_exact_or_mls_log(sec, "dijun_ctrl_agent:s0")) {
            return 1;
        }
    }
    return 0;
}

static ssize_t read_proc_file(int proc_pid_dfd, const char *name, char *buf, size_t cap) {
    if (cap < 2U) return -EINVAL;
    int fd = openat(proc_pid_dfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t got = 0U;
    while (got < cap - 1U) {
        ssize_t n = read(fd, buf + got, cap - 1U - got);
        if (n > 0) got += (size_t)n;
        else if (n == 0) break;
        else if (errno == EINTR) continue;
        else { int e = errno; close(fd); return -e; }
    }
    close(fd);
    buf[got] = '\0';
    return (ssize_t)got;
}

/* Parse Linux /proc/<pid>/stat field 22 (starttime) after the LAST ')' */
static int parse_proc_stat_starttime(const char *stat_buf, uint64_t *start_out) {
    const char *rp = strrchr(stat_buf, ')');
    if (!rp || rp[1] != ' ') return -1;
    const char *p = rp + 2;
    /* Field 3 is right after ") "; we need field 22 (19 spaces ahead) */
    int field = 3;
    while (*p && field < 22) {
        while (*p && *p != ' ') p++;
        while (*p == ' ') p++;
        field++;
    }
    if (field != 22 || !(*p >= '0' && *p <= '9')) return -1;
    char *endp = NULL;
    unsigned long long v = strtoull(p, &endp, 10);
    if (endp == p) return -1;
    *start_out = (uint64_t)v;
    return 0;
}

/* Parse /proc/<pid>/status "Uid:\truid\teuid\tsuid\tfsuid" */
static int verify_proc_status_uid(const char *status_buf, uid_t expected_uid) {
    const char *p = status_buf;
    while (*p) {
        if (strncmp(p, "Uid:", 4U) == 0) {
            unsigned long ruid = 0, euid = 0, suid = 0, fsuid = 0;
            if (sscanf(p + 4, "%lu %lu %lu %lu", &ruid, &euid, &suid, &fsuid) >= 2) {
                return (ruid == (unsigned long)expected_uid &&
                        euid == (unsigned long)expected_uid) ? 0 : -EACCES;
            }
            return -EACCES;
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return -EACCES;
}

static int is_ohos_app_uid(uid_t uid) {
    uint32_t u = (uint32_t)uid;
    uint32_t user_id = u / OHOS_USER_UID_SPAN;
    uint32_t app_part = u % OHOS_USER_UID_SPAN;
    if (user_id == 0U) {
        /* HarmonyOS NEXT 7.0 singleton system apps (e.g., 20012/20015/20017 under user 0) */
        return (u >= 20000U && u <= OHOS_APP_UID_MAX);
    }
    /* Multi-user app UIDs (user >= 100, e.g., 20010xxx / 20020xxx) */
    if (user_id < 100U) return 0;
    return (app_part >= OHOS_APP_UID_MIN && app_part <= OHOS_APP_UID_MAX);
}

#define DIJUN_LOG_PROC_ARGV0_MAX         255U
#define DIJUN_LOG_PROC_CMDLINE_MAX_TOTAL 16384U

static int log_suffix_matches_exact_or_inst_digits(const char *sfx, size_t slen,
                                                   const char *base_name) {
    size_t blen = strlen(base_name);
    if (slen < blen || memcmp(sfx, base_name, blen) != 0) return 0;
    if (slen == blen) return 1;
    if (sfx[blen] != ':') return 0;
    size_t dlen = slen - (blen + 1U);
    if (dlen == 0U || dlen > 6U) return 0;
    for (size_t i = blen + 1U; i < slen; ++i) {
        if (sfx[i] < '0' || sfx[i] > '9') return 0;
    }
    return 1;
}

static int cmdline_matches_bundle(const char *a0, size_t a0_len, const char *bundle) {
    if (!a0 || !bundle) return 0;
    size_t want_len = strlen(bundle);
    if (want_len == 0U || a0_len < want_len) return 0;
    for (size_t i = 0U; i < a0_len; ++i) {
        unsigned char c = (unsigned char)a0[i];
        if (c < 0x21U || c > 0x7EU) return 0;
        if (c == '.' && i + 1U < a0_len && a0[i + 1U] == '.') return 0;
    }
    if (memcmp(a0, bundle, want_len) != 0) return 0;
    if (a0_len == want_len) return 1;
    /* Least-privilege allowlist covering all declared org.paeoniaos.device.services
     * UI and Settings extension processes (exact or ":<1..6 digits>" instance suffix). */
    if (a0[want_len] != ':' || a0_len == want_len + 1U) return 0;
    const char *sfx = a0 + want_len + 1U;
    size_t slen = a0_len - (want_len + 1U);
    static const char *const kAllowedExtensions[] = {
        "sys/commonUI",
        "SettingsMenuExtAbility",
        "SettingsUIExtAbility",
        "SystemToolsExtAbility",
        "QuickControlTileExtAbility",
        "DisplayColorExtAbility",
        "BatteryExtAbility",
        "AudioHapticsExtAbility",
        "PrivacyPurifyExtAbility",
        "AndroidCompatExtAbility",
        "PowerDialogExtAbility",
        "GameBridgeExtAbility",
        "TouchAssistExtAbility"
    };
    for (size_t i = 0U; i < sizeof(kAllowedExtensions) / sizeof(kAllowedExtensions[0]); ++i) {
        if (log_suffix_matches_exact_or_inst_digits(sfx, slen, kAllowedExtensions[i])) {
            return 1;
        }
    }
    return 0;
}

static int verify_proc_cmdline_log(int pdfd, const char *allowed_bundle,
                                   char *reason_out, size_t reason_cap) {
    int fd = openat(pdfd, "cmdline", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        if (reason_out && reason_cap) {
            snprintf(reason_out, reason_cap, "proc_cmdline_read_failed(errno=%d)", e);
        }
        return -EACCES;
    }
    char argv0[DIJUN_LOG_PROC_ARGV0_MAX + 1U];
    size_t a0_len = 0U;
    size_t total = 0U;
    /* 0 = reading argv[0], 1 = saw CR/LF (text fixture EOL), 2 = saw NUL (kernel /proc cmdline) */
    int trail_mode = 0;
    char chunk[512];
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            if (reason_out && reason_cap) {
                snprintf(reason_out, reason_cap, "proc_cmdline_read_failed(errno=%d)", e);
            }
            return -EACCES;
        }
        if (n == 0) break;
        if (total + (size_t)n > DIJUN_LOG_PROC_CMDLINE_MAX_TOTAL) {
            close(fd);
            if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_cmdline_oversize");
            return -EACCES;
        }
        total += (size_t)n;
        for (ssize_t i = 0; i < n; ++i) {
            char ch = chunk[i];
            if (trail_mode == 0) {
                if (ch == '\0') {
                    trail_mode = 2;
                } else if (ch == '\n' || ch == '\r') {
                    trail_mode = 1;
                } else {
                    if (a0_len >= DIJUN_LOG_PROC_ARGV0_MAX) {
                        close(fd);
                        if (reason_out && reason_cap) {
                            snprintf(reason_out, reason_cap, "proc_cmdline_argv0_oversize");
                        }
                        return -EACCES;
                    }
                    argv0[a0_len++] = ch;
                }
            } else if ((trail_mode == 2 && ch != '\0') ||
                       (trail_mode == 1 && ch != '\n' && ch != '\r')) {
                close(fd);
                if (reason_out && reason_cap) {
                    snprintf(reason_out, reason_cap, "cmdline_extra_argv_rejected");
                }
                return -EACCES;
            }
        }
    }
    close(fd);
    if (total == 0U || a0_len == 0U) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_cmdline_empty");
        return -EACCES;
    }
    argv0[a0_len] = '\0';
    if (!cmdline_matches_bundle(argv0, a0_len, allowed_bundle)) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "cmdline_mismatch");
        return -EACCES;
    }
    return 0;
}

int dijun_verify_peer_socket(int client_fd, const dijun_peer_policy_t *pol,
                             dijun_peer_cred_t *out_cred,
                             char *reason_out, size_t reason_cap) {
    if (reason_out && reason_cap > 0U) reason_out[0] = '\0';
    if (client_fd < 0 || !pol) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "invalid_arg");
        return -EINVAL;
    }

    dijun_peer_cred_t c1 = {0, (uid_t)-1, (gid_t)-1};
    if (fetch_peer_cred(client_fd, pol, &c1) != 0) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "so_peercred_failed");
        return -EACCES;
    }
    if (c1.pid <= 0) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "invalid_peer_pid");
        return -EACCES;
    }

    int uid_ok = 0;
    int need_cmdline = 1;
    if (pol->allow_root_uid && c1.uid == 0U) {
        uid_ok = 1;
        need_cmdline = pol->require_cmdline_for_root ? 1 : 0;
    } else if (pol->has_explicit_uid && c1.uid == pol->explicit_uid) {
        uid_ok = 1;
        need_cmdline = pol->require_cmdline_for_explicit ? 1 : 0;
    } else if (pol->allow_ohos_app_uid_range && is_ohos_app_uid(c1.uid)) {
        uid_ok = 1;
        need_cmdline = 1;
    }

    if (!uid_ok) {
        if (reason_out && reason_cap) {
            snprintf(reason_out, reason_cap, "uid_not_allowed(uid=%u)", (unsigned)c1.uid);
        }
        return -EACCES;
    }

    const char *proot = pol->proc_root[0] ? pol->proc_root : "/proc";
    int prfd = open(proot, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (prfd < 0) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_root_unreadable");
        return -EACCES;
    }

    char pid_str[32];
    snprintf(pid_str, sizeof(pid_str), "%ld", (long)c1.pid);
    /* Holding openat dirfd pins the kernel struct pid against PID reuse races */
    int pdfd = openat(prfd, pid_str, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(prfd);
    if (pdfd < 0) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_pid_missing_or_symlink");
        return -EACCES;
    }

    char stat1[1024], stat2[1024], status[4096];
    uint64_t st_time1 = 0U, st_time2 = 0U;

    if (read_proc_file(pdfd, "stat", stat1, sizeof(stat1)) <= 0 ||
        parse_proc_stat_starttime(stat1, &st_time1) != 0) {
        close(pdfd);
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_stat_invalid");
        return -EACCES;
    }

    if (read_proc_file(pdfd, "status", status, sizeof(status)) <= 0 ||
        verify_proc_status_uid(status, c1.uid) != 0) {
        close(pdfd);
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_uid_mismatch_pid_reuse");
        return -EACCES;
    }

    if (need_cmdline) {
        if (verify_proc_cmdline_log(pdfd, pol->allowed_cmdline, reason_out, reason_cap) != 0) {
            close(pdfd);
            return -EACCES;
        }
    }

    /* Re-verify starttime and SO_PEERCRED to close PID-reuse TOCTOU window */
    if (read_proc_file(pdfd, "stat", stat2, sizeof(stat2)) <= 0 ||
        parse_proc_stat_starttime(stat2, &st_time2) != 0 ||
        st_time2 != st_time1) {
        close(pdfd);
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "pid_starttime_changed");
        return -EACCES;
    }
    close(pdfd);

    dijun_peer_cred_t c2 = {0, (uid_t)-1, (gid_t)-1};
    if (fetch_peer_cred(client_fd, pol, &c2) != 0 ||
        c2.pid != c1.pid || c2.uid != c1.uid || c2.gid != c1.gid) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "peercred_changed");
        return -EACCES;
    }

    int is_root_peer = (c1.uid == 0U);
    int enforce_sec = pol->require_peersec && (!is_root_peer || pol->require_peersec_for_root);
    if (enforce_sec) {
        char peer_sec[256];
        if (fetch_peer_sec_log(client_fd, pol, peer_sec, sizeof(peer_sec)) != 0) {
            if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "so_peersec_failed");
            return -EACCES;
        }
        if (!peersec_is_authorized_log(peer_sec, is_root_peer)) {
            if (reason_out && reason_cap) {
                snprintf(reason_out, reason_cap, "peersec_not_allowed");
            }
            return -EACCES;
        }
    }

    if (out_cred) *out_cred = c1;
    return 0;
}

static int send_all_sock(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t w = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else return (w < 0) ? -errno : -EPIPE;
    }
    return 0;
}

static int recv_all_sock(int fd, uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t r = recv(fd, buf + off, len - off, 0);
        if (r > 0) off += (size_t)r;
        else if (r == 0) return -ECONNRESET;
        else if (errno == EINTR) continue;
        else return -errno;
    }
    return 0;
}

int dijun_ipc_send_frame(int fd, uint16_t opcode, uint32_t flags, int32_t status,
                         const void *payload, uint32_t payload_len) {
    dijun_ipc_hdr_t h;
    h.magic = DIJUN_IPC_MAGIC;
    h.version = DIJUN_IPC_VERSION;
    h.opcode = opcode;
    h.flags = flags;
    h.payload_len = payload_len;
    h.status = status;
    h.reserved = 0U;
    uint8_t raw[DIJUN_IPC_HDR_BYTES];
    dijun_ipc_encode_hdr(raw, &h);
    int rc = send_all_sock(fd, raw, sizeof(raw));
    if (rc == 0 && payload_len > 0U && payload) {
        rc = send_all_sock(fd, (const uint8_t *)payload, payload_len);
    }
    return rc;
}

int dijun_ipc_recv_frame(int fd, dijun_ipc_hdr_t *hdr_out,
                         uint8_t *payload_out, uint32_t payload_cap) {
    if (!hdr_out) return -EINVAL;
    uint8_t raw[DIJUN_IPC_HDR_BYTES];
    int rc = recv_all_sock(fd, raw, sizeof(raw));
    if (rc != 0) return rc;
    if (dijun_ipc_decode_hdr(raw, hdr_out) != 0) return -EBADMSG;
    if (hdr_out->payload_len > payload_cap) return -EMSGSIZE;
    if (hdr_out->payload_len > 0U) {
        if (!payload_out) return -EINVAL;
        rc = recv_all_sock(fd, payload_out, hdr_out->payload_len);
        if (rc != 0) return rc;
    }
    return 0;
}

int dijun_agent_bind_unix_socket(const char *sock_path, mode_t mode) {
    if (!sock_path || !sock_path[0]) return -EINVAL;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path)) return -ENAMETOOLONG;

    /* Only unlink if existing entry is a stale socket (never unlink regular files/dirs!) */
    struct stat st;
    if (lstat(sock_path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) return -EEXIST;
        if (unlink(sock_path) != 0) return -errno;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -errno;

    int passcred = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &passcred, sizeof(passcred));

    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    /* Atomic mode creation via scoped umask (zero chmod/fchmod TOCTOU) */
    static pthread_mutex_t s_log_bind_umask_mtx = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&s_log_bind_umask_mtx);
    mode_t prev_um = umask((~mode) & 0777U);
    int brc = bind(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    int be = (brc != 0) ? errno : 0;
    (void)umask(prev_um);
    pthread_mutex_unlock(&s_log_bind_umask_mtx);
    if (brc != 0) {
        close(fd);
        return -be;
    }
    if (listen(fd, 16) != 0) {
        int e = errno;
        close(fd);
        (void)unlink(sock_path);
        return -e;
    }
    return fd;
}

int dijun_agent_adopt_env_socket(const char *env_name) {
    if (!env_name || !env_name[0]) return -EINVAL;
    const char *v = getenv(env_name);
    if (!v || !v[0]) return -ENOENT;
    char *endp = NULL;
    long fd = strtol(v, &endp, 10);
    if (endp == v || *endp != '\0' || fd < 3 || fd > 65535) return -EINVAL;

    struct stat st;
    if (fstat((int)fd, &st) != 0 || !S_ISSOCK(st.st_mode)) return -ENOTSOCK;
    int fl = fcntl((int)fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl((int)fd, F_SETFL, fl | O_NONBLOCK);
    int fdfl = fcntl((int)fd, F_GETFD, 0);
    if (fdfl >= 0) (void)fcntl((int)fd, F_SETFD, fdfl | FD_CLOEXEC);
    return (int)fd;
}

typedef struct {
    dijun_agent_server_t *srv;
    int                   cfd;
    uint32_t              slot;
    pthread_t             tid;
    int                   in_use;
    int                   finished;
} worker_slot_t;

struct dijun_agent_server {
    dijun_agent_cfg_t cfg;
    int               listen_fd;
    int               owns_listen_fd;
    int               wake_efd;
    int               stop_req;
    pthread_mutex_t   state_mtx;
    pthread_mutex_t   collect_mtx; /* Serializes record state & tar.gz generation */
    worker_slot_t     workers[MAX_AGENT_WORKERS];
    uint32_t          active_workers;
    uint64_t          stat_accepted;
    uint64_t          stat_rejected_cred;
    uint64_t          stat_handled_ok;
    uint64_t          stat_poll_wakeups;
};

static void wake_server(dijun_agent_server_t *srv) {
    uint64_t one = 1ULL;
    ssize_t r = write(srv->wake_efd, &one, sizeof(one));
    (void)r;
}

static void send_err_json(int cfd, uint16_t opcode, int32_t code, const char *msg) {
    char esc[512];
    dijun_json_escape(msg ? msg : "error", esc, sizeof(esc));
    char j[640];
    int n = snprintf(j, sizeof(j), "{\"ok\":false,\"code\":%d,\"error\":\"%s\"}",
                     (int)code, esc);
    if (n > 0) {
        (void)dijun_ipc_send_frame(cfd, opcode, 0U, code, j, (uint32_t)n);
    }
}

static void handle_client_fd(dijun_agent_server_t *srv, int cfd) {
    struct timeval tv;
    tv.tv_sec = (time_t)(srv->cfg.io_timeout_ms / 1000U);
    tv.tv_usec = (suseconds_t)((srv->cfg.io_timeout_ms % 1000U) * 1000U);
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    dijun_peer_cred_t cred;
    char deny_reason[128] = "";
    if (dijun_verify_peer_socket(cfd, &srv->cfg.policy, &cred, deny_reason, sizeof(deny_reason)) != 0) {
        pthread_mutex_lock(&srv->state_mtx);
        srv->stat_rejected_cred++;
        pthread_mutex_unlock(&srv->state_mtx);
        char msg[200];
        snprintf(msg, sizeof(msg), "调用方 SO_PEERCRED 校验拒绝: %s", deny_reason);
        send_err_json(cfd, 0U, -EACCES, msg);
        return;
    }

    uint8_t *req_buf = (uint8_t *)malloc(DIJUN_IPC_MAX_REQ_PAYLOAD + 1U);
    if (!req_buf) {
        send_err_json(cfd, 0U, -ENOMEM, "内存不足");
        return;
    }

    dijun_ipc_hdr_t hdr;
    int rc = dijun_ipc_recv_frame(cfd, &hdr, req_buf, DIJUN_IPC_MAX_REQ_PAYLOAD);
    if (rc != 0) {
        free(req_buf);
        send_err_json(cfd, 0U, rc, "协议帧格式无效或读取超时");
        return;
    }
    req_buf[hdr.payload_len] = '\0';

    char *resp = (char *)malloc(24576U);
    if (!resp) {
        free(req_buf);
        send_err_json(cfd, hdr.opcode, -ENOMEM, "响应缓冲分配失败");
        return;
    }

    int handled_ok = 0;
    switch (hdr.opcode) {
    case DIJUN_OP_PING: {
        char rom[128], rom_esc[256];
        dijun_record_status_t rst;
        pthread_mutex_lock(&srv->collect_mtx);
        dijun_collector_read_rom_version(&srv->cfg.collector, rom, sizeof(rom));
        (void)dijun_collector_record_status(&srv->cfg.collector, &rst);
        pthread_mutex_unlock(&srv->collect_mtx);
        dijun_json_escape(rom, rom_esc, sizeof(rom_esc));
        int n = snprintf(
            resp, 24576U,
            "{\"ok\":true,\"agent\":\"dijun_log_collector_agent\",\"version\":\"1.0.0\","
            "\"readOnly\":true,\"offlineOnly\":true,\"sanitizationEnforced\":true,"
            "\"romVersion\":\"%s\",\"recording\":%s,\"peerUid\":%u,\"peerPid\":%ld}",
            rom_esc, rst.active ? "true" : "false",
            (unsigned)cred.uid, (long)cred.pid);
        if (n > 0) {
            (void)dijun_ipc_send_frame(cfd, hdr.opcode, 0U, 0, resp, (uint32_t)n);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_ESTIMATE_SIZE: {
        dijun_log_tier_t tier = DIJUN_TIER_MINIMAL;
        dijun_log_cat_t cat = DIJUN_CAT_GENERAL;
        if (dijun_parse_tier_and_category((const char *)req_buf, &tier, &cat) != 0) {
            send_err_json(cfd, hdr.opcode, -EINVAL, "无效日志档位或问题分类，仅支持 minimal/record/full");
            break;
        }
        dijun_estimate_res_t er;
        pthread_mutex_lock(&srv->collect_mtx);
        rc = dijun_collector_estimate_ex(&srv->cfg.collector, tier, cat, &er);
        pthread_mutex_unlock(&srv->collect_mtx);
        if (rc != 0) {
            send_err_json(cfd, hdr.opcode, rc, "预估日志体积失败");
        } else if (dijun_estimate_to_json(&er, resp, 24576U) == 0) {
            (void)dijun_ipc_send_frame(cfd, hdr.opcode, 0U, 0, resp, (uint32_t)strlen(resp));
            handled_ok = 1;
        } else {
            send_err_json(cfd, hdr.opcode, -ENOSPC, "预估结果序列化溢出");
        }
        break;
    }
    case DIJUN_OP_EXPORT_LOGS: {
        dijun_log_tier_t tier = DIJUN_TIER_MINIMAL;
        dijun_log_cat_t cat = DIJUN_CAT_GENERAL;
        if (dijun_parse_tier_and_category((const char *)req_buf, &tier, &cat) != 0) {
            send_err_json(cfd, hdr.opcode, -EINVAL, "无效日志档位或问题分类，仅支持 minimal/record/full");
            break;
        }
        dijun_export_res_t *xr = (dijun_export_res_t *)calloc(1U, sizeof(*xr));
        if (!xr) {
            send_err_json(cfd, hdr.opcode, -ENOMEM, "导出上下文分配失败");
            break;
        }
        pthread_mutex_lock(&srv->collect_mtx);
        rc = dijun_collector_export_ex(&srv->cfg.collector, tier, cat, xr);
        pthread_mutex_unlock(&srv->collect_mtx);
        if (rc != 0) {
            send_err_json(cfd, hdr.opcode, rc, xr->err_msg[0] ? xr->err_msg : "日志导出失败");
        } else if (dijun_export_to_json(xr, resp, 24576U) == 0) {
            (void)dijun_ipc_send_frame(cfd, hdr.opcode, 0U, 0, resp, (uint32_t)strlen(resp));
            handled_ok = 1;
        } else {
            send_err_json(cfd, hdr.opcode, -ENOSPC, "导出结果序列化溢出");
        }
        free(xr);
        break;
    }
    case DIJUN_OP_START_RECORD: {
        dijun_log_cat_t cat = DIJUN_CAT_GENERAL;
        if (dijun_parse_record_category((const char *)req_buf, &cat) != 0) {
            send_err_json(cfd, hdr.opcode, -EINVAL, "无效问题分类参数");
            break;
        }
        dijun_record_status_t rst;
        char emsg[200] = "";
        pthread_mutex_lock(&srv->collect_mtx);
        rc = dijun_collector_start_record_ex(&srv->cfg.collector, cat, &rst, emsg, sizeof(emsg));
        pthread_mutex_unlock(&srv->collect_mtx);
        if (rc != 0) {
            send_err_json(cfd, hdr.opcode, rc, emsg[0] ? emsg : "启动复现录制失败");
        } else if (dijun_record_status_to_json(&rst, resp, 24576U) == 0) {
            (void)dijun_ipc_send_frame(cfd, hdr.opcode, 0U, 0, resp, (uint32_t)strlen(resp));
            handled_ok = 1;
        } else {
            send_err_json(cfd, hdr.opcode, -ENOSPC, "录制状态序列化溢出");
        }
        break;
    }
    case DIJUN_OP_RECORD_STATUS: {
        dijun_record_status_t rst;
        pthread_mutex_lock(&srv->collect_mtx);
        rc = dijun_collector_record_status(&srv->cfg.collector, &rst);
        pthread_mutex_unlock(&srv->collect_mtx);
        if (rc == 0 && dijun_record_status_to_json(&rst, resp, 24576U) == 0) {
            (void)dijun_ipc_send_frame(cfd, hdr.opcode, 0U, 0, resp, (uint32_t)strlen(resp));
            handled_ok = 1;
        } else {
            send_err_json(cfd, hdr.opcode, rc ? rc : -EIO, "读取录制状态失败");
        }
        break;
    }
    case DIJUN_OP_STOP_AND_PACK: {
        dijun_export_res_t *xr = (dijun_export_res_t *)calloc(1U, sizeof(*xr));
        if (!xr) {
            send_err_json(cfd, hdr.opcode, -ENOMEM, "导出上下文分配失败");
            break;
        }
        pthread_mutex_lock(&srv->collect_mtx);
        rc = dijun_collector_stop_and_pack(&srv->cfg.collector, xr);
        pthread_mutex_unlock(&srv->collect_mtx);
        if (rc != 0) {
            send_err_json(cfd, hdr.opcode, rc, xr->err_msg[0] ? xr->err_msg : "停止录制并打包失败");
        } else if (dijun_export_to_json(xr, resp, 24576U) == 0) {
            (void)dijun_ipc_send_frame(cfd, hdr.opcode, 0U, 0, resp, (uint32_t)strlen(resp));
            handled_ok = 1;
        } else {
            send_err_json(cfd, hdr.opcode, -ENOSPC, "导出结果序列化溢出");
        }
        free(xr);
        break;
    }
    case DIJUN_OP_CANCEL_RECORD: {
        pthread_mutex_lock(&srv->collect_mtx);
        rc = dijun_collector_cancel_record(&srv->cfg.collector);
        pthread_mutex_unlock(&srv->collect_mtx);
        if (rc == 0) {
            const char *ok_j = "{\"ok\":true,\"active\":false}";
            (void)dijun_ipc_send_frame(cfd, hdr.opcode, 0U, 0, ok_j, (uint32_t)strlen(ok_j));
            handled_ok = 1;
        } else {
            send_err_json(cfd, hdr.opcode, rc, "取消录制失败");
        }
        break;
    }
    case DIJUN_OP_WRITE_CONF:
        send_err_json(cfd, hdr.opcode, -ENOTSUP,
                      "只读日志代理拒绝写入系统配置 (Fail-Closed, 需后续特权代理)");
        break;
    case DIJUN_OP_ARM_REBOOT:
        send_err_json(cfd, hdr.opcode, -ENOTSUP,
                      "只读日志代理拒绝写入 misc 重启引导块 (Fail-Closed)");
        break;
    case DIJUN_OP_INSTALL_PKG:
        send_err_json(cfd, hdr.opcode, -ENOTSUP,
                      "只读日志代理拒绝执行安装包分发 (Fail-Closed, 禁止沙箱直调)");
        break;
    case DIJUN_OP_GET_STATE:
        send_err_json(cfd, hdr.opcode, -ENOTSUP,
                      "只读日志代理不提供硬件控制状态写入服务");
        break;
    case DIJUN_OP_F2F3_LUT_CTL:
        send_err_json(cfd, hdr.opcode, -ENOTSUP,
                      "只读日志代理拒绝执行 F-2/F-3 LUT 控制写入 (Fail-Closed)");
        break;
    case DIJUN_OP_ANCO_CTL:
        send_err_json(cfd, hdr.opcode, -ENOTSUP,
                      "只读日志代理拒绝执行安卓容器控制操作 (Fail-Closed)");
        break;
    case DIJUN_OP_SET_TORCH:
    case DIJUN_OP_POWER_ACTION:
    case DIJUN_OP_GAME_BRIDGE_SYNC:
    case DIJUN_OP_WAVE_H2_DISPLAY:
        send_err_json(cfd, hdr.opcode, -ENOTSUP,
                      "只读日志代理拒绝执行设备控制/电源/显示/游戏桥接操作 (Fail-Closed)");
        break;
    case DIJUN_OP_STAGE_PKG_BEGIN:
    case DIJUN_OP_STAGE_PKG_FILE:
    case DIJUN_OP_STAGE_PKG_CHUNK:
    case DIJUN_OP_STAGE_PKG_COMMIT:
    case DIJUN_OP_STAGE_PKG_ABORT:
        send_err_json(cfd, hdr.opcode, -ENOTSUP,
                      "只读日志代理拒绝执行安装包流式暂存操作 (Fail-Closed)");
        break;
    case DIJUN_OP_GET_5STAGE_STATE:
    case DIJUN_OP_SET_5STAGE_SWITCH:
    case DIJUN_OP_ROLLBACK_5STAGE:
        send_err_json(cfd, hdr.opcode, -ENOTSUP,
                      "只读日志代理拒绝执行五阶段开关控制与回退操作 (Fail-Closed)");
        break;
    case DIJUN_OP_HEALTH_SUMMARY: {
        dijun_health_summary_t hs;
        pthread_mutex_lock(&srv->collect_mtx);
        rc = dijun_collector_health_summary(&srv->cfg.collector, &hs);
        pthread_mutex_unlock(&srv->collect_mtx);
        if (rc != 0) {
            send_err_json(cfd, hdr.opcode, rc, "读取本机状态摘要失败");
        } else if (dijun_health_summary_to_json(&hs, resp, 24576U) == 0) {
            (void)dijun_ipc_send_frame(cfd, hdr.opcode, 0U, 0, resp, (uint32_t)strlen(resp));
            handled_ok = 1;
        } else {
            send_err_json(cfd, hdr.opcode, -ENOSPC, "本机状态摘要序列化溢出");
        }
        break;
    }
    case DIJUN_OP_LIST_EXPORTS: {
        dijun_export_list_t *el = (dijun_export_list_t *)calloc(1U, sizeof(*el));
        if (!el) {
            send_err_json(cfd, hdr.opcode, -ENOMEM, "导出列表缓冲分配失败");
            break;
        }
        pthread_mutex_lock(&srv->collect_mtx);
        rc = dijun_collector_list_exports(&srv->cfg.collector, el);
        pthread_mutex_unlock(&srv->collect_mtx);
        if (rc != 0) {
            send_err_json(cfd, hdr.opcode, rc, "读取历史导出包列表失败");
        } else if (dijun_export_list_to_json(el, resp, 24576U) == 0) {
            (void)dijun_ipc_send_frame(cfd, hdr.opcode, 0U, 0, resp, (uint32_t)strlen(resp));
            handled_ok = 1;
        } else {
            send_err_json(cfd, hdr.opcode, -ENOSPC, "历史导出包列表序列化溢出");
        }
        free(el);
        break;
    }
    case DIJUN_OP_DELETE_EXPORT: {
        dijun_delete_export_res_t dr;
        pthread_mutex_lock(&srv->collect_mtx);
        rc = dijun_collector_delete_export(&srv->cfg.collector, (const char *)req_buf, &dr);
        pthread_mutex_unlock(&srv->collect_mtx);
        if (rc != 0) {
            send_err_json(cfd, hdr.opcode, rc, dr.err_msg[0] ? dr.err_msg : "删除历史日志包失败");
        } else if (dijun_delete_export_to_json(&dr, resp, 24576U) == 0) {
            (void)dijun_ipc_send_frame(cfd, hdr.opcode, 0U, 0, resp, (uint32_t)strlen(resp));
            handled_ok = 1;
        } else {
            send_err_json(cfd, hdr.opcode, -ENOSPC, "删除结果序列化溢出");
        }
        break;
    }
    default:
        send_err_json(cfd, hdr.opcode, -ENOSYS, "未知 IPC 操作码");
        break;
    }

    if (handled_ok) {
        pthread_mutex_lock(&srv->state_mtx);
        srv->stat_handled_ok++;
        pthread_mutex_unlock(&srv->state_mtx);
    }
    free(resp);
    free(req_buf);
}

static void *worker_thread_main(void *arg) {
    worker_slot_t *ws = (worker_slot_t *)arg;
    dijun_agent_server_t *srv = ws->srv;
    int cfd = ws->cfd;
    handle_client_fd(srv, cfd);
    close(cfd);

    pthread_mutex_lock(&srv->state_mtx);
    ws->cfd = -1;
    ws->finished = 1;
    if (srv->active_workers > 0U) srv->active_workers--;
    pthread_mutex_unlock(&srv->state_mtx);

    wake_server(srv);
    return NULL;
}

static void reap_finished_workers(dijun_agent_server_t *srv, int wait_all) {
    for (;;) {
        pthread_t to_join;
        int found = 0;
        pthread_mutex_lock(&srv->state_mtx);
        for (uint32_t i = 0U; i < MAX_AGENT_WORKERS; ++i) {
            if (srv->workers[i].in_use && (srv->workers[i].finished || wait_all)) {
                to_join = srv->workers[i].tid;
                srv->workers[i].in_use = 0;
                srv->workers[i].finished = 0;
                found = 1;
                break;
            }
        }
        pthread_mutex_unlock(&srv->state_mtx);
        if (!found) break;
        (void)pthread_join(to_join, NULL);
    }
}

dijun_agent_server_t *dijun_agent_server_create(const dijun_agent_cfg_t *cfg,
                                                int listen_fd,
                                                int owns_listen_fd) {
    if (!cfg || listen_fd < 0) return NULL;
    dijun_agent_server_t *srv = (dijun_agent_server_t *)calloc(1U, sizeof(*srv));
    if (!srv) return NULL;
    srv->cfg = *cfg;
    if (srv->cfg.max_workers == 0U) srv->cfg.max_workers = 4U;
    if (srv->cfg.max_workers > MAX_AGENT_WORKERS) srv->cfg.max_workers = MAX_AGENT_WORKERS;
    if (srv->cfg.io_timeout_ms == 0U) srv->cfg.io_timeout_ms = 15000U;
    srv->listen_fd = listen_fd;
    srv->owns_listen_fd = owns_listen_fd;
    srv->wake_efd = eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
    if (srv->wake_efd < 0) {
        free(srv);
        return NULL;
    }
    pthread_mutex_init(&srv->state_mtx, NULL);
    pthread_mutex_init(&srv->collect_mtx, NULL);
    for (uint32_t i = 0U; i < MAX_AGENT_WORKERS; ++i) {
        srv->workers[i].cfd = -1;
        srv->workers[i].slot = i;
        srv->workers[i].srv = srv;
    }
    return srv;
}

int dijun_agent_server_run(dijun_agent_server_t *srv) {
    if (!srv) return -EINVAL;
    int fl = fcntl(srv->listen_fd, F_GETFL, 0);
    if (fl >= 0 && !(fl & O_NONBLOCK)) {
        (void)fcntl(srv->listen_fd, F_SETFL, fl | O_NONBLOCK);
    }

    for (;;) {
        reap_finished_workers(srv, 0);

        int stopping = __atomic_load_n(&srv->stop_req, __ATOMIC_ACQUIRE);
        pthread_mutex_lock(&srv->state_mtx);
        uint32_t active = srv->active_workers;
        pthread_mutex_unlock(&srv->state_mtx);
        if (stopping) break;

        /* Zero 4Hz polling: sleep indefinitely while workers run, or exact idle_timeout_ms when idle */
        int timeout_ms = (active > 0U) ? -1 :
                         ((srv->cfg.idle_timeout_ms == 0U) ? -1 : (int)srv->cfg.idle_timeout_ms);

        struct pollfd pfds[2];
        pfds[0].fd = srv->listen_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = srv->wake_efd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int prc = poll(pfds, 2U, timeout_ms);
        pthread_mutex_lock(&srv->state_mtx);
        srv->stat_poll_wakeups++;
        pthread_mutex_unlock(&srv->state_mtx);

        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) {
            /* Idle timeout reached with zero active workers -> clean oneshot exit */
            break;
        }
        if (pfds[1].revents & POLLIN) {
            uint64_t val = 0ULL;
            while (read(srv->wake_efd, &val, sizeof(val)) > 0) {}
        }
        if (pfds[0].revents & POLLIN) {
            for (;;) {
                int cfd = accept4(srv->listen_fd, NULL, NULL, SOCK_CLOEXEC);
                if (cfd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    break;
                }
                int passcred = 1;
                (void)setsockopt(cfd, SOL_SOCKET, SO_PASSCRED, &passcred, sizeof(passcred));

                reap_finished_workers(srv, 0);
                pthread_mutex_lock(&srv->state_mtx);
                srv->stat_accepted++;
                worker_slot_t *chosen = NULL;
                if (srv->active_workers < srv->cfg.max_workers) {
                    for (uint32_t i = 0U; i < srv->cfg.max_workers; ++i) {
                        if (!srv->workers[i].in_use) {
                            chosen = &srv->workers[i];
                            chosen->in_use = 1;
                            chosen->finished = 0;
                            chosen->cfd = cfd;
                            srv->active_workers++;
                            break;
                        }
                    }
                }
                pthread_mutex_unlock(&srv->state_mtx);

                if (!chosen) {
                    struct timeval fast_tv = { 0, 200000 }; /* 200ms cap: never hang accept loop */
                    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &fast_tv, sizeof(fast_tv));
                    send_err_json(cfd, 0U, -EBUSY, "日志代理并发繁忙，请稍后重试");
                    close(cfd);
                    continue;
                }
                if (pthread_create(&chosen->tid, NULL, worker_thread_main, chosen) != 0) {
                    pthread_mutex_lock(&srv->state_mtx);
                    chosen->in_use = 0;
                    chosen->cfd = -1;
                    srv->active_workers--;
                    pthread_mutex_unlock(&srv->state_mtx);
                    struct timeval fast_tv = { 0, 200000 };
                    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &fast_tv, sizeof(fast_tv));
                    send_err_json(cfd, 0U, -EAGAIN, "创建工作线程失败");
                    close(cfd);
                }
            }
        }
        if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            break;
        }
    }

    reap_finished_workers(srv, 1);
    return 0;
}

void dijun_agent_server_stop(dijun_agent_server_t *srv) {
    if (!srv) return;
    /* Async-signal-safe & TSan-safe: atomic store + eventfd write (no mutex in signal handler) */
    __atomic_store_n(&srv->stop_req, 1, __ATOMIC_RELEASE);
    wake_server(srv);
}

void dijun_agent_server_destroy(dijun_agent_server_t *srv) {
    if (!srv) return;
    reap_finished_workers(srv, 1);
    if (srv->owns_listen_fd && srv->listen_fd >= 0) {
        close(srv->listen_fd);
    }
    if (srv->wake_efd >= 0) {
        close(srv->wake_efd);
    }
    pthread_mutex_destroy(&srv->collect_mtx);
    pthread_mutex_destroy(&srv->state_mtx);
    free(srv);
}

void dijun_agent_server_get_stats(dijun_agent_server_t *srv,
                                  uint64_t *accepted_out,
                                  uint64_t *rejected_cred_out,
                                  uint64_t *handled_ok_out,
                                  uint64_t *poll_wakeups_out) {
    if (!srv) return;
    pthread_mutex_lock(&srv->state_mtx);
    if (accepted_out) *accepted_out = srv->stat_accepted;
    if (rejected_cred_out) *rejected_cred_out = srv->stat_rejected_cred;
    if (handled_ok_out) *handled_ok_out = srv->stat_handled_ok;
    if (poll_wakeups_out) *poll_wakeups_out = srv->stat_poll_wakeups;
    pthread_mutex_unlock(&srv->state_mtx);
}
