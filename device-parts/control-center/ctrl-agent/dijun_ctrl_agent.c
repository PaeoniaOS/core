/* SPDX-License-Identifier: Apache-2.0
 * dijun_ctrl_agent.c - On-demand oneshot privileged control agent core.
 *
 * Strictly zero chmod/fchmod/abort/__assert_fail/__emutls/system/popen/AF_INET.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_ctrl_agent.h"
#include "dijun_boot_ctrl.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_CTRL_WORKERS   8U
#define OHOS_USER_UID_SPAN 200000U
#define OHOS_APP_UID_MIN   10000U
#define OHOS_APP_UID_MAX   65535U

#ifndef SO_PEERSEC
#define SO_PEERSEC 31
#endif

static const char *const kAllowedConfFiles[] = {
    "perf_mode.conf",
    "perf_refresh.conf",
    "refresh_mode.conf",
    "gpu_engine.conf",
    "aod_gesture.conf",
    "aod.conf",
    "touch_profile.conf",
    "charging_policy.conf",
    "charge_policy.cfg",
    "haptics_cs40l26.conf",
    "audio_effects.conf",
    "torch_level.conf",
    "fp_mode.conf",
    "stealth_policy.conf",
    "privacy_state.conf",
    "hotspot_policy.conf",
    "call_assist.conf",
    "gnss_nlp.conf",
    "euicc_trigger.conf",
    "anco_freeze.conf",
    "oom_flash_swap.conf",
    "storage_display_ext.conf",
    "dev_connect.conf",
};

static const char *const kAllowedPkgRoots[] = {
    "/storage/Users/currentUser",
    "/storage/media/100/local/files",
    "/data/service/el2/100/hmdfs/account/files",
    "/mnt/hmdfs/100/account/merge_view/files",
    "/data/local/tmp",
    "/data/service/el1/public/dijun_pkg_stage",
};

#ifndef __OHOS__
static int selinux_fs_present(void) {
    struct stat st;
    return (stat("/sys/fs/selinux/enforce", &st) == 0) ? 1 : 0;
}
#endif

static uint64_t mono_ms_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

void dijun_ctrl_policy_defaults(dijun_ctrl_peer_policy_t *pol) {
    if (!pol) return;
    memset(pol, 0, sizeof(*pol));
    snprintf(pol->proc_root, sizeof(pol->proc_root), "/proc");
    snprintf(pol->allowed_cmdline, sizeof(pol->allowed_cmdline), "com.dijun.control");
    pol->allow_root_uid = 1;
    pol->require_cmdline_for_root = 0;
    pol->allow_ohos_app_uid_range = 1;
    pol->has_explicit_uid = 0;
    pol->require_cmdline_for_explicit = 1;
#ifdef __OHOS__
    pol->require_peersec = 1;
#else
    pol->require_peersec = selinux_fs_present();
#endif
    pol->require_peersec_for_root = 0;
}

void dijun_ctrl_cfg_defaults(dijun_ctrl_cfg_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    dijun_ctrl_policy_defaults(&cfg->policy);
    snprintf(cfg->vendor_dir, sizeof(cfg->vendor_dir), "/data/vendor/dijun");
    snprintf(cfg->default_conf_dir, sizeof(cfg->default_conf_dir), "/vendor/etc/dijun");
    snprintf(cfg->sysfs_root, sizeof(cfg->sysfs_root), "/sys");
    snprintf(cfg->misc_path, sizeof(cfg->misc_path), "%s", DJBC_MISC_DEFAULT_PATH);
    snprintf(cfg->pkg_installer_bin, sizeof(cfg->pkg_installer_bin),
             "/vendor/bin/dijun_pkg_direct_install");
    snprintf(cfg->ota_allowed_root, sizeof(cfg->ota_allowed_root), "/data/ota_package");
    cfg->idle_timeout_ms = DIJUN_CTRL_DEFAULT_IDLE_SEC * 1000U;
    cfg->io_timeout_ms = 120000U;
    cfg->install_timeout_ms = 115000U;
    cfg->max_workers = 4U;
}

static void json_esc_ctrl(const char *src, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    if (!src) { out[0] = '\0'; return; }
    size_t oi = 0U;
    for (size_t i = 0U; src[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)src[i];
        const char *esc = NULL;
        if (c == '"') esc = "\\\"";
        else if (c == '\\') esc = "\\\\";
        else if (c == '\n') esc = "\\n";
        else if (c == '\r') esc = "\\r";
        else if (c == '\t') esc = "\\t";
        if (esc) {
            if (oi + 2U >= cap) break;
            out[oi++] = esc[0];
            out[oi++] = esc[1];
        } else if (c >= 0x20U) {
            if (oi + 1U >= cap) break;
            out[oi++] = (char)c;
        }
    }
    out[oi] = '\0';
}

static int send_all_ctrl(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t w = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else return (w < 0) ? -errno : -EPIPE;
    }
    return 0;
}

static int recv_all_ctrl(int fd, uint8_t *buf, size_t len) {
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

static int send_frame_ctrl(int fd, uint16_t opcode, int32_t status,
                           const void *payload, uint32_t payload_len) {
    dijun_ipc_hdr_t h;
    h.magic = DIJUN_IPC_MAGIC;
    h.version = DIJUN_IPC_VERSION;
    h.opcode = opcode;
    h.flags = 0U;
    h.payload_len = payload_len;
    h.status = status;
    h.reserved = 0U;
    uint8_t raw[DIJUN_IPC_HDR_BYTES];
    dijun_ipc_encode_hdr(raw, &h);
    int rc = send_all_ctrl(fd, raw, sizeof(raw));
    if (rc == 0 && payload_len > 0U && payload) {
        rc = send_all_ctrl(fd, (const uint8_t *)payload, payload_len);
    }
    return rc;
}

static int recv_frame_ctrl(int fd, dijun_ipc_hdr_t *hdr_out,
                           uint8_t *payload_out, uint32_t payload_cap) {
    if (!hdr_out) return -EINVAL;
    uint8_t raw[DIJUN_IPC_HDR_BYTES];
    int rc = recv_all_ctrl(fd, raw, sizeof(raw));
    if (rc != 0) return rc;
    if (dijun_ipc_decode_hdr(raw, hdr_out) != 0) return -EBADMSG;
    if (hdr_out->payload_len > payload_cap) return -EMSGSIZE;
    if (hdr_out->payload_len > 0U) {
        if (!payload_out) return -EINVAL;
        rc = recv_all_ctrl(fd, payload_out, hdr_out->payload_len);
        if (rc != 0) return rc;
    }
    return 0;
}

static void send_err_json_ctrl(int cfd, uint16_t opcode, int32_t code, const char *msg) {
    char esc[512];
    json_esc_ctrl(msg ? msg : "error", esc, sizeof(esc));
    char j[640];
    int n = snprintf(j, sizeof(j), "{\"ok\":false,\"code\":%d,\"error\":\"%s\"}",
                     (int)code, esc);
    if (n > 0) {
        (void)send_frame_ctrl(cfd, opcode, code, j, (uint32_t)n);
    }
}

/* ==================== Peer Authentication (SO_PEERCRED + /proc + SO_PEERSEC) ==================== */

static int fetch_peer_cred_ctrl(int cfd, const dijun_ctrl_peer_policy_t *pol,
                                dijun_ctrl_peer_cred_t *out) {
    if (pol && pol->peer_cred_fn) {
        return pol->peer_cred_fn(cfd, out, pol->peer_cred_ctx);
    }
    struct ucred uc;
    memset(&uc, 0, sizeof(uc));
    socklen_t slen = (socklen_t)sizeof(uc);
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &uc, &slen) != 0 ||
        slen != (socklen_t)sizeof(uc)) {
        return errno ? -errno : -EACCES;
    }
    out->pid = uc.pid;
    out->uid = uc.uid;
    out->gid = uc.gid;
    return 0;
}

static int fetch_peer_sec_ctrl(int cfd, const dijun_ctrl_peer_policy_t *pol,
                               char *sec_out, size_t sec_cap) {
    if (!sec_out || sec_cap < 8U) return -EINVAL;
    sec_out[0] = '\0';
    if (pol && pol->peer_sec_fn) {
        return pol->peer_sec_fn(cfd, sec_out, sec_cap, pol->peer_sec_ctx);
    }
    socklen_t slen = (socklen_t)(sec_cap - 1U);
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERSEC, sec_out, &slen) != 0) {
        return errno ? -errno : -EACCES;
    }
    if (slen == 0U || slen >= (socklen_t)sec_cap) return -EACCES;
    sec_out[slen] = '\0';
    /* Trim trailing NULs returned by Linux LSM SO_PEERSEC */
    size_t real_len = (size_t)slen;
    while (real_len > 0U && sec_out[real_len - 1U] == '\0') real_len--;
    if (real_len == 0U) return -EACCES;
    /* Reject embedded NUL or non-printable chars */
    for (size_t i = 0U; i < real_len; ++i) {
        unsigned char c = (unsigned char)sec_out[i];
        if (c < 0x21U || c > 0x7EU) return -EACCES;
    }
    sec_out[real_len] = '\0';
    return 0;
}

static int peersec_matches_exact_or_mls(const char *sec, const char *base_ctx) {
    size_t blen = strlen(base_ctx);
    size_t slen = strlen(sec);
    if (slen < blen || memcmp(sec, base_ctx, blen) != 0) return 0;
    if (slen == blen) return 1;
    /* Allow valid SELinux MLS category suffix ":c0[,c1...]" only */
    if (sec[blen] != ':' || blen + 2U >= slen) return 0;
    const char *p = sec + blen + 1U;
    while (*p) {
        if (*p != 'c') return 0;
        p++;
        if (!(*p >= '0' && *p <= '9')) return 0;
        while (*p >= '0' && *p <= '9') p++;
        if (*p == ',' || *p == '.') {
            p++;
            if (*p == '\0') return 0;
        } else if (*p != '\0') {
            return 0;
        }
    }
    return 1;
}

static int peersec_is_authorized(const char *sec, int is_root_peer) {
    if (!sec || !sec[0]) return 0;
    if (peersec_matches_exact_or_mls(sec, "u:r:system_basic_hap:s0") ||
        peersec_matches_exact_or_mls(sec, "u:r:dijun_control_hap:s0")) {
        return 1;
    }
    if (is_root_peer) {
        if (peersec_matches_exact_or_mls(sec, "u:r:init:s0") ||
            peersec_matches_exact_or_mls(sec, "u:r:su:s0") ||
            peersec_matches_exact_or_mls(sec, "u:r:dijun_ctrl_agent:s0")) {
            return 1;
        }
    }
    return 0;
}

static ssize_t read_proc_file_ctrl(int pdfd, const char *name, char *buf, size_t cap) {
    if (cap < 2U) return -EINVAL;
    int fd = openat(pdfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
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

static int parse_proc_stat_starttime_ctrl(const char *stat_buf, uint64_t *start_out) {
    const char *rp = strrchr(stat_buf, ')');
    if (!rp || rp[1] != ' ') return -1;
    const char *p = rp + 2;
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

static int verify_proc_status_ids(const char *status_buf, uid_t expected_uid, gid_t expected_gid) {
    int uid_verified = 0;
    int gid_verified = 0;
    const char *p = status_buf;
    while (*p) {
        if (strncmp(p, "Uid:", 4U) == 0) {
            unsigned long ruid = 0, euid = 0, suid = 0, fsuid = 0;
            int cnt = sscanf(p + 4, "%lu %lu %lu %lu", &ruid, &euid, &suid, &fsuid);
            if (cnt == 4 &&
                ruid == (unsigned long)expected_uid &&
                euid == (unsigned long)expected_uid &&
                suid == (unsigned long)expected_uid &&
                fsuid == (unsigned long)expected_uid) {
                uid_verified = 1;
            } else {
                return -EACCES;
            }
        } else if (strncmp(p, "Gid:", 4U) == 0) {
            unsigned long rgid = 0, egid = 0, sgid = 0, fsgid = 0;
            int cnt = sscanf(p + 4, "%lu %lu %lu %lu", &rgid, &egid, &sgid, &fsgid);
            if (cnt >= 2 &&
                rgid == (unsigned long)expected_gid &&
                egid == (unsigned long)expected_gid) {
                gid_verified = 1;
            } else {
                return -EACCES;
            }
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return (uid_verified && gid_verified) ? 0 : -EACCES;
}

static int is_ohos_app_uid_ctrl(uid_t uid) {
    uint32_t u = (uint32_t)uid;
    uint32_t user_id = u / OHOS_USER_UID_SPAN;
    uint32_t app_part = u % OHOS_USER_UID_SPAN;
    if (user_id == 0U) {
        return (u >= 20000U && u <= OHOS_APP_UID_MAX);
    }
    if (user_id < 100U) return 0;
    return (app_part >= OHOS_APP_UID_MIN && app_part <= OHOS_APP_UID_MAX);
}

static int cmdline_matches_bundle_ctrl(const char *a0, size_t a0_len, const char *bundle) {
    size_t want_len = strlen(bundle);
    if (want_len == 0U || a0_len < want_len) return 0;
    if (memcmp(a0, bundle, want_len) != 0) return 0;
    if (a0_len == want_len) return 1;
    if (a0[want_len] != ':' || a0_len == want_len + 1U) return 0;
    for (size_t i = want_len + 1U; i < a0_len; ++i) {
        unsigned char c = (unsigned char)a0[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':';
        if (!ok) return 0;
    }
    return 1;
}

int dijun_ctrl_verify_peer(int client_fd, const dijun_ctrl_peer_policy_t *pol,
                           dijun_ctrl_peer_cred_t *out_cred,
                           char *reason_out, size_t reason_cap) {
    if (reason_out && reason_cap > 0U) reason_out[0] = '\0';
    if (client_fd < 0 || !pol) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "invalid_arg");
        return -EINVAL;
    }

    dijun_ctrl_peer_cred_t c1 = {0, (uid_t)-1, (gid_t)-1};
    if (fetch_peer_cred_ctrl(client_fd, pol, &c1) != 0) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "so_peercred_failed");
        return -EACCES;
    }
    if (c1.pid <= 0) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "invalid_peer_pid");
        return -EACCES;
    }

    int uid_ok = 0;
    int is_root_peer = 0;
    int need_cmdline = 1;
    int need_peersec = pol->require_peersec ? 1 : 0;

    if (pol->allow_root_uid && c1.uid == 0U) {
        uid_ok = 1;
        is_root_peer = 1;
        need_cmdline = pol->require_cmdline_for_root ? 1 : 0;
        need_peersec = pol->require_peersec_for_root ? 1 : 0;
    } else if (pol->has_explicit_uid && c1.uid == pol->explicit_uid) {
        uid_ok = 1;
        need_cmdline = pol->require_cmdline_for_explicit ? 1 : 0;
    } else if (pol->allow_ohos_app_uid_range && is_ohos_app_uid_ctrl(c1.uid)) {
        uid_ok = 1;
        need_cmdline = 1;
    }

    if (!uid_ok) {
        if (reason_out && reason_cap) {
            snprintf(reason_out, reason_cap, "uid_not_allowed(uid=%u)", (unsigned)c1.uid);
        }
        return -EACCES;
    }

    /* Layer 2: SO_PEERSEC SELinux context check (defense in depth against cmdline spoofing) */
    if (need_peersec) {
        char peersec[256];
        int src = fetch_peer_sec_ctrl(client_fd, pol, peersec, sizeof(peersec));
        if (src != 0) {
            if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "so_peersec_unavailable");
            return -EACCES;
        }
        if (!peersec_is_authorized(peersec, is_root_peer)) {
            if (reason_out && reason_cap) {
                snprintf(reason_out, reason_cap, "so_peersec_denied(%s)", peersec);
            }
            return -EACCES;
        }
    }

    /* Layer 3: Pinned /proc/<pid> dirfd anti-PID-reuse & cmdline verification */
    const char *proot = pol->proc_root[0] ? pol->proc_root : "/proc";
    int prfd = open(proot, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (prfd < 0) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_root_unreadable");
        return -EACCES;
    }
    char pid_str[32];
    snprintf(pid_str, sizeof(pid_str), "%ld", (long)c1.pid);
    int pdfd = openat(prfd, pid_str, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(prfd);
    if (pdfd < 0) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_pid_missing_or_symlink");
        return -EACCES;
    }

    char stat1[1024], stat2[1024], status[2048], cmdline[256];
    uint64_t st_time1 = 0ULL, st_time2 = 0ULL;

    if (read_proc_file_ctrl(pdfd, "stat", stat1, sizeof(stat1)) <= 0 ||
        parse_proc_stat_starttime_ctrl(stat1, &st_time1) != 0) {
        close(pdfd);
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_stat_invalid");
        return -EACCES;
    }

    if (read_proc_file_ctrl(pdfd, "status", status, sizeof(status)) <= 0 ||
        verify_proc_status_ids(status, c1.uid, c1.gid) != 0) {
        close(pdfd);
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_uid_gid_mismatch_pid_reuse");
        return -EACCES;
    }

    if (need_cmdline) {
        ssize_t cl = read_proc_file_ctrl(pdfd, "cmdline", cmdline, sizeof(cmdline));
        if (cl <= 0 || cl >= (ssize_t)(sizeof(cmdline) - 1U)) {
            close(pdfd);
            if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_cmdline_empty_or_oversize");
            return -EACCES;
        }
        /* Require exact argv[0] match; reject spoofed extra non-empty trailing args or NUL padding */
        size_t a0_len = 0U;
        while (a0_len < (size_t)cl && cmdline[a0_len] != '\0' &&
               cmdline[a0_len] != '\n' && cmdline[a0_len] != '\r') {
            a0_len++;
        }
        if (!cmdline_matches_bundle_ctrl(cmdline, a0_len, pol->allowed_cmdline)) {
            close(pdfd);
            if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "cmdline_mismatch");
            return -EACCES;
        }
        /* Reject non-empty argv[1] injection tricks (OHOS appspawn sets argv[0]=bundle only) */
        for (size_t k = a0_len; k < (size_t)cl; ++k) {
            if (cmdline[k] != '\0' && cmdline[k] != '\n' && cmdline[k] != '\r') {
                close(pdfd);
                if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "cmdline_extra_argv_rejected");
                return -EACCES;
            }
        }
    }

    if (read_proc_file_ctrl(pdfd, "stat", stat2, sizeof(stat2)) <= 0 ||
        parse_proc_stat_starttime_ctrl(stat2, &st_time2) != 0 ||
        st_time2 != st_time1) {
        close(pdfd);
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "pid_starttime_changed");
        return -EACCES;
    }
    close(pdfd);

    dijun_ctrl_peer_cred_t c2 = {0, (uid_t)-1, (gid_t)-1};
    if (fetch_peer_cred_ctrl(client_fd, pol, &c2) != 0 ||
        c2.pid != c1.pid || c2.uid != c1.uid || c2.gid != c1.gid) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "peercred_changed");
        return -EACCES;
    }

    if (out_cred) *out_cred = c1;
    return 0;
}

/* ==================== Hardware-Safe Config Validation & Atomic Write ==================== */

static int is_allowed_conf_name(const char *filename) {
    if (!filename || !filename[0]) return 0;
    if (strchr(filename, '/') != NULL || strstr(filename, "..") != NULL) return 0;
    for (size_t i = 0U; i < sizeof(kAllowedConfFiles) / sizeof(kAllowedConfFiles[0]); ++i) {
        if (strcmp(filename, kAllowedConfFiles[i]) == 0) return 1;
    }
    return 0;
}

static int parse_kv_long(const char *text, const char *key, long *out_val) {
    size_t klen = strlen(key);
    const char *p = text;
    while (*p) {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *vp = p + klen + 1U;
            if (!(*vp == '-' ? isdigit((unsigned char)vp[1]) : isdigit((unsigned char)*vp))) {
                return -EINVAL;
            }
            char *endp = NULL;
            errno = 0;
            long v = strtol(vp, &endp, 10);
            if (errno == 0 && endp != vp && (*endp == '\n' || *endp == '\0')) {
                *out_val = v;
                return 0;
            }
            return -EINVAL;
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return -ENOENT;
}

static int parse_kv_line_str(const char *text, const char *key, char *out, size_t cap) {
    if (!text || !key || !out || cap == 0U) return -EINVAL;
    out[0] = '\0';
    size_t klen = strlen(key);
    const char *p = text;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen >= klen + 1U && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            size_t vlen = llen - (klen + 1U);
            if (vlen >= cap) return -ENAMETOOLONG;
            memcpy(out, p + klen + 1U, vlen);
            out[vlen] = '\0';
            return 0;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return -ENOENT;
}

int dijun_ctrl_validate_conf(const char *filename, const char *body,
                             char *err_out, size_t err_cap) {
    if (!is_allowed_conf_name(filename)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "配置文件不在白名单内");
        return -EACCES;
    }
    if (!body) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "配置内容为空");
        return -EINVAL;
    }
    size_t blen = strlen(body);
    if (blen == 0U || blen > 4096U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "配置内容长度越界");
        return -EINVAL;
    }
    for (size_t i = 0U; i < blen; ++i) {
        unsigned char c = (unsigned char)body[i];
        if ((c < 0x20U && c != '\n') || c == 0x7FU ||
            c == ';' || c == '|' || c == '&' || c == '`' || c == '$' ||
            c == '<' || c == '>' || c == '\\' || c == '\'' || c == '"') {
            if (err_out && err_cap) snprintf(err_out, err_cap, "配置内容包含非法控制或命令字符");
            return -EINVAL;
        }
    }

    if (strcmp(filename, "perf_mode.conf") == 0) {
        if (strcmp(body, "powersave\n") != 0 && strcmp(body, "balance\n") != 0 &&
            strcmp(body, "performance\n") != 0 && strcmp(body, "monster\n") != 0 &&
            strcmp(body, "powersave") != 0 && strcmp(body, "balance") != 0 &&
            strcmp(body, "performance") != 0 && strcmp(body, "monster") != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "无效性能挡位令牌");
            return -EINVAL;
        }
        return 0;
    }

    /* Validate strict key=value line structure (or # comment lines) & reject duplicate keys */
    const char *seen_keys[64];
    size_t seen_lens[64];
    size_t seen_cnt = 0U;
    const char *p = body;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0U && p[0] != '#') {
            const char *eq = (const char *)memchr(p, '=', llen);
            if (!eq || eq == p || (size_t)(eq - p) >= llen - 1U) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "配置行必须为 key=value 格式");
                return -EINVAL;
            }
            size_t klen = (size_t)(eq - p);
            for (const char *k = p; k < eq; ++k) {
                unsigned char kc = (unsigned char)*k;
                if (!(isalnum(kc) || kc == '_' || kc == '.')) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "配置键名包含非法字符");
                    return -EINVAL;
                }
            }
            for (size_t s = 0U; s < seen_cnt; ++s) {
                if (seen_lens[s] == klen && memcmp(seen_keys[s], p, klen) == 0) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "配置包含重复键名");
                    return -EINVAL;
                }
            }
            if (seen_cnt >= 64U) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "配置键数量超出上限");
                return -EINVAL;
            }
            seen_keys[seen_cnt] = p;
            seen_lens[seen_cnt] = klen;
            seen_cnt++;
        }
        if (!nl) break;
        p = nl + 1;
    }

    /* Hardware safety clamps enforced server-side */
    long v = 0;
    if (strcmp(filename, "haptics_cs40l26.conf") == 0) {
        const char *pct_keys[] = { "tap_pct", "kbd_pct", "ring_pct", "dial_pct", "vbst_ceiling_pct" };
        for (size_t i = 0U; i < 5U; ++i) {
            int pr = parse_kv_long(body, pct_keys[i], &v);
            if (pr == -EINVAL || (pr == 0 && (v < 0 || v > 64))) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "CS40L26A 振幅超过 64%% 硬件安全红线");
                return -ERANGE;
            }
        }
        int cr = parse_kv_long(body, "clab_braking_dms", &v);
        if (cr == -EINVAL || (cr == 0 && (v < 45 || v > 120))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "CS40L26A CLAB 刹车时长超出 [45,120] dms 范围");
            return -ERANGE;
        }
        int fr = parse_kv_long(body, "f0_trim_hz", &v);
        if (fr == -EINVAL || (fr == 0 && (v < -8 || v > 8))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "CS40L26A F0 微调超出 [-8,+8] Hz 范围");
            return -ERANGE;
        }
    } else if (strcmp(filename, "torch_level.conf") == 0) {
        int gr = parse_kv_long(body, "torch_gear", &v);
        if (gr == -EINVAL || (gr == 0 && (v < 0 || v > 5))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "手电筒挡位超出 [0,5] 范围");
            return -ERANGE;
        }
        int mr = parse_kv_long(body, "torch_ma", &v);
        if (mr == -EINVAL || (mr == 0 && (v < 0 || v > 500))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "手电筒电流超出 500mA 硬件安全上限");
            return -ERANGE;
        }
        int mxr = parse_kv_long(body, "max_ma", &v);
        if (mxr == -EINVAL || (mxr == 0 && (v < 0 || v > 500))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "手电筒最大电流超出 500mA 硬件安全上限");
            return -ERANGE;
        }
    } else if (strcmp(filename, "charging_policy.conf") == 0) {
        int lr = parse_kv_long(body, "charge_limit_pct", &v);
        if (lr == -EINVAL || (lr == 0 && (v < 50 || v > 100))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "充电上限超出 [50,100]%% 范围");
            return -ERANGE;
        }
        int pr = parse_kv_long(body, "power_cap_w", &v);
        if (pr == -EINVAL || (pr == 0 && v != 30 && v != 45 && v != 67 && v != 90)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "充电功率挡位必须为 30/45/67/90W");
            return -ERANGE;
        }
        long r10 = 0, b80 = 0;
        int rr = parse_kv_long(body, "reverse_10w_enabled", &r10);
        if (rr == -EINVAL || (rr == 0 && (r10 < 0 || r10 > 1))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "反充开关必须为 0 或 1");
            return -ERANGE;
        }
        int br = parse_kv_long(body, "bypass_80_enabled", &b80);
        if (br == -EINVAL || (br == 0 && (b80 < 0 || b80 > 1))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "旁路停充开关必须为 0 或 1");
            return -ERANGE;
        }
        if (rr == 0 && br == 0 && r10 != 0 && b80 != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "10W 反充与旁路停充互斥");
            return -EINVAL;
        }
    } else if (strcmp(filename, "charge_policy.cfg") == 0) {
        int cr = parse_kv_long(body, "cap_pct", &v);
        if (cr == -EINVAL || (cr == 0 && (v < 50 || v > 100))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "充电上限超出 [50,100]%% 范围");
            return -ERANGE;
        }
        int pr = parse_kv_long(body, "power_tier", &v);
        if (pr == -EINVAL || (pr == 0 && v != 30 && v != 45 && v != 67 && v != 90)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "充电功率挡位必须为 30/45/67/90W");
            return -ERANGE;
        }
        long ab = 0, rc = 0;
        int abr = parse_kv_long(body, "auto_bypass", &ab);
        if (abr == -EINVAL || (abr == 0 && (ab < 0 || ab > 1))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "auto_bypass 必须为 0 或 1");
            return -ERANGE;
        }
        int rcr = parse_kv_long(body, "revchg", &rc);
        if (rcr == -EINVAL || (rcr == 0 && (rc < 0 || rc > 1))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "revchg 必须为 0 或 1");
            return -ERANGE;
        }
        if (abr == 0 && rcr == 0 && ab != 0 && rc != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "10W 反充与旁路停充互斥");
            return -EINVAL;
        }
    } else if (strcmp(filename, "fp_mode.conf") == 0) {
        int br = parse_kv_long(body, "blind_unlock", &v);
        if (br == -EINVAL || (br == 0 && (v < 0 || v > 1))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "盲解开关必须为 0 或 1");
            return -ERANGE;
        }
        int cr = parse_kv_long(body, "low_bat_cutoff_pct", &v);
        if (cr == -EINVAL || (cr == 0 && (v < 1 || v > 80))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "低电阈值超出 [1,80]%% 范围");
            return -ERANGE;
        }
    }
    return 0;
}

static int atomic_write_conf_nosymlink(const char *vendor_dir, const char *filename,
                                       const char *body, size_t body_len) {
    int dfd = open(vendor_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return -errno;

    struct stat existing;
    if (fstatat(dfd, filename, &existing, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(existing.st_mode)) {
            close(dfd);
            return -ELOOP;
        }
    }

    char tmp_name[128];
    static uint32_t g_tmp_seq = 0U;
    uint32_t seq = __atomic_fetch_add(&g_tmp_seq, 1U, __ATOMIC_RELAXED);
    snprintf(tmp_name, sizeof(tmp_name), ".%s.tmp.%ld.%u", filename, (long)getpid(), seq);

    int tfd = openat(dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (tfd < 0) {
        int e = -errno;
        close(dfd);
        return e;
    }

    size_t off = 0U;
    while (off < body_len) {
        ssize_t w = write(tfd, body + off, body_len - off);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else {
            int e = (w < 0) ? -errno : -EIO;
            close(tfd);
            (void)unlinkat(dfd, tmp_name, 0);
            close(dfd);
            return e;
        }
    }
    if (fsync(tfd) != 0) {
        int e = -errno;
        close(tfd);
        (void)unlinkat(dfd, tmp_name, 0);
        close(dfd);
        return e;
    }
    close(tfd);

    if (renameat(dfd, tmp_name, dfd, filename) != 0) {
        int e = -errno;
        (void)unlinkat(dfd, tmp_name, 0);
        close(dfd);
        return e;
    }
    (void)fsync(dfd);
    close(dfd);
    return 0;
}

static void read_conf_with_default(const dijun_ctrl_cfg_t *cfg, const char *filename,
                                   char *out, size_t cap) {
    out[0] = '\0';
    char p[384];
    snprintf(p, sizeof(p), "%s/%s", cfg->vendor_dir, filename);
    int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 && cfg->default_conf_dir[0]) {
        snprintf(p, sizeof(p), "%s/%s.default", cfg->default_conf_dir, filename);
        fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            snprintf(p, sizeof(p), "%s/%s", cfg->default_conf_dir, filename);
            fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        }
    }
    if (fd < 0) return;
    ssize_t n = read(fd, out, cap - 1U);
    close(fd);
    if (n > 0) out[n] = '\0';
}

static int path_is_under_root(const char *path, const char *root) {
    if (!path || !root || root[0] != '/') return 0;
    size_t rlen = strlen(root);
    while (rlen > 1U && root[rlen - 1U] == '/') rlen--;
    if (strncmp(path, root, rlen) != 0) return 0;
    return (path[rlen] == '/' || path[rlen] == '\0') ? 1 : 0;
}

static int has_pkg_ext_ci(const char *s) {
    static const char *const kExts[] = { ".hap", ".hsp", ".app", ".apk" };
    size_t sl = strlen(s);
    for (size_t e = 0U; e < 4U; ++e) {
        size_t el = strlen(kExts[e]);
        if (sl < el) continue;
        int match = 1;
        for (size_t i = 0U; i < el; ++i) {
            if (tolower((unsigned char)s[sl - el + i]) != (unsigned char)kExts[e][i]) {
                match = 0;
                break;
            }
        }
        if (match) return 1;
    }
    return 0;
}

int dijun_ctrl_resolve_pkg_path(const dijun_ctrl_cfg_t *cfg, const char *req_path,
                                char *resolved_out, size_t resolved_cap,
                                char *err_out, size_t err_cap) {
    if (!cfg || !req_path || !req_path[0] || !resolved_out || resolved_cap < 32U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包路径参数无效");
        return -EINVAL;
    }
    if (req_path[0] != '/' || strstr(req_path, "..") != NULL) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包路径必须为绝对路径且禁止目录穿越");
        return -EACCES;
    }
    size_t plen = strlen(req_path);
    if (plen >= 1024U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包路径超长");
        return -ENAMETOOLONG;
    }
    for (size_t i = 0U; i < plen; ++i) {
        unsigned char c = (unsigned char)req_path[i];
        if (c < 0x20U || c == 0x7FU || c == '\\' || c == ';' || c == '|' ||
            c == '&' || c == '`' || c == '$' || c == '<' || c == '>' ||
            c == '\'' || c == '"') {
            if (err_out && err_cap) snprintf(err_out, err_cap, "安装包路径包含非法字符");
            return -EINVAL;
        }
    }
    if (!has_pkg_ext_ci(req_path)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "仅允许 .hap/.hsp/.app/.apk 扩展名");
        return -EINVAL;
    }

    /* Reject symlink at final file component */
    struct stat lst;
    if (lstat(req_path, &lst) != 0) {
        int e = -errno;
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包文件不存在或不可访问");
        return e;
    }
    if (S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "拒绝符号链接或非常规文件安装包");
        return -ELOOP;
    }

    char rp[PATH_MAX];
    if (!realpath(req_path, rp)) {
        int e = -errno;
        if (err_out && err_cap) snprintf(err_out, err_cap, "解析安装包真实路径失败");
        return e;
    }

    int root_ok = 0;
    for (size_t i = 0U; i < sizeof(kAllowedPkgRoots) / sizeof(kAllowedPkgRoots[0]); ++i) {
        if (path_is_under_root(rp, kAllowedPkgRoots[i])) {
            root_ok = 1;
            break;
        }
    }
    if (!root_ok && cfg->pkg_allowed_root[0]) {
        char real_allow[PATH_MAX];
        if (realpath(cfg->pkg_allowed_root, real_allow) &&
            path_is_under_root(rp, real_allow)) {
            root_ok = 1;
        }
    }
    if (!root_ok) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包路径越界至受保护目录，已拦截");
        return -EACCES;
    }

    int fd = open(rp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int e = -errno;
        if (err_out && err_cap) snprintf(err_out, err_cap, "打开安装包失败");
        return e;
    }
    struct stat fst;
    int fok = (fstat(fd, &fst) == 0 && S_ISREG(fst.st_mode) && fst.st_size >= 22);
    close(fd);
    if (!fok) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包不是有效的常规归档文件");
        return -EINVAL;
    }

    if (strlen(rp) >= resolved_cap) return -ENAMETOOLONG;
    snprintf(resolved_out, resolved_cap, "%s", rp);
    return 0;
}

int dijun_ctrl_validate_ota_path(const dijun_ctrl_cfg_t *cfg, const char *ota_p,
                                 int enforce_djbc_max40,
                                 char *err_out, size_t err_cap) {
    if (!cfg || !ota_p || !ota_p[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "OTA 包路径为空");
        return -EACCES;
    }
    size_t olen = strlen(ota_p);
    int ext_ok = (olen > 5U &&
                  (strcmp(ota_p + olen - 5U, ".dsot") == 0 ||
                   strcmp(ota_p + olen - 5U, ".sota") == 0));
    if ((enforce_djbc_max40 && olen >= 40U) || olen >= 512U || ota_p[0] != '/' ||
        strstr(ota_p, "..") != NULL || !ext_ok ||
        !path_is_under_root(ota_p, cfg->ota_allowed_root)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "OTA 包路径未通过白名单或后缀校验");
        return -EACCES;
    }
    struct stat ost;
    if (lstat(ota_p, &ost) != 0 || S_ISLNK(ost.st_mode) || !S_ISREG(ost.st_mode)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "OTA 包不存在或为非法符号链接");
        return (lstat(ota_p, &ost) == 0 && S_ISLNK(ost.st_mode)) ? -ELOOP : -ENOENT;
    }
    char real_ota[PATH_MAX], real_root[PATH_MAX];
    if (!realpath(ota_p, real_ota) ||
        !realpath(cfg->ota_allowed_root, real_root) ||
        !path_is_under_root(real_ota, real_root)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "OTA 包路径经符号链接越界至受保护目录");
        return -ELOOP;
    }
    return 0;
}

static void append_tail_bounded(char *buf, size_t cap, size_t *got,
                                const char *chunk, size_t n) {
    if (!buf || cap < 2U || !got || !chunk || n == 0U) return;
    size_t max_len = cap - 1U;
    if (n >= max_len) {
        memcpy(buf, chunk + (n - max_len), max_len);
        *got = max_len;
        buf[max_len] = '\0';
        return;
    }
    if (*got + n > max_len) {
        size_t keep = max_len - n;
        memmove(buf, buf + (*got - keep), keep);
        *got = keep;
    }
    memcpy(buf + *got, chunk, n);
    *got += n;
    buf[*got] = '\0';
}

static void sanitize_installer_msg(char *outbuf) {
    for (size_t i = 0U; outbuf[i]; ++i) {
        if (outbuf[i] == '\n' || outbuf[i] == '\r') outbuf[i] = ' ';
    }
}

static int run_pkg_installer_bounded(const dijun_ctrl_cfg_t *cfg, const char *resolved_path,
                                     char *msg_out, size_t msg_cap) {
    if (cfg->install_hook) {
        return cfg->install_hook(resolved_path, msg_out, msg_cap, cfg->install_hook_ctx);
    }

    int pfd[2] = {-1, -1};
    if (pipe2(pfd, O_CLOEXEC | O_NONBLOCK) != 0) {
        snprintf(msg_out, msg_cap, "创建安装管道失败");
        return -errno;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int e = -errno;
        close(pfd[0]);
        close(pfd[1]);
        snprintf(msg_out, msg_cap, "拉起安装器进程失败");
        return e;
    }
    if (pid == 0) {
        /* Isolate child into its own process group so timeout SIGKILL cleans descendants too */
        (void)setpgid(0, 0);
        close(pfd[0]);
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            (void)dup2(dn, STDIN_FILENO);
            if (dn > STDERR_FILENO) close(dn);
        }
        (void)dup2(pfd[1], STDOUT_FILENO);
        (void)dup2(pfd[1], STDERR_FILENO);
        if (pfd[1] > STDERR_FILENO) close(pfd[1]);
        char *const argv[] = {
            (char *)cfg->pkg_installer_bin,
            (char *)"--in",
            (char *)resolved_path,
            NULL
        };
        execv(cfg->pkg_installer_bin, argv);
        _exit(127);
    }

    (void)setpgid(pid, pid);
    close(pfd[1]);
    char outbuf[220];
    memset(outbuf, 0, sizeof(outbuf));
    size_t keep_cap = (msg_cap >= 2U && msg_cap < sizeof(outbuf)) ? msg_cap : sizeof(outbuf);
    size_t got = 0U;
    uint64_t deadline = mono_ms_now() + (cfg->install_timeout_ms ? cfg->install_timeout_ms : 115000U);
    int pipe_open = 1;
    int child_reaped = 0;
    int timed_out = 0;
    int st = 0;

    for (;;) {
        pid_t wr = waitpid(pid, &st, WNOHANG);
        if (wr == pid) {
            child_reaped = 1;
            if (pipe_open) {
                char chunk[256];
                for (;;) {
                    ssize_t r = read(pfd[0], chunk, sizeof(chunk));
                    if (r > 0) append_tail_bounded(outbuf, keep_cap, &got, chunk, (size_t)r);
                    else break;
                }
                close(pfd[0]);
                pipe_open = 0;
            }
            break;
        }

        uint64_t now = mono_ms_now();
        if (now >= deadline) {
            timed_out = 1;
            break;
        }
        uint64_t rem_u64 = deadline - now;

        if (pipe_open) {
            int rem = (int)((rem_u64 > 50ULL) ? 50ULL : rem_u64);
            struct pollfd pf = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
            int pr = poll(&pf, 1U, rem);
            if (pr > 0 && (pf.revents & (POLLIN | POLLHUP | POLLERR))) {
                char chunk[256];
                for (int burst = 0; burst < 64; ++burst) {
                    ssize_t r = read(pfd[0], chunk, sizeof(chunk));
                    if (r > 0) {
                        append_tail_bounded(outbuf, keep_cap, &got, chunk, (size_t)r);
                    } else if (r == 0) {
                        /* Child closed stdout/stderr early; DO NOT break out to unbounded waitpid! */
                        close(pfd[0]);
                        pipe_open = 0;
                        break;
                    } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    } else if (errno == EINTR) {
                        continue;
                    } else {
                        close(pfd[0]);
                        pipe_open = 0;
                        break;
                    }
                }
            }
        } else {
            int step = (int)((rem_u64 > 20ULL) ? 20ULL : rem_u64);
            (void)poll(NULL, 0U, step);
        }
    }

    if (pipe_open) {
        close(pfd[0]);
    }
    if (!child_reaped) {
        if (timed_out) {
            (void)kill(-pid, SIGKILL);
            (void)kill(pid, SIGKILL);
        }
        while (waitpid(pid, &st, 0) < 0) {
            if (errno != EINTR) break;
        }
    }
    sanitize_installer_msg(outbuf);
    if (timed_out) {
        snprintf(msg_out, msg_cap, "直装器执行超时已终止 (ETIMEDOUT)");
        return -ETIMEDOUT;
    }
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        snprintf(msg_out, msg_cap, "%s", outbuf[0] ? outbuf : "安装包校验与直装完成");
        return 0;
    }
    snprintf(msg_out, msg_cap, "%s", outbuf[0] ? outbuf : "直装器执行失败");
    return -EIO;
}

/* ==================== Socket Setup (ZERO chmod/fchmod) ==================== */

int dijun_ctrl_bind_unix_socket(const char *sock_path, mode_t mode) {
    if (!sock_path || !sock_path[0]) return -EINVAL;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path)) return -ENAMETOOLONG;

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

    mode_t want_mask = (mode_t)((~(mode & 0777U)) & 0777U);
    mode_t prev_mask = umask(want_mask);
    int brc = bind(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    int berr = errno;
    (void)umask(prev_mask);
    if (brc != 0) {
        close(fd);
        return -berr;
    }
    if (listen(fd, 32) != 0) {
        int e = errno;
        close(fd);
        (void)unlink(sock_path);
        return -e;
    }
    return fd;
}

int dijun_ctrl_adopt_env_socket(const char *env_name) {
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

/* ==================== Server Core (Zero 4Hz Polling) ==================== */

typedef struct {
    dijun_ctrl_server_t *srv;
    int                  cfd;
    uint32_t             slot;
    pthread_t            tid;
    int                  in_use;
    int                  finished;
} ctrl_worker_slot_t;

struct dijun_ctrl_server {
    dijun_ctrl_cfg_t   cfg;
    int                listen_fd;
    int                owns_listen_fd;
    int                wake_efd;
    int                stop_req;
    pthread_mutex_t    state_mtx;
    pthread_mutex_t    write_mtx;
    ctrl_worker_slot_t workers[MAX_CTRL_WORKERS];
    uint32_t           active_workers;
    uint64_t           stat_accepted;
    uint64_t           stat_rejected_cred;
    uint64_t           stat_handled_ok;
    uint64_t           stat_poll_wakeups;
};

static void wake_ctrl_server(dijun_ctrl_server_t *srv) {
    uint64_t one = 1ULL;
    ssize_t r = write(srv->wake_efd, &one, sizeof(one));
    (void)r;
}

static void handle_ctrl_client(dijun_ctrl_server_t *srv, int cfd) {
    struct timeval tv;
    tv.tv_sec = (time_t)(srv->cfg.io_timeout_ms / 1000U);
    tv.tv_usec = (suseconds_t)((srv->cfg.io_timeout_ms % 1000U) * 1000U);
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    dijun_ctrl_peer_cred_t cred;
    char deny_reason[128] = "";
    if (dijun_ctrl_verify_peer(cfd, &srv->cfg.policy, &cred, deny_reason, sizeof(deny_reason)) != 0) {
        pthread_mutex_lock(&srv->state_mtx);
        srv->stat_rejected_cred++;
        pthread_mutex_unlock(&srv->state_mtx);
        char msg[224];
        snprintf(msg, sizeof(msg), "调用方权限校验拒绝: %s", deny_reason);
        send_err_json_ctrl(cfd, 0U, -EACCES, msg);
        return;
    }

    uint8_t *req_buf = (uint8_t *)malloc(DIJUN_IPC_MAX_REQ_PAYLOAD + 1U);
    if (!req_buf) {
        send_err_json_ctrl(cfd, 0U, -ENOMEM, "内存不足");
        return;
    }

    dijun_ipc_hdr_t hdr;
    int rc = recv_frame_ctrl(cfd, &hdr, req_buf, DIJUN_IPC_MAX_REQ_PAYLOAD);
    if (rc != 0) {
        free(req_buf);
        send_err_json_ctrl(cfd, 0U, rc, "协议帧无效或超时");
        return;
    }
    req_buf[hdr.payload_len] = '\0';

    /* Reject embedded NUL in text-framed control payloads */
    if (hdr.payload_len > 0U && memchr(req_buf, '\0', hdr.payload_len) != NULL) {
        free(req_buf);
        send_err_json_ctrl(cfd, hdr.opcode, -EINVAL, "控制负载包含非法空字节");
        return;
    }

    char resp[2048];
    int handled_ok = 0;

    switch (hdr.opcode) {
    case DIJUN_OP_PING: {
        int n = snprintf(
            resp, sizeof(resp),
            "{\"ok\":true,\"agent\":\"dijun_ctrl_agent\",\"version\":\"1.0.0\","
            "\"privileged\":true,\"ondemand\":true,\"sovereignRetired\":true,"
            "\"unisuDecoupled\":true,\"peerUid\":%u,\"peerPid\":%ld}",
            (unsigned)cred.uid, (long)cred.pid);
        if (n > 0) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)n);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_GET_STATE: {
        char fp_b[256], chg_b[320], pr_b[320], perf_b[128];
        pthread_mutex_lock(&srv->write_mtx);
        read_conf_with_default(&srv->cfg, "fp_mode.conf", fp_b, sizeof(fp_b));
        read_conf_with_default(&srv->cfg, "charging_policy.conf", chg_b, sizeof(chg_b));
        read_conf_with_default(&srv->cfg, "privacy_state.conf", pr_b, sizeof(pr_b));
        read_conf_with_default(&srv->cfg, "perf_refresh.conf", perf_b, sizeof(perf_b));
        pthread_mutex_unlock(&srv->write_mtx);

        long fp_blind = 1, fp_cut = 15, chg_lim = 100, b80 = 0, perf_m = 1;
        (void)parse_kv_long(fp_b, "blind_unlock", &fp_blind);
        (void)parse_kv_long(fp_b, "low_bat_cutoff_pct", &fp_cut);
        (void)parse_kv_long(chg_b, "charge_limit_pct", &chg_lim);
        (void)parse_kv_long(chg_b, "bypass_80_enabled", &b80);
        (void)parse_kv_long(perf_b, "perf_mode", &perf_m);

        uint32_t pmask = 0U;
        static const char *const kPKeys[6] = {
            "hiview_telemetry", "oaid_zero_lock", "security_guard_cloud",
            "install_cloud_scan", "browser_url_check", "ad_bidding_sink"
        };
        for (uint32_t i = 0U; i < 6U; ++i) {
            long pv = 1;
            (void)parse_kv_long(pr_b, kPKeys[i], &pv);
            if (pv != 0) pmask |= (1U << i);
        }

        int n = snprintf(
            resp, sizeof(resp),
            "{\"ok\":true,\"agent\":\"dijun_ctrl_agent\",\"sovereignRetired\":true,"
            "\"unisuDecoupled\":true,\"perfMode\":%ld,\"chargeLimit\":%ld,"
            "\"bypass80\":%s,\"fpBlind\":%s,\"fpLowBatCutoffPct\":%ld,\"purityMask\":%u}",
            perf_m, chg_lim, b80 ? "true" : "false",
            fp_blind ? "true" : "false", fp_cut, pmask);
        if (n > 0) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)n);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_WRITE_CONF: {
        const char *req_s = (const char *)req_buf;
        const char *nl = strchr(req_s, '\n');
        if (!nl || nl == req_s || (size_t)(nl - req_s) >= 64U) {
            send_err_json_ctrl(cfd, hdr.opcode, -EINVAL, "WRITE_CONF 负载格式错误");
            break;
        }
        char fname[64];
        size_t flen = (size_t)(nl - req_s);
        memcpy(fname, req_s, flen);
        fname[flen] = '\0';
        const char *body = nl + 1;

        char verr[160] = "";
        int vrc = dijun_ctrl_validate_conf(fname, body, verr, sizeof(verr));
        if (vrc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, vrc, verr[0] ? verr : "配置参数校验未通过");
            break;
        }

        pthread_mutex_lock(&srv->write_mtx);
        int wrc = atomic_write_conf_nosymlink(srv->cfg.vendor_dir, fname, body, strlen(body));
        pthread_mutex_unlock(&srv->write_mtx);
        if (wrc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, wrc, "原子写入配置文件失败");
            break;
        }
        int n = snprintf(resp, sizeof(resp), "{\"ok\":true,\"written\":\"%s\"}", fname);
        if (n > 0) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)n);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_ARM_REBOOT: {
        const char *req_s = (const char *)req_buf;
        long mode = -1, nonce = 0;
        if (parse_kv_long(req_s, "mode", &mode) != 0 ||
            (mode != DJBC_MODE_RECOVERY && mode != DJBC_MODE_FASTBOOTD && mode != DJBC_MODE_AUTO_OTA)) {
            send_err_json_ctrl(cfd, hdr.opcode, -EINVAL, "无效的重启目标模式");
            break;
        }
        (void)parse_kv_long(req_s, "nonce", &nonce);
        char ota_p[128] = "";
        int prc = parse_kv_line_str(req_s, "path", ota_p, sizeof(ota_p));
        if (prc == -ENAMETOOLONG) {
            send_err_json_ctrl(cfd, hdr.opcode, -ENAMETOOLONG, "OTA 包路径超长");
            break;
        }
        if (mode == DJBC_MODE_AUTO_OTA) {
            char oerr[160] = "";
            int orc = dijun_ctrl_validate_ota_path(&srv->cfg, ota_p, 1, oerr, sizeof(oerr));
            if (orc != 0) {
                send_err_json_ctrl(cfd, hdr.opcode, orc, oerr[0] ? oerr : "OTA 包路径校验失败");
                break;
            }
        }
        char derr[160] = "";
        pthread_mutex_lock(&srv->write_mtx);
        int drc = djbc_write_oneshot(srv->cfg.misc_path, (uint32_t)mode, ota_p,
                                     (uint32_t)nonce, derr, sizeof(derr));
        pthread_mutex_unlock(&srv->write_mtx);
        if (drc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, -EIO, derr[0] ? derr : "写入 DJBC 一次性启动块失败");
            break;
        }
        int n = snprintf(resp, sizeof(resp),
                         "{\"ok\":true,\"armed\":true,\"mode\":%ld,\"nonce\":%u}",
                         mode, (unsigned)nonce);
        if (n > 0) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)n);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_INSTALL_PKG: {
        char resolved[PATH_MAX];
        char rerr[160] = "";
        int rrc = dijun_ctrl_resolve_pkg_path(&srv->cfg, (const char *)req_buf,
                                              resolved, sizeof(resolved),
                                              rerr, sizeof(rerr));
        if (rrc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, rrc, rerr[0] ? rerr : "安装包路径安全校验失败");
            break;
        }
        char imsg[384] = "";
        int irc = run_pkg_installer_bounded(&srv->cfg, resolved, imsg, sizeof(imsg));
        if (irc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, irc, imsg[0] ? imsg : "直装执行失败");
            break;
        }
        char esc[768];
        json_esc_ctrl(imsg, esc, sizeof(esc));
        int n = snprintf(resp, sizeof(resp), "{\"ok\":true,\"code\":0,\"message\":\"%s\"}", esc);
        if (n > 0) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)n);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_ESTIMATE_SIZE:
    case DIJUN_OP_EXPORT_LOGS:
    case DIJUN_OP_START_RECORD:
    case DIJUN_OP_RECORD_STATUS:
    case DIJUN_OP_STOP_AND_PACK:
    case DIJUN_OP_CANCEL_RECORD:
        send_err_json_ctrl(cfd, hdr.opcode, -ENOTSUP,
                           "控制代理不承接日志导出操作，请路由至只读 dijun_log_agent");
        break;
    default:
        send_err_json_ctrl(cfd, hdr.opcode, -ENOSYS, "未知控制 IPC 操作码");
        break;
    }

    if (handled_ok) {
        pthread_mutex_lock(&srv->state_mtx);
        srv->stat_handled_ok++;
        pthread_mutex_unlock(&srv->state_mtx);
    }
    free(req_buf);
}

static void *ctrl_worker_main(void *arg) {
    ctrl_worker_slot_t *ws = (ctrl_worker_slot_t *)arg;
    dijun_ctrl_server_t *srv = ws->srv;
    int cfd = ws->cfd;
    handle_ctrl_client(srv, cfd);
    close(cfd);

    pthread_mutex_lock(&srv->state_mtx);
    ws->cfd = -1;
    ws->finished = 1;
    if (srv->active_workers > 0U) srv->active_workers--;
    pthread_mutex_unlock(&srv->state_mtx);

    wake_ctrl_server(srv);
    return NULL;
}

static void reap_ctrl_workers(dijun_ctrl_server_t *srv, int wait_all) {
    for (;;) {
        pthread_t to_join;
        int found = 0;
        pthread_mutex_lock(&srv->state_mtx);
        for (uint32_t i = 0U; i < MAX_CTRL_WORKERS; ++i) {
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

dijun_ctrl_server_t *dijun_ctrl_server_create(const dijun_ctrl_cfg_t *cfg,
                                              int listen_fd,
                                              int owns_listen_fd) {
    if (!cfg || listen_fd < 0) return NULL;
    dijun_ctrl_server_t *srv = (dijun_ctrl_server_t *)calloc(1U, sizeof(*srv));
    if (!srv) return NULL;
    srv->cfg = *cfg;
    if (srv->cfg.max_workers == 0U) srv->cfg.max_workers = 4U;
    if (srv->cfg.max_workers > MAX_CTRL_WORKERS) srv->cfg.max_workers = MAX_CTRL_WORKERS;
    if (srv->cfg.io_timeout_ms == 0U) srv->cfg.io_timeout_ms = 120000U;
    srv->listen_fd = listen_fd;
    srv->owns_listen_fd = owns_listen_fd;
    srv->wake_efd = eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
    if (srv->wake_efd < 0) {
        free(srv);
        return NULL;
    }
    pthread_mutex_init(&srv->state_mtx, NULL);
    pthread_mutex_init(&srv->write_mtx, NULL);
    for (uint32_t i = 0U; i < MAX_CTRL_WORKERS; ++i) {
        srv->workers[i].cfd = -1;
        srv->workers[i].slot = i;
        srv->workers[i].srv = srv;
    }
    return srv;
}

int dijun_ctrl_server_run(dijun_ctrl_server_t *srv) {
    if (!srv) return -EINVAL;
    int fl = fcntl(srv->listen_fd, F_GETFL, 0);
    if (fl >= 0 && !(fl & O_NONBLOCK)) {
        (void)fcntl(srv->listen_fd, F_SETFL, fl | O_NONBLOCK);
    }

    for (;;) {
        reap_ctrl_workers(srv, 0);

        int stopping = __atomic_load_n(&srv->stop_req, __ATOMIC_ACQUIRE);
        pthread_mutex_lock(&srv->state_mtx);
        uint32_t active = srv->active_workers;
        pthread_mutex_unlock(&srv->state_mtx);
        if (stopping) break;

        int timeout_ms = (active > 0U) ? -1 :
                         ((srv->cfg.idle_timeout_ms == 0U) ? -1 : (int)srv->cfg.idle_timeout_ms);

        /* Backpressure: only watch listen_fd when a worker slot is free; when all
         * max_workers are busy, let kernel listen(32) queue hold peers until wake_efd fires! */
        struct pollfd pfds[2];
        nfds_t nf = 0U;
        int l_idx = -1, w_idx = -1;
        if (active < srv->cfg.max_workers) {
            l_idx = (int)nf;
            pfds[nf].fd = srv->listen_fd;
            pfds[nf].events = POLLIN;
            pfds[nf].revents = 0;
            nf++;
        }
        w_idx = (int)nf;
        pfds[nf].fd = srv->wake_efd;
        pfds[nf].events = POLLIN;
        pfds[nf].revents = 0;
        nf++;

        int prc = poll(pfds, nf, timeout_ms);
        pthread_mutex_lock(&srv->state_mtx);
        srv->stat_poll_wakeups++;
        pthread_mutex_unlock(&srv->state_mtx);

        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) break;
        if (w_idx >= 0 && (pfds[w_idx].revents & POLLIN)) {
            uint64_t val = 0ULL;
            while (read(srv->wake_efd, &val, sizeof(val)) > 0) {}
        }
        if (l_idx >= 0 && (pfds[l_idx].revents & POLLIN)) {
            for (;;) {
                reap_ctrl_workers(srv, 0);
                pthread_mutex_lock(&srv->state_mtx);
                ctrl_worker_slot_t *chosen = NULL;
                if (srv->active_workers < srv->cfg.max_workers) {
                    for (uint32_t i = 0U; i < srv->cfg.max_workers; ++i) {
                        if (!srv->workers[i].in_use) {
                            chosen = &srv->workers[i];
                            chosen->in_use = 1;
                            chosen->finished = 0;
                            srv->active_workers++;
                            break;
                        }
                    }
                }
                pthread_mutex_unlock(&srv->state_mtx);
                if (!chosen) break; /* Defer remaining queued peers until a worker finishes */

                int cfd = accept4(srv->listen_fd, NULL, NULL, SOCK_CLOEXEC);
                if (cfd < 0) {
                    pthread_mutex_lock(&srv->state_mtx);
                    chosen->in_use = 0;
                    chosen->cfd = -1;
                    srv->active_workers--;
                    pthread_mutex_unlock(&srv->state_mtx);
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    break;
                }
                int passcred = 1;
                (void)setsockopt(cfd, SOL_SOCKET, SO_PASSCRED, &passcred, sizeof(passcred));

                pthread_mutex_lock(&srv->state_mtx);
                srv->stat_accepted++;
                chosen->cfd = cfd;
                pthread_mutex_unlock(&srv->state_mtx);

                if (pthread_create(&chosen->tid, NULL, ctrl_worker_main, chosen) != 0) {
                    pthread_mutex_lock(&srv->state_mtx);
                    chosen->in_use = 0;
                    chosen->cfd = -1;
                    srv->active_workers--;
                    pthread_mutex_unlock(&srv->state_mtx);
                    struct timeval fast_tv = { 0, 200000 };
                    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &fast_tv, sizeof(fast_tv));
                    send_err_json_ctrl(cfd, 0U, -EAGAIN, "创建控制工作线程失败");
                    close(cfd);
                }
            }
        }
        if (l_idx >= 0 && (pfds[l_idx].revents & (POLLERR | POLLHUP | POLLNVAL))) break;
    }

    reap_ctrl_workers(srv, 1);
    return 0;
}

void dijun_ctrl_server_stop(dijun_ctrl_server_t *srv) {
    if (!srv) return;
    __atomic_store_n(&srv->stop_req, 1, __ATOMIC_RELEASE);
    wake_ctrl_server(srv);
}

void dijun_ctrl_server_destroy(dijun_ctrl_server_t *srv) {
    if (!srv) return;
    if (srv->owns_listen_fd && srv->listen_fd >= 0) close(srv->listen_fd);
    if (srv->wake_efd >= 0) close(srv->wake_efd);
    pthread_mutex_destroy(&srv->write_mtx);
    pthread_mutex_destroy(&srv->state_mtx);
    free(srv);
}

void dijun_ctrl_server_get_stats(dijun_ctrl_server_t *srv,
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
