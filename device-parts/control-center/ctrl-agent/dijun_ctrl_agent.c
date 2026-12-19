/* SPDX-License-Identifier: Apache-2.0
 * dijun_ctrl_agent.c - On-demand oneshot privileged control agent core (R4P10-W4).
 *
 * Strictly zero chmod/fchmod/abort/__assert_fail/__emutls/system/popen/AF_INET.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_ctrl_agent.h"
#include "dijun_boot_ctrl.h"
#include "dijun_nlp_privacy_conf.h"
#include "../app/native/anco_planb_validate.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SYSFS_MAGIC
#define SYSFS_MAGIC 0x62656572UL
#endif

#define MAX_CTRL_WORKERS   8U
#define OHOS_USER_UID_SPAN 200000U
#define OHOS_APP_UID_MIN   10000U
#define OHOS_APP_UID_MAX   65535U

#ifndef SO_PEERSEC
#define SO_PEERSEC 31
#endif

/* R4P10-W4 slimmed allowlist: strictly active hardware/system consumers ONLY.
 * All 10 zero-consumer shell configs + legacy torch_level.conf/perf_refresh.conf/
 * gpu_engine.conf/donor-duplicate configs are pruned and Fail-Closed (-EACCES).
 * torch_capability.conf is intentionally EXCLUDED (board read-only; never writable via IPC). */
static const char *const kAllowedConfFiles[] = {
    "touch_profile.conf",
    "charging_policy.conf",
    "charge_policy.cfg",
    "haptics_cs40l26.conf",
    "audio_effects.conf",
    "privacy_state.conf",
    "nlp_privacy.conf",
    "power_menu_policy.conf"
};

static const char *const kPrivacyModuleKeys[6] = {
    "hiview_telemetry",
    "oaid_zero_lock",
    "security_guard_cloud",
    "install_cloud_scan",
    "browser_url_check",
    "ad_bidding_sink"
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
    snprintf(pol->allowed_cmdline, sizeof(pol->allowed_cmdline), "org.uniohos.device.services");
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
    snprintf(cfg->torch_lock_path, sizeof(cfg->torch_lock_path), "/data/vendor/dijun_torch.lock");
    snprintf(cfg->pkg_installer_bin, sizeof(cfg->pkg_installer_bin),
             "/vendor/bin/dijun_pkg_direct_install");
    snprintf(cfg->privacy_apply_bin, sizeof(cfg->privacy_apply_bin),
             "/vendor/bin/dijun_privacy_apply");
    snprintf(cfg->privacy_rules_path, sizeof(cfg->privacy_rules_path),
             "/vendor/etc/dijun/privacy_rules_130.conf");
    snprintf(cfg->privacy_state_dir, sizeof(cfg->privacy_state_dir),
             "/data/vendor/dijun_privacy");
    snprintf(cfg->param_bin, sizeof(cfg->param_bin), "/system/bin/param");
    snprintf(cfg->boot_id_path, sizeof(cfg->boot_id_path), "%s", DIJUN_R4P10_BOOT_ID_PROC_PATH);
    snprintf(cfg->shared_hald8_color_dir, sizeof(cfg->shared_hald8_color_dir), "/dev/unix/socket/dijun");
    snprintf(cfg->f2f3_overlay_dir, sizeof(cfg->f2f3_overlay_dir),
             "/vendor/etc/dijun/open_imaging/overlays");
    snprintf(cfg->anco_freezer_sock, sizeof(cfg->anco_freezer_sock),
             "/data/vendor/dijun/anco_freezer.sock");
    /* P0-03: Never default to legacy /vendor/bin/dijun_anco_native_ctl LXC controller. */
    cfg->anco_native_ctl_bin[0] = '\0';
    snprintf(cfg->anco_apk_install_bin, sizeof(cfg->anco_apk_install_bin),
             "/vendor/bin/dijun_anco_opt1_pkg_ctl");
    snprintf(cfg->anco_isulad_sock, sizeof(cfg->anco_isulad_sock),
             "/data/service/el1/public/rgm_engine/isula/isulad.sock");
    snprintf(cfg->anco_stage_host_dir, sizeof(cfg->anco_stage_host_dir),
             "/data/virt_service/rgm_hmos/anco_hmos_data/local/tmp/dijun_pkg_stage");
    snprintf(cfg->anco_container_name, sizeof(cfg->anco_container_name),
             "rgm_hmos");
    snprintf(cfg->anco_installed_dir, sizeof(cfg->anco_installed_dir),
             "/data/virt_service/installed");
    snprintf(cfg->anco_gms_ctl_bin, sizeof(cfg->anco_gms_ctl_bin),
             "/vendor/bin/dijun_anco_gms_overlay_ctl");
    cfg->anco_gms_root[0] = '\0';
    snprintf(cfg->ota_allowed_root, sizeof(cfg->ota_allowed_root), "/data/ota_package");
    cfg->idle_timeout_ms = DIJUN_CTRL_DEFAULT_IDLE_SEC * 1000U;
    cfg->io_timeout_ms = 120000U;
    cfg->install_timeout_ms = 115000U;
    cfg->privacy_timeout_ms = 15000U;
    cfg->torch_therm_poll_ms = 2000U;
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

static int parse_mls_cat_token(const char **pp, char *prefix_out, unsigned long *num_out) {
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
static int peersec_matches_exact_or_mls(const char *sec, const char *role_type_s0) {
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
        if (!parse_mls_cat_token(&p, &p1, &n1)) return 0;
        if (*p == '.') {
            p++;
            char p2 = 0;
            unsigned long n2 = 0UL;
            if (!parse_mls_cat_token(&p, &p2, &n2)) return 0;
            if (p2 != p1 || n2 < n1) return 0; /* Reject reversed/mixed MLS range */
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

static int peersec_is_authorized(const char *sec, int is_root_peer) {
    if (!sec || !sec[0]) return 0;
    if (peersec_matches_exact_or_mls(sec, "system_basic_hap:s0") ||
        peersec_matches_exact_or_mls(sec, "dijun_control_hap:s0")) {
        return 1;
    }
    if (is_root_peer) {
        if (peersec_matches_exact_or_mls(sec, "init:s0") ||
            peersec_matches_exact_or_mls(sec, "su:s0") ||
            peersec_matches_exact_or_mls(sec, "dijun_ctrl_agent:s0")) {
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

/* Matches exact bundle, bundle:ext, or OHOS 7.0 bundle:sys/commonUI[:1..6digits] */
static int cmdline_matches_bundle_ctrl(const char *a0, size_t a0_len, const char *bundle) {
    size_t want_len = strlen(bundle);
    if (want_len == 0U || a0_len < want_len) return 0;
    if (memcmp(a0, bundle, want_len) != 0) return 0;
    if (a0_len == want_len) return 1;
    if (a0[want_len] != ':' || a0_len == want_len + 1U) return 0;
    for (size_t i = want_len + 1U; i < a0_len; ++i) {
        unsigned char c = (unsigned char)a0[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-' ||
                 c == '.' || c == ':' || c == '/';
        if (!ok) return 0;
        if (c == '.' && i + 1U < a0_len && a0[i + 1U] == '.') return 0;
    }
    return 1;
}

/* Streaming verification of /proc/<pid>/cmdline supporting appspawn NUL-padded 275B buffers
 * while strictly rejecting any non-NUL argv[1] injection. */
static int verify_proc_cmdline_stream(int pdfd, const char *allowed_bundle,
                                      char *reason_out, size_t reason_cap) {
    int fd = openat(pdfd, "cmdline", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_cmdline_unreadable");
        return -EACCES;
    }
    char a0[256];
    size_t a0_len = 0U;
    int in_trailing_nul = 0;
    size_t total_read = 0U;
    char chunk[256];
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_cmdline_read_err");
            return -EACCES;
        }
        if (n == 0) break;
        total_read += (size_t)n;
        if (total_read > 4096U) {
            close(fd);
            if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_cmdline_oversize");
            return -EACCES;
        }
        for (ssize_t i = 0; i < n; ++i) {
            char c = chunk[i];
            if (!in_trailing_nul) {
                if (c == '\0' || c == '\n' || c == '\r') {
                    in_trailing_nul = 1;
                } else {
                    if (a0_len + 1U >= sizeof(a0)) {
                        close(fd);
                        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_cmdline_argv0_oversize");
                        return -EACCES;
                    }
                    a0[a0_len++] = c;
                }
            } else {
                if (c != '\0' && c != '\n' && c != '\r') {
                    close(fd);
                    if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "cmdline_extra_argv_rejected");
                    return -EACCES;
                }
            }
        }
    }
    close(fd);
    if (a0_len == 0U) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_cmdline_empty");
        return -EACCES;
    }
    a0[a0_len] = '\0';
    if (!cmdline_matches_bundle_ctrl(a0, a0_len, allowed_bundle)) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "cmdline_mismatch");
        return -EACCES;
    }
    return 0;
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

    char stat1[1024], stat2[1024], status[4096];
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
        if (verify_proc_cmdline_stream(pdfd, pol->allowed_cmdline, reason_out, reason_cap) != 0) {
            close(pdfd);
            return -EACCES;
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

static int key_in_allowlist(const char *k, size_t klen, const char *const *list, size_t cnt) {
    for (size_t i = 0U; i < cnt; ++i) {
        if (strlen(list[i]) == klen && memcmp(k, list[i], klen) == 0) return 1;
    }
    return 0;
}

int dijun_ctrl_parse_nlp_privacy_text(const char *text, size_t len, int *out_mode) {
    return dijun_nlp_privacy_parse_text(text, len, out_mode);
}

static int validate_nlp_privacy_body(const char *body, char *err_out, size_t err_cap) {
    size_t blen = strlen(body);
    if (blen == 0U || blen > 1024U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "nlp_privacy.conf 长度越界");
        return -EINVAL;
    }
    int has_off = 0, off_v = 0;
    int has_pure = 0, pure_v = 0;
    const char *p = body;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen >= 256U) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "nlp_privacy.conf 单行超长");
            return -EINVAL;
        }
        if (llen > 0U) {
            if (p[0] == '#') {
                if (memchr(p, '=', llen) != NULL) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "nlp_privacy.conf 注释行禁止包含 =");
                    return -EINVAL;
                }
            } else {
                const char *eq = (const char *)memchr(p, '=', llen);
                if (!eq || eq == p || (size_t)(eq - p) >= llen - 1U) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "nlp_privacy.conf 行格式无效");
                    return -EINVAL;
                }
                size_t klen = (size_t)(eq - p);
                const char *vp = eq + 1;
                size_t vlen = llen - klen - 1U;
                int v_parsed = -1;
                if (vlen == 1U && (vp[0] == '0' || vp[0] == '1')) {
                    v_parsed = (vp[0] == '1') ? 1 : 0;
                } else {
                    int all_dec = (vlen > 0U && !(vlen > 1U && vp[0] == '0'));
                    for (size_t i = 0U; i < vlen && all_dec; ++i) {
                        if (!isdigit((unsigned char)vp[i])) all_dec = 0;
                    }
                    if (all_dec) {
                        if (err_out && err_cap) snprintf(err_out, err_cap, "nlp_privacy.conf 开关值必须为 0 或 1");
                        return -ERANGE;
                    }
                    if (err_out && err_cap) snprintf(err_out, err_cap, "nlp_privacy.conf 开关值格式非法");
                    return -EINVAL;
                }
                if (klen == 20U && memcmp(p, "offline_privacy_mode", 20U) == 0) {
                    has_off = 1;
                    off_v = v_parsed;
                } else if (klen == 17U && memcmp(p, "pure_offline_mode", 17U) == 0) {
                    has_pure = 1;
                    pure_v = v_parsed;
                } else {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "nlp_privacy.conf 包含非白名单键");
                    return -EINVAL;
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (!has_off) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "nlp_privacy.conf 缺少 offline_privacy_mode 主键");
        return -EINVAL;
    }
    if (has_pure && pure_v != off_v) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "nlp_privacy.conf 双别名键值矛盾");
        return -EINVAL;
    }
    return 0;
}

int dijun_ctrl_validate_conf(const char *filename, const char *body,
                             char *err_out, size_t err_cap) {
    if (!is_allowed_conf_name(filename)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "配置文件不在瘦身后白名单内 (Fail-Closed)");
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

    if (strcmp(filename, DIJUN_NLP_PRIVACY_CONF_NAME) == 0) {
        return validate_nlp_privacy_body(body, err_out, err_cap);
    }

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
    if (seen_cnt == 0U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "配置缺少有效键值对");
        return -EINVAL;
    }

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
        int ar = parse_kv_long(body, "a2h_enabled", &v);
        if (ar == -EINVAL || (ar == 0 && (v < 0 || v > 1))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "音振协同开关必须为 0 或 1");
            return -ERANGE;
        }
    } else if (strcmp(filename, "audio_effects.conf") == 0) {
        /* Contract B SSOT keys ONLY: reject removed 200% boost, legacy shell spatial_audio_on,
         * and deprecated mismatched keys (dijun_spatial_dap_profile / dijun_bt_spatial / dijun_bt_head_track). */
        static const char *const kAudioKeys[] = {
            "usb_dac_bitperfect",
            DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE,
            "a2h_sync_enabled",
            DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE,
            DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE,
            DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ
        };
        for (size_t i = 0U; i < seen_cnt; ++i) {
            if (!key_in_allowlist(seen_keys[i], seen_lens[i], kAudioKeys, 6U)) {
                if (err_out && err_cap) {
                    snprintf(err_out, err_cap, "audio_effects.conf 包含已裁剪或已废弃键名 (仅允许契约 B 规范键)");
                }
                return -EINVAL;
            }
        }
        int ur = parse_kv_long(body, "usb_dac_bitperfect", &v);
        if (ur == -EINVAL || (ur == 0 && (v < 0 || v > 1))) return -ERANGE;
        int dr = parse_kv_long(body, DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE, &v);
        if (dr == -EINVAL || (dr == 0 && (v < 0 || v > 4))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "空间音效 DAX3 场景挡位超出 [0,4]");
            return -ERANGE;
        }
        int hr = parse_kv_long(body, "a2h_sync_enabled", &v);
        if (hr == -EINVAL || (hr == 0 && (v < 0 || v > 1))) return -ERANGE;
        long bt_sp = 0, bt_ht = 0, bt_seq = 0;
        int spr = parse_kv_long(body, DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE, &bt_sp);
        if (spr == -EINVAL || (spr == 0 && (bt_sp < 0 || bt_sp > 1))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "蓝牙空间音频开关必须为 0 或 1");
            return -ERANGE;
        }
        int htr = parse_kv_long(body, DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE, &bt_ht);
        if (htr == -EINVAL || (htr == 0 && (bt_ht < 0 || bt_ht > 1))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "蓝牙头部追踪开关必须为 0 或 1");
            return -ERANGE;
        }
        int sqr = parse_kv_long(body, DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ, &bt_seq);
        if (sqr == -EINVAL || (sqr == 0 && (bt_seq < 0 || bt_seq > 2147483647L))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "头部追踪居中序号必须为非负整数");
            return -ERANGE;
        }
    } else if (strcmp(filename, "touch_profile.conf") == 0) {
        /* Strictly reject removed manual game_touch_boost / manual charger anti-noise toggles */
        static const char *const kTouchKeys[] = {
            "edge_reject_level", "wet_touch_enabled", "glove_film_enabled"
        };
        for (size_t i = 0U; i < seen_cnt; ++i) {
            if (!key_in_allowlist(seen_keys[i], seen_lens[i], kTouchKeys, 3U)) {
                if (err_out && err_cap) {
                    snprintf(err_out, err_cap, "touch_profile.conf 包含已自动化移除的非法键");
                }
                return -EINVAL;
            }
        }
        int er = parse_kv_long(body, "edge_reject_level", &v);
        if (er == -EINVAL || (er == 0 && (v < 0 || v > 3))) return -ERANGE;
        int wr = parse_kv_long(body, "wet_touch_enabled", &v);
        if (wr == -EINVAL || (wr == 0 && (v < 0 || v > 1))) return -ERANGE;
        int gr = parse_kv_long(body, "glove_film_enabled", &v);
        if (gr == -EINVAL || (gr == 0 && (v < 0 || v > 1))) return -ERANGE;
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
        long r10 = 0, b80 = 0, nb = 0, gb = 0, gsoc = 80;
        int rr = parse_kv_long(body, "reverse_10w_enabled", &r10);
        if (rr == -EINVAL || (rr == 0 && (r10 < 0 || r10 > 1))) return -ERANGE;
        int br = parse_kv_long(body, "bypass_80_enabled", &b80);
        if (br == -EINVAL || (br == 0 && (b80 < 0 || b80 > 1))) return -ERANGE;
        int nbr = parse_kv_long(body, DIJUN_R4P10_KEY_NORMAL_BYPASS_ENABLE, &nb);
        if (nbr == -EINVAL || (nbr == 0 && (nb < 0 || nb > 1))) return -ERANGE;
        int gbr = parse_kv_long(body, DIJUN_R4P10_GB_KEY_GAME_BYPASS_ENABLE, &gb);
        if (gbr == -EINVAL || (gbr == 0 && (gb < 0 || gb > 1))) return -ERANGE;
        int gsr = parse_kv_long(body, DIJUN_R4P10_GB_KEY_GAME_BYPASS_SOC_MIN, &gsoc);
        if (gsr == -EINVAL || (gsr == 0 &&
            (gsoc < (long)DIJUN_R4P10_GAME_BYPASS_SOC_MIN ||
             gsoc > (long)DIJUN_R4P10_GAME_BYPASS_SOC_MAX))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "游戏旁路电量阈值超出 [20,95]%% 范围");
            return -ERANGE;
        }
        int eff_normal_bypass = (nbr == 0) ? (nb != 0) : ((br == 0) ? (b80 != 0) : 0);
        if (rr == 0 && r10 != 0 && (eff_normal_bypass || (br == 0 && b80 != 0))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "10W 反充与日常旁路停充互斥");
            return -EINVAL;
        }
    } else if (strcmp(filename, "charge_policy.cfg") == 0) {
        int cr = parse_kv_long(body, "cap_pct", &v);
        if (cr == -EINVAL || (cr == 0 && (v < 50 || v > 100))) return -ERANGE;
        int pr = parse_kv_long(body, "power_tier", &v);
        if (pr == -EINVAL || (pr == 0 && v != 30 && v != 45 && v != 67 && v != 90)) return -ERANGE;
        long ab = 0, rc = 0;
        int abr = parse_kv_long(body, "auto_bypass", &ab);
        if (abr == -EINVAL || (abr == 0 && (ab < 0 || ab > 1))) return -ERANGE;
        int rcr = parse_kv_long(body, "revchg", &rc);
        if (rcr == -EINVAL || (rcr == 0 && (rc < 0 || rc > 1))) return -ERANGE;
        if (abr == 0 && rcr == 0 && ab != 0 && rc != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "10W 反充与旁路停充互斥");
            return -EINVAL;
        }
    } else if (strcmp(filename, "privacy_state.conf") == 0) {
        for (size_t i = 0U; i < seen_cnt; ++i) {
            if (!key_in_allowlist(seen_keys[i], seen_lens[i], kPrivacyModuleKeys, 6U)) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "privacy_state.conf 包含未知模块键");
                return -EINVAL;
            }
        }
        for (size_t i = 0U; i < 6U; ++i) {
            int pr = parse_kv_long(body, kPrivacyModuleKeys[i], &v);
            if (pr == -EINVAL || (pr == 0 && (v < 0 || v > 1))) return -ERANGE;
        }
    } else if (strcmp(filename, "power_menu_policy.conf") == 0) {
        /* P0-09 HARD REDLINE: Physical power key ALWAYS remains stock SceneBoard!
         * Reject power_menu_advanced=1 (Fail-Closed -EPERM); allow only 0. */
        static const char *const kPmKeys[] = { "power_menu_advanced" };
        for (size_t i = 0U; i < seen_cnt; ++i) {
            if (!key_in_allowlist(seen_keys[i], seen_lens[i], kPmKeys, 1U)) return -EINVAL;
        }
        int pmr = parse_kv_long(body, "power_menu_advanced", &v);
        if (pmr != 0 || (v != 0 && v != 1)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "power_menu_advanced 必须为 0");
            return -ERANGE;
        }
        if (v != 0) {
            if (err_out && err_cap) {
                snprintf(err_out, err_cap,
                         "已禁止劫持物理电源键关机界面 (P0-09)，请在设置内使用高级重启");
            }
            return -EPERM;
        }
    }
    return 0;
}

static int check_vendor_target_not_symlink(const char *vendor_dir, const char *filename) {
    int dfd = open(vendor_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return -errno;
    struct stat st;
    int rc = 0;
    if (fstatat(dfd, filename, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(st.st_mode)) rc = -ELOOP;
    } else if (errno != ENOENT) {
        rc = -errno;
    }
    close(dfd);
    return rc;
}

static int read_reg_file_in_dir_nofollow(const char *dir_path, const char *filename,
                                         char *out, size_t cap) {
    if (!dir_path || !dir_path[0] || !filename || !out || cap < 2U) return -EINVAL;
    out[0] = '\0';
    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return -errno;
    int fd = openat(dfd, filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    close(dfd);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -ELOOP;
    }
    ssize_t n = read(fd, out, cap - 1U);
    int rerr = (n < 0) ? -errno : 0;
    close(fd);
    if (n < 0) return rerr;
    out[n] = '\0';
    return (int)n;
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
    } else if (errno != ENOENT) {
        int e = -errno;
        close(dfd);
        return e;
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
    int r = read_reg_file_in_dir_nofollow(cfg->vendor_dir, filename, out, cap);
    if (r == -ENOENT && cfg->default_conf_dir[0]) {
        char def_name[80];
        snprintf(def_name, sizeof(def_name), "%s.default", filename);
        r = read_reg_file_in_dir_nofollow(cfg->default_conf_dir, def_name, out, cap);
        if (r == -ENOENT) {
            (void)read_reg_file_in_dir_nofollow(cfg->default_conf_dir, filename, out, cap);
        }
    }
}

/* Safely unlink legacy orphan gnss_nlp.conf ONLY if S_ISREG regular file (#379/#313) */
static int cleanup_legacy_gnss_nlp_orphan_locked(const char *vendor_dir) {
    int dfd = open(vendor_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return 0;
    struct stat ost;
    int cleared = 0;
    if (fstatat(dfd, DIJUN_LEGACY_GNSS_NLP_CONF_NAME, &ost, AT_SYMLINK_NOFOLLOW) == 0 &&
        S_ISREG(ost.st_mode)) {
        if (unlinkat(dfd, DIJUN_LEGACY_GNSS_NLP_CONF_NAME, 0) == 0) {
            (void)fsync(dfd);
            cleared = 1;
        }
    }
    close(dfd);
    return cleared;
}

static void read_nlp_privacy_state_ctrl(const dijun_ctrl_cfg_t *cfg,
                                        int *mode_out,
                                        const char **source_out,
                                        int *orphan_out) {
    *mode_out = 0;
    *source_out = "default";
    *orphan_out = 0;

    int dfd = open(cfg->vendor_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd >= 0) {
        struct stat ost;
        if (fstatat(dfd, DIJUN_LEGACY_GNSS_NLP_CONF_NAME, &ost, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISREG(ost.st_mode)) {
            *orphan_out = 1;
        }
        int fd = openat(dfd, DIJUN_NLP_PRIVACY_CONF_NAME, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        close(dfd);
        if (fd >= 0) {
            int m = 0, found = 0;
            int rc = dijun_nlp_privacy_read_fd(fd, &m, &found);
            close(fd);
            if (rc == 0) {
                *mode_out = m;
                *source_out = found ? "file" : "default";
                return;
            }
            *source_out = "fallback_default";
            return;
        } else if (errno != ENOENT) {
            *source_out = "fallback_default";
            return;
        }
    }

    if (cfg->default_conf_dir[0]) {
        int ddfd = open(cfg->default_conf_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (ddfd >= 0) {
            int fd = openat(ddfd, "nlp_privacy.conf.default", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
            if (fd < 0 && errno == ENOENT) {
                fd = openat(ddfd, "nlp_privacy.conf", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
            }
            close(ddfd);
            if (fd >= 0) {
                int m = 0, found = 0;
                if (dijun_nlp_privacy_read_fd(fd, &m, &found) == 0 && found) {
                    *mode_out = m;
                    *source_out = "file_default";
                }
                close(fd);
            }
        }
    }
}

/* ==================== #365 Audio Profile Mirror & Contract B Normalization ==================== */

static int sync_audio_profile_from_effects_locked(const dijun_ctrl_cfg_t *cfg,
                                                  const char *effects_body,
                                                  char *norm_effects_out,
                                                  size_t norm_effects_cap) {
    if (!cfg || !effects_body) return -EINVAL;
    int sym_rc = check_vendor_target_not_symlink(cfg->vendor_dir, "audio_profile.conf");
    if (sym_rc != 0) return sym_rc;

    char prev[1024];
    prev[0] = '\0';
    int pr = read_reg_file_in_dir_nofollow(cfg->vendor_dir, "audio_profile.conf",
                                           prev, sizeof(prev));
    if (pr == -ENOENT && cfg->default_conf_dir[0]) {
        (void)read_reg_file_in_dir_nofollow(cfg->default_conf_dir, "audio_profile.conf.default",
                                            prev, sizeof(prev));
    } else if (pr < 0 && pr != -ENOENT) {
        return pr;
    }

    char prev_eff[512];
    prev_eff[0] = '\0';
    (void)read_reg_file_in_dir_nofollow(cfg->vendor_dir, "audio_effects.conf",
                                        prev_eff, sizeof(prev_eff));

    long spk_full = 1, auto_lr = 1, rot_deg = 0, usb_bp = 1, dop_dsd = 1, ramp_ms = 15;
    long dax3_prof = 1, a2h_sync = 0;
    long bt_spatial = 0, bt_ht = 0, bt_recenter_seq = 0;
    char smode[24] = "spatial_dap";
    if (prev[0] != '\0') {
        size_t wi = 0U;
        for (size_t ri = 0U; prev[ri] != '\0'; ++ri) {
            if (prev[ri] != '\r') prev[wi++] = prev[ri];
        }
        prev[wi] = '\0';
        (void)parse_kv_long(prev, "speaker_full_power", &spk_full);
        (void)parse_kv_long(prev, "auto_rotate_lr", &auto_lr);
        (void)parse_kv_long(prev, "rotation_deg", &rot_deg);
        (void)parse_kv_long(prev, "usb_dac_bit_perfect", &usb_bp);
        (void)parse_kv_long(prev, "usb_dac_dop_dsd", &dop_dsd);
        (void)parse_kv_long(prev, "headset_mute_ramp_ms", &ramp_ms);
        (void)parse_kv_long(prev, DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE, &dax3_prof);
        (void)parse_kv_long(prev, "a2h_sync_enabled", &a2h_sync);
        (void)parse_kv_long(prev, DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE, &bt_spatial);
        (void)parse_kv_long(prev, DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE, &bt_ht);
        (void)parse_kv_long(prev, DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ, &bt_recenter_seq);
        (void)parse_kv_line_str(prev, "sound_mode", smode, sizeof(smode));
        size_t sml = strlen(smode);
        while (sml > 0U && (smode[sml - 1U] == '\r' || smode[sml - 1U] == ' ' || smode[sml - 1U] == '\t')) {
            smode[--sml] = '\0';
        }
    }
    if (prev_eff[0] != '\0') {
        (void)parse_kv_long(prev_eff, "usb_dac_bitperfect", &usb_bp);
        (void)parse_kv_long(prev_eff, DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE, &dax3_prof);
        (void)parse_kv_long(prev_eff, "a2h_sync_enabled", &a2h_sync);
        (void)parse_kv_long(prev_eff, DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE, &bt_spatial);
        (void)parse_kv_long(prev_eff, DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE, &bt_ht);
        (void)parse_kv_long(prev_eff, DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ, &bt_recenter_seq);
    }

    long v = 0;
    if (parse_kv_long(effects_body, "usb_dac_bitperfect", &v) == 0) {
        usb_bp = (v != 0) ? 1L : 0L;
    }
    if (parse_kv_long(effects_body, DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE, &v) == 0) {
        dax3_prof = v;
        snprintf(smode, sizeof(smode), "%s", (v > 0L) ? "spatial_dap" : "original");
    }
    if (parse_kv_long(effects_body, "a2h_sync_enabled", &v) == 0) {
        a2h_sync = (v != 0) ? 1L : 0L;
    }
    if (parse_kv_long(effects_body, DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE, &v) == 0) {
        bt_spatial = (v != 0) ? 1L : 0L;
    }
    if (parse_kv_long(effects_body, DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE, &v) == 0) {
        bt_ht = (v != 0) ? 1L : 0L;
    }
    if (parse_kv_long(effects_body, DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ, &v) == 0) {
        if (v >= 0L) bt_recenter_seq = v;
    }

    /* Contract B Fail-Closed invariant: bt_head_tracker_enable MUST be 0 when bt_spatial_audio_enable == 0 */
    if (bt_spatial == 0L) {
        bt_ht = 0L;
    }
    if (bt_recenter_seq < 0L) bt_recenter_seq = 0L;

    if (strcmp(smode, "spatial_dap") != 0 && strcmp(smode, "original") != 0) {
        snprintf(smode, sizeof(smode), "original");
    }
    if (rot_deg != 0 && rot_deg != 90 && rot_deg != 180 && rot_deg != 270) rot_deg = 0;
    if (ramp_ms < 0) ramp_ms = 0;
    if (ramp_ms > 100) ramp_ms = 100;
    if (dax3_prof < 0) dax3_prof = 0;
    if (dax3_prof > 4) dax3_prof = 4;

    int32_t dax3_dsp = dijun_r4p10_dax3_ui_to_dsp((uint32_t)dax3_prof);

    if (norm_effects_out && norm_effects_cap >= 128U) {
        int en = snprintf(
            norm_effects_out, norm_effects_cap,
            "usb_dac_bitperfect=%ld\n"
            DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE "=%ld\n"
            "a2h_sync_enabled=%ld\n"
            DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE "=%ld\n"
            DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE "=%ld\n"
            DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ "=%ld\n",
            usb_bp ? 1L : 0L, dax3_prof, a2h_sync ? 1L : 0L,
            bt_spatial ? 1L : 0L, bt_ht ? 1L : 0L, bt_recenter_seq);
        if (en <= 0 || (size_t)en >= norm_effects_cap) return -ENOSPC;
    }

    /* R4P10: outdoor_boost_200 is permanently forced to 0 (200% speaker boost removed) */
    char out_body[896];
    int n = snprintf(
        out_body, sizeof(out_body),
        "# Synced by dijun_ctrl_agent from audio_effects.conf (Contract B SSOT)\n"
        "speaker_full_power=%ld\n"
        "outdoor_boost_200=0\n"
        "sound_mode=%s\n"
        DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE "=%ld\n"
        "spatial_dap_dax3_dsp_profile=%d\n"
        DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE "=%ld\n"
        DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE "=%ld\n"
        DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ "=%ld\n"
        "a2h_sync_enabled=%ld\n"
        "auto_rotate_lr=%ld\n"
        "rotation_deg=%ld\n"
        "usb_dac_bit_perfect=%ld\n"
        "usb_dac_dop_dsd=%ld\n"
        "headset_mute_ramp_ms=%ld\n",
        spk_full ? 1L : 0L, smode, dax3_prof, (int)dax3_dsp,
        bt_spatial ? 1L : 0L, bt_ht ? 1L : 0L, bt_recenter_seq,
        a2h_sync ? 1L : 0L, auto_lr ? 1L : 0L, rot_deg, usb_bp ? 1L : 0L,
        dop_dsd ? 1L : 0L, ramp_ms);
    if (n <= 0 || (size_t)n >= sizeof(out_body)) return -ENOSPC;
    return atomic_write_conf_nosymlink(cfg->vendor_dir, "audio_profile.conf",
                                       out_body, (size_t)n);
}

/* ==================== SGM37864 256-Level Torch + Thermal Derate + Dual-CCT Gate ==================== */

static int is_sysfs_root_path(const char *sysfs_root) {
    if (!sysfs_root || sysfs_root[0] != '/') return 0;
    char norm[256];
    size_t out = 0U;
    const char *p = sysfs_root;
    while (*p) {
        while (*p == '/') p++;
        if (*p == '\0') break;
        const char *seg = p;
        while (*p && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        if (slen == 1U && seg[0] == '.') continue;
        if (slen == 2U && seg[0] == '.' && seg[1] == '.') {
            while (out > 0U && norm[out - 1U] != '/') out--;
            if (out > 0U && norm[out - 1U] == '/') out--;
            continue;
        }
        if (out + 1U + slen >= sizeof(norm)) return 0;
        norm[out++] = '/';
        memcpy(norm + out, seg, slen);
        out += slen;
    }
    if (out == 0U) return 0;
    norm[out] = '\0';
    return (out == 4U && memcmp(norm, "/sys", 4U) == 0) ? 1 : 0;
}

static int verify_fd_is_sysfs(int fd) {
    struct statfs sfs;
    if (fd < 0 || fstatfs(fd, &sfs) != 0) return 0;
    return ((unsigned long)sfs.f_type == (unsigned long)SYSFS_MAGIC) ? 1 : 0;
}

static int validate_xrisp_symlink_target(const char *sysfs_root, const char *target) {
    if (!sysfs_root || !sysfs_root[0] || !target || !target[0]) return -ELOOP;
    size_t tlen = strlen(target);
    if (tlen > 1U && target[tlen - 1U] == '/') {
        tlen--;
        if (target[tlen - 1U] == '/') return -ELOOP;
    }
    for (size_t i = 0U; i < tlen; ++i) {
        unsigned char c = (unsigned char)target[i];
        if (c <= 0x20U || c == 0x7FU || c == '\\') return -ELOOP;
    }
    /* Kernel xrisp_sysfs.c creates /sys/kernel/xrisp -> ../devices/platform/soc/soc:xrisp_cdm */
    static const char kRelExact[] = "../devices/platform/soc/soc:xrisp_cdm";
    if (tlen == (sizeof(kRelExact) - 1U) && memcmp(target, kRelExact, tlen) == 0) {
        return 0;
    }
    if (target[0] == '/') {
        size_t rlen = strlen(sysfs_root);
        while (rlen > 1U && sysfs_root[rlen - 1U] == '/') rlen--;
        static const char kAbsTail[] = "/devices/platform/soc/soc:xrisp_cdm";
        size_t tail_len = sizeof(kAbsTail) - 1U;
        if (rlen == 1U && sysfs_root[0] == '/') {
            if (tlen == tail_len && memcmp(target, kAbsTail, tail_len) == 0) {
                return 0;
            }
        } else if (tlen == rlen + tail_len &&
                   memcmp(target, sysfs_root, rlen) == 0 &&
                   memcmp(target + rlen, kAbsTail, tail_len) == 0) {
            return 0;
        }
    }
    return -ELOOP;
}

static int open_subdir_nofollow_verified(int parent_fd, const char *name,
                                         int require_sysfs, int *out_fd) {
    if (parent_fd < 0 || !name || !name[0] || !out_fd) return -ENODEV;
    *out_fd = -1;
    int fd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        if (e == ELOOP) return -ELOOP;
        if (e == ENOTDIR) {
            struct stat lst;
            if (fstatat(parent_fd, name, &lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(lst.st_mode)) {
                return -ELOOP;
            }
        }
        return -ENODEV;
    }
    if (require_sysfs && !verify_fd_is_sysfs(fd)) {
        close(fd);
        return -ELOOP;
    }
    *out_fd = fd;
    return 0;
}

static int open_xrisp_dir_verified(const char *sysfs_root, int *out_xrisp_fd) {
    if (!sysfs_root || !sysfs_root[0] || !out_xrisp_fd) return -ENODEV;
    *out_xrisp_fd = -1;
    const int require_sysfs = is_sysfs_root_path(sysfs_root);

    int fd_root = open(sysfs_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd_root < 0) return (errno == ELOOP) ? -ELOOP : -ENODEV;
    if (require_sysfs && !verify_fd_is_sysfs(fd_root)) {
        close(fd_root);
        return -ELOOP;
    }

    int fd_kern = -1;
    int krc = open_subdir_nofollow_verified(fd_root, "kernel", require_sysfs, &fd_kern);
    if (krc != 0) {
        close(fd_root);
        return krc;
    }

    int fd_xrisp = openat(fd_kern, "xrisp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd_xrisp >= 0) {
        close(fd_kern);
        close(fd_root);
        if (require_sysfs && !verify_fd_is_sysfs(fd_xrisp)) {
            close(fd_xrisp);
            return -ELOOP;
        }
        *out_xrisp_fd = fd_xrisp;
        return 0;
    }

    int open_err = errno;
    if (open_err != ELOOP && open_err != ENOTDIR) {
        close(fd_kern);
        close(fd_root);
        return -ENODEV;
    }

    struct stat lst;
    if (fstatat(fd_kern, "xrisp", &lst, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISLNK(lst.st_mode)) {
        close(fd_kern);
        close(fd_root);
        return (open_err == ELOOP) ? -ELOOP : -ENODEV;
    }

    char link_tgt[256];
    ssize_t n = readlinkat(fd_kern, "xrisp", link_tgt, sizeof(link_tgt) - 1U);
    close(fd_kern);
    if (n <= 0 || (size_t)n >= sizeof(link_tgt) - 1U) {
        close(fd_root);
        return -ELOOP;
    }
    link_tgt[n] = '\0';
    if (strlen(link_tgt) != (size_t)n ||
        validate_xrisp_symlink_target(sysfs_root, link_tgt) != 0) {
        close(fd_root);
        return -ELOOP;
    }

    static const char *const kSocPath[4] = {
        "devices", "platform", "soc", "soc:xrisp_cdm"
    };
    int cur_fd = fd_root;
    for (size_t i = 0U; i < 4U; ++i) {
        int next_fd = -1;
        int crc = open_subdir_nofollow_verified(cur_fd, kSocPath[i], require_sysfs, &next_fd);
        close(cur_fd);
        if (crc != 0) return crc;
        cur_fd = next_fd;
    }
    *out_xrisp_fd = cur_fd;
    return 0;
}

static int has_xrisp_dual_torch_node_verified(const char *sysfs_root) {
    if (!sysfs_root || !sysfs_root[0]) return 0;
    int fd_xrisp = -1;
    if (open_xrisp_dir_verified(sysfs_root, &fd_xrisp) != 0) return 0;
    int fd_flash = -1;
    int frc = open_subdir_nofollow_verified(fd_xrisp, "xrisp_flash",
                                            is_sysfs_root_path(sysfs_root), &fd_flash);
    close(fd_xrisp);
    if (frc != 0) return 0;
    struct stat dst;
    int ok = (fstatat(fd_flash, "xrisp_flash_torch_dual_curr", &dst, AT_SYMLINK_NOFOLLOW) == 0 &&
              S_ISREG(dst.st_mode)) ? 1 : 0;
    close(fd_flash);
    return ok;
}

void dijun_ctrl_read_torch_capability(const dijun_ctrl_cfg_t *cfg,
                                      uint32_t *dual_cct_verified_out,
                                      uint32_t *led_polarity_out) {
    uint32_t cfg_verified = 0U;
    uint32_t polarity = 0U;
    if (cfg) {
        char buf[256];
        buf[0] = '\0';
        int r = read_reg_file_in_dir_nofollow(cfg->vendor_dir, "torch_capability.conf", buf, sizeof(buf));
        if (r == -ENOENT && cfg->default_conf_dir[0]) {
            r = read_reg_file_in_dir_nofollow(cfg->default_conf_dir, "torch_capability.conf.default",
                                              buf, sizeof(buf));
            if (r == -ENOENT) {
                (void)read_reg_file_in_dir_nofollow(cfg->default_conf_dir, "torch_capability.conf",
                                                    buf, sizeof(buf));
            }
        }
        if (buf[0] != '\0') {
            long v = 0;
            if (parse_kv_long(buf, "torch_dual_cct_verified", &v) == 0 && v == 1L) {
                cfg_verified = 1U;
            }
            if (parse_kv_long(buf, "led_polarity", &v) == 0 && v == 1L) {
                polarity = 1U;
            }
        }
    }
    /* P0-10 Dual-CCT hardware gate: BOTH torch_dual_cct_verified==1 AND dual hardware node MUST exist */
    uint32_t dual_ok = (cfg && cfg_verified == 1U && has_xrisp_dual_torch_node_verified(cfg->sysfs_root))
                           ? 1U : 0U;
    if (dual_cct_verified_out) *dual_cct_verified_out = dual_ok;
    if (led_polarity_out) *led_polarity_out = polarity;
}

static int read_small_text_nofollow(const char *path, char *buf, size_t cap) {
    if (!path || !buf || cap < 2U) return -EINVAL;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -ELOOP;
    }
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n <= 0) return -EIO;
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) {
        buf[--n] = '\0';
    }
    return 0;
}

/* P0-10: Strict unit normalization (mC / deci-C / C); NEVER fabricate 25 C on read failure! */
int dijun_ctrl_read_flash_therm_mc(const dijun_ctrl_cfg_t *cfg, int32_t *temp_mc_out) {
    if (!cfg || !temp_mc_out) return -EINVAL;
    *temp_mc_out = DIJUN_TORCH_THERM_UNKNOWN_MC;

    char tdir_path[320];
    snprintf(tdir_path, sizeof(tdir_path), "%s/class/thermal", cfg->sysfs_root);
    int named_err = 0;
    DIR *dp = opendir(tdir_path);
    if (dp) {
        struct dirent *de = NULL;
        while ((de = readdir(dp)) != NULL) {
            if (strncmp(de->d_name, "thermal_zone", 12U) != 0) continue;
            char type_p[600], type_v[64];
            snprintf(type_p, sizeof(type_p), "%s/%s/type", tdir_path, de->d_name);
            if (read_small_text_nofollow(type_p, type_v, sizeof(type_v)) == 0 &&
                strcmp(type_v, "flash_therm") == 0) {
                char temp_p[600], temp_v[32];
                snprintf(temp_p, sizeof(temp_p), "%s/%s/temp", tdir_path, de->d_name);
                if (read_small_text_nofollow(temp_p, temp_v, sizeof(temp_v)) == 0) {
                    char *ep = NULL;
                    errno = 0;
                    long raw = strtol(temp_v, &ep, 10);
                    if (errno == 0 && ep && ep != temp_v && *ep == '\0') {
                        int32_t norm_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
                        if (dijun_torch_normalize_sysfs_temp_mc(raw, &norm_mc) == 0) {
                            *temp_mc_out = norm_mc;
                            closedir(dp);
                            return 0;
                        }
                        closedir(dp);
                        return -ERANGE;
                    }
                    closedir(dp);
                    return -EINVAL;
                }
                /* P4 -EIO hardening: do not bail before checking XRING O1 tz33 fallback */
                named_err = -EIO;
                break;
            }
        }
        closedir(dp);
    }

    /* Fallback to known XRING O1 tz33 if type scan did not find readable flash_therm */
    char tz33_p[384], tz33_v[32];
    snprintf(tz33_p, sizeof(tz33_p), "%s/class/thermal/thermal_zone33/temp", cfg->sysfs_root);
    if (read_small_text_nofollow(tz33_p, tz33_v, sizeof(tz33_v)) == 0) {
        char *ep = NULL;
        errno = 0;
        long raw = strtol(tz33_v, &ep, 10);
        if (errno == 0 && ep && ep != tz33_v && *ep == '\0') {
            int32_t norm_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
            if (dijun_torch_normalize_sysfs_temp_mc(raw, &norm_mc) == 0) {
                *temp_mc_out = norm_mc;
                return 0;
            }
            return -ERANGE;
        }
        return -EINVAL;
    }
    return named_err ? named_err : -ENOENT;
}

static void sleep_2ms_bounded(void) {
    struct timespec req = { 0, 2000000L };
    struct timespec rem = { 0, 0L };
    for (int i = 0; i < 4; ++i) {
        if (nanosleep(&req, &rem) == 0 || errno != EINTR) break;
        req = rem;
    }
}

static int acquire_torch_flock_bounded(const dijun_ctrl_cfg_t *cfg, int *out_lfd) {
    if (!cfg || !out_lfd) return -EINVAL;
    *out_lfd = -1;
    const char *lpath = cfg->torch_lock_path[0] ? cfg->torch_lock_path : "/data/vendor/dijun_torch.lock";
    /* Prefer 0664 so cross-UID CameraDaemon and dijun_ctrl_agent share the lock file.
     * Under caps=[] without CAP_DAC_OVERRIDE, a lock file created 0644 by another UID
     * rejects O_RDWR with EACCES; fall back to O_RDONLY (valid for BSD flock(2)) while
     * preserving O_NOFOLLOW, O_NONBLOCK (prevent FIFO hang), and fstat S_ISREG checks. */
    int fd = open(lpath, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0664);
    if (fd < 0 && (errno == EACCES || errno == EROFS)) {
        int saved_err = errno;
        fd = open(lpath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) {
            int fb_err = errno;
            if (fb_err == ELOOP || fb_err == EISDIR) return -ELOOP;
            return (fb_err == ENOENT) ? -saved_err : -fb_err;
        }
    }
    if (fd < 0) return (errno == EISDIR) ? -ELOOP : -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -ELOOP;
    }
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
            *out_lfd = fd;
            return 0;
        }
        if (errno == EINTR) continue;
        if (errno != EWOULDBLOCK && errno != EAGAIN) {
            int e = -errno;
            close(fd);
            return e;
        }
        struct timespec ts = { 0, 10000000L };
        (void)nanosleep(&ts, NULL);
    }
    close(fd);
    return -ETIMEDOUT;
}

static void release_torch_flock(int lfd) {
    if (lfd >= 0) {
        (void)flock(lfd, LOCK_UN);
        close(lfd);
    }
}

static int is_camera_active_for_torch(const char *vendor_dir) {
    char buf[64];
    int r = read_reg_file_in_dir_nofollow(vendor_dir, "camera_active.state", buf, sizeof(buf));
    if (r == -ENOENT) return 0;
    if (r < 0) return r;
    const char *p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    return (*p == '1') ? 1 : 0;
}

static int open_xrisp_flash_dir_verified(const char *sysfs_root, int *out_fdir_fd, int *has_dual_node_out) {
    if (!sysfs_root || !sysfs_root[0] || !out_fdir_fd) return -ENODEV;
    *out_fdir_fd = -1;
    if (has_dual_node_out) *has_dual_node_out = 0;

    int fd_xrisp = -1;
    int xrc = open_xrisp_dir_verified(sysfs_root, &fd_xrisp);
    if (xrc != 0) return xrc;
    int fd_flash = -1;
    int frc = open_subdir_nofollow_verified(fd_xrisp, "xrisp_flash",
                                            is_sysfs_root_path(sysfs_root), &fd_flash);
    close(fd_xrisp);
    if (frc != 0) return frc;

    static const char *const kNodes[3] = {
        "xrisp_flash_power",
        "xrisp_flash_torch_curr",
        "xrisp_flash_torch_en"
    };
    for (size_t i = 0U; i < 3U; ++i) {
        struct stat st;
        if (fstatat(fd_flash, kNodes[i], &st, AT_SYMLINK_NOFOLLOW) != 0) {
            int e = errno;
            close(fd_flash);
            return (e == ELOOP) ? -ELOOP : -ENODEV;
        }
        if (!S_ISREG(st.st_mode)) {
            close(fd_flash);
            return -ELOOP;
        }
    }
    struct stat dst;
    if (fstatat(fd_flash, "xrisp_flash_torch_dual_curr", &dst, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(dst.st_mode)) {
            close(fd_flash);
            return -ELOOP;
        }
        if (has_dual_node_out) *has_dual_node_out = 1;
    }
    *out_fdir_fd = fd_flash;
    return 0;
}

static int read_sysfs_first_pct_verified(const char *sysfs_root, const char *rel_path,
                                         int require_sysfs, uint32_t *out_pct) {
    if (!sysfs_root || !sysfs_root[0] || !rel_path || !rel_path[0] || !out_pct) return -EINVAL;
    *out_pct = 0U;
    if (require_sysfs) {
        int fd_root = open(sysfs_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd_root < 0) return -errno;
        int ok_root = verify_fd_is_sysfs(fd_root);
        close(fd_root);
        if (!ok_root) return -ELOOP;
    }
    char full[512];
    int fn = snprintf(full, sizeof(full), "%s/%s", sysfs_root, rel_path);
    if (fn <= 0 || (size_t)fn >= sizeof(full)) return -ENAMETOOLONG;
    int fd = open(full, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (require_sysfs && !verify_fd_is_sysfs(fd))) {
        close(fd);
        return -ELOOP;
    }
    char buf[128];
    size_t got = 0U;
    int truncated = 0;
    for (;;) {
        if (got >= sizeof(buf)) {
            truncated = 1;
            break;
        }
        ssize_t r = read(fd, buf + got, sizeof(buf) - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno ? -errno : -EIO;
            close(fd);
            return e;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (truncated || got == 0U || memchr(buf, '\0', got) != NULL) return -EBADMSG;
    char zbuf[129];
    memcpy(zbuf, buf, got);
    zbuf[got] = '\0';
    const char *p = zbuf;
    while (*p == ' ' || *p == '\t') p++;
    if (!(*p >= '0' && *p <= '9')) return -EINVAL;
    char *endp = NULL;
    errno = 0;
    unsigned long v = strtoul(p, &endp, 10);
    if (errno != 0 || endp == p ||
        (*endp != '\0' && !isspace((unsigned char)*endp)) ||
        v < 1UL || v > 100UL) {
        return -ERANGE;
    }
    *out_pct = (uint32_t)v;
    return 0;
}

static int read_sysfs_i64_verified(const char *sysfs_root, const char *rel_path,
                                   int require_sysfs, int64_t *out_val) {
    if (!sysfs_root || !sysfs_root[0] || !rel_path || !rel_path[0] || !out_val) return -EINVAL;
    if (require_sysfs) {
        int fd_root = open(sysfs_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd_root < 0) return -errno;
        int ok_root = verify_fd_is_sysfs(fd_root);
        close(fd_root);
        if (!ok_root) return -ELOOP;
    }
    char full[512];
    int fn = snprintf(full, sizeof(full), "%s/%s", sysfs_root, rel_path);
    if (fn <= 0 || (size_t)fn >= sizeof(full)) return -ENAMETOOLONG;
    int fd = open(full, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (require_sysfs && !verify_fd_is_sysfs(fd))) {
        close(fd);
        return -ELOOP;
    }
    char buf[64];
    size_t got = 0U;
    int truncated = 0;
    for (;;) {
        if (got >= sizeof(buf)) {
            truncated = 1;
            break;
        }
        ssize_t r = read(fd, buf + got, sizeof(buf) - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno ? -errno : -EIO;
            close(fd);
            return e;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (truncated || got == 0U || memchr(buf, '\0', got) != NULL) return -EBADMSG;
    char zbuf[65];
    memcpy(zbuf, buf, got);
    zbuf[got] = '\0';
    const char *p = zbuf;
    while (*p == ' ' || *p == '\t') p++;
    char *endp = NULL;
    errno = 0;
    long long v = strtoll(p, &endp, 10);
    if (errno != 0 || endp == p) return -EINVAL;
    while (*endp && isspace((unsigned char)*endp)) endp++;
    if (*endp != '\0') return -EINVAL;
    *out_val = (int64_t)v;
    return 0;
}

uint32_t dijun_ctrl_read_batt_health_pct(const dijun_ctrl_cfg_t *cfg) {
    if (!cfg || !cfg->sysfs_root[0]) return 0U;
    const int req_sysfs = is_sysfs_root_path(cfg->sysfs_root);
    uint32_t ui_soh = 0U;
    if (read_sysfs_first_pct_verified(cfg->sysfs_root, "class/xm_power/fg_master/ui_soh",
                                      req_sysfs, &ui_soh) == 0) {
        return ui_soh;
    }
    int64_t full_uah = 0, des_uah = 0;
    if (read_sysfs_i64_verified(cfg->sysfs_root, "class/power_supply/battery/charge_full",
                                req_sysfs, &full_uah) == 0 &&
        read_sysfs_i64_verified(cfg->sysfs_root, "class/power_supply/battery/charge_full_design",
                                req_sysfs, &des_uah) == 0 &&
        des_uah > 100000LL && full_uah > 0LL) {
        if (full_uah >= des_uah) return 100U;
        uint64_t uf = (uint64_t)full_uah;
        uint64_t ud = (uint64_t)des_uah;
        uint64_t hpct = (uf <= (UINT64_MAX - (ud / 2ULL)) / 100ULL)
                            ? ((uf * 100ULL + (ud / 2ULL)) / ud)
                            : (uf / (ud / 100ULL));
        if (hpct < 1ULL) hpct = 1ULL;
        if (hpct > 100ULL) hpct = 100ULL;
        return (uint32_t)hpct;
    }
    return 0U;
}

static int write_flash_node_at(int fdir_fd, const char *node, const char *payload,
                               int require_sysfs) {
    if (fdir_fd < 0 || !node || !payload) return -EINVAL;
    int fd = openat(fdir_fd, node, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -ELOOP;
    }
    if (require_sysfs && !verify_fd_is_sysfs(fd)) {
        close(fd);
        return -ELOOP;
    }
    size_t len = strlen(payload);
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, payload + off, len - off);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else {
            int e = (w < 0) ? -errno : -EIO;
            close(fd);
            return e;
        }
    }
    close(fd);
    return 0;
}

static int write_flash_node_cfg(const dijun_ctrl_cfg_t *cfg, int fdir_fd,
                                const char *node, const char *payload) {
    if (cfg && cfg->torch_write_node_hook) {
        return cfg->torch_write_node_hook(fdir_fd, node, payload, cfg->torch_write_node_hook_ctx);
    }
    return write_flash_node_at(fdir_fd, node, payload,
                               cfg ? is_sysfs_root_path(cfg->sysfs_root) : 0);
}

int dijun_ctrl_probe_torch_sysfs_wo_safe(const dijun_ctrl_cfg_t *cfg, int *has_dual_node_out) {
    if (!cfg) return -EINVAL;
    int fdir_fd = -1;
    int dual = 0;
    int rc = open_xrisp_flash_dir_verified(cfg->sysfs_root, &fdir_fd, &dual);
    if (rc != 0) return rc;
    /* P4 contract: xrisp_flash_{power,torch_curr,torch_en} have .show == NULL in XRING kernel
     * (read() returns -EIO). Strictly verify via fstatat/W_OK only; NEVER open O_RDONLY or read(). */
    static const char *const kWoNodes[3] = {
        "xrisp_flash_power",
        "xrisp_flash_torch_curr",
        "xrisp_flash_torch_en"
    };
    for (size_t i = 0U; i < 3U; ++i) {
        if (faccessat(fdir_fd, kWoNodes[i], W_OK, AT_SYMLINK_NOFOLLOW) != 0) {
            int e = errno ? -errno : -EACCES;
            close(fdir_fd);
            return e;
        }
    }
    close(fdir_fd);
    if (has_dual_node_out) *has_dual_node_out = dual;
    return 0;
}

int dijun_ctrl_is_expected_wo_sysfs_read_err(int err) {
    return (err == -EIO || err == EIO) ? 1 : 0;
}

static void read_current_boot_id_from(const char *path, char *out, size_t cap) {
    if (!out || cap < 2U) return;
    out[0] = '\0';
    const char *p = (path && path[0]) ? path : DIJUN_R4P10_BOOT_ID_PROC_PATH;
    int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t n = read(fd, out, cap - 1U);
    close(fd);
    if (n <= 0) { out[0] = '\0'; return; }
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' ')) {
        out[--n] = '\0';
    }
}

static void read_current_boot_id(char *out, size_t cap) {
    read_current_boot_id_from(DIJUN_R4P10_BOOT_ID_PROC_PATH, out, cap);
}

static void read_torch_hw_state(const char *vendor_dir, int *out_powered) {
    *out_powered = 0;
    char sbuf[256];
    if (read_reg_file_in_dir_nofollow(vendor_dir, "torch_hw.state", sbuf, sizeof(sbuf)) > 0) {
        long pw = 0;
        if (parse_kv_long(sbuf, "hw_powered", &pw) == 0 && pw != 0) {
            char cur_bid[64] = "", saved_bid[64] = "";
            read_current_boot_id(cur_bid, sizeof(cur_bid));
            if (cur_bid[0] != '\0') {
                if (parse_kv_line_str(sbuf, "boot_id", saved_bid, sizeof(saved_bid)) == 0 &&
                    strcmp(saved_bid, cur_bid) == 0) {
                    *out_powered = 1;
                }
            } else {
                *out_powered = 1;
            }
        }
    }
}

static int write_torch_states_locked(const char *vendor_dir, int powered,
                                     const dijun_torch_solution_t *sol) {
    char cur_bid[64] = "";
    read_current_boot_id(cur_bid, sizeof(cur_bid));
    char hbuf[320];
    int hn = snprintf(
        hbuf, sizeof(hbuf),
        "hw_powered=%d\nhw_level=%u\nhw_cct=%u\nhw_ma=%u\n"
        "hw_led1_ma=%u\nhw_led2_ma=%u\nhw_led1_reg=%u\nhw_led2_reg=%u\n"
        "boot_id=%s\n",
        powered ? 1 : 0, sol->level, sol->effective_cct, sol->eff_total_ma,
        sol->led1_ma, sol->led2_ma, (unsigned)sol->led1_reg, (unsigned)sol->led2_reg,
        cur_bid);
    if (hn <= 0 || (size_t)hn >= sizeof(hbuf)) return -ENOSPC;
    int rc = atomic_write_conf_nosymlink(vendor_dir, "torch_hw.state", hbuf, (size_t)hn);
    if (rc != 0) return rc;

    char cbuf[320];
    int cn = snprintf(
        cbuf, sizeof(cbuf),
        "torch_level=%u\ntorch_cct=%u\ntorch_ma=%u\n"
        "led1_ma=%u\nled2_ma=%u\nled1_reg=%u\nled2_reg=%u\n"
        "dual_cct_verified=%u\nthermal_state=%u\nmax_ma=500\n",
        sol->level, sol->effective_cct, sol->eff_total_ma,
        sol->led1_ma, sol->led2_ma, (unsigned)sol->led1_reg, (unsigned)sol->led2_reg,
        sol->dual_cct_verified, sol->thermal_state);
    if (cn <= 0 || (size_t)cn >= sizeof(cbuf)) return -ENOSPC;
    return atomic_write_conf_nosymlink(vendor_dir, "torch_state.conf", cbuf, (size_t)cn);
}

int dijun_ctrl_apply_torch_256(const dijun_ctrl_cfg_t *cfg,
                               uint32_t level_0_255, uint32_t cct_0_100,
                               dijun_torch_solution_t *sol_out,
                               char *err_out, size_t err_cap) {
    if (!cfg) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "配置上下文为空");
        return -EINVAL;
    }
    if (level_0_255 > DIJUN_TORCH_MAX_LEVEL || cct_0_100 > DIJUN_TORCH_MAX_CCT) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "手电筒挡位或色温超出安全范围");
        return -ERANGE;
    }

    uint32_t dual_verified = 0U, polarity = 0U;
    dijun_ctrl_read_torch_capability(cfg, &dual_verified, &polarity);
    int32_t flash_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
    if (dijun_ctrl_read_flash_therm_mc(cfg, &flash_mc) != 0) {
        flash_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
    }

    dijun_torch_solution_t sol;
    int src = dijun_torch_solve(level_0_255, cct_0_100, dual_verified, polarity, flash_mc, &sol);
    if (src != 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "手电筒电流求解失败");
        return src;
    }
    if (sol.eff_total_ma > DIJUN_TORCH_MAX_TOTAL_MA ||
        (sol.led1_ma + sol.led2_ma) > DIJUN_TORCH_MAX_TOTAL_MA) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "手电筒总电流超 500mA 硬红线已阻断");
        return -ERANGE;
    }
    if (sol_out) *sol_out = sol;

    int fdir_fd = -1, has_dual_node = 0;
    int frc = open_xrisp_flash_dir_verified(cfg->sysfs_root, &fdir_fd, &has_dual_node);
    if (frc != 0) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "%s",
                     (frc == -ELOOP)
                         ? "拒绝写入符号链接补光灯硬件节点 (ELOOP)"
                         : "未检测到 xrisp_flash 补光灯硬件节点 (Fail-Closed)");
        }
        return frc;
    }

    int lfd = -1;
    int lrc = acquire_torch_flock_bounded(cfg, &lfd);
    if (lrc != 0) {
        close(fdir_fd);
        if (err_out && err_cap) {
            if (lrc == -ELOOP) {
                snprintf(err_out, err_cap, "补光灯锁文件检测到符号链接 (ELOOP)");
            } else if (lrc == -ETIMEDOUT) {
                snprintf(err_out, err_cap, "等待补光灯互斥锁超时 (ETIMEDOUT)");
            } else {
                snprintf(err_out, err_cap, "获取补光灯互斥锁失败 (rc=%d)", lrc);
            }
        }
        return lrc;
    }

    int cam_act = is_camera_active_for_torch(cfg->vendor_dir);
    if (cam_act != 0) {
        release_torch_flock(lfd);
        close(fdir_fd);
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "%s",
                     (cam_act > 0) ? "相机正在占用闪光灯，手电筒已安全退让" : "相机状态文件异常 (Fail-Closed)");
        }
        return (cam_act > 0) ? -EBUSY : cam_act;
    }

    int hw_powered = 0;
    read_torch_hw_state(cfg->vendor_dir, &hw_powered);

    int rc = 0;
    if (sol.level == 0U || sol.eff_total_ma == 0U) {
        /* Shutoff order: disable LED bits BEFORE dropping power_cnt; NEVER write "0\n" to torch_curr.
         * P4 XRING SGM37864 -EIO hardening: store_torch_enable() performs an I2C register readback
         * (debug_leds_read) that returns -EIO/-EINVAL whenever power_cnt == 0 (already powered off).
         * Treat unpowered OFF -EIO/-EINVAL as idempotent OFF success, and if hw_powered was 1 still
         * drop xrisp_flash_power ("0\n") so power_cnt never leaks. */
        rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_torch_en", "1 0 2 0\n");
        if (!hw_powered && (rc == -EIO || rc == -EINVAL)) {
            rc = 0;
        } else if (hw_powered) {
            int en_rc = rc;
            int pwr_rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_power", "0\n");
            if (pwr_rc == 0) {
                hw_powered = 0;
                if (en_rc == -EIO || en_rc == -EINVAL) {
                    rc = 0;
                }
            } else if (en_rc == 0) {
                rc = pwr_rc;
            }
        }
        if (rc == 0) {
            (void)write_torch_states_locked(cfg->vendor_dir, hw_powered, &sol);
        } else if (err_out && err_cap) {
            snprintf(err_out, err_cap, "关闭手电筒硬件节点失败 (rc=%d)", rc);
        }
    } else {
        int powered_here = 0;
        int dropped_power = 0;
        if (!hw_powered) {
            rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_power", "1\n");
            if (rc == 0) {
                hw_powered = 1;
                powered_here = 1;
            }
        }
        char cbuf[32];
        char enbuf[24];
        snprintf(enbuf, sizeof(enbuf), "1 %u 2 %u\n", (unsigned)sol.led1_en, (unsigned)sol.led2_en);
        const char *curr_node = has_dual_node ? "xrisp_flash_torch_dual_curr" : "xrisp_flash_torch_curr";
        if (has_dual_node) {
            snprintf(cbuf, sizeof(cbuf), "%u %u\n", sol.led1_ma, sol.led2_ma);
        } else {
            snprintf(cbuf, sizeof(cbuf), "%u\n", sol.eff_total_ma);
        }
        if (rc == 0) {
            rc = write_flash_node_cfg(cfg, fdir_fd, curr_node, cbuf);
            /* Defense-in-depth with PlanC-7A kernel fix: immediately after writing
             * xrisp_flash_power="1\n", allow 1 bounded 2 ms retry on transient -EINVAL/-EAGAIN
             * without rewriting power="1\n" (prevents power_cnt leak). */
            if (powered_here && (rc == -EINVAL || rc == -EAGAIN)) {
                sleep_2ms_bounded();
                rc = write_flash_node_cfg(cfg, fdir_fd, curr_node, cbuf);
            }
            /* SGM37864 power_cnt contract (xrisp_flash_sgm37864_dev.c:147,173):
             * NEVER write xrisp_flash_power="1\n" while already powered (would atomically
             * increment power_cnt to 2 and leak power). Balance with power="0\n" FIRST;
             * only if power="0\n" succeeds may we re-power with "1\n" and retry once. */
            if (rc != 0 && !powered_here && hw_powered) {
                (void)write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_torch_en", "1 0 2 0\n");
                int off_rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_power", "0\n");
                if (off_rc == 0) {
                    hw_powered = 0;
                    dropped_power = 1;
                    int on_rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_power", "1\n");
                    if (on_rc == 0) {
                        hw_powered = 1;
                        powered_here = 1;
                        dropped_power = 0;
                        rc = write_flash_node_cfg(cfg, fdir_fd, curr_node, cbuf);
                    } else {
                        rc = on_rc;
                    }
                }
            }
        }
        if (rc == 0) {
            rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_torch_en", enbuf);
            if (powered_here && (rc == -EINVAL || rc == -EAGAIN)) {
                sleep_2ms_bounded();
                rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_torch_en", enbuf);
            }
            if (rc != 0 && !powered_here && hw_powered) {
                (void)write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_torch_en", "1 0 2 0\n");
                int off_rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_power", "0\n");
                if (off_rc == 0) {
                    hw_powered = 0;
                    dropped_power = 1;
                    int on_rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_power", "1\n");
                    if (on_rc == 0) {
                        hw_powered = 1;
                        powered_here = 1;
                        dropped_power = 0;
                        rc = write_flash_node_cfg(cfg, fdir_fd, curr_node, cbuf);
                        if (rc == 0) rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_torch_en", enbuf);
                    } else {
                        rc = on_rc;
                    }
                }
            }
        }
        if (rc != 0) {
            if (powered_here) {
                (void)write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_torch_en", "1 0 2 0\n");
                if (write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_power", "0\n") == 0) hw_powered = 0;
            }
            if (powered_here || dropped_power) {
                dijun_torch_solution_t off_sol;
                memset(&off_sol, 0, sizeof(off_sol));
                off_sol.dual_cct_verified = sol.dual_cct_verified;
                (void)write_torch_states_locked(cfg->vendor_dir, hw_powered, &off_sol);
            }
            if (err_out && err_cap) snprintf(err_out, err_cap, "写入手电筒硬件节点失败 (rc=%d)", rc);
        } else {
            (void)write_torch_states_locked(cfg->vendor_dir, 1, &sol);
        }
    }

    release_torch_flock(lfd);
    close(fdir_fd);
    return rc;
}

/* ==================== Oneshot Privacy Trigger (Bounded Timeout) & Advanced Reboot ==================== */

static int privacy_dir_ready_nosymlink(const char *dir_path) {
    if (!dir_path || !dir_path[0]) return 0;
    struct stat st;
    if (lstat(dir_path, &st) != 0) return 0;
    return S_ISDIR(st.st_mode) ? 1 : 0;
}

static int run_oneshot_privacy_apply_bounded(const dijun_ctrl_cfg_t *cfg,
                                             int *degraded_out,
                                             int *rollback_failed_out,
                                             char *msg_out, size_t msg_cap) {
    if (degraded_out) *degraded_out = 0;
    if (rollback_failed_out) *rollback_failed_out = 0;
    char st_path[320];
    char lock_path[320];
    lock_path[0] = '\0';
    int use_dedicated_dir = (!cfg->privacy_apply_hook &&
                             cfg->privacy_state_dir[0] &&
                             strcmp(cfg->privacy_state_dir, cfg->vendor_dir) != 0 &&
                             privacy_dir_ready_nosymlink(cfg->privacy_state_dir));
    if (use_dedicated_dir) {
        snprintf(st_path, sizeof(st_path), "%s/privacy_state.conf", cfg->privacy_state_dir);
        snprintf(lock_path, sizeof(lock_path), "%s/privacy_apply.lock", cfg->privacy_state_dir);
    } else {
        snprintf(st_path, sizeof(st_path), "%s/privacy_state.conf", cfg->vendor_dir);
    }
    if (cfg->privacy_apply_hook) {
        int hrc = cfg->privacy_apply_hook(st_path, msg_out, msg_cap, cfg->privacy_apply_hook_ctx);
        if (hrc == 2) {
            if (degraded_out) *degraded_out = 1;
            return 2;
        }
        if (hrc == 3) {
            if (degraded_out) *degraded_out = 1;
            if (rollback_failed_out) *rollback_failed_out = 1;
            return 3;
        }
        if (hrc != 0 && degraded_out) *degraded_out = 1;
        return hrc;
    }
    const char *bin = cfg->privacy_apply_bin[0] ? cfg->privacy_apply_bin : "/vendor/bin/dijun_privacy_apply";
    const char *rules = cfg->privacy_rules_path[0] ? cfg->privacy_rules_path : "/vendor/etc/dijun/privacy_rules_130.conf";
    uint32_t timeout_ms = cfg->privacy_timeout_ms ? cfg->privacy_timeout_ms : 15000U;

    pid_t pid = fork();
    if (pid < 0) {
        if (degraded_out) *degraded_out = 1;
        return -errno;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            (void)dup2(dn, STDIN_FILENO);
            (void)dup2(dn, STDOUT_FILENO);
            (void)dup2(dn, STDERR_FILENO);
            if (dn > STDERR_FILENO) close(dn);
        }
        char *argv[10];
        int ai = 0;
        argv[ai++] = (char *)bin;
        argv[ai++] = (char *)"--apply";
        argv[ai++] = (char *)"--rules";
        argv[ai++] = (char *)rules;
        argv[ai++] = (char *)"--state";
        argv[ai++] = st_path;
        if (lock_path[0]) {
            argv[ai++] = (char *)"--lock-file";
            argv[ai++] = lock_path;
        }
        argv[ai] = NULL;
        execv(bin, argv);
        _exit(127);
    }
    (void)setpgid(pid, pid);

    uint64_t deadline = mono_ms_now() + (uint64_t)timeout_ms;
    int st = 0;
    for (;;) {
        pid_t wr = waitpid(pid, &st, WNOHANG);
        if (wr == pid) break;
        if (wr < 0) {
            if (errno == EINTR) continue;
            if (degraded_out) *degraded_out = 1;
            return -errno;
        }
        uint64_t now = mono_ms_now();
        if (now >= deadline) {
            (void)kill(-pid, SIGKILL);
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
            if (degraded_out) *degraded_out = 1;
            if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "隐私执行器超时已强制终止 (ETIMEDOUT)");
            return -ETIMEDOUT;
        }
        struct timespec ts = { 0, 10000000L }; /* 10 ms */
        (void)nanosleep(&ts, NULL);
    }
    if (WIFEXITED(st)) {
        int ec = WEXITSTATUS(st);
        if (ec == 0) {
            if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "双栈隐私规则已原子刷新");
            return 0;
        }
        if (ec == 2) {
            if (degraded_out) *degraded_out = 1;
            if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "隐私规则已降级生效 (部分动态包 UID 未解析)");
            return 2;
        }
        if (ec == 3) {
            if (degraded_out) *degraded_out = 1;
            if (rollback_failed_out) *rollback_failed_out = 1;
            if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "双栈隐私规则提交失败且回滚未完全恢复，防火墙链需重试修复");
            return 3;
        }
    }
    if (degraded_out) *degraded_out = 1;
    if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "隐私执行器返回异常状态，原有链已保护或回滚");
    return -EIO;
}

static int djbc_pread_exact_local(int fd, uint8_t *buf, size_t len, off_t off) {
    size_t got = 0U;
    while (got < len) {
        ssize_t r = pread(fd, buf + got, len - got, off + (off_t)got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (r == 0) return -EIO;
        got += (size_t)r;
    }
    return 0;
}

static int djbc_pwrite_exact_local(int fd, const uint8_t *buf, size_t len, off_t off) {
    size_t sent = 0U;
    while (sent < len) {
        ssize_t w = pwrite(fd, buf + sent, len - sent, off + (off_t)sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (w == 0) return -EIO;
        sent += (size_t)w;
    }
    return 0;
}

typedef enum {
    DJBC_REVOKE_OK = 0,
    DJBC_REVOKE_ALREADY_CONSUMED = 1,
    DJBC_REVOKE_FOREIGN = 2,
    DJBC_REVOKE_IO_ERROR = 3
} djbc_revoke_status_t;

/* P1-20: On reboot dispatch failure, inspect misc+0x1000 and revoke ONLY if it still
 * carries our exact unconsumed DJBC request (same target_mode, same nonce, empty ota_pkg_path).
 * Verify post-fsync readback is all-zero; NEVER report revoked/consumed on I/O failure. */
static int djbc_revoke_owned_oneshot(const char *misc_path,
                                     uint32_t expected_mode,
                                     uint32_t expected_nonce,
                                     djbc_revoke_status_t *status_out) {
    if (status_out) *status_out = DJBC_REVOKE_IO_ERROR;
    const char *path = (misc_path && misc_path[0]) ? misc_path : DJBC_MISC_DEFAULT_PATH;
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return -errno;

    uint8_t raw[DJBC_BLOCK_SIZE];
    int rc = djbc_pread_exact_local(fd, raw, sizeof(raw), (off_t)DJBC_MISC_OFFSET);
    if (rc != 0) {
        close(fd);
        return rc;
    }

    djbc_block_t blk;
    int urc = djbc_unpack_block(raw, &blk);
    if (urc == 0) {
        close(fd);
        if (status_out) *status_out = DJBC_REVOKE_ALREADY_CONSUMED;
        return 0;
    }
    if (urc == 1 &&
        blk.target_mode == expected_mode &&
        blk.nonce == expected_nonce &&
        blk.ota_pkg_path[0] == '\0') {
        uint8_t zero_blk[DJBC_BLOCK_SIZE];
        memset(zero_blk, 0, sizeof(zero_blk));
        rc = djbc_pwrite_exact_local(fd, zero_blk, sizeof(zero_blk), (off_t)DJBC_MISC_OFFSET);
        if (rc == 0 && fsync(fd) != 0) rc = -errno;
        if (rc == 0) {
            uint8_t verify_raw[DJBC_BLOCK_SIZE];
            rc = djbc_pread_exact_local(fd, verify_raw, sizeof(verify_raw), (off_t)DJBC_MISC_OFFSET);
            if (rc == 0 && memcmp(verify_raw, zero_blk, sizeof(zero_blk)) != 0) {
                rc = -EIO;
            }
        }
        close(fd);
        if (rc == 0) {
            if (status_out) *status_out = DJBC_REVOKE_OK;
            return 0;
        }
        if (status_out) *status_out = DJBC_REVOKE_IO_ERROR;
        return rc;
    }
    close(fd);
    if (status_out) *status_out = DJBC_REVOKE_FOREIGN;
    return 0;
}

static int dispatch_system_reboot_cmd(const dijun_ctrl_cfg_t *cfg, const char *reboot_arg,
                                      char *msg_out, size_t msg_cap) {
    if (cfg->reboot_hook) {
        return cfg->reboot_hook(reboot_arg, msg_out, msg_cap, cfg->reboot_hook_ctx);
    }
    const char *pbin = cfg->param_bin[0] ? cfg->param_bin : "/system/bin/param";
    char pval[64];
    if (strcmp(reboot_arg, "shutdown") == 0) {
        snprintf(pval, sizeof(pval), "shutdown");
    } else if (strcmp(reboot_arg, "bootloader") == 0) {
        snprintf(pval, sizeof(pval), "reboot,bootloader");
    } else {
        snprintf(pval, sizeof(pval), "reboot");
    }
    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            (void)dup2(dn, STDIN_FILENO);
            (void)dup2(dn, STDOUT_FILENO);
            (void)dup2(dn, STDERR_FILENO);
            if (dn > STDERR_FILENO) close(dn);
        }
        char *const argv[] = { (char *)pbin, (char *)"set", (char *)"ohos.startup.powerctrl", pval, NULL };
        execv(pbin, argv);
        _exit(127);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR) return -errno;
    }
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "powerctrl=%s", pval);
        return 0;
    }
    if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "调用电源控制参数失败");
    return -EIO;
}

/* Topic 2 & P1-20 hard contract:
 *   - Recovery / Fastbootd: write misc+0x1000 DJBC(mode=1|2) then standard reboot;
 *     if reboot dispatch fails, immediately verify & revoke ONLY our owned unconsumed DJBC!
 *   - Bootloader: MUST NEVER open/write misc or DJBC! Direct DoRebootExt("bootloader")
 *     -> ohos.startup.powerctrl="reboot,bootloader" -> LINUX_REBOOT_CMD_RESTART2("bootloader").
 *   - Explicit user confirmation (confirmed == 1) is mandatory. */
int dijun_ctrl_exec_power_action(const dijun_ctrl_cfg_t *cfg,
                                 const char *action, int confirmed,
                                 int *wrote_djbc_out,
                                 char *msg_out, size_t msg_cap) {
    if (wrote_djbc_out) *wrote_djbc_out = 0;
    if (!cfg || !action || !action[0]) {
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "电源动作参数无效");
        return -EINVAL;
    }
    if (confirmed != 1) {
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "未完成二次确认，拒绝执行电源操作");
        return -EACCES;
    }

    if (strcmp(action, "shutdown") == 0) {
        return dispatch_system_reboot_cmd(cfg, "shutdown", msg_out, msg_cap);
    }
    if (strcmp(action, "reboot") == 0) {
        return dispatch_system_reboot_cmd(cfg, "user_requested", msg_out, msg_cap);
    }
    if (strcmp(action, "bootloader") == 0) {
        /* HARD REDLINE: NEVER touch misc / DJBC for Bootloader reboot! */
        return dispatch_system_reboot_cmd(cfg, "bootloader", msg_out, msg_cap);
    }
    if (strcmp(action, "recovery") == 0 || strcmp(action, "fastbootd") == 0) {
        static uint32_t g_djbc_nonce_seq = 0U;
        uint32_t mode = (strcmp(action, "recovery") == 0) ? DJBC_MODE_RECOVERY : DJBC_MODE_FASTBOOTD;
        uint32_t seq = __atomic_add_fetch(&g_djbc_nonce_seq, 1U, __ATOMIC_RELAXED);
        uint32_t nonce = (((uint32_t)(mono_ms_now() & 0xFFFFULL)) << 16U) ^
                         (seq & 0xFFFFU) ^
                         ((uint32_t)getpid() * 2654435761U);
        if (nonce == 0U) nonce = 1U;
        char derr[160] = "";
        int drc = djbc_write_oneshot(cfg->misc_path, mode, "", nonce, derr, sizeof(derr));
        if (drc != 0) {
            if (msg_out && msg_cap) {
                snprintf(msg_out, msg_cap, "%s", derr[0] ? derr : "写入 DJBC 引导块失败");
            }
            return -EIO;
        }
        char rmsg[128] = "";
        int rrc = dispatch_system_reboot_cmd(cfg, "user_requested", rmsg, sizeof(rmsg));
        if (rrc != 0) {
            djbc_revoke_status_t rstat = DJBC_REVOKE_IO_ERROR;
            int rev_rc = djbc_revoke_owned_oneshot(cfg->misc_path, mode, nonce, &rstat);
            if (rev_rc != 0 || rstat == DJBC_REVOKE_IO_ERROR) {
                /* Honest P1-20 reporting: DJBC remains armed on misc until cleared */
                if (wrote_djbc_out) *wrote_djbc_out = 1;
                if (msg_out && msg_cap) {
                    snprintf(msg_out, msg_cap,
                             "%s (撤销 DJBC 失败 rc=%d，misc+0x1000 仍残留未消费引导请求)",
                             rmsg[0] ? rmsg : "系统重启调用失败",
                             (rev_rc != 0) ? rev_rc : -EIO);
                }
                return rrc;
            }
            if (wrote_djbc_out) *wrote_djbc_out = 0;
            if (msg_out && msg_cap) {
                const char *rdesc = (rstat == DJBC_REVOKE_OK)
                                        ? "已撤销本次未消费 DJBC 引导请求"
                                        : ((rstat == DJBC_REVOKE_ALREADY_CONSUMED)
                                               ? "DJBC 引导块已被消费清空"
                                               : "DJBC 已被更新为新请求，未覆写他人引导请求");
                snprintf(msg_out, msg_cap, "%s (%s)",
                         rmsg[0] ? rmsg : "系统重启调用失败", rdesc);
            }
            return rrc;
        }
        if (wrote_djbc_out) *wrote_djbc_out = 1;
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "%s", rmsg);
        return 0;
    }

    if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "未知电源动作目标");
    return -EINVAL;
}

/* ==================== Package Path & OTA Validation ==================== */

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
        if (realpath(cfg->pkg_allowed_root, real_allow) && path_is_under_root(rp, real_allow)) {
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
    size_t len = 0U;
    for (size_t i = 0U; outbuf[i]; ++i) {
        if (outbuf[i] == '\n' || outbuf[i] == '\r') outbuf[i] = ' ';
        len = i + 1U;
    }
    while (len > 0U && (outbuf[len - 1U] == ' ' || outbuf[len - 1U] == '\t')) {
        outbuf[--len] = '\0';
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
            (char *)cfg->pkg_installer_bin, (char *)"--in", (char *)resolved_path, NULL
        };
        execv(cfg->pkg_installer_bin, argv);
        _exit(127);
    }

    (void)setpgid(pid, pid);
    close(pfd[1]);
    char outbuf[512];
    memset(outbuf, 0, sizeof(outbuf));
    size_t keep_cap = (msg_cap >= 2U && msg_cap < sizeof(outbuf)) ? msg_cap : sizeof(outbuf);
    size_t got = 0U;
    uint64_t deadline = mono_ms_now() + (cfg->install_timeout_ms ? cfg->install_timeout_ms : 115000U);
    int pipe_open = 1, child_reaped = 0, timed_out = 0, st = 0;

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
        if (now >= deadline) { timed_out = 1; break; }
        uint64_t rem_u64 = deadline - now;
        if (pipe_open) {
            int rem = (int)((rem_u64 > 50ULL) ? 50ULL : rem_u64);
            struct pollfd pf = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
            int pr = poll(&pf, 1U, rem);
            if (pr > 0 && (pf.revents & (POLLIN | POLLHUP | POLLERR))) {
                char chunk[256];
                for (int burst = 0; burst < 64; ++burst) {
                    ssize_t r = read(pfd[0], chunk, sizeof(chunk));
                    if (r > 0) append_tail_bounded(outbuf, keep_cap, &got, chunk, (size_t)r);
                    else if (r == 0) { close(pfd[0]); pipe_open = 0; break; }
                    else if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    else if (errno == EINTR) continue;
                    else { close(pfd[0]); pipe_open = 0; break; }
                }
            }
        } else {
            int step = (int)((rem_u64 > 20ULL) ? 20ULL : rem_u64);
            (void)poll(NULL, 0U, step);
        }
    }
    if (pipe_open) close(pfd[0]);
    if (!child_reaped) {
        if (timed_out) { (void)kill(-pid, SIGKILL); (void)kill(pid, SIGKILL); }
        while (waitpid(pid, &st, 0) < 0) { if (errno != EINTR) break; }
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
    if ((WIFEXITED(st) && WEXITSTATUS(st) == 4) ||
        strstr(outbuf, "CONTAINER_NOT_RUNNING") != NULL) {
        snprintf(msg_out, msg_cap, "%s",
                 outbuf[0] ? outbuf
                           : "CONTAINER_NOT_RUNNING: 安卓方案容器未启动，请先开启容器后再安装 APK");
        return -ENODEV;
    }
    snprintf(msg_out, msg_cap, "%s", outbuf[0] ? outbuf : "直装器执行失败");
    return -EIO;
}

/* ==================== Socket Setup (ZERO chmod/fchmod) ==================== */

static pthread_mutex_t g_f2f3_umask_mtx = PTHREAD_MUTEX_INITIALIZER;

/* ==================== F-2/F-3 Allowlisted Custom LUT Control (Enforcing=1) ==================== */

#define DIJUN_F2F3_RAW_COLORCUBE_BYTES (64ULL * 64ULL * 64ULL * 3ULL) /* 786,432 B RGB24 */
#define DIJUN_F2F3_MAX_CUBE_BYTES      (8ULL * 1024ULL * 1024ULL)
#define DIJUN_F2F3_BAK_FILENAME        ".uf_gray_f2f3_hald8_color.bak"
#define DIJUN_F2F3_ABSENT_FILENAME     ".uf_gray_f2f3_hald8_color.absent"

static const char *const kAllowedF2F3Presets[] = {
    "open_warm_editorial",
    "open_cool_cinema",
    "open_neutral_baseline",
};

static int contains_wmfw_ci(const char *s) {
    if (!s) return 0;
    for (const char *p = s; p[0] && p[1] && p[2] && p[3]; ++p) {
        if (tolower((unsigned char)p[0]) == 'w' &&
            tolower((unsigned char)p[1]) == 'm' &&
            tolower((unsigned char)p[2]) == 'f' &&
            tolower((unsigned char)p[3]) == 'w') {
            return 1;
        }
    }
    return 0;
}

static int find_f2f3_preset_idx(const char *preset) {
    if (!preset || !preset[0]) return -1;
    for (size_t i = 0U; i < sizeof(kAllowedF2F3Presets) / sizeof(kAllowedF2F3Presets[0]); ++i) {
        if (strcmp(preset, kAllowedF2F3Presets[i]) == 0) return (int)i;
    }
    return -1;
}

int dijun_ctrl_parse_f2f3_lut_req(const char *payload,
                                  dijun_f2f3_lut_req_t *out_req,
                                  char *err_out, size_t err_cap) {
    if (err_out && err_cap > 0U) err_out[0] = '\0';
    if (!payload || !out_req) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "F-2/F-3 LUT 请求为空");
        return -EINVAL;
    }
    memset(out_req, 0, sizeof(*out_req));
    out_req->default_style = -1;

    size_t plen = strlen(payload);
    if (plen == 0U || plen > 512U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "F-2/F-3 LUT 请求长度越界");
        return -EINVAL;
    }
    for (size_t i = 0U; i < plen; ++i) {
        unsigned char c = (unsigned char)payload[i];
        if ((c < 0x20U && c != '\n') || c == 0x7FU ||
            c == ';' || c == '|' || c == '&' || c == '`' || c == '$' ||
            c == '<' || c == '>' || c == '\'' || c == '"') {
            if (err_out && err_cap) snprintf(err_out, err_cap, "F-2/F-3 LUT 请求包含非法控制或命令字符");
            return -EINVAL;
        }
        if (c == '/' || c == '\\') {
            if (err_out && err_cap) snprintf(err_out, err_cap, "F-2/F-3 LUT 请求禁止路径分隔符");
            return -EACCES;
        }
    }
    if (strstr(payload, "..") != NULL) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "F-2/F-3 LUT 请求禁止目录穿越");
        return -EACCES;
    }
    if (contains_wmfw_ci(payload)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "严格禁止触碰或引用 .wmfw 喇叭保护固件");
        return -EACCES;
    }

    int seen_action = 0, seen_preset = 0, seen_format = 0, seen_style = 0;
    const char *p = payload;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0U) {
            const char *eq = (const char *)memchr(p, '=', llen);
            if (!eq || eq == p || (size_t)(eq - p) >= llen - 1U) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "F-2/F-3 LUT 请求必须为 key=value 格式");
                return -EINVAL;
            }
            size_t klen = (size_t)(eq - p);
            const char *val = eq + 1;
            size_t vlen = llen - (klen + 1U);

            if (klen == 6U && memcmp(p, "action", 6U) == 0) {
                if (seen_action) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "重复 action 键");
                    return -EINVAL;
                }
                if (vlen >= sizeof(out_req->action)) return -EINVAL;
                memcpy(out_req->action, val, vlen);
                out_req->action[vlen] = '\0';
                seen_action = 1;
            } else if (klen == 6U && memcmp(p, "preset", 6U) == 0) {
                if (seen_preset) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "重复 preset 键");
                    return -EINVAL;
                }
                if (vlen >= sizeof(out_req->preset)) return -EINVAL;
                memcpy(out_req->preset, val, vlen);
                out_req->preset[vlen] = '\0';
                seen_preset = 1;
            } else if (klen == 6U && memcmp(p, "format", 6U) == 0) {
                if (seen_format) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "重复 format 键");
                    return -EINVAL;
                }
                if (vlen >= sizeof(out_req->lut_format)) return -EINVAL;
                memcpy(out_req->lut_format, val, vlen);
                out_req->lut_format[vlen] = '\0';
                seen_format = 1;
            } else if (klen == 13U && memcmp(p, "default_style", 13U) == 0) {
                if (seen_style) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "重复 default_style 键");
                    return -EINVAL;
                }
                if (vlen != 1U || val[0] < '0' || val[0] > '3') {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "default_style 超出 [0,3] 范围");
                    return -ERANGE;
                }
                out_req->default_style = (int)(val[0] - '0');
                seen_style = 1;
            } else {
                if (err_out && err_cap) snprintf(err_out, err_cap, "包含未授权的 F-2/F-3 LUT 控制字段");
                return -EINVAL;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }

    /* Allow shorthand "preset=rollback" when action is omitted */
    if (!seen_action && seen_preset && strcmp(out_req->preset, "rollback") == 0) {
        snprintf(out_req->action, sizeof(out_req->action), "rollback");
        out_req->preset[0] = '\0';
        seen_action = 1;
        seen_preset = 0;
    }

    if (!seen_action) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "缺少白名单 action 字段");
        return -EINVAL;
    }

    if (strcmp(out_req->action, "enable") == 0) {
        if (!seen_preset || find_f2f3_preset_idx(out_req->preset) < 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "预设名不在 F-2/F-3 白名单内");
            return -EACCES;
        }
        if (!seen_format) {
            snprintf(out_req->lut_format, sizeof(out_req->lut_format), "cube");
        } else if (strcmp(out_req->lut_format, "cube") != 0 &&
                   strcmp(out_req->lut_format, "raw") != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "format 仅支持 cube 或 raw");
            return -EINVAL;
        }
    } else if (strcmp(out_req->action, "rollback") == 0 ||
               strcmp(out_req->action, "status") == 0) {
        if (seen_preset && out_req->preset[0] != '\0') {
            if (err_out && err_cap) snprintf(err_out, err_cap, "rollback/status 不允许携带 preset 字段");
            return -EINVAL;
        }
        if (seen_format || seen_style) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "rollback/status 不允许携带额外参数");
            return -EINVAL;
        }
    } else {
        if (err_out && err_cap) snprintf(err_out, err_cap, "未知 action，仅支持 enable/rollback/status");
        return -EACCES;
    }
    return 0;
}

static int atomic_write_regular_0644_at(int dfd, const char *filename,
                                        const void *data, size_t data_len) {
    if (dfd < 0 || !filename || !filename[0] || (!data && data_len > 0U)) return -EINVAL;
    if (strchr(filename, '/') != NULL || strstr(filename, "..") != NULL ||
        contains_wmfw_ci(filename)) {
        return -EACCES;
    }

    struct stat existing;
    if (fstatat(dfd, filename, &existing, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(existing.st_mode)) return -ELOOP;
    } else if (errno != ENOENT) {
        return -errno;
    }

    char tmp_name[128];
    static uint32_t g_f2f3_tmp_seq = 0U;
    uint32_t seq = __atomic_fetch_add(&g_f2f3_tmp_seq, 1U, __ATOMIC_RELAXED);
    int tn = snprintf(tmp_name, sizeof(tmp_name), ".%s.f23tmp.%ld.%u",
                      filename, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) return -ENAMETOOLONG;

    /* Localized umask(0022) guarantees exact 0644 without chmod/fchmod even under caller umask 0077/0027. */
    pthread_mutex_lock(&g_f2f3_umask_mtx);
    mode_t prev_um = umask(0022);
    int tfd = openat(dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    int saved_open_err = (tfd < 0) ? errno : 0;
    (void)umask(prev_um);
    pthread_mutex_unlock(&g_f2f3_umask_mtx);
    if (tfd < 0) return -saved_open_err;

    size_t off = 0U;
    const uint8_t *bp = (const uint8_t *)data;
    while (off < data_len) {
        ssize_t w = write(tfd, bp + off, data_len - off);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else {
            int e = (w < 0) ? -errno : -EIO;
            close(tfd);
            (void)unlinkat(dfd, tmp_name, 0);
            return e;
        }
    }
    if (fsync(tfd) != 0) {
        int e = -errno;
        close(tfd);
        (void)unlinkat(dfd, tmp_name, 0);
        return e;
    }
    struct stat tst;
    if (fstat(tfd, &tst) != 0 || !S_ISREG(tst.st_mode) || (tst.st_mode & 0777U) != 0644U) {
        close(tfd);
        (void)unlinkat(dfd, tmp_name, 0);
        return -EPERM;
    }
    close(tfd);

    /* Re-verify destination is still not a symlink right before atomic rename */
    if (fstatat(dfd, filename, &existing, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(existing.st_mode)) {
        (void)unlinkat(dfd, tmp_name, 0);
        return -ELOOP;
    }
    if (renameat(dfd, tmp_name, dfd, filename) != 0) {
        int e = -errno;
        (void)unlinkat(dfd, tmp_name, 0);
        return e;
    }
    (void)fsync(dfd);
    return 0;
}

static int validate_cube_header_buf(const uint8_t *buf, size_t len) {
    size_t lim = (len < 8192U) ? len : 8192U;
    const char *s = (const char *)buf;
    size_t i = 0U;
    while (i < lim) {
        size_t ls = i;
        while (i < lim && s[i] != '\n') ++i;
        size_t ll = i - ls;
        if (i < lim && s[i] == '\n') ++i;
        while (ll > 0U && (s[ls] == ' ' || s[ls] == '\t')) { ls++; ll--; }
        if (ll >= 14U && memcmp(s + ls, "LUT_3D_SIZE", 11U) == 0 &&
            (s[ls + 11U] == ' ' || s[ls + 11U] == '\t')) {
            size_t j = ls + 12U;
            while (j < ls + ll && (s[j] == ' ' || s[j] == '\t')) ++j;
            if (j + 2U <= ls + ll && s[j] == '6' && s[j + 1U] == '4') {
                size_t k = j + 2U;
                while (k < ls + ll && (s[k] == ' ' || s[k] == '\t' || s[k] == '\r')) ++k;
                if (k == ls + ll) return 0;
            }
        }
    }
    return -EINVAL;
}

static int inspect_lut_regular_fd(int fd, int is_raw, uint64_t *out_size) {
    struct stat st;
    if (fstat(fd, &st) != 0) return -errno;
    if (!S_ISREG(st.st_mode)) return -ELOOP;
    uint64_t sz = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
    if (is_raw) {
        if (sz != DIJUN_F2F3_RAW_COLORCUBE_BYTES) return -EINVAL;
    } else {
        if (sz < 64ULL || sz > DIJUN_F2F3_MAX_CUBE_BYTES) return -EINVAL;
        uint8_t hdr[8192];
        size_t want = (sz < sizeof(hdr)) ? (size_t)sz : sizeof(hdr);
        size_t got = 0U;
        while (got < want) {
            ssize_t r = pread(fd, hdr + got, want - got, (off_t)got);
            if (r > 0) got += (size_t)r;
            else if (r < 0 && errno == EINTR) continue;
            else break;
        }
        if (got < 14U || validate_cube_header_buf(hdr, got) != 0) return -EINVAL;
    }
    if (out_size) *out_size = sz;
    return 0;
}

static int stage_or_verify_f2f3_lut_asset(const dijun_ctrl_cfg_t *cfg,
                                          int vdfd,
                                          const char *preset,
                                          int is_raw,
                                          char *lut_fname_out, size_t lut_fname_cap) {
    const char *ext = is_raw ? "raw" : "cube";
    int fn_n = snprintf(lut_fname_out, lut_fname_cap, "uf_gray_%s.%s", preset, ext);
    if (fn_n <= 0 || (size_t)fn_n >= lut_fname_cap) return -ENAMETOOLONG;
    if (contains_wmfw_ci(lut_fname_out)) return -EACCES;

    {
        pthread_mutex_lock(&g_f2f3_umask_mtx);
        mode_t prev_um = umask(0022);
        int mrc = mkdirat(vdfd, "custom_luts", 0755);
        int merr = (mrc != 0) ? errno : 0;
        (void)umask(prev_um);
        pthread_mutex_unlock(&g_f2f3_umask_mtx);
        if (mrc != 0 && merr != EEXIST) {
            return -merr;
        }
    }
    int cldfd = openat(vdfd, "custom_luts", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cldfd < 0) return (errno == ENOTDIR) ? -ELOOP : -errno;

    /* 1. If asset already staged in custom_luts/, verify non-symlink regular file, world-readable mode, and header/size */
    int existing_fd = openat(cldfd, lut_fname_out, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (existing_fd >= 0) {
        struct stat est;
        int vrc = (fstat(existing_fd, &est) != 0) ? -errno :
                  (!S_ISREG(est.st_mode) ? -ELOOP :
                   (((est.st_mode & 0444U) != 0444U) ? -EPERM : 0));
        if (vrc == 0) vrc = inspect_lut_regular_fd(existing_fd, is_raw, NULL);
        close(existing_fd);
        if (vrc == 0) {
            close(cldfd);
            return 0;
        }
        /* Reject symlink / FIFO / unreadable / corrupt pre-existing file Fail-Closed */
        close(cldfd);
        return vrc;
    } else if (errno != ENOENT) {
        int e = -errno;
        close(cldfd);
        return e;
    }

    /* 2. Otherwise copy atomically from configured RO f2f3_overlay_dir (strict O_NOFOLLOW) */
    if (!cfg->f2f3_overlay_dir[0]) {
        close(cldfd);
        return -ENOENT;
    }
    int odfd = open(cfg->f2f3_overlay_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (odfd < 0) {
        int e = (errno == ENOTDIR) ? -ELOOP : -errno;
        close(cldfd);
        return e;
    }
    char src_name[96];
    int sn = is_raw
        ? snprintf(src_name, sizeof(src_name), "%s_colorcube_rgb24.raw", preset)
        : snprintf(src_name, sizeof(src_name), "%s.cube", preset);
    if (sn <= 0 || (size_t)sn >= sizeof(src_name) || contains_wmfw_ci(src_name)) {
        close(odfd);
        close(cldfd);
        return -EACCES;
    }
    int sfd = openat(odfd, src_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    close(odfd);
    if (sfd < 0) {
        int e = -errno;
        close(cldfd);
        return e;
    }
    uint64_t sz = 0ULL;
    int irc = inspect_lut_regular_fd(sfd, is_raw, &sz);
    if (irc != 0 || sz == 0ULL || sz > DIJUN_F2F3_MAX_CUBE_BYTES) {
        close(sfd);
        close(cldfd);
        return (irc != 0) ? irc : -EINVAL;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) {
        close(sfd);
        close(cldfd);
        return -ENOMEM;
    }
    size_t got = 0U;
    while (got < (size_t)sz) {
        ssize_t r = read(sfd, buf + got, (size_t)sz - got);
        if (r > 0) got += (size_t)r;
        else if (r < 0 && errno == EINTR) continue;
        else break;
    }
    close(sfd);
    if (got != (size_t)sz) {
        free(buf);
        close(cldfd);
        return -EIO;
    }
    int wrc = atomic_write_regular_0644_at(cldfd, lut_fname_out, buf, got);
    free(buf);
    close(cldfd);
    return wrc;
}

static ssize_t read_regular_text_at(int dfd, const char *filename, char *out, size_t cap) {
    if (!out || cap < 2U) return -EINVAL;
    out[0] = '\0';
    int fd = openat(dfd, filename, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -ELOOP;
    }
    size_t got = 0U;
    while (got < cap - 1U) {
        ssize_t r = read(fd, out + got, cap - 1U - got);
        if (r > 0) got += (size_t)r;
        else if (r == 0) break;
        else if (errno == EINTR) continue;
        else { int e = -errno; close(fd); out[0] = '\0'; return e; }
    }
    close(fd);
    out[got] = '\0';
    return (ssize_t)got;
}

static int open_optional_shared_hald8_color_dir(const dijun_ctrl_cfg_t *cfg, int *out_dfd) {
    *out_dfd = -1;
    if (!cfg->shared_hald8_color_dir[0]) return 0;
    int sdfd = open(cfg->shared_hald8_color_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sdfd < 0) {
        if (errno == ENOENT) return 0; /* Optional mirror directory not present */
        return (errno == ENOTDIR) ? -ELOOP : -errno;
    }
    *out_dfd = sdfd;
    return 0;
}

int dijun_ctrl_apply_f2f3_lut(const dijun_ctrl_cfg_t *cfg,
                              const dijun_f2f3_lut_req_t *req,
                              char *resp_json, size_t resp_cap,
                              char *err_out, size_t err_cap) {
    if (err_out && err_cap > 0U) err_out[0] = '\0';
    if (resp_json && resp_cap > 0U) resp_json[0] = '\0';
    if (!cfg || !req || !cfg->vendor_dir[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "F-2/F-3 LUT 控制参数无效");
        return -EINVAL;
    }

    int vdfd = open(cfg->vendor_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (vdfd < 0) {
        int e = (errno == ENOTDIR) ? -ELOOP : -errno;
        if (err_out && err_cap) snprintf(err_out, err_cap, "无法安全打开配置目录 (O_NOFOLLOW)");
        return e;
    }

    int sdfd = -1;
    int src_shared = open_optional_shared_hald8_color_dir(cfg, &sdfd);
    if (src_shared != 0) {
        close(vdfd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "共享 hald8_color 目录为非法符号链接或不可访问");
        return src_shared;
    }

    if (strcmp(req->action, "status") == 0) {
        char cur_buf[512] = "";
        char cur_lut[96] = "none";
        long cur_style = 0;
        int cur_active = 0;
        unsigned cur_mode = 0U;
        struct stat st;
        if (fstatat(vdfd, "hald8_color_lut.conf", &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISREG(st.st_mode)) {
                if (sdfd >= 0) close(sdfd);
                close(vdfd);
                if (err_out && err_cap) snprintf(err_out, err_cap, "hald8_color_lut.conf 为非法符号链接或非常规文件");
                return -ELOOP;
            }
            cur_mode = (unsigned)(st.st_mode & 0777U);
            if (read_regular_text_at(vdfd, "hald8_color_lut.conf", cur_buf, sizeof(cur_buf)) > 0) {
                (void)parse_kv_long(cur_buf, "default_style", &cur_style);
                char parsed_lut[96] = "";
                if (parse_kv_line_str(cur_buf, "custom_lut", parsed_lut, sizeof(parsed_lut)) == 0 &&
                    parsed_lut[0] != '\0') {
                    snprintf(cur_lut, sizeof(cur_lut), "%s", parsed_lut);
                    if (strncmp(parsed_lut, "uf_gray_", 8U) == 0) cur_active = 1;
                }
            }
        } else if (errno != ENOENT) {
            int e = -errno;
            if (sdfd >= 0) close(sdfd);
            close(vdfd);
            return e;
        }
        int shared_present = 0;
        if (sdfd >= 0) {
            struct stat sst;
            if (fstatat(sdfd, "hald8_color_lut.conf", &sst, AT_SYMLINK_NOFOLLOW) == 0) {
                if (!S_ISREG(sst.st_mode)) {
                    close(sdfd);
                    close(vdfd);
                    if (err_out && err_cap) snprintf(err_out, err_cap, "共享 hald8_color_lut.conf 为非法符号链接或非常规文件");
                    return -ELOOP;
                }
                shared_present = 1;
            } else if (errno != ENOENT) {
                int e = -errno;
                close(sdfd);
                close(vdfd);
                return e;
            }
        }
        if (sdfd >= 0) close(sdfd);
        close(vdfd);
        char esc_lut[192];
        json_esc_ctrl(cur_lut, esc_lut, sizeof(esc_lut));
        if (resp_json && resp_cap > 0U) {
            snprintf(resp_json, resp_cap,
                     "{\"ok\":true,\"action\":\"status\",\"active\":%s,\"customLut\":\"%s\","
                     "\"defaultStyle\":%ld,\"mode\":\"0%03o\",\"sharedMirrored\":%s}",
                     cur_active ? "true" : "false", esc_lut, cur_style, cur_mode,
                     shared_present ? "true" : "false");
        }
        return 0;
    }

    if (strcmp(req->action, "enable") == 0) {
        int pidx = find_f2f3_preset_idx(req->preset);
        if (pidx < 0) {
            if (sdfd >= 0) close(sdfd);
            close(vdfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "预设名不在白名单内");
            return -EACCES;
        }
        const char *canonical_preset = kAllowedF2F3Presets[pidx];
        int is_raw = (strcmp(req->lut_format, "raw") == 0) ? 1 : 0;

        /* Pre-verify BOTH target hald8_color_lut.conf paths are not symlinks BEFORE any staging */
        struct stat lst;
        int v_exists = (fstatat(vdfd, "hald8_color_lut.conf", &lst, AT_SYMLINK_NOFOLLOW) == 0);
        if (v_exists && !S_ISREG(lst.st_mode)) {
            if (sdfd >= 0) close(sdfd);
            close(vdfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "hald8_color_lut.conf 为符号链接或非常规文件，已拒绝");
            return -ELOOP;
        }
        if (!v_exists && errno != ENOENT) {
            int e = -errno;
            if (sdfd >= 0) close(sdfd);
            close(vdfd);
            return e;
        }
        if (sdfd >= 0) {
            struct stat sst;
            if (fstatat(sdfd, "hald8_color_lut.conf", &sst, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(sst.st_mode)) {
                close(sdfd);
                close(vdfd);
                if (err_out && err_cap) snprintf(err_out, err_cap, "共享 hald8_color_lut.conf 为非法符号链接，已拒绝");
                return -ELOOP;
            }
        }

        char lut_fname[96] = "";
        int arc = stage_or_verify_f2f3_lut_asset(cfg, vdfd, canonical_preset, is_raw,
                                                 lut_fname, sizeof(lut_fname));
        if (arc != 0) {
            if (sdfd >= 0) close(sdfd);
            close(vdfd);
            if (err_out && err_cap) {
                snprintf(err_out, err_cap, "目标 LUT 资产缺失、损坏或为非法符号链接 (rc=%d)", arc);
            }
            return arc;
        }

        /* Read existing hald8_color_lut.conf to preserve default_style + backup once */
        char orig_buf[1024] = "";
        int had_orig = 0;
        long style_val = (req->default_style >= 0 && req->default_style <= 3) ? (long)req->default_style : 0L;
        if (v_exists) {
            ssize_t rn = read_regular_text_at(vdfd, "hald8_color_lut.conf", orig_buf, sizeof(orig_buf));
            if (rn > 0) {
                had_orig = 1;
                if (req->default_style < 0) {
                    long parsed_st = 0;
                    if (parse_kv_long(orig_buf, "default_style", &parsed_st) == 0 &&
                        parsed_st >= 0 && parsed_st <= 3) {
                        style_val = parsed_st;
                    }
                }
            }
        }

        /* Backup original non-gray hald8_color_lut.conf once before first activation */
        struct stat bst, ast;
        int has_bak = (fstatat(vdfd, DIJUN_F2F3_BAK_FILENAME, &bst, AT_SYMLINK_NOFOLLOW) == 0);
        if (has_bak && !S_ISREG(bst.st_mode)) {
            if (sdfd >= 0) close(sdfd);
            close(vdfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "备份文件为非法符号链接，已拒绝");
            return -ELOOP;
        }
        int has_abs = (fstatat(vdfd, DIJUN_F2F3_ABSENT_FILENAME, &ast, AT_SYMLINK_NOFOLLOW) == 0);
        if (has_abs && !S_ISREG(ast.st_mode)) {
            if (sdfd >= 0) close(sdfd);
            close(vdfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "缺省标记文件为非法符号链接，已拒绝");
            return -ELOOP;
        }
        int created_bak = 0;
        int created_abs = 0;
        if (!has_bak && !has_abs) {
            if (had_orig && strstr(orig_buf, "custom_lut=uf_gray_") == NULL) {
                int brc = atomic_write_regular_0644_at(vdfd, DIJUN_F2F3_BAK_FILENAME,
                                                       orig_buf, strlen(orig_buf));
                if (brc != 0) {
                    if (sdfd >= 0) close(sdfd);
                    close(vdfd);
                    if (err_out && err_cap) snprintf(err_out, err_cap, "备份原 hald8_color_lut.conf 失败");
                    return brc;
                }
                created_bak = 1;
            } else if (!had_orig) {
                const char *abs_mark = "1\n";
                int arc_abs = atomic_write_regular_0644_at(vdfd, DIJUN_F2F3_ABSENT_FILENAME,
                                                           abs_mark, strlen(abs_mark));
                if (arc_abs == 0) created_abs = 1;
            }
        }

        char new_conf[256];
        int cn = snprintf(new_conf, sizeof(new_conf),
                          "enable=1\ndefault_style=%ld\ncustom_lut=%s\n",
                          style_val, lut_fname);
        if (cn <= 0 || (size_t)cn >= sizeof(new_conf)) {
            if (sdfd >= 0) close(sdfd);
            close(vdfd);
            return -ENOSPC;
        }

        /* Pre-verify shared mirror target before touching vendor_dir/hald8_color_lut.conf */
        if (sdfd >= 0) {
            struct stat sst;
            if (fstatat(sdfd, "hald8_color_lut.conf", &sst, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(sst.st_mode)) {
                close(sdfd);
                close(vdfd);
                if (err_out && err_cap) snprintf(err_out, err_cap, "共享 hald8_color_lut.conf 为非法符号链接，已拒绝");
                return -ELOOP;
            }
        }

        int wrc = atomic_write_regular_0644_at(vdfd, "hald8_color_lut.conf", new_conf, (size_t)cn);
        if (wrc != 0) {
            if (sdfd >= 0) close(sdfd);
            close(vdfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "原子写入 hald8_color_lut.conf (0644) 失败");
            return wrc;
        }

        int mirrored = 0;
        if (sdfd >= 0) {
            int swrc = atomic_write_regular_0644_at(sdfd, "hald8_color_lut.conf", new_conf, (size_t)cn);
            if (swrc != 0) {
                /* Rollback primary hald8_color_lut.conf and any newly created backup/absent markers */
                if (had_orig) {
                    (void)atomic_write_regular_0644_at(vdfd, "hald8_color_lut.conf", orig_buf, strlen(orig_buf));
                } else {
                    (void)unlinkat(vdfd, "hald8_color_lut.conf", 0);
                }
                if (created_bak) (void)unlinkat(vdfd, DIJUN_F2F3_BAK_FILENAME, 0);
                if (created_abs) (void)unlinkat(vdfd, DIJUN_F2F3_ABSENT_FILENAME, 0);
                close(sdfd);
                close(vdfd);
                if (err_out && err_cap) snprintf(err_out, err_cap, "同步写入共享 hald8_color_lut.conf 失败，已回滚");
                return swrc;
            }
            mirrored = 1;
        }

        if (sdfd >= 0) close(sdfd);
        close(vdfd);
        if (resp_json && resp_cap > 0U) {
            snprintf(resp_json, resp_cap,
                     "{\"ok\":true,\"action\":\"enable\",\"preset\":\"%s\","
                     "\"format\":\"%s\",\"customLut\":\"%s\",\"defaultStyle\":%ld,"
                     "\"mode\":\"0644\",\"sharedMirrored\":%s}",
                     canonical_preset, is_raw ? "raw" : "cube", lut_fname,
                     style_val, mirrored ? "true" : "false");
        }
        return 0;
    }

    if (strcmp(req->action, "rollback") == 0) {
        char restore_body[1024] = "enable=1\ndefault_style=0\n";
        int used_backup = 0;

        struct stat bst;
        if (fstatat(vdfd, DIJUN_F2F3_BAK_FILENAME, &bst, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISREG(bst.st_mode)) {
                if (sdfd >= 0) close(sdfd);
                close(vdfd);
                if (err_out && err_cap) snprintf(err_out, err_cap, "备份文件为非法符号链接，拒绝回滚恢复");
                return -ELOOP;
            }
            char bak_buf[1024] = "";
            ssize_t bn = read_regular_text_at(vdfd, DIJUN_F2F3_BAK_FILENAME, bak_buf, sizeof(bak_buf));
            if (bn > 0 && !contains_wmfw_ci(bak_buf) && strstr(bak_buf, "..") == NULL) {
                snprintf(restore_body, sizeof(restore_body), "%s", bak_buf);
                used_backup = 1;
            }
        }

        struct stat vst_rb;
        if (fstatat(vdfd, "hald8_color_lut.conf", &vst_rb, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(vst_rb.st_mode)) {
            if (sdfd >= 0) close(sdfd);
            close(vdfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "主 hald8_color_lut.conf 为非法符号链接，拒绝回滚");
            return -ELOOP;
        }
        struct stat ast_rb;
        if (fstatat(vdfd, DIJUN_F2F3_ABSENT_FILENAME, &ast_rb, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(ast_rb.st_mode)) {
            if (sdfd >= 0) close(sdfd);
            close(vdfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "缺省标记文件为非法符号链接，拒绝回滚");
            return -ELOOP;
        }
        if (sdfd >= 0) {
            struct stat sst;
            if (fstatat(sdfd, "hald8_color_lut.conf", &sst, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(sst.st_mode)) {
                close(sdfd);
                close(vdfd);
                if (err_out && err_cap) snprintf(err_out, err_cap, "共享 hald8_color_lut.conf 为非法符号链接，拒绝回滚");
                return -ELOOP;
            }
        }

        int wrc = atomic_write_regular_0644_at(vdfd, "hald8_color_lut.conf",
                                               restore_body, strlen(restore_body));
        if (wrc != 0) {
            if (sdfd >= 0) close(sdfd);
            close(vdfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "回滚还原 hald8_color_lut.conf 失败");
            return wrc;
        }
        int mirrored = 0;
        if (sdfd >= 0) {
            int swrc = atomic_write_regular_0644_at(sdfd, "hald8_color_lut.conf",
                                                    restore_body, strlen(restore_body));
            if (swrc != 0) {
                close(sdfd);
                close(vdfd);
                if (err_out && err_cap) snprintf(err_out, err_cap, "回滚同步共享 hald8_color_lut.conf 失败");
                return swrc;
            }
            mirrored = 1;
        }

        /* Clean ONLY allowlisted uf_gray_<preset>.{cube,raw} regular files inside custom_luts/ */
        int cldfd = openat(vdfd, "custom_luts", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (cldfd >= 0) {
            static const char *const kExts[2] = { "cube", "raw" };
            for (size_t i = 0U; i < sizeof(kAllowedF2F3Presets) / sizeof(kAllowedF2F3Presets[0]); ++i) {
                for (size_t e = 0U; e < 2U; ++e) {
                    char rm_name[96];
                    snprintf(rm_name, sizeof(rm_name), "uf_gray_%s.%s", kAllowedF2F3Presets[i], kExts[e]);
                    struct stat rst;
                    if (fstatat(cldfd, rm_name, &rst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(rst.st_mode)) {
                        (void)unlinkat(cldfd, rm_name, 0);
                    }
                }
            }
            close(cldfd);
        }
        if (fstatat(vdfd, DIJUN_F2F3_BAK_FILENAME, &bst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(bst.st_mode)) {
            (void)unlinkat(vdfd, DIJUN_F2F3_BAK_FILENAME, 0);
        }
        struct stat ast;
        if (fstatat(vdfd, DIJUN_F2F3_ABSENT_FILENAME, &ast, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(ast.st_mode)) {
            (void)unlinkat(vdfd, DIJUN_F2F3_ABSENT_FILENAME, 0);
        }

        if (sdfd >= 0) close(sdfd);
        close(vdfd);
        if (resp_json && resp_cap > 0U) {
            snprintf(resp_json, resp_cap,
                     "{\"ok\":true,\"action\":\"rollback\",\"restoredBackup\":%s,"
                     "\"mode\":\"0644\",\"sharedMirrored\":%s}",
                     used_backup ? "true" : "false", mirrored ? "true" : "false");
        }
        return 0;
    }

    if (sdfd >= 0) close(sdfd);
    close(vdfd);
    return -EACCES;
}


static void append_head_bounded(char *buf, size_t cap, size_t *got,
                                const char *chunk, size_t n) {
    if (!buf || cap < 2U || !got || !chunk || n == 0U) return;
    size_t max_len = cap - 1U;
    if (*got >= max_len) return;
    size_t rem = max_len - *got;
    size_t take = (n < rem) ? n : rem;
    memcpy(buf + *got, chunk, take);
    *got += take;
    buf[*got] = '\0';
}


/* ==================== AnCo Plan B (WO-P2-03) Control Handlers ==================== */

static int run_cmd_argv_bounded_mode(const char *bin, char *const argv[], uint32_t timeout_ms,
                                     char *out_buf, size_t out_cap, int keep_head) {
    if (out_buf && out_cap > 0U) out_buf[0] = '\0';
    if (!bin || !bin[0] || !argv || !argv[0]) return -EINVAL;

    int pfd[2] = {-1, -1};
    if (pipe2(pfd, O_CLOEXEC | O_NONBLOCK) != 0) {
        return -errno;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int e = -errno;
        close(pfd[0]);
        close(pfd[1]);
        return e;
    }
    if (pid == 0) {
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
        execv(bin, argv);
        _exit(127);
    }

    (void)setpgid(pid, pid);
    close(pfd[1]);
    size_t got = 0U;
    uint64_t deadline = mono_ms_now() + (timeout_ms ? timeout_ms : 15000U);
    int pipe_open = 1;
    int child_reaped = 0;
    int timed_out = 0;
    int st = 0;

    for (;;) {
        pid_t wr = waitpid(pid, &st, WNOHANG);
        if (wr == pid) {
            child_reaped = 1;
            if (pipe_open) {
                char chunk[512];
                for (;;) {
                    ssize_t r = read(pfd[0], chunk, sizeof(chunk));
                    if (r > 0 && out_buf && out_cap >= 2U) {
                        if (keep_head) append_head_bounded(out_buf, out_cap, &got, chunk, (size_t)r);
                        else append_tail_bounded(out_buf, out_cap, &got, chunk, (size_t)r);
                    } else if (r <= 0) {
                        break;
                    }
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
                char chunk[512];
                for (int burst = 0; burst < 32; ++burst) {
                    ssize_t r = read(pfd[0], chunk, sizeof(chunk));
                    if (r > 0 && out_buf && out_cap >= 2U) {
                        if (keep_head) append_head_bounded(out_buf, out_cap, &got, chunk, (size_t)r);
                        else append_tail_bounded(out_buf, out_cap, &got, chunk, (size_t)r);
                    } else if (r == 0) {
                        close(pfd[0]);
                        pipe_open = 0;
                        break;
                    } else {
                        break;
                    }
                }
            }
        } else {
            struct timespec ts = { 0, 20000000L };
            nanosleep(&ts, NULL);
        }
    }

    if (pipe_open) close(pfd[0]);
    if (timed_out) {
        (void)kill(-pid, SIGKILL);
        (void)kill(pid, SIGKILL);
        for (int tries = 0; tries < 50 && !child_reaped; ++tries) {
            if (waitpid(pid, &st, WNOHANG) == pid) {
                child_reaped = 1;
                break;
            }
            struct timespec ts = { 0, 10000000L };
            nanosleep(&ts, NULL);
        }
        if (!child_reaped) (void)waitpid(pid, &st, 0);
        return -ETIMEDOUT;
    }
    if (out_buf) sanitize_installer_msg(out_buf);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) return 0;
    if (WIFEXITED(st) && WEXITSTATUS(st) == 127) return -ENOENT;
    return -EIO;
}

static int run_cmd_argv_bounded(const char *bin, char *const argv[], uint32_t timeout_ms,
                                char *out_buf, size_t out_cap) {
    return run_cmd_argv_bounded_mode(bin, argv, timeout_ms, out_buf, out_cap, 0);
}

static int anco_freezer_uds_roundtrip(const char *sock_path, const char *cmd_line,
                                      char *resp_out, size_t resp_cap) {
    if (resp_out && resp_cap > 0U) resp_out[0] = '\0';
    if (!sock_path || !sock_path[0] || !cmd_line || !cmd_line[0]) return -EINVAL;

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    if (strlen(sock_path) >= sizeof(sa.sun_path)) return -ENAMETOOLONG;
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    if (connect(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
        int ce = errno;
        if (ce != EINPROGRESS) {
            close(fd);
            return -ce;
        }
        struct pollfd pf = { .fd = fd, .events = POLLOUT, .revents = 0 };
        if (poll(&pf, 1U, 1500) <= 0) {
            close(fd);
            return -ETIMEDOUT;
        }
        int so_err = 0;
        socklen_t sl = (socklen_t)sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &sl) != 0 || so_err != 0) {
            close(fd);
            return -(so_err ? so_err : ECONNREFUSED);
        }
    }

    size_t clen = strlen(cmd_line);
    size_t sent = 0U;
    uint64_t deadline = mono_ms_now() + 2000ULL;
    while (sent < clen) {
        ssize_t w = send(fd, cmd_line + sent, clen - sent, MSG_NOSIGNAL);
        if (w > 0) {
            sent += (size_t)w;
            continue;
        }
        if (w < 0 && (errno == EINTR)) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            uint64_t now = mono_ms_now();
            if (now >= deadline) { close(fd); return -ETIMEDOUT; }
            struct pollfd pf = { .fd = fd, .events = POLLOUT, .revents = 0 };
            if (poll(&pf, 1U, (int)(deadline - now)) <= 0) { close(fd); return -ETIMEDOUT; }
            continue;
        }
        int we = errno ? errno : EIO;
        close(fd);
        return -we;
    }

    size_t got = 0U;
    while (resp_out && got + 1U < resp_cap) {
        uint64_t now = mono_ms_now();
        if (now >= deadline) break;
        struct pollfd pf = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pf, 1U, (int)(deadline - now));
        if (pr <= 0) break;
        ssize_t r = recv(fd, resp_out + got, resp_cap - 1U - got, 0);
        if (r > 0) {
            got += (size_t)r;
            if (memchr(resp_out, '\n', got) != NULL) break;
        } else if (r == 0) {
            break;
        } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
            break;
        }
    }
    close(fd);
    if (resp_out && resp_cap > 0U) resp_out[got] = '\0';
    if (got == 0U) return -EIO;
    if (strstr(resp_out, "\"ok\":true") != NULL) return 0;
    return -EIO;
}

static const char *anco_read_snapshot(long long *stamp, const char *vendor_dir, const char *filename,
                                            char **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0U;
    int dfd = open(vendor_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return (errno == ELOOP) ? "symlink" : "absent";
    int fd = openat(dfd, filename, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int oerr = (fd < 0) ? errno : 0;
    close(dfd);
    if (fd < 0) {
        if (oerr == ELOOP) return "symlink";
        if (oerr == EACCES || oerr == EPERM) return "denied";
        return (oerr == ENOENT) ? "absent" : "invalid";
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return "invalid";
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)ANCO_PLANB_MAX_STATUS_BYTES) {
        close(fd);
        return "oversized";
    }
    char *buf = (char *)malloc((size_t)ANCO_PLANB_MAX_STATUS_BYTES + 2U);
    if (!buf) {
        close(fd);
        return "invalid";
    }
    size_t got = 0U;
    int oversized = 0;
    for (;;) {
        if (got >= ANCO_PLANB_MAX_STATUS_BYTES) {
            char extra = 0;
            if (read(fd, &extra, 1U) > 0) oversized = 1;
            break;
        }
        ssize_t r = read(fd, buf + got, ANCO_PLANB_MAX_STATUS_BYTES - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return "invalid";
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = '\0';
    if (oversized) {
        free(buf);
        return "oversized";
    }
    if (!anco_is_valid_json_object_bounded(buf, got)) {
        free(buf);
        return "invalid";
    }
    if (stamp) *stamp = (long long)st.st_mtim.tv_sec * 1000 + st.st_mtim.tv_nsec / 1000000;
    *out_buf = buf;
    *out_len = got;
    return "ok";
}

static const char *anco_ctrl_read_json_file(const char *dir, const char *file, char **out, size_t *len) {
    return anco_read_snapshot(NULL, dir, file, out, len);
}

/* Strict top-level JSON object string extractor (R2-F3 hardened: skips nested
 * objects/arrays and quoted value substrings so crafted "label":"\"package\":\"...\""
 * can NEVER spoof top-level keys). */
static void anco_decode_json_str_at(const char *buf, size_t len, size_t start_quote,
                                    char *out, size_t cap) {
    if (!out || cap == 0U) return;
    out[0] = '\0';
    size_t p = start_quote + 1U;
    size_t oi = 0U;
    while (p < len && buf[p] != '"' && oi + 1U < cap) {
        if (buf[p] == '\\' && p + 1U < len) {
            p++;
            char e = buf[p++];
            if (e == 'n' || e == 'r' || e == 't') out[oi++] = ' ';
            else if (e == 'u' && p + 4U <= len) { p += 4U; out[oi++] = '?'; }
            else out[oi++] = e;
        } else {
            out[oi++] = buf[p++];
        }
    }
    out[oi] = '\0';
}

static void anco_extract_json_str_top_level(const char *json, size_t jlen, const char *key,
                                            char *out, size_t cap) {
    if (!out || cap == 0U) return;
    out[0] = '\0';
    if (!json || !key || !key[0] || jlen < 2U) return;
    size_t pos = 0U;
    anco_json_skip_ws(json, jlen, &pos);
    if (pos >= jlen || json[pos] != '{') return;
    pos++;
    anco_json_skip_ws(json, jlen, &pos);
    if (pos < jlen && json[pos] == '}') return;

    while (pos < jlen) {
        anco_json_skip_ws(json, jlen, &pos);
        size_t kstart = pos;
        if (!anco_json_parse_string(json, jlen, &pos)) return;
        char cur_key[64] = "";
        anco_decode_json_str_at(json, jlen, kstart, cur_key, sizeof(cur_key));

        anco_json_skip_ws(json, jlen, &pos);
        if (pos >= jlen || json[pos] != ':') return;
        pos++;
        anco_json_skip_ws(json, jlen, &pos);
        size_t vstart = pos;
        if (!anco_json_parse_value(json, jlen, &pos, 1U)) return;

        if (strcmp(cur_key, key) == 0 && vstart < jlen && json[vstart] == '"') {
            anco_decode_json_str_at(json, jlen, vstart, out, cap);
            return;
        }

        anco_json_skip_ws(json, jlen, &pos);
        if (pos >= jlen || json[pos] == '}') return;
        if (json[pos] != ',') return;
        pos++;
    }
}

static int anco_extract_json_bool_top_level(const char *json, size_t jlen, const char *key,
                                            int *out_val) {
    if (!json || !key || !key[0] || !out_val || jlen < 2U) return 0;
    size_t pos = 0U;
    anco_json_skip_ws(json, jlen, &pos);
    if (pos >= jlen || json[pos] != '{') return 0;
    pos++;
    anco_json_skip_ws(json, jlen, &pos);
    if (pos < jlen && json[pos] == '}') return 0;

    while (pos < jlen) {
        anco_json_skip_ws(json, jlen, &pos);
        size_t kstart = pos;
        if (!anco_json_parse_string(json, jlen, &pos)) return 0;
        char cur_key[64] = "";
        anco_decode_json_str_at(json, jlen, kstart, cur_key, sizeof(cur_key));

        anco_json_skip_ws(json, jlen, &pos);
        if (pos >= jlen || json[pos] != ':') return 0;
        pos++;
        anco_json_skip_ws(json, jlen, &pos);
        size_t vstart = pos;
        if (!anco_json_parse_value(json, jlen, &pos, 1U)) return 0;

        if (strcmp(cur_key, key) == 0) {
            size_t vlen = pos - vstart;
            if (vlen == 4U && memcmp(json + vstart, "true", 4U) == 0) {
                *out_val = 1;
                return 1;
            }
            if (vlen == 5U && memcmp(json + vstart, "false", 5U) == 0) {
                *out_val = 0;
                return 1;
            }
            return 0;
        }

        anco_json_skip_ws(json, jlen, &pos);
        if (pos >= jlen || json[pos] == '}') return 0;
        if (json[pos] != ',') return 0;
        pos++;
    }
    return 0;
}

static int anco_busy_label(const char *s) {
    return strcasecmp(s,"stopping") == 0 || strcasecmp(s,"quiescing") == 0;
}

static uint32_t g_anco_restart_req_seq = 0U;

/* P0-03 state guard before submitting native lifecycle restart transaction:
 * Aligns with active J/G anco_native_status.json fields (ok, action, err, fusion_ctl_ret,
 * container_id, container_pid, running, container_status, ondemand_sa_quiescing, param_state)
 * and B-2 fields (state, instance_gen, stop_failed, last_stop_rc, stopping, instance_id).
 * Strictly Fail-Closed on missing/corrupt status, prior stop failure, or mid-stop state. */
static int anco_check_restart_state_guard(const dijun_ctrl_cfg_t *cfg,
                                          long *prev_pid_out,
                                          char *prev_cid_out, size_t prev_cid_cap,
                                          long *prev_gen_out,
                                          char *err_out, size_t err_cap) {
    if (prev_pid_out) *prev_pid_out = 0;
    if (prev_cid_out && prev_cid_cap > 0U) prev_cid_out[0] = '\0';
    if (prev_gen_out) *prev_gen_out = 0;

    char *nat_buf = NULL;
    size_t nat_len = 0U;
    const char *st = anco_ctrl_read_json_file(cfg->vendor_dir, "anco_native_status.json",
                                              &nat_buf, &nat_len);
    if (strcmp(st, "symlink") == 0 || strcmp(st, "invalid") == 0 || strcmp(st, "oversized") == 0) {
        free(nat_buf);
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "重启前置状态守卫拦截: anco_native_status.json 异常 (%s)", st);
        }
        return -EBADMSG;
    }
    if (strcmp(st, "ok") != 0 || !nat_buf || nat_len == 0U) {
        free(nat_buf);
        if (err_out && err_cap) {
            snprintf(err_out, err_cap,
                     "重启前置状态守卫拦截: 缺少或无法读取 anco_native_status.json (%s)，拒绝盲目重启 (Fail-Closed)",
                     st);
        }
        return -ENOENT;
    }

    int ok = 0, running = 0, stopping = 0, quiet = 0, sa = 0, failed = 0;
    long ret = 0, last = 0, gen = 0, pid = 0;
    char action[64] = "", cid[96] = "", err[192] = "";
    char states[4][64] = {{0}};
    const char *names[] = {"state", "param_state", "container_status", "lifecycle_state"};
    int busy = 0, bad = 0;
    for (size_t i=0; i<4; ++i) {
        bad |= anco_field_text(nat_buf,nat_len,names[i],states[i],sizeof(states[i])) < 0;
        busy |= anco_busy_label(states[i]);
        failed |= !strcasecmp(states[i],"failed") || !strcasecmp(states[i],"stop_failed") ||
                  !strcasecmp(states[i],"error") || !strcasecmp(states[i],"stopped");
    }
    int stop_failed = 0;
    bad |= anco_field_bool(nat_buf,nat_len,"stopping",&stopping) < 0 ||
           anco_field_bool(nat_buf,nat_len,"quiescing",&quiet) < 0 ||
           anco_field_bool(nat_buf,nat_len,"ondemand_sa_quiescing",&sa) < 0 ||
           anco_field_bool(nat_buf,nat_len,"stop_failed",&stop_failed) < 0 ||
           anco_field_long(nat_buf,nat_len,"last_stop_rc",&last) < 0 ||
           anco_field_text(nat_buf,nat_len,"err",err,sizeof(err)) < 0;
    int has_ok = anco_field_bool(nat_buf,nat_len,"ok",&ok);
    int has_ret = anco_field_long(nat_buf,nat_len,"fusion_ctl_ret",&ret);
    bad |= has_ok != 1 || has_ret != 1 ||
           anco_field_text(nat_buf,nat_len,"action",action,sizeof(action)) != 1 || !action[0] ||
           anco_field_bool(nat_buf,nat_len,"running",&running) != 1 ||
           anco_field_text(nat_buf,nat_len,"container_id",cid,sizeof(cid)) != 1 || !cid[0] ||
           strspn(cid,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != strlen(cid) ||
           anco_field_long(nat_buf,nat_len,"container_pid",&pid) != 1 || pid <= 0 || pid > 2147483647L ||
           anco_field_long(nat_buf,nat_len,"instance_gen",&gen) < 0 || gen < 0 || gen > 9007199254740991L;
    free(nat_buf);
    int rc = 0;
    if (busy || stopping || quiet || sa || anco_busy_label(action)) rc = -EBUSY;
    else if (failed || stop_failed || last || err[0] || (has_ok == 1 && !ok) || ret) rc = -EIO;
    else if (bad) rc = -EBADMSG;
    else if (!running || (strcmp(action,"start") && strcmp(action,"status"))) rc = -EIO;
    if (rc) {
        if (err_out && err_cap) snprintf(err_out,err_cap,"重启前置状态或实例身份无效 (rc=%d)",rc);
        return rc;
    }
    if (prev_pid_out) *prev_pid_out = pid;
    if (prev_gen_out) *prev_gen_out = gen;
    if (prev_cid_out && prev_cid_cap) snprintf(prev_cid_out,prev_cid_cap,"%s",cid);
    return 0;
}

typedef struct {
    char pkg[192];
    char label[128];
    char act[192];
    char ver[64];
    char sign_sha256[80];
    char signer[96];
    char source[64];
    int  has_cert_field;
    int  cert_valid;
    int  cert_invalid;
    int  identity_conflict;
} anco_apk_entry_t;

typedef char anco_json_fname_t[256];

static int cmp_anco_json_fname(const void *a, const void *b) {
    return strcmp((const char *)a, (const char *)b);
}

static int cmp_anco_apk_entry(const void *a, const void *b) {
    const anco_apk_entry_t *ea = (const anco_apk_entry_t *)a;
    const anco_apk_entry_t *eb = (const anco_apk_entry_t *)b;
    return strcmp(ea->pkg, eb->pkg);
}

static int anco_ctrl_list_installed_apks(const dijun_ctrl_cfg_t *cfg,
                                         char *resp_json, size_t resp_cap,
                                         char *err_out, size_t err_cap) {
    const char *dirp = cfg->anco_installed_dir[0]
                           ? cfg->anco_installed_dir
                           : "/data/virt_service/installed";
    errno = 0;
    int dfd = open(dirp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        int saved = errno ? errno : EIO;
        if (saved == ENOENT) {
            int n = snprintf(resp_json, resp_cap,
                             "{\"ok\":true,\"action\":\"list_apks\",\"code\":0,\"count\":0,\"apps\":[],"
                             "\"dirAbsent\":true,\"dirReadError\":false,\"listComplete\":true,"
                             "\"truncated\":false,\"identityConflict\":false}");
            return (n > 0 && (size_t)n < resp_cap) ? 0 : -ENOSPC;
        }
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "list_apks_dir_read_failed");
        }
        (void)snprintf(resp_json, resp_cap,
                       "{\"ok\":false,\"action\":\"list_apks\",\"code\":%d,\"count\":0,\"apps\":[],"
                       "\"dirAbsent\":false,\"dirReadError\":true,\"listComplete\":false,"
                       "\"truncated\":false,\"identityConflict\":false,"
                       "\"err\":\"list_apks_dir_read_failed\",\"error\":\"list_apks_dir_read_failed\"}",
                       -saved);
        return -saved;
    }
    errno = 0;
    DIR *dp = fdopendir(dfd);
    if (!dp) {
        int saved = errno ? errno : EIO;
        close(dfd);
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "list_apks_dir_read_failed");
        }
        (void)snprintf(resp_json, resp_cap,
                       "{\"ok\":false,\"action\":\"list_apks\",\"code\":%d,\"count\":0,\"apps\":[],"
                       "\"dirAbsent\":false,\"dirReadError\":true,\"listComplete\":false,"
                       "\"truncated\":false,\"identityConflict\":false,"
                       "\"err\":\"list_apks_dir_read_failed\",\"error\":\"list_apks_dir_read_failed\"}",
                       -saved);
        return -saved;
    }

    const uint32_t max_files = 512U;
    anco_json_fname_t *fnames = (anco_json_fname_t *)calloc(max_files, sizeof(anco_json_fname_t));
    anco_apk_entry_t *entries = (anco_apk_entry_t *)calloc(64U, sizeof(anco_apk_entry_t));
    if (!fnames || !entries) {
        free(fnames);
        free(entries);
        closedir(dp);
        return -ENOMEM;
    }

    /* P1-12: Collect all .json filenames and sort deterministically before parsing
     * so output NEVER depends on ext4/tmpfs/btrfs readdir() order! */
    uint32_t fcount = 0U;
    int list_complete = 1;
    int truncated = 0;
    int any_identity_conflict = 0;
    struct dirent *ent = NULL;
    for (;;) {
        errno = 0;
        ent = readdir(dp);
        if (!ent) {
            if (errno != 0) list_complete = 0;
            break;
        }
        const char *nm = ent->d_name;
        size_t nlen = strlen(nm);
        if (nlen <= 5U || strcmp(nm + nlen - 5U, ".json") != 0) continue;
        if (nm[0] == '.' || strchr(nm, '/') != NULL) continue;
        if (nlen >= sizeof(anco_json_fname_t) || fcount >= max_files) {
            list_complete = 0;
            truncated = 1;
            continue;
        }
        memcpy(fnames[fcount], nm, nlen + 1U);
        fcount++;
    }
    if (fcount > 1U) {
        qsort(fnames, fcount, sizeof(anco_json_fname_t), cmp_anco_json_fname);
    }

    uint32_t count = 0U;
    for (uint32_t fi = 0U; fi < fcount; ++fi) {
        const char *nm = fnames[fi];
        int fd = openat(dfd, nm, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            list_complete = 0;
            continue;
        }
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 2 || st.st_size > 8192) {
            close(fd);
            list_complete = 0;
            continue;
        }
        char raw[8193];
        size_t got = 0U;
        int bad_rd = 0;
        for (;;) {
            if (got >= 8192U) {
                char extra = 0;
                if (read(fd, &extra, 1U) > 0) bad_rd = 1;
                break;
            }
            ssize_t r = read(fd, raw + got, 8192U - got);
            if (r < 0) {
                if (errno == EINTR) continue;
                bad_rd = 1;
                break;
            }
            if (r == 0) break;
            got += (size_t)r;
        }
        close(fd);
        if (bad_rd || got <= 2U) {
            list_complete = 0;
            continue;
        }
        raw[got] = '\0';
        if (!anco_is_valid_json_object_bounded(raw, got)) {
            list_complete = 0;
            continue;
        }

        anco_apk_entry_t parsed;
        memset(&parsed, 0, sizeof(parsed));
        anco_extract_json_str_top_level(raw, got, "package", parsed.pkg, sizeof(parsed.pkg));
        if (!parsed.pkg[0]) anco_extract_json_str_top_level(raw, got, "bundleName", parsed.pkg, sizeof(parsed.pkg));
        if (!parsed.pkg[0]) {
            list_complete = 0;
            continue;
        }
        char dummy_err[64];
        if (anco_validate_android_pkg_name(parsed.pkg, dummy_err, sizeof(dummy_err)) != 0) {
            continue;
        }

        anco_extract_json_str_top_level(raw, got, "label", parsed.label, sizeof(parsed.label));
        if (!parsed.label[0]) snprintf(parsed.label, sizeof(parsed.label), "%.127s", parsed.pkg);
        anco_extract_json_str_top_level(raw, got, "mainActivity", parsed.act, sizeof(parsed.act));
        if (!parsed.act[0]) anco_extract_json_str_top_level(raw, got, "main_activity", parsed.act, sizeof(parsed.act));
        anco_extract_json_str_top_level(raw, got, "versionName", parsed.ver, sizeof(parsed.ver));
        if (!parsed.ver[0]) anco_extract_json_str_top_level(raw, got, "version_name", parsed.ver, sizeof(parsed.ver));
        anco_read_cert_detailed(raw, got, parsed.pkg, parsed.sign_sha256, sizeof(parsed.sign_sha256),
                                &parsed.has_cert_field, &parsed.cert_valid);
        parsed.cert_invalid = (parsed.has_cert_field && !parsed.cert_valid) ? 1 : 0;
        anco_extract_json_str_top_level(raw, got, "signer", parsed.signer, sizeof(parsed.signer));
        if (!parsed.signer[0]) anco_extract_json_str_top_level(raw, got, "signature_issuer", parsed.signer, sizeof(parsed.signer));
        anco_extract_json_str_top_level(raw, got, "source", parsed.source, sizeof(parsed.source));
        if (!parsed.source[0]) anco_extract_json_str_top_level(raw, got, "runtime", parsed.source, sizeof(parsed.source));

        /* Order-independent duplicate package conflict detection */
        int dup_idx = -1;
        for (uint32_t j = 0U; j < count; ++j) {
            if (strcmp(entries[j].pkg, parsed.pkg) == 0) {
                dup_idx = (int)j;
                break;
            }
        }
        if (dup_idx >= 0) {
            anco_apk_entry_t *ex = &entries[dup_idx];
            int prev_valid = ex->cert_valid;
            int prev_invalid = ex->cert_invalid;
            int prev_has_cert = ex->has_cert_field;
            ex->has_cert_field |= parsed.has_cert_field;
            ex->cert_invalid |= parsed.cert_invalid;
            int diff_valid = prev_valid && parsed.cert_valid &&
                             strcmp(ex->sign_sha256, parsed.sign_sha256) != 0;
            int valid_vs_invalid = (prev_valid && parsed.cert_invalid) ||
                                   (prev_invalid && parsed.cert_valid);
            int valid_vs_missing = (prev_valid && !parsed.has_cert_field) ||
                                   (!prev_has_cert && parsed.cert_valid);
            if (ex->identity_conflict || diff_valid || valid_vs_invalid || valid_vs_missing) {
                ex->identity_conflict = 1;
                ex->cert_valid = 0;
                ex->sign_sha256[0] = '\0';
                any_identity_conflict = 1;
                list_complete = 0;
            }
            continue;
        }

        if (count >= 64U) {
            truncated = 1;
            list_complete = 0;
            continue;
        }
        entries[count++] = parsed;
    }
    closedir(dp);
    free(fnames);

    /* R2-F4: deterministic lexicographical sort by package name */
    if (count > 1U) {
        qsort(entries, count, sizeof(anco_apk_entry_t), cmp_anco_apk_entry);
    }

    size_t pos = 0U;
    int hdr_n = snprintf(resp_json, resp_cap, "{\"ok\":true,\"action\":\"list_apks\",\"code\":0,\"apps\":[");
    if (hdr_n <= 0 || (size_t)hdr_n >= resp_cap) {
        free(entries);
        return -ENOSPC;
    }
    pos = (size_t)hdr_n;

    uint32_t emitted = 0U;
    for (uint32_t i = 0U; i < count; ++i) {
        char e_pkg[256], e_lbl[256], e_act[256], e_ver[128], e_sig[128], e_sgn[160], e_src[128];
        json_esc_ctrl(entries[i].pkg, e_pkg, sizeof(e_pkg));
        json_esc_ctrl(entries[i].label, e_lbl, sizeof(e_lbl));
        json_esc_ctrl(entries[i].act, e_act, sizeof(e_act));
        json_esc_ctrl(entries[i].ver, e_ver, sizeof(e_ver));
        json_esc_ctrl(entries[i].sign_sha256, e_sig, sizeof(e_sig));
        json_esc_ctrl(entries[i].signer, e_sgn, sizeof(e_sgn));
        json_esc_ctrl(entries[i].source, e_src, sizeof(e_src));

        int en = snprintf(resp_json + pos, resp_cap - pos,
                          "%s{\"package\":\"%s\",\"label\":\"%s\",\"mainActivity\":\"%s\","
                          "\"versionName\":\"%s\",\"signSha256\":\"%s\",\"signer\":\"%s\","
                          "\"source\":\"%s\",\"identityConflict\":%s}",
                          (emitted > 0U) ? "," : "", e_pkg, e_lbl, e_act, e_ver, e_sig, e_sgn, e_src,
                          entries[i].identity_conflict ? "true" : "false");
        if (en <= 0 || pos + (size_t)en + 160U >= resp_cap) {
            truncated = 1;
            list_complete = 0;
            break;
        }
        pos += (size_t)en;
        emitted++;
    }
    free(entries);

    int tn = snprintf(resp_json + pos, resp_cap - pos,
                      "],\"count\":%u,\"dirAbsent\":false,\"dirReadError\":false,"
                      "\"listComplete\":%s,\"truncated\":%s,\"identityConflict\":%s}",
                      emitted,
                      list_complete ? "true" : "false",
                      truncated ? "true" : "false",
                      any_identity_conflict ? "true" : "false");
    if (tn <= 0 || pos + (size_t)tn >= resp_cap) return -ENOSPC;
    return 0;
}

static pthread_mutex_t g_anco_enable_tx_mu = PTHREAD_MUTEX_INITIALIZER;
static unsigned long long g_anco_enable_tx_max_epoch = 0ULL;

void dijun_ctrl_reset_anco_enable_epoch(void) {
    pthread_mutex_lock(&g_anco_enable_tx_mu);
    g_anco_enable_tx_max_epoch = 0ULL;
    pthread_mutex_unlock(&g_anco_enable_tx_mu);
}

static int anco_parse_positive_u64(const char *s, unsigned long long *out_val) {
    if (!s || !out_val) return -EINVAL;
    size_t len = strlen(s);
    if (len == 0U || len > 18U) return -EINVAL;
    unsigned long long val = 0ULL;
    for (size_t i = 0U; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') return -EINVAL;
        val = val * 10ULL + (unsigned long long)(s[i] - '0');
    }
    if (val == 0ULL) return -EINVAL;
    *out_val = val;
    return 0;
}

static int anco_validate_ctl_payload_keys(const char *payload) {
    if (!payload) return -EINVAL;
    int seen_action = 0;
    int seen_pkg = 0;
    int seen_epoch = 0;
    const char *p = payload;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0U && p[llen - 1U] == '\r') llen--;
        if (llen > 0U) {
            if (llen > 7U && memcmp(p, "action=", 7U) == 0) {
                if (seen_action++) return -EINVAL;
            } else if (llen > 4U && memcmp(p, "pkg=", 4U) == 0) {
                if (seen_pkg++) return -EINVAL;
            } else if (llen > 6U && memcmp(p, "epoch=", 6U) == 0) {
                if (seen_epoch++) return -EINVAL;
            } else {
                return -EINVAL;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return seen_action == 1 ? 0 : -EINVAL;
}

/* Strict anchored extractor for top-level trailing "last_error" field emitted by
 * gms_overlay_format_status_json(): requires exact schema prefix, searches strictly
 * AFTER "last_action":" (preventing spoofing via manifest version or packages.*.error),
 * and requires the closing quote to be followed immediately by the final '}'. */
static int extract_gms_status_last_error(const char *json, char *dst, size_t cap) {
    if (!json || !dst || cap < 2U) return -EINVAL;
    dst[0] = '\0';
    if (strncmp(json, "{\"schema\":\"dijun.anco.opt1.s3.status.v1\",", 41U) != 0 &&
        strncmp(json, "{\"schema\":\"dijun.anco.opt1.s3.status.v2\",", 41U) != 0) {
        return -EBADMSG;
    }
    const char *la = strstr(json, "\"last_action\":\"");
    if (!la) return -EBADMSG;
    const char *le = strstr(la, ",\"last_error\":\"");
    if (!le) return -EBADMSG;
    const char *p = le + 15U;
    size_t out_len = 0U;
    while (*p && *p != '"') {
        if (*p == '\\') {
            p++;
            if (!*p) return -EBADMSG;
        }
        if (out_len + 1U >= cap) return -ENOSPC;
        dst[out_len++] = *p++;
    }
    if (*p != '"') return -EBADMSG;
    p++;
    if (*p != '}') return -EBADMSG;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '\0') return -EBADMSG;
    dst[out_len] = '\0';
    return 0;
}

/* Matches ONLY exact -EPERM (-1) unmount / loop-clear errors emitted by
 * gms_overlay_core.c (v1 & S3-W1 v2) when invoked by caps=[] dijun_ctrl_agent. */
static int is_gms_off_eperm_last_error(const char *last_err) {
    if (!last_err || !last_err[0]) return 0;
    if (strcmp(last_err, "off rollback cleanup failed (-1)") == 0) return 1;
    size_t len = strlen(last_err);
    if (len > 5U && strcmp(last_err + (len - 5U), " (-1)") == 0) {
        if (strncmp(last_err, "synchronous umount failed on ", 29U) == 0 && len > 34U) return 1;
        if (strncmp(last_err, "LOOP_CLR_FD failed on ", 22U) == 0 && len > 27U) return 1;
    }
    return 0;
}

int dijun_ctrl_handle_anco_ctl(const dijun_ctrl_cfg_t *cfg,
                               const char *req_payload,
                               char *resp_json, size_t resp_cap,
                               char *err_out, size_t err_cap) {
    if (!cfg || !req_payload || !resp_json || resp_cap < 256U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "容器控制参数无效");
        return -EINVAL;
    }
    resp_json[0] = '\0';

    if (anco_validate_ctl_payload_keys(req_payload) != 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "容器控制请求包含未授权字段或重复字段");
        return -EINVAL;
    }

    char action[32] = "";
    char pkg[200] = "";
    char epoch_s[32] = "";
    int has_epoch = 0;
    unsigned long long epoch_val = 0ULL;
    if (parse_kv_line_str(req_payload, "action", action, sizeof(action)) != 0 || !action[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "缺少有效的容器 action 参数");
        return -EINVAL;
    }
    int prc = parse_kv_line_str(req_payload, "pkg", pkg, sizeof(pkg));
    if (prc == -ENAMETOOLONG) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "Android 包名超长");
        return -EINVAL;
    }
    int erc = parse_kv_line_str(req_payload, "epoch", epoch_s, sizeof(epoch_s));
    if (erc == -ENAMETOOLONG) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "容器控制 epoch 参数超长");
        return -EINVAL;
    }
    if (epoch_s[0]) {
        if (strcmp(action, "enable") != 0 && strcmp(action, "disable") != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "该操作不接受 epoch 参数");
            return -EINVAL;
        }
        if (anco_parse_positive_u64(epoch_s, &epoch_val) != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "非法的 epoch 代次值");
            return -EINVAL;
        }
        has_epoch = 1;
    }

    if (strcmp(action, "status") == 0) {
        char af_b[128] = "";
        long af = 1;
        read_conf_with_default(cfg, "anco_freeze.conf", af_b, sizeof(af_b));
        (void)parse_kv_long(af_b, "anco_auto_freeze", &af);
        char *nat_j = NULL, *frz_j = NULL, *gms_j = NULL;
        size_t nat_l = 0U, frz_l = 0U, gms_l = 0U;
        long long stamp = 0;
        const char *nat_st = anco_read_snapshot(&stamp, cfg->vendor_dir, "anco_native_status.json", &nat_j, &nat_l);
        const char *frz_st = anco_ctrl_read_json_file(cfg->vendor_dir, "anco_freezer_status.json", &frz_j, &frz_l);
        const char *gms_st = anco_ctrl_read_json_file(cfg->vendor_dir, "anco_gms_overlay_status.json", &gms_j, &gms_l);
        int n = snprintf(resp_json, resp_cap,
                         "{\"ok\":true,\"source\":\"ipc\",\"autoFreeze\":%s,"
                         "\"nativeStatusMtimeMs\":%lld,\"nativeStatusState\":\"%s\",\"freezerStatusState\":\"%s\","
                         "\"gmsOverlayStatusState\":\"%s\","
                         "\"nativeStatus\":%s,\"freezerStatus\":%s,\"gmsOverlayStatus\":%s}",
                         af ? "true" : "false", stamp, nat_st, frz_st, gms_st,
                         (nat_j && nat_l > 0U) ? nat_j : "null",
                         (frz_j && frz_l > 0U) ? frz_j : "null",
                         (gms_j && gms_l > 0U) ? gms_j : "null");
        free(nat_j);
        free(frz_j);
        free(gms_j);
        if (n <= 0 || (size_t)n >= resp_cap) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "容器状态序列化溢出");
            return -ENOSPC;
        }
        return 0;
    }

    if (strcmp(action, "list_apks") == 0) {
        if (pkg[0]) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "list_apks 不接受额外包名参数");
            return -EINVAL;
        }
        /* Option 1 live query via dijun_anco_opt1_pkg_ctl (u:r:dijun_anco_container:s0).
         * Never accesses isulad.sock directly from dijun_ctrl_agent (zero AVC on ctrl_agent)
         * and falls back cleanly to /data/virt_service/installed JSON files when container is idle. */
        if (!cfg->anco_hook) {
            const char *qbin = cfg->anco_apk_install_bin[0]
                                   ? cfg->anco_apk_install_bin
                                   : "/vendor/bin/dijun_anco_opt1_pkg_ctl";
            if (access(qbin, X_OK) == 0) {
                const char *isock = cfg->anco_isulad_sock[0]
                                        ? cfg->anco_isulad_sock
                                        : "/data/service/el1/public/rgm_engine/isula/isulad.sock";
                const char *fsock = cfg->anco_freezer_sock[0]
                                        ? cfg->anco_freezer_sock
                                        : "/data/vendor/dijun/anco_freezer.sock";
                const char *sdir = cfg->anco_stage_host_dir[0]
                                       ? cfg->anco_stage_host_dir
                                       : "/data/virt_service/rgm_hmos/anco_hmos_data/local/tmp/dijun_pkg_stage";
                const char *cname = cfg->anco_container_name[0]
                                        ? cfg->anco_container_name
                                        : "rgm_hmos";
                const char *idir = cfg->anco_installed_dir[0]
                                       ? cfg->anco_installed_dir
                                       : "/data/virt_service/installed";
                char *const qargv[] = {
                    (char *)qbin, (char *)"query",
                    (char *)"--isulad-sock", (char *)isock,
                    (char *)"--freezer-sock", (char *)fsock,
                    (char *)"--stage-dir", (char *)sdir,
                    (char *)"--container", (char *)cname,
                    (char *)"--installed-dir", (char *)idir,
                    (char *)"--timeout", (char *)"3",
                    NULL
                };
                char *qout = (char *)calloc(1U, resp_cap);
                if (qout) {
                    int qrc = run_cmd_argv_bounded_mode(qbin, qargv, 10000U, qout, resp_cap, 1);
                    if (qrc == 0) {
                        size_t qlen = strlen(qout);
                        while (qlen > 0U && (qout[qlen - 1U] == '\n' || qout[qlen - 1U] == '\r' ||
                                             qout[qlen - 1U] == ' ' || qout[qlen - 1U] == '\t')) {
                            qout[--qlen] = '\0';
                        }
                        if (qlen >= 32U && qlen < resp_cap &&
                            strncmp(qout, "{\"ok\":true,\"action\":\"list_apks\",", 32U) == 0 &&
                            anco_is_valid_json_object_bounded(qout, qlen)) {
                            memcpy(resp_json, qout, qlen + 1U);
                            free(qout);
                            return 0;
                        }
                    }
                    free(qout);
                }
            }
        }
        return anco_ctrl_list_installed_apks(cfg, resp_json, resp_cap, err_out, err_cap);
    }

    if (strcmp(action, "uninstall") == 0) {
        int vrc = anco_validate_android_pkg_name(pkg, err_out, err_cap);
        if (vrc != 0) return vrc;
        if (cfg->anco_hook) {
            return cfg->anco_hook("uninstall", pkg, resp_json, resp_cap, cfg->anco_hook_ctx);
        }
        const char *bin = cfg->anco_apk_install_bin[0]
                              ? cfg->anco_apk_install_bin
                              : "/vendor/bin/dijun_anco_opt1_pkg_ctl";
        const char *isock = cfg->anco_isulad_sock[0]
                                ? cfg->anco_isulad_sock
                                : "/data/service/el1/public/rgm_engine/isula/isulad.sock";
        const char *fsock = cfg->anco_freezer_sock[0]
                                ? cfg->anco_freezer_sock
                                : "/data/vendor/dijun/anco_freezer.sock";
        const char *sdir = cfg->anco_stage_host_dir[0]
                               ? cfg->anco_stage_host_dir
                               : "/data/virt_service/rgm_hmos/anco_hmos_data/local/tmp/dijun_pkg_stage";
        const char *cname = cfg->anco_container_name[0]
                                ? cfg->anco_container_name
                                : "rgm_hmos";
        const char *idir = cfg->anco_installed_dir[0]
                               ? cfg->anco_installed_dir
                               : "/data/virt_service/installed";
        char *const argv[] = {
            (char *)bin, (char *)"uninstall",
            (char *)"--pkg", pkg,
            (char *)"--isulad-sock", (char *)isock,
            (char *)"--freezer-sock", (char *)fsock,
            (char *)"--stage-dir", (char *)sdir,
            (char *)"--container", (char *)cname,
            (char *)"--installed-dir", (char *)idir,
            (char *)"--timeout", (char *)"25",
            NULL
        };
        char out[384] = "";
        int rc = run_cmd_argv_bounded(bin, argv, 38000U, out, sizeof(out));
        if (rc != 0) {
            if (err_out && err_cap) {
                snprintf(err_out, err_cap, "卸载 Android 应用失败 (rc=%d): %s",
                         rc, out[0] ? out : "容器未运行或卸载器不可用");
            }
            return rc;
        }
        char e_pkg[256], e_msg[512];
        json_esc_ctrl(pkg, e_pkg, sizeof(e_pkg));
        json_esc_ctrl(out[0] ? out : "已通过原生方案卸载并同步 bms_broker 桌面快捷方式", e_msg, sizeof(e_msg));
        int n = snprintf(resp_json, resp_cap,
                         "{\"ok\":true,\"code\":0,\"action\":\"uninstall\",\"via\":\"option1_isulad_bms_broker\","
                         "\"package\":\"%s\",\"message\":\"%s\"}",
                         e_pkg, e_msg);
        return (n > 0 && (size_t)n < resp_cap) ? 0 : -ENOSPC;
    }

    if (pkg[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "该操作不接受 pkg 参数");
        return -EINVAL;
    }

    if (strcmp(action, "enable") == 0 || strcmp(action, "disable") == 0) {
        int is_enable = (strcmp(action, "enable") == 0);
        pthread_mutex_lock(&g_anco_enable_tx_mu);
        if (has_epoch) {
            if (epoch_val < g_anco_enable_tx_max_epoch ||
                (is_enable && epoch_val == g_anco_enable_tx_max_epoch)) {
                pthread_mutex_unlock(&g_anco_enable_tx_mu);
                if (err_out && err_cap) {
                    snprintf(err_out, err_cap,
                             "stale_enable_epoch: 拒绝过期代次 %s 请求 (epoch=%llu)",
                             action, epoch_val);
                }
                return -ESTALE;
            }
        }
        if (cfg->anco_hook) {
            int hrc = cfg->anco_hook(action, has_epoch ? epoch_s : NULL,
                                     resp_json, resp_cap, cfg->anco_hook_ctx);
            if (has_epoch && epoch_val > g_anco_enable_tx_max_epoch) {
                g_anco_enable_tx_max_epoch = epoch_val;
            }
            pthread_mutex_unlock(&g_anco_enable_tx_mu);
            return hrc;
        }
        const char *val = is_enable ? "1" : "0";
        const char *pbin = cfg->param_bin[0] ? cfg->param_bin : "/system/bin/param";
        char *const argv[] = {
            (char *)pbin, (char *)"set", (char *)"persist.dijun.anco_native.enable",
            (char *)val, NULL
        };
        char out[256] = "";
        int rc = run_cmd_argv_bounded(pbin, argv, 8000U, out, sizeof(out));
        if (has_epoch && epoch_val > g_anco_enable_tx_max_epoch) {
            g_anco_enable_tx_max_epoch = epoch_val;
        }
        pthread_mutex_unlock(&g_anco_enable_tx_mu);
        if (rc != 0) {
            if (err_out && err_cap) {
                snprintf(err_out, err_cap, "设置 persist.dijun.anco_native.enable=%s 失败 (rc=%d)", val, rc);
            }
            return rc;
        }
        int n = has_epoch
                    ? snprintf(resp_json, resp_cap,
                               "{\"ok\":true,\"code\":0,\"action\":\"%s\",\"epoch\":%llu,"
                               "\"param\":\"persist.dijun.anco_native.enable\",\"value\":\"%s\"}",
                               action, epoch_val, val)
                    : snprintf(resp_json, resp_cap,
                               "{\"ok\":true,\"code\":0,\"action\":\"%s\","
                               "\"param\":\"persist.dijun.anco_native.enable\",\"value\":\"%s\"}",
                               action, val);
        return (n > 0 && (size_t)n < resp_cap) ? 0 : -ENOSPC;
    }

    if (strcmp(action, "mitee_pay_enable") == 0 || strcmp(action, "mitee_pay_disable") == 0) {
        if (cfg->anco_hook) {
            return cfg->anco_hook(action, NULL, resp_json, resp_cap, cfg->anco_hook_ctx);
        }
        const char *val = (strcmp(action, "mitee_pay_enable") == 0) ? "1" : "0";
        const char *pbin = cfg->param_bin[0] ? cfg->param_bin : "/system/bin/param";
        char *const argv[] = {
            (char *)pbin, (char *)"set", (char *)"persist.dijun.anco_mitee_pay.enable",
            (char *)val, NULL
        };
        char out[256] = "";
        int rc = run_cmd_argv_bounded(pbin, argv, 8000U, out, sizeof(out));
        if (rc != 0) {
            if (err_out && err_cap) {
                snprintf(err_out, err_cap, "设置 persist.dijun.anco_mitee_pay.enable=%s 失败 (rc=%d)", val, rc);
            }
            return rc;
        }
        int n = snprintf(resp_json, resp_cap,
                         "{\"ok\":true,\"code\":0,\"action\":\"%s\",\"via\":\"ctrl_agent_param\","
                         "\"param\":\"persist.dijun.anco_mitee_pay.enable\",\"value\":\"%s\"}",
                         action, val);
        return (n > 0 && (size_t)n < resp_cap) ? 0 : -ENOSPC;
    }

    if (strcmp(action, "freeze") == 0 || strcmp(action, "thaw") == 0) {
        if (cfg->anco_hook) {
            return cfg->anco_hook(action, NULL, resp_json, resp_cap, cfg->anco_hook_ctx);
        }
        /* P0-03: Freeze & thaw converge exclusively on the active Freezer UDS channel.
         * Legacy /vendor/bin/dijun_anco_native_ctl fallback is permanently removed. */
        int is_freeze = (strcmp(action, "freeze") == 0);
        const char *sock = cfg->anco_freezer_sock[0]
                               ? cfg->anco_freezer_sock
                               : "/data/vendor/dijun/anco_freezer.sock";
        const char *cmd = is_freeze
                              ? "FREEZE reason=dijun_control force=1\n"
                              : "THAW reason=dijun_control lease_ms=5000\n";
        char uresp[1024] = "";
        int urc = anco_freezer_uds_roundtrip(sock, cmd, uresp, sizeof(uresp));
        if (urc == 0) {
            char e_raw[1200];
            json_esc_ctrl(uresp, e_raw, sizeof(e_raw));
            int n = snprintf(resp_json, resp_cap,
                             "{\"ok\":true,\"code\":0,\"action\":\"%s\",\"via\":\"freezer_uds\",\"detail\":\"%s\"}",
                             action, e_raw);
            return (n > 0 && (size_t)n < resp_cap) ? 0 : -ENOSPC;
        }
        if (err_out && err_cap) {
            snprintf(err_out, err_cap,
                     "%s失败: 现役 Freezer 通道 (%s) 不可用或拒绝 (rc=%d)，已按 Fail-Closed 拦截（禁止回退旧 LXC 控制器）",
                     is_freeze ? "强制冻结" : "瞬时解冻", sock, urc);
        }
        return (urc < 0) ? urc : -EIO;
    }

    if (strcmp(action, "restart") == 0) {
        if (cfg->anco_hook) {
            return cfg->anco_hook("restart", NULL, resp_json, resp_cap, cfg->anco_hook_ctx);
        }
        /* P0-03: Production restart exclusively submits the native lifecycle restart
         * transaction (dijun.anco_native.restart_req=1) after passing state-guard checks.
         * Legacy /vendor/bin/dijun_anco_native_ctl LXC --stop/--start fallback is permanently removed. */
        long prev_pid = 0;
        long prev_gen = 0;
        char prev_cid[96] = "";
        int grc = anco_check_restart_state_guard(cfg, &prev_pid, prev_cid, sizeof(prev_cid),
                                                 &prev_gen, err_out, err_cap);
        if (grc != 0) {
            return grc;
        }

        const char *pbin = cfg->param_bin[0] ? cfg->param_bin : "/system/bin/param";
        char *const p_argv[] = {
            (char *)pbin, (char *)"set",
            (char *)"dijun.anco_native.restart_req", (char *)"1", NULL
        };
        char pout[256] = "";
        int prc = run_cmd_argv_bounded(pbin, p_argv, 5000U, pout, sizeof(pout));
        if (prc != 0) {
            if (err_out && err_cap) {
                snprintf(err_out, err_cap, "提交原生安卓方案重启事务失败 (rc=%d): %s",
                         prc, pout[0] ? pout : "param set failed");
            }
            return prc;
        }
        uint32_t rseq = __atomic_fetch_add(&g_anco_restart_req_seq, 1U, __ATOMIC_RELAXED) + 1U;
        char e_out[384], e_cid[160];
        json_esc_ctrl(pout[0] ? pout : "已提交原生生命周期重启请求，等待新容器实例生效确认", e_out, sizeof(e_out));
        json_esc_ctrl(prev_cid, e_cid, sizeof(e_cid));
        int n = snprintf(resp_json, resp_cap,
                         "{\"ok\":true,\"code\":0,\"action\":\"restart\",\"via\":\"init_param_restart\","
                         "\"requestId\":\"restart-%u\",\"restartSubmitted\":true,"
                         "\"newInstanceConfirmed\":false,\"previousContainerId\":\"%s\","
                         "\"previousPid\":%ld,\"previousInstanceId\":\"%s\","
                         "\"previousInstanceGen\":%ld,\"legacyLxcFallbackRemoved\":true,"
                         "\"detail\":\"%s\"}",
                         rseq, e_cid, prev_pid, e_cid, prev_gen, e_out);
        return (n > 0 && (size_t)n < resp_cap) ? 0 : -ENOSPC;
    }

    if (strcmp(action, "gms_off") == 0 || strcmp(action, "gms_microg") == 0 ||
        strcmp(action, "gms_gms") == 0 || strcmp(action, "gms_rollback") == 0 ||
        strcmp(action, "gms_probe") == 0) {
        if (cfg->anco_hook) {
            return cfg->anco_hook(action, NULL, resp_json, resp_cap, cfg->anco_hook_ctx);
        }
        const char *mode_val = NULL;
        if (strcmp(action, "gms_off") == 0 || strcmp(action, "gms_rollback") == 0) mode_val = "off";
        else if (strcmp(action, "gms_microg") == 0) mode_val = "microg";
        else if (strcmp(action, "gms_gms") == 0) mode_val = "gms";

        const char *gbin = cfg->anco_gms_ctl_bin[0]
                               ? cfg->anco_gms_ctl_bin
                               : "/vendor/bin/dijun_anco_gms_overlay_ctl";
        char sf[320];
        snprintf(sf, sizeof(sf), "%s/anco_gms_overlay_status.json", cfg->vendor_dir);
        char *argv[12];
        int ai = 0;
        argv[ai++] = (char *)gbin;
        if (strcmp(action, "gms_probe") == 0) {
            argv[ai++] = (char *)"--probe";
        } else if (strcmp(action, "gms_rollback") == 0) {
            argv[ai++] = (char *)"--rollback";
        } else {
            argv[ai++] = (char *)"--apply";
            argv[ai++] = (char *)"--mode";
            argv[ai++] = (char *)mode_val;
        }
        argv[ai++] = (char *)"--status-file";
        argv[ai++] = sf;
        if (cfg->anco_gms_root[0]) {
            argv[ai++] = (char *)"--root";
            argv[ai++] = (char *)cfg->anco_gms_root;
            argv[ai++] = (char *)"--dry-run";
        }
        argv[ai] = NULL;

        /* P0-1 fix: heap-allocated 8192B head-preserving buffer so full controller JSON
         * (~730..1500B) is NEVER head-truncated into a Fail-Closed bypass! */
        size_t out_cap = 8192U;
        char *out = (char *)calloc(1U, out_cap);
        if (!out) return -ENOMEM;

        int grc = run_cmd_argv_bounded_mode(gbin, argv, 12000U, out, out_cap, 1);
        if (grc == 0) {
            /* GAP-P0-1-02 Link-3 Fix A: persist mode parameter and verify return code
             * so UI gmsModeParamValue and reboot state never silently drift. */
            if (mode_val && cfg->param_bin[0]) {
                char *const pargv[] = {
                    (char *)cfg->param_bin, (char *)"set",
                    (char *)"persist.dijun.anco_gms_overlay.mode", (char *)mode_val, NULL
                };
                char pout[128] = "";
                int prc_sync = run_cmd_argv_bounded(cfg->param_bin, pargv, 8000U, pout, sizeof(pout));
                if (prc_sync != 0) {
                    if (err_out && err_cap) {
                        snprintf(err_out, err_cap, "持久化 persist.dijun.anco_gms_overlay.mode=%s 失败 (rc=%d)", mode_val, prc_sync);
                    }
                    free(out);
                    return prc_sync < 0 ? prc_sync : -EIO;
                }
            }
            char detail_snip[384];
            size_t olen = strlen(out);
            if (olen > 320U) olen = 320U;
            memcpy(detail_snip, out, olen);
            detail_snip[olen] = '\0';
            char e_out[640];
            json_esc_ctrl(detail_snip[0] ? detail_snip : "GMS / microG 覆层操作完成", e_out, sizeof(e_out));
            free(out);
            int n = snprintf(resp_json, resp_cap,
                             "{\"ok\":true,\"code\":0,\"action\":\"%s\",\"mode\":\"%s\",\"via\":\"gms_overlay_ctl\",\"detail\":\"%s\"}",
                             action, mode_val ? mode_val : "probe", e_out);
            return (n > 0 && (size_t)n < resp_cap) ? 0 : -ENOSPC;
        }

        /* GAP-P0-1-02 Link-3 Fix B (strict least-privilege PID 1 CAP_SYS_ADMIN handoff):
         * dijun_ctrl_agent runs with caps=[] (MUST_DENY forbids CAP_SYS_ADMIN).
         * Only gms_off/gms_rollback invoke umount2() in gms_overlay_core.c, emitting exact
         * top-level trailing JSON field "last_error":"off rollback cleanup failed (-1)"
         * on -EPERM. Verify via strict anchored parser (immune to version/packages.*.error
         * spoofing), bounce param through rollback_pending -> off so OHOS init condition
         * job re-triggers even if already "off", and check param set return codes.
         * microg/gms NEVER enter this branch and remain 100% Fail-Closed (-EBADMSG). */
        if ((strcmp(action, "gms_off") == 0 || strcmp(action, "gms_rollback") == 0) &&
            cfg->param_bin[0]) {
            char last_err[256] = "";
            if (extract_gms_status_last_error(out, last_err, sizeof(last_err)) == 0 &&
                is_gms_off_eperm_last_error(last_err)) {
                char *const pargv_pend[] = {
                    (char *)cfg->param_bin, (char *)"set",
                    (char *)"persist.dijun.anco_gms_overlay.mode", (char *)"rollback_pending", NULL
                };
                char *const pargv_off[] = {
                    (char *)cfg->param_bin, (char *)"set",
                    (char *)"persist.dijun.anco_gms_overlay.mode", (char *)"off", NULL
                };
                char pout[128] = "";
                (void)run_cmd_argv_bounded(cfg->param_bin, pargv_pend, 8000U, pout, sizeof(pout));
                int prc_h = run_cmd_argv_bounded(cfg->param_bin, pargv_off, 8000U, pout, sizeof(pout));
                if (prc_h == 0) {
                    free(out);
                    int n = snprintf(resp_json, resp_cap,
                                     "{\"ok\":true,\"code\":0,\"action\":\"%s\",\"mode\":\"off\",\"via\":\"init_param_sysadmin_handoff\",\"detail\":\"检测到无 SYS_ADMIN 卸载 EPERM，已移交 PID 1 服务执行卸载回滚\"}",
                                     action);
                    return (n > 0 && (size_t)n < resp_cap) ? 0 : -ENOSPC;
                }
            }
        }

        /* Strict Fail-Closed: whenever controller actually ran (grc != -ENOENT) OR emitted JSON,
         * NEVER fall back to init parameter trigger! */
        if (grc != -ENOENT || out[0] == '{' || strstr(out, "\"schema\"") != NULL) {
            if (err_out && err_cap) {
                snprintf(err_out, err_cap, "GMS / microG 覆层校验未通过 (Fail-Closed, rc=%d)", grc);
            }
            free(out);
            return -EBADMSG;
        }
        free(out);

        /* Binary unavailable (-ENOENT): ONLY safe disable/rollback with explicit test param_bin may fallback;
         * enabling microg/gms without validated controller is strictly Fail-Closed! */
        if ((strcmp(action, "gms_off") == 0 || strcmp(action, "gms_rollback") == 0) && cfg->param_bin[0]) {
            char *const pargv[] = {
                (char *)cfg->param_bin, (char *)"set",
                (char *)"persist.dijun.anco_gms_overlay.mode", (char *)"off", NULL
            };
            char pout[128] = "";
            int prc2 = run_cmd_argv_bounded(cfg->param_bin, pargv, 8000U, pout, sizeof(pout));
            if (prc2 == 0) {
                int n = snprintf(resp_json, resp_cap,
                                 "{\"ok\":true,\"code\":0,\"action\":\"%s\",\"mode\":\"off\",\"via\":\"init_param\",\"detail\":\"已写入 persist.dijun.anco_gms_overlay.mode=off 触发按需回滚\"}",
                                 action);
                return (n > 0 && (size_t)n < resp_cap) ? 0 : -ENOSPC;
            }
        }
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "覆层控制器未就绪，已按 Fail-Closed 拦截 (rc=%d)", grc);
        }
        return -ENOENT;
    }

    if (err_out && err_cap) snprintf(err_out, err_cap, "不支持的安卓方案操作指令");
    return -EACCES;
}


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
    pthread_mutex_lock(&g_f2f3_umask_mtx);
    mode_t prev_mask = umask(want_mask);
    int brc = bind(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    int berr = errno;
    (void)umask(prev_mask);
    pthread_mutex_unlock(&g_f2f3_umask_mtx);
    if (brc != 0) { close(fd); return -berr; }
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
    pthread_mutex_t    privacy_mtx;
    ctrl_worker_slot_t workers[MAX_CTRL_WORKERS];
    uint32_t           active_workers;
    int                torch_active;
    uint32_t           torch_req_level;
    uint32_t           torch_req_cct;
    uint64_t           torch_epoch;
    uint64_t           torch_last_poll_ms;
    uint64_t           stat_torch_therm_ticks;
    uint64_t           stat_torch_epoch_aborts;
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

    if (hdr.payload_len > 0U && memchr(req_buf, '\0', hdr.payload_len) != NULL) {
        free(req_buf);
        send_err_json_ctrl(cfd, hdr.opcode, -EINVAL, "控制负载包含非法空字节");
        return;
    }

    char resp[3072];
    int handled_ok = 0;

    switch (hdr.opcode) {
    case DIJUN_OP_PING: {
        int n = snprintf(
            resp, sizeof(resp),
            "{\"ok\":true,\"agent\":\"dijun_ctrl_agent\",\"version\":\"2.0.0-r4p10w4\","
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
        char chg_b[384], pr_b[320], torch_b[320], gb_b[640], aud_b[384], ack_b[384];
        int nlp_mode = 0, legacy_orphan = 0, ack_present = 0;
        const char *nlp_src = "default";
        uint32_t dual_cct_ver = 0U, led_pol = 0U;
        char *nat_json_b = NULL, *gms_json_b = NULL;
        size_t nat_json_len = 0U, gms_json_len = 0U;

        pthread_mutex_lock(&srv->write_mtx);
        read_conf_with_default(&srv->cfg, "charging_policy.conf", chg_b, sizeof(chg_b));
        read_conf_with_default(&srv->cfg, "privacy_state.conf", pr_b, sizeof(pr_b));
        read_conf_with_default(&srv->cfg, "torch_state.conf", torch_b, sizeof(torch_b));
        /* P1-01: Never read retired orphan android_compat.conf; derive live state from runtime status JSONs. */
        (void)anco_ctrl_read_json_file(srv->cfg.vendor_dir, "anco_native_status.json",
                                       &nat_json_b, &nat_json_len);
        (void)anco_ctrl_read_json_file(srv->cfg.vendor_dir, "anco_gms_overlay_status.json",
                                       &gms_json_b, &gms_json_len);
        read_conf_with_default(&srv->cfg, DIJUN_GAME_BRIDGE_STATE_FILE, gb_b, sizeof(gb_b));
        read_conf_with_default(&srv->cfg, "audio_effects.conf", aud_b, sizeof(aud_b));
        ack_b[0] = '\0';
        if (read_reg_file_in_dir_nofollow(srv->cfg.vendor_dir, "audio_backend_ack.state",
                                          ack_b, sizeof(ack_b)) > 0) {
            ack_present = 1;
        }
        read_nlp_privacy_state_ctrl(&srv->cfg, &nlp_mode, &nlp_src, &legacy_orphan);
        dijun_ctrl_read_torch_capability(&srv->cfg, &dual_cct_ver, &led_pol);
        pthread_mutex_unlock(&srv->write_mtx);
        uint32_t batt_health_pct = dijun_ctrl_read_batt_health_pct(&srv->cfg);

        long chg_lim = 100, b80 = 0, norm_bp = -1, game_bp = 0, game_soc = 80;
        long t_lvl = 0, t_cct = 50, t_ma = 0, t_therm = 0;
        long anco_en = 0, gms_ro = 0, hw_acc = 0;
        if (nat_json_b && nat_json_len > 0U) {
            int nat_run = 0;
            if (anco_extract_json_bool_top_level(nat_json_b, nat_json_len, "running", &nat_run) && nat_run) {
                anco_en = 1;
                hw_acc = 1;
            }
        }
        if (gms_json_b && gms_json_len > 0U) {
            int gms_act = 0;
            char gms_mode[32] = "";
            anco_extract_json_str_top_level(gms_json_b, gms_json_len, "mode", gms_mode, sizeof(gms_mode));
            if (anco_extract_json_bool_top_level(gms_json_b, gms_json_len, "active", &gms_act) &&
                gms_act && strcmp(gms_mode, "off") != 0) {
                gms_ro = 1;
            }
        }
        free(nat_json_b);
        free(gms_json_b);
        long gb_act = 0, gb_rate = 135;
        long usb_bp = 1, dax3_p = 1, a2h_en = 0, bt_sp = 0, bt_ht = 0, bt_seq = 0;
        long ack_dax3 = -1, ack_bt_sp = 0, ack_bt_ht = 0, ack_bt_seq = 0;
        char gb_bundle[96] = "none";
        (void)parse_kv_long(chg_b, "charge_limit_pct", &chg_lim);
        (void)parse_kv_long(chg_b, "bypass_80_enabled", &b80);
        if (parse_kv_long(chg_b, DIJUN_R4P10_KEY_NORMAL_BYPASS_ENABLE, &norm_bp) == 0) {
            b80 = norm_bp ? 1L : 0L;
        }
        (void)parse_kv_long(chg_b, DIJUN_R4P10_GB_KEY_GAME_BYPASS_ENABLE, &game_bp);
        (void)parse_kv_long(chg_b, DIJUN_R4P10_GB_KEY_GAME_BYPASS_SOC_MIN, &game_soc);
        if (game_soc < (long)DIJUN_R4P10_GAME_BYPASS_SOC_MIN) game_soc = (long)DIJUN_R4P10_GAME_BYPASS_SOC_MIN;
        if (game_soc > (long)DIJUN_R4P10_GAME_BYPASS_SOC_MAX) game_soc = (long)DIJUN_R4P10_GAME_BYPASS_SOC_MAX;

        (void)parse_kv_long(aud_b, "usb_dac_bitperfect", &usb_bp);
        (void)parse_kv_long(aud_b, DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE, &dax3_p);
        (void)parse_kv_long(aud_b, "a2h_sync_enabled", &a2h_en);
        (void)parse_kv_long(aud_b, DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE, &bt_sp);
        (void)parse_kv_long(aud_b, DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE, &bt_ht);
        (void)parse_kv_long(aud_b, DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ, &bt_seq);
        if (dax3_p < 0 || dax3_p > 4) dax3_p = 0;
        if (!bt_sp) bt_ht = 0;
        if (ack_present) {
            (void)parse_kv_long(ack_b, DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE, &ack_dax3);
            (void)parse_kv_long(ack_b, DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE, &ack_bt_sp);
            (void)parse_kv_long(ack_b, DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE, &ack_bt_ht);
            (void)parse_kv_long(ack_b, DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ, &ack_bt_seq);
            if (!ack_bt_sp) ack_bt_ht = 0;
        }

        (void)parse_kv_long(torch_b, "torch_level", &t_lvl);
        (void)parse_kv_long(torch_b, "torch_cct", &t_cct);
        (void)parse_kv_long(torch_b, "torch_ma", &t_ma);
        (void)parse_kv_long(torch_b, "thermal_state", &t_therm);
        (void)parse_kv_long(gb_b, "active", &gb_act);
        (void)parse_kv_long(gb_b, "touch_report_rate_hz", &gb_rate);
        (void)parse_kv_line_str(gb_b, "bundle", gb_bundle, sizeof(gb_bundle));

        uint32_t pmask = 0U;
        for (uint32_t i = 0U; i < 6U; ++i) {
            long pv = 1;
            (void)parse_kv_long(pr_b, kPrivacyModuleKeys[i], &pv);
            if (pv != 0) pmask |= (1U << i);
        }

        char gb_esc[192];
        json_esc_ctrl(gb_bundle, gb_esc, sizeof(gb_esc));
        int32_t dax3_dsp = dijun_r4p10_dax3_ui_to_dsp((uint32_t)dax3_p);
        int n = snprintf(
            resp, sizeof(resp),
            "{\"ok\":true,\"agent\":\"dijun_ctrl_agent\",\"sovereignRetired\":true,"
            "\"unisuDecoupled\":true,\"physicalPowerKeyStock\":true,"
            "\"chargeLimit\":%ld,\"bypass80\":%s,\"normalBypassEnable\":%s,"
            "\"gameBypassEnable\":%s,\"gameBypassSocMin\":%ld,"
            "\"battHealthPct\":%u,"
            "\"usbDacBp\":%s,\"spatial_dapDax3Profile\":%ld,\"spatial_dapDax3DspProfile\":%d,"
            "\"a2hSync\":%s,\"btSpatialAudioEnable\":%s,\"btHeadTrackerEnable\":%s,"
            "\"btHeadTrackerRecenterSeq\":%ld,\"audioBackendConfirmed\":%s,"
            "\"audioBackendSpatialDapDax3Profile\":%ld,\"audioBackendBtSpatialEnable\":%s,"
            "\"audioBackendBtHeadTrackerEnable\":%s,\"audioBackendBtRecenterSeq\":%ld,"
            "\"purityMask\":%u,\"offlineNlp\":%s,\"nlpPrivacyMode\":%d,"
            "\"nlpPrivacySource\":\"%s\",\"legacyGnssNlpOrphan\":%s,"
            "\"powerMenuAdvanced\":false,\"torchLevel\":%ld,\"torchCct\":%ld,"
            "\"torchMa\":%ld,\"torchDualCctVerified\":%s,\"torchThermalState\":%ld,"
            "\"ancoEnabled\":%s,\"gmsOverlayRo\":%s,\"ancoHwAccel\":%s,"
            "\"gameBridgeActive\":%s,\"gameBridgeBundle\":\"%s\",\"gameBridgeRateHz\":%ld}",
            chg_lim, b80 ? "true" : "false", b80 ? "true" : "false",
            game_bp ? "true" : "false", game_soc,
            batt_health_pct,
            usb_bp ? "true" : "false", dax3_p, (int)dax3_dsp,
            a2h_en ? "true" : "false", bt_sp ? "true" : "false", bt_ht ? "true" : "false",
            bt_seq, ack_present ? "true" : "false",
            ack_dax3, ack_bt_sp ? "true" : "false", ack_bt_ht ? "true" : "false", ack_bt_seq,
            pmask, nlp_mode ? "true" : "false", nlp_mode, nlp_src,
            legacy_orphan ? "true" : "false",
            t_lvl, t_cct, t_ma, dual_cct_ver ? "true" : "false", t_therm,
            anco_en ? "true" : "false", gms_ro ? "true" : "false", hw_acc ? "true" : "false",
            gb_act ? "true" : "false", gb_esc, gb_rate);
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

        int orphan_cleared = 0;
        int privacy_applied = 0;
        int privacy_degraded = 0;
        int privacy_rollback_failed = 0;
        int privacy_code = 0;
        char aux_msg[160] = "";
        int is_privacy_conf = (strcmp(fname, "privacy_state.conf") == 0);

        pthread_mutex_lock(&srv->write_mtx);
        int wrc = 0;
        if (strcmp(fname, "audio_effects.conf") == 0) {
            /* Pre-check both files against symlinks, normalize Contract B (force HT=0 when spatial=0),
             * and mirror audio_profile.conf first. */
            char norm_eff[384] = "";
            wrc = check_vendor_target_not_symlink(srv->cfg.vendor_dir, "audio_effects.conf");
            if (wrc == 0) {
                wrc = sync_audio_profile_from_effects_locked(&srv->cfg, body,
                                                             norm_eff, sizeof(norm_eff));
            }
            if (wrc == 0) {
                const char *to_write = norm_eff[0] ? norm_eff : body;
                wrc = atomic_write_conf_nosymlink(srv->cfg.vendor_dir, fname,
                                                  to_write, strlen(to_write));
            }
        } else {
            wrc = atomic_write_conf_nosymlink(srv->cfg.vendor_dir, fname, body, strlen(body));
            if (wrc == 0 && is_privacy_conf &&
                srv->cfg.privacy_state_dir[0] &&
                strcmp(srv->cfg.privacy_state_dir, srv->cfg.vendor_dir) != 0 &&
                privacy_dir_ready_nosymlink(srv->cfg.privacy_state_dir)) {
                wrc = atomic_write_conf_nosymlink(srv->cfg.privacy_state_dir, fname,
                                                  body, strlen(body));
            }
        }
        if (wrc == 0 && strcmp(fname, DIJUN_NLP_PRIVACY_CONF_NAME) == 0) {
            orphan_cleared = cleanup_legacy_gnss_nlp_orphan_locked(srv->cfg.vendor_dir);
        }
        pthread_mutex_unlock(&srv->write_mtx);

        if (wrc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, wrc,
                               (wrc == -ELOOP) ? "拒绝写入符号链接配置文件 (ELOOP)" : "原子写入配置文件失败");
            break;
        }

        /* P1-18: Run dijun_privacy_apply under dedicated privacy_mtx AFTER releasing write_mtx
         * so torch/reboot/game-bridge requests are NEVER blocked by iptables subprocess latency! */
        if (is_privacy_conf) {
            pthread_mutex_lock(&srv->privacy_mtx);
            int prc = run_oneshot_privacy_apply_bounded(&srv->cfg, &privacy_degraded,
                                                        &privacy_rollback_failed,
                                                        aux_msg, sizeof(aux_msg));
            pthread_mutex_unlock(&srv->privacy_mtx);
            privacy_code = prc;
            if (prc == 0 || prc == 2) {
                privacy_applied = 1;
            } else {
                privacy_applied = 0;
            }
        }

        char msg_esc[320];
        json_esc_ctrl(aux_msg, msg_esc, sizeof(msg_esc));
        int n = snprintf(resp, sizeof(resp),
                         "{\"ok\":true,\"written\":\"%s\",\"configSaved\":true,"
                         "\"orphanCleared\":%s,\"privacyApplied\":%s,"
                         "\"privacyDegraded\":%s,\"privacyRollbackFailed\":%s,"
                         "\"privacyCode\":%d,\"privacyMessage\":\"%s\"}",
                         fname, orphan_cleared ? "true" : "false",
                         privacy_applied ? "true" : "false",
                         privacy_degraded ? "true" : "false",
                         privacy_rollback_failed ? "true" : "false",
                         privacy_code, msg_esc);
        if (n > 0) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)n);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_SET_TORCH: {
        uint32_t lvl = 0U, cct = 50U;
        int prc = dijun_torch_parse_request((const char *)req_buf, &lvl, &cct);
        if (prc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, prc,
                               (prc == -ERANGE)
                                   ? "手电筒挡位/色温/电流超出安全红线 (Fail-Closed)"
                                   : "SET_TORCH 请求格式无效");
            break;
        }
        dijun_torch_solution_t sol;
        char terr[160] = "";
        /* P0-10: Strict lock order write_mtx -> state_mtx so hardware apply and monotonic
         * torch_epoch / torch_active transition are serialized against thermal recheck. */
        pthread_mutex_lock(&srv->write_mtx);
        int trc = dijun_ctrl_apply_torch_256(&srv->cfg, lvl, cct, &sol, terr, sizeof(terr));
        if (trc == 0) {
            pthread_mutex_lock(&srv->state_mtx);
            srv->torch_epoch++;
            if (lvl > 0U && sol.eff_total_ma > 0U) {
                srv->torch_active = 1;
                srv->torch_req_level = lvl;
                srv->torch_req_cct = cct;
                srv->torch_last_poll_ms = mono_ms_now();
            } else {
                srv->torch_active = 0;
                srv->torch_req_level = 0U;
                srv->torch_req_cct = 50U;
            }
            pthread_mutex_unlock(&srv->state_mtx);
        }
        pthread_mutex_unlock(&srv->write_mtx);
        if (trc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, trc, terr[0] ? terr : "手电筒硬件下发失败");
            break;
        }
        wake_ctrl_server(srv);

        int n = snprintf(
            resp, sizeof(resp),
            "{\"ok\":true,\"level\":%u,\"cct\":%u,\"effMa\":%u,"
            "\"led1Ma\":%u,\"led2Ma\":%u,\"led1Reg\":%u,\"led2Reg\":%u,"
            "\"dualCctVerified\":%s,\"thermalState\":%u,\"thermalSensorOk\":%s}",
            sol.level, sol.effective_cct, sol.eff_total_ma,
            sol.led1_ma, sol.led2_ma, (unsigned)sol.led1_reg, (unsigned)sol.led2_reg,
            sol.dual_cct_verified ? "true" : "false", sol.thermal_state,
            sol.thermal_sensor_ok ? "true" : "false");
        if (n > 0) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)n);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_ARM_REBOOT: {
        const char *req_s = (const char *)req_buf;
        /* HARD REDLINE: Bootloader MUST NEVER write DJBC! */
        if (strstr(req_s, "bootloader") != NULL || strstr(req_s, "BOOTLOADER") != NULL) {
            send_err_json_ctrl(cfd, hdr.opcode, -EPERM,
                               "BLOCKED: Bootloader 严禁写入 DJBC，必须走 DoRebootExt(bootloader)");
            break;
        }
        long mode = -1, nonce = 0;
        if (parse_kv_long(req_s, "mode", &mode) != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, -EINVAL, "缺少重启目标模式");
            break;
        }
        if (mode != DJBC_MODE_RECOVERY && mode != DJBC_MODE_FASTBOOTD && mode != DJBC_MODE_AUTO_OTA) {
            send_err_json_ctrl(cfd, hdr.opcode, (mode == 4) ? -EPERM : -EINVAL,
                               "仅允许 Recovery(1)/Fastbootd(2)/AutoOTA(3) 写入 DJBC");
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
    case DIJUN_OP_POWER_ACTION: {
        const char *req_s = (const char *)req_buf;
        char act[32] = "";
        long confirmed = 0;
        if (parse_kv_line_str(req_s, "action", act, sizeof(act)) != 0 || !act[0]) {
            send_err_json_ctrl(cfd, hdr.opcode, -EINVAL, "缺少电源动作 action 字段");
            break;
        }
        if (parse_kv_long(req_s, "confirm", &confirmed) != 0 || confirmed != 1L) {
            send_err_json_ctrl(cfd, hdr.opcode, -EACCES, "拒绝未确认的电源动作 (需 confirm=1)");
            break;
        }
        int wrote_djbc = 0;
        char pmsg[160] = "";
        pthread_mutex_lock(&srv->write_mtx);
        int prc = dijun_ctrl_exec_power_action(&srv->cfg, act, 1, &wrote_djbc, pmsg, sizeof(pmsg));
        pthread_mutex_unlock(&srv->write_mtx);
        if (prc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, prc, pmsg[0] ? pmsg : "电源动作执行失败");
            break;
        }
        char esc[320];
        json_esc_ctrl(pmsg, esc, sizeof(esc));
        int n = snprintf(resp, sizeof(resp),
                         "{\"ok\":true,\"action\":\"%s\",\"wroteDjbc\":%s,\"message\":\"%s\"}",
                         act, wrote_djbc ? "true" : "false", esc);
        if (n > 0) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)n);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_GAME_BRIDGE_SYNC: {
        char cur_bid[64] = "";
        read_current_boot_id_from(srv->cfg.boot_id_path, cur_bid, sizeof(cur_bid));
        dijun_game_bridge_state_t gs;
        uint64_t now_ms = mono_ms_now();
        if (now_ms == 0ULL) now_ms = 1ULL;
        int grc = dijun_game_bridge_parse_and_normalize_v1((const char *)req_buf, cur_bid, now_ms, &gs);
        if (grc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, grc, "游戏桥接状态载荷不符合契约 A v1 规范");
            break;
        }
        char state_txt[1024];
        int fn = dijun_game_bridge_format_state(&gs, state_txt, sizeof(state_txt));
        if (fn <= 0) {
            send_err_json_ctrl(cfd, hdr.opcode, -ENOSPC, "格式化游戏桥接状态失败");
            break;
        }
        pthread_mutex_lock(&srv->write_mtx);
        int wrc = atomic_write_conf_nosymlink(srv->cfg.vendor_dir, DIJUN_GAME_BRIDGE_STATE_FILE,
                                              state_txt, (size_t)fn);
        pthread_mutex_unlock(&srv->write_mtx);
        if (wrc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, wrc, "原子写入 game_bridge.state 失败");
            break;
        }
        char besc[192];
        json_esc_ctrl(gs.bundle[0] ? gs.bundle : "none", besc, sizeof(besc));
        int n = snprintf(
            resp, sizeof(resp),
            "{\"ok\":true,\"schemaVersion\":1,\"bootId\":\"%s\",\"monoMs\":%llu,\"ttlMs\":%u,"
            "\"active\":%s,\"eventType\":\"%s\",\"bundle\":\"%s\",\"pid\":%d,\"uid\":%u,"
            "\"renderTid\":%d,\"minFps\":%u,\"maxFps\":%u,\"perfMode\":%u,"
            "\"fastinput300Hz\":%s,\"touchReportRateHz\":%u,\"perfProfile\":\"%s\","
            "\"gameBypassEnable\":%s,\"gameBypassSocMin\":%u}",
            gs.boot_id, (unsigned long long)gs.mono_ms, gs.ttl_ms,
            gs.active ? "true" : "false", dijun_r4p10_game_event_to_str(gs.event_type),
            besc, (int)gs.pid, gs.uid, (int)gs.render_tid, gs.min_fps, gs.max_fps, gs.perf_mode,
            gs.fastinput_300hz ? "true" : "false", gs.touch_report_rate_hz,
            dijun_game_perf_profile_name(gs.active, gs.perf_mode),
            gs.game_bypass_enable ? "true" : "false", gs.game_bypass_soc_min);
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
        char imsg[512] = "";
        int irc = run_pkg_installer_bounded(&srv->cfg, resolved, imsg, sizeof(imsg));
        if (irc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, irc, imsg[0] ? imsg : "直装执行失败");
            break;
        }
        char esc[1024];
        json_esc_ctrl(imsg, esc, sizeof(esc));
        int n = snprintf(resp, sizeof(resp), "{\"ok\":true,\"code\":0,\"message\":\"%s\"}", esc);
        if (n > 0) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)n);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_F2F3_LUT_CTL: {
        dijun_f2f3_lut_req_t lreq;
        char lerr[160] = "";
        int prc = dijun_ctrl_parse_f2f3_lut_req((const char *)req_buf, &lreq, lerr, sizeof(lerr));
        if (prc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, prc, lerr[0] ? lerr : "F-2/F-3 LUT 请求校验失败");
            break;
        }
        pthread_mutex_lock(&srv->write_mtx);
        int arc = dijun_ctrl_apply_f2f3_lut(&srv->cfg, &lreq, resp, sizeof(resp), lerr, sizeof(lerr));
        pthread_mutex_unlock(&srv->write_mtx);
        if (arc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, arc, lerr[0] ? lerr : "F-2/F-3 LUT 执行失败");
            break;
        }
        size_t rlen = strlen(resp);
        if (rlen > 0U) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)rlen);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_ANCO_CTL: {
        char *aresp = (char *)calloc(1U, 24576U);
        if (!aresp) {
            send_err_json_ctrl(cfd, hdr.opcode, -ENOMEM, "容器控制响应缓冲区分配失败");
            break;
        }
        char aerr[224] = "";
        pthread_mutex_lock(&srv->write_mtx);
        int arc = dijun_ctrl_handle_anco_ctl(&srv->cfg, (const char *)req_buf,
                                             aresp, 24576U, aerr, sizeof(aerr));
        pthread_mutex_unlock(&srv->write_mtx);
        if (arc != 0) {
            if (aresp[0] == '{') {
                (void)send_frame_ctrl(cfd, hdr.opcode, arc, aresp, (uint32_t)strlen(aresp));
                free(aresp);
                break;
            }
            free(aresp);
            send_err_json_ctrl(cfd, hdr.opcode, arc, aerr[0] ? aerr : "安卓方案控制操作失败");
            break;
        }
        size_t rlen = strlen(aresp);
        if (rlen > 0U) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, aresp, (uint32_t)rlen);
            handled_ok = 1;
        }
        free(aresp);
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
    if (srv->cfg.privacy_timeout_ms == 0U) srv->cfg.privacy_timeout_ms = 15000U;
    if (srv->cfg.torch_therm_poll_ms == 0U) srv->cfg.torch_therm_poll_ms = 2000U;
    srv->listen_fd = listen_fd;
    srv->owns_listen_fd = owns_listen_fd;
    srv->wake_efd = eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
    if (srv->wake_efd < 0) {
        free(srv);
        return NULL;
    }
    pthread_mutex_init(&srv->state_mtx, NULL);
    pthread_mutex_init(&srv->write_mtx, NULL);
    pthread_mutex_init(&srv->privacy_mtx, NULL);
    for (uint32_t i = 0U; i < MAX_CTRL_WORKERS; ++i) {
        srv->workers[i].cfd = -1;
        srv->workers[i].slot = i;
        srv->workers[i].srv = srv;
    }
    return srv;
}

static void recheck_active_torch_thermal(dijun_ctrl_server_t *srv, uint64_t *last_activity_ms) {
    uint32_t req_lvl = 0U, req_cct = 50U;
    uint64_t snap_epoch = 0ULL;
    int active = 0;
    pthread_mutex_lock(&srv->state_mtx);
    active = srv->torch_active;
    req_lvl = srv->torch_req_level;
    req_cct = srv->torch_req_cct;
    snap_epoch = srv->torch_epoch;
    pthread_mutex_unlock(&srv->state_mtx);
    if (!active || req_lvl == 0U) return;

    /* Test-only synchronization hook (zero locks held) to deterministically hit the
     * snapshot -> concurrent SET_TORCH(0/level) -> write_mtx race window. */
    if (srv->cfg.torch_recheck_before_write_hook) {
        srv->cfg.torch_recheck_before_write_hook(snap_epoch, srv->cfg.torch_recheck_hook_ctx);
    }

    dijun_torch_solution_t sol;
    memset(&sol, 0, sizeof(sol));
    pthread_mutex_lock(&srv->write_mtx);
    /* P0-10 second check under write_mtx -> state_mtx BEFORE touching hardware:
     * abort immediately if user turned torch OFF or changed level/epoch concurrently. */
    pthread_mutex_lock(&srv->state_mtx);
    int still_valid = (srv->torch_active &&
                       srv->torch_epoch == snap_epoch &&
                       srv->torch_req_level == req_lvl &&
                       srv->torch_req_cct == req_cct &&
                       req_lvl > 0U);
    if (!still_valid) {
        srv->stat_torch_epoch_aborts++;
        pthread_mutex_unlock(&srv->state_mtx);
        pthread_mutex_unlock(&srv->write_mtx);
        return;
    }
    pthread_mutex_unlock(&srv->state_mtx);

    int trc = dijun_ctrl_apply_torch_256(&srv->cfg, req_lvl, req_cct, &sol, NULL, 0U);

    uint64_t now = mono_ms_now();
    pthread_mutex_lock(&srv->state_mtx);
    srv->stat_torch_therm_ticks++;
    srv->torch_last_poll_ms = now;
    if (srv->torch_active && srv->torch_epoch == snap_epoch) {
        /* Overtemp shutoff (>=75 C -> eff_total_ma==0) or camera preemption (-EBUSY) exits lit state.
         * Ordinary flock contention (-ETIMEDOUT) or transient I/O errors MUST NOT clear torch_active! */
        if ((trc == 0 && (sol.eff_total_ma == 0U || sol.level == 0U)) || trc == -EBUSY) {
            srv->torch_epoch++;
            srv->torch_active = 0;
            srv->torch_req_level = 0U;
            srv->torch_req_cct = 50U;
            if (last_activity_ms) *last_activity_ms = now;
        }
    }
    pthread_mutex_unlock(&srv->state_mtx);
    pthread_mutex_unlock(&srv->write_mtx);
}

int dijun_ctrl_server_run(dijun_ctrl_server_t *srv) {
    if (!srv) return -EINVAL;
    int fl = fcntl(srv->listen_fd, F_GETFL, 0);
    if (fl >= 0 && !(fl & O_NONBLOCK)) {
        (void)fcntl(srv->listen_fd, F_SETFL, fl | O_NONBLOCK);
    }

    uint64_t last_activity_ms = mono_ms_now();
    int prev_torch_active = 0;
    uint32_t prev_active_workers = 0U;

    for (;;) {
        reap_ctrl_workers(srv, 0);

        int stopping = __atomic_load_n(&srv->stop_req, __ATOMIC_ACQUIRE);
        pthread_mutex_lock(&srv->state_mtx);
        uint32_t active = srv->active_workers;
        int torch_on = srv->torch_active;
        uint64_t torch_last_ms = srv->torch_last_poll_ms;
        pthread_mutex_unlock(&srv->state_mtx);
        if (stopping) break;

        uint64_t now_ms = mono_ms_now();
        if (active > 0U || prev_active_workers > 0U || (prev_torch_active && !torch_on)) {
            last_activity_ms = now_ms;
        }
        prev_active_workers = active;
        prev_torch_active = torch_on;

        int timeout_ms = -1;
        if (torch_on) {
            /* P0-10: NEVER idle-exit while torch is ON; run periodic thermal monitor */
            uint64_t poll_ms = (uint64_t)(srv->cfg.torch_therm_poll_ms ? srv->cfg.torch_therm_poll_ms : 2000U);
            if (now_ms >= torch_last_ms + poll_ms) {
                recheck_active_torch_thermal(srv, &last_activity_ms);
                continue;
            }
            uint64_t rem = (torch_last_ms + poll_ms) - now_ms;
            timeout_ms = (rem > 60000ULL) ? 60000 : (int)rem;
            if (timeout_ms < 1) timeout_ms = 1;
        } else if (active > 0U) {
            timeout_ms = -1;
        } else if (srv->cfg.idle_timeout_ms == 0U) {
            timeout_ms = -1;
        } else {
            uint64_t idle_ms = (uint64_t)srv->cfg.idle_timeout_ms;
            if (now_ms >= last_activity_ms + idle_ms) {
                break;
            }
            uint64_t rem = (last_activity_ms + idle_ms) - now_ms;
            timeout_ms = (rem > 60000ULL) ? 60000 : (int)rem;
            if (timeout_ms < 1) timeout_ms = 1;
        }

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
        if (prc == 0) {
            if (torch_on) {
                recheck_active_torch_thermal(srv, &last_activity_ms);
                continue;
            }
            break;
        }
        if (w_idx >= 0 && (pfds[w_idx].revents & POLLIN)) {
            uint64_t val = 0ULL;
            while (read(srv->wake_efd, &val, sizeof(val)) > 0) {}
        }
        if (l_idx >= 0 && (pfds[l_idx].revents & POLLIN)) {
            last_activity_ms = mono_ms_now();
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
                if (!chosen) break;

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
    pthread_mutex_destroy(&srv->privacy_mtx);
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

uint64_t dijun_ctrl_server_get_torch_ticks(dijun_ctrl_server_t *srv) {
    if (!srv) return 0ULL;
    pthread_mutex_lock(&srv->state_mtx);
    uint64_t v = srv->stat_torch_therm_ticks;
    pthread_mutex_unlock(&srv->state_mtx);
    return v;
}

uint64_t dijun_ctrl_server_get_torch_epoch_aborts(dijun_ctrl_server_t *srv) {
    if (!srv) return 0ULL;
    pthread_mutex_lock(&srv->state_mtx);
    uint64_t v = srv->stat_torch_epoch_aborts;
    pthread_mutex_unlock(&srv->state_mtx);
    return v;
}

int dijun_ctrl_server_is_torch_active(dijun_ctrl_server_t *srv) {
    if (!srv) return 0;
    pthread_mutex_lock(&srv->state_mtx);
    int v = srv->torch_active;
    pthread_mutex_unlock(&srv->state_mtx);
    return v;
}
