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
#include <sys/inotify.h>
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
    "power_menu_policy.conf",
    "mi_disp_policy.conf",
    "dp_pc_mode.conf"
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
    snprintf(pol->allowed_cmdline, sizeof(pol->allowed_cmdline), "org.paeoniaos.device.services");
    pol->allow_root_uid = 1;
    pol->require_cmdline_for_root = 0;
    pol->allow_ohos_app_uid_range = 1;
    pol->has_explicit_uid = 0;
    pol->require_cmdline_for_explicit = 1;
#ifdef __OHOS__
    pol->require_peersec = 1;
    pol->require_peersec_for_root = 1;
#else
    pol->require_peersec = selinux_fs_present();
    pol->require_peersec_for_root = pol->require_peersec;
#endif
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
    /* b000029 T5: Privacy oneshot executor defaults (dedicated state dir + CAP_NET_ADMIN init fallback) */
    snprintf(cfg->privacy_apply_bin, sizeof(cfg->privacy_apply_bin),
             "/vendor/bin/dijun_privacy_apply");
    snprintf(cfg->privacy_rules_path, sizeof(cfg->privacy_rules_path),
             "/vendor/etc/dijun/privacy_rules_130.conf");
    snprintf(cfg->privacy_state_dir, sizeof(cfg->privacy_state_dir),
             "/data/vendor/dijun_privacy");
    snprintf(cfg->param_bin, sizeof(cfg->param_bin), "/system/bin/param");
    snprintf(cfg->boot_id_path, sizeof(cfg->boot_id_path), "%s", DIJUN_R4P10_BOOT_ID_PROC_PATH);
    snprintf(cfg->shared_hald8_color_dir, sizeof(cfg->shared_hald8_color_dir), "/dev/unix/socket/dijun");
    snprintf(cfg->gpu_conf_mirror_dir, sizeof(cfg->gpu_conf_mirror_dir), "/dev/dijun_gpu_conf");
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
    cfg->enable_ext_torch_inotify = 1;
    snprintf(cfg->ext_torch_state_file, sizeof(cfg->ext_torch_state_file),
             "torch_ext_power.state");
    snprintf(cfg->display_policy_dir, sizeof(cfg->display_policy_dir),
             "/data/vendor/display");
    snprintf(cfg->aod_ipc_sock, sizeof(cfg->aod_ipc_sock),
             "%s", DIJUN_AOD_IPC_DEFAULT_SOCK);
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

static dijun_ctrl_peer_role_t peersec_classify_authorized(const char *sec, int is_root_peer) {
    if (!sec || !sec[0]) return DIJUN_CTRL_PEER_ROLE_NONE;
    if (!is_root_peer) {
        if (peersec_matches_exact_or_mls(sec, "system_basic_hap:s0") ||
            peersec_matches_exact_or_mls(sec, "dijun_control_hap:s0")) {
            return DIJUN_CTRL_PEER_ROLE_SYSTEM_APP;
        }
        return DIJUN_CTRL_PEER_ROLE_NONE;
    }
    /* Root peers MUST strictly match exact u:r:omnisu_root:s0 (zero sh/su/init/unknown bypass). */
    if (strcmp(sec, "u:r:omnisu_root:s0") == 0) {
        return DIJUN_CTRL_PEER_ROLE_OMNISU_CLI;
    }
    return DIJUN_CTRL_PEER_ROLE_NONE;
}

static int omnisu_cli_argv0_allowed(const char *a0, size_t a0_len) {
    if (!a0 || a0_len == 0U || a0_len >= 256U) return 0;
    for (size_t i = 0U; i < a0_len; ++i) {
        unsigned char c = (unsigned char)a0[i];
        if (c < 0x21U || c > 0x7EU) return 0;
        if (c == '.' && i + 1U < a0_len && a0[i + 1U] == '.') return 0;
    }
    static const char *const kAllowedOmCli[] = {
        "/system/bin/dijun_gfx_ab_bench",
        "/vendor/bin/dijun_gfx_ab_bench",
        "dijun_gfx_ab_bench",
        "/vendor/bin/dijun_ctrl_cli",
        "dijun_ctrl_cli"
    };
    for (size_t i = 0U; i < sizeof(kAllowedOmCli) / sizeof(kAllowedOmCli[0]); ++i) {
        if (strlen(kAllowedOmCli[i]) == a0_len &&
            memcmp(a0, kAllowedOmCli[i], a0_len) == 0) {
            return 1;
        }
    }
    return 0;
}

static int verify_proc_omnisu_cli_cmdline(int pdfd, char *reason_out, size_t reason_cap) {
    int fd = openat(pdfd, "cmdline", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_cmdline_unreadable(e=%d)", errno);
        return -EACCES;
    }
    char a0[256];
    size_t a0_len = 0U;
    int got_a0_end = 0;
    size_t total_read = 0U;
    char chunk[512];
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
        if (total_read > 16384U) {
            close(fd);
            if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_cmdline_oversize");
            return -EACCES;
        }
        if (!got_a0_end) {
            for (ssize_t i = 0; i < n; ++i) {
                unsigned char c = (unsigned char)chunk[i];
                if (c == '\0') {
                    got_a0_end = 1;
                    break;
                }
                if (c < 0x21U || c > 0x7EU) {
                    close(fd);
                    if (reason_out && reason_cap) {
                        snprintf(reason_out, reason_cap, "omnisu_cli_argv0_ctrl_char");
                    }
                    return -EACCES;
                }
                if (a0_len + 1U >= sizeof(a0)) {
                    close(fd);
                    if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_cmdline_argv0_oversize");
                    return -EACCES;
                }
                a0[a0_len++] = (char)c;
            }
        }
    }
    close(fd);
    if (a0_len == 0U) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_cmdline_empty");
        return -EACCES;
    }
    a0[a0_len] = '\0';
    if (!omnisu_cli_argv0_allowed(a0, a0_len)) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "omnisu_cli_cmdline_denied");
        return -EACCES;
    }
    return 0;
}

static int ctrl_opcode_allowed_for_role(dijun_ctrl_peer_role_t role, uint16_t opcode) {
    if (role == DIJUN_CTRL_PEER_ROLE_SYSTEM_APP) {
        return 1;
    }
    if (role == DIJUN_CTRL_PEER_ROLE_OMNISU_CLI) {
        return (opcode == DIJUN_OP_PING ||
                opcode == DIJUN_OP_GET_5STAGE_STATE ||
                opcode == DIJUN_OP_SET_5STAGE_SWITCH ||
                opcode == DIJUN_OP_ROLLBACK_5STAGE) ? 1 : 0;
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
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_cmdline_unreadable(e=%d)", errno);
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

int dijun_ctrl_verify_peer_ex(int client_fd, const dijun_ctrl_peer_policy_t *pol,
                              dijun_ctrl_peer_cred_t *out_cred,
                              dijun_ctrl_peer_role_t *out_role,
                              char *reason_out, size_t reason_cap) {
    if (out_role) *out_role = DIJUN_CTRL_PEER_ROLE_NONE;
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
        need_peersec = (pol->require_peersec_for_root || pol->require_peersec) ? 1 : 0;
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

    dijun_ctrl_peer_role_t role = DIJUN_CTRL_PEER_ROLE_SYSTEM_APP;
    if (need_peersec) {
        char peersec[256];
        int src = fetch_peer_sec_ctrl(client_fd, pol, peersec, sizeof(peersec));
        if (src != 0) {
            if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "so_peersec_unavailable");
            return -EACCES;
        }
        role = peersec_classify_authorized(peersec, is_root_peer);
        if (role == DIJUN_CTRL_PEER_ROLE_NONE) {
            if (reason_out && reason_cap) {
                snprintf(reason_out, reason_cap, "so_peersec_denied(%s)", peersec);
            }
            return -EACCES;
        }
    }

    const char *proot = pol->proc_root[0] ? pol->proc_root : "/proc";
    int prfd = open(proot, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (prfd < 0) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_root_unreadable");
        return -EACCES;
    }
    char pid_str[32];
    snprintf(pid_str, sizeof(pid_str), "%ld", (long)c1.pid);
    int pdfd = openat(prfd, pid_str, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(prfd);
    if (pdfd < 0) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_pid_missing_or_symlink(e=%d)", errno);
        return -EACCES;
    }

    char stat1[1024], stat2[1024], status[4096];
    uint64_t st_time1 = 0ULL, st_time2 = 0ULL;

    ssize_t sr1 = read_proc_file_ctrl(pdfd, "stat", stat1, sizeof(stat1));
    if (sr1 <= 0 || parse_proc_stat_starttime_ctrl(stat1, &st_time1) != 0) {
        close(pdfd);
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "proc_stat_invalid(r=%ld)", (long)sr1);
        return -EACCES;
    }

    ssize_t st_r = read_proc_file_ctrl(pdfd, "status", status, sizeof(status));
    if (st_r <= 0 || verify_proc_status_ids(status, c1.uid, c1.gid) != 0) {
        close(pdfd);
        if (reason_out && reason_cap) {
            snprintf(reason_out, reason_cap, "proc_uid_gid_mismatch(uid=%u,gid=%u,r=%ld)",
                     (unsigned)c1.uid, (unsigned)c1.gid, (long)st_r);
        }
        return -EACCES;
    }

    if (role == DIJUN_CTRL_PEER_ROLE_OMNISU_CLI) {
        if (verify_proc_omnisu_cli_cmdline(pdfd, reason_out, reason_cap) != 0) {
            close(pdfd);
            return -EACCES;
        }
    } else if (need_cmdline) {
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
    if (out_role) *out_role = role;
    return 0;
}

int dijun_ctrl_verify_peer(int client_fd, const dijun_ctrl_peer_policy_t *pol,
                           dijun_ctrl_peer_cred_t *out_cred,
                           char *reason_out, size_t reason_cap) {
    return dijun_ctrl_verify_peer_ex(client_fd, pol, out_cred, NULL, reason_out, reason_cap);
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
    } else if (strcmp(filename, "mi_disp_policy.conf") == 0) {
        static const char *const kDispKeys[] = {
            "multi_screen_same_color", "cie2015_enable", "color_mode_preset",
            "dc", "dc_enable", "dc_backlight", "gir_policy",
            "dbi_enable", "dbi_raw", "cie2015_d75",
            "nonblank_bl_floor_hw", "truetone_enable", "paper_matte_ebook"
        };
        for (size_t i = 0U; i < seen_cnt; ++i) {
            if (!key_in_allowlist(seen_keys[i], seen_lens[i], kDispKeys,
                                  sizeof(kDispKeys) / sizeof(kDispKeys[0]))) {
                if (err_out && err_cap) {
                    snprintf(err_out, err_cap, "mi_disp_policy.conf 包含未知键名");
                }
                return -EINVAL;
            }
        }
        dijun_ctrl_display_policy_t parsed_pol;
        return dijun_ctrl_parse_display_policy(body, &parsed_pol, err_out, err_cap);
    } else if (strcmp(filename, "dp_pc_mode.conf") == 0) {
        /* Wave L1 Plan 1A (R3) runtime-only DP Alt / PC mode allowlist (zero pseudo-switches).
         * Every key here is actively consumed at runtime by dijun_dp_workstation_daemon and
         * synced via real libbegetutil.z.so SetParameter to writable persist.* parameters:
         *   - enabled (0|1)               -> persist.dijun.pc_desktop.active + runtime gate
         *   - expand_enabled (0|1)        -> persist.display.expand.enabled (1-byte '0'|'1')
         *   - auto_pc_mode (0|1)          -> persist.sceneboard.ispcmode (true|false)
         *   - external_default_mode (0|1|2)-> monitor default mode + persist.dijun.dp_external_mode
         * Boot-time read-only const.* keys belong exclusively in static dp-alt-1a-layer .para files. */
        static const char *const kDpPcKeys[] = {
            "enabled", "expand_enabled", "auto_pc_mode", "external_default_mode"
        };
        for (size_t i = 0U; i < seen_cnt; ++i) {
            if (!key_in_allowlist(seen_keys[i], seen_lens[i], kDpPcKeys,
                                  sizeof(kDpPcKeys) / sizeof(kDpPcKeys[0]))) {
                if (err_out && err_cap) {
                    snprintf(err_out, err_cap, "dp_pc_mode.conf 包含非白名单键名");
                }
                return -EINVAL;
            }
        }
        static const char *const kBoolKeys[] = {
            "enabled", "expand_enabled", "auto_pc_mode"
        };
        char raw_val[32];
        for (size_t i = 0U; i < sizeof(kBoolKeys) / sizeof(kBoolKeys[0]); ++i) {
            int br = parse_kv_line_str(body, kBoolKeys[i], raw_val, sizeof(raw_val));
            if (br == -ENOENT) continue;
            if (br != 0 || raw_val[0] == '\0' || raw_val[1] != '\0' ||
                (raw_val[0] != '0' && raw_val[0] != '1')) {
                if (err_out && err_cap) {
                    snprintf(err_out, err_cap, "dp_pc_mode.conf 布尔键仅允许单字符 0 或 1");
                }
                return -ERANGE;
            }
        }
        int emr = parse_kv_line_str(body, "external_default_mode", raw_val, sizeof(raw_val));
        if (emr != -ENOENT) {
            if (emr != 0 || raw_val[0] == '\0' || raw_val[1] != '\0' ||
                (raw_val[0] != '0' && raw_val[0] != '1' && raw_val[0] != '2')) {
                if (err_out && err_cap) {
                    snprintf(err_out, err_cap, "external_default_mode 仅允许单字符 0(mirror)|1(extend)|2(pc)");
                }
                return -ERANGE;
            }
        }
    }
    return 0;
}

void dijun_ctrl_display_policy_defaults(dijun_ctrl_display_policy_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->multi_screen_same_color = 1U;
    out->color_mode_preset = 0U;
    out->dc_enable = 0U;
    out->dc_backlight = 0U;
    out->gir_policy = DIJUN_MI_DISP_GIR_POLICY_AUTO_BL;
    out->dbi_enable = 1U;
    out->dbi_raw = 0U;
    out->cie2015_d75 = 0U;
    out->nonblank_bl_floor_hw = 0U;
    out->truetone_enable = 0U;
    out->paper_matte_ebook = 0U;
}

int dijun_ctrl_parse_display_policy(const char *body,
                                    dijun_ctrl_display_policy_t *out,
                                    char *err_out, size_t err_cap) {
    if (!body || !out) return -EINVAL;
    dijun_ctrl_display_policy_defaults(out);

    long v_msc = 0, v_cie_en = 0, v_dc = 0, v_dc_en = 0, v = 0;
    int rc_msc = parse_kv_long(body, "multi_screen_same_color", &v_msc);
    int has_msc = (rc_msc == 0);
    if (rc_msc == -EINVAL || (has_msc && (v_msc < 0 || v_msc > 1))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "小米屏幕多屏同色开关超出 [0,1]");
        return -ERANGE;
    }
    int rc_cie_en = parse_kv_long(body, "cie2015_enable", &v_cie_en);
    int has_cie_en = (rc_cie_en == 0);
    if (rc_cie_en == -EINVAL || (has_cie_en && (v_cie_en < 0 || v_cie_en > 1))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cie2015_enable 别名开关超出 [0,1]");
        return -ERANGE;
    }
    if (has_msc && has_cie_en && v_msc != v_cie_en) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "multi_screen_same_color 与 cie2015_enable 键值冲突");
        return -EINVAL;
    }
    if (has_msc) out->multi_screen_same_color = (uint32_t)v_msc;
    else if (has_cie_en) out->multi_screen_same_color = (uint32_t)v_cie_en;

    int rc_dc = parse_kv_long(body, "dc", &v_dc);
    int has_dc = (rc_dc == 0);
    if (rc_dc == -EINVAL || (has_dc && (v_dc < 0 || v_dc > 1))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "DC 调光开关值超出 [0,1]");
        return -ERANGE;
    }
    int rc_dc_en = parse_kv_long(body, "dc_enable", &v_dc_en);
    int has_dc_en = (rc_dc_en == 0);
    if (rc_dc_en == -EINVAL || (has_dc_en && (v_dc_en < 0 || v_dc_en > 1))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "DC 调光别名开关值超出 [0,1]");
        return -ERANGE;
    }
    if (has_dc && has_dc_en && v_dc != v_dc_en) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "dc 与 dc_enable 键值冲突");
        return -EINVAL;
    }
    if (has_dc) out->dc_enable = (uint32_t)v_dc;
    else if (has_dc_en) out->dc_enable = (uint32_t)v_dc_en;

    int r_bl = parse_kv_long(body, "dc_backlight", &v);
    if (r_bl == -EINVAL || (r_bl == 0 && (v < 0 || v > (long)DIJUN_MI_DISP_DC_BL_MAX))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "dc_backlight 超出 [0,16383]");
        return -ERANGE;
    }
    if (r_bl == 0) out->dc_backlight = (uint32_t)v;

    int r_gir = parse_kv_long(body, "gir_policy", &v);
    if (r_gir == -EINVAL || (r_gir == 0 && (v < 0 || v > (long)DIJUN_MI_DISP_GIR_POLICY_AUTO_BL))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "GIR 策略超出 [0,2]");
        return -ERANGE;
    }
    if (r_gir == 0) out->gir_policy = (uint32_t)v;

    int r_dbi = parse_kv_long(body, "dbi_enable", &v);
    if (r_dbi == -EINVAL || (r_dbi == 0 && (v < 0 || v > 1))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "DBI 温漂补偿开关超出 [0,1]");
        return -ERANGE;
    }
    if (r_dbi == 0) out->dbi_enable = (uint32_t)v;

    int r_dbir = parse_kv_long(body, "dbi_raw", &v);
    if (r_dbir == -EINVAL || (r_dbir == 0 && v != 0 &&
        (v < (long)DIJUN_MI_DISP_DBI_TEMP_MIN || v > (long)DIJUN_MI_DISP_DBI_TEMP_MAX))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "DBI 补偿挡位必须为 0 或 [20,52]");
        return -ERANGE;
    }
    if (r_dbir == 0) out->dbi_raw = (uint32_t)v;

    int r_cie = parse_kv_long(body, "cie2015_d75", &v);
    if (r_cie == -EINVAL || (r_cie == 0 && (v < 0 || v > 1))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "CIE 2015 白点开关超出 [0,1]");
        return -ERANGE;
    }
    if (r_cie == 0) out->cie2015_d75 = (uint32_t)v;

    int r_fl = parse_kv_long(body, "nonblank_bl_floor_hw", &v);
    if (r_fl == -EINVAL || (r_fl == 0 && v != 0 &&
        (v < (long)DIJUN_MI_DISP_BL_FLOOR_MIN || v > (long)DIJUN_MI_DISP_BL_FLOOR_MAX))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "极暗背光下限必须为 0 或 [15,411]");
        return -ERANGE;
    }
    if (r_fl == 0) out->nonblank_bl_floor_hw = (uint32_t)v;

    int r_tt = parse_kv_long(body, "truetone_enable", &v);
    if (r_tt == -EINVAL || (r_tt == 0 && (v < 0 || v > 1))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "环境色温自适应开关超出 [0,1]");
        return -ERANGE;
    }
    if (r_tt == 0) out->truetone_enable = (uint32_t)v;

    int r_pm = parse_kv_long(body, "paper_matte_ebook", &v);
    if (r_pm == -EINVAL || (r_pm == 0 && (v < 0 || v > 1))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "类纸护眼模式开关超出 [0,1]");
        return -ERANGE;
    }
    if (r_pm == 0) out->paper_matte_ebook = (uint32_t)v;

    int r_cmp = parse_kv_long(body, "color_mode_preset", &v);
    if (r_cmp == -EINVAL || (r_cmp == 0 && (v < 0 || v > (long)DIJUN_MI_DISP_COLOR_MODE_PRESET_MAX))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "色彩模式预设超出 [0,3]");
        return -ERANGE;
    }
    if (r_cmp == 0) out->color_mode_preset = (uint32_t)v;

    return 0;
}

int dijun_ctrl_format_display_policy(const dijun_ctrl_display_policy_t *pol,
                                     char *out, size_t cap) {
    if (!pol || !out || cap < 180U) return -EINVAL;
    int has_raw = (pol->dbi_raw >= DIJUN_MI_DISP_DBI_TEMP_MIN &&
                   pol->dbi_raw <= DIJUN_MI_DISP_DBI_TEMP_MAX);
    int n;
    if (has_raw) {
        n = snprintf(
            out, cap,
            "multi_screen_same_color=%u\n"
            "color_mode_preset=%u\n"
            "dc=%u\n"
            "dc_backlight=%u\n"
            "gir_policy=%u\n"
            "dbi_enable=%u\n"
            "dbi_raw=%u\n"
            "cie2015_d75=%u\n"
            "nonblank_bl_floor_hw=%u\n"
            "truetone_enable=%u\n"
            "paper_matte_ebook=%u\n",
            pol->multi_screen_same_color ? 1U : 0U,
            pol->color_mode_preset <= DIJUN_MI_DISP_COLOR_MODE_PRESET_MAX ? pol->color_mode_preset : 0U,
            pol->dc_enable ? 1U : 0U,
            pol->dc_backlight,
            pol->gir_policy,
            pol->dbi_enable ? 1U : 0U,
            pol->dbi_raw,
            pol->cie2015_d75 ? 1U : 0U,
            pol->nonblank_bl_floor_hw,
            pol->truetone_enable ? 1U : 0U,
            pol->paper_matte_ebook ? 1U : 0U);
    } else {
        /* b000030 Track-2 (D5): Omit dbi_raw when manual raw override is inactive (0)
         * so composer_host auto thermal DBI band is never force-zeroed on policy reload. */
        n = snprintf(
            out, cap,
            "multi_screen_same_color=%u\n"
            "color_mode_preset=%u\n"
            "dc=%u\n"
            "dc_backlight=%u\n"
            "gir_policy=%u\n"
            "dbi_enable=%u\n"
            "cie2015_d75=%u\n"
            "nonblank_bl_floor_hw=%u\n"
            "truetone_enable=%u\n"
            "paper_matte_ebook=%u\n",
            pol->multi_screen_same_color ? 1U : 0U,
            pol->color_mode_preset <= DIJUN_MI_DISP_COLOR_MODE_PRESET_MAX ? pol->color_mode_preset : 0U,
            pol->dc_enable ? 1U : 0U,
            pol->dc_backlight,
            pol->gir_policy,
            pol->dbi_enable ? 1U : 0U,
            pol->cie2015_d75 ? 1U : 0U,
            pol->nonblank_bl_floor_hw,
            pol->truetone_enable ? 1U : 0U,
            pol->paper_matte_ebook ? 1U : 0U);
    }
    return (n > 0 && (size_t)n < cap) ? n : -ENOSPC;
}

void dijun_ctrl_display_runtime_defaults(dijun_ctrl_display_runtime_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    snprintf(out->cie2015_source, sizeof(out->cie2015_source), "fallback_none");
    snprintf(out->cie2015_lut_file, sizeof(out->cie2015_lut_file), "none");
}

static void sanitize_runtime_token(const char *src, char *dst, size_t cap, const char *fallback) {
    size_t j = 0U;
    if (src && src[0]) {
        for (size_t i = 0U; src[i] && j + 1U < cap; ++i) {
            unsigned char c = (unsigned char)src[i];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
                dst[j++] = (char)c;
            }
        }
    }
    if (j == 0U) {
        snprintf(dst, cap, "%s", fallback ? fallback : "none");
    } else {
        dst[j] = '\0';
    }
}

int dijun_ctrl_parse_display_runtime(const char *body,
                                     dijun_ctrl_display_runtime_t *out) {
    if (!body || !out) return -EINVAL;
    dijun_ctrl_display_runtime_defaults(out);
    long v = 0;
    char sbuf[96] = "";

    if (parse_kv_long(body, "cie2015_active", &v) == 0 && (v == 0 || v == 1))
        out->cie2015_active = (uint32_t)v;
    if (parse_kv_line_str(body, "cie2015_source", sbuf, sizeof(sbuf)) == 0) {
        if (strcmp(sbuf, "persist") == 0 || strcmp(sbuf, "vendor_o2s") == 0 ||
            strcmp(sbuf, "fallback_none") == 0) {
            snprintf(out->cie2015_source, sizeof(out->cie2015_source), "%s", sbuf);
        }
    }
    sbuf[0] = '\0';
    if (parse_kv_line_str(body, "cie2015_lut_file", sbuf, sizeof(sbuf)) == 0) {
        sanitize_runtime_token(sbuf, out->cie2015_lut_file, sizeof(out->cie2015_lut_file), "none");
    }
    if (parse_kv_long(body, "dc_hw_supported", &v) == 0 && (v == 0 || v == 1))
        out->dc_hw_supported = (uint32_t)v;
    if (parse_kv_long(body, "flatmode_hw_supported", &v) == 0 && (v == 0 || v == 1))
        out->flatmode_hw_supported = (uint32_t)v;
    if (parse_kv_long(body, "dbi_hw_val", &v) == 0 && v >= 0 && v <= 100)
        out->dbi_hw_val = (uint32_t)v;
    if (parse_kv_long(body, "ambient_cct_k", &v) == 0 &&
        (v == 0 || (v >= 2500 && v <= 8500)))
        out->ambient_cct_k = (uint32_t)v;
    if (parse_kv_long(body, "policy_synced", &v) == 0 && (v == 0 || v == 1))
        out->policy_synced = (uint32_t)v;

    out->present = 1U;
    return 0;
}

static int read_reg_file_in_dir_nofollow(const char *dir_path, const char *filename,
                                         char *out, size_t cap);

int dijun_ctrl_read_display_runtime(const dijun_ctrl_cfg_t *cfg,
                                    dijun_ctrl_display_runtime_t *out) {
    dijun_ctrl_display_runtime_defaults(out);
    if (!cfg || !out) return -EINVAL;
    char buf[768];
    buf[0] = '\0';
    int r = -ENOENT;
    if (cfg->display_policy_dir[0]) {
        r = read_reg_file_in_dir_nofollow(cfg->display_policy_dir,
                                          DIJUN_COLOR_RUNTIME_STATE_FILE,
                                          buf, sizeof(buf));
    }
    if (r <= 0 && cfg->vendor_dir[0] &&
        strcmp(cfg->vendor_dir, cfg->display_policy_dir) != 0) {
        r = read_reg_file_in_dir_nofollow(cfg->vendor_dir,
                                          DIJUN_COLOR_RUNTIME_STATE_FILE,
                                          buf, sizeof(buf));
    }
    if (r > 0) {
        return dijun_ctrl_parse_display_runtime(buf, out);
    }
    return -ENOENT;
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

static int notify_display_color_update_dgram(const dijun_ctrl_cfg_t *cfg);

static int read_display_policy_locked(const dijun_ctrl_cfg_t *cfg,
                                      dijun_ctrl_display_policy_t *out,
                                      int *synced_out) {
    dijun_ctrl_display_policy_defaults(out);
    if (synced_out) *synced_out = 0;
    if (!cfg || !out) return -EINVAL;
    char buf[1024];
    buf[0] = '\0';
    int r = -ENOENT;
    int from_primary = 0;
    if (cfg->display_policy_dir[0]) {
        r = read_reg_file_in_dir_nofollow(cfg->display_policy_dir, "mi_disp_policy.conf",
                                          buf, sizeof(buf));
        if (r > 0) from_primary = 1;
    }
    if (r <= 0 && cfg->vendor_dir[0]) {
        r = read_reg_file_in_dir_nofollow(cfg->vendor_dir, "mi_disp_policy.conf",
                                          buf, sizeof(buf));
    }
    if (r <= 0 && cfg->default_conf_dir[0]) {
        r = read_reg_file_in_dir_nofollow(cfg->default_conf_dir, "mi_disp_policy.conf.default",
                                          buf, sizeof(buf));
        if (r <= 0) {
            r = read_reg_file_in_dir_nofollow(cfg->default_conf_dir, "mi_disp_policy.conf",
                                              buf, sizeof(buf));
        }
    }
    if (r > 0) {
        dijun_ctrl_display_policy_t tmp;
        if (dijun_ctrl_parse_display_policy(buf, &tmp, NULL, 0U) == 0) {
            *out = tmp;
            /* Sync mirror/default into primary /data/vendor/display/mi_disp_policy.conf when the
             * primary directory exists so policy_synced transitions honestly to 1, and notify
             * composer_host immediately via COLOR_UPDATE datagram. */
            if (!from_primary && cfg->display_policy_dir[0]) {
                struct stat dst;
                if (lstat(cfg->display_policy_dir, &dst) == 0 && S_ISDIR(dst.st_mode)) {
                    char formatted[512];
                    int flen = dijun_ctrl_format_display_policy(out, formatted, sizeof(formatted));
                    if (flen > 0 &&
                        atomic_write_conf_nosymlink(cfg->display_policy_dir,
                                                    "mi_disp_policy.conf",
                                                    formatted, (size_t)flen) == 0) {
                        from_primary = 1;
                        if (!cfg->display_wave_h2_hook) {
                            (void)notify_display_color_update_dgram(cfg);
                        }
                    }
                }
            }
            /* Honestly report synced=1 ONLY when primary /data/vendor/display/mi_disp_policy.conf exists */
            if (synced_out) *synced_out = from_primary ? 1 : 0;
            return 0;
        }
    } else if (!from_primary && cfg->display_policy_dir[0]) {
        /* Cold boot with existing /data/vendor/display dir and no conf yet: seed canonical defaults
         * and immediately notify composer_host so display_color_runtime.state updates policy_synced=1. */
        struct stat dst;
        if (lstat(cfg->display_policy_dir, &dst) == 0 && S_ISDIR(dst.st_mode)) {
            char formatted[512];
            int flen = dijun_ctrl_format_display_policy(out, formatted, sizeof(formatted));
            if (flen > 0 &&
                atomic_write_conf_nosymlink(cfg->display_policy_dir,
                                            "mi_disp_policy.conf",
                                            formatted, (size_t)flen) == 0) {
                if (synced_out) *synced_out = 1;
                if (!cfg->display_wave_h2_hook) {
                    (void)notify_display_color_update_dgram(cfg);
                }
            }
        }
    }
    return 0;
}

/* Wire-exact 32B DIJUN_AOD_CMD_COLOR_UPDATE datagram matching bsp/display-vdi/src/composer_vdi/dijun_aod_ipc.h */
#define DIJUN_AOD_IPC_WIRE_MAGIC            0x44414F44U
#define DIJUN_AOD_IPC_WIRE_VERSION          1U
#define DIJUN_AOD_IPC_WIRE_CMD_COLOR_UPDATE 11U

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t cmd;
    uint32_t ambient_lux;
    uint8_t  prox_near;
    uint8_t  force_off;
    uint8_t  battery_pct;
    uint8_t  charging;
    uint32_t dwell_ms;
    uint32_t shift_step;
    uint64_t timestamp_ns;
} dijun_aod_ipc_wire_msg_t;

_Static_assert(sizeof(dijun_aod_ipc_wire_msg_t) == 32U,
               "dijun_aod_ipc_wire_msg_t must remain 32 bytes");
_Static_assert(offsetof(dijun_aod_ipc_wire_msg_t, cmd) == 6U,
               "dijun_aod_ipc_wire_msg_t.cmd offset mismatch");
_Static_assert(offsetof(dijun_aod_ipc_wire_msg_t, timestamp_ns) == 24U,
               "dijun_aod_ipc_wire_msg_t.timestamp_ns offset mismatch");

static int notify_display_color_update_dgram(const dijun_ctrl_cfg_t *cfg) {
    if (!cfg || !cfg->aod_ipc_sock[0]) return -ENOENT;
    size_t slen = strlen(cfg->aod_ipc_sock);
    struct sockaddr_un sa;
    if (slen == 0U || slen >= sizeof(sa.sun_path)) return -ENAMETOOLONG;

    struct stat sst;
    if (lstat(cfg->aod_ipc_sock, &sst) != 0) return -errno;
    if (S_ISLNK(sst.st_mode)) return -ELOOP;
    if (!S_ISSOCK(sst.st_mode)) return -ENOTSOCK;

    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, cfg->aod_ipc_sock, slen + 1U);

    dijun_aod_ipc_wire_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.magic = DIJUN_AOD_IPC_WIRE_MAGIC;
    msg.version = DIJUN_AOD_IPC_WIRE_VERSION;
    msg.cmd = DIJUN_AOD_IPC_WIRE_CMD_COLOR_UPDATE;
    msg.battery_pct = 0xFFU;
    msg.charging = 0xFFU;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0 && ts.tv_sec >= 0) {
        msg.timestamp_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    }

    socklen_t addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + slen + 1U);
    ssize_t w = sendto(fd, &msg, sizeof(msg), MSG_DONTWAIT | MSG_NOSIGNAL,
                       (const struct sockaddr *)&sa, addrlen);
    int rc = (w == (ssize_t)sizeof(msg)) ? 0 : ((w < 0) ? -errno : -EIO);
    close(fd);
    return rc;
}

static int persist_display_policy_locked(const dijun_ctrl_cfg_t *cfg,
                                         const dijun_ctrl_display_policy_t *pol,
                                         int *primary_written_out) {
    if (primary_written_out) *primary_written_out = 0;
    if (!cfg || !pol) return -EINVAL;
    char formatted[512];
    int flen = dijun_ctrl_format_display_policy(pol, formatted, sizeof(formatted));
    if (flen <= 0) return -ENOSPC;

    int primary_ok = 0;
    if (cfg->display_policy_dir[0]) {
        struct stat dst;
        if (lstat(cfg->display_policy_dir, &dst) == 0) {
            if (!S_ISDIR(dst.st_mode)) return -ELOOP;
            int prc = atomic_write_conf_nosymlink(cfg->display_policy_dir,
                                                  "mi_disp_policy.conf",
                                                  formatted, (size_t)flen);
            if (prc != 0) return prc;
            primary_ok = 1;
        } else if (errno != ENOENT) {
            return -errno;
        }
    }
    if (primary_written_out) *primary_written_out = primary_ok;

    if (cfg->vendor_dir[0] &&
        strcmp(cfg->vendor_dir, cfg->display_policy_dir) != 0) {
        int mrc = atomic_write_conf_nosymlink(cfg->vendor_dir,
                                              "mi_disp_policy.conf",
                                              formatted, (size_t)flen);
        if (mrc != 0) return mrc;
    } else if (!primary_ok) {
        return -ENOENT;
    }
    return 0;
}

static int apply_wave_h2_feature_to_policy(dijun_ctrl_display_policy_t *pol,
                                           uint32_t feature, int32_t value,
                                           char *err_out, size_t err_cap) {
    if (!pol) return -EINVAL;
    switch (feature) {
    case DIJUN_WAVE_H2_FEAT_DC_DIMMING:
        if (value != 0 && value != 1) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "DC 调光参数必须为 0 或 1");
            return -ERANGE;
        }
        pol->dc_enable = (uint32_t)value;
        return 0;
    case DIJUN_WAVE_H2_FEAT_GIR_UNIFORMITY:
        if (value < 0 || value > (int32_t)DIJUN_MI_DISP_GIR_POLICY_AUTO_BL) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "GIR 策略超出 [0,2]");
            return -ERANGE;
        }
        pol->gir_policy = (uint32_t)value;
        return 0;
    case DIJUN_WAVE_H2_FEAT_DBI_THERMAL_COMP:
        if (value == 0 || value == 1) {
            pol->dbi_enable = (uint32_t)value;
            pol->dbi_raw = 0U;
            return 0;
        }
        if (value >= (int32_t)DIJUN_MI_DISP_DBI_TEMP_MIN &&
            value <= (int32_t)DIJUN_MI_DISP_DBI_TEMP_MAX) {
            pol->dbi_enable = 1U;
            pol->dbi_raw = (uint32_t)value;
            return 0;
        }
        if (err_out && err_cap) snprintf(err_out, err_cap, "DBI 补偿值必须为 0/1 或 [20,52]");
        return -ERANGE;
    case DIJUN_WAVE_H2_FEAT_CIE2015_WHITEPOINT:
        if (value != 0 && value != 1) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "小米多屏同色白点参数必须为 0(D65) 或 1(D75)");
            return -ERANGE;
        }
        pol->cie2015_d75 = (uint32_t)value;
        return 0;
    case DIJUN_WAVE_H2_FEAT_TRUETONE_ENABLE:
        if (value != 0 && value != 1) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "环境色温自适应参数必须为 0 或 1");
            return -ERANGE;
        }
        pol->truetone_enable = (uint32_t)value;
        return 0;
    case DIJUN_WAVE_H2_FEAT_ULTRA_DARK_FLOOR:
        if (value != 0 &&
            (value < (int32_t)DIJUN_MI_DISP_BL_FLOOR_MIN ||
             value > (int32_t)DIJUN_MI_DISP_BL_FLOOR_MAX)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "极暗背光下限必须为 0 或 [15,411]");
            return -ERANGE;
        }
        pol->nonblank_bl_floor_hw = (uint32_t)value;
        return 0;
    case DIJUN_WAVE_H2_FEAT_PAPER_MATTE_EBOOK:
        if (value != 0 && value != 1) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "类纸护眼模式参数必须为 0 或 1");
            return -ERANGE;
        }
        pol->paper_matte_ebook = (uint32_t)value;
        return 0;
    case DIJUN_WAVE_H2_FEAT_MULTI_SCREEN_SAME_COLOR:
        if (value != 0 && value != 1) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "小米屏幕多屏同色参数必须为 0 或 1");
            return -ERANGE;
        }
        pol->multi_screen_same_color = (uint32_t)value;
        return 0;
    case DIJUN_WAVE_H2_FEAT_COLOR_MODE_PRESET:
        if (value < 0 || value > (int32_t)DIJUN_MI_DISP_COLOR_MODE_PRESET_MAX) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "色彩模式预设必须为 [0,3]");
            return -ERANGE;
        }
        pol->color_mode_preset = (uint32_t)value;
        return 0;
    default:
        if (err_out && err_cap) snprintf(err_out, err_cap, "不支持的 Wave H2 显示特性编号");
        return -ENOTSUP;
    }
}

static int format_wave_h2_resp_json(const dijun_ctrl_display_policy_t *pol,
                                    const dijun_ctrl_display_runtime_t *rt,
                                    const char *action,
                                    int primary_written,
                                    uint32_t wave_feat,
                                    int32_t wave_val,
                                    int hook_rc,
                                    int hot_notified,
                                    char *out, size_t cap) {
    char act_esc[48];
    char src_esc[48];
    char lut_esc[80];
    dijun_ctrl_display_runtime_t rt_def;
    if (!rt) {
        dijun_ctrl_display_runtime_defaults(&rt_def);
        rt = &rt_def;
    }
    json_esc_ctrl(action ? action : "status", act_esc, sizeof(act_esc));
    int n;
    if (rt->present) {
        json_esc_ctrl(rt->cie2015_source, src_esc, sizeof(src_esc));
        json_esc_ctrl(rt->cie2015_lut_file, lut_esc, sizeof(lut_esc));
        n = snprintf(
            out, cap,
            "{\"ok\":true,\"action\":\"%s\",\"configSaved\":true,"
            "\"displayPrimaryWritten\":%s,\"hotNotifySent\":%s,"
            "\"waveH2Feature\":%u,\"waveH2Value\":%d,\"waveH2HookRc\":%d,"
            "\"dispMultiScreenSameColor\":%s,\"dispColorModePreset\":%u,"
            "\"dispDcEnable\":%s,\"dispDcBacklight\":%u,\"dispGirPolicy\":%u,"
            "\"dispDbiEnable\":%s,\"dispDbiRaw\":%u,\"dispCie2015D75\":%s,"
            "\"dispNonblankBlFloorHw\":%u,\"dispTruetoneEnable\":%s,"
            "\"dispPaperMatteEbook\":%s,\"dispPolicySynced\":%s,"
            "\"dispRuntimeStatePresent\":true,\"dispCie2015Active\":%s,"
            "\"dispCie2015Source\":\"%s\",\"dispCie2015LutFile\":\"%s\","
            "\"dispDcHwSupported\":%s,\"dispFlatmodeHwSupported\":%s,"
            "\"dispDbiHwVal\":%u,\"dispAmbientCctK\":%u,"
            "\"dispRuntimePolicySynced\":%s,\"policy_synced\":%s}",
            act_esc,
            primary_written ? "true" : "false",
            hot_notified ? "true" : "false",
            wave_feat, (int)wave_val, hook_rc,
            pol->multi_screen_same_color ? "true" : "false",
            pol->color_mode_preset,
            pol->dc_enable ? "true" : "false",
            pol->dc_backlight,
            pol->gir_policy,
            pol->dbi_enable ? "true" : "false",
            pol->dbi_raw,
            pol->cie2015_d75 ? "true" : "false",
            pol->nonblank_bl_floor_hw,
            pol->truetone_enable ? "true" : "false",
            pol->paper_matte_ebook ? "true" : "false",
            primary_written ? "true" : "false",
            rt->cie2015_active ? "true" : "false",
            src_esc,
            lut_esc,
            rt->dc_hw_supported ? "true" : "false",
            rt->flatmode_hw_supported ? "true" : "false",
            rt->dbi_hw_val,
            rt->ambient_cct_k,
            rt->policy_synced ? "true" : "false",
            rt->policy_synced ? "true" : "false");
    } else {
        /* When display_color_runtime.state is absent, omit misleading dispCie2015* details
         * (aligned bidirectionally with T4-R2 control_bridge / parseControlStateJson). */
        n = snprintf(
            out, cap,
            "{\"ok\":true,\"action\":\"%s\",\"configSaved\":true,"
            "\"displayPrimaryWritten\":%s,\"hotNotifySent\":%s,"
            "\"waveH2Feature\":%u,\"waveH2Value\":%d,\"waveH2HookRc\":%d,"
            "\"dispMultiScreenSameColor\":%s,\"dispColorModePreset\":%u,"
            "\"dispDcEnable\":%s,\"dispDcBacklight\":%u,\"dispGirPolicy\":%u,"
            "\"dispDbiEnable\":%s,\"dispDbiRaw\":%u,\"dispCie2015D75\":%s,"
            "\"dispNonblankBlFloorHw\":%u,\"dispTruetoneEnable\":%s,"
            "\"dispPaperMatteEbook\":%s,\"dispPolicySynced\":%s,"
            "\"dispRuntimeStatePresent\":false,\"dispRuntimePolicySynced\":false,"
            "\"policy_synced\":%s}",
            act_esc,
            primary_written ? "true" : "false",
            hot_notified ? "true" : "false",
            wave_feat, (int)wave_val, hook_rc,
            pol->multi_screen_same_color ? "true" : "false",
            pol->color_mode_preset,
            pol->dc_enable ? "true" : "false",
            pol->dc_backlight,
            pol->gir_policy,
            pol->dbi_enable ? "true" : "false",
            pol->dbi_raw,
            pol->cie2015_d75 ? "true" : "false",
            pol->nonblank_bl_floor_hw,
            pol->truetone_enable ? "true" : "false",
            pol->paper_matte_ebook ? "true" : "false",
            primary_written ? "true" : "false",
            primary_written ? "true" : "false");
    }
    return (n > 0 && (size_t)n < cap) ? 0 : -ENOSPC;
}

int dijun_ctrl_apply_wave_h2_display(const dijun_ctrl_cfg_t *cfg,
                                     const char *req_payload,
                                     char *resp_json, size_t resp_cap,
                                     char *err_out, size_t err_cap) {
    if (!cfg || !req_payload || !resp_json || resp_cap < 256U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "显示策略请求参数无效");
        return -EINVAL;
    }
    size_t rlen = strlen(req_payload);
    if (rlen == 0U || rlen > 2048U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "显示策略请求长度越界");
        return -EINVAL;
    }
    for (size_t i = 0U; i < rlen; ++i) {
        unsigned char c = (unsigned char)req_payload[i];
        if ((c < 0x20U && c != '\n') || c == 0x7FU ||
            c == ';' || c == '|' || c == '&' || c == '`' || c == '$' ||
            c == '<' || c == '>' || c == '\\' || c == '\'' || c == '"') {
            if (err_out && err_cap) snprintf(err_out, err_cap, "显示策略负载包含非法字符");
            return -EINVAL;
        }
    }

    char action[32] = "";
    (void)parse_kv_line_str(req_payload, "action", action, sizeof(action));

    dijun_ctrl_display_policy_t pol;
    dijun_ctrl_display_runtime_t rt;
    int synced = 0;
    (void)read_display_policy_locked(cfg, &pol, &synced);
    (void)dijun_ctrl_read_display_runtime(cfg, &rt);

    if (strcmp(action, "status") == 0) {
        return format_wave_h2_resp_json(&pol, &rt, "status", synced, 0U, 0, 0, 0, resp_json, resp_cap);
    }

    long feat_l = 0, val_l = 0;
    if (strcmp(action, "set_feature") == 0 ||
        (action[0] == '\0' && parse_kv_long(req_payload, "feature", &feat_l) == 0)) {
        if (parse_kv_long(req_payload, "feature", &feat_l) != 0 ||
            parse_kv_long(req_payload, "value", &val_l) != 0 ||
            feat_l < 0 || feat_l > 64 || val_l < -1 || val_l > 65535) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "Wave H2 单项特性参数格式错误");
            return -EINVAL;
        }
        int arc = apply_wave_h2_feature_to_policy(&pol, (uint32_t)feat_l, (int32_t)val_l,
                                                  err_out, err_cap);
        if (arc != 0) return arc;
        int prim = 0;
        int prc = persist_display_policy_locked(cfg, &pol, &prim);
        if (prc != 0) {
            if (err_out && err_cap) {
                snprintf(err_out, err_cap,
                         (prc == -ELOOP) ? "拒绝写入符号链接显示策略文件 (ELOOP)"
                                         : "写入显示策略文件失败");
            }
            return prc;
        }
        int hrc = 0;
        int hot_ok = 0;
        if (cfg->display_wave_h2_hook) {
            hrc = cfg->display_wave_h2_hook((uint32_t)feat_l, (int32_t)val_l,
                                            cfg->display_wave_h2_hook_ctx);
            hot_ok = (prim && hrc == 0) ? 1 : 0;
        } else if (prim) {
            hrc = notify_display_color_update_dgram(cfg);
            hot_ok = (hrc == 0) ? 1 : 0;
        } else {
            hrc = -ENOENT;
            hot_ok = 0;
        }
        (void)dijun_ctrl_read_display_runtime(cfg, &rt);
        return format_wave_h2_resp_json(&pol, &rt, "set_feature", prim,
                                        (uint32_t)feat_l, (int32_t)val_l, hrc, hot_ok,
                                        resp_json, resp_cap);
    }

    if (strcmp(action, "set_policy") == 0) {
        /* Build clean body without action= line and validate via strict allowlist */
        char body_only[1024];
        size_t boff = 0U;
        const char *p = req_payload;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t llen = nl ? (size_t)(nl - p) : strlen(p);
            if (llen > 0U && !(llen >= 7U && strncmp(p, "action=", 7U) == 0)) {
                if (boff + llen + 2U >= sizeof(body_only)) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "显示策略负载过长");
                    return -EMSGSIZE;
                }
                memcpy(body_only + boff, p, llen);
                boff += llen;
                body_only[boff++] = '\n';
            }
            if (!nl) break;
            p = nl + 1;
        }
        body_only[boff] = '\0';

        int vrc = dijun_ctrl_validate_conf("mi_disp_policy.conf", body_only, err_out, err_cap);
        if (vrc != 0) return vrc;
        dijun_ctrl_display_policy_t new_pol;
        int prc_p = dijun_ctrl_parse_display_policy(body_only, &new_pol, err_out, err_cap);
        if (prc_p != 0) return prc_p;
        long preset_present_v = 0;
        int has_preset_in_body = (parse_kv_long(body_only, "color_mode_preset", &preset_present_v) == 0);

        int prim = 0;
        int wrc = persist_display_policy_locked(cfg, &new_pol, &prim);
        if (wrc != 0) {
            if (err_out && err_cap) {
                snprintf(err_out, err_cap,
                         (wrc == -ELOOP) ? "拒绝写入符号链接显示策略文件 (ELOOP)"
                                         : "写入显示策略文件失败");
            }
            return wrc;
        }
        int hrc = 0;
        int hot_ok = 0;
        if (cfg->display_wave_h2_hook) {
            const struct { uint32_t feat; int32_t val; } batch[] = {
                { DIJUN_WAVE_H2_FEAT_DC_DIMMING, (int32_t)new_pol.dc_enable },
                { DIJUN_WAVE_H2_FEAT_GIR_UNIFORMITY, (int32_t)new_pol.gir_policy },
                { DIJUN_WAVE_H2_FEAT_DBI_THERMAL_COMP, (int32_t)new_pol.dbi_enable },
                { DIJUN_WAVE_H2_FEAT_CIE2015_WHITEPOINT, (int32_t)new_pol.cie2015_d75 },
                { DIJUN_WAVE_H2_FEAT_TRUETONE_ENABLE, (int32_t)new_pol.truetone_enable },
                { DIJUN_WAVE_H2_FEAT_ULTRA_DARK_FLOOR, (int32_t)new_pol.nonblank_bl_floor_hw },
                { DIJUN_WAVE_H2_FEAT_PAPER_MATTE_EBOOK, (int32_t)new_pol.paper_matte_ebook },
                { DIJUN_WAVE_H2_FEAT_MULTI_SCREEN_SAME_COLOR, (int32_t)new_pol.multi_screen_same_color },
                { DIJUN_WAVE_H2_FEAT_COLOR_MODE_PRESET, (int32_t)new_pol.color_mode_preset },
            };
            size_t batch_n = has_preset_in_body ? 9U : 8U;
            for (size_t i = 0U; i < batch_n; ++i) {
                int r = cfg->display_wave_h2_hook(batch[i].feat, batch[i].val,
                                                  cfg->display_wave_h2_hook_ctx);
                if (r != 0 && hrc == 0) hrc = r;
            }
            hot_ok = (prim && hrc == 0) ? 1 : 0;
        } else if (prim) {
            hrc = notify_display_color_update_dgram(cfg);
            hot_ok = (hrc == 0) ? 1 : 0;
        } else {
            hrc = -ENOENT;
            hot_ok = 0;
        }
        (void)dijun_ctrl_read_display_runtime(cfg, &rt);
        return format_wave_h2_resp_json(&new_pol, &rt, "set_policy", prim,
                                        DIJUN_WAVE_H2_FEAT_CIE2015_WHITEPOINT,
                                        (int32_t)new_pol.cie2015_d75, hrc, hot_ok,
                                        resp_json, resp_cap);
    }

    if (err_out && err_cap) snprintf(err_out, err_cap, "未知显示策略动作");
    return -EINVAL;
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
    long dax3_prof = 0, a2h_sync = 0;
    long bt_spatial = 0, bt_ht = 0, bt_recenter_seq = 0;
    char smode[24] = "original";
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
        if (e == EACCES || e == EPERM) return -e;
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
    if (fd_root < 0) {
        int e = errno;
        if (e == ELOOP) return -ELOOP;
        if (e == EACCES || e == EPERM) return -e;
        return -ENODEV;
    }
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
        if (open_err == EACCES || open_err == EPERM) return -open_err;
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

/* P0-10 + b000026 Track-2: Strict board-NTC thermal scan (flash_therm + quiet_therm/battery),
 * explicit SoC junction zone rejection, unit normalization (mC/deci-C/C), and full diagnostic
 * telemetry. NEVER fabricates 25 C on read failure and NEVER falls back to SoC tsensors! */
static int parse_sysfs_temp_text(const char *txt, long *raw_out, int32_t *norm_mc_out) {
    if (!txt || !raw_out || !norm_mc_out) return -EINVAL;
    char *ep = NULL;
    errno = 0;
    long raw = strtol(txt, &ep, 10);
    if (errno != 0 || !ep || ep == txt || *ep != '\0') return -EINVAL;
    int32_t norm_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
    if (dijun_torch_normalize_sysfs_temp_mc(raw, &norm_mc) != 0) {
        *raw_out = raw;
        *norm_mc_out = DIJUN_TORCH_THERM_UNKNOWN_MC;
        return -ERANGE;
    }
    *raw_out = raw;
    *norm_mc_out = norm_mc;
    return 0;
}

int dijun_ctrl_read_flash_therm_diag(const dijun_ctrl_cfg_t *cfg,
                                     dijun_torch_therm_diag_t *diag_out) {
    if (!cfg || !diag_out) return -EINVAL;
    memset(diag_out, 0, sizeof(*diag_out));
    diag_out->flash_temp_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
    diag_out->flash_errno = -ENOENT;
    diag_out->chassis_temp_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
    diag_out->chassis_errno = -ENOENT;
    diag_out->effective_temp_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
    snprintf(diag_out->flash_zone_name, sizeof(diag_out->flash_zone_name), "none");
    snprintf(diag_out->flash_zone_type, sizeof(diag_out->flash_zone_type), "none");
    snprintf(diag_out->scan_method, sizeof(diag_out->scan_method), "none");
    snprintf(diag_out->chassis_zone_name, sizeof(diag_out->chassis_zone_name), "none");
    snprintf(diag_out->chassis_zone_type, sizeof(diag_out->chassis_zone_type), "none");

    char tdir_path[320];
    snprintf(tdir_path, sizeof(tdir_path), "%s/class/thermal", cfg->sysfs_root);
    int flash_found_ok = 0;
    int named_err = 0;
    int best_chassis_prio = 99;

    DIR *dp = opendir(tdir_path);
    if (dp) {
        struct dirent *de = NULL;
        while ((de = readdir(dp)) != NULL) {
            if (strncmp(de->d_name, "thermal_zone", 12U) != 0) continue;
            char type_p[600], type_v[64];
            snprintf(type_p, sizeof(type_p), "%s/%s/type", tdir_path, de->d_name);
            if (read_small_text_nofollow(type_p, type_v, sizeof(type_v)) != 0) continue;

            /* Hard fence: NEVER touch any SoC/CPU/GPU/NPU/DDR/ISP/shell junction thermal zone */
            if (dijun_torch_is_soc_junction_zone_type(type_v)) continue;

            if (!flash_found_ok && strcmp(type_v, "flash_therm") == 0) {
                char temp_p[600], temp_v[32];
                snprintf(temp_p, sizeof(temp_p), "%s/%s/temp", tdir_path, de->d_name);
                snprintf(diag_out->flash_source_path, sizeof(diag_out->flash_source_path), "%.383s", temp_p);
                snprintf(diag_out->flash_zone_name, sizeof(diag_out->flash_zone_name), "%.63s", de->d_name);
                snprintf(diag_out->flash_zone_type, sizeof(diag_out->flash_zone_type), "%.63s", type_v);
                int rrc = read_small_text_nofollow(temp_p, temp_v, sizeof(temp_v));
                if (rrc == 0) {
                    long raw = 0L;
                    int32_t norm_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
                    int prc = parse_sysfs_temp_text(temp_v, &raw, &norm_mc);
                    diag_out->flash_raw_val = raw;
                    if (prc == 0) {
                        diag_out->flash_temp_mc = norm_mc;
                        diag_out->flash_errno = 0;
                        snprintf(diag_out->scan_method, sizeof(diag_out->scan_method), "type_match");
                        flash_found_ok = 1;
                    } else {
                        diag_out->flash_errno = prc;
                        snprintf(diag_out->scan_method, sizeof(diag_out->scan_method), "parse_error");
                        named_err = prc;
                    }
                } else {
                    diag_out->flash_errno = rrc;
                    snprintf(diag_out->scan_method, sizeof(diag_out->scan_method), "read_error");
                    named_err = rrc;
                }
                continue;
            }

            int cprio = dijun_torch_chassis_zone_priority(type_v);
            if (cprio > 0 && cprio < best_chassis_prio) {
                char ctemp_p[600], ctemp_v[32];
                snprintf(ctemp_p, sizeof(ctemp_p), "%s/%s/temp", tdir_path, de->d_name);
                int crc = read_small_text_nofollow(ctemp_p, ctemp_v, sizeof(ctemp_v));
                if (crc == 0) {
                    long craw = 0L;
                    int32_t cnorm_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
                    if (parse_sysfs_temp_text(ctemp_v, &craw, &cnorm_mc) == 0) {
                        best_chassis_prio = cprio;
                        snprintf(diag_out->chassis_source_path, sizeof(diag_out->chassis_source_path), "%.383s", ctemp_p);
                        snprintf(diag_out->chassis_zone_name, sizeof(diag_out->chassis_zone_name), "%.63s", de->d_name);
                        snprintf(diag_out->chassis_zone_type, sizeof(diag_out->chassis_zone_type), "%.63s", type_v);
                        diag_out->chassis_raw_val = craw;
                        diag_out->chassis_temp_mc = cnorm_mc;
                        diag_out->chassis_errno = 0;
                    }
                }
            }
        }
        closedir(dp);
    } else {
        named_err = -errno;
        diag_out->flash_errno = named_err;
    }

    /* Fallback to known XRING O1 thermal_zone33 ONLY if scan did not yield valid flash_therm,
     * AND strictly verify thermal_zone33/type is NEVER a SoC junction or unrelated thermal zone! */
    if (!flash_found_ok && named_err != -EINVAL && named_err != -ERANGE) {
        char tz33_type_p[384], tz33_type_v[64];
        snprintf(tz33_type_p, sizeof(tz33_type_p), "%s/class/thermal/thermal_zone33/type", cfg->sysfs_root);
        int trc = read_small_text_nofollow(tz33_type_p, tz33_type_v, sizeof(tz33_type_v));
        int allow_tz33 = 0;
        const char *tz33_method = "tz33_verified";
        if (trc == 0) {
            if (strcmp(tz33_type_v, "flash_therm") == 0) {
                allow_tz33 = 1;
            } else if (dijun_torch_is_soc_junction_zone_type(tz33_type_v)) {
                snprintf(diag_out->flash_zone_name, sizeof(diag_out->flash_zone_name), "thermal_zone33");
                snprintf(diag_out->flash_zone_type, sizeof(diag_out->flash_zone_type), "%s", tz33_type_v);
                snprintf(diag_out->scan_method, sizeof(diag_out->scan_method), "rejected_soc");
                diag_out->flash_errno = -ENODEV;
            } else {
                snprintf(diag_out->flash_zone_name, sizeof(diag_out->flash_zone_name), "thermal_zone33");
                snprintf(diag_out->flash_zone_type, sizeof(diag_out->flash_zone_type), "%s", tz33_type_v);
                snprintf(diag_out->scan_method, sizeof(diag_out->scan_method), "rejected_type");
                diag_out->flash_errno = -ENODEV;
            }
        } else if (trc == -ENOENT && !is_sysfs_root_path(cfg->sysfs_root)) {
            /* Unit-test mock sysfs root without thermal_zone33/type (C6c compat); real /sys
             * ALWAYS fails closed if thermal_zone33/type is missing. */
            allow_tz33 = 1;
            tz33_method = "tz33_mock_compat";
            snprintf(tz33_type_v, sizeof(tz33_type_v), "flash_therm");
        } else if (trc == -ENOENT) {
            snprintf(diag_out->scan_method, sizeof(diag_out->scan_method), "rejected_no_type");
            diag_out->flash_errno = named_err ? named_err : -ENODEV;
        }

        if (allow_tz33) {
            char tz33_p[384], tz33_v[32];
            snprintf(tz33_p, sizeof(tz33_p), "%s/class/thermal/thermal_zone33/temp", cfg->sysfs_root);
            int rrc = read_small_text_nofollow(tz33_p, tz33_v, sizeof(tz33_v));
            if (rrc == 0) {
                long raw = 0L;
                int32_t norm_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
                int prc = parse_sysfs_temp_text(tz33_v, &raw, &norm_mc);
                snprintf(diag_out->flash_source_path, sizeof(diag_out->flash_source_path), "%.383s", tz33_p);
                snprintf(diag_out->flash_zone_name, sizeof(diag_out->flash_zone_name), "thermal_zone33");
                snprintf(diag_out->flash_zone_type, sizeof(diag_out->flash_zone_type), "%.63s", tz33_type_v);
                diag_out->flash_raw_val = raw;
                if (prc == 0) {
                    diag_out->flash_temp_mc = norm_mc;
                    diag_out->flash_errno = 0;
                    snprintf(diag_out->scan_method, sizeof(diag_out->scan_method), "%s", tz33_method);
                    flash_found_ok = 1;
                } else {
                    diag_out->flash_errno = prc;
                    snprintf(diag_out->scan_method, sizeof(diag_out->scan_method), "tz33_parse_error");
                }
            } else {
                diag_out->flash_errno = named_err ? named_err : rrc;
            }
        }
    }

    diag_out->effective_temp_mc = dijun_torch_effective_therm_mc(
        diag_out->flash_temp_mc, diag_out->chassis_temp_mc);
    return flash_found_ok ? 0 : (diag_out->flash_errno ? diag_out->flash_errno : -ENOENT);
}

int dijun_ctrl_read_flash_therm_mc(const dijun_ctrl_cfg_t *cfg, int32_t *temp_mc_out) {
    if (!cfg || !temp_mc_out) return -EINVAL;
    dijun_torch_therm_diag_t diag;
    int rc = dijun_ctrl_read_flash_therm_diag(cfg, &diag);
    *temp_mc_out = (rc == 0) ? diag.flash_temp_mc : DIJUN_TORCH_THERM_UNKNOWN_MC;
    return rc;
}

static void sleep_2ms_bounded(void) {
    struct timespec req = { 0, 2000000L };
    struct timespec rem = { 0, 0L };
    for (int i = 0; i < 4; ++i) {
        if (nanosleep(&req, &rem) == 0 || errno != EINTR) break;
        req = rem;
    }
}

static int acquire_torch_flock_bounded(const dijun_ctrl_cfg_t *cfg,
                                       int *out_lfd,
                                       const char **out_step) {
    if (!cfg || !out_lfd) return -EINVAL;
    *out_lfd = -1;
    if (out_step) *out_step = "lock_open";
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
    if (out_step) *out_step = "lock_fstat";
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -ELOOP;
    }
    if (out_step) *out_step = "flock";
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
            if (e == ELOOP) return -ELOOP;
            if (e == EACCES || e == EPERM) return -e;
            return -ENODEV;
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

static const char *torch_owner_name(int powered, uint32_t owner) {
    if (!powered) return "none";
    return (owner == DIJUN_TORCH_OWNER_SYSTEM) ? "system" : "agent";
}

static void read_torch_hw_state(const char *vendor_dir, int *out_powered, uint32_t *out_owner) {
    *out_powered = 0;
    if (out_owner) *out_owner = DIJUN_TORCH_OWNER_AGENT;
    char sbuf[320];
    if (read_reg_file_in_dir_nofollow(vendor_dir, "torch_hw.state", sbuf, sizeof(sbuf)) > 0) {
        long pw = 0;
        if (parse_kv_long(sbuf, "hw_powered", &pw) == 0 && pw != 0) {
            char cur_bid[64] = "", saved_bid[64] = "";
            read_current_boot_id(cur_bid, sizeof(cur_bid));
            int boot_match = 0;
            if (cur_bid[0] != '\0') {
                if (parse_kv_line_str(sbuf, "boot_id", saved_bid, sizeof(saved_bid)) == 0 &&
                    strcmp(saved_bid, cur_bid) == 0) {
                    boot_match = 1;
                }
            } else {
                boot_match = 1;
            }
            if (boot_match) {
                *out_powered = 1;
                if (out_owner) {
                    char own[32] = "";
                    if (parse_kv_line_str(sbuf, "power_owner", own, sizeof(own)) == 0 &&
                        strcmp(own, "system") == 0) {
                        *out_owner = DIJUN_TORCH_OWNER_SYSTEM;
                    } else {
                        *out_owner = DIJUN_TORCH_OWNER_AGENT;
                    }
                }
            }
        }
    }
}

static uint32_t read_torch_remembered_level_ex_locked(const char *vendor_dir, int *out_found) {
    if (out_found) *out_found = 0;
    char sbuf[1024];
    if (read_reg_file_in_dir_nofollow(vendor_dir, "torch_state.conf", sbuf, sizeof(sbuf)) > 0) {
        long rl = 0;
        if (parse_kv_long(sbuf, "remembered_level", &rl) == 0 &&
            rl >= 1L && rl <= (long)DIJUN_TORCH_MAX_LEVEL) {
            if (out_found) *out_found = 1;
            return (uint32_t)rl;
        }
        long tl = 0;
        if (parse_kv_long(sbuf, "torch_level", &tl) == 0 &&
            tl >= 1L && tl <= (long)DIJUN_TORCH_MAX_LEVEL) {
            if (out_found) *out_found = 1;
            return (uint32_t)tl;
        }
    }
    return DIJUN_TORCH_DEFAULT_REMEMBERED_LEVEL;
}

static uint32_t read_torch_remembered_cct_locked(const char *vendor_dir) {
    char sbuf[1024];
    if (read_reg_file_in_dir_nofollow(vendor_dir, "torch_state.conf", sbuf, sizeof(sbuf)) > 0) {
        long rc = 0;
        if (parse_kv_long(sbuf, "remembered_cct", &rc) == 0 &&
            rc >= 0L && rc <= (long)DIJUN_TORCH_MAX_CCT) {
            return (uint32_t)rc;
        }
        long tc = 0;
        if (parse_kv_long(sbuf, "torch_cct", &tc) == 0 &&
            tc >= 0L && tc <= (long)DIJUN_TORCH_MAX_CCT) {
            return (uint32_t)tc;
        }
    }
    return DIJUN_TORCH_DEFAULT_REMEMBERED_CCT;
}

int dijun_ctrl_compute_torch_cct_plan(uint32_t total_ma, uint32_t cct_0_100,
                                      uint32_t dual_cct_verified, uint32_t led_polarity,
                                      dijun_torch_cct_plan_t *out) {
    if (!out) return -EINVAL;
    if (cct_0_100 > DIJUN_TORCH_MAX_CCT || total_ma > DIJUN_TORCH_MAX_TOTAL_MA) {
        return -ERANGE;
    }
    memset(out, 0, sizeof(*out));
    out->requested_cct = cct_0_100;
    out->dual_cct_verified = dual_cct_verified ? 1U : 0U;
    out->led_polarity = led_polarity ? 1U : 0U;
    if (!out->dual_cct_verified) {
        out->effective_cct = DIJUN_TORCH_DEFAULT_REMEMBERED_CCT;
        out->led1_permille = 500U;
        out->led2_permille = 500U;
        uint32_t half = total_ma / 2U;
        if (half > (DIJUN_TORCH_MAX_TOTAL_MA / 2U)) half = DIJUN_TORCH_MAX_TOTAL_MA / 2U;
        out->led1_ma = half;
        out->led2_ma = half;
        out->total_ma = out->led1_ma + out->led2_ma;
        return 0;
    }
    out->effective_cct = cct_0_100;
    uint32_t cool_pm = cct_0_100 * 10U;
    uint32_t warm_pm = 1000U - cool_pm;
    if (out->led_polarity == 0U) {
        out->led1_permille = cool_pm;
        out->led2_permille = warm_pm;
    } else {
        out->led1_permille = warm_pm;
        out->led2_permille = cool_pm;
    }
    uint32_t l1 = (total_ma * out->led1_permille + 500U) / 1000U;
    uint32_t l2 = (total_ma > l1) ? (total_ma - l1) : 0U;
    const uint32_t per_ch_cap = DIJUN_TORCH_MAX_TOTAL_MA / 2U;
    if (l1 > per_ch_cap) l1 = per_ch_cap;
    if (l2 > per_ch_cap) l2 = per_ch_cap;
    out->led1_ma = l1;
    out->led2_ma = l2;
    out->total_ma = l1 + l2;
    return 0;
}

int dijun_ctrl_parse_torch_request_v2(const char *req,
                                      uint32_t *out_level,
                                      uint32_t *out_cct,
                                      uint32_t *out_owner,
                                      uint32_t *out_flags) {
    if (!req || !req[0] || !out_level || !out_cct) return -EINVAL;
    while (*req == ' ' || *req == '\t') req++;

    if (strncmp(req, "SET_TORCH", 9U) == 0 && (req[9] == ' ' || req[9] == '\t')) {
        long lvl = -1, cct = 50;
        char mode_tok[24] = "";
        char extra = '\0';
        int n = sscanf(req + 10, "%ld %ld %23s %c", &lvl, &cct, mode_tok, &extra);
        if (n == 3 && strcmp(mode_tok, "system_restore") == 0) {
            if (lvl < 0 || lvl > 255 || cct < 0 || cct > 100) return -ERANGE;
            *out_level = (uint32_t)lvl;
            *out_cct = (uint32_t)cct;
            if (out_owner) *out_owner = DIJUN_TORCH_OWNER_SYSTEM;
            if (out_flags) *out_flags = DIJUN_TORCH_FLAG_RESTORE_REMEMBERED;
            return 0;
        }
        return dijun_torch_parse_request_ex(req, out_level, out_cct, out_owner, out_flags);
    }

    /* Key=value extension: extract optional restore_remembered=0|1 without breaking legacy parser */
    if (strstr(req, "restore_remembered=") != NULL) {
        char cleaned[512];
        size_t out_len = 0U;
        int restore_val = 0;
        const char *p = req;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t llen = nl ? (size_t)(nl - p) : strlen(p);
            char line[96];
            if (llen >= sizeof(line)) return -EINVAL;
            memcpy(line, p, llen);
            line[llen] = '\0';
            while (llen > 0U && (line[llen - 1U] == '\r' || line[llen - 1U] == ' ')) {
                line[--llen] = '\0';
            }
            p = nl ? (nl + 1) : (p + llen);
            if (strncmp(line, "restore_remembered=", 19U) == 0) {
                if (strcmp(line + 19, "1") == 0) restore_val = 1;
                else if (strcmp(line + 19, "0") == 0) restore_val = 0;
                else return -EINVAL;
                continue;
            }
            if (line[0] == '\0') continue;
            if (out_len + llen + 2U >= sizeof(cleaned)) return -EINVAL;
            memcpy(cleaned + out_len, line, llen);
            out_len += llen;
            cleaned[out_len++] = '\n';
        }
        cleaned[out_len] = '\0';
        uint32_t base_flags = 0U;
        int rc = dijun_torch_parse_request_ex(cleaned, out_level, out_cct, out_owner, &base_flags);
        if (rc != 0) return rc;
        if (restore_val && base_flags != 0U) return -EINVAL;
        if (out_flags) {
            *out_flags = restore_val ? DIJUN_TORCH_FLAG_RESTORE_REMEMBERED : base_flags;
        }
        return 0;
    }

    return dijun_torch_parse_request_ex(req, out_level, out_cct, out_owner, out_flags);
}

static int read_torch_shutoff_latched_ro(const char *vendor_dir) {
    char sbuf[1024];
    if (read_reg_file_in_dir_nofollow(vendor_dir, "torch_state.conf", sbuf, sizeof(sbuf)) > 0) {
        long lat = 0, tst = 0;
        if (parse_kv_long(sbuf, "shutoff_latched", &lat) == 0 && lat != 0L) return 1;
        if (parse_kv_long(sbuf, "thermal_state", &tst) == 0 &&
            tst == (long)DIJUN_TORCH_THERM_STATE_SHUTOFF) {
            return 1;
        }
    }
    return 0;
}

static void write_torch_therm_diag_locked(const char *vendor_dir,
                                          const dijun_torch_therm_diag_t *diag,
                                          const dijun_torch_solution_t *sol) {
    if (!vendor_dir || !vendor_dir[0] || !diag || !sol) return;
    char cur_bid[64] = "";
    read_current_boot_id(cur_bid, sizeof(cur_bid));
    char dbuf[1536];
    int dn = snprintf(
        dbuf, sizeof(dbuf),
        "therm_source_path=%s\n"
        "therm_zone_name=%s\n"
        "therm_zone_type=%s\n"
        "therm_raw_val=%ld\n"
        "therm_norm_mc=%d\n"
        "therm_errno=%d\n"
        "therm_scan_method=%s\n"
        "chassis_source_path=%s\n"
        "chassis_zone_name=%s\n"
        "chassis_zone_type=%s\n"
        "chassis_raw_val=%ld\n"
        "chassis_temp_mc=%d\n"
        "chassis_errno=%d\n"
        "effective_therm_mc=%d\n"
        "thermal_state=%u\n"
        "thermal_cap_ma=%u\n"
        "max_effective_level=%u\n"
        "remembered_level=%u\n"
        "boot_id=%s\n"
        "mono_ms=%llu\n",
        diag->flash_source_path[0] ? diag->flash_source_path : "none",
        diag->flash_zone_name[0] ? diag->flash_zone_name : "none",
        diag->flash_zone_type[0] ? diag->flash_zone_type : "none",
        diag->flash_raw_val,
        (int)diag->flash_temp_mc,
        diag->flash_errno,
        diag->scan_method[0] ? diag->scan_method : "none",
        diag->chassis_source_path[0] ? diag->chassis_source_path : "none",
        diag->chassis_zone_name[0] ? diag->chassis_zone_name : "none",
        diag->chassis_zone_type[0] ? diag->chassis_zone_type : "none",
        diag->chassis_raw_val,
        (int)diag->chassis_temp_mc,
        diag->chassis_errno,
        (int)sol->effective_therm_mc,
        sol->thermal_state,
        sol->thermal_cap_ma,
        sol->max_effective_level,
        sol->remembered_level,
        cur_bid[0] ? cur_bid : "none",
        (unsigned long long)mono_ms_now());
    if (dn > 0 && (size_t)dn < sizeof(dbuf)) {
        (void)atomic_write_conf_nosymlink(vendor_dir, "torch_therm_diag.conf", dbuf, (size_t)dn);
    }
}

static int write_torch_states_locked_ex(const char *vendor_dir, int powered,
                                        uint32_t power_owner,
                                        const dijun_torch_solution_t *sol,
                                        const dijun_torch_therm_diag_t *diag,
                                        int persist_cct_when_off) {
    const char *owner_s = torch_owner_name(powered, power_owner);
    char cur_bid[64] = "";
    read_current_boot_id(cur_bid, sizeof(cur_bid));
    char hbuf[384];
    int hn = snprintf(
        hbuf, sizeof(hbuf),
        "hw_powered=%d\npower_owner=%s\nhw_level=%u\nhw_cct=%u\nhw_ma=%u\n"
        "hw_led1_ma=%u\nhw_led2_ma=%u\nhw_led1_reg=%u\nhw_led2_reg=%u\n"
        "mono_ms=%llu\nboot_id=%s\n",
        powered ? 1 : 0, owner_s, sol->level, sol->effective_cct, sol->eff_total_ma,
        sol->led1_ma, sol->led2_ma, (unsigned)sol->led1_reg, (unsigned)sol->led2_reg,
        (unsigned long long)mono_ms_now(), cur_bid);
    if (hn <= 0 || (size_t)hn >= sizeof(hbuf)) return -ENOSPC;
    int rc = atomic_write_conf_nosymlink(vendor_dir, "torch_hw.state", hbuf, (size_t)hn);
    if (rc != 0) return rc;

    if (diag) {
        write_torch_therm_diag_locked(vendor_dir, diag, sol);
    }

    uint32_t rem_lvl = sol->remembered_level;
    if (rem_lvl < 1U || rem_lvl > DIJUN_TORCH_MAX_LEVEL) {
        rem_lvl = DIJUN_TORCH_DEFAULT_REMEMBERED_LEVEL;
    }
    uint32_t rem_ma = dijun_torch_level_to_gamma_ma(rem_lvl);
    uint32_t rem_per_ch_ma = dijun_torch_level_to_per_ch_ma(rem_lvl);
    uint32_t rem_cct = read_torch_remembered_cct_locked(vendor_dir);
    if (sol->dual_cct_verified &&
        ((sol->level > 0U && sol->eff_total_ma > 0U) || persist_cct_when_off)) {
        rem_cct = sol->effective_cct;
    }
    const char *cct_hw_mode = sol->dual_cct_verified ? "dual_independent" : "dual_symmetric";
    const char *zname = (diag && diag->flash_zone_name[0]) ? diag->flash_zone_name : "none";
    int zerr = diag ? diag->flash_errno : 0;

    char cbuf[1024];
    const unsigned shutoff_latched = (sol->thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF) ? 1U : 0U;
    int cn = snprintf(
        cbuf, sizeof(cbuf),
        "torch_level=%u\ntorch_cct=%u\ntorch_ma=%u\n"
        "led1_ma=%u\nled2_ma=%u\nled1_reg=%u\nled2_reg=%u\n"
        "dual_cct_verified=%u\nthermal_state=%u\nthermal_sensor_ok=%u\n"
        "thermal_cap_ma=%u\nmax_effective_level=%u\nflash_therm_mc=%d\n"
        "chassis_therm_mc=%d\neffective_therm_mc=%d\n"
        "therm_zone=%s\ntherm_errno=%d\n"
        "shutoff_latched=%u\npower_owner=%s\n"
        "remembered_level=%u\nremembered_ma=%u\nremembered_per_ch_ma=%u\n"
        "remembered_cct=%u\ncct_hw_mode=%s\n"
        "max_ma=500\n",
        sol->level, sol->effective_cct, sol->eff_total_ma,
        sol->led1_ma, sol->led2_ma, (unsigned)sol->led1_reg, (unsigned)sol->led2_reg,
        sol->dual_cct_verified, sol->thermal_state, sol->thermal_sensor_ok,
        sol->thermal_cap_ma, sol->max_effective_level, (int)sol->flash_therm_mc,
        (int)sol->chassis_therm_mc, (int)sol->effective_therm_mc,
        zname, zerr,
        shutoff_latched, owner_s,
        rem_lvl, rem_ma, rem_per_ch_ma,
        rem_cct, cct_hw_mode);
    if (cn <= 0 || (size_t)cn >= sizeof(cbuf)) return -ENOSPC;
    return atomic_write_conf_nosymlink(vendor_dir, "torch_state.conf", cbuf, (size_t)cn);
}

static int write_torch_states_locked(const char *vendor_dir, int powered,
                                     uint32_t power_owner,
                                     const dijun_torch_solution_t *sol,
                                     const dijun_torch_therm_diag_t *diag) {
    return write_torch_states_locked_ex(vendor_dir, powered, power_owner, sol, diag, 0);
}

static int32_t torch_mc_to_deci_c(int32_t mc, uint32_t sensor_ok) {
    if (!sensor_ok || mc == DIJUN_TORCH_THERM_UNKNOWN_MC) return -9999;
    return (mc >= 0) ? ((mc + 50) / 100) : ((mc - 50) / 100);
}

int dijun_ctrl_apply_torch_256_ex(const dijun_ctrl_cfg_t *cfg,
                                  uint32_t level_0_255, uint32_t cct_0_100,
                                  uint32_t power_owner, uint32_t flags,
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
    if (power_owner != DIJUN_TORCH_OWNER_AGENT && power_owner != DIJUN_TORCH_OWNER_SYSTEM) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "无效的手电筒电源归属模式");
        return -EINVAL;
    }
    const int is_sync_off = ((flags & DIJUN_TORCH_FLAG_SYNC_OFF) != 0U) ? 1 : 0;
    const int is_probe_only = ((flags & DIJUN_TORCH_FLAG_PROBE_ONLY) != 0U) ? 1 : 0;
    const int is_force_power_off = ((flags & DIJUN_TORCH_FLAG_FORCE_POWER_OFF) != 0U) ? 1 : 0;
    const int is_restore_remembered = ((flags & DIJUN_TORCH_FLAG_RESTORE_REMEMBERED) != 0U) ? 1 : 0;
    if ((flags & (flags - 1U)) != 0U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "手电筒控制标志冲突");
        return -EINVAL;
    }
    if ((is_sync_off || is_force_power_off) && level_0_255 != 0U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "关灯同步或强制断电仅允许挡位 0");
        return -EINVAL;
    }

    uint32_t dual_verified = 0U, polarity = 0U;
    dijun_ctrl_read_torch_capability(cfg, &dual_verified, &polarity);
    dijun_torch_therm_diag_t tdiag;
    int32_t flash_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
    int32_t chassis_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
    if (dijun_ctrl_read_flash_therm_diag(cfg, &tdiag) == 0) {
        flash_mc = tdiag.flash_temp_mc;
    }
    if (tdiag.chassis_errno == 0) {
        chassis_mc = tdiag.chassis_temp_mc;
    }

    int rem_found = 0;
    uint32_t saved_remembered = read_torch_remembered_level_ex_locked(cfg->vendor_dir, &rem_found);
    uint32_t saved_cct = read_torch_remembered_cct_locked(cfg->vendor_dir);
    int was_shutoff_latched = read_torch_shutoff_latched_ro(cfg->vendor_dir);

    /* P1-13: On external click OFF->ON (system_restore / restore_remembered=1),
     * ignore placeholder level (e.g. camera_service 1.0f -> 255) and restore the
     * persisted remembered_level (or 128 default if unset) without overwriting it. */
    uint32_t eff_req_level = level_0_255;
    uint32_t eff_req_cct = cct_0_100;
    if (is_restore_remembered && level_0_255 > 0U) {
        eff_req_level = rem_found ? saved_remembered : DIJUN_TORCH_DEFAULT_REMEMBERED_LEVEL;
        eff_req_cct = dual_verified ? saved_cct : DIJUN_TORCH_DEFAULT_REMEMBERED_CCT;
    }

    dijun_torch_solution_t sol;
    int src = dijun_torch_solve_with_chassis(eff_req_level, eff_req_cct, dual_verified, polarity,
                                             flash_mc, chassis_mc, &sol);
    if (src != 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "手电筒电流求解失败");
        return src;
    }
    /* Cooldown hysteresis: once SHUTOFF was latched (flash >= 75 C or chassis >= 55 C),
     * NEVER clear the latch via sync_off / force_off / manual OFF / probe / re-ignite until
     * BOTH flash_therm < 70 C AND (chassis unavailable OR chassis_therm < 50 C). */
    if (was_shutoff_latched && dijun_torch_shutoff_still_hot(&sol)) {
        sol.thermal_state = DIJUN_TORCH_THERM_STATE_SHUTOFF;
        sol.thermal_cap_cma = 0U;
        sol.thermal_cap_ma = 0U;
        sol.max_effective_level = 0U;
        sol.level = 0U;
        sol.eff_total_cma = 0U;
        sol.eff_total_ma = 0U;
        sol.led1_cma = 0U;
        sol.led2_cma = 0U;
        sol.led1_ma = 0U;
        sol.led2_ma = 0U;
        sol.led1_reg = 0U;
        sol.led2_reg = 0U;
        sol.led1_en = 0U;
        sol.led2_en = 0U;
    }
    if (!is_probe_only && !is_sync_off && !is_force_power_off && !is_restore_remembered &&
        eff_req_level > 0U && sol.eff_total_ma > 0U) {
        sol.remembered_level = eff_req_level;
    } else {
        sol.remembered_level = saved_remembered;
    }
    if (sol.eff_total_ma > DIJUN_TORCH_MAX_TOTAL_MA ||
        (sol.led1_ma + sol.led2_ma) > DIJUN_TORCH_MAX_TOTAL_MA) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "手电筒总电流超 500mA 硬红线已阻断");
        return -ERANGE;
    }
    /* Manual turn-off (level_0_255 == 0) clears non-shutoff warning/derate/sensor-unavailable banner
     * so closing the flashlight resets UI cleanly instead of leaving stale red text stuck on card. */
    if (!is_probe_only && level_0_255 == 0U && sol.thermal_state != DIJUN_TORCH_THERM_STATE_SHUTOFF) {
        sol.thermal_state = DIJUN_TORCH_THERM_STATE_NORMAL;
        sol.thermal_cap_cma = DIJUN_TORCH_MAX_TOTAL_CMA;
        sol.thermal_cap_ma = DIJUN_TORCH_MAX_TOTAL_MA;
        sol.max_effective_level = DIJUN_TORCH_MAX_LEVEL;
    }
    if (sol_out) *sol_out = sol;

    /* Read-only thermal & camera-contention pre-flight probe (zero sysfs writes, zero state writes).
     * Lets QuickTile inspect flash_therm >= 75C SHUTOFF / thermal cap BEFORE calling
     * camera_service setTorchMode, preventing momentary full-power flash spikes. */
    if (is_probe_only) {
        int probe_cam = is_camera_active_for_torch(cfg->vendor_dir);
        if (probe_cam != 0) {
            if (err_out && err_cap) {
                if (probe_cam > 0) {
                    snprintf(err_out, err_cap, "相机正在占用闪光灯，手电筒已安全退让 (step=camera_active rc=%d)", -EBUSY);
                } else {
                    snprintf(err_out, err_cap, "相机状态文件异常 (step=camera_active rc=%d)", probe_cam);
                }
            }
            return (probe_cam > 0) ? -EBUSY : probe_cam;
        }
        return 0;
    }

    /* State-only OFF reconciliation when Control Center / camera_service already extinguished LED.
     * Allowed even if camera_active.state == 1; never touches xrisp_flash_power unless an earlier
     * agent-owned power_cnt needs cleanup. */
    if (is_sync_off) {
        int lfd = -1;
        const char *lock_step = "flock";
        int lrc = acquire_torch_flock_bounded(cfg, &lfd, &lock_step);
        if (lrc != 0) {
            if (err_out && err_cap) {
                snprintf(err_out, err_cap, "同步关灯状态获取互斥锁失败 (step=%s rc=%d)", lock_step, lrc);
            }
            return lrc;
        }
        int hw_powered = 0;
        uint32_t saved_owner = DIJUN_TORCH_OWNER_AGENT;
        read_torch_hw_state(cfg->vendor_dir, &hw_powered, &saved_owner);
        if (hw_powered && saved_owner == DIJUN_TORCH_OWNER_AGENT) {
            int fdir_fd = -1, has_dual = 0;
            if (open_xrisp_flash_dir_verified(cfg->sysfs_root, &fdir_fd, &has_dual) == 0) {
                (void)write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_torch_en", "1 0 2 0\n");
                if (write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_power", "0\n") == 0) {
                    hw_powered = 0;
                }
                close(fdir_fd);
            } else {
                hw_powered = 0;
            }
        } else {
            hw_powered = 0;
        }
        const int keep_shutoff = (sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF) ? 1 : 0;
        dijun_torch_solution_t off_sol = sol;
        off_sol.level = 0U;
        off_sol.eff_total_cma = 0U;
        off_sol.eff_total_ma = 0U;
        off_sol.led1_cma = 0U;
        off_sol.led2_cma = 0U;
        off_sol.led1_ma = 0U;
        off_sol.led2_ma = 0U;
        off_sol.led1_reg = 0U;
        off_sol.led2_reg = 0U;
        off_sol.led1_en = 0U;
        off_sol.led2_en = 0U;
        if (keep_shutoff) {
            off_sol.thermal_state = DIJUN_TORCH_THERM_STATE_SHUTOFF;
            off_sol.thermal_cap_cma = 0U;
            off_sol.thermal_cap_ma = 0U;
            off_sol.max_effective_level = 0U;
        } else {
            off_sol.thermal_state = DIJUN_TORCH_THERM_STATE_NORMAL;
            off_sol.thermal_cap_cma = DIJUN_TORCH_MAX_TOTAL_CMA;
            off_sol.thermal_cap_ma = DIJUN_TORCH_MAX_TOTAL_MA;
            off_sol.max_effective_level = DIJUN_TORCH_MAX_LEVEL;
        }
        off_sol.remembered_level = saved_remembered;
        if (sol_out) *sol_out = off_sol;
        int wrc = write_torch_states_locked(cfg->vendor_dir, hw_powered, DIJUN_TORCH_OWNER_AGENT,
                                            &off_sol, &tdiag);
        release_torch_flock(lfd);
        if (wrc != 0 && err_out && err_cap) {
            snprintf(err_out, err_cap, "写入手电筒同步关闭状态失败 (step=write_state rc=%d)", wrc);
        }
        return wrc;
    }

    int fdir_fd = -1, has_dual_node = 0;
    int frc = open_xrisp_flash_dir_verified(cfg->sysfs_root, &fdir_fd, &has_dual_node);
    if (frc != 0) {
        if (err_out && err_cap) {
            if (frc == -ELOOP) {
                snprintf(err_out, err_cap, "拒绝写入符号链接补光灯硬件节点 (step=open_xrisp rc=%d)", frc);
            } else if (frc == -EACCES || frc == -EPERM) {
                snprintf(err_out, err_cap, "无权限访问补光灯硬件节点 (step=open_xrisp rc=%d)", frc);
            } else {
                snprintf(err_out, err_cap, "未检测到 xrisp_flash 补光灯硬件节点 (step=open_xrisp rc=%d)", frc);
            }
        }
        return frc;
    }

    int lfd = -1;
    const char *lock_step = "flock";
    int lrc = acquire_torch_flock_bounded(cfg, &lfd, &lock_step);
    if (lrc != 0) {
        close(fdir_fd);
        if (err_out && err_cap) {
            if (lrc == -ELOOP) {
                snprintf(err_out, err_cap, "补光灯锁文件检测到符号链接 (step=%s rc=%d)", lock_step, lrc);
            } else if (lrc == -ETIMEDOUT) {
                snprintf(err_out, err_cap, "等待补光灯互斥锁超时 (step=%s rc=%d)", lock_step, lrc);
            } else {
                snprintf(err_out, err_cap, "获取补光灯互斥锁失败 (step=%s rc=%d)", lock_step, lrc);
            }
        }
        return lrc;
    }

    int cam_act = is_camera_active_for_torch(cfg->vendor_dir);
    if (cam_act != 0) {
        release_torch_flock(lfd);
        close(fdir_fd);
        if (err_out && err_cap) {
            if (cam_act > 0) {
                snprintf(err_out, err_cap, "相机正在占用闪光灯，手电筒已安全退让 (step=camera_active rc=%d)", -EBUSY);
            } else {
                snprintf(err_out, err_cap, "相机状态文件异常 (step=camera_active rc=%d)", cam_act);
            }
        }
        return (cam_act > 0) ? -EBUSY : cam_act;
    }

    int hw_powered = 0;
    uint32_t saved_owner = DIJUN_TORCH_OWNER_AGENT;
    read_torch_hw_state(cfg->vendor_dir, &hw_powered, &saved_owner);

    const char *fail_step = "unknown";
    int rc = 0;
    if (sol.level == 0U || sol.eff_total_ma == 0U) {
        /* Shutoff order: disable LED bits BEFORE dropping power_cnt; NEVER write "0\n" to torch_curr.
         * Normal owner=system manual OFF lets CameraDaemon drop xrisp_flash_power via
         * cameraManager.setTorchMode(0). However, on >=75C emergency SHUTOFF or explicit
         * force_off fallback (when deactivateSystemTorch failed), we MUST write
         * xrisp_flash_power="0\n" directly to release SGM37864 power_cnt immediately
         * (idempotent in xrisp_flash_sgm37864_dev.c:191-246 when power_cnt <= 0). */
        /* Strict shutoff order: dual_curr="0 0" -> torch_en="1 0 2 0" -> power="0".
         * NEVER write "0\n" to legacy single-ch torch_curr. */
        if (has_dual_node) {
            (void)write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_torch_dual_curr", "0 0\n");
        }
        fail_step = "write_en_off";
        rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_torch_en", "1 0 2 0\n");
        const int is_shutoff = (sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF) ? 1 : 0;
        const int agent_owns_power = (hw_powered && saved_owner == DIJUN_TORCH_OWNER_AGENT) ? 1 : 0;
        const int need_power_drop = (agent_owns_power || is_shutoff || is_force_power_off) ? 1 : 0;
        if (!need_power_drop) {
            if (rc == -EIO || rc == -EINVAL) {
                rc = 0;
            }
            if (rc == 0) {
                hw_powered = 0;
            }
        } else {
            int en_rc = rc;
            int pwr_rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_power", "0\n");
            if (pwr_rc == 0) {
                hw_powered = 0;
                if (en_rc == -EIO || en_rc == -EINVAL) {
                    rc = 0;
                }
            } else if (en_rc == 0) {
                fail_step = "write_power_0";
                rc = pwr_rc;
            }
        }
        if (rc == 0) {
            const int persist_off_cct = (sol.dual_cct_verified &&
                                         !is_probe_only && !is_sync_off && !is_force_power_off &&
                                         sol.thermal_state != DIJUN_TORCH_THERM_STATE_SHUTOFF &&
                                         power_owner == DIJUN_TORCH_OWNER_AGENT) ? 1 : 0;
            (void)write_torch_states_locked_ex(cfg->vendor_dir, hw_powered,
                                               hw_powered ? saved_owner : DIJUN_TORCH_OWNER_AGENT,
                                               &sol, &tdiag, persist_off_cct);
        } else if (err_out && err_cap) {
            snprintf(err_out, err_cap, "关闭手电筒硬件节点失败 (step=%s rc=%d)", fail_step, rc);
        }
    } else if (power_owner == DIJUN_TORCH_OWNER_SYSTEM) {
        /* System-owned power path: camera_service / CameraDaemon holds the single SGM37864
         * power_cnt=1 reference. NEVER write xrisp_flash_power="1\n" here! If a prior call
         * left an agent-owned power ref active, release it first so power_cnt stays strictly 1. */
        if (hw_powered && saved_owner == DIJUN_TORCH_OWNER_AGENT) {
            (void)write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_power", "0\n");
            hw_powered = 0;
            saved_owner = DIJUN_TORCH_OWNER_SYSTEM;
        }
        char cbuf[32];
        char enbuf[24];
        snprintf(enbuf, sizeof(enbuf), "1 %u 2 %u\n", (unsigned)sol.led1_en, (unsigned)sol.led2_en);
        const char *curr_node = has_dual_node ? "xrisp_flash_torch_dual_curr" : "xrisp_flash_torch_curr";
        if (has_dual_node) {
            snprintf(cbuf, sizeof(cbuf), "%u %u\n", sol.led1_ma, sol.led2_ma);
        } else {
            uint32_t per_ch_ma = sol.eff_total_ma / 2U;
            if (per_ch_ma > (DIJUN_TORCH_MAX_TOTAL_MA / 2U)) {
                per_ch_ma = DIJUN_TORCH_MAX_TOTAL_MA / 2U;
            }
            if (per_ch_ma == 0U && sol.level > 0U) {
                per_ch_ma = 1U;
            }
            snprintf(cbuf, sizeof(cbuf), "%u\n", per_ch_ma);
        }
        fail_step = "write_curr_sys";
        rc = write_flash_node_cfg(cfg, fdir_fd, curr_node, cbuf);
        if (rc == -EINVAL || rc == -EAGAIN) {
            sleep_2ms_bounded();
            rc = write_flash_node_cfg(cfg, fdir_fd, curr_node, cbuf);
        }
        if (rc == 0) {
            fail_step = "write_en_on_sys";
            rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_torch_en", enbuf);
            if (rc == -EINVAL || rc == -EAGAIN) {
                sleep_2ms_bounded();
                rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_torch_en", enbuf);
            }
        }
        if (rc != 0) {
            /* If system/Control Center powered down SGM37864 (-EINVAL/-EIO), clear local state
             * without writing power="1\n" (prevents zombie re-ignition and power_cnt leak). */
            if (rc == -EINVAL || rc == -EIO) {
                dijun_torch_solution_t off_sol;
                memset(&off_sol, 0, sizeof(off_sol));
                off_sol.dual_cct_verified = sol.dual_cct_verified;
                off_sol.effective_cct = 50U;
                off_sol.thermal_sensor_ok = sol.thermal_sensor_ok;
                off_sol.flash_therm_mc = sol.flash_therm_mc;
                off_sol.chassis_therm_mc = sol.chassis_therm_mc;
                off_sol.effective_therm_mc = sol.effective_therm_mc;
                off_sol.chassis_sensor_ok = sol.chassis_sensor_ok;
                if (sol.thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF) {
                    off_sol.thermal_state = DIJUN_TORCH_THERM_STATE_SHUTOFF;
                    off_sol.thermal_cap_cma = 0U;
                    off_sol.thermal_cap_ma = 0U;
                    off_sol.max_effective_level = 0U;
                } else {
                    off_sol.thermal_state = DIJUN_TORCH_THERM_STATE_NORMAL;
                    off_sol.thermal_cap_cma = DIJUN_TORCH_MAX_TOTAL_CMA;
                    off_sol.thermal_cap_ma = DIJUN_TORCH_MAX_TOTAL_MA;
                    off_sol.max_effective_level = DIJUN_TORCH_MAX_LEVEL;
                }
                off_sol.remembered_level = saved_remembered;
                (void)write_torch_states_locked(cfg->vendor_dir, 0, DIJUN_TORCH_OWNER_AGENT,
                                                &off_sol, &tdiag);
            }
            if (err_out && err_cap) {
                snprintf(err_out, err_cap, "系统通道写入手电筒亮度失败 (step=%s rc=%d)", fail_step, rc);
            }
        } else {
            (void)write_torch_states_locked(cfg->vendor_dir, 1, DIJUN_TORCH_OWNER_SYSTEM,
                                            &sol, &tdiag);
        }
    } else {
        int powered_here = 0;
        int dropped_power = 0;
        if (hw_powered && saved_owner == DIJUN_TORCH_OWNER_SYSTEM) {
            /* Transitioning from system-owned to agent-owned: do not assume agent holds power_cnt. */
            hw_powered = 0;
        }
        if (!hw_powered) {
            fail_step = "write_power_1";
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
            /* Kernel xrisp_flash_core.c:224-228 writes `val` to BOTH LED1 and LED2!
             * Use eff_total_ma / 2 (floor) so odd budgets never overshoot by +1 mA per die
             * (strictly <= 250 mA per channel and dual sum <= eff_total_ma <= 500 mA). */
            uint32_t per_ch_ma = sol.eff_total_ma / 2U;
            if (per_ch_ma > (DIJUN_TORCH_MAX_TOTAL_MA / 2U)) {
                per_ch_ma = DIJUN_TORCH_MAX_TOTAL_MA / 2U;
            }
            if (per_ch_ma == 0U && sol.level > 0U) {
                per_ch_ma = 1U;
            }
            snprintf(cbuf, sizeof(cbuf), "%u\n", per_ch_ma);
        }
        if (rc == 0) {
            fail_step = "write_curr";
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
                        fail_step = "write_curr_retry";
                        rc = write_flash_node_cfg(cfg, fdir_fd, curr_node, cbuf);
                    } else {
                        fail_step = "write_power_1_retry";
                        rc = on_rc;
                    }
                }
            }
        }
        if (rc == 0) {
            fail_step = "write_en_on";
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
                        fail_step = "write_curr_retry";
                        rc = write_flash_node_cfg(cfg, fdir_fd, curr_node, cbuf);
                        if (rc == 0) {
                            fail_step = "write_en_on_retry";
                            rc = write_flash_node_cfg(cfg, fdir_fd, "xrisp_flash_torch_en", enbuf);
                        }
                    } else {
                        fail_step = "write_power_1_retry";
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
                off_sol.effective_cct = 50U;
                off_sol.thermal_sensor_ok = sol.thermal_sensor_ok;
                off_sol.flash_therm_mc = sol.flash_therm_mc;
                off_sol.chassis_therm_mc = sol.chassis_therm_mc;
                off_sol.effective_therm_mc = sol.effective_therm_mc;
                off_sol.chassis_sensor_ok = sol.chassis_sensor_ok;
                off_sol.thermal_cap_cma = DIJUN_TORCH_MAX_TOTAL_CMA;
                off_sol.thermal_cap_ma = DIJUN_TORCH_MAX_TOTAL_MA;
                off_sol.max_effective_level = DIJUN_TORCH_MAX_LEVEL;
                off_sol.remembered_level = saved_remembered;
                (void)write_torch_states_locked(cfg->vendor_dir, hw_powered, DIJUN_TORCH_OWNER_AGENT,
                                                &off_sol, &tdiag);
            }
            if (err_out && err_cap) {
                snprintf(err_out, err_cap, "写入手电筒硬件节点失败 (step=%s rc=%d)", fail_step, rc);
            }
        } else {
            (void)write_torch_states_locked(cfg->vendor_dir, 1, DIJUN_TORCH_OWNER_AGENT,
                                            &sol, &tdiag);
        }
    }

    release_torch_flock(lfd);
    close(fdir_fd);
    return rc;
}

int dijun_ctrl_apply_torch_256(const dijun_ctrl_cfg_t *cfg,
                               uint32_t level_0_255, uint32_t cct_0_100,
                               dijun_torch_solution_t *sol_out,
                               char *err_out, size_t err_cap) {
    return dijun_ctrl_apply_torch_256_ex(cfg, level_0_255, cct_0_100,
                                         DIJUN_TORCH_OWNER_AGENT, 0U,
                                         sol_out, err_out, err_cap);
}

/* ==================== Oneshot Privacy Trigger (Bounded Timeout) & Advanced Reboot ==================== */

static int privacy_dir_ready_nosymlink(const char *dir_path) {
    if (!dir_path || !dir_path[0]) return 0;
    struct stat st;
    if (lstat(dir_path, &st) == 0) {
        return S_ISDIR(st.st_mode) ? 1 : 0;
    }
    if (errno != ENOENT) return 0;
    /* Safely ensure single leaf directory exists without following symlinks */
    if (mkdir(dir_path, 0770) != 0 && errno != EEXIST) return 0;
    if (lstat(dir_path, &st) != 0) return 0;
    return S_ISDIR(st.st_mode) ? 1 : 0;
}

static int proc_self_has_cap_net_admin(void) {
    /* CAP_NET_ADMIN is bit 12 (0x1000) in Linux /proc/self/status CapEff hex mask.
     * Fail-Closed (0) if status cannot be read/parsed so caps=[] production agent
     * always delegates directly to init-owned privileged oneshot service. */
    FILE *fp = fopen("/proc/self/status", "r");
    if (!fp) return 0;
    char line[256];
    int has_cap = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "CapEff:", 7U) == 0) {
            const char *p = line + 7;
            while (*p == ' ' || *p == '\t') p++;
            char *ep = NULL;
            unsigned long long mask = strtoull(p, &ep, 16);
            if (ep && ep != p && (mask & (1ULL << 12)) != 0ULL) {
                has_cap = 1;
            }
            break;
        }
    }
    fclose(fp);
    return has_cap;
}

static int trigger_privacy_apply_via_init_param(const dijun_ctrl_cfg_t *cfg) {
    const char *pbin = (cfg && cfg->param_bin[0]) ? cfg->param_bin : "/system/bin/param";
    if (access(pbin, X_OK) != 0) return -errno;
    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        (void)setpgid(0, 0);
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            (void)dup2(dn, STDIN_FILENO);
            (void)dup2(dn, STDOUT_FILENO);
            (void)dup2(dn, STDERR_FILENO);
            if (dn > STDERR_FILENO) close(dn);
        }
        char *argv[5];
        argv[0] = (char *)pbin;
        argv[1] = (char *)"set";
        argv[2] = (char *)"dijun.privacy_apply.trigger";
        argv[3] = (char *)"1";
        argv[4] = NULL;
        execv(pbin, argv);
        _exit(127);
    }
    (void)setpgid(pid, pid);
    uint64_t deadline = mono_ms_now() + 5000ULL;
    int st = 0;
    for (;;) {
        pid_t wr = waitpid(pid, &st, WNOHANG);
        if (wr == pid) break;
        if (wr < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (mono_ms_now() >= deadline) {
            (void)kill(-pid, SIGKILL);
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
            return -ETIMEDOUT;
        }
        struct timespec ts = { 0, 10000000L };
        (void)nanosleep(&ts, NULL);
    }
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -EIO;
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
    int is_default_prod_bin = (strcmp(bin, "/vendor/bin/dijun_privacy_apply") == 0);

    /* b000029 T5 P0-1 & P1-2: In production caps=[] ctrl_agent without CAP_NET_ADMIN, NEVER invoke
     * /vendor/bin/dijun_privacy_apply directly (all-OFF reset would otherwise hit EPERM without
     * netfilter privileges). Require verified dedicated state dir (use_dedicated_dir == 1) before
     * delegating to init-owned CAP_NET_ADMIN oneshot service so symlinked dirs always Fail-Closed. */
    if (is_default_prod_bin && !proc_self_has_cap_net_admin()) {
        if (!use_dedicated_dir) {
            if (degraded_out) *degraded_out = 1;
            if (msg_out && msg_cap) {
                snprintf(msg_out, msg_cap, "隐私专用状态目录不可用或为符号链接，拒绝触发提权服务");
            }
            return -ELOOP;
        }
        int prc = trigger_privacy_apply_via_init_param(cfg);
        if (prc == 0) {
            if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "已通过系统权限服务刷新隐私规则");
            return 0;
        }
        if (degraded_out) *degraded_out = 1;
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "隐私规则提权服务触发失败，规则尚未生效");
        return prc;
    }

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
        _exit((errno == EACCES || errno == EPERM) ? 126 : 127);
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
            if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "隐私规则已原子刷新");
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
            if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "隐私规则提交失败且回滚未完全恢复，防火墙链需重试修复");
            return 3;
        }
        /* When running as caps=[] ctrl_agent on production OHOS, direct execv of
         * /vendor/bin/dijun_privacy_apply lacks CAP_NET_ADMIN/CAP_NET_RAW (exit 1 or 126).
         * Require verified dedicated dir (use_dedicated_dir == 1) before delegating to init. */
        if (use_dedicated_dir &&
            ((is_default_prod_bin && (ec == 1 || ec == 126)) ||
             (!is_default_prod_bin && ec == 126 && cfg->param_bin[0]))) {
            int prc = trigger_privacy_apply_via_init_param(cfg);
            if (prc == 0) {
                if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "已通过系统权限服务刷新隐私规则");
                return 0;
            }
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

static int has_hmos_module_ext_ci(const char *s) {
    size_t sl = strlen(s);
    if (sl < 4U) return 0;
    static const char *const kMods[] = { ".hap", ".hsp" };
    for (size_t e = 0U; e < 2U; ++e) {
        int match = 1;
        for (size_t i = 0U; i < 4U; ++i) {
            if (tolower((unsigned char)s[sl - 4U + i]) != (unsigned char)kMods[e][i]) {
                match = 0;
                break;
            }
        }
        if (match) return 1;
    }
    return 0;
}

/* Takes ownership of dfd (always closed before return). */
static int validate_pkg_dir_contents(int dfd, char *err_out, size_t err_cap) {
    DIR *dp = fdopendir(dfd);
    if (!dp) {
        int e = -errno;
        close(dfd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "枚举安装包目录失败");
        return e;
    }
    uint32_t mod_cnt = 0U;
    struct dirent *de = NULL;
    int rc = 0;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (strchr(de->d_name, '/') != NULL || strcmp(de->d_name, "..") == 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "安装包目录包含非法条目名");
            rc = -EINVAL;
            break;
        }
        struct stat est;
        if (fstatat(dirfd(dp), de->d_name, &est, AT_SYMLINK_NOFOLLOW) != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "无法校验安装包目录条目属性");
            rc = -EACCES;
            break;
        }
        if (S_ISLNK(est.st_mode)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "拒绝包含符号链接的安装包目录");
            rc = -ELOOP;
            break;
        }
        if (S_ISDIR(est.st_mode)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "拒绝包含子目录的安装包目录");
            rc = -EINVAL;
            break;
        }
        if (!S_ISREG(est.st_mode)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "拒绝包含非常规文件(FIFO/设备)的安装包目录");
            rc = -EINVAL;
            break;
        }
        if (!has_hmos_module_ext_ci(de->d_name)) continue;
        if (mod_cnt >= 64U) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "安装包目录模块数量超过上限(64)");
            rc = -EINVAL;
            break;
        }
        mod_cnt++;
    }
    closedir(dp);
    if (rc == 0 && mod_cnt == 0U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包目录为空(无 .hap/.hsp 模块)");
        return -EINVAL;
    }
    return rc;
}

static int norm_root_copy(const char *src, char *out, size_t cap) {
    if (!src || src[0] != '/' || !out || cap < 2U) return -1;
    size_t n = strlen(src);
    if (n >= cap) return -1;
    memcpy(out, src, n + 1U);
    while (n > 1U && out[n - 1U] == '/') {
        out[--n] = '\0';
    }
    return 0;
}

static int try_match_root_prefix(const char *norm_req, const char *cand_root,
                                 size_t *best_plen, char *best_real_root, size_t best_cap,
                                 int *root_missing_out) {
    if (!cand_root || cand_root[0] != '/') return 0;
    char norm_cand[PATH_MAX];
    if (norm_root_copy(cand_root, norm_cand, sizeof(norm_cand)) != 0) return 0;
    size_t clen = strlen(norm_cand);
    if (clen <= 1U) return 0; /* Never treat "/" itself as an allowlist root */

    char real_cand[PATH_MAX];
    int has_real = (realpath(norm_cand, real_cand) != NULL && strlen(real_cand) > 1U);
    int matched = 0;
    size_t mlen = 0U;

    if (path_is_under_root(norm_req, norm_cand) && clen >= *best_plen) {
        matched = 1;
        mlen = clen;
    }
    if (has_real && path_is_under_root(norm_req, real_cand)) {
        size_t rlen = strlen(real_cand);
        if (rlen > mlen && rlen >= *best_plen) {
            matched = 1;
            mlen = rlen;
        }
    }
    if (!matched) return 0;
    if (!has_real) {
        if (*best_plen == 0U) *root_missing_out = 1;
        return 0;
    }
    *best_plen = mlen;
    *root_missing_out = 0;
    snprintf(best_real_root, best_cap, "%s", real_cand);
    return 1;
}

int dijun_ctrl_resolve_pkg_path_pinned(const dijun_ctrl_cfg_t *cfg, const char *req_path,
                                       char *resolved_out, size_t resolved_cap,
                                       int *out_is_dir, int *out_pinned_fd,
                                       char *err_out, size_t err_cap) {
    if (out_is_dir) *out_is_dir = 0;
    if (out_pinned_fd) *out_pinned_fd = -1;
    if (!cfg || !req_path || !req_path[0] || !resolved_out || resolved_cap < 32U ||
        !out_is_dir || !out_pinned_fd) {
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
    char norm_req[1024];
    memcpy(norm_req, req_path, plen + 1U);
    while (plen > 1U && norm_req[plen - 1U] == '/') {
        norm_req[--plen] = '\0';
    }
    if (plen <= 1U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包路径不能为根目录");
        return -EACCES;
    }

    size_t best_plen = 0U;
    char matched_real_root[PATH_MAX];
    matched_real_root[0] = '\0';
    int root_missing = 0;
    for (size_t i = 0U; i < sizeof(kAllowedPkgRoots) / sizeof(kAllowedPkgRoots[0]); ++i) {
        (void)try_match_root_prefix(norm_req, kAllowedPkgRoots[i], &best_plen,
                                    matched_real_root, sizeof(matched_real_root), &root_missing);
    }
    if (cfg->pkg_allowed_root[0]) {
        (void)try_match_root_prefix(norm_req, cfg->pkg_allowed_root, &best_plen,
                                    matched_real_root, sizeof(matched_real_root), &root_missing);
    }
    if (best_plen == 0U) {
        if (root_missing) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "安装包白名单根目录不存在或不可访问");
            return -ENOENT;
        }
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包路径越界至受保护目录，已拦截");
        return -EACCES;
    }

    const char *rel = norm_req + best_plen;
    if (*rel == '\0') {
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包目录必须位于受控白名单根之下(禁止直接传入根目录)");
        return -EACCES;
    }
    if (*rel != '/' || rel[1] == '\0') {
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包路径越界至受保护目录，已拦截");
        return -EACCES;
    }
    rel++; /* skip single '/' after matched root */

    /* Parse and validate every relative segment: strictly reject empty, '.', and '..'. */
    char rel_copy[1024];
    size_t rlen = strlen(rel);
    if (rlen >= sizeof(rel_copy)) return -ENAMETOOLONG;
    memcpy(rel_copy, rel, rlen + 1U);

    const char *segs[128];
    size_t nsegs = 0U;
    char *cur = rel_copy;
    for (;;) {
        char *slash = strchr(cur, '/');
        if (slash) *slash = '\0';
        size_t slen = strlen(cur);
        if (slen == 0U) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "安装包路径包含非法空段");
            return -EINVAL;
        }
        if (strcmp(cur, "..") == 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "安装包路径禁止目录穿越");
            return -EACCES;
        }
        if (strcmp(cur, ".") == 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "安装包路径禁止点段");
            return -EINVAL;
        }
        if (slen > 255U || nsegs >= (sizeof(segs) / sizeof(segs[0]))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "安装包路径层级过深或组件过长");
            return -ENAMETOOLONG;
        }
        segs[nsegs++] = cur;
        if (!slash) break;
        cur = slash + 1;
    }

    int cur_dfd = open(matched_real_root,
                       O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cur_dfd < 0) {
        int e = -errno;
        if (err_out && err_cap) snprintf(err_out, err_cap, "打开安装包白名单根目录失败");
        return e;
    }

    /* Walk every intermediate segment strictly with O_PATH | O_DIRECTORY | O_NOFOLLOW. */
    for (size_t i = 0U; i + 1U < nsegs; ++i) {
        int next_dfd = openat(cur_dfd, segs[i],
                              O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int saved_e = errno;
        if (next_dfd < 0) {
            /* On Linux, O_DIRECTORY | O_NOFOLLOW on a symlink returns ENOTDIR (or ELOOP). */
            if (saved_e == ENOTDIR) {
                struct stat sst;
                if (fstatat(cur_dfd, segs[i], &sst, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISLNK(sst.st_mode)) {
                    saved_e = ELOOP;
                }
            }
            close(cur_dfd);
            if (err_out && err_cap) {
                if (saved_e == ELOOP) {
                    snprintf(err_out, err_cap, "拒绝路径中间层符号链接逃逸");
                } else if (saved_e == ENOTDIR) {
                    snprintf(err_out, err_cap, "安装包路径中间段不是目录");
                } else {
                    snprintf(err_out, err_cap, "安装包路径中间目录不存在或不可访问");
                }
            }
            return -saved_e;
        }
        close(cur_dfd);
        cur_dfd = next_dfd;
    }

    const char *leaf = segs[nsegs - 1U];
    char final_path[PATH_MAX];
    int fn = snprintf(final_path, sizeof(final_path), "%s/%s", matched_real_root, rel);
    if (fn <= 0 || (size_t)fn >= sizeof(final_path) || (size_t)fn >= resolved_cap) {
        close(cur_dfd);
        return -ENAMETOOLONG;
    }

    /* Attempt directory anchor first (strictly O_NOFOLLOW, never follow symlink). */
    int leaf_fd = openat(cur_dfd, leaf,
                         O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int dir_err = errno;
    if (leaf_fd >= 0) {
        close(cur_dfd);
        struct stat fst;
        if (fstat(leaf_fd, &fst) != 0 || !S_ISDIR(fst.st_mode)) {
            close(leaf_fd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "安装包目录校验失败");
            return -EINVAL;
        }
        /* Open an independent dir fd cursor for content validation so leaf_fd stays pinned at offset 0. */
        int scan_fd = openat(leaf_fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (scan_fd < 0) {
            int e = -errno;
            close(leaf_fd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "复制安装包目录句柄失败");
            return e;
        }
        int vrc = validate_pkg_dir_contents(scan_fd, err_out, err_cap);
        if (vrc != 0) {
            close(leaf_fd);
            return vrc;
        }
        snprintf(resolved_out, resolved_cap, "%s", final_path);
        *out_is_dir = 1;
        *out_pinned_fd = leaf_fd;
        return 0;
    }

    if (dir_err == ELOOP) {
        close(cur_dfd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "拒绝符号链接安装包路径");
        return -ELOOP;
    }
    if (dir_err != ENOTDIR) {
        close(cur_dfd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包文件或目录不存在或不可访问");
        return -dir_err;
    }

    /* Not a directory: anchor as regular file with O_NOFOLLOW | O_NONBLOCK (never hang on FIFO). */
    leaf_fd = openat(cur_dfd, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int reg_err = errno;
    close(cur_dfd);
    if (leaf_fd < 0) {
        if (reg_err == ELOOP) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "拒绝符号链接安装包路径");
            return -ELOOP;
        }
        if (err_out && err_cap) snprintf(err_out, err_cap, "打开安装包失败");
        return -reg_err;
    }
    struct stat fst;
    if (fstat(leaf_fd, &fst) != 0) {
        int e = -errno;
        close(leaf_fd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "校验安装包属性失败");
        return e;
    }
    if (!S_ISREG(fst.st_mode)) {
        close(leaf_fd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "拒绝符号链接或非常规文件安装包");
        return -ELOOP;
    }
    if (!has_pkg_ext_ci(leaf)) {
        close(leaf_fd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "仅允许 .hap/.hsp/.app/.apk 扩展名");
        return -EINVAL;
    }
    if (fst.st_size < 22 || (uint64_t)fst.st_size > (4095ULL * 1024ULL * 1024ULL)) {
        close(leaf_fd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "安装包不是有效的常规归档文件");
        return -EINVAL;
    }
    snprintf(resolved_out, resolved_cap, "%s", final_path);
    *out_is_dir = 0;
    *out_pinned_fd = leaf_fd;
    return 0;
}

int dijun_ctrl_resolve_pkg_path(const dijun_ctrl_cfg_t *cfg, const char *req_path,
                                char *resolved_out, size_t resolved_cap,
                                char *err_out, size_t err_cap) {
    int is_dir = 0;
    int pinned_fd = -1;
    int rc = dijun_ctrl_resolve_pkg_path_pinned(cfg, req_path, resolved_out, resolved_cap,
                                                &is_dir, &pinned_fd, err_out, err_cap);
    if (pinned_fd >= 0) close(pinned_fd);
    return rc;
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

static int run_pkg_installer_bounded_ex(const dijun_ctrl_cfg_t *cfg, const char *target_path,
                                        int is_dir, int pinned_fd, char *msg_out, size_t msg_cap) {
    if (is_dir && cfg->install_dir_hook) {
        return cfg->install_dir_hook(target_path, msg_out, msg_cap, cfg->install_dir_hook_ctx);
    }
    if (!is_dir && cfg->install_hook) {
        return cfg->install_hook(target_path, msg_out, msg_cap, cfg->install_hook_ctx);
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
        int work_fd = -1;
        if (pinned_fd >= 0) {
            /* Move pinned_fd above 3 so stdin/stdout/stderr redirection never collides with it. */
            work_fd = fcntl(pinned_fd, F_DUPFD_CLOEXEC, 4);
            if (work_fd < 0) _exit(126);
            if (pinned_fd != work_fd) close(pinned_fd);
        }
        int dn = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (dn < 0) _exit(126);
        (void)dup2(dn, STDIN_FILENO);
        if (dn > STDERR_FILENO) close(dn);
        (void)dup2(pfd[1], STDOUT_FILENO);
        (void)dup2(pfd[1], STDERR_FILENO);
        if (pfd[1] > STDERR_FILENO) close(pfd[1]);
        (void)fcntl(STDIN_FILENO, F_SETFD, 0);
        (void)fcntl(STDOUT_FILENO, F_SETFD, 0);
        (void)fcntl(STDERR_FILENO, F_SETFD, 0);
        if (work_fd >= 0) {
            /* Pass ONLY fd 3 across execv; all other non-standard fds stay FD_CLOEXEC. */
            if (dup2(work_fd, 3) != 3) _exit(126);
            close(work_fd);
            (void)fcntl(3, F_SETFD, 0);
        }
        char *argv[10];
        size_t ai = 0U;
        argv[ai++] = (char *)cfg->pkg_installer_bin;
        if (cfg->pkg_work_root[0]) {
            argv[ai++] = (char *)"--work-root";
            argv[ai++] = (char *)cfg->pkg_work_root;
        }
        if (cfg->pkg_cert_dir[0]) {
            argv[ai++] = (char *)"--cert-dir";
            argv[ai++] = (char *)cfg->pkg_cert_dir;
        }
        if (work_fd >= 0) {
            argv[ai++] = (char *)(is_dir ? "--in-dir-fd" : "--in-fd");
            argv[ai++] = (char *)"3";
        } else {
            argv[ai++] = (char *)(is_dir ? "--in-dir" : "--in");
            argv[ai++] = (char *)target_path;
        }
        argv[ai] = NULL;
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

static int run_pkg_installer_bounded(const dijun_ctrl_cfg_t *cfg, const char *resolved_path,
                                     int is_dir, int pinned_fd,
                                     char *msg_out, size_t msg_cap) {
    if (!((is_dir && cfg->install_dir_hook) || (!is_dir && cfg->install_hook)) && pinned_fd < 0) {
        snprintf(msg_out, msg_cap, "缺失已锚定的安装包文件描述符");
        return -EBADF;
    }
    return run_pkg_installer_bounded_ex(cfg, resolved_path, is_dir, pinned_fd, msg_out, msg_cap);
}

static int stage_has_ext_ci(const char *name, const char *ext) {
    size_t nlen = strlen(name);
    size_t elen = strlen(ext);
    if (nlen <= elen) return 0;
    const char *tail = name + (nlen - elen);
    for (size_t i = 0U; i < elen; ++i) {
        unsigned char a = (unsigned char)tail[i];
        unsigned char b = (unsigned char)ext[i];
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b - 'A' + 'a');
        if (a != b) return 0;
    }
    return 1;
}

static int stage_streq_ci(const char *a, const char *b) {
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a++;
        unsigned char cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) return 0;
    }
    return (*a == '\0' && *b == '\0') ? 1 : 0;
}

int dijun_ctrl_validate_stage_filename(const char *name, int multi_file_batch) {
    if (!name || !name[0]) return -EINVAL;
    size_t len = strlen(name);
    if (len < 5U || len > 180U) return -EINVAL;
    if (strstr(name, "..") != NULL) return -EACCES;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c == '/' || c == '\\') return -EACCES;
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
            return -EINVAL;
        }
    }
    if (name[0] == '.') return -EINVAL;
    int is_hap = stage_has_ext_ci(name, ".hap");
    int is_hsp = stage_has_ext_ci(name, ".hsp");
    int is_app = stage_has_ext_ci(name, ".app");
    int is_apk = stage_has_ext_ci(name, ".apk");
    if (multi_file_batch) {
        return (is_hap || is_hsp) ? 0 : -EINVAL;
    }
    return (is_hap || is_hsp || is_app || is_apk) ? 0 : -EINVAL;
}

static int parse_kv_u64_ctrl(const char *text, const char *key, uint64_t *out) {
    if (!text || !key || !out) return -EINVAL;
    size_t klen = strlen(key);
    const char *p = text;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t llen = eol ? (size_t)(eol - p) : strlen(p);
        while (llen > 0U && (p[llen - 1U] == '\r' || p[llen - 1U] == ' ' || p[llen - 1U] == '\t')) {
            llen--;
        }
        if (llen > klen + 1U && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *val = p + klen + 1U;
            size_t vlen = llen - (klen + 1U);
            if (vlen == 0U || vlen > 24U) return -EINVAL;
            uint64_t acc = 0ULL;
            for (size_t i = 0U; i < vlen; ++i) {
                if (val[i] < '0' || val[i] > '9') return -EINVAL;
                uint64_t d = (uint64_t)(val[i] - '0');
                if (acc > (UINT64_MAX - d) / 10ULL) return -ERANGE;
                acc = acc * 10ULL + d;
            }
            *out = acc;
            return 0;
        }
        if (!eol) break;
        p = eol + 1;
    }
    return -ENOENT;
}

static int stage_write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else return (w < 0 && errno) ? -errno : -EIO;
    }
    return 0;
}

static void stage_unlink_all_in_dirfd(int dir_fd) {
    if (dir_fd < 0) return;
    int dup_fd = fcntl(dir_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) return;
    DIR *d = fdopendir(dup_fd);
    if (!d) {
        close(dup_fd);
        return;
    }
    rewinddir(d);
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        struct stat st;
        if (fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (!S_ISDIR(st.st_mode)) {
            (void)unlinkat(dirfd(d), de->d_name, 0);
        }
    }
    closedir(d);
}

static int stage_ensure_dir_nosymlink(const char *path, mode_t mode, int *created_out) {
    if (created_out) *created_out = 0;
    if (!path || path[0] != '/') return -EINVAL;
    struct stat st;
    if (lstat(path, &st) == 0) {
        if (S_ISLNK(st.st_mode)) return -ELOOP;
        if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
        return 0;
    }
    if (errno != ENOENT) return -errno;
    if (mkdir(path, mode) == 0) {
        if (created_out) *created_out = 1;
        return 0;
    }
    if (errno == EEXIST) {
        if (lstat(path, &st) != 0) return -errno;
        if (S_ISLNK(st.st_mode)) return -ELOOP;
        if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
        return 0;
    }
    return -errno;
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

/* ==================== Step 3 Five-Stage + G3-BENCH 8-Switch Controlled Allowlist & Lossless Snapshot Rollback ==================== */

#define DIJUN_5STAGE_COUNT         6 /* 6 file-backed targets (fas_dvfs, dpu_veu, npu_oss, vpu_oss, gpu_dual, vpp) */
#define DIJUN_5STAGE_CORE_COUNT    5 /* Legacy 5-stage mask bits 0..4 preserved for backward compatibility */
#define DIJUN_5STAGE_SNAP_HDR_LEN  32U
#define DIJUN_5STAGE_REQ_MAX_BYTES 2048U
#define DIJUN_5STAGE_REQ_MAX_ITEMS 16U

typedef struct {
    const char *sw_name;
    const char *conf_name;
    const char *snap_name;
    uint32_t    bit;
} five_stage_target_t;

static const five_stage_target_t kFiveStageTargets[DIJUN_5STAGE_COUNT] = {
    { "fas_dvfs", "fas_dvfs.conf",       ".dijun_5stage_snap_fas_dvfs.bin", DIJUN_5STAGE_BIT_FAS_DVFS },
    { "dpu_veu",  "dpu_offload.conf",    ".dijun_5stage_snap_dpu_veu.bin",  DIJUN_5STAGE_BIT_DPU_VEU  },
    { "npu_oss",  "npu_oss_switch.conf", ".dijun_5stage_snap_npu_oss.bin",  DIJUN_5STAGE_BIT_NPU_OSS  },
    { "vpu_oss",  "vpu_engine.conf",     ".dijun_5stage_snap_vpu_oss.bin",  DIJUN_5STAGE_BIT_VPU_OSS  },
    { "gpu_dual", "gpu_engine.conf",     ".dijun_5stage_snap_gpu_dual.bin", DIJUN_5STAGE_BIT_GPU_DUAL },
    { "vpp",      "vpu_engine.conf",     ".dijun_5stage_snap_vpu_oss.bin",  DIJUN_5STAGE_BIT_VPP      }
};

typedef struct {
    char key[64];
    char val[160];
} five_stage_req_item_t;

typedef struct {
    const char *key;
    const char *val; /* NULL when drop != 0 */
    int         drop;
} five_stage_kv_patch_t;

static uint32_t five_stage_crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    uint32_t c = crc ^ 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        c ^= (uint32_t)data[i];
        for (int b = 0; b < 8; ++b) {
            c = (c & 1U) ? ((c >> 1) ^ 0xEDB88320U) : (c >> 1);
        }
    }
    return c ^ 0xFFFFFFFFU;
}

static int five_stage_find_idx(const char *sw_name) {
    if (!sw_name || !sw_name[0]) return -1;
    if (strcmp(sw_name, "vpp_aie_dyn_hdr") == 0) return 5;
    for (int i = 0; i < DIJUN_5STAGE_COUNT; ++i) {
        if (strcmp(sw_name, kFiveStageTargets[i].sw_name) == 0) return i;
    }
    return -1;
}

static int five_stage_is_nonfile_g3_switch(const char *sw_name) {
    if (!sw_name || !sw_name[0]) return 0;
    return (strcmp(sw_name, "cb1_nscale") == 0 || strcmp(sw_name, "xplayer") == 0) ? 1 : 0;
}

static int five_stage_open_vendor_dir(const dijun_ctrl_cfg_t *cfg) {
    if (!cfg || cfg->vendor_dir[0] != '/' || strstr(cfg->vendor_dir, "..") != NULL) {
        return -EINVAL;
    }
    struct stat lst;
    if (lstat(cfg->vendor_dir, &lst) == 0) {
        if (S_ISLNK(lst.st_mode)) return -ELOOP;
        if (!S_ISDIR(lst.st_mode)) return -ENOTDIR;
    } else {
        return -errno;
    }
    int fd = open(cfg->vendor_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        if (e == ENOTDIR && lstat(cfg->vendor_dir, &lst) == 0 && S_ISLNK(lst.st_mode)) {
            return -ELOOP;
        }
        return -e;
    }
    return fd;
}

static int five_stage_read_reg_at(int dfd, const char *filename,
                                  uint8_t **out_buf, size_t *out_len,
                                  mode_t *out_mode, int *out_existed,
                                  size_t max_bytes) {
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0U;
    if (out_mode) *out_mode = 0644U;
    if (out_existed) *out_existed = 0;
    if (dfd < 0 || !filename || !filename[0] ||
        strchr(filename, '/') != NULL || strstr(filename, "..") != NULL) {
        return -EINVAL;
    }

    struct stat st;
    if (fstatat(dfd, filename, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) return 0;
        return -errno;
    }
    if (!S_ISREG(st.st_mode)) return -ELOOP;
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) return -EOVERFLOW;

    int fd = openat(dfd, filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -errno;

    struct stat fst;
    if (fstat(fd, &fst) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    if (!S_ISREG(fst.st_mode)) {
        close(fd);
        return -ELOOP;
    }
    if (fst.st_size < 0 || (uint64_t)fst.st_size > (uint64_t)max_bytes) {
        close(fd);
        return -EOVERFLOW;
    }

    uint8_t *buf = (uint8_t *)malloc(max_bytes + 2U);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }
    size_t got = 0U;
    for (;;) {
        ssize_t n = read(fd, buf + got, (max_bytes + 1U) - got);
        if (n > 0) {
            got += (size_t)n;
            if (got > max_bytes) {
                free(buf);
                close(fd);
                return -EOVERFLOW;
            }
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            int e = -errno;
            free(buf);
            close(fd);
            return e;
        }
    }
    close(fd);
    buf[got] = '\0';
    if (out_existed) *out_existed = 1;
    if (out_mode) *out_mode = fst.st_mode & 0777U;
    if (out_len) *out_len = got;
    if (out_buf) *out_buf = buf;
    else free(buf);
    return 0;
}

/* Dirfd-pinned atomic write with randomized O_EXCL|O_NOFOLLOW temp name (mkstemp semantics,
 * zero chmod/fchmod/rmdir), fsync(fd), renameat, and fsync(dfd). */
static int five_stage_write_atomic_mode_at(int dfd, const char *filename,
                                           const void *data, size_t data_len,
                                           mode_t mode) {
    if (dfd < 0 || !filename || !filename[0] || (!data && data_len > 0U)) return -EINVAL;
    if (strchr(filename, '/') != NULL || strstr(filename, "..") != NULL) return -EACCES;
    if (data_len > DIJUN_5STAGE_MAX_CONF_BYTES + 64U) return -EOVERFLOW;

    struct stat existing;
    if (fstatat(dfd, filename, &existing, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(existing.st_mode)) return -ELOOP;
    } else if (errno != ENOENT) {
        return -errno;
    }

    mode_t safe_mode = mode & 0666U;
    if (safe_mode == 0U) safe_mode = 0644U;

    static uint32_t g_5st_tmp_seq = 0U;
    char tmp_name[128];
    int tfd = -1;
    int open_err = 0;

    for (int attempt = 0; attempt < 16; ++attempt) {
        uint32_t seq = __atomic_fetch_add(&g_5st_tmp_seq, 1U, __ATOMIC_RELAXED);
        uint32_t mix = (uint32_t)(mono_ms_now() & 0xFFFFFFFFULL) ^
                       ((uint32_t)getpid() * 2654435761U) ^ (seq * 40503U) ^
                       ((uint32_t)attempt * 65537U);
        int tn = snprintf(tmp_name, sizeof(tmp_name), ".%s.5st.%08x", filename, mix);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) return -ENAMETOOLONG;

        pthread_mutex_lock(&g_f2f3_umask_mtx);
        mode_t prev_um = umask(0000);
        tfd = openat(dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                     safe_mode);
        open_err = (tfd < 0) ? errno : 0;
        (void)umask(prev_um);
        pthread_mutex_unlock(&g_f2f3_umask_mtx);

        if (tfd >= 0) break;
        if (open_err != EEXIST) return -open_err;
    }
    if (tfd < 0) return -EEXIST;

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
    if (fstat(tfd, &tst) != 0 || !S_ISREG(tst.st_mode) ||
        (tst.st_mode & 0777U) != safe_mode) {
        close(tfd);
        (void)unlinkat(dfd, tmp_name, 0);
        return -EPERM;
    }
    if (close(tfd) != 0) {
        int e = -errno;
        (void)unlinkat(dfd, tmp_name, 0);
        return e;
    }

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

/* Looks up the last occurrence of `key=...` in `buf`.
 * Strictly preserves caller-initialized `out` when `key` is absent (returns 0). */
static int five_stage_kv_get(const char *buf, const char *key, char *out, size_t cap) {
    if (!buf || !key || !out || cap < 2U) return 0;
    size_t klen = strlen(key);
    int found = 0;
    const char *p = buf;
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t ll = eol ? (size_t)(eol - p) : strlen(p);
        if (ll > 0U && p[ll - 1U] == '\r') ll--;
        const char *s = p;
        while (ll > 0U && (*s == ' ' || *s == '\t')) { s++; ll--; }
        if (ll > 0U && *s != '#') {
            const char *eq = (const char *)memchr(s, '=', ll);
            if (eq) {
                size_t kl = (size_t)(eq - s);
                while (kl > 0U && (s[kl - 1U] == ' ' || s[kl - 1U] == '\t')) kl--;
                if (kl == klen && memcmp(s, key, klen) == 0) {
                    const char *vs = eq + 1;
                    size_t vl = ll - (size_t)(vs - s);
                    while (vl > 0U && (*vs == ' ' || *vs == '\t')) { vs++; vl--; }
                    while (vl > 0U && (vs[vl - 1U] == ' ' || vs[vl - 1U] == '\t')) vl--;
                    if (vl >= cap) vl = cap - 1U;
                    memcpy(out, vs, vl);
                    out[vl] = '\0';
                    found = 1;
                }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return found;
}

static int five_stage_patch_kv_text(const uint8_t *old_raw, size_t old_len,
                                    const five_stage_kv_patch_t *patches,
                                    size_t patch_count,
                                    int drop_bare_tokens,
                                    char **out_buf, size_t *out_len) {
    if (!patches || patch_count > 16U || !out_buf || !out_len) return -EINVAL;
    *out_buf = NULL;
    *out_len = 0U;
    if (old_len > DIJUN_5STAGE_MAX_CONF_BYTES) return -EOVERFLOW;
    if (old_len > 0U && (!old_raw || memchr(old_raw, '\0', old_len) != NULL)) return -EINVAL;

    char *nb = (char *)malloc(DIJUN_5STAGE_MAX_CONF_BYTES + 2U);
    if (!nb) return -ENOMEM;

    int seen[16];
    memset(seen, 0, sizeof(seen));
    size_t ol = 0U;

    const char *p = (old_raw && old_len > 0U) ? (const char *)old_raw : "";
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t ll = eol ? (size_t)(eol - p) : strlen(p);
        size_t tll = ll;
        if (tll > 0U && p[tll - 1U] == '\r') tll--;

        const char *s = p;
        size_t sl = tll;
        while (sl > 0U && (*s == ' ' || *s == '\t')) { s++; sl--; }

        ssize_t match_idx = -1;
        int is_bare = 0;
        if (sl > 0U && *s != '#') {
            const char *eq = (const char *)memchr(s, '=', sl);
            if (!eq) {
                is_bare = 1;
            } else {
                size_t kl = (size_t)(eq - s);
                while (kl > 0U && (s[kl - 1U] == ' ' || s[kl - 1U] == '\t')) kl--;
                for (size_t i = 0U; i < patch_count; ++i) {
                    if (strlen(patches[i].key) == kl &&
                        memcmp(s, patches[i].key, kl) == 0) {
                        match_idx = (ssize_t)i;
                        break;
                    }
                }
            }
        }

        if (is_bare && drop_bare_tokens) {
            /* Drop bare activation token lines cleanly */
        } else if (match_idx >= 0) {
            if (!patches[match_idx].drop && !seen[(size_t)match_idx] &&
                patches[match_idx].val != NULL) {
                seen[(size_t)match_idx] = 1;
                int n = snprintf(nb + ol, (DIJUN_5STAGE_MAX_CONF_BYTES + 1U) - ol,
                                 "%s=%s\n", patches[match_idx].key, patches[match_idx].val);
                if (n < 0 || ol + (size_t)n > DIJUN_5STAGE_MAX_CONF_BYTES) {
                    free(nb);
                    return -EOVERFLOW;
                }
                ol += (size_t)n;
            }
        } else {
            if (ol + tll + 1U > DIJUN_5STAGE_MAX_CONF_BYTES) {
                free(nb);
                return -EOVERFLOW;
            }
            if (tll > 0U) memcpy(nb + ol, p, tll);
            ol += tll;
            nb[ol++] = '\n';
        }

        if (!eol) break;
        p = eol + 1;
    }

    for (size_t i = 0U; i < patch_count; ++i) {
        if (!patches[i].drop && patches[i].val != NULL && !seen[i]) {
            int n = snprintf(nb + ol, (DIJUN_5STAGE_MAX_CONF_BYTES + 1U) - ol,
                             "%s=%s\n", patches[i].key, patches[i].val);
            if (n < 0 || ol + (size_t)n > DIJUN_5STAGE_MAX_CONF_BYTES) {
                free(nb);
                return -EOVERFLOW;
            }
            ol += (size_t)n;
        }
    }

    nb[ol] = '\0';
    *out_buf = nb;
    *out_len = ol;
    return 0;
}

static int five_stage_load_snapshot_at(int vdfd, int idx,
                                       int *has_snap_out, int *existed_out,
                                       mode_t *mode_out,
                                       uint8_t **body_out, size_t *body_len_out) {
    if (has_snap_out) *has_snap_out = 0;
    if (existed_out) *existed_out = 0;
    if (mode_out) *mode_out = 0644U;
    if (body_out) *body_out = NULL;
    if (body_len_out) *body_len_out = 0U;
    if (vdfd < 0 || idx < 0 || idx >= DIJUN_5STAGE_COUNT) return -EINVAL;

    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    int snap_exists = 0;
    int rc = five_stage_read_reg_at(vdfd, kFiveStageTargets[idx].snap_name,
                                    &raw, &raw_len, NULL, &snap_exists,
                                    DIJUN_5STAGE_SNAP_HDR_LEN + DIJUN_5STAGE_MAX_CONF_BYTES);
    if (rc != 0) return rc;
    if (!snap_exists) return 0;

    if (!raw || raw_len < DIJUN_5STAGE_SNAP_HDR_LEN ||
        memcmp(raw, "DJ5SNAP1", 8U) != 0) {
        free(raw);
        return -EIO;
    }
    uint32_t ver      = dijun_rd_le32(raw + 8U);
    uint32_t existed  = dijun_rd_le32(raw + 12U);
    uint32_t fmode    = dijun_rd_le32(raw + 16U);
    uint32_t blen     = dijun_rd_le32(raw + 20U);
    uint32_t want_crc = dijun_rd_le32(raw + 24U);
    uint32_t reserved = dijun_rd_le32(raw + 28U);
    if (ver != 1U || (existed != 0U && existed != 1U) || fmode > 0777U ||
        blen > DIJUN_5STAGE_MAX_CONF_BYTES || reserved != 0U ||
        (existed == 0U && blen != 0U) ||
        raw_len != (size_t)DIJUN_5STAGE_SNAP_HDR_LEN + (size_t)blen) {
        free(raw);
        return -EIO;
    }
    uint32_t calc = five_stage_crc32_update(0U, raw, 24U);
    if (blen > 0U) {
        calc = five_stage_crc32_update(calc, raw + DIJUN_5STAGE_SNAP_HDR_LEN, blen);
    }
    if (calc != want_crc) {
        free(raw);
        return -EIO;
    }

    if (body_out && existed) {
        uint8_t *copy = (uint8_t *)malloc((size_t)blen + 1U);
        if (!copy) {
            free(raw);
            return -ENOMEM;
        }
        if (blen > 0U) memcpy(copy, raw + DIJUN_5STAGE_SNAP_HDR_LEN, blen);
        copy[blen] = '\0';
        *body_out = copy;
    }
    free(raw);

    if (has_snap_out) *has_snap_out = 1;
    if (existed_out) *existed_out = (int)existed;
    if (mode_out) *mode_out = (mode_t)fmode;
    if (body_len_out) *body_len_out = (size_t)blen;
    return 0;
}

static int five_stage_ensure_snapshot_at(int vdfd, int idx, int *created_now_out) {
    if (created_now_out) *created_now_out = 0;
    int has_snap = 0;
    int lrc = five_stage_load_snapshot_at(vdfd, idx, &has_snap, NULL, NULL, NULL, NULL);
    if (lrc != 0) return lrc;
    if (has_snap) return 0; /* Preserve original first snapshot across multiple SETs */

    uint8_t *orig_buf = NULL;
    size_t orig_len = 0U;
    mode_t orig_mode = 0644U;
    int existed = 0;
    int rrc = five_stage_read_reg_at(vdfd, kFiveStageTargets[idx].conf_name,
                                     &orig_buf, &orig_len, &orig_mode, &existed,
                                     DIJUN_5STAGE_MAX_CONF_BYTES);
    if (rrc != 0) return rrc;

    size_t total = DIJUN_5STAGE_SNAP_HDR_LEN + (existed ? orig_len : 0U);
    uint8_t *blob = (uint8_t *)malloc(total);
    if (!blob) {
        free(orig_buf);
        return -ENOMEM;
    }
    memcpy(blob, "DJ5SNAP1", 8U);
    dijun_wr_le32(blob + 8U,  1U);
    dijun_wr_le32(blob + 12U, existed ? 1U : 0U);
    dijun_wr_le32(blob + 16U, (uint32_t)(orig_mode & 0777U));
    dijun_wr_le32(blob + 20U, existed ? (uint32_t)orig_len : 0U);
    dijun_wr_le32(blob + 24U, 0U);
    dijun_wr_le32(blob + 28U, 0U);
    if (existed && orig_len > 0U) {
        memcpy(blob + DIJUN_5STAGE_SNAP_HDR_LEN, orig_buf, orig_len);
    }
    uint32_t crc = five_stage_crc32_update(0U, blob, 24U);
    if (existed && orig_len > 0U) {
        crc = five_stage_crc32_update(crc, blob + DIJUN_5STAGE_SNAP_HDR_LEN, orig_len);
    }
    dijun_wr_le32(blob + 24U, crc);
    free(orig_buf);

    int wrc = five_stage_write_atomic_mode_at(vdfd, kFiveStageTargets[idx].snap_name,
                                              blob, total, 0600U);
    free(blob);
    if (wrc == 0 && created_now_out) *created_now_out = 1;
    return wrc;
}

static int five_stage_gpu_fallback_flag_present(int vdfd) {
    if (vdfd < 0) return 0;
    int mhfd = openat(vdfd, "mali_hybris", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (mhfd < 0) return 0;
    struct stat st;
    int present = (fstatat(mhfd, "fallback", &st, AT_SYMLINK_NOFOLLOW) == 0) ? 1 : 0;
    close(mhfd);
    return present;
}

static int five_stage_is_fas_baseline_text(const char *buf) {
    char mode[32], en[16], alias[16];
    if (!five_stage_kv_get(buf, "mode", mode, sizeof(mode))) return 0;
    if (!five_stage_kv_get(buf, "enabled", en, sizeof(en))) return 0;
    const char *p = buf;
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t ll = eol ? (size_t)(eol - p) : strlen(p);
        if (ll > 0U && p[ll - 1U] == '\r') ll--;
        const char *s = p;
        while (ll > 0U && (*s == ' ' || *s == '\t')) { s++; ll--; }
        if (ll > 0U && *s != '#' && memchr(s, '=', ll) == NULL) return 0;
        if (!eol) break;
        p = eol + 1;
    }
    if (five_stage_kv_get(buf, "enable", alias, sizeof(alias)) &&
        strcmp(alias, "0") != 0 && strcmp(alias, "off") != 0) {
        return 0;
    }
    return (strcmp(mode, "stock") == 0 && strcmp(en, "0") == 0) ? 1 : 0;
}

static int open_optional_gpu_mirror_dir(const dijun_ctrl_cfg_t *cfg, int *out_dfd) {
    *out_dfd = -1;
    if (!cfg || !cfg->gpu_conf_mirror_dir[0]) return 0;
    if (cfg->gpu_conf_mirror_dir[0] != '/' || strstr(cfg->gpu_conf_mirror_dir, "..") != NULL) return -EINVAL;
    int mdfd = open(cfg->gpu_conf_mirror_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (mdfd < 0) return (errno == ENOENT) ? 0 : ((errno == ENOTDIR) ? -ELOOP : -errno);
    *out_dfd = mdfd;
    return 0;
}

static int five_stage_gpu_mirror_precheck(const dijun_ctrl_cfg_t *cfg) {
    int mdfd = -1;
    int rc = open_optional_gpu_mirror_dir(cfg, &mdfd);
    if (rc != 0 || mdfd < 0) return rc;
    struct stat st;
    if (fstatat(mdfd, "gpu_engine.conf", &st, AT_SYMLINK_NOFOLLOW) == 0) {
        rc = S_ISREG(st.st_mode) ? 0 : -ELOOP;
    } else if (errno != ENOENT) {
        rc = -errno;
    }
    close(mdfd);
    return rc;
}

static int five_stage_gpu_mirror_sync_from_vdfd(const dijun_ctrl_cfg_t *cfg, int vdfd) {
    int mdfd = -1;
    int rc = open_optional_gpu_mirror_dir(cfg, &mdfd);
    if (rc != 0 || mdfd < 0) return rc;
    struct stat st;
    if (fstatat(mdfd, "gpu_engine.conf", &st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(st.st_mode)) {
        close(mdfd);
        return -ELOOP;
    }
    uint8_t *raw = NULL;
    size_t len = 0U;
    int existed = 0;
    if (vdfd >= 0) {
        rc = five_stage_read_reg_at(vdfd, "gpu_engine.conf", &raw, &len, NULL, &existed,
                                    DIJUN_5STAGE_MAX_CONF_BYTES);
    }
    if (rc == 0) {
        if (existed) {
            rc = five_stage_write_atomic_mode_at(mdfd, "gpu_engine.conf", raw, len, 0644U);
        } else if (unlinkat(mdfd, "gpu_engine.conf", 0) != 0 && errno != ENOENT) {
            rc = -errno;
        } else {
            (void)fsync(mdfd);
        }
    }
    free(raw);
    close(mdfd);
    return rc;
}

int dijun_ctrl_sync_gpu_mirror(const dijun_ctrl_cfg_t *cfg) {
    if (!cfg || !cfg->vendor_dir[0]) return -EINVAL;
    int prc = five_stage_gpu_mirror_precheck(cfg);
    if (prc != 0) return prc;
    int vdfd = five_stage_open_vendor_dir(cfg);
    if (vdfd == -ENOENT) {
        return five_stage_gpu_mirror_sync_from_vdfd(cfg, -1);
    }
    if (vdfd < 0) return vdfd;
    int rc = five_stage_gpu_mirror_sync_from_vdfd(cfg, vdfd);
    close(vdfd);
    return rc;
}

static int five_stage_gpu_mirror_matches_primary(const dijun_ctrl_cfg_t *cfg, int vdfd) {
    int mdfd = -1;
    if (open_optional_gpu_mirror_dir(cfg, &mdfd) != 0) return 0;
    if (mdfd < 0) return 1;
    uint8_t *praw = NULL, *mraw = NULL;
    size_t plen = 0U, mlen = 0U;
    mode_t mmode = 0644U;
    int pex = 0, mex = 0;
    int prc = five_stage_read_reg_at(vdfd, "gpu_engine.conf", &praw, &plen, NULL, &pex,
                                     DIJUN_5STAGE_MAX_CONF_BYTES);
    int mrc = five_stage_read_reg_at(mdfd, "gpu_engine.conf", &mraw, &mlen, &mmode, &mex,
                                     DIJUN_5STAGE_MAX_CONF_BYTES);
    close(mdfd);
    int ok = 0;
    if (prc == 0 && mrc == 0) {
        if (!pex) {
            ok = mex ? 0 : 1;
        } else {
            ok = (mex && (mmode & (S_IWOTH | S_ISUID | S_ISGID)) == 0U &&
                  plen == mlen && (plen == 0U || memcmp(praw, mraw, plen) == 0)) ? 1 : 0;
        }
    }
    free(praw);
    free(mraw);
    return ok;
}

static int five_stage_is_gpu_baseline_text(const char *buf) {
    char def[32], af[16], tr[16], tmp[128];
    return (five_stage_kv_get(buf, "default", def, sizeof(def)) && strcmp(def, "mali") == 0 &&
            (!five_stage_kv_get(buf, "auto_fallback", af, sizeof(af)) || strcmp(af, "0") == 0) &&
            (!five_stage_kv_get(buf, "trace", tr, sizeof(tr)) || strcmp(tr, "0") == 0) &&
            !five_stage_kv_get(buf, "angle_proc", tmp, sizeof(tmp)) &&
            !five_stage_kv_get(buf, "panvk_proc", tmp, sizeof(tmp)) &&
            !five_stage_kv_get(buf, "mali_proc", tmp, sizeof(tmp)) &&
            !five_stage_kv_get(buf, "fallback_proc", tmp, sizeof(tmp)) &&
            !five_stage_kv_get(buf, "primary_proc", tmp, sizeof(tmp)) &&
            !five_stage_kv_get(buf, "proc", tmp, sizeof(tmp))) ? 1 : 0;
}

static int five_stage_gpu_mirror_is_baseline(const dijun_ctrl_cfg_t *cfg) {
    int mdfd = -1;
    if (open_optional_gpu_mirror_dir(cfg, &mdfd) != 0) return 0;
    if (mdfd < 0) return 1;
    uint8_t *raw = NULL;
    size_t len = 0U;
    mode_t fmode = 0644U;
    int existed = 0;
    int rc = five_stage_read_reg_at(mdfd, "gpu_engine.conf", &raw, &len, &fmode, &existed,
                                    DIJUN_5STAGE_MAX_CONF_BYTES);
    close(mdfd);
    if (rc != 0) return 0;
    if (!existed) { free(raw); return 1; }
    int ok = ((fmode & (S_IWOTH | S_ISUID | S_ISGID)) == 0U &&
              (len == 0U || memchr(raw, '\0', len) == NULL))
                 ? five_stage_is_gpu_baseline_text(raw ? (const char *)raw : "")
                 : 0;
    free(raw);
    return ok;
}

static int five_stage_is_switch_baseline_at(int vdfd, int idx) {
    if (vdfd < 0 || idx < 0 || idx >= DIJUN_5STAGE_COUNT) return 0;
    uint8_t *raw = NULL;
    size_t len = 0U;
    int existed = 0;
    int rc = five_stage_read_reg_at(vdfd, kFiveStageTargets[idx].conf_name,
                                    &raw, &len, NULL, &existed,
                                    DIJUN_5STAGE_MAX_CONF_BYTES);
    if (rc != 0) return 0;
    if (idx == 4 && five_stage_gpu_fallback_flag_present(vdfd)) {
        free(raw);
        return 0;
    }
    if (!existed) {
        free(raw);
        return 1;
    }
    if (len > 0U && memchr(raw, '\0', len) != NULL) {
        free(raw);
        return 0;
    }
    const char *buf = raw ? (const char *)raw : "";
    int ok = 0;
    char v[128];

    switch (idx) {
    case 0: /* fas_dvfs */
        ok = five_stage_is_fas_baseline_text(buf);
        break;
    case 1: /* dpu_veu */
        ok = (!five_stage_kv_get(buf, "veu_offload_enable", v, sizeof(v)) ||
              strcmp(v, "0") == 0) ? 1 : 0;
        break;
    case 2: /* npu_oss */
        ok = ((!five_stage_kv_get(buf, "oss_backend", v, sizeof(v)) || strcmp(v, "0") == 0) &&
              (!five_stage_kv_get(buf, "fallback_stock", v, sizeof(v)) || strcmp(v, "1") == 0))
                 ? 1 : 0;
        break;
    case 3: /* vpu_oss */
        ok = ((!five_stage_kv_get(buf, "DIJUN_VPU_ENC_ENGINE", v, sizeof(v)) || strcmp(v, "stock") == 0) &&
              (!five_stage_kv_get(buf, "DIJUN_VPU_DEC_ENGINE", v, sizeof(v)) || strcmp(v, "stock") == 0) &&
              (!five_stage_kv_get(buf, "DIJUN_VPU_STILL_ENGINE", v, sizeof(v)) || strcmp(v, "stock") == 0))
                 ? 1 : 0;
        break;
    case 4: { /* gpu_dual */
        ok = five_stage_is_gpu_baseline_text(buf);
        break;
    }
    case 5: /* vpp (vpp_aie_dyn_hdr in vpu_engine.conf) */
        ok = ((!five_stage_kv_get(buf, "DIJUN_VPP_AIE_POLICY", v, sizeof(v)) || strcmp(v, "off") == 0) &&
              (!five_stage_kv_get(buf, "DIJUN_VPP_DYN_HDR_POLICY", v, sizeof(v)) || strcmp(v, "off") == 0))
                 ? 1 : 0;
        break;
    default:
        break;
    }
    free(raw);
    return ok;
}

static int five_stage_parse_kv_req(const char *payload,
                                   five_stage_req_item_t *items,
                                   size_t max_items,
                                   size_t *out_cnt,
                                   int allow_empty,
                                   char *err_out, size_t err_cap) {
    if (out_cnt) *out_cnt = 0U;
    if (!items || max_items == 0U || !out_cnt) return -EINVAL;
    if (!payload || payload[0] == '\0') {
        if (allow_empty) return 0;
        if (err_out && err_cap) snprintf(err_out, err_cap, "五阶段控制请求载荷为空");
        return -EINVAL;
    }
    size_t plen = strlen(payload);
    if (plen > DIJUN_5STAGE_REQ_MAX_BYTES) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "五阶段控制请求超过 2048 B 上限");
        return -EINVAL;
    }
    for (size_t i = 0U; i < plen; ++i) {
        unsigned char c = (unsigned char)payload[i];
        if ((c < 0x20U && c != '\n') || c == 0x7FU ||
            c == ';' || c == '|' || c == '&' || c == '`' || c == '$' ||
            c == '<' || c == '>' || c == '\\' || c == '\'' || c == '"' ||
            c == '/') {
            if (err_out && err_cap) {
                snprintf(err_out, err_cap, "五阶段请求包含非法控制字符、路径符或注入字符");
            }
            return -EINVAL;
        }
    }
    if (strstr(payload, "..") != NULL) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "五阶段请求禁止包含路径穿越序列");
        return -EINVAL;
    }

    size_t cnt = 0U;
    const char *p = payload;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 256U) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "五阶段请求单行超长");
            return -EINVAL;
        }
        if (llen > 0U) {
            const char *eq = (const char *)memchr(p, '=', llen);
            if (!eq || eq == p || (size_t)(eq - p) >= llen - 1U) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "五阶段请求必须为 key=value 格式");
                return -EINVAL;
            }
            size_t klen = (size_t)(eq - p);
            size_t vlen = llen - klen - 1U;
            if (klen >= sizeof(items[0].key) || vlen >= sizeof(items[0].val)) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "五阶段请求键或值长度越界");
                return -EINVAL;
            }
            for (size_t i = 0U; i < klen; ++i) {
                unsigned char kc = (unsigned char)p[i];
                if (!(isalnum(kc) || kc == '_')) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "五阶段请求键名含非法字符");
                    return -EINVAL;
                }
            }
            if (eq[1] == ' ' || p[llen - 1U] == ' ') {
                if (err_out && err_cap) snprintf(err_out, err_cap, "五阶段请求值禁止首尾空白");
                return -EINVAL;
            }
            for (size_t i = 0U; i < vlen; ++i) {
                unsigned char vc = (unsigned char)eq[1U + i];
                if (vc <= 0x20U || vc >= 0x7FU) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "五阶段请求值含非法空白或控制字符");
                    return -EINVAL;
                }
            }
            for (size_t i = 0U; i < cnt; ++i) {
                if (strlen(items[i].key) == klen && memcmp(items[i].key, p, klen) == 0) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "五阶段请求禁止重复键名");
                    return -EINVAL;
                }
            }
            if (cnt >= max_items) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "五阶段请求键数量超过上限");
                return -EINVAL;
            }
            memcpy(items[cnt].key, p, klen);
            items[cnt].key[klen] = '\0';
            memcpy(items[cnt].val, eq + 1U, vlen);
            items[cnt].val[vlen] = '\0';
            cnt++;
        }
        if (!nl) break;
        p = nl + 1;
    }

    if (cnt == 0U && !allow_empty) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "五阶段控制请求缺少有效键值对");
        return -EINVAL;
    }
    *out_cnt = cnt;
    return 0;
}

static const char *five_stage_req_find(const five_stage_req_item_t *items,
                                       size_t cnt, const char *key) {
    for (size_t i = 0U; i < cnt; ++i) {
        if (strcmp(items[i].key, key) == 0) return items[i].val;
    }
    return NULL;
}

static int five_stage_valid_bin01(const char *v) {
    return (v && (strcmp(v, "0") == 0 || strcmp(v, "1") == 0)) ? 1 : 0;
}

static int five_stage_valid_proc_pattern(const char *s) {
    if (!s || !s[0]) return 0;
    size_t len = strlen(s);
    if (len == 0U || len > 96U) return 0;
    if (strstr(s, "..") != NULL) return 0;
    size_t alnum_cnt = 0U;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (isalnum(c)) {
            alnum_cnt++;
        } else if (c == '*') {
            /* Only allow a single trailing prefix wildcard (matches dijun_gpu_router.c:420) */
            if (i + 1U != len) return 0;
        } else if (!(c == '.' || c == '_' || c == '-' || c == ':')) {
            return 0;
        }
    }
    return (alnum_cnt >= 2U) ? 1 : 0;
}

static int five_stage_vpu_vpp_sibling_matches_snap(const char *cur_txt,
                                                   int snap_existed,
                                                   const uint8_t *snap_body,
                                                   size_t snap_len,
                                                   int sibling_idx) {
    const char *snap_txt = (snap_existed && snap_body && memchr(snap_body, '\0', snap_len) == NULL)
                               ? (const char *)snap_body
                               : "";
    if (sibling_idx == 5) {
        char ca[32] = "off", sa[32] = "off", cd[32] = "off", sd[32] = "off";
        (void)five_stage_kv_get(cur_txt, "DIJUN_VPP_AIE_POLICY", ca, sizeof(ca));
        (void)five_stage_kv_get(snap_txt, "DIJUN_VPP_AIE_POLICY", sa, sizeof(sa));
        (void)five_stage_kv_get(cur_txt, "DIJUN_VPP_DYN_HDR_POLICY", cd, sizeof(cd));
        (void)five_stage_kv_get(snap_txt, "DIJUN_VPP_DYN_HDR_POLICY", sd, sizeof(sd));
        return (strcmp(ca, sa) == 0 && strcmp(cd, sd) == 0) ? 1 : 0;
    }
    if (sibling_idx == 3) {
        static const char *const kVpuKeys[4] = {
            "DIJUN_VPU_ENC_ENGINE",
            "DIJUN_VPU_DEC_ENGINE",
            "DIJUN_VPU_STILL_ENGINE",
            "DIJUN_VPU_FALLBACK_STOCK"
        };
        static const char *const kVpuDef[4] = { "stock", "stock", "stock", "1" };
        for (size_t i = 0U; i < 4U; ++i) {
            char cv[32], sv[32];
            snprintf(cv, sizeof(cv), "%s", kVpuDef[i]);
            snprintf(sv, sizeof(sv), "%s", kVpuDef[i]);
            (void)five_stage_kv_get(cur_txt, kVpuKeys[i], cv, sizeof(cv));
            (void)five_stage_kv_get(snap_txt, kVpuKeys[i], sv, sizeof(sv));
            if (strcmp(cv, sv) != 0) return 0;
        }
        return 1;
    }
    return 1;
}

static int five_stage_force_baseline_one_at(int vdfd, int idx, int whole_file_ok,
                                            int *unlinked_out, int *forced_out) {
    if (unlinked_out) *unlinked_out = 0;
    if (forced_out) *forced_out = 0;
    if (vdfd < 0 || idx < 0 || idx >= DIJUN_5STAGE_COUNT) return -EINVAL;

    const five_stage_target_t *t = &kFiveStageTargets[idx];
    const int is_shared_vpu = (idx == 3 || idx == 5) ? 1 : 0;
    const int sibling_idx = (idx == 3) ? 5 : 3;
    int has_snap = 0, snap_existed = 0;
    int s_rc = five_stage_load_snapshot_at(vdfd, idx, &has_snap, &snap_existed, NULL, NULL, NULL);
    if (s_rc == -ELOOP) return -ELOOP;

    /* If a valid snapshot says file did NOT exist originally, unlink cleanly
     * (for shared vpu_engine.conf, only unlink when whole_file_ok or sibling is already baseline). */
    if (s_rc == 0 && has_snap && !snap_existed &&
        (!is_shared_vpu || whole_file_ok || five_stage_is_switch_baseline_at(vdfd, sibling_idx))) {
        struct stat st;
        if (fstatat(vdfd, t->conf_name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISREG(st.st_mode)) return -ELOOP;
            if (unlinkat(vdfd, t->conf_name, 0) != 0 && errno != ENOENT) return -errno;
            (void)fsync(vdfd);
            if (unlinked_out) *unlinked_out = 1;
        } else if (errno != ENOENT) {
            return -errno;
        }
        (void)unlinkat(vdfd, t->snap_name, 0);
        (void)fsync(vdfd);
        if (forced_out) *forced_out = 1;
        return 0;
    }

    uint8_t *raw = NULL;
    size_t len = 0U;
    mode_t mode = 0644U;
    int existed = 0;
    int rrc = five_stage_read_reg_at(vdfd, t->conf_name, &raw, &len, &mode, &existed,
                                     DIJUN_5STAGE_MAX_CONF_BYTES);
    if (rrc != 0) return rrc;
    if (!existed) {
        if (has_snap) {
            (void)unlinkat(vdfd, t->snap_name, 0);
            (void)fsync(vdfd);
        }
        return 0;
    }

    char *patched = NULL;
    size_t patched_len = 0U;
    int prc = 0;

    switch (idx) {
    case 0: { /* fas_dvfs */
        const five_stage_kv_patch_t p[] = {
            { "mode",          "stock", 0 },
            { "enabled",       "0",     0 },
            { "enable",        NULL,    1 },
            { "prfcnt_enable", "1",     0 },
            { "target_fps",    "0",     0 }
        };
        prc = five_stage_patch_kv_text(raw, len, p, 5U, 1, &patched, &patched_len);
        break;
    }
    case 1: { /* dpu_veu */
        const five_stage_kv_patch_t p[] = {
            { "veu_offload_enable", "0", 0 }
        };
        prc = five_stage_patch_kv_text(raw, len, p, 1U, 0, &patched, &patched_len);
        break;
    }
    case 2: { /* npu_oss */
        const five_stage_kv_patch_t p[] = {
            { "oss_backend",    "0", 0 },
            { "fallback_stock", "1", 0 }
        };
        prc = five_stage_patch_kv_text(raw, len, p, 2U, 0, &patched, &patched_len);
        break;
    }
    case 3: { /* vpu_oss */
        const five_stage_kv_patch_t p[] = {
            { "DIJUN_VPU_ENC_ENGINE",     "stock", 0 },
            { "DIJUN_VPU_DEC_ENGINE",     "stock", 0 },
            { "DIJUN_VPU_STILL_ENGINE",   "stock", 0 },
            { "DIJUN_VPU_FALLBACK_STOCK", "1",     0 }
        };
        prc = five_stage_patch_kv_text(raw, len, p, 4U, 0, &patched, &patched_len);
        break;
    }
    case 4: { /* gpu_dual */
        const five_stage_kv_patch_t p[] = {
            { "default",       "mali", 0 },
            { "auto_fallback", "0",    0 },
            { "trace",         "0",    0 },
            { "angle_proc",    NULL,   1 },
            { "panvk_proc",    NULL,   1 },
            { "mali_proc",     NULL,   1 },
            { "fallback_proc", NULL,   1 },
            { "primary_proc",  NULL,   1 },
            { "proc",          NULL,   1 }
        };
        prc = five_stage_patch_kv_text(raw, len, p, 9U, 0, &patched, &patched_len);
        break;
    }
    case 5: { /* vpp */
        const five_stage_kv_patch_t p[] = {
            { "DIJUN_VPP_AIE_POLICY",  "off", 0 },
            { "DIJUN_VPP_DYN_HDR_POLICY", "off", 0 }
        };
        prc = five_stage_patch_kv_text(raw, len, p, 2U, 0, &patched, &patched_len);
        break;
    }
    default:
        prc = -EINVAL;
        break;
    }
    free(raw);
    if (prc != 0) return prc;

    int wrc = five_stage_write_atomic_mode_at(vdfd, t->conf_name, patched, patched_len, mode);
    free(patched);
    if (wrc != 0) return wrc;

    if (has_snap && (!is_shared_vpu || whole_file_ok || five_stage_is_switch_baseline_at(vdfd, sibling_idx))) {
        (void)unlinkat(vdfd, t->snap_name, 0);
        (void)fsync(vdfd);
    }
    if (forced_out) *forced_out = 1;
    return 0;
}

static int five_stage_rollback_one_at(int vdfd, int idx, int whole_file_ok,
                                      int *restored_out, int *unlinked_out, int *forced_out) {
    if (restored_out) *restored_out = 0;
    if (unlinked_out) *unlinked_out = 0;
    if (forced_out) *forced_out = 0;
    if (vdfd < 0 || idx < 0 || idx >= DIJUN_5STAGE_COUNT) return -EINVAL;

    const five_stage_target_t *t = &kFiveStageTargets[idx];
    const int is_shared_vpu = (idx == 3 || idx == 5) ? 1 : 0;
    const int sibling_idx = (idx == 3) ? 5 : 3;
    int has_snap = 0, existed = 0;
    mode_t orig_mode = 0644U;
    uint8_t *orig_body = NULL;
    size_t orig_len = 0U;

    int lrc = five_stage_load_snapshot_at(vdfd, idx, &has_snap, &existed,
                                          &orig_mode, &orig_body, &orig_len);
    if (lrc != 0) return lrc;

    if (!has_snap) {
        /* Preserve exact file if already at baseline (avoid touching shared vpu_engine.conf). */
        if (five_stage_is_switch_baseline_at(vdfd, idx)) return 0;
        return five_stage_force_baseline_one_at(vdfd, idx, whole_file_ok, unlinked_out, forced_out);
    }

    if (is_shared_vpu && !whole_file_ok) {
        uint8_t *cur_raw = NULL;
        size_t cur_len = 0U;
        mode_t cur_mode = 0644U;
        int cur_existed = 0;
        int rrc = five_stage_read_reg_at(vdfd, t->conf_name, &cur_raw, &cur_len, &cur_mode,
                                         &cur_existed, DIJUN_5STAGE_MAX_CONF_BYTES);
        if (rrc != 0) {
            free(orig_body);
            return rrc;
        }
        const char *cur_txt = (cur_existed && cur_raw && memchr(cur_raw, '\0', cur_len) == NULL)
                                  ? (const char *)cur_raw
                                  : "";
        if (cur_existed &&
            !five_stage_vpu_vpp_sibling_matches_snap(cur_txt, existed, orig_body, orig_len, sibling_idx)) {
            /* Sibling switch on shared vpu_engine.conf is still active: restore ONLY idx's keys
             * and keep the shared lossless snapshot file intact for the sibling's rollback. */
            const char *snap_txt = (existed && orig_body && memchr(orig_body, '\0', orig_len) == NULL)
                                       ? (const char *)orig_body
                                       : "";
            char *patched = NULL;
            size_t patched_len = 0U;
            int prc = 0;
            if (idx == 3) {
                char v0[32], v1[32], v2[32], v3[32];
                int h0 = five_stage_kv_get(snap_txt, "DIJUN_VPU_ENC_ENGINE", v0, sizeof(v0));
                int h1 = five_stage_kv_get(snap_txt, "DIJUN_VPU_DEC_ENGINE", v1, sizeof(v1));
                int h2 = five_stage_kv_get(snap_txt, "DIJUN_VPU_STILL_ENGINE", v2, sizeof(v2));
                int h3 = five_stage_kv_get(snap_txt, "DIJUN_VPU_FALLBACK_STOCK", v3, sizeof(v3));
                const five_stage_kv_patch_t p[4] = {
                    { "DIJUN_VPU_ENC_ENGINE",     h0 ? v0 : NULL, !h0 },
                    { "DIJUN_VPU_DEC_ENGINE",     h1 ? v1 : NULL, !h1 },
                    { "DIJUN_VPU_STILL_ENGINE",   h2 ? v2 : NULL, !h2 },
                    { "DIJUN_VPU_FALLBACK_STOCK", h3 ? v3 : NULL, !h3 }
                };
                prc = five_stage_patch_kv_text(cur_raw, cur_len, p, 4U, 0, &patched, &patched_len);
            } else {
                char va[32], vd[32];
                int ha = five_stage_kv_get(snap_txt, "DIJUN_VPP_AIE_POLICY", va, sizeof(va));
                int hd = five_stage_kv_get(snap_txt, "DIJUN_VPP_DYN_HDR_POLICY", vd, sizeof(vd));
                const five_stage_kv_patch_t p[2] = {
                    { "DIJUN_VPP_AIE_POLICY",  ha ? va : NULL, !ha },
                    { "DIJUN_VPP_DYN_HDR_POLICY", hd ? vd : NULL, !hd }
                };
                prc = five_stage_patch_kv_text(cur_raw, cur_len, p, 2U, 0, &patched, &patched_len);
            }
            free(cur_raw);
            free(orig_body);
            if (prc != 0) return prc;
            int wrc = five_stage_write_atomic_mode_at(vdfd, t->conf_name, patched, patched_len, cur_mode);
            free(patched);
            if (wrc != 0) return wrc;
            if (restored_out) *restored_out = 1;
            return 0;
        }
        free(cur_raw);
    }

    if (!existed) {
        free(orig_body);
        struct stat st;
        if (fstatat(vdfd, t->conf_name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISREG(st.st_mode)) return -ELOOP;
            if (unlinkat(vdfd, t->conf_name, 0) != 0 && errno != ENOENT) return -errno;
            (void)fsync(vdfd);
            if (unlinked_out) *unlinked_out = 1;
        } else if (errno != ENOENT) {
            return -errno;
        }
    } else {
        int wrc = five_stage_write_atomic_mode_at(vdfd, t->conf_name,
                                                  orig_body ? (const void *)orig_body : (const void *)"",
                                                  orig_len, orig_mode);
        free(orig_body);
        if (wrc != 0) return wrc;
        if (restored_out) *restored_out = 1;
    }

    if (unlinkat(vdfd, t->snap_name, 0) != 0 && errno != ENOENT) return -errno;
    (void)fsync(vdfd);
    return 0;
}

int dijun_ctrl_get_5stage_state(const dijun_ctrl_cfg_t *cfg,
                                char *resp_json, size_t resp_cap,
                                char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (!cfg || !resp_json || resp_cap < 512U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "GET_5STAGE_STATE 参数无效");
        return -EINVAL;
    }
    int vdfd = five_stage_open_vendor_dir(cfg);
    if (vdfd < 0) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap,
                     (vdfd == -ELOOP) ? "配置根目录为非法符号链接 (ELOOP)"
                                      : "无法打开受控配置目录");
        }
        return vdfd;
    }

    uint32_t g3_baseline_mask = DIJUN_5STAGE_BIT_CB1_NSCALE | DIJUN_5STAGE_BIT_XPLAYER;
    uint32_t g3_snapshot_mask = 0U;
    int gpu_fb_flag = five_stage_gpu_fallback_flag_present(vdfd);

    char sw_json[DIJUN_5STAGE_COUNT][512];
    for (int i = 0; i < DIJUN_5STAGE_COUNT; ++i) {
        const five_stage_target_t *t = &kFiveStageTargets[i];
        uint8_t *raw = NULL;
        size_t len = 0U;
        mode_t fmode = 0644U;
        int existed = 0;
        int rrc = five_stage_read_reg_at(vdfd, t->conf_name, &raw, &len, &fmode, &existed,
                                         DIJUN_5STAGE_MAX_CONF_BYTES);
        if (rrc != 0) {
            close(vdfd);
            if (err_out && err_cap) {
                snprintf(err_out, err_cap,
                         (rrc == -ELOOP) ? "受控配置文件为非法符号链接 (ELOOP)"
                                         : (rrc == -EOVERFLOW ? "受控配置文件超过 64 KiB 上限"
                                                              : "读取受控配置文件失败"));
            }
            return rrc;
        }
        int has_snap = 0;
        int s_rc = five_stage_load_snapshot_at(vdfd, i, &has_snap, NULL, NULL, NULL, NULL);
        if (s_rc == -ELOOP) {
            free(raw);
            close(vdfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "受控快照文件为非法符号链接 (ELOOP)");
            return -ELOOP;
        }
        if (s_rc == 0 && has_snap) g3_snapshot_mask |= t->bit;

        int is_base = five_stage_is_switch_baseline_at(vdfd, i);
        int gpu_mirror_synced = 1;
        if (i == 4) {
            gpu_mirror_synced = five_stage_gpu_mirror_matches_primary(cfg, vdfd);
            if (is_base && (!five_stage_gpu_mirror_is_baseline(cfg) || !gpu_mirror_synced)) {
                is_base = 0;
            }
        }
        if (is_base) g3_baseline_mask |= t->bit;

        char mode_str[16];
        if (existed) snprintf(mode_str, sizeof(mode_str), "0%03o", (unsigned)(fmode & 0777U));
        else snprintf(mode_str, sizeof(mode_str), "none");

        const char *txt = (existed && raw && memchr(raw, '\0', len) == NULL) ? (const char *)raw : "";
        if (i == 0) {
            char m[32] = "stock", en[16] = "0", prf[16] = "1", fps[16] = "0";
            char em[48], een[24], eprf[24], efps[24];
            if (existed) {
                (void)five_stage_kv_get(txt, "mode", m, sizeof(m));
                (void)five_stage_kv_get(txt, "enabled", en, sizeof(en));
                (void)five_stage_kv_get(txt, "prfcnt_enable", prf, sizeof(prf));
                (void)five_stage_kv_get(txt, "target_fps", fps, sizeof(fps));
            }
            json_esc_ctrl(m, em, sizeof(em));
            json_esc_ctrl(en, een, sizeof(een));
            json_esc_ctrl(prf, eprf, sizeof(eprf));
            json_esc_ctrl(fps, efps, sizeof(efps));
            snprintf(sw_json[i], sizeof(sw_json[i]),
                     "{\"exists\":%s,\"hasSnapshot\":%s,\"baseline\":%s,\"fileMode\":\"%s\","
                     "\"mode\":\"%s\",\"enabled\":\"%s\",\"prfcntEnable\":\"%s\",\"targetFps\":\"%s\"}",
                     existed ? "true" : "false", has_snap ? "true" : "false",
                     is_base ? "true" : "false", mode_str, em, een, eprf, efps);
        } else if (i == 1) {
            char veu[16] = "0", eveu[24];
            if (existed) (void)five_stage_kv_get(txt, "veu_offload_enable", veu, sizeof(veu));
            json_esc_ctrl(veu, eveu, sizeof(eveu));
            snprintf(sw_json[i], sizeof(sw_json[i]),
                     "{\"exists\":%s,\"hasSnapshot\":%s,\"baseline\":%s,\"fileMode\":\"%s\","
                     "\"veuOffloadEnable\":\"%s\"}",
                     existed ? "true" : "false", has_snap ? "true" : "false",
                     is_base ? "true" : "false", mode_str, eveu);
        } else if (i == 2) {
            char ob[16] = "0", fb[16] = "1", eob[24], efb[24];
            if (existed) {
                (void)five_stage_kv_get(txt, "oss_backend", ob, sizeof(ob));
                (void)five_stage_kv_get(txt, "fallback_stock", fb, sizeof(fb));
            }
            json_esc_ctrl(ob, eob, sizeof(eob));
            json_esc_ctrl(fb, efb, sizeof(efb));
            snprintf(sw_json[i], sizeof(sw_json[i]),
                     "{\"exists\":%s,\"hasSnapshot\":%s,\"baseline\":%s,\"fileMode\":\"%s\","
                     "\"ossBackend\":\"%s\",\"fallbackStock\":\"%s\"}",
                     existed ? "true" : "false", has_snap ? "true" : "false",
                     is_base ? "true" : "false", mode_str, eob, efb);
        } else if (i == 3) {
            char enc[24] = "stock", dec[24] = "stock", still[24] = "stock", fb[16] = "1";
            char eenc[32], edec[32], estill[32], efb[24];
            if (existed) {
                (void)five_stage_kv_get(txt, "DIJUN_VPU_ENC_ENGINE", enc, sizeof(enc));
                (void)five_stage_kv_get(txt, "DIJUN_VPU_DEC_ENGINE", dec, sizeof(dec));
                (void)five_stage_kv_get(txt, "DIJUN_VPU_STILL_ENGINE", still, sizeof(still));
                (void)five_stage_kv_get(txt, "DIJUN_VPU_FALLBACK_STOCK", fb, sizeof(fb));
            }
            json_esc_ctrl(enc, eenc, sizeof(eenc));
            json_esc_ctrl(dec, edec, sizeof(edec));
            json_esc_ctrl(still, estill, sizeof(estill));
            json_esc_ctrl(fb, efb, sizeof(efb));
            snprintf(sw_json[i], sizeof(sw_json[i]),
                     "{\"exists\":%s,\"hasSnapshot\":%s,\"baseline\":%s,\"fileMode\":\"%s\","
                     "\"enc\":\"%s\",\"dec\":\"%s\",\"still\":\"%s\",\"fallbackStock\":\"%s\"}",
                     existed ? "true" : "false", has_snap ? "true" : "false",
                     is_base ? "true" : "false", mode_str, eenc, edec, estill, efb);
        } else if (i == 4) {
            char def[24] = "mali", af[16] = "0", tr[16] = "0", rule[144] = "";
            char tmp[112] = "";
            char edef[32], eaf[24], etr[24], erule[192];
            if (existed) {
                (void)five_stage_kv_get(txt, "default", def, sizeof(def));
                (void)five_stage_kv_get(txt, "auto_fallback", af, sizeof(af));
                (void)five_stage_kv_get(txt, "trace", tr, sizeof(tr));
                if (five_stage_kv_get(txt, "panvk_proc", tmp, sizeof(tmp))) {
                    snprintf(rule, sizeof(rule), "panvk_proc=%s", tmp);
                } else if (five_stage_kv_get(txt, "angle_proc", tmp, sizeof(tmp))) {
                    snprintf(rule, sizeof(rule), "angle_proc=%s", tmp);
                } else if (five_stage_kv_get(txt, "mali_proc", tmp, sizeof(tmp))) {
                    snprintf(rule, sizeof(rule), "mali_proc=%s", tmp);
                } else if (five_stage_kv_get(txt, "fallback_proc", tmp, sizeof(tmp))) {
                    snprintf(rule, sizeof(rule), "fallback_proc=%s", tmp);
                } else if (five_stage_kv_get(txt, "primary_proc", tmp, sizeof(tmp))) {
                    snprintf(rule, sizeof(rule), "primary_proc=%s", tmp);
                } else if (five_stage_kv_get(txt, "proc", tmp, sizeof(tmp))) {
                    snprintf(rule, sizeof(rule), "proc=%s", tmp);
                }
            }
            json_esc_ctrl(def, edef, sizeof(edef));
            json_esc_ctrl(af, eaf, sizeof(eaf));
            json_esc_ctrl(tr, etr, sizeof(etr));
            json_esc_ctrl(rule, erule, sizeof(erule));
            snprintf(sw_json[i], sizeof(sw_json[i]),
                     "{\"exists\":%s,\"hasSnapshot\":%s,\"baseline\":%s,\"fileMode\":\"%s\","
                     "\"mirrorSynced\":%s,"
                     "\"default\":\"%s\",\"autoFallback\":\"%s\",\"trace\":\"%s\",\"procRule\":\"%s\"}",
                     existed ? "true" : "false", has_snap ? "true" : "false",
                     is_base ? "true" : "false", mode_str,
                     gpu_mirror_synced ? "true" : "false",
                     edef, eaf, etr, erule);
        } else {
            char aie[24] = "off", dyn_hdr[24] = "off";
            char eaie[32], edyn_hdr[32];
            if (existed) {
                (void)five_stage_kv_get(txt, "DIJUN_VPP_AIE_POLICY", aie, sizeof(aie));
                (void)five_stage_kv_get(txt, "DIJUN_VPP_DYN_HDR_POLICY", dyn_hdr, sizeof(dyn_hdr));
            }
            json_esc_ctrl(aie, eaie, sizeof(eaie));
            json_esc_ctrl(dyn_hdr, edyn_hdr, sizeof(edyn_hdr));
            snprintf(sw_json[i], sizeof(sw_json[i]),
                     "{\"exists\":%s,\"hasSnapshot\":%s,\"baseline\":%s,\"fileMode\":\"%s\","
                     "\"aie\":\"%s\",\"dyn_hdr\":\"%s\"}",
                     existed ? "true" : "false", has_snap ? "true" : "false",
                     is_base ? "true" : "false", mode_str, eaie, edyn_hdr);
        }
        free(raw);
    }
    close(vdfd);

    uint32_t baseline_mask = g3_baseline_mask & DIJUN_5STAGE_BIT_ALL;
    uint32_t snapshot_mask = g3_snapshot_mask & DIJUN_5STAGE_BIT_ALL;
    int n = snprintf(
        resp_json, resp_cap,
        "{\"ok\":true,\"allBaseline\":%s,\"baselineMask\":%u,\"snapshotMask\":%u,"
        "\"g3BaselineMask\":%u,\"g3SnapshotMask\":%u,"
        "\"gpuFallbackFlagPresent\":%s,\"switches\":{"
        "\"fas_dvfs\":%s,\"dpu_veu\":%s,\"npu_oss\":%s,\"vpu_oss\":%s,\"gpu_dual\":%s,"
        "\"vpp\":%s,"
        "\"cb1_nscale\":{\"managed\":\"process_env\",\"confFile\":false,\"baseline\":true,\"defaultOff\":true,"
        "\"envEnable\":\"DIJUN_CB1_NSCALE_ENABLE\",\"envShaderDir\":\"DIJUN_CB1_NSCALE_SHADER_DIR\","
        "\"defaultShaderDir\":\"/vendor/etc/dijun/cb1-nscale\"},"
        "\"xplayer\":{\"managed\":\"runtime_api\",\"confFile\":false,\"baseline\":true,\"defaultOff\":true,"
        "\"apiFlag\":\"enable_slice_identifier\",\"disabledErrno\":-95}}}",
        (g3_baseline_mask == DIJUN_G3_8SWITCH_BIT_ALL) ? "true" : "false",
        baseline_mask, snapshot_mask,
        g3_baseline_mask, g3_snapshot_mask,
        gpu_fb_flag ? "true" : "false",
        sw_json[0], sw_json[1], sw_json[2], sw_json[3], sw_json[4], sw_json[5]);
    if (n <= 0 || (size_t)n >= resp_cap) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "五阶段状态 JSON 超出缓冲区上限");
        return -ENOSPC;
    }
    return 0;
}

int dijun_ctrl_set_5stage_switch(const dijun_ctrl_cfg_t *cfg,
                                 const char *req_payload,
                                 char *resp_json, size_t resp_cap,
                                 char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (!cfg || !resp_json || resp_cap < 256U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "SET_5STAGE_SWITCH 参数无效");
        return -EINVAL;
    }

    five_stage_req_item_t items[DIJUN_5STAGE_REQ_MAX_ITEMS];
    size_t item_cnt = 0U;
    int prc = five_stage_parse_kv_req(req_payload, items, DIJUN_5STAGE_REQ_MAX_ITEMS,
                                      &item_cnt, 0, err_out, err_cap);
    if (prc != 0) return prc;

    const char *sw = five_stage_req_find(items, item_cnt, "switch");
    if (!sw) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "缺少必填字段 switch");
        return -EINVAL;
    }
    if (five_stage_is_nonfile_g3_switch(sw)) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap,
                     "%s 无配置文件，按真契约由调用进程环境变量/运行时 API 控制 (Fail-Closed)",
                     sw);
        }
        return -ENOTSUP;
    }
    int idx = five_stage_find_idx(sw);
    if (idx < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "目标开关不在五阶段/G3 白名单内 (Fail-Closed)");
        return -EACCES;
    }

    /* Phase 1: Pure validation of switch-specific key/value whitelist BEFORE touching disk */
    five_stage_kv_patch_t patches[12];
    size_t patch_cnt = 0U;
    int drop_bare = 0;
    int seed_from_default = 0;

    const char *fas_mode_s = "stock";
    const char *fas_en_s = "0";
    const char *fas_prf_s = "1";
    const char *fas_fps_s = "0";
    const char *gpu_def_s = "mali";
    const char *gpu_tr_s = "0";
    const char *gpu_proc_key = "";
    const char *gpu_proc_val = "";
    int gpu_force_baseline = 0;

    if (idx == 0) { /* fas_dvfs */
        static const char *const kAllowed[] = { "switch", "mode", "enabled", "prfcnt_enable", "target_fps" };
        for (size_t i = 0U; i < item_cnt; ++i) {
            if (!key_in_allowlist(items[i].key, strlen(items[i].key), kAllowed, 5U)) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "fas_dvfs 包含非白名单键");
                return -EACCES;
            }
        }
        const char *m = five_stage_req_find(items, item_cnt, "mode");
        const char *e = five_stage_req_find(items, item_cnt, "enabled");
        const char *pf = five_stage_req_find(items, item_cnt, "prfcnt_enable");
        const char *fps = five_stage_req_find(items, item_cnt, "target_fps");
        if (!m && !e) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "fas_dvfs 须至少指定 mode 或 enabled");
            return -EINVAL;
        }
        if (m && strcmp(m, "stock") != 0 && strcmp(m, "fas_dvfs") != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "fas_dvfs mode 仅允许 stock|fas_dvfs");
            return -EINVAL;
        }
        if (e && !five_stage_valid_bin01(e)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "fas_dvfs enabled 仅允许 0|1");
            return -EINVAL;
        }
        if (pf && !five_stage_valid_bin01(pf)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "fas_dvfs prfcnt_enable 仅允许 0|1");
            return -EINVAL;
        }
        int eff_en = m ? (strcmp(m, "fas_dvfs") == 0 ? 1 : 0) : (strcmp(e, "1") == 0 ? 1 : 0);
        if (m && e) {
            int e_en = (strcmp(e, "1") == 0) ? 1 : 0;
            if (eff_en != e_en) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "fas_dvfs mode 与 enabled 键值冲突");
                return -EINVAL;
            }
        }
        if (fps) {
            int valid_active_fps = (strcmp(fps, "60") == 0 || strcmp(fps, "90") == 0 ||
                                    strcmp(fps, "120") == 0);
            if (!valid_active_fps && !(eff_en == 0 && strcmp(fps, "0") == 0)) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "fas_dvfs target_fps 仅允许 60|90|120 (关闭态可为 0)");
                return -EINVAL;
            }
            fas_fps_s = fps;
        } else {
            fas_fps_s = eff_en ? "60" : "0";
        }
        fas_mode_s = eff_en ? "fas_dvfs" : "stock";
        fas_en_s = eff_en ? "1" : "0";
        fas_prf_s = pf ? pf : "1";

        patches[patch_cnt++] = (five_stage_kv_patch_t){ "mode",          fas_mode_s, 0 };
        patches[patch_cnt++] = (five_stage_kv_patch_t){ "enabled",       fas_en_s,   0 };
        patches[patch_cnt++] = (five_stage_kv_patch_t){ "enable",        NULL,       1 };
        patches[patch_cnt++] = (five_stage_kv_patch_t){ "prfcnt_enable", fas_prf_s,  0 };
        patches[patch_cnt++] = (five_stage_kv_patch_t){ "target_fps",    fas_fps_s,  0 };
        drop_bare = 1;
    } else if (idx == 1) { /* dpu_veu */
        static const char *const kAllowed[] = { "switch", "veu_offload_enable" };
        for (size_t i = 0U; i < item_cnt; ++i) {
            if (!key_in_allowlist(items[i].key, strlen(items[i].key), kAllowed, 2U)) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "dpu_veu 仅允许修改 veu_offload_enable");
                return -EACCES;
            }
        }
        const char *v = five_stage_req_find(items, item_cnt, "veu_offload_enable");
        if (!five_stage_valid_bin01(v)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "dpu_veu veu_offload_enable 必须为 0|1");
            return -EINVAL;
        }
        patches[patch_cnt++] = (five_stage_kv_patch_t){ "veu_offload_enable", v, 0 };
    } else if (idx == 2) { /* npu_oss */
        static const char *const kAllowed[] = { "switch", "oss_backend", "fallback_stock" };
        for (size_t i = 0U; i < item_cnt; ++i) {
            if (!key_in_allowlist(items[i].key, strlen(items[i].key), kAllowed, 3U)) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "npu_oss 仅允许 oss_backend 与 fallback_stock");
                return -EACCES;
            }
        }
        const char *ob = five_stage_req_find(items, item_cnt, "oss_backend");
        const char *fb = five_stage_req_find(items, item_cnt, "fallback_stock");
        if (!ob && !fb) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "npu_oss 须至少指定 oss_backend 或 fallback_stock");
            return -EINVAL;
        }
        if (ob && !five_stage_valid_bin01(ob)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "npu_oss oss_backend 必须为 0|1");
            return -EINVAL;
        }
        if (fb && !five_stage_valid_bin01(fb)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "npu_oss fallback_stock 必须为 0|1");
            return -EINVAL;
        }
        if (ob) patches[patch_cnt++] = (five_stage_kv_patch_t){ "oss_backend", ob, 0 };
        if (fb) patches[patch_cnt++] = (five_stage_kv_patch_t){ "fallback_stock", fb, 0 };
    } else if (idx == 3) { /* vpu_oss */
        static const char *const kAllowed[] = {
            "switch",
            "DIJUN_VPU_ENC_ENGINE",
            "DIJUN_VPU_DEC_ENGINE",
            "DIJUN_VPU_STILL_ENGINE",
            "DIJUN_VPU_FALLBACK_STOCK"
        };
        for (size_t i = 0U; i < item_cnt; ++i) {
            if (!key_in_allowlist(items[i].key, strlen(items[i].key), kAllowed, 5U)) {
                if (err_out && err_cap) {
                    snprintf(err_out, err_cap,
                             "vpu_oss 禁止修改非开关键 (仅允许 ENC/DEC/STILL 引擎开关)");
                }
                return -EACCES;
            }
        }
        const char *enc = five_stage_req_find(items, item_cnt, "DIJUN_VPU_ENC_ENGINE");
        const char *dec = five_stage_req_find(items, item_cnt, "DIJUN_VPU_DEC_ENGINE");
        const char *stl = five_stage_req_find(items, item_cnt, "DIJUN_VPU_STILL_ENGINE");
        const char *fb  = five_stage_req_find(items, item_cnt, "DIJUN_VPU_FALLBACK_STOCK");
        if (!enc && !dec && !stl) {
            if (err_out && err_cap) {
                snprintf(err_out, err_cap, "vpu_oss 须至少指定一个引擎开关 (ENC/DEC/STILL)");
            }
            return -EINVAL;
        }
        if (enc && strcmp(enc, "stock") != 0 && strcmp(enc, "oss") != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "DIJUN_VPU_ENC_ENGINE 仅允许 stock|oss");
            return -EINVAL;
        }
        if (dec && strcmp(dec, "stock") != 0 && strcmp(dec, "oss") != 0 &&
            strcmp(dec, "oss-h264") != 0 && strcmp(dec, "oss-hevc") != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "DIJUN_VPU_DEC_ENGINE 仅允许 stock|oss|oss-h264|oss-hevc");
            return -EINVAL;
        }
        if (stl && strcmp(stl, "stock") != 0 && strcmp(stl, "oss") != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "DIJUN_VPU_STILL_ENGINE 仅允许 stock|oss");
            return -EINVAL;
        }
        if (fb && !five_stage_valid_bin01(fb)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "DIJUN_VPU_FALLBACK_STOCK 仅允许 0|1");
            return -EINVAL;
        }
        if (enc) patches[patch_cnt++] = (five_stage_kv_patch_t){ "DIJUN_VPU_ENC_ENGINE", enc, 0 };
        if (dec) patches[patch_cnt++] = (five_stage_kv_patch_t){ "DIJUN_VPU_DEC_ENGINE", dec, 0 };
        if (stl) patches[patch_cnt++] = (five_stage_kv_patch_t){ "DIJUN_VPU_STILL_ENGINE", stl, 0 };
        if (fb)  patches[patch_cnt++] = (five_stage_kv_patch_t){ "DIJUN_VPU_FALLBACK_STOCK", fb, 0 };
        seed_from_default = 1;
    } else if (idx == 4) { /* gpu_dual */
        static const char *const kAllowed[] = { "switch", "profile", "mode", "proc", "trace", "auto_fallback" };
        for (size_t i = 0U; i < item_cnt; ++i) {
            if (!key_in_allowlist(items[i].key, strlen(items[i].key), kAllowed, 6U)) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "gpu_dual 包含非白名单键");
                return -EACCES;
            }
        }
        const char *af   = five_stage_req_find(items, item_cnt, "auto_fallback");
        const char *prof = five_stage_req_find(items, item_cnt, "profile");
        const char *mode = five_stage_req_find(items, item_cnt, "mode");
        const char *proc = five_stage_req_find(items, item_cnt, "proc");
        const char *tr   = five_stage_req_find(items, item_cnt, "trace");

        if (af && strcmp(af, "0") != 0) {
            if (err_out && err_cap) {
                snprintf(err_out, err_cap, "gpu_dual 强制 auto_fallback=0，禁止开启静默回落");
            }
            return -EACCES;
        }
        if (tr && !five_stage_valid_bin01(tr)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "gpu_dual trace 仅允许 0|1");
            return -EINVAL;
        }
        if (prof) {
            if (mode) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "gpu_dual profile 与 mode 不可同时指定");
                return -EINVAL;
            }
            if (strcmp(prof, "force_baseline") == 0 || strcmp(prof, "baseline") == 0) {
                if (proc) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "force_baseline 不可附加 proc 参数");
                    return -EINVAL;
                }
                gpu_force_baseline = 1;
                gpu_def_s = "mali";
                gpu_tr_s = "0";
            } else if (strcmp(prof, "panvk_proc_bench") == 0) {
                const char *use_proc = proc ? proc : "vulkan_test_app";
                if (!five_stage_valid_proc_pattern(use_proc)) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "gpu_dual proc 进程匹配规则非法");
                    return -EINVAL;
                }
                gpu_def_s = "mali";
                gpu_tr_s = tr ? tr : "1";
                gpu_proc_key = "panvk_proc";
                gpu_proc_val = use_proc;
            } else if (strcmp(prof, "angle_proc_bench") == 0) {
                const char *use_proc = proc ? proc : "com.ohos.browser*";
                if (!five_stage_valid_proc_pattern(use_proc)) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "gpu_dual proc 进程匹配规则非法");
                    return -EINVAL;
                }
                gpu_def_s = "mali";
                gpu_tr_s = tr ? tr : "1";
                gpu_proc_key = "angle_proc";
                gpu_proc_val = use_proc;
            } else if (strcmp(prof, "panvk_trial") == 0) {
                if (proc) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "panvk_trial 不可附加 proc 参数");
                    return -EINVAL;
                }
                gpu_def_s = "panvk";
                gpu_tr_s = tr ? tr : "1";
            } else if (strcmp(prof, "angle_trial") == 0) {
                if (proc) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "angle_trial 不可附加 proc 参数");
                    return -EINVAL;
                }
                gpu_def_s = "angle";
                gpu_tr_s = tr ? tr : "1";
            } else {
                if (err_out && err_cap) snprintf(err_out, err_cap, "gpu_dual 测试档不在白名单内 (Fail-Closed)");
                return -EACCES;
            }
        } else if (mode) {
            if (strcmp(mode, "auto") == 0) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "gpu_dual 禁止 mode=auto 静默回落");
                return -EACCES;
            }
            if (strcmp(mode, "mali") != 0 && strcmp(mode, "panvk") != 0 && strcmp(mode, "angle") != 0) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "gpu_dual mode 仅允许 mali|panvk|angle");
                return -EINVAL;
            }
            if (strcmp(mode, "mali") == 0) {
                gpu_def_s = "mali";
                if (proc) {
                    if (!five_stage_valid_proc_pattern(proc)) {
                        if (err_out && err_cap) snprintf(err_out, err_cap, "gpu_dual proc 进程匹配规则非法");
                        return -EINVAL;
                    }
                    gpu_tr_s = tr ? tr : "1";
                    gpu_proc_key = "mali_proc";
                    gpu_proc_val = proc;
                } else {
                    gpu_tr_s = tr ? tr : "0";
                }
            } else {
                if (!proc) {
                    if (err_out && err_cap) {
                        snprintf(err_out, err_cap,
                                 "gpu_dual 切 panvk/angle 须指定按进程 proc 或显式白名单测试档 profile");
                    }
                    return -EACCES;
                }
                if (!five_stage_valid_proc_pattern(proc)) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "gpu_dual proc 进程匹配规则非法");
                    return -EINVAL;
                }
                gpu_def_s = "mali";
                gpu_tr_s = tr ? tr : "1";
                gpu_proc_key = (strcmp(mode, "panvk") == 0) ? "panvk_proc" : "angle_proc";
                gpu_proc_val = proc;
            }
        } else {
            if (err_out && err_cap) snprintf(err_out, err_cap, "gpu_dual 须指定 profile 或 mode");
            return -EINVAL;
        }

        patches[patch_cnt++] = (five_stage_kv_patch_t){ "default",       gpu_def_s, 0 };
        patches[patch_cnt++] = (five_stage_kv_patch_t){ "auto_fallback", "0",       0 };
        patches[patch_cnt++] = (five_stage_kv_patch_t){ "trace",         gpu_tr_s,  0 };
        patches[patch_cnt++] = (five_stage_kv_patch_t){ "angle_proc",    (strcmp(gpu_proc_key, "angle_proc") == 0) ? gpu_proc_val : NULL, (strcmp(gpu_proc_key, "angle_proc") != 0) };
        patches[patch_cnt++] = (five_stage_kv_patch_t){ "panvk_proc",    (strcmp(gpu_proc_key, "panvk_proc") == 0) ? gpu_proc_val : NULL, (strcmp(gpu_proc_key, "panvk_proc") != 0) };
        patches[patch_cnt++] = (five_stage_kv_patch_t){ "mali_proc",     (strcmp(gpu_proc_key, "mali_proc") == 0)  ? gpu_proc_val : NULL, (strcmp(gpu_proc_key, "mali_proc") != 0)  };
        patches[patch_cnt++] = (five_stage_kv_patch_t){ "fallback_proc", NULL,      1 };
        patches[patch_cnt++] = (five_stage_kv_patch_t){ "primary_proc",  NULL,      1 };
        patches[patch_cnt++] = (five_stage_kv_patch_t){ "proc",          NULL,      1 };
        seed_from_default = 1;
    } else { /* vpp (vpp_aie_dyn_hdr in vpu_engine.conf) */
        static const char *const kAllowed[] = {
            "switch",
            "DIJUN_VPP_AIE_POLICY",
            "DIJUN_VPP_DYN_HDR_POLICY"
        };
        for (size_t i = 0U; i < item_cnt; ++i) {
            if (!key_in_allowlist(items[i].key, strlen(items[i].key), kAllowed, 3U)) {
                if (err_out && err_cap) {
                    snprintf(err_out, err_cap,
                             "vpp 禁止修改非白名单键 (仅允许 DIJUN_VPP_AIE_POLICY / DIJUN_VPP_DYN_HDR_POLICY)");
                }
                return -EACCES;
            }
        }
        const char *aie  = five_stage_req_find(items, item_cnt, "DIJUN_VPP_AIE_POLICY");
        const char *dyn_hdr = five_stage_req_find(items, item_cnt, "DIJUN_VPP_DYN_HDR_POLICY");
        if (!aie && !dyn_hdr) {
            if (err_out && err_cap) {
                snprintf(err_out, err_cap, "vpp 须至少指定 DIJUN_VPP_AIE_POLICY 或 DIJUN_VPP_DYN_HDR_POLICY");
            }
            return -EINVAL;
        }
        if (aie && strcmp(aie, "off") != 0 && strcmp(aie, "opencl") != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "DIJUN_VPP_AIE_POLICY 仅允许 off|opencl");
            return -EINVAL;
        }
        if (dyn_hdr && strcmp(dyn_hdr, "off") != 0 && strcmp(dyn_hdr, "cb1_24") != 0 &&
            strcmp(dyn_hdr, "dpu_lut") != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "DIJUN_VPP_DYN_HDR_POLICY 仅允许 off|cb1_24|dpu_lut");
            return -EINVAL;
        }
        if (aie)  patches[patch_cnt++] = (five_stage_kv_patch_t){ "DIJUN_VPP_AIE_POLICY", aie, 0 };
        if (dyn_hdr) patches[patch_cnt++] = (five_stage_kv_patch_t){ "DIJUN_VPP_DYN_HDR_POLICY", dyn_hdr, 0 };
        seed_from_default = 1;
    }

    /* Phase 2: Open vendor_dir (O_NOFOLLOW), capture first lossless snapshot, patch & write atomically */
    int vdfd = five_stage_open_vendor_dir(cfg);
    if (vdfd < 0) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap,
                     (vdfd == -ELOOP) ? "配置根目录为非法符号链接 (ELOOP)"
                                      : "打开受控配置目录失败");
        }
        return vdfd;
    }

    const five_stage_target_t *t = &kFiveStageTargets[idx];
    if (idx == 4) {
        int mrc = five_stage_gpu_mirror_precheck(cfg);
        if (mrc != 0) {
            close(vdfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "gpu_engine.conf 镜像路径预检失败 (rc=%d)", mrc);
            return mrc;
        }
    }
    if (gpu_force_baseline) {
        int unlinked = 0, forced = 0;
        int frc = five_stage_force_baseline_one_at(vdfd, idx, 1, &unlinked, &forced);
        if (frc == 0) frc = five_stage_gpu_mirror_sync_from_vdfd(cfg, vdfd);
        int is_base = (frc == 0 && five_stage_is_switch_baseline_at(vdfd, idx) &&
                       five_stage_gpu_mirror_is_baseline(cfg)) ? 1 : 0;
        close(vdfd);
        if (frc != 0) {
            if (err_out && err_cap) {
                snprintf(err_out, err_cap,
                         (frc == -ELOOP) ? "拒绝操作符号链接目标 (ELOOP)"
                                         : "gpu_dual force_baseline 复位失败");
            }
            return frc;
        }
        snprintf(resp_json, resp_cap,
                 "{\"ok\":true,\"switch\":\"gpu_dual\",\"file\":\"gpu_engine.conf\","
                 "\"forceBaseline\":true,\"unlinked\":%s,\"baseline\":%s}",
                 unlinked ? "true" : "false", is_base ? "true" : "false");
        return 0;
    }

    int snap_created = 0;
    int src = five_stage_ensure_snapshot_at(vdfd, idx, &snap_created);
    if (src != 0) {
        close(vdfd);
        if (err_out && err_cap) {
            snprintf(err_out, err_cap,
                     (src == -ELOOP) ? "目标或快照文件为非法符号链接 (ELOOP)"
                                     : (src == -EOVERFLOW ? "目标配置文件超过 64 KiB 上限，拒绝截断"
                                                          : "保存无损快照失败"));
        }
        return src;
    }

    uint8_t *old_raw = NULL;
    size_t old_len = 0U;
    mode_t target_mode = 0644U;
    int existed = 0;
    int rrc = five_stage_read_reg_at(vdfd, t->conf_name, &old_raw, &old_len, &target_mode,
                                     &existed, DIJUN_5STAGE_MAX_CONF_BYTES);
    if (rrc != 0) {
        if (snap_created) (void)unlinkat(vdfd, t->snap_name, 0);
        close(vdfd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "读取目标配置失败");
        return rrc;
    }

    /* When creating vpu_engine.conf / gpu_engine.conf from scratch, preserve default comments
     * and non-switch keys (OSS_LIB_PATH/QP/RC) from read-only default_conf_dir if present. */
    if (!existed && seed_from_default && cfg->default_conf_dir[0] == '/' &&
        strstr(cfg->default_conf_dir, "..") == NULL) {
        int ddfd = open(cfg->default_conf_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (ddfd >= 0) {
            uint8_t *def_raw = NULL;
            size_t def_len = 0U;
            int def_ex = 0;
            if (five_stage_read_reg_at(ddfd, t->conf_name, &def_raw, &def_len, NULL,
                                       &def_ex, DIJUN_5STAGE_MAX_CONF_BYTES) == 0 &&
                def_ex && def_raw && memchr(def_raw, '\0', def_len) == NULL) {
                old_raw = def_raw;
                old_len = def_len;
            } else {
                free(def_raw);
            }
            close(ddfd);
        }
    }

    /* Ensure npu_oss preserves default safe fallback_stock=1 when creating from scratch */
    if (idx == 2 && !existed && patch_cnt == 1U) {
        if (strcmp(patches[0].key, "oss_backend") == 0) {
            patches[patch_cnt++] = (five_stage_kv_patch_t){ "fallback_stock", "1", 0 };
        } else {
            patches[patch_cnt++] = (five_stage_kv_patch_t){ "oss_backend", "0", 0 };
        }
    }

    char *new_buf = NULL;
    size_t new_len = 0U;
    int mrc = five_stage_patch_kv_text(old_raw, old_len, patches, patch_cnt, drop_bare,
                                       &new_buf, &new_len);
    if (mrc != 0) {
        free(old_raw);
        if (snap_created) (void)unlinkat(vdfd, t->snap_name, 0);
        close(vdfd);
        if (err_out && err_cap) {
            snprintf(err_out, err_cap,
                     (mrc == -EOVERFLOW) ? "更新后的配置超过 64 KiB 上限"
                                         : "生成增量配置失败");
        }
        return mrc;
    }

    int wrc = five_stage_write_atomic_mode_at(vdfd, t->conf_name, new_buf, new_len,
                                              existed ? target_mode : 0644U);
    if (wrc != 0) {
        free(old_raw);
        free(new_buf);
        if (snap_created) (void)unlinkat(vdfd, t->snap_name, 0);
        close(vdfd);
        if (err_out && err_cap) {
            snprintf(err_out, err_cap,
                     (wrc == -ELOOP) ? "目标文件为符号链接，已拒绝覆盖 (ELOOP)"
                                     : "原子写入受控配置失败");
        }
        return wrc;
    }

    if (idx == 4) {
        int mwrc = five_stage_gpu_mirror_sync_from_vdfd(cfg, vdfd);
        if (mwrc != 0) {
            if (existed) {
                (void)five_stage_write_atomic_mode_at(vdfd, t->conf_name,
                                                      old_raw ? (const void *)old_raw : (const void *)"",
                                                      old_len, target_mode);
            } else {
                (void)unlinkat(vdfd, t->conf_name, 0);
                (void)fsync(vdfd);
            }
            if (snap_created) (void)unlinkat(vdfd, t->snap_name, 0);
            free(old_raw);
            free(new_buf);
            close(vdfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "同步 gpu_engine.conf 镜像失败，已回滚");
            return mwrc;
        }
    }
    free(old_raw);
    free(new_buf);

    int is_base = five_stage_is_switch_baseline_at(vdfd, idx);
    if (idx == 4 && is_base && !five_stage_gpu_mirror_is_baseline(cfg)) {
        is_base = 0;
    }
    close(vdfd);

    int n = snprintf(resp_json, resp_cap,
                     "{\"ok\":true,\"switch\":\"%s\",\"file\":\"%s\","
                     "\"snapshotCaptured\":%s,\"existedBefore\":%s,"
                     "\"bytesWritten\":%zu,\"baseline\":%s}",
                     t->sw_name, t->conf_name,
                     snap_created ? "true" : "false",
                     existed ? "true" : "false",
                     new_len, is_base ? "true" : "false");
    if (n <= 0 || (size_t)n >= resp_cap) return -ENOSPC;
    return 0;
}

int dijun_ctrl_rollback_5stage(const dijun_ctrl_cfg_t *cfg,
                               const char *req_payload,
                               char *resp_json, size_t resp_cap,
                               char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (!cfg || !resp_json || resp_cap < 256U) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "ROLLBACK_5STAGE 参数无效");
        return -EINVAL;
    }

    five_stage_req_item_t items[DIJUN_5STAGE_REQ_MAX_ITEMS];
    size_t item_cnt = 0U;
    int prc = five_stage_parse_kv_req(req_payload, items, DIJUN_5STAGE_REQ_MAX_ITEMS,
                                      &item_cnt, 1, err_out, err_cap);
    if (prc != 0) return prc;

    static const char *const kAllowed[] = { "action", "switch" };
    for (size_t i = 0U; i < item_cnt; ++i) {
        if (!key_in_allowlist(items[i].key, strlen(items[i].key), kAllowed, 2U)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "ROLLBACK_5STAGE 包含非白名单键");
            return -EACCES;
        }
    }

    const char *act = five_stage_req_find(items, item_cnt, "action");
    const char *sw  = five_stage_req_find(items, item_cnt, "switch");
    if (!act) act = (sw && strcmp(sw, "all") != 0) ? "rollback" : "rollback_all";

    int mode_all = 0;
    int mode_force = 0;
    int target_idx = -1;
    int nonfile_noop = 0;

    if (strcmp(act, "rollback_all") == 0) {
        if (sw && strcmp(sw, "all") != 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "rollback_all 不接受单个 switch 参数");
            return -EINVAL;
        }
        mode_all = 1;
    } else if (strcmp(act, "rollback") == 0) {
        if (!sw) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "rollback 须指定 switch 或使用 rollback_all");
            return -EINVAL;
        }
        if (strcmp(sw, "all") == 0) {
            mode_all = 1;
        } else if (five_stage_is_nonfile_g3_switch(sw)) {
            nonfile_noop = 1;
        } else {
            target_idx = five_stage_find_idx(sw);
            if (target_idx < 0) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "目标回退开关不在五阶段/G3 白名单内");
                return -EACCES;
            }
        }
    } else if (strcmp(act, "force_baseline") == 0) {
        mode_force = 1;
        if (!sw || strcmp(sw, "all") == 0) {
            mode_all = 1;
        } else if (five_stage_is_nonfile_g3_switch(sw)) {
            nonfile_noop = 1;
        } else {
            target_idx = five_stage_find_idx(sw);
            if (target_idx < 0) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "目标复位开关不在五阶段/G3 白名单内");
                return -EACCES;
            }
        }
    } else {
        if (err_out && err_cap) snprintf(err_out, err_cap, "ROLLBACK_5STAGE action 仅允许 rollback|rollback_all|force_baseline");
        return -EINVAL;
    }

    int vdfd = five_stage_open_vendor_dir(cfg);
    if (vdfd < 0) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap,
                     (vdfd == -ELOOP) ? "配置根目录为非法符号链接 (ELOOP)"
                                      : "无法打开受控配置目录");
        }
        return vdfd;
    }

    uint32_t restored_mask = 0U, unlinked_mask = 0U, forced_mask = 0U;
    int first_err = 0;

    if (nonfile_noop) {
        /* cb1_nscale / xplayer have no config file; zero disk writes, report baseline status cleanly. */
    } else if (mode_all) {
        for (int i = 0; i < DIJUN_5STAGE_COUNT; ++i) {
            int r_flag = 0, u_flag = 0, f_flag = 0;
            int rc = (i == 4) ? five_stage_gpu_mirror_precheck(cfg) : 0;
            if (rc == 0) {
                rc = mode_force
                         ? five_stage_force_baseline_one_at(vdfd, i, 1, &u_flag, &f_flag)
                         : five_stage_rollback_one_at(vdfd, i, 1, &r_flag, &u_flag, &f_flag);
            }
            if (rc == 0 && i == 4) rc = five_stage_gpu_mirror_sync_from_vdfd(cfg, vdfd);
            if (rc != 0) {
                if (first_err == 0) first_err = rc;
                continue;
            }
            if (r_flag) restored_mask |= kFiveStageTargets[i].bit;
            if (u_flag) unlinked_mask |= kFiveStageTargets[i].bit;
            if (f_flag) forced_mask   |= kFiveStageTargets[i].bit;

            /* ROLLBACK_ALL guarantees safe stock/0/mali/off baseline even if initial file was dirty */
            if (!mode_force &&
                (!five_stage_is_switch_baseline_at(vdfd, i) ||
                 (i == 4 && !five_stage_gpu_mirror_is_baseline(cfg)))) {
                int fu = 0, ff = 0;
                int frc = five_stage_force_baseline_one_at(vdfd, i, 1, &fu, &ff);
                if (frc == 0 && i == 4) frc = five_stage_gpu_mirror_sync_from_vdfd(cfg, vdfd);
                if (frc != 0 && first_err == 0) first_err = frc;
                if (fu) unlinked_mask |= kFiveStageTargets[i].bit;
                if (ff) forced_mask   |= kFiveStageTargets[i].bit;
            }
        }
    } else {
        int r_flag = 0, u_flag = 0, f_flag = 0;
        int rc = (target_idx == 4) ? five_stage_gpu_mirror_precheck(cfg) : 0;
        if (rc == 0) {
            rc = mode_force
                     ? five_stage_force_baseline_one_at(vdfd, target_idx, 0, &u_flag, &f_flag)
                     : five_stage_rollback_one_at(vdfd, target_idx, 0, &r_flag, &u_flag, &f_flag);
        }
        if (rc == 0 && target_idx == 4) rc = five_stage_gpu_mirror_sync_from_vdfd(cfg, vdfd);
        if (rc != 0) first_err = rc;
        else {
            if (r_flag) restored_mask |= kFiveStageTargets[target_idx].bit;
            if (u_flag) unlinked_mask |= kFiveStageTargets[target_idx].bit;
            if (f_flag) forced_mask   |= kFiveStageTargets[target_idx].bit;
        }
    }

    uint32_t g3_baseline_mask = DIJUN_5STAGE_BIT_CB1_NSCALE | DIJUN_5STAGE_BIT_XPLAYER;
    uint32_t g3_snapshot_mask = 0U;
    for (int i = 0; i < DIJUN_5STAGE_COUNT; ++i) {
        int is_base = five_stage_is_switch_baseline_at(vdfd, i);
        if (i == 4 && is_base && !five_stage_gpu_mirror_is_baseline(cfg)) {
            is_base = 0;
        }
        if (is_base) g3_baseline_mask |= kFiveStageTargets[i].bit;
        int hs = 0;
        if (five_stage_load_snapshot_at(vdfd, i, &hs, NULL, NULL, NULL, NULL) == 0 && hs) {
            g3_snapshot_mask |= kFiveStageTargets[i].bit;
        }
    }
    close(vdfd);

    if (first_err != 0) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap,
                     (first_err == -ELOOP) ? "回退检测到符号链接攻击，已 Fail-Closed 拦截 (ELOOP)"
                                           : (first_err == -EIO ? "快照文件校验失败或损坏"
                                                                : "五阶段开关回退失败"));
        }
        return first_err;
    }

    uint32_t baseline_mask = g3_baseline_mask & DIJUN_5STAGE_BIT_ALL;
    uint32_t snapshot_mask = g3_snapshot_mask & DIJUN_5STAGE_BIT_ALL;
    const char *sw_label = mode_all ? "all" : (nonfile_noop ? sw : kFiveStageTargets[target_idx].sw_name);
    int n = snprintf(
        resp_json, resp_cap,
        "{\"ok\":true,\"action\":\"%s\",\"switch\":\"%s\","
        "\"noFileOp\":%s,\"restoredMask\":%u,\"unlinkedMask\":%u,\"forcedMask\":%u,"
        "\"allBaseline\":%s,\"baselineMask\":%u,\"snapshotMask\":%u,"
        "\"g3BaselineMask\":%u,\"g3SnapshotMask\":%u}",
        act, sw_label,
        nonfile_noop ? "true" : "false",
        restored_mask, unlinked_mask, forced_mask,
        (g3_baseline_mask == DIJUN_G3_8SWITCH_BIT_ALL) ? "true" : "false",
        baseline_mask, snapshot_mask,
        g3_baseline_mask, g3_snapshot_mask);
    if (n <= 0 || (size_t)n >= resp_cap) return -ENOSPC;
    return 0;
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
    int                ext_inotify_fd;
    int                ext_watch_wd;
    int                ext_torch_prev_powered;
    int                stop_req;
    pthread_mutex_t    state_mtx;
    pthread_mutex_t    write_mtx;
    pthread_mutex_t    privacy_mtx;
    ctrl_worker_slot_t workers[MAX_CTRL_WORKERS];
    uint32_t           active_workers;
    int                torch_active;
    uint32_t           torch_req_level;
    uint32_t           torch_req_cct;
    uint32_t           torch_power_owner;
    uint64_t           torch_epoch;
    uint64_t           torch_last_poll_ms;
    uint64_t           stat_torch_therm_ticks;
    uint64_t           stat_torch_epoch_aborts;
    uint64_t           stat_ext_torch_restores;
    uint64_t           stat_accepted;
    uint64_t           stat_rejected_cred;
    uint64_t           stat_handled_ok;
    uint64_t           stat_poll_wakeups;
    uint64_t           diag_peer_last_ms;
    char               diag_peer_last_reason[128];
    uint64_t           diag_torch_last_ms;
    int                diag_torch_last_rc;
    int                torch_last_err_active;
    int                torch_last_err_checked;
    char               diag_torch_last_msg[160];
    int                stage_busy;
};

int dijun_ctrl_format_torch_reply_json(const dijun_torch_solution_t *sol,
                                       int is_probe, int is_sync_off,
                                       int is_force_off, int is_restore,
                                       uint32_t owner, char *out, size_t cap) {
    if (!sol || !out || cap == 0U) return -EINVAL;
    const int is_lit_now = (!is_probe && sol->level > 0U && sol->eff_total_ma > 0U) ? 1 : 0;
    const int is_shutoff_now = (sol->thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF) ? 1 : 0;
    const char *own_str = is_probe ? "none" : torch_owner_name(is_lit_now, owner);
    const int flash_valid = (sol->flash_therm_mc != DIJUN_TORCH_THERM_UNKNOWN_MC &&
                             sol->flash_therm_mc >= -40000 && sol->flash_therm_mc <= 150000) ? 1 : 0;
    const int eff_valid = (sol->effective_therm_mc != DIJUN_TORCH_THERM_UNKNOWN_MC &&
                           sol->effective_therm_mc >= -40000 && sol->effective_therm_mc <= 150000) ? 1 : 0;
    int32_t disp_therm_mc = (flash_valid && eff_valid) ? sol->effective_therm_mc : sol->flash_therm_mc;
    int32_t therm_deci_c = torch_mc_to_deci_c(disp_therm_mc, sol->thermal_sensor_ok);
    const char *flag_str = "";
    if (is_sync_off) flag_str = ",\"syncOff\":true";
    else if (is_probe) flag_str = ",\"probeOnly\":true";
    else if (is_force_off) flag_str = ",\"forceOff\":true";
    else if (is_restore) flag_str = ",\"restored\":true";
    /* Omit led1Reg/led2Reg (kept in torch_state.conf) and default-valued booleans
     * (dualCctVerified=false, thermalSensorOk=true) so worst-case replies stay < 256 B. */
    int n = snprintf(
        out, cap,
        "{\"ok\":true,\"level\":%u,\"cct\":%u,\"effMa\":%u,"
        "\"led1Ma\":%u,\"led2Ma\":%u,\"thermalState\":%u,"
        "\"thermalCapMa\":%u,\"maxLevel\":%u,\"flashThermDeciC\":%d,"
        "\"powerOwner\":\"%s\"%s%s%s%s}",
        sol->level, sol->effective_cct, sol->eff_total_ma,
        sol->led1_ma, sol->led2_ma, sol->thermal_state,
        sol->thermal_cap_ma, sol->max_effective_level, (int)therm_deci_c,
        own_str,
        sol->dual_cct_verified ? ",\"dualCctVerified\":true" : "",
        sol->thermal_sensor_ok ? "" : ",\"thermalSensorOk\":false",
        is_shutoff_now ? ",\"shutoffLatched\":true" : "",
        flag_str);
    if (n <= 0 || (size_t)n >= cap || (size_t)n >= 256U) return -EMSGSIZE;
    return n;
}

static void sanitize_diag_line(const char *src, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    size_t oi = 0U;
    if (src) {
        for (size_t i = 0U; src[i] != '\0' && oi + 1U < cap; ++i) {
            unsigned char c = (unsigned char)src[i];
            if (c == '\r' || c == '\n' || c == '\t') {
                out[oi++] = ' ';
            } else if (c >= 0x20U && c != 0x7FU) {
                out[oi++] = (char)c;
            }
        }
    }
    out[oi] = '\0';
}

static void record_peer_deny_diag(dijun_ctrl_server_t *srv, const char *reason) {
    char clean[128];
    sanitize_diag_line(reason ? reason : "unknown", clean, sizeof(clean));
    uint64_t now = mono_ms_now();
    int should_log = 0;
    pthread_mutex_lock(&srv->state_mtx);
    srv->stat_rejected_cred++;
    if (srv->diag_peer_last_ms == 0ULL ||
        now >= srv->diag_peer_last_ms + 1000ULL ||
        strcmp(srv->diag_peer_last_reason, clean) != 0) {
        srv->diag_peer_last_ms = now;
        snprintf(srv->diag_peer_last_reason, sizeof(srv->diag_peer_last_reason), "%s", clean);
        should_log = 1;
    }
    pthread_mutex_unlock(&srv->state_mtx);
    if (should_log) {
        fprintf(stderr, "dijun_ctrl_agent: peer_denied reason=%s\n", clean);
    }
}

static int torch_last_err_file_has_stale_fail(const char *vendor_dir) {
    if (!vendor_dir || !vendor_dir[0]) return 0;
    char path[384];
    int n = snprintf(path, sizeof(path), "%s/torch_last_err", vendor_dir);
    if (n <= 0 || (size_t)n >= sizeof(path)) return 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return 0;
    }
    char buf[128];
    ssize_t r = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (r <= 0) return 0;
    buf[r] = '\0';
    return (strstr(buf, "ok=0") != NULL) ? 1 : 0;
}

static void record_torch_diag_locked(dijun_ctrl_server_t *srv, int rc,
                                     uint32_t lvl, uint32_t cct, const char *msg) {
    char clean[160];
    sanitize_diag_line(msg ? msg : "", clean, sizeof(clean));
    uint64_t now = mono_ms_now();
    int should_write = 0;
    int should_log = 0;
    int need_disk_check = 0;

    pthread_mutex_lock(&srv->state_mtx);
    if (rc == 0) {
        if (srv->torch_last_err_active) {
            srv->torch_last_err_active = 0;
            srv->torch_last_err_checked = 1;
            srv->diag_torch_last_rc = 0;
            srv->diag_torch_last_msg[0] = '\0';
            srv->diag_torch_last_ms = now;
            should_write = 1;
        } else if (!srv->torch_last_err_checked && srv->cfg.vendor_dir[0]) {
            srv->torch_last_err_checked = 1;
            need_disk_check = 1;
        }
    } else {
        int changed = (srv->diag_torch_last_rc != rc) ||
                      (strcmp(srv->diag_torch_last_msg, clean) != 0);
        if (changed || srv->diag_torch_last_ms == 0ULL ||
            now >= srv->diag_torch_last_ms + 1000ULL) {
            srv->torch_last_err_active = 1;
            srv->torch_last_err_checked = 1;
            srv->diag_torch_last_rc = rc;
            srv->diag_torch_last_ms = now;
            snprintf(srv->diag_torch_last_msg, sizeof(srv->diag_torch_last_msg), "%s", clean);
            should_write = 1;
            should_log = 1;
        }
    }
    pthread_mutex_unlock(&srv->state_mtx);

    if (need_disk_check && torch_last_err_file_has_stale_fail(srv->cfg.vendor_dir)) {
        should_write = 1;
    }

    if (should_write && srv->cfg.vendor_dir[0]) {
        char buf[320];
        int n = 0;
        if (rc == 0) {
            n = snprintf(buf, sizeof(buf), "ok=1\nrc=0\nlevel=%u\ncct=%u\nerr=\n", lvl, cct);
        } else {
            n = snprintf(buf, sizeof(buf), "ok=0\nrc=%d\nlevel=%u\ncct=%u\nerr=%s\n",
                         rc, lvl, cct, clean);
        }
        if (n > 0 && (size_t)n < sizeof(buf)) {
            (void)atomic_write_conf_nosymlink(srv->cfg.vendor_dir, "torch_last_err",
                                              buf, (size_t)n);
        }
    }
    if (should_log) {
        fprintf(stderr, "dijun_ctrl_agent: set_torch_fail rc=%d level=%u cct=%u err=%s\n",
                rc, lvl, cct, clean);
    }
}

static void wake_ctrl_server(dijun_ctrl_server_t *srv) {
    uint64_t one = 1ULL;
    ssize_t r = write(srv->wake_efd, &one, sizeof(one));
    (void)r;
}

static int handle_stage_pkg_session(dijun_ctrl_server_t *srv, int cfd,
                                    const uint8_t *begin_payload, uint32_t begin_len) {
    (void)begin_len;
    const char *req_s = (const char *)begin_payload;
    uint64_t expected_files = 0ULL;
    uint64_t expected_total_bytes = 0ULL;
    if (parse_kv_u64_ctrl(req_s, "file_count", &expected_files) != 0 ||
        expected_files < 1ULL || expected_files > (uint64_t)DIJUN_IPC_STAGE_MAX_FILES) {
        send_err_json_ctrl(cfd, DIJUN_OP_STAGE_PKG_BEGIN, -EINVAL,
                           "STAGE_PKG_BEGIN file_count 越界或缺失 (1..64)");
        return 0;
    }
    uint64_t max_file_bytes = srv->cfg.stage_max_file_bytes
                                  ? srv->cfg.stage_max_file_bytes
                                  : DIJUN_IPC_STAGE_MAX_FILE_BYTES;
    uint64_t max_batch_bytes = srv->cfg.stage_max_batch_bytes
                                   ? srv->cfg.stage_max_batch_bytes
                                   : DIJUN_IPC_STAGE_MAX_BATCH_BYTES;
    if (parse_kv_u64_ctrl(req_s, "total_bytes", &expected_total_bytes) != 0 ||
        expected_total_bytes < 22ULL * expected_files ||
        expected_total_bytes > max_batch_bytes) {
        send_err_json_ctrl(cfd, DIJUN_OP_STAGE_PKG_BEGIN, -EFBIG,
                           "STAGE_PKG_BEGIN total_bytes 越界 (上限 4 GiB)");
        return 0;
    }

    char mode_str[24] = "";
    (void)parse_kv_line_str(req_s, "mode", mode_str, sizeof(mode_str));
    int use_indir = (expected_files > 1ULL) ? 1 : 0;
    if (mode_str[0]) {
        if (strcmp(mode_str, "indir") == 0) {
            use_indir = 1;
        } else if (strcmp(mode_str, "single") == 0) {
            if (expected_files > 1ULL) {
                send_err_json_ctrl(cfd, DIJUN_OP_STAGE_PKG_BEGIN, -EINVAL,
                                   "多文件暂存会话必须使用 indir 模式");
                return 0;
            }
            use_indir = 0;
        } else {
            send_err_json_ctrl(cfd, DIJUN_OP_STAGE_PKG_BEGIN, -EINVAL,
                               "STAGE_PKG_BEGIN mode 字段无效");
            return 0;
        }
    }

    /* Exclusive single-connection staging lock */
    int got_lock = 0;
    pthread_mutex_lock(&srv->state_mtx);
    if (!srv->stage_busy) {
        srv->stage_busy = 1;
        got_lock = 1;
    }
    pthread_mutex_unlock(&srv->state_mtx);
    if (!got_lock) {
        send_err_json_ctrl(cfd, DIJUN_OP_STAGE_PKG_BEGIN, -EBUSY,
                           "已有进行中的安装包暂存会话，请等待完成后重试");
        return 0;
    }

    char stage_root[320] = "";
    if (srv->cfg.pkg_stage_root[0]) {
        snprintf(stage_root, sizeof(stage_root), "%s", srv->cfg.pkg_stage_root);
    } else if (srv->cfg.vendor_dir[0]) {
        snprintf(stage_root, sizeof(stage_root), "%s/pkg_inbox", srv->cfg.vendor_dir);
    } else {
        snprintf(stage_root, sizeof(stage_root), "/data/vendor/dijun/pkg_inbox");
    }

    char active_dir[384] = "";
    int active_dfd = -1;
    int created_active_dir = 0;
    int cur_fd = -1;
    uint8_t *chunk_buf = NULL;
    char (*staged_names)[192] = NULL;
    size_t files_opened = 0U;
    uint64_t declared_bytes = 0ULL;
    uint64_t total_written = 0ULL;
    uint64_t cur_expected = 0ULL;
    uint64_t cur_written = 0ULL;
    int handled_ok = 0;

    if (snprintf(active_dir, sizeof(active_dir), "%s/active", stage_root) >= (int)sizeof(active_dir)) {
        send_err_json_ctrl(cfd, DIJUN_OP_STAGE_PKG_BEGIN, -ENAMETOOLONG, "暂存目录路径超长");
        goto stage_cleanup;
    }
    /* Ensure vendor_dir (if default), stage_root, and active_dir exist with zero symlinks */
    if (!srv->cfg.pkg_stage_root[0] && srv->cfg.vendor_dir[0]) {
        int vrc = stage_ensure_dir_nosymlink(srv->cfg.vendor_dir, 0775, NULL);
        if (vrc != 0) {
            send_err_json_ctrl(cfd, DIJUN_OP_STAGE_PKG_BEGIN, vrc, "暂存父目录校验失败");
            goto stage_cleanup;
        }
    }
    {
        int rrc = stage_ensure_dir_nosymlink(stage_root, 0750, NULL);
        if (rrc != 0) {
            send_err_json_ctrl(cfd, DIJUN_OP_STAGE_PKG_BEGIN, rrc,
                               (rrc == -ELOOP) ? "拒绝符号链接暂存根目录 (ELOOP)"
                                               : "创建暂存根目录失败");
            goto stage_cleanup;
        }
        int arc = stage_ensure_dir_nosymlink(active_dir, 0750, &created_active_dir);
        if (arc != 0) {
            send_err_json_ctrl(cfd, DIJUN_OP_STAGE_PKG_BEGIN, arc,
                               (arc == -ELOOP) ? "拒绝符号链接暂存会话目录 (ELOOP)"
                                               : "创建暂存会话目录失败");
            goto stage_cleanup;
        }
    }

    active_dfd = open(active_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (active_dfd < 0) {
        send_err_json_ctrl(cfd, DIJUN_OP_STAGE_PKG_BEGIN, -errno, "打开暂存会话目录失败");
        goto stage_cleanup;
    }
    stage_unlink_all_in_dirfd(active_dfd);

    chunk_buf = (uint8_t *)malloc(DIJUN_IPC_MAX_STAGE_CHUNK_BYTES + 1U);
    staged_names = (char (*)[192])calloc(DIJUN_IPC_STAGE_MAX_FILES, sizeof(*staged_names));
    if (!chunk_buf || !staged_names) {
        send_err_json_ctrl(cfd, DIJUN_OP_STAGE_PKG_BEGIN, -ENOMEM, "分配暂存流缓冲区失败");
        goto stage_cleanup;
    }

    /* Apply bounded per-frame I/O timeout so stalled clients trigger automatic cleanup */
    uint32_t frame_to_ms = srv->cfg.stage_io_timeout_ms ? srv->cfg.stage_io_timeout_ms : 30000U;
    {
        struct timeval ftv;
        ftv.tv_sec = (time_t)(frame_to_ms / 1000U);
        ftv.tv_usec = (suseconds_t)((frame_to_ms % 1000U) * 1000U);
        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &ftv, sizeof(ftv));
        (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &ftv, sizeof(ftv));
    }

    {
        char ready_j[192];
        int rn = snprintf(ready_j, sizeof(ready_j),
                          "{\"ok\":true,\"code\":0,\"stageReady\":true,\"maxChunkBytes\":%u}",
                          (unsigned)DIJUN_IPC_MAX_STAGE_CHUNK_BYTES);
        if (rn <= 0 || send_frame_ctrl(cfd, DIJUN_OP_STAGE_PKG_BEGIN, 0, ready_j, (uint32_t)rn) != 0) {
            goto stage_cleanup;
        }
    }

    uint64_t session_deadline = mono_ms_now() +
                                (srv->cfg.stage_io_timeout_ms
                                     ? (uint64_t)srv->cfg.stage_io_timeout_ms * 6ULL
                                     : 180000ULL);

    while (!__atomic_load_n(&srv->stop_req, __ATOMIC_ACQUIRE)) {
        if (mono_ms_now() > session_deadline) {
            send_err_json_ctrl(cfd, DIJUN_OP_STAGE_PKG_ABORT, -ETIMEDOUT, "暂存会话总时长超时已自动清理");
            goto stage_cleanup;
        }

        uint8_t raw_h[DIJUN_IPC_HDR_BYTES];
        int rrc = recv_all_ctrl(cfd, raw_h, sizeof(raw_h));
        if (rrc != 0) {
            /* Client disconnected or timed out -> silent fail-closed auto-cleanup */
            goto stage_cleanup;
        }

        dijun_ipc_hdr_t h;
        if (dijun_ipc_decode_hdr(raw_h, &h) != 0) {
            send_err_json_ctrl(cfd, 0U, -EBADMSG, "暂存协议帧头无效");
            goto stage_cleanup;
        }

        uint32_t cap_lim = (h.opcode == DIJUN_OP_STAGE_PKG_CHUNK)
                               ? DIJUN_IPC_MAX_STAGE_CHUNK_BYTES
                               : DIJUN_IPC_MAX_REQ_PAYLOAD;
        if (h.payload_len > cap_lim) {
            send_err_json_ctrl(cfd, h.opcode, -EMSGSIZE, "暂存帧负载超出上限");
            goto stage_cleanup;
        }
        if (h.payload_len > 0U) {
            rrc = recv_all_ctrl(cfd, chunk_buf, h.payload_len);
            if (rrc != 0) goto stage_cleanup;
        }
        if (h.opcode != DIJUN_OP_STAGE_PKG_CHUNK) {
            chunk_buf[h.payload_len] = '\0';
            if (h.payload_len > 0U && memchr(chunk_buf, '\0', h.payload_len) != NULL) {
                send_err_json_ctrl(cfd, h.opcode, -EINVAL, "暂存控制帧包含非法空字节");
                goto stage_cleanup;
            }
        }

        if (h.opcode == DIJUN_OP_STAGE_PKG_FILE) {
            if (cur_fd >= 0) {
                if (cur_written != cur_expected) {
                    send_err_json_ctrl(cfd, h.opcode, -EINVAL, "上一文件未传输完整，拒绝切换新文件");
                    goto stage_cleanup;
                }
                int crc = close(cur_fd);
                cur_fd = -1;
                if (crc != 0) {
                    send_err_json_ctrl(cfd, h.opcode, -EIO, "关闭暂存文件失败");
                    goto stage_cleanup;
                }
            }
            if (files_opened >= (size_t)expected_files || files_opened >= DIJUN_IPC_STAGE_MAX_FILES) {
                send_err_json_ctrl(cfd, h.opcode, -EFBIG, "暂存文件数超过预期或 64 上限");
                goto stage_cleanup;
            }
            char fname[192] = "";
            uint64_t fsz = 0ULL;
            if (parse_kv_line_str((const char *)chunk_buf, "name", fname, sizeof(fname)) != 0 ||
                parse_kv_u64_ctrl((const char *)chunk_buf, "size", &fsz) != 0) {
                send_err_json_ctrl(cfd, h.opcode, -EINVAL, "STAGE_PKG_FILE 缺少 name 或 size 字段");
                goto stage_cleanup;
            }
            int vrc = dijun_ctrl_validate_stage_filename(fname, (expected_files > 1ULL || use_indir) ? 1 : 0);
            if (vrc != 0) {
                send_err_json_ctrl(cfd, h.opcode, vrc,
                                   (vrc == -EACCES)
                                       ? "暂存文件名包含路径穿越或非法路径分隔符 (Fail-Closed)"
                                       : "暂存文件名不符合安全白名单或扩展名要求");
                goto stage_cleanup;
            }
            for (size_t i = 0U; i < files_opened; ++i) {
                if (stage_streq_ci(staged_names[i], fname)) {
                    send_err_json_ctrl(cfd, h.opcode, -EEXIST, "暂存会话内存在重复文件名");
                    goto stage_cleanup;
                }
            }
            if (fsz < 22ULL || fsz > max_file_bytes ||
                fsz > expected_total_bytes - declared_bytes ||
                declared_bytes + fsz > max_batch_bytes) {
                send_err_json_ctrl(cfd, h.opcode, -EFBIG, "单文件或总批次体积超出安全配额上限");
                goto stage_cleanup;
            }

            cur_fd = openat(active_dfd, fname, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
            if (cur_fd < 0) {
                send_err_json_ctrl(cfd, h.opcode, -errno, "创建暂存目标文件失败");
                goto stage_cleanup;
            }
            snprintf(staged_names[files_opened], sizeof(staged_names[files_opened]), "%s", fname);
            files_opened++;
            declared_bytes += fsz;
            cur_expected = fsz;
            cur_written = 0ULL;

            char fj[96];
            int fn = snprintf(fj, sizeof(fj), "{\"ok\":true,\"code\":0,\"fileIndex\":%zu}",
                              files_opened - 1U);
            if (fn <= 0 || send_frame_ctrl(cfd, h.opcode, 0, fj, (uint32_t)fn) != 0) {
                goto stage_cleanup;
            }
        } else if (h.opcode == DIJUN_OP_STAGE_PKG_CHUNK) {
            if (cur_fd < 0 || h.payload_len == 0U) {
                send_err_json_ctrl(cfd, h.opcode, -EINVAL, "未打开目标暂存文件或空数据块");
                goto stage_cleanup;
            }
            uint64_t clen = (uint64_t)h.payload_len;
            if (clen > cur_expected - cur_written || clen > expected_total_bytes - total_written) {
                send_err_json_ctrl(cfd, h.opcode, -EFBIG, "写入字节数超过声明的文件大小");
                goto stage_cleanup;
            }
            int wrc = stage_write_all_fd(cur_fd, chunk_buf, (size_t)h.payload_len);
            if (wrc != 0) {
                send_err_json_ctrl(cfd, h.opcode, wrc, "写入暂存文件失败");
                goto stage_cleanup;
            }
            cur_written += clen;
            total_written += clen;
            if (cur_written == cur_expected) {
                int crc = close(cur_fd);
                cur_fd = -1;
                if (crc != 0) {
                    send_err_json_ctrl(cfd, h.opcode, -EIO, "刷盘关闭暂存文件失败");
                    goto stage_cleanup;
                }
            }
            if (send_frame_ctrl(cfd, DIJUN_OP_STAGE_PKG_CHUNK, 0, NULL, 0U) != 0) {
                goto stage_cleanup;
            }
        } else if (h.opcode == DIJUN_OP_STAGE_PKG_COMMIT) {
            if (cur_fd >= 0) {
                if (cur_written != cur_expected) {
                    send_err_json_ctrl(cfd, h.opcode, -EINVAL, "提交时仍有未传输完成的暂存文件");
                    goto stage_cleanup;
                }
                int crc = close(cur_fd);
                cur_fd = -1;
                if (crc != 0) {
                    send_err_json_ctrl(cfd, h.opcode, -EIO, "关闭最终暂存文件失败");
                    goto stage_cleanup;
                }
            }
            if (files_opened != (size_t)expected_files ||
                files_opened == 0U ||
                total_written != expected_total_bytes) {
                send_err_json_ctrl(cfd, h.opcode, -EINVAL, "暂存文件数或总字节数与声明不匹配");
                goto stage_cleanup;
            }

            /* Restore normal control I/O timeout for the final install reply */
            struct timeval rtv;
            rtv.tv_sec = (time_t)(srv->cfg.io_timeout_ms / 1000U);
            rtv.tv_usec = (suseconds_t)((srv->cfg.io_timeout_ms % 1000U) * 1000U);
            (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
            (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &rtv, sizeof(rtv));

            char target_path[640] = "";
            int invoke_dir = (files_opened > 1U || use_indir) ? 1 : 0;
            if (invoke_dir) {
                snprintf(target_path, sizeof(target_path), "%s", active_dir);
            } else {
                if (snprintf(target_path, sizeof(target_path), "%s/%s",
                             active_dir, staged_names[0]) >= (int)sizeof(target_path)) {
                    send_err_json_ctrl(cfd, h.opcode, -ENAMETOOLONG, "暂存单文件路径超长");
                    goto stage_cleanup;
                }
            }

            int pinned_fd = -1;
            int has_hook = (invoke_dir && srv->cfg.install_dir_hook) ||
                           (!invoke_dir && srv->cfg.install_hook);
            if (!has_hook) {
                if (invoke_dir) {
                    pinned_fd = openat(active_dfd, ".",
                                       O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
                    if (pinned_fd < 0) {
                        int perr = errno ? -errno : -EIO;
                        send_err_json_ctrl(cfd, h.opcode, perr, "锚定暂存目录句柄失败");
                        goto stage_cleanup;
                    }
                    struct stat pst;
                    if (fstat(pinned_fd, &pst) != 0) {
                        int perr = errno ? -errno : -EIO;
                        close(pinned_fd);
                        send_err_json_ctrl(cfd, h.opcode, perr, "暂存目录句柄状态校验失败");
                        goto stage_cleanup;
                    }
                    if (!S_ISDIR(pst.st_mode)) {
                        close(pinned_fd);
                        send_err_json_ctrl(cfd, h.opcode, -EINVAL, "暂存目录句柄校验失败");
                        goto stage_cleanup;
                    }
                } else {
                    pinned_fd = openat(active_dfd, staged_names[0],
                                       O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
                    if (pinned_fd < 0) {
                        int perr = errno ? -errno : -EIO;
                        send_err_json_ctrl(cfd, h.opcode, perr, "锚定暂存安装包句柄失败");
                        goto stage_cleanup;
                    }
                    struct stat pst;
                    if (fstat(pinned_fd, &pst) != 0) {
                        int perr = errno ? -errno : -EIO;
                        close(pinned_fd);
                        send_err_json_ctrl(cfd, h.opcode, perr, "暂存安装包句柄状态校验失败");
                        goto stage_cleanup;
                    }
                    if (!S_ISREG(pst.st_mode)) {
                        close(pinned_fd);
                        send_err_json_ctrl(cfd, h.opcode, -ELOOP, "暂存安装包句柄非常规文件");
                        goto stage_cleanup;
                    }
                }
            }

            char imsg[512] = "";
            int irc = run_pkg_installer_bounded_ex(&srv->cfg, target_path, invoke_dir, pinned_fd,
                                                   imsg, sizeof(imsg));
            if (pinned_fd >= 0) {
                close(pinned_fd);
                pinned_fd = -1;
            }

            /* Unconditional cleanup BEFORE replying so caller sees zero residual staged files */
            for (size_t i = 0U; i < files_opened; ++i) {
                if (staged_names[i][0]) (void)unlinkat(active_dfd, staged_names[i], 0);
            }
            stage_unlink_all_in_dirfd(active_dfd);
            close(active_dfd);
            active_dfd = -1;
#ifndef __OHOS__
            if (created_active_dir) {
                (void)rmdir(active_dir);
                created_active_dir = 0;
            }
#endif
            pthread_mutex_lock(&srv->state_mtx);
            srv->stage_busy = 0;
            pthread_mutex_unlock(&srv->state_mtx);
            got_lock = 0;

            if (irc != 0) {
                send_err_json_ctrl(cfd, h.opcode, irc, imsg[0] ? imsg : "暂存直装执行失败");
                goto stage_cleanup;
            }
            char esc[1024], cresp[1536];
            json_esc_ctrl(imsg, esc, sizeof(esc));
            int cn = snprintf(cresp, sizeof(cresp),
                              "{\"ok\":true,\"code\":0,\"stagedFiles\":%zu,\"stagedBytes\":%llu,"
                              "\"cleaned\":true,\"message\":\"%s\"}",
                              files_opened, (unsigned long long)total_written, esc);
            if (cn > 0 && (size_t)cn < sizeof(cresp)) {
                (void)send_frame_ctrl(cfd, h.opcode, 0, cresp, (uint32_t)cn);
                handled_ok = 1;
            }
            goto stage_cleanup;
        } else if (h.opcode == DIJUN_OP_STAGE_PKG_ABORT) {
            if (cur_fd >= 0) {
                close(cur_fd);
                cur_fd = -1;
            }
            for (size_t i = 0U; i < files_opened; ++i) {
                if (staged_names[i][0]) (void)unlinkat(active_dfd, staged_names[i], 0);
            }
            stage_unlink_all_in_dirfd(active_dfd);
            close(active_dfd);
            active_dfd = -1;
#ifndef __OHOS__
            if (created_active_dir) {
                (void)rmdir(active_dir);
                created_active_dir = 0;
            }
#endif
            pthread_mutex_lock(&srv->state_mtx);
            srv->stage_busy = 0;
            pthread_mutex_unlock(&srv->state_mtx);
            got_lock = 0;

            const char *ab_j = "{\"ok\":true,\"code\":0,\"aborted\":true,\"cleaned\":true}";
            (void)send_frame_ctrl(cfd, h.opcode, 0, ab_j, (uint32_t)strlen(ab_j));
            handled_ok = 1;
            goto stage_cleanup;
        } else {
            send_err_json_ctrl(cfd, h.opcode, -EINVAL, "暂存会话期间禁止交错其他控制操作码");
            goto stage_cleanup;
        }
    }

stage_cleanup:
    if (cur_fd >= 0) close(cur_fd);
    if (active_dfd >= 0) {
        if (staged_names) {
            for (size_t i = 0U; i < files_opened; ++i) {
                if (staged_names[i][0]) (void)unlinkat(active_dfd, staged_names[i], 0);
            }
        }
        stage_unlink_all_in_dirfd(active_dfd);
        close(active_dfd);
    }
#ifndef __OHOS__
    if (created_active_dir && active_dir[0]) {
        (void)rmdir(active_dir);
    }
#else
    (void)created_active_dir;
#endif
    if (got_lock) {
        pthread_mutex_lock(&srv->state_mtx);
        srv->stage_busy = 0;
        pthread_mutex_unlock(&srv->state_mtx);
    }
    free(staged_names);
    free(chunk_buf);
    return handled_ok;
}

static void handle_ctrl_client(dijun_ctrl_server_t *srv, int cfd) {
    struct timeval tv;
    tv.tv_sec = (time_t)(srv->cfg.io_timeout_ms / 1000U);
    tv.tv_usec = (suseconds_t)((srv->cfg.io_timeout_ms % 1000U) * 1000U);
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    dijun_ctrl_peer_cred_t cred;
    dijun_ctrl_peer_role_t peer_role = DIJUN_CTRL_PEER_ROLE_NONE;
    char deny_reason[128] = "";
    if (dijun_ctrl_verify_peer_ex(cfd, &srv->cfg.policy, &cred, &peer_role,
                                  deny_reason, sizeof(deny_reason)) != 0) {
        record_peer_deny_diag(srv, deny_reason);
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

    if (!ctrl_opcode_allowed_for_role(peer_role, hdr.opcode)) {
        char omsg[128];
        snprintf(omsg, sizeof(omsg), "omnisu_cli_opcode_denied(op=%u)", (unsigned)hdr.opcode);
        record_peer_deny_diag(srv, omsg);
        send_err_json_ctrl(cfd, hdr.opcode, -EACCES,
                           "omnisu_root 受控 CLI 仅允许执行白名单五阶段/G3 开关与状态指令");
        free(req_buf);
        return;
    }

    char resp[8192];
    int handled_ok = 0;

    switch (hdr.opcode) {
    case DIJUN_OP_PING: {
        int n = snprintf(
            resp, sizeof(resp),
            "{\"ok\":true,\"agent\":\"dijun_ctrl_agent\",\"version\":\"2.0.0-r4p10w4\","
            "\"privileged\":true,\"ondemand\":true,\"sovereignRetired\":true,"
            "\"omnisuDecoupled\":true,\"peerUid\":%u,\"peerPid\":%ld}",
            (unsigned)cred.uid, (long)cred.pid);
        if (n > 0) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)n);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_GET_STATE: {
        char chg_b[384], pr_b[1024], torch_b[1024], gb_b[640], aud_b[384], ack_b[384];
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
        dijun_ctrl_display_policy_t disp_pol;
        dijun_ctrl_display_runtime_t disp_rt;
        int disp_synced = 0;
        (void)read_display_policy_locked(&srv->cfg, &disp_pol, &disp_synced);
        (void)dijun_ctrl_read_display_runtime(&srv->cfg, &disp_rt);
        pthread_mutex_unlock(&srv->write_mtx);
        uint32_t batt_health_pct = dijun_ctrl_read_batt_health_pct(&srv->cfg);

        long chg_lim = 100, b80 = 0, norm_bp = -1, game_bp = 0, game_soc = 80;
        long t_lvl = 0, t_cct = 50, t_ma = 0, t_therm = 0;
        long t_sensor_ok = 1, t_cap_ma = 500, t_max_lvl = 255, t_therm_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
        long t_shutoff_latched = 0, t_rem_lvl = 0, t_rem_cct = 50;
        char t_owner[16] = "none";
        char t_cct_mode[24] = "dual_symmetric";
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
        long usb_bp = 1, dax3_p = 0, a2h_en = 0, bt_sp = 0, bt_ht = 0, bt_seq = 0;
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
        (void)parse_kv_long(torch_b, "thermal_sensor_ok", &t_sensor_ok);
        (void)parse_kv_long(torch_b, "thermal_cap_ma", &t_cap_ma);
        (void)parse_kv_long(torch_b, "max_effective_level", &t_max_lvl);
        long t_eff_therm_mc = (long)DIJUN_TORCH_THERM_UNKNOWN_MC;
        (void)parse_kv_long(torch_b, "effective_therm_mc", &t_eff_therm_mc);
        (void)parse_kv_long(torch_b, "flash_therm_mc", &t_therm_mc);
        long t_disp_therm_mc = (t_eff_therm_mc != (long)DIJUN_TORCH_THERM_UNKNOWN_MC &&
                                t_eff_therm_mc >= -40000L && t_eff_therm_mc <= 150000L)
                                   ? t_eff_therm_mc
                                   : t_therm_mc;
        (void)parse_kv_long(torch_b, "shutoff_latched", &t_shutoff_latched);
        (void)parse_kv_long(torch_b, "remembered_level", &t_rem_lvl);
        (void)parse_kv_long(torch_b, "remembered_cct", &t_rem_cct);
        (void)parse_kv_line_str(torch_b, "power_owner", t_owner, sizeof(t_owner));
        if (t_rem_cct < 0 || t_rem_cct > 100) t_rem_cct = 50;
        if (dual_cct_ver) {
            snprintf(t_cct_mode, sizeof(t_cct_mode), "dual_independent");
        } else {
            t_rem_cct = 50;
        }
        if (t_therm < 0 || t_therm > 4) t_therm = 0;
        if (t_therm == (long)DIJUN_TORCH_THERM_STATE_SHUTOFF) t_shutoff_latched = 1;
        if (t_cap_ma < 0 || t_cap_ma > 500) t_cap_ma = 500;
        if (t_max_lvl < 0 || t_max_lvl > 255) t_max_lvl = 255;
        if (t_rem_lvl < 0 || t_rem_lvl > 255) t_rem_lvl = 0;
        if (t_rem_lvl == 0 && t_lvl >= 1 && t_lvl <= 255) t_rem_lvl = t_lvl;
        int32_t t_therm_deci_c = torch_mc_to_deci_c((int32_t)t_disp_therm_mc, t_sensor_ok ? 1U : 0U);
        char t_owner_esc[32];
        json_esc_ctrl(t_owner[0] ? t_owner : "none", t_owner_esc, sizeof(t_owner_esc));
        (void)parse_kv_long(gb_b, "active", &gb_act);
        (void)parse_kv_long(gb_b, "touch_report_rate_hz", &gb_rate);
        (void)parse_kv_line_str(gb_b, "bundle", gb_bundle, sizeof(gb_bundle));

        uint32_t pmask = 0U;
        for (uint32_t i = 0U; i < 6U; ++i) {
            long pv = (i < 3U) ? 1 : 0;
            (void)parse_kv_long(pr_b, kPrivacyModuleKeys[i], &pv);
            if (pv != 0) pmask |= (1U << i);
        }

        char gb_esc[192];
        char disp_rt_tail[384];
        json_esc_ctrl(gb_bundle, gb_esc, sizeof(gb_esc));
        if (disp_rt.present) {
            char disp_src_esc[48];
            char disp_lut_esc[80];
            json_esc_ctrl(disp_rt.cie2015_source, disp_src_esc, sizeof(disp_src_esc));
            json_esc_ctrl(disp_rt.cie2015_lut_file, disp_lut_esc, sizeof(disp_lut_esc));
            (void)snprintf(
                disp_rt_tail, sizeof(disp_rt_tail),
                "\"dispRuntimeStatePresent\":true,\"dispCie2015Active\":%s,"
                "\"dispCie2015Source\":\"%s\",\"dispCie2015LutFile\":\"%s\","
                "\"dispDcHwSupported\":%s,\"dispFlatmodeHwSupported\":%s,"
                "\"dispDbiHwVal\":%u,\"dispAmbientCctK\":%u,"
                "\"dispRuntimePolicySynced\":%s,\"policy_synced\":%s",
                disp_rt.cie2015_active ? "true" : "false",
                disp_src_esc, disp_lut_esc,
                disp_rt.dc_hw_supported ? "true" : "false",
                disp_rt.flatmode_hw_supported ? "true" : "false",
                disp_rt.dbi_hw_val, disp_rt.ambient_cct_k,
                disp_rt.policy_synced ? "true" : "false",
                disp_rt.policy_synced ? "true" : "false");
        } else {
            /* When display_color_runtime.state is absent, omit misleading dispCie2015* details
             * while preserving dispPolicySynced, dispRuntimeStatePresent, dispRuntimePolicySynced,
             * and policy_synced (bidirectionally aligned with T4-R2). */
            (void)snprintf(
                disp_rt_tail, sizeof(disp_rt_tail),
                "\"dispRuntimeStatePresent\":false,\"dispRuntimePolicySynced\":false,"
                "\"policy_synced\":%s",
                disp_synced ? "true" : "false");
        }
        int32_t dax3_dsp = dijun_r4p10_dax3_ui_to_dsp((uint32_t)dax3_p);
        int n = snprintf(
            resp, sizeof(resp),
            "{\"ok\":true,\"agent\":\"dijun_ctrl_agent\",\"sovereignRetired\":true,"
            "\"omnisuDecoupled\":true,\"physicalPowerKeyStock\":true,"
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
            "\"torchThermalSensorOk\":%s,\"torchThermalCapMa\":%ld,\"torchMaxLevel\":%ld,"
            "\"torchFlashThermDeciC\":%d,\"torchShutoffLatched\":%s,\"torchPowerOwner\":\"%s\","
            "\"torchRememberedLevel\":%ld,\"torchRememberedCct\":%ld,\"torchCctHwMode\":\"%s\","
            "\"ancoEnabled\":%s,\"gmsOverlayRo\":%s,\"ancoHwAccel\":%s,"
            "\"gameBridgeActive\":%s,\"gameBridgeBundle\":\"%s\",\"gameBridgeRateHz\":%ld,"
            "\"dispMultiScreenSameColor\":%s,\"dispColorModePreset\":%u,"
            "\"dispDcEnable\":%s,\"dispDcBacklight\":%u,\"dispGirPolicy\":%u,"
            "\"dispDbiEnable\":%s,\"dispDbiRaw\":%u,\"dispCie2015D75\":%s,"
            "\"dispNonblankBlFloorHw\":%u,\"dispTruetoneEnable\":%s,"
            "\"dispPaperMatteEbook\":%s,\"dispPolicySynced\":%s,%s}",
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
            t_sensor_ok ? "true" : "false", t_cap_ma, t_max_lvl,
            (int)t_therm_deci_c, t_shutoff_latched ? "true" : "false", t_owner_esc,
            t_rem_lvl, t_rem_cct, t_cct_mode,
            anco_en ? "true" : "false", gms_ro ? "true" : "false", hw_acc ? "true" : "false",
            gb_act ? "true" : "false", gb_esc, gb_rate,
            disp_pol.multi_screen_same_color ? "true" : "false", disp_pol.color_mode_preset,
            disp_pol.dc_enable ? "true" : "false", disp_pol.dc_backlight, disp_pol.gir_policy,
            disp_pol.dbi_enable ? "true" : "false", disp_pol.dbi_raw,
            disp_pol.cie2015_d75 ? "true" : "false", disp_pol.nonblank_bl_floor_hw,
            disp_pol.truetone_enable ? "true" : "false", disp_pol.paper_matte_ebook ? "true" : "false",
            disp_synced ? "true" : "false",
            disp_rt_tail);
        if (n > 0 && (size_t)n < sizeof(resp)) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)n);
            handled_ok = 1;
        } else {
            send_err_json_ctrl(cfd, hdr.opcode, -ENOSPC, "状态响应超出缓冲区上限");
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
        int is_disp_conf = (strcmp(fname, "mi_disp_policy.conf") == 0);
        int disp_prim = 0;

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
        } else if (is_disp_conf) {
            dijun_ctrl_display_policy_t parsed_pol;
            wrc = dijun_ctrl_parse_display_policy(body, &parsed_pol, NULL, 0U);
            if (wrc == 0) {
                wrc = persist_display_policy_locked(&srv->cfg, &parsed_pol, &disp_prim);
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

        if (is_disp_conf && disp_prim && !srv->cfg.display_wave_h2_hook) {
            (void)notify_display_color_update_dgram(&srv->cfg);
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
        if (n > 0 && (size_t)n < sizeof(resp)) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)n);
            handled_ok = 1;
        } else {
            send_err_json_ctrl(cfd, hdr.opcode, -ENOSPC, "写配置响应超出缓冲区上限");
        }
        break;
    }
    case DIJUN_OP_SET_TORCH: {
        uint32_t lvl = 0U, cct = 50U, owner = DIJUN_TORCH_OWNER_AGENT, flags = 0U;
        int prc = dijun_ctrl_parse_torch_request_v2((const char *)req_buf, &lvl, &cct, &owner, &flags);
        if (prc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, prc,
                               (prc == -ERANGE)
                                   ? "手电筒挡位/色温/电流超出安全红线 (Fail-Closed)"
                                   : "SET_TORCH 请求格式无效");
            break;
        }
        dijun_torch_solution_t sol;
        char terr[160] = "";
        const int is_probe = ((flags & DIJUN_TORCH_FLAG_PROBE_ONLY) != 0U) ? 1 : 0;
        const int is_sync_off = ((flags & DIJUN_TORCH_FLAG_SYNC_OFF) != 0U) ? 1 : 0;
        const int is_force_off = ((flags & DIJUN_TORCH_FLAG_FORCE_POWER_OFF) != 0U) ? 1 : 0;
        const int is_restore = ((flags & DIJUN_TORCH_FLAG_RESTORE_REMEMBERED) != 0U) ? 1 : 0;
        /* P0-10: Strict lock order write_mtx -> state_mtx so hardware apply and monotonic
         * torch_epoch / torch_active transition are serialized against thermal recheck. */
        pthread_mutex_lock(&srv->write_mtx);
        int trc = dijun_ctrl_apply_torch_256_ex(&srv->cfg, lvl, cct, owner, flags,
                                                &sol, terr, sizeof(terr));
        if (trc == 0) {
            if (!is_probe) {
                pthread_mutex_lock(&srv->state_mtx);
                srv->torch_epoch++;
                if (sol.level > 0U && sol.eff_total_ma > 0U && !is_sync_off && !is_force_off) {
                    srv->torch_active = 1;
                    srv->torch_req_level = is_restore ? sol.remembered_level : lvl;
                    srv->torch_req_cct = sol.effective_cct;
                    srv->torch_power_owner = owner;
                    srv->torch_last_poll_ms = mono_ms_now();
                    srv->ext_torch_prev_powered = 1;
                } else {
                    srv->torch_active = 0;
                    srv->torch_req_level = 0U;
                    srv->torch_req_cct = 50U;
                    srv->torch_power_owner = DIJUN_TORCH_OWNER_AGENT;
                    srv->ext_torch_prev_powered = 0;
                }
                pthread_mutex_unlock(&srv->state_mtx);
                record_torch_diag_locked(srv, 0, is_restore ? sol.remembered_level : lvl,
                                         sol.effective_cct, "");
            }
        } else {
            if (!is_probe && owner == DIJUN_TORCH_OWNER_SYSTEM && (trc == -EINVAL || trc == -EIO)) {
                pthread_mutex_lock(&srv->state_mtx);
                srv->torch_epoch++;
                srv->torch_active = 0;
                srv->torch_req_level = 0U;
                srv->torch_req_cct = 50U;
                srv->torch_power_owner = DIJUN_TORCH_OWNER_AGENT;
                pthread_mutex_unlock(&srv->state_mtx);
            }
            record_torch_diag_locked(srv, trc, lvl, cct, terr[0] ? terr : "手电筒硬件下发失败");
        }
        pthread_mutex_unlock(&srv->write_mtx);
        if (trc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, trc, terr[0] ? terr : "手电筒硬件下发失败");
            break;
        }
        if (!is_probe) {
            wake_ctrl_server(srv);
        }

        /* Remembered brightness is persisted in torch_state.conf and exported strictly via
         * GET_STATE (torchRememberedLevel) so SET_TORCH replies stay strictly < 256 B. */
        int n = dijun_ctrl_format_torch_reply_json(&sol, is_probe, is_sync_off,
                                                   is_force_off, is_restore, owner,
                                                   resp, sizeof(resp));
        if (n > 0) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)n);
            handled_ok = 1;
        } else {
            send_err_json_ctrl(cfd, hdr.opcode, -EMSGSIZE, "手电筒响应超过 256B 上限");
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
        int is_dir = 0;
        int pinned_fd = -1;
        int rrc = dijun_ctrl_resolve_pkg_path_pinned(&srv->cfg, (const char *)req_buf,
                                                     resolved, sizeof(resolved),
                                                     &is_dir, &pinned_fd,
                                                     rerr, sizeof(rerr));
        if (rrc != 0) {
            if (pinned_fd >= 0) close(pinned_fd);
            send_err_json_ctrl(cfd, hdr.opcode, rrc, rerr[0] ? rerr : "安装包路径安全校验失败");
            break;
        }
        char imsg[512] = "";
        int irc = run_pkg_installer_bounded(&srv->cfg, resolved, is_dir, pinned_fd, imsg, sizeof(imsg));
        if (pinned_fd >= 0) close(pinned_fd);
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
    case DIJUN_OP_STAGE_PKG_BEGIN: {
        handled_ok = handle_stage_pkg_session(srv, cfd, req_buf, hdr.payload_len);
        break;
    }
    case DIJUN_OP_STAGE_PKG_FILE:
    case DIJUN_OP_STAGE_PKG_CHUNK:
    case DIJUN_OP_STAGE_PKG_COMMIT:
    case DIJUN_OP_STAGE_PKG_ABORT: {
        send_err_json_ctrl(cfd, hdr.opcode, -EINVAL,
                           "暂存会话未初始化，必须先发送 STAGE_PKG_BEGIN");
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
    case DIJUN_OP_WAVE_H2_DISPLAY: {
        char derr[160] = "";
        pthread_mutex_lock(&srv->write_mtx);
        int drc = dijun_ctrl_apply_wave_h2_display(&srv->cfg, (const char *)req_buf,
                                                   resp, sizeof(resp), derr, sizeof(derr));
        pthread_mutex_unlock(&srv->write_mtx);
        if (drc != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, drc,
                               derr[0] ? derr : "显示与多屏同色策略更新失败");
            break;
        }
        size_t rlen = strlen(resp);
        if (rlen > 0U) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)rlen);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_GET_5STAGE_STATE: {
        char serr[160] = "";
        pthread_mutex_lock(&srv->write_mtx);
        int src = dijun_ctrl_get_5stage_state(&srv->cfg, resp, sizeof(resp), serr, sizeof(serr));
        pthread_mutex_unlock(&srv->write_mtx);
        if (src != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, src,
                               serr[0] ? serr : "读取五阶段开关状态失败");
            break;
        }
        size_t rlen = strlen(resp);
        if (rlen > 0U) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)rlen);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_SET_5STAGE_SWITCH: {
        char serr[160] = "";
        pthread_mutex_lock(&srv->write_mtx);
        int src = dijun_ctrl_set_5stage_switch(&srv->cfg, (const char *)req_buf,
                                               resp, sizeof(resp), serr, sizeof(serr));
        pthread_mutex_unlock(&srv->write_mtx);
        if (src != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, src,
                               serr[0] ? serr : "写入五阶段受控开关失败");
            break;
        }
        size_t rlen = strlen(resp);
        if (rlen > 0U) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)rlen);
            handled_ok = 1;
        }
        break;
    }
    case DIJUN_OP_ROLLBACK_5STAGE: {
        char serr[160] = "";
        pthread_mutex_lock(&srv->write_mtx);
        int src = dijun_ctrl_rollback_5stage(&srv->cfg, (const char *)req_buf,
                                             resp, sizeof(resp), serr, sizeof(serr));
        pthread_mutex_unlock(&srv->write_mtx);
        if (src != 0) {
            send_err_json_ctrl(cfd, hdr.opcode, src,
                               serr[0] ? serr : "五阶段受控开关回退失败");
            break;
        }
        size_t rlen = strlen(resp);
        if (rlen > 0U) {
            (void)send_frame_ctrl(cfd, hdr.opcode, 0, resp, (uint32_t)rlen);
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
    if (srv->cfg.privacy_timeout_ms == 0U) srv->cfg.privacy_timeout_ms = 15000U;
    if (srv->cfg.torch_therm_poll_ms == 0U) srv->cfg.torch_therm_poll_ms = 2000U;
    srv->listen_fd = listen_fd;
    srv->owns_listen_fd = owns_listen_fd;
    srv->wake_efd = eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
    srv->ext_inotify_fd = -1;
    srv->ext_watch_wd = -1;
    if (srv->wake_efd < 0) {
        free(srv);
        return NULL;
    }
    if (srv->cfg.enable_ext_torch_inotify && srv->cfg.vendor_dir[0] &&
        srv->cfg.ext_torch_state_file[0]) {
        int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (ifd >= 0) {
            int wd = inotify_add_watch(ifd, srv->cfg.vendor_dir,
                                       IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE);
            if (wd >= 0) {
                srv->ext_inotify_fd = ifd;
                srv->ext_watch_wd = wd;
            } else {
                close(ifd);
            }
        }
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
    uint32_t req_lvl = 0U, req_cct = 50U, req_owner = DIJUN_TORCH_OWNER_AGENT;
    uint64_t snap_epoch = 0ULL;
    int active = 0;
    pthread_mutex_lock(&srv->state_mtx);
    active = srv->torch_active;
    req_lvl = srv->torch_req_level;
    req_cct = srv->torch_req_cct;
    req_owner = srv->torch_power_owner;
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
                       srv->torch_power_owner == req_owner &&
                       req_lvl > 0U);
    if (!still_valid) {
        srv->stat_torch_epoch_aborts++;
        pthread_mutex_unlock(&srv->state_mtx);
        pthread_mutex_unlock(&srv->write_mtx);
        return;
    }
    pthread_mutex_unlock(&srv->state_mtx);

    char terr[160] = "";
    int trc = dijun_ctrl_apply_torch_256_ex(&srv->cfg, req_lvl, req_cct, req_owner, 0U,
                                            &sol, terr, sizeof(terr));
    const int ext_system_off = (req_owner == DIJUN_TORCH_OWNER_SYSTEM &&
                                (trc == -EINVAL || trc == -EIO)) ? 1 : 0;
    if (trc == 0 || ext_system_off) {
        record_torch_diag_locked(srv, 0, ext_system_off ? 0U : req_lvl, req_cct, "");
    } else {
        record_torch_diag_locked(srv, trc, req_lvl, req_cct, terr[0] ? terr : "手电筒温控轮询下发失败");
    }

    uint64_t now = mono_ms_now();
    pthread_mutex_lock(&srv->state_mtx);
    srv->stat_torch_therm_ticks++;
    srv->torch_last_poll_ms = now;
    if (srv->torch_active && srv->torch_epoch == snap_epoch) {
        /* Overtemp shutoff (>=75 C -> eff_total_ma==0), camera preemption (-EBUSY), or
         * external Control Center shutoff while power_owner==SYSTEM (-EINVAL/-EIO) exits lit state.
         * Under AGENT ownership, flock contention (-ETIMEDOUT) or transient -EIO MUST NOT exit! */
        if ((trc == 0 && (sol.eff_total_ma == 0U || sol.level == 0U)) ||
            trc == -EBUSY || ext_system_off) {
            srv->torch_epoch++;
            srv->torch_active = 0;
            srv->torch_req_level = 0U;
            srv->torch_req_cct = 50U;
            srv->torch_power_owner = DIJUN_TORCH_OWNER_AGENT;
            srv->ext_torch_prev_powered = 0;
            if (last_activity_ms) *last_activity_ms = now;
        }
    }
    pthread_mutex_unlock(&srv->state_mtx);
    pthread_mutex_unlock(&srv->write_mtx);
}

/* Invert external linear current ratio hint (1..254, written atomically by CameraDaemon as
 * round(ratio * 254.0f) where ratio = I_per_ch / 250.0f) back to the closest Weber-Fechner
 * gamma-2.2 level (1..255) in kDijunTorchGammaCma so SetFlashlight_V1_2 -> torch_ext_power.state
 * -> dijun_ctrl_agent stays smoothly synchronized across 1%-100% (6..250 mA/ch) with zero step. */
static uint32_t ext_torch_hint_to_gamma_level(uint32_t ext_level_hint) {
    if (ext_level_hint == 0U) return 0U;
    if (ext_level_hint >= DIJUN_TORCH_MAX_LEVEL) return DIJUN_TORCH_MAX_LEVEL;
    uint32_t target_cma = (ext_level_hint * DIJUN_TORCH_MAX_TOTAL_CMA + 127U) / 254U;
    if (target_cma <= (uint32_t)kDijunTorchGammaCma[1]) return 1U;
    if (target_cma >= (uint32_t)kDijunTorchGammaCma[DIJUN_TORCH_MAX_LEVEL]) {
        return DIJUN_TORCH_MAX_LEVEL;
    }
    uint32_t best_lvl = 1U;
    uint32_t best_diff = 0xFFFFFFFFU;
    for (uint32_t l = 1U; l <= DIJUN_TORCH_MAX_LEVEL; ++l) {
        uint32_t cma = (uint32_t)kDijunTorchGammaCma[l];
        uint32_t diff = (cma >= target_cma) ? (cma - target_cma) : (target_cma - cma);
        if (diff < best_diff) {
            best_diff = diff;
            best_lvl = l;
        }
    }
    return best_lvl;
}

/* Internal helper with explicit opaque_restore tri-state:
 *   opaque_restore_mode == 1 : opaque click-ON (restore remembered brightness on OFF->ON only,
 *                              NEVER escalate an already-ON torch to 100% on duplicate events)
 *   opaque_restore_mode == 0 : explicit brightness drag (1..255 including 100% -> 250 mA/ch)
 *   opaque_restore_mode <  0 : direct API default (1..254 always explicit; 255 is explicit
 *                              when system torch is already active, opaque click when OFF->ON) */
static int handle_external_torch_transition_ex(dijun_ctrl_server_t *srv,
                                               int ext_powered,
                                               uint32_t ext_level_hint,
                                               int opaque_restore_mode,
                                               dijun_torch_solution_t *sol_out) {
    if (!srv) return -EINVAL;
    pthread_mutex_lock(&srv->write_mtx);
    pthread_mutex_lock(&srv->state_mtx);
    int prev_ext = srv->ext_torch_prev_powered;
    int already_active = srv->torch_active;
    uint32_t cur_owner = srv->torch_power_owner;
    uint32_t cur_req_level = srv->torch_req_level;
    srv->ext_torch_prev_powered = ext_powered ? 1 : 0;
    pthread_mutex_unlock(&srv->state_mtx);

    int hw_powered = 0;
    uint32_t hw_owner = DIJUN_TORCH_OWNER_AGENT;
    read_torch_hw_state(srv->cfg.vendor_dir, &hw_powered, &hw_owner);

    if (!ext_powered) {
        if ((already_active && cur_owner == DIJUN_TORCH_OWNER_SYSTEM) ||
            (hw_powered && hw_owner == DIJUN_TORCH_OWNER_SYSTEM)) {
            dijun_torch_solution_t off_sol;
            memset(&off_sol, 0, sizeof(off_sol));
            char terr[160] = "";
            int trc = dijun_ctrl_apply_torch_256_ex(&srv->cfg, 0U, 50U,
                                                    DIJUN_TORCH_OWNER_SYSTEM,
                                                    DIJUN_TORCH_FLAG_SYNC_OFF,
                                                    &off_sol, terr, sizeof(terr));
            pthread_mutex_lock(&srv->state_mtx);
            srv->torch_epoch++;
            srv->torch_active = 0;
            srv->torch_req_level = 0U;
            srv->torch_req_cct = 50U;
            srv->torch_power_owner = DIJUN_TORCH_OWNER_AGENT;
            pthread_mutex_unlock(&srv->state_mtx);
            if (sol_out) *sol_out = off_sol;
            pthread_mutex_unlock(&srv->write_mtx);
            return trc;
        }
        pthread_mutex_unlock(&srv->write_mtx);
        return 0;
    }

    const int sys_already_on =
        (already_active && cur_owner == DIJUN_TORCH_OWNER_SYSTEM) ||
        (!already_active && hw_powered && hw_owner == DIJUN_TORCH_OWNER_SYSTEM);

    int is_explicit_sync = 0;
    if (ext_level_hint >= 1U && ext_level_hint < DIJUN_TORCH_MAX_LEVEL) {
        is_explicit_sync = 1;
    } else if (ext_level_hint >= DIJUN_TORCH_MAX_LEVEL) {
        if (opaque_restore_mode == 0) {
            is_explicit_sync = 1;
        } else if (opaque_restore_mode < 0 && sys_already_on) {
            is_explicit_sync = 1;
        }
    }

    /* Explicit external brightness sync (1..254 or explicit 100%==255 drag from SetFlashlight_V1_2):
     * persist torch_hw.state, torch_state.conf (remembered_level/remembered_per_ch_ma), and
     * thermal monitor state smoothly across 1%-100% (6..250 mA/ch) without stepping or >250mA/ch. */
    if (is_explicit_sync) {
        if (already_active && cur_owner == DIJUN_TORCH_OWNER_AGENT) {
            pthread_mutex_unlock(&srv->write_mtx);
            return 0;
        }
        if (is_camera_active_for_torch(srv->cfg.vendor_dir) != 0) {
            pthread_mutex_unlock(&srv->write_mtx);
            return -EBUSY;
        }
        uint32_t target_lvl = ext_torch_hint_to_gamma_level(ext_level_hint);
        if (already_active && cur_owner == DIJUN_TORCH_OWNER_SYSTEM &&
            sol_out == NULL && hw_powered && hw_owner == DIJUN_TORCH_OWNER_SYSTEM &&
            dijun_torch_level_to_per_ch_ma(cur_req_level) ==
                dijun_torch_level_to_per_ch_ma(target_lvl)) {
            pthread_mutex_unlock(&srv->write_mtx);
            return 0;
        }
        uint32_t saved_cct = read_torch_remembered_cct_locked(srv->cfg.vendor_dir);
        dijun_torch_solution_t sol;
        memset(&sol, 0, sizeof(sol));
        char terr[160] = "";
        int trc = dijun_ctrl_apply_torch_256_ex(&srv->cfg, target_lvl, saved_cct,
                                                DIJUN_TORCH_OWNER_SYSTEM, 0U,
                                                &sol, terr, sizeof(terr));
        if (trc == 0) {
            pthread_mutex_lock(&srv->state_mtx);
            if (sol.level > 0U && sol.eff_total_ma > 0U) {
                srv->torch_epoch++;
                srv->torch_active = 1;
                srv->torch_req_level = sol.level;
                srv->torch_req_cct = sol.effective_cct;
                srv->torch_power_owner = DIJUN_TORCH_OWNER_SYSTEM;
                srv->torch_last_poll_ms = mono_ms_now();
            } else {
                srv->torch_active = 0;
                srv->torch_req_level = 0U;
                srv->torch_power_owner = DIJUN_TORCH_OWNER_AGENT;
            }
            pthread_mutex_unlock(&srv->state_mtx);
            record_torch_diag_locked(srv, 0, sol.level, sol.effective_cct, "");
        } else {
            record_torch_diag_locked(srv, trc, target_lvl, saved_cct,
                                     terr[0] ? terr : "外部手电筒亮度同步失败");
        }
        if (sol_out) *sol_out = sol;
        pthread_mutex_unlock(&srv->write_mtx);
        return trc;
    }

    /* Restore ONLY on external OFF->ON edge when panel is NOT actively driving/holding torch
     * and the external request is an opaque full-scale click-ON (0 or 255 with opaque_restore=1). */
    if (prev_ext != 0 || already_active) {
        pthread_mutex_unlock(&srv->write_mtx);
        return 0;
    }
    if (is_camera_active_for_torch(srv->cfg.vendor_dir) != 0) {
        pthread_mutex_unlock(&srv->write_mtx);
        return -EBUSY;
    }
    int rem_found = 0;
    uint32_t saved_rem = read_torch_remembered_level_ex_locked(srv->cfg.vendor_dir, &rem_found);
    if (!rem_found || saved_rem == 0U) {
        pthread_mutex_unlock(&srv->write_mtx);
        return 0;
    }
    uint32_t saved_cct = read_torch_remembered_cct_locked(srv->cfg.vendor_dir);
    dijun_torch_solution_t sol;
    memset(&sol, 0, sizeof(sol));
    char terr[160] = "";
    int trc = dijun_ctrl_apply_torch_256_ex(&srv->cfg, DIJUN_TORCH_MAX_LEVEL, saved_cct,
                                            DIJUN_TORCH_OWNER_SYSTEM,
                                            DIJUN_TORCH_FLAG_RESTORE_REMEMBERED,
                                            &sol, terr, sizeof(terr));
    if (trc == 0) {
        pthread_mutex_lock(&srv->state_mtx);
        if (sol.level > 0U && sol.eff_total_ma > 0U) {
            srv->torch_epoch++;
            srv->torch_active = 1;
            srv->torch_req_level = sol.remembered_level;
            srv->torch_req_cct = sol.effective_cct;
            srv->torch_power_owner = DIJUN_TORCH_OWNER_SYSTEM;
            srv->torch_last_poll_ms = mono_ms_now();
            srv->stat_ext_torch_restores++;
        } else {
            /* Blocked by shutoff_latched or >=75 C: keep active=0 and latch intact. */
            srv->torch_active = 0;
            srv->torch_req_level = 0U;
            srv->torch_power_owner = DIJUN_TORCH_OWNER_AGENT;
        }
        pthread_mutex_unlock(&srv->state_mtx);
        record_torch_diag_locked(srv, 0, sol.level, sol.effective_cct, "");
    } else {
        record_torch_diag_locked(srv, trc, saved_rem, saved_cct, terr[0] ? terr : "后台手电筒恢复失败");
    }
    if (sol_out) *sol_out = sol;
    pthread_mutex_unlock(&srv->write_mtx);
    return trc;
}

int dijun_ctrl_server_handle_external_torch_transition(dijun_ctrl_server_t *srv,
                                                       int ext_powered,
                                                       uint32_t ext_level_hint,
                                                       dijun_torch_solution_t *sol_out) {
    return handle_external_torch_transition_ex(srv, ext_powered, ext_level_hint, -1, sol_out);
}

static void drain_ext_torch_inotify(dijun_ctrl_server_t *srv) {
    if (!srv || srv->ext_inotify_fd < 0) return;
    char evbuf[2048] __attribute__((aligned(__alignof__(struct inotify_event))));
    int matched = 0;
    for (;;) {
        ssize_t n = read(srv->ext_inotify_fd, evbuf, sizeof(evbuf));
        if (n <= 0) break;
        for (ssize_t off = 0; off < n; ) {
            const struct inotify_event *ev = (const struct inotify_event *)(evbuf + off);
            if (ev->len > 0U && strcmp(ev->name, srv->cfg.ext_torch_state_file) == 0) {
                matched = 1;
            }
            off += (ssize_t)(sizeof(*ev) + ev->len);
        }
    }
    if (!matched) return;
    char fbuf[256];
    if (read_reg_file_in_dir_nofollow(srv->cfg.vendor_dir, srv->cfg.ext_torch_state_file,
                                      fbuf, sizeof(fbuf)) <= 0) {
        return;
    }
    long pwr = 0L, lvl = 255L, opaque = -1L;
    if (parse_kv_long(fbuf, "powered", &pwr) != 0) return;
    (void)parse_kv_long(fbuf, "level", &lvl);
    if (parse_kv_long(fbuf, "opaque_restore", &opaque) == 0) {
        opaque = (opaque != 0L) ? 1L : 0L;
    } else {
        opaque = -1L;
    }
    if (lvl < 0L) lvl = 0L;
    if (lvl > (long)DIJUN_TORCH_MAX_LEVEL) lvl = (long)DIJUN_TORCH_MAX_LEVEL;
    (void)handle_external_torch_transition_ex(srv, pwr != 0L, (uint32_t)lvl, (int)opaque, NULL);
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

        struct pollfd pfds[3];
        nfds_t nf = 0U;
        int l_idx = -1, w_idx = -1, i_idx = -1;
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
        if (srv->ext_inotify_fd >= 0) {
            i_idx = (int)nf;
            pfds[nf].fd = srv->ext_inotify_fd;
            pfds[nf].events = POLLIN;
            pfds[nf].revents = 0;
            nf++;
        }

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
        if (i_idx >= 0 && (pfds[i_idx].revents & POLLIN)) {
            drain_ext_torch_inotify(srv);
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
    if (srv->ext_inotify_fd >= 0) close(srv->ext_inotify_fd);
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

uint64_t dijun_ctrl_server_get_ext_torch_restores(dijun_ctrl_server_t *srv) {
    if (!srv) return 0ULL;
    pthread_mutex_lock(&srv->state_mtx);
    uint64_t v = srv->stat_ext_torch_restores;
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
