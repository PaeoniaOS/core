/* SPDX-License-Identifier: Apache-2.0
 * stage1_router.c - Dijun init_boot_b Stage-1 Smart Router Core Logic
 */
#define _GNU_SOURCE
#include "stage1_router.h"
#include "../common/dijun_boot_ctrl.h"
#include "../common/lz4_tiny.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

static void s1_set_err(char *buf, size_t cap, const char *msg) {
    if (!buf || cap == 0) return;
    if (!msg) {
        buf[0] = '\0';
        return;
    }
    size_t n = strlen(msg);
    if (n >= cap) n = cap - 1U;
    memcpy(buf, msg, n);
    buf[n] = '\0';
}

static uint32_t rd_le32_u(const uint8_t p[4]) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int ensure_dir_0755(const char *full_path) {
    if (mkdir(full_path, 0755) != 0 && errno != EEXIST) {
        return -1;
    }
    /* Explicit chmod(0755) defeats restrictive PID1 umask (e.g. 0077 -> 0700) */
    if (chmod(full_path, 0755) != 0) {
        return -2;
    }
    struct stat st;
    if (lstat(full_path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return -3;
    }
    if ((st.st_mode & 0777) != 0755) {
        return -4;
    }
    return 0;
}

int stage1_prepare_early_devfs(const char *root_prefix) {
    const char *pfx = (root_prefix && root_prefix[0] && strcmp(root_prefix, "/") != 0)
                          ? root_prefix
                          : "";
    static const char *const kEarlyDirs[] = {
        "/dev",
        "/dev/pts",
        "/dev/unix",
        "/dev/unix/socket",
        "/dev/socket",
        "/dev/block",
        "/dev/block/by-name",
        "/dev/block/mapper",
        "/dev/usb-ffs",
        "/dev/usb-ffs/fastboot",
        "/run"
    };
    for (size_t i = 0; i < sizeof(kEarlyDirs) / sizeof(kEarlyDirs[0]); ++i) {
        char path[384];
        snprintf(path, sizeof(path), "%s%s", pfx, kEarlyDirs[i]);
        if (ensure_dir_0755(path) != 0) {
            return -1;
        }
    }
    return 0;
}

static stage1_slot_t parse_slot_in_text_ex(const char *txt, int *out_invalid) {
    if (out_invalid) *out_invalid = 0;
    if (!txt || !txt[0]) return STAGE1_SLOT_UNKNOWN;
    const char *key = "androidboot.slot_suffix";
    const size_t klen = strlen(key);
    stage1_slot_t chosen = STAGE1_SLOT_UNKNOWN;
    const char *p = txt;
    while ((p = strstr(p, key)) != NULL) {
        if (p != txt && !isspace((unsigned char)p[-1]) && p[-1] != ';') {
            p += klen;
            continue;
        }
        const char *q = p + klen;
        while (*q == ' ' || *q == '\t') q++;
        if (*q != '=') { p += klen; continue; }
        q++;
        while (*q == ' ' || *q == '\t') q++;
        char quote_ch = 0;
        if (*q == '"' || *q == '\'') { quote_ch = *q; q++; }
        stage1_slot_t cur = STAGE1_SLOT_UNKNOWN;
        if ((q[0] == '_' && (q[1] == 'a' || q[1] == 'b')) &&
            ((quote_ch != 0 && q[2] == quote_ch &&
              (q[3] == '\0' || isspace((unsigned char)q[3]) || q[3] == ';')) ||
             (quote_ch == 0 &&
              (q[2] == '\0' || isspace((unsigned char)q[2]) || q[2] == ';')))) {
            cur = (q[1] == 'a') ? STAGE1_SLOT_A : STAGE1_SLOT_B;
        } else {
            if (out_invalid) *out_invalid = 1;
            return STAGE1_SLOT_UNKNOWN;
        }
        if (chosen != STAGE1_SLOT_UNKNOWN && chosen != cur) {
            if (out_invalid) *out_invalid = 1;
            return STAGE1_SLOT_UNKNOWN;
        }
        chosen = cur;
        p = q + 2;
    }
    return chosen;
}

stage1_slot_t stage1_detect_active_slot(const char *cmdline, const char *bootconfig) {
    int cmd_inv = 0, bc_inv = 0;
    stage1_slot_t s_cmd = parse_slot_in_text_ex(cmdline, &cmd_inv);
    stage1_slot_t s_bc = parse_slot_in_text_ex(bootconfig, &bc_inv);

    if (cmd_inv || bc_inv) {
        return STAGE1_SLOT_UNKNOWN;
    }
    /* Fail-closed if cmdline and bootconfig explicitly disagree */
    if (s_cmd != STAGE1_SLOT_UNKNOWN && s_bc != STAGE1_SLOT_UNKNOWN && s_cmd != s_bc) {
        return STAGE1_SLOT_UNKNOWN;
    }
    if (s_cmd != STAGE1_SLOT_UNKNOWN) return s_cmd;
    if (s_bc != STAGE1_SLOT_UNKNOWN) return s_bc;
    return STAGE1_SLOT_UNKNOWN;
}

stage1_slot_t stage1_resolve_slot_suffix(const char *cmdline, const char *bootconfig,
                                         char out_suffix[4], int *out_fallback_warn) {
    if (out_fallback_warn) *out_fallback_warn = 0;
    if (out_suffix) {
        out_suffix[0] = '_';
        out_suffix[1] = 'b';
        out_suffix[2] = '\0';
        out_suffix[3] = '\0';
    }
    int cmd_inv = 0, bc_inv = 0;
    stage1_slot_t s_cmd = parse_slot_in_text_ex(cmdline, &cmd_inv);
    stage1_slot_t s_bc = parse_slot_in_text_ex(bootconfig, &bc_inv);
    if (!cmd_inv && !bc_inv &&
        s_cmd != STAGE1_SLOT_UNKNOWN && s_bc != STAGE1_SLOT_UNKNOWN && s_cmd != s_bc) {
        if (out_fallback_warn) *out_fallback_warn = 1;
        return STAGE1_SLOT_UNKNOWN;
    }
    if (!cmd_inv && !bc_inv) {
        stage1_slot_t valid = (s_cmd != STAGE1_SLOT_UNKNOWN) ? s_cmd : s_bc;
        if (valid == STAGE1_SLOT_A || valid == STAGE1_SLOT_B) {
            if (out_suffix) {
                out_suffix[0] = '_';
                out_suffix[1] = (valid == STAGE1_SLOT_A) ? 'a' : 'b';
                out_suffix[2] = '\0';
                out_suffix[3] = '\0';
            }
            return valid;
        }
    }
    if (out_fallback_warn) *out_fallback_warn = 1;
    return STAGE1_SLOT_B;
}

int stage1_format_slot_partition(const char *base_name, const char *slot_suffix,
                                 char *out_buf, size_t out_cap) {
    if (!base_name || !base_name[0] || !slot_suffix || !out_buf || out_cap == 0U) return -1;
    if (strcmp(slot_suffix, "_a") != 0 && strcmp(slot_suffix, "_b") != 0) return -2;
    size_t blen = strlen(base_name);
    if (blen > 48U) return -3;
    for (size_t i = 0; i < blen; ++i) {
        unsigned char c = (unsigned char)base_name[i];
        if (!(isalnum(c) || c == '_' || c == '-')) return -4;
    }
    int n = snprintf(out_buf, out_cap, "%s%s", base_name, slot_suffix);
    if (n <= 0 || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return -5;
    }
    return 0;
}

int stage1_is_typec_partner_attached(const char *sysfs_root) {
    const char *root = (sysfs_root && sysfs_root[0]) ? sysfs_root : "/sys";
    char partner_dir[384];
    snprintf(partner_dir, sizeof(partner_dir), "%s/class/typec/port0-partner", root);
    struct stat st;
    if (stat(partner_dir, &st) == 0) return 1;

    char online_path[384];
    snprintf(online_path, sizeof(online_path), "%s/class/power_supply/usb/online", root);
    int fd = open(online_path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char buf[16] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1U);
        close(fd);
        if (n > 0 && buf[0] == '1') return 1;
    }
    return 0;
}

static int is_forbidden_stage1_ko(const char *ko_name) {
    /* kmod_protect.ko freezes later module loads; xring-xhci-hcd.ko is deferred post-boot */
    return (strcmp(ko_name, "kmod_protect.ko") == 0 ||
            strcmp(ko_name, "xring-xhci-hcd.ko") == 0);
}

static int real_finit_ko(const char *mod_root, const char *ko_name, const char *params) {
    char cand[384];
    struct stat st;
    snprintf(cand, sizeof(cand), "%s/%s", mod_root, ko_name);
    int found = (stat(cand, &st) == 0 && S_ISREG(st.st_mode));

    if (!found) {
        DIR *d = opendir(mod_root);
        if (!d) return -1;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            snprintf(cand, sizeof(cand), "%s/%s/%s", mod_root, de->d_name, ko_name);
            if (stat(cand, &st) == 0 && S_ISREG(st.st_mode)) {
                found = 1;
                break;
            }
        }
        closedir(d);
    }
    if (!found) return -1;

    int fd = open(cand, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
#ifdef __NR_finit_module
    long rc = syscall(__NR_finit_module, fd, params ? params : "", 0);
    /* Independent EEXIST tolerance: an already-loaded module MUST NOT abort dw_wdt! */
    if (rc != 0 && errno == EEXIST) rc = 0;
#else
    (void)params;
    long rc = -1;
#endif
    close(fd);
    return (rc == 0) ? 0 : -1;
}

int stage1_load_early_modules(const char *mod_root, const char *board_id,
                              stage1_ko_load_hook_t test_hook, void *user_ctx,
                              stage1_mod_stats_t *out_stats) {
    const char *root = (mod_root && mod_root[0]) ? mod_root : "/lib/modules";
    stage1_mod_stats_t st;
    memset(&st, 0, sizeof(st));

    /* Ordered early closure: notice kmod_protect & xring-xhci-hcd included in table ONLY
     * to verify the active skip filter increments skipped_forbidden and never loads them.
     */
    static const char *const kEarlyOrder[] = {
        "kmod_protect.ko",
        "xr_dfx.ko",
        "xr_bootup_stage1.ko",
        "dw_wdt.ko",
        "hwid.ko",
        "xr_ufs.ko",
        "xring_usb_adsp_stub.ko",
        "xring-dwc3.ko",
        "xring_usb.ko",
        "xr_tcpc.ko",
        "xr_pd_core.ko",
        "xr_Sc8541_driver.ko",
        "maxim_pipa.ko",
        "xring-drm.ko",
        "xring-xhci-hcd.ko"
    };

    char hwid_param[64] = "";
    if (board_id && board_id[0]) {
        snprintf(hwid_param, sizeof(hwid_param), "project=%s", board_id);
    }

    for (size_t i = 0; i < sizeof(kEarlyOrder) / sizeof(kEarlyOrder[0]); ++i) {
        const char *ko = kEarlyOrder[i];
        if (is_forbidden_stage1_ko(ko)) {
            st.skipped_forbidden++;
            continue;
        }
        const char *params = "";
        if (strcmp(ko, "hwid.ko") == 0 && hwid_param[0] != '\0') {
            params = hwid_param;
            st.hwid_param_injected = 1;
        }
        st.attempted++;
        int rc = test_hook ? test_hook(ko, params, user_ctx)
                           : real_finit_ko(root, ko, params);
        if (rc == 0) {
            st.loaded++;
            if (strcmp(ko, "dw_wdt.ko") == 0) {
                st.dw_wdt_loaded = 1;
            }
        }
    }

    if (out_stats) *out_stats = st;
    return 0;
}

static int match_boot_kv_token(const char *txt, const char *key, const char *val) {
    if (!txt || !txt[0] || !key || !val) return 0;
    const size_t klen = strlen(key);
    const size_t vlen = strlen(val);
    const char *p = txt;
    while ((p = strstr(p, key)) != NULL) {
        if (p != txt && !isspace((unsigned char)p[-1]) && p[-1] != ';') {
            p += klen;
            continue;
        }
        const char *q = p + klen;
        while (*q == ' ' || *q == '\t') q++;
        if (*q != '=') {
            p += klen;
            continue;
        }
        q++;
        while (*q == ' ' || *q == '\t') q++;
        char quote_ch = 0;
        if (*q == '"' || *q == '\'') {
            quote_ch = *q++;
        }
        if (strncmp(q, val, vlen) == 0) {
            const char *after = q + vlen;
            if (quote_ch != 0) {
                if (*after == quote_ch) {
                    after++;
                    if (*after == '\0' || isspace((unsigned char)*after) || *after == ';') {
                        return 1;
                    }
                }
            } else if (*after == '\0' || isspace((unsigned char)*after) || *after == ';') {
                return 1;
            }
        }
        p += klen;
    }
    return 0;
}

static int boot_text_requests_explicit_recovery(const char *txt) {
    if (!txt || !txt[0]) return 0;
    if (match_boot_kv_token(txt, "bootmode", "recovery") ||
        match_boot_kv_token(txt, "androidboot.mode", "recovery") ||
        match_boot_kv_token(txt, "bootreason", "recovery")) {
        return 1;
    }
    return 0;
}

static int boot_text_force_normal_boot_zero(const char *txt) {
    if (!txt || !txt[0]) return 0;
    return match_boot_kv_token(txt, "androidboot.force_normal_boot", "0");
}

int stage1_boot_text_requests_charger(const char *txt) {
    if (!txt || !txt[0]) return 0;
    if (match_boot_kv_token(txt, "androidboot.mode", "charger") ||
        match_boot_kv_token(txt, "bootmode", "charger") ||
        match_boot_kv_token(txt, "androidboot.mode", "offmode_charging") ||
        match_boot_kv_token(txt, "bootmode", "offmode_charging")) {
        return 1;
    }
    return 0;
}

int stage1_decide_route(const char *misc_path, int volup_pressed,
                        const char *cmdline, const char *bootconfig,
                        int usb_attached,
                        stage1_route_plan_t *out_plan) {
    if (!out_plan) return -1;
    memset(out_plan, 0, sizeof(*out_plan));
    out_plan->usb_partner_attached = usb_attached ? 1 : 0;
    out_plan->active_slot = stage1_resolve_slot_suffix(cmdline, bootconfig,
                                                       out_plan->slot_suffix,
                                                       &out_plan->slot_fallback_warn);

    if (out_plan->active_slot == STAGE1_SLOT_UNKNOWN) {
        out_plan->route = STAGE1_ROUTE_FAIL_CLOSED_HOLD;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "slot_conflict_fail_closed");
        return 0;
    }
    (void)stage1_format_slot_partition("recovery", out_plan->slot_suffix,
                                       out_plan->recovery_part, sizeof(out_plan->recovery_part));

    /* Priority 1: misc + 0x1000 'DJBC' one-shot command block */
    if (misc_path && misc_path[0]) {
        djbc_block_t cmd;
        int drc = djbc_consume_oneshot(misc_path, &cmd);
        if (drc == 1) {
            out_plan->djbc_consumed = 1;
            if (cmd.target_mode == DJBC_MODE_FASTBOOTD) {
                out_plan->route = STAGE1_ROUTE_FASTBOOTD;
                snprintf(out_plan->reason, sizeof(out_plan->reason), "djbc_oneshot_fastbootd");
                return 0;
            }
            if (cmd.target_mode == DJBC_MODE_AUTO_OTA) {
                out_plan->route = STAGE1_ROUTE_RECOVERY_AUTO_OTA;
                snprintf(out_plan->ota_pkg_path, sizeof(out_plan->ota_pkg_path),
                         "%s", cmd.ota_pkg_path);
                snprintf(out_plan->reason, sizeof(out_plan->reason), "djbc_oneshot_auto_ota");
                return 0;
            }
            if (cmd.target_mode == DJBC_MODE_RECOVERY) {
                out_plan->route = STAGE1_ROUTE_RECOVERY_UI;
                snprintf(out_plan->reason, sizeof(out_plan->reason), "djbc_oneshot_recovery_ui");
                return 0;
            }
        }
    }

    /* Priority 2: Physical KEY_VOLUMEUP held during t=0.5s window */
    if (volup_pressed) {
        out_plan->route = STAGE1_ROUTE_RECOVERY_UI;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "key_volumeup_500ms");
        return 0;
    }

    /* Priority 3: Explicit bootloader recovery flag (bootmode/androidboot.mode/bootreason=recovery) */
    if (boot_text_requests_explicit_recovery(cmdline) ||
        boot_text_requests_explicit_recovery(bootconfig)) {
        out_plan->route = STAGE1_ROUTE_RECOVERY_UI;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "bootconfig_recovery_mode");
        return 0;
    }

    /* Priority 4 (10B.6): Bootloader offline charger mode -> PaeoniaOS Recovery --mode=charger.
     * MUST evaluate BEFORE implicit androidboot.force_normal_boot=0 because Android GKI VAB v4
     * bootloaders emit BOTH force_normal_boot="0" AND androidboot.mode="charger" during off-mode charging. */
    if (stage1_boot_text_requests_charger(cmdline) || stage1_boot_text_requests_charger(bootconfig)) {
        out_plan->route = STAGE1_ROUTE_CHARGER_UI;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "bootconfig_charger_mode");
        return 0;
    }

    /* Priority 5: Implicit VAB v4 non-normal boot (androidboot.force_normal_boot=0 without charger) */
    if (boot_text_force_normal_boot_zero(cmdline) ||
        boot_text_force_normal_boot_zero(bootconfig)) {
        out_plan->route = STAGE1_ROUTE_RECOVERY_UI;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "bootconfig_recovery_mode");
        return 0;
    }

    /* Default (99.9% daily boots): HarmonyOS NEXT 7.0 main system */
    out_plan->route = STAGE1_ROUTE_HMOS_MAIN;
    snprintf(out_plan->reason, sizeof(out_plan->reason),
             usb_attached ? "normal_hmos_usb_15s_acm" : "normal_hmos_unplug_0ms");
    return 0;
}

static uint32_t parse_hex8(const char s[8], int *ok) {
    uint32_t v = 0;
    for (int i = 0; i < 8; ++i) {
        char c = s[i];
        uint32_t nib = 0;
        if (c >= '0' && c <= '9') nib = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') nib = (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') nib = (uint32_t)(c - 'A' + 10);
        else { *ok = 0; return 0; }
        v = (v << 4) | nib;
    }
    *ok = 1;
    return v;
}

static size_t align4_up(size_t x) {
    return (x + 3U) & ~((size_t)3U);
}

static int mkdir_parents_0755(const char *full_file_path) {
    char tmp[512];
    size_t len = strlen(full_file_path);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, full_file_path, len + 1U);
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            (void)chmod(tmp, 0755);
            tmp[i] = '/';
        }
    }
    return 0;
}

static int unpack_newc_cpio(const uint8_t *cpio, size_t cpio_len,
                            const char *dest_root, uint32_t *out_count,
                            char *err_buf, size_t err_cap) {
    size_t pos = 0;
    uint32_t files = 0;

    while (pos + 110U <= cpio_len) {
        const char *hdr = (const char *)(cpio + pos);
        if (memcmp(hdr, "070701", 6U) != 0 && memcmp(hdr, "070702", 6U) != 0) {
            /* Allow zero tail padding after TRAILER!!! */
            int all_z = 1;
            for (size_t k = pos; k < cpio_len; ++k) {
                if (cpio[k] != 0) { all_z = 0; break; }
            }
            if (all_z) break;
            s1_set_err(err_buf, err_cap, "corrupt newc cpio header magic");
            return -1;
        }

        int ok1 = 0, ok2 = 0, ok3 = 0;
        uint32_t mode = parse_hex8(hdr + 14, &ok1);
        uint32_t filesize = parse_hex8(hdr + 54, &ok2);
        uint32_t namesize = parse_hex8(hdr + 94, &ok3);
        if (!ok1 || !ok2 || !ok3 || namesize == 0 || namesize > 256U) {
            s1_set_err(err_buf, err_cap, "invalid cpio hex field");
            return -2;
        }

        pos += 110U;
        if (namesize > cpio_len - pos) {
            s1_set_err(err_buf, err_cap, "truncated cpio entry name");
            return -3;
        }

        char rel_name[260];
        memcpy(rel_name, cpio + pos, namesize);
        rel_name[namesize - 1U] = '\0';
        pos = align4_up(pos + namesize);

        if (strcmp(rel_name, "TRAILER!!!") == 0) {
            break;
        }
        if (filesize > cpio_len - pos) {
            s1_set_err(err_buf, err_cap, "truncated cpio entry payload");
            return -4;
        }
        const uint8_t *payload = cpio + pos;
        pos = align4_up(pos + filesize);

        const char *clean = rel_name;
        while (clean[0] == '.' && clean[1] == '/') clean += 2;
        while (clean[0] == '/') clean++;
        if (clean[0] == '\0' || strcmp(clean, ".") == 0) continue;
        if (strstr(clean, "..") != NULL) {
            s1_set_err(err_buf, err_cap, "BLOCKED: path traversal in recovery cpio");
            return -5;
        }

        char full[512];
        int fn = snprintf(full, sizeof(full), "%s/%s", dest_root, clean);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) return -6;
        if (mkdir_parents_0755(full) != 0) return -7;

        uint32_t ftype = mode & S_IFMT;
        uint32_t perm = mode & 0777U;
        if (ftype == S_IFDIR) {
            if (mkdir(full, 0755) != 0 && errno != EEXIST) return -8;
            (void)chmod(full, perm ? perm : 0755U);
        } else if (ftype == S_IFLNK) {
            char target[260];
            if (filesize >= sizeof(target)) return -9;
            memcpy(target, payload, filesize);
            target[filesize] = '\0';
            (void)unlink(full);
            if (symlink(target, full) != 0) return -9;
            files++;
        } else if (ftype == S_IFREG) {
            int ofd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (ofd < 0) return -10;
            size_t sent = 0;
            while (sent < filesize) {
                ssize_t w = write(ofd, payload + sent, filesize - sent);
                if (w <= 0) {
                    close(ofd);
                    return -10;
                }
                sent += (size_t)w;
            }
            close(ofd);
            /* Use path-based chmod() (NEVER fchmod()) per ELF security gate */
            (void)chmod(full, perm ? perm : 0644U);
            files++;
        }
    }

    if (out_count) *out_count = files;
    return 0;
}

static int normalize_in_root_relpath(const char *rel_in, char *rel_out, size_t out_cap) {
    if (!rel_in || !rel_out || out_cap < 2U) return -1;
    const char *segs[64];
    size_t seg_lens[64];
    size_t depth = 0U;

    const char *p = rel_in;
    while (*p != '\0') {
        while (*p == '/') p++;
        if (*p == '\0') break;
        const char *end = p;
        while (*end != '\0' && *end != '/') end++;
        size_t slen = (size_t)(end - p);
        if (slen == 1U && p[0] == '.') {
            /* skip */
        } else if (slen == 2U && p[0] == '.' && p[1] == '.') {
            if (depth == 0U) return -2; /* attempted escape above dest_root_dir */
            depth--;
        } else {
            if (depth >= 64U) return -3;
            segs[depth] = p;
            seg_lens[depth] = slen;
            depth++;
        }
        p = end;
    }

    if (depth == 0U) return -4;
    size_t pos = 0U;
    for (size_t i = 0U; i < depth; ++i) {
        if (i > 0U) {
            if (pos + 1U >= out_cap) return -5;
            rel_out[pos++] = '/';
        }
        if (pos + seg_lens[i] >= out_cap) return -5;
        memcpy(rel_out + pos, segs[i], seg_lens[i]);
        pos += seg_lens[i];
    }
    rel_out[pos] = '\0';
    return 0;
}

int stage1_verify_recovery_init(const char *dest_root_dir,
                                char *err_buf, size_t err_cap) {
    if (!dest_root_dir || dest_root_dir[0] == '\0') {
        s1_set_err(err_buf, err_cap, "empty recovery root directory");
        return -1;
    }

    char cur_rel[512];
    snprintf(cur_rel, sizeof(cur_rel), "init");

    for (int hop = 0; hop < 8; ++hop) {
        char full[768];
        int fn = snprintf(full, sizeof(full), "%s/%s", dest_root_dir, cur_rel);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) {
            s1_set_err(err_buf, err_cap, "recovery /init path too long");
            return -2;
        }

        struct stat st;
        if (lstat(full, &st) != 0) {
            s1_set_err(err_buf, err_cap, "unpacked recovery ramdisk missing /init or broken symlink");
            return -3;
        }

        if (S_ISLNK(st.st_mode)) {
            char target[384];
            ssize_t tlen = readlink(full, target, sizeof(target) - 1U);
            if (tlen <= 0 || (size_t)tlen >= sizeof(target)) {
                s1_set_err(err_buf, err_cap, "unreadable recovery /init symlink");
                return -4;
            }
            target[tlen] = '\0';

            char combined[768];
            if (target[0] == '/') {
                snprintf(combined, sizeof(combined), "%s", target);
            } else {
                const char *slash = strrchr(cur_rel, '/');
                if (slash) {
                    size_t dir_len = (size_t)(slash - cur_rel);
                    if (dir_len + 1U + (size_t)tlen >= sizeof(combined)) {
                        s1_set_err(err_buf, err_cap, "recovery /init symlink resolution overflow");
                        return -4;
                    }
                    memcpy(combined, cur_rel, dir_len);
                    combined[dir_len] = '/';
                    memcpy(combined + dir_len + 1U, target, (size_t)tlen + 1U);
                } else {
                    snprintf(combined, sizeof(combined), "%s", target);
                }
            }
            char next_rel[512];
            if (normalize_in_root_relpath(combined, next_rel, sizeof(next_rel)) != 0) {
                s1_set_err(err_buf, err_cap, "BLOCKED: recovery /init symlink escapes newroot");
                return -5;
            }
            snprintf(cur_rel, sizeof(cur_rel), "%s", next_rel);
            continue;
        }

        if (!S_ISREG(st.st_mode)) {
            s1_set_err(err_buf, err_cap, "BLOCKED: recovery /init is not a regular file");
            return -6;
        }
        if (st.st_size < 2) {
            s1_set_err(err_buf, err_cap, "BLOCKED: recovery /init is empty");
            return -7;
        }
        if ((st.st_mode & 0111U) == 0U || access(full, X_OK) != 0) {
            s1_set_err(err_buf, err_cap, "BLOCKED: recovery /init is not executable");
            return -8;
        }

        int fd = open(full, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            s1_set_err(err_buf, err_cap, "BLOCKED: cannot open recovery /init");
            return -9;
        }
        uint8_t magic[4] = {0, 0, 0, 0};
        ssize_t n = read(fd, magic, sizeof(magic));
        close(fd);
        int is_elf = (n >= 4 && magic[0] == 0x7FU && magic[1] == 'E' &&
                      magic[2] == 'L' && magic[3] == 'F');
        int is_shebang = (n >= 2 && magic[0] == '#' && magic[1] == '!');
        if (!is_elf && !is_shebang) {
            s1_set_err(err_buf, err_cap, "BLOCKED: recovery /init lacks ELF or #! header");
            return -10;
        }

        s1_set_err(err_buf, err_cap, "");
        return 0;
    }

    s1_set_err(err_buf, err_cap, "BLOCKED: recovery /init symlink loop exceeded limit");
    return -11;
}

int stage1_unpack_recovery_bootimg(const char *recovery_img_path,
                                   const char *dest_root_dir,
                                   uint32_t *out_files_unpacked,
                                   char *err_buf, size_t err_cap) {
    if (!recovery_img_path || !dest_root_dir) return -1;
    int fd = open(recovery_img_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        s1_set_err(err_buf, err_cap, "cannot open recovery image");
        return -2;
    }

    /* Boot Image Header v3/v4 (first 4096B page):
     *   [0..8)   magic = "ANDROID!"
     *   [8..12)  kernel_size
     *   [12..16) ramdisk_size
     *   [16..20) os_version
     *   [20..24) header_size
     *   [40..44) header_version (3 or 4)
     */
    uint8_t bhdr[4096];
    ssize_t hr = pread(fd, bhdr, sizeof(bhdr), 0);
    if (hr < 64 || memcmp(bhdr, "ANDROID!", 8U) != 0) {
        close(fd);
        s1_set_err(err_buf, err_cap, "invalid ANDROID! boot header magic");
        return -3;
    }

    uint32_t kernel_sz = rd_le32_u(bhdr + 8);
    uint32_t ramdisk_sz = rd_le32_u(bhdr + 12);
    uint32_t hdr_ver = rd_le32_u(bhdr + 40);
    if ((hdr_ver != 3U && hdr_ver != 4U) || ramdisk_sz < 16U ||
        ramdisk_sz > (64U * 1024U * 1024U)) {
        close(fd);
        s1_set_err(err_buf, err_cap, "unsupported boot header version or ramdisk_size");
        return -4;
    }

    const size_t page_sz = 4096U;
    size_t kpages = ((size_t)kernel_sz + page_sz - 1U) / page_sz;
    off_t rd_off = (off_t)((1U + kpages) * page_sz);

    uint8_t *comp = (uint8_t *)malloc(ramdisk_sz);
    if (!comp) {
        close(fd);
        return -5;
    }
    size_t got = 0;
    while (got < ramdisk_sz) {
        ssize_t r = pread(fd, comp + got, ramdisk_sz - got, rd_off + (off_t)got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != ramdisk_sz) {
        free(comp);
        s1_set_err(err_buf, err_cap, "short read on recovery ramdisk");
        return -6;
    }

    uint8_t *cpio_buf = NULL;
    size_t cpio_len = 0;
    int lrc = dijun_lz4_legacy_decompress(comp, ramdisk_sz,
                                          96U * 1024U * 1024U,
                                          &cpio_buf, &cpio_len);
    free(comp);
    if (lrc != 0 || !cpio_buf || cpio_len < 110U) {
        free(cpio_buf);
        s1_set_err(err_buf, err_cap, "LZ4-legacy (02214c18) decompression failed");
        return -7;
    }

    if (mkdir(dest_root_dir, 0755) != 0 && errno != EEXIST) {
        free(cpio_buf);
        return -8;
    }
    (void)chmod(dest_root_dir, 0755);

    uint32_t unpacked = 0;
    int crc = unpack_newc_cpio(cpio_buf, cpio_len, dest_root_dir, &unpacked, err_buf, err_cap);
    free(cpio_buf);
    if (crc != 0) return -9;

    if (stage1_verify_recovery_init(dest_root_dir, err_buf, err_cap) != 0) {
        return -10;
    }

    if (out_files_unpacked) *out_files_unpacked = unpacked;
    s1_set_err(err_buf, err_cap, "");
    return 0;
}

int stage1_prepare_recovery_or_fallback(const char *recovery_img_path,
                                        const char *dest_root_dir,
                                        stage1_route_plan_t *io_plan,
                                        char *err_buf, size_t err_cap) {
    if (!io_plan) return -1;
    if (io_plan->route != STAGE1_ROUTE_RECOVERY_UI &&
        io_plan->route != STAGE1_ROUTE_RECOVERY_AUTO_OTA &&
        io_plan->route != STAGE1_ROUTE_FASTBOOTD &&
        io_plan->route != STAGE1_ROUTE_CHARGER_UI) {
        return 0;
    }

    uint32_t files = 0;
    int rc = stage1_unpack_recovery_bootimg(recovery_img_path, dest_root_dir,
                                            &files, err_buf, err_cap);
    if (rc != 0) {
        /* Fail-safe: never panic PID1 on bad recovery_b; fall back to HarmonyOS main */
        io_plan->route = STAGE1_ROUTE_HMOS_MAIN;
        io_plan->fallback_from_corrupt_recovery = 1;
        snprintf(io_plan->reason, sizeof(io_plan->reason), "fallback_hmos_corrupt_recovery");
        return 1;
    }

    /* Persist mode file into unpacked recovery /run/dijun_recovery_mode */
    char run_dir[512], mode_file[512];
    snprintf(run_dir, sizeof(run_dir), "%s/run", dest_root_dir);
    if ((mkdir(run_dir, 0755) != 0 && errno != EEXIST) || chmod(run_dir, 0755) != 0) {
        s1_set_err(err_buf, err_cap, "cannot prepare recovery /run directory");
        io_plan->route = STAGE1_ROUTE_HMOS_MAIN;
        io_plan->fallback_from_corrupt_recovery = 1;
        snprintf(io_plan->reason, sizeof(io_plan->reason), "fallback_hmos_recovery_mode_write_fail");
        return 1;
    }
    snprintf(mode_file, sizeof(mode_file), "%s/run/dijun_recovery_mode", dest_root_dir);
    int mfd = open(mode_file, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (mfd < 0) {
        s1_set_err(err_buf, err_cap, "cannot open /run/dijun_recovery_mode");
        io_plan->route = STAGE1_ROUTE_HMOS_MAIN;
        io_plan->fallback_from_corrupt_recovery = 1;
        snprintf(io_plan->reason, sizeof(io_plan->reason), "fallback_hmos_recovery_mode_write_fail");
        return 1;
    }
    char mline[128];
    if (io_plan->route == STAGE1_ROUTE_FASTBOOTD) {
        snprintf(mline, sizeof(mline), "fastbootd\n");
    } else if (io_plan->route == STAGE1_ROUTE_RECOVERY_AUTO_OTA) {
        snprintf(mline, sizeof(mline), "auto_ota:%s\n", io_plan->ota_pkg_path);
    } else if (io_plan->route == STAGE1_ROUTE_CHARGER_UI) {
        snprintf(mline, sizeof(mline), "charger\n");
    } else {
        snprintf(mline, sizeof(mline), "ui\n");
    }
    size_t mlen = strlen(mline);
    size_t sent = 0U;
    int wfail = 0;
    while (sent < mlen) {
        ssize_t wr = write(mfd, mline + sent, mlen - sent);
        if (wr < 0) {
            if (errno == EINTR) continue;
            wfail = 1;
            break;
        }
        if (wr == 0) {
            wfail = 1;
            break;
        }
        sent += (size_t)wr;
    }
    if (close(mfd) != 0) wfail = 1;
    if (wfail) {
        s1_set_err(err_buf, err_cap, "failed writing /run/dijun_recovery_mode");
        io_plan->route = STAGE1_ROUTE_HMOS_MAIN;
        io_plan->fallback_from_corrupt_recovery = 1;
        snprintf(io_plan->reason, sizeof(io_plan->reason), "fallback_hmos_recovery_mode_write_fail");
        return 1;
    }
    return 0;
}
