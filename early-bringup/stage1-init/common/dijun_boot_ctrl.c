/* SPDX-License-Identifier: Apache-2.0
 * dijun_boot_ctrl.c - Independent 64-byte one-shot Boot Control Block ('DJBC')
 */
#define _GNU_SOURCE
#include "dijun_boot_ctrl.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static void djbc_set_err(char *buf, size_t cap, const char *msg) {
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

static void put_le16(uint8_t out[2], uint16_t v) {
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
    out[2] = (uint8_t)((v >> 16) & 0xFFU);
    out[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint16_t get_le16(const uint8_t in[2]) {
    return (uint16_t)((uint16_t)in[0] | ((uint16_t)in[1] << 8));
}

static uint32_t get_le32(const uint8_t in[4]) {
    return (uint32_t)in[0] |
           ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

uint32_t djbc_crc32_ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = 0U - (crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

static int pread_exact(int fd, uint8_t *buf, size_t len, off_t off) {
    size_t got = 0;
    while (got < len) {
        ssize_t r = pread(fd, buf + got, len - got, off + (off_t)got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int pwrite_exact(int fd, const uint8_t *buf, size_t len, off_t off) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = pwrite(fd, buf + sent, len - sent, off + (off_t)sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int is_all_zero(const uint8_t *buf, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; ++i) acc |= buf[i];
    return acc == 0;
}

int djbc_pack_block(const djbc_block_t *in, uint8_t out_raw[DJBC_BLOCK_SIZE]) {
    if (!in || !out_raw) return -1;
    if (in->target_mode > DJBC_MODE_AUTO_OTA) return -2;
    if (strcmp(in->slot_hint, "_a") != 0 && strcmp(in->slot_hint, "_b") != 0) return -3;

    memset(out_raw, 0, DJBC_BLOCK_SIZE);
    put_le32(out_raw + 0, DJBC_MAGIC_LE);
    put_le16(out_raw + 4, DJBC_VERSION_V1);
    put_le16(out_raw + 6, (uint16_t)(in->flags | DJBC_FLAG_ONESHOT));
    put_le32(out_raw + 8, in->target_mode);
    memcpy(out_raw + 12, in->slot_hint, 2U);
    put_le32(out_raw + 16, in->nonce);

    size_t plen = strnlen(in->ota_pkg_path, sizeof(in->ota_pkg_path) - 1U);
    if (plen > 0) {
        memcpy(out_raw + 20, in->ota_pkg_path, plen);
    }
    uint32_t crc = djbc_crc32_ieee(out_raw, 60U);
    put_le32(out_raw + 60, crc);
    return 0;
}

int djbc_unpack_block(const uint8_t raw[DJBC_BLOCK_SIZE], djbc_block_t *out) {
    if (!raw || !out) return -1;
    if (is_all_zero(raw, DJBC_BLOCK_SIZE)) return 0;

    uint32_t magic = get_le32(raw + 0);
    if (magic != DJBC_MAGIC_LE) return -2;

    uint32_t expect_crc = djbc_crc32_ieee(raw, 60U);
    uint32_t got_crc = get_le32(raw + 60);
    if (expect_crc != got_crc) return -3;

    uint16_t ver = get_le16(raw + 4);
    if (ver != DJBC_VERSION_V1) return -4;

    uint32_t mode = get_le32(raw + 8);
    if (mode > DJBC_MODE_AUTO_OTA) return -5;

    memset(out, 0, sizeof(*out));
    out->magic = magic;
    out->version = ver;
    out->flags = get_le16(raw + 6);
    out->target_mode = mode;
    memcpy(out->slot_hint, raw + 12, 3U);
    out->slot_hint[3] = '\0';
    if (strcmp(out->slot_hint, "_a") != 0 && strcmp(out->slot_hint, "_b") != 0) return -6;
    out->nonce = get_le32(raw + 16);
    memcpy(out->ota_pkg_path, raw + 20, 39U);
    out->ota_pkg_path[39] = '\0';
    out->crc32 = got_crc;

    if (out->target_mode == DJBC_MODE_AUTO_OTA) {
        if (out->ota_pkg_path[0] != '/' || strstr(out->ota_pkg_path, "..") != NULL) {
            return -7;
        }
    }
    return 1;
}

static int djbc_parse_proc_slot(const char *txt, char out_slot[4]) {
    if (!txt || !txt[0] || !out_slot) return 0;
    const char *key = "androidboot.slot_suffix";
    const size_t klen = strlen(key);
    int found = 0;
    char chosen[4] = {0};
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
        if ((q[0] == '_' && (q[1] == 'a' || q[1] == 'b')) &&
            ((quote_ch != 0 && q[2] == quote_ch &&
              (q[3] == '\0' || isspace((unsigned char)q[3]) || q[3] == ';')) ||
             (quote_ch == 0 &&
              (q[2] == '\0' || isspace((unsigned char)q[2]) || q[2] == ';')))) {
            if (found && chosen[1] != q[1]) return -1;
            chosen[0] = '_';
            chosen[1] = q[1];
            chosen[2] = '\0';
            chosen[3] = '\0';
            found = 1;
        } else {
            return -1;
        }
        p = q + 2;
    }
    if (found) {
        memcpy(out_slot, chosen, 4U);
        return 1;
    }
    return 0;
}

static int djbc_read_bcab_slot(int fd, char out_slot[4]) {
    uint8_t raw[32];
    if (pread_exact(fd, raw, sizeof(raw), (off_t)DJBC_BCAB_OFFSET) != 0) return -1;
    if (get_le32(raw + 4U) != 0x42414342U || raw[8] != 1U) return -2;
    if (djbc_crc32_ieee(raw, 28U) != get_le32(raw + 28U)) return -3;
    if (raw[0] == '_' && (raw[1] == 'a' || raw[1] == 'b') && raw[2] == '\0') {
        memcpy(out_slot, raw, 3U);
        out_slot[3] = '\0';
        return 0;
    }
    return -4;
}

int djbc_resolve_slot_sources(const char *misc_path, const char *explicit_slot,
                              const char *cmdline_text, const char *bootconfig_text,
                              char out_slot[4]) {
    if (!out_slot) return -1;
    memset(out_slot, 0, 4U);
    if (explicit_slot && explicit_slot[0]) {
        if (strcmp(explicit_slot, "_a") != 0 && strcmp(explicit_slot, "_b") != 0) return -1;
        memcpy(out_slot, explicit_slot, 3U);
        return 0;
    }
    if (misc_path && misc_path[0]) {
        int fd = open(misc_path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            int ok = djbc_read_bcab_slot(fd, out_slot);
            close(fd);
            if (ok == 0) return 0;
        }
    }
    char cmd_s[4] = {0}, bc_s[4] = {0};
    int hcmd = (cmdline_text && cmdline_text[0]) ? djbc_parse_proc_slot(cmdline_text, cmd_s) : 0;
    int hbc  = (bootconfig_text && bootconfig_text[0]) ? djbc_parse_proc_slot(bootconfig_text, bc_s) : 0;
    if (hcmd == 1 && hbc == 1 && strcmp(cmd_s, bc_s) == 0) { memcpy(out_slot, cmd_s, 4U); return 0; }
    if (hcmd == 1 && hbc == 0) { memcpy(out_slot, cmd_s, 4U); return 0; }
    if (hbc == 1 && hcmd == 0) { memcpy(out_slot, bc_s, 4U); return 0; }
    memcpy(out_slot, "_b", 3U);
    out_slot[3] = '\0';
    return 0;
}

static int djbc_read_proc_text(const char *path, char *out, size_t cap) {
    if (!path || !out || cap < 2U) return -1;
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t got = 0U;
    while (got < cap - 1U) {
        ssize_t n = read(fd, out + got, cap - 1U - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got == 0U) return -1;
    out[got] = '\0';
    return 0;
}

static void djbc_resolve_auto_slot(int misc_fd, char out_slot[4]) {
    if (djbc_read_bcab_slot(misc_fd, out_slot) == 0) return;
    char cbuf[4096], bbuf[8192];
    const char *cp = (djbc_read_proc_text("/proc/cmdline", cbuf, sizeof(cbuf)) == 0) ? cbuf : NULL;
    const char *bp = (djbc_read_proc_text("/proc/bootconfig", bbuf, sizeof(bbuf)) == 0) ? bbuf : NULL;
    (void)djbc_resolve_slot_sources(NULL, NULL, cp, bp, out_slot);
}

int djbc_write_oneshot_slot(const char *misc_path, const char *slot_suffix,
                            uint32_t target_mode, const char *ota_pkg_path,
                            uint32_t nonce, char *err_buf, size_t err_cap) {
    const char *path = (misc_path && misc_path[0]) ? misc_path : DJBC_MISC_DEFAULT_PATH;
    if (target_mode > DJBC_MODE_AUTO_OTA) {
        djbc_set_err(err_buf, err_cap, "invalid DJBC target_mode");
        return -1;
    }
    if (slot_suffix && slot_suffix[0] &&
        strcmp(slot_suffix, "_a") != 0 && strcmp(slot_suffix, "_b") != 0) {
        djbc_set_err(err_buf, err_cap, "invalid DJBC slot_suffix (only _a or _b allowed)");
        return -1;
    }
    if (target_mode == DJBC_MODE_AUTO_OTA) {
        if (!ota_pkg_path || ota_pkg_path[0] != '/' ||
            strlen(ota_pkg_path) >= 40U || strstr(ota_pkg_path, "..") != NULL) {
            djbc_set_err(err_buf, err_cap, "invalid or overlong AUTO_OTA package path");
            return -2;
        }
    }

    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        djbc_set_err(err_buf, err_cap, "cannot open misc device for DJBC write");
        return -3;
    }

    uint8_t cur[DJBC_BLOCK_SIZE];
    if (pread_exact(fd, cur, DJBC_BLOCK_SIZE, (off_t)DJBC_MISC_OFFSET) != 0) {
        close(fd);
        djbc_set_err(err_buf, err_cap, "misc smaller than 0x1040 or pread failed");
        return -4;
    }

    /* Guardrail: never overwrite non-zero unknown vendor data at 0x1000 */
    if (!is_all_zero(cur, DJBC_BLOCK_SIZE) && memcmp(cur, DJBC_MAGIC_STR, 4U) != 0) {
        close(fd);
        djbc_set_err(err_buf, err_cap, "BLOCKED: misc+0x1000 holds non-zero non-DJBC data");
        return -5;
    }

    char resolved_slot[4] = "_b";
    if (slot_suffix && slot_suffix[0]) {
        memcpy(resolved_slot, slot_suffix, 3U);
    } else {
        djbc_resolve_auto_slot(fd, resolved_slot);
    }

    djbc_block_t blk;
    memset(&blk, 0, sizeof(blk));
    blk.magic = DJBC_MAGIC_LE;
    blk.version = DJBC_VERSION_V1;
    blk.flags = DJBC_FLAG_ONESHOT | DJBC_FLAG_SAFE_BRI25;
    blk.target_mode = target_mode;
    memcpy(blk.slot_hint, resolved_slot, 3U);
    blk.nonce = nonce;
    if (ota_pkg_path && ota_pkg_path[0]) {
        snprintf(blk.ota_pkg_path, sizeof(blk.ota_pkg_path), "%s", ota_pkg_path);
    }

    uint8_t raw[DJBC_BLOCK_SIZE];
    if (djbc_pack_block(&blk, raw) != 0) {
        close(fd);
        djbc_set_err(err_buf, err_cap, "failed packing DJBC block");
        return -6;
    }

    if (pwrite_exact(fd, raw, DJBC_BLOCK_SIZE, (off_t)DJBC_MISC_OFFSET) != 0 || fsync(fd) != 0) {
        close(fd);
        djbc_set_err(err_buf, err_cap, "failed pwrite/fsync of DJBC at misc+0x1000");
        return -7;
    }
    close(fd);
    djbc_set_err(err_buf, err_cap, "");
    return 0;
}

int djbc_write_oneshot(const char *misc_path, uint32_t target_mode,
                       const char *ota_pkg_path, uint32_t nonce,
                       char *err_buf, size_t err_cap) {
    return djbc_write_oneshot_slot(misc_path, NULL, target_mode, ota_pkg_path,
                                   nonce, err_buf, err_cap);
}

int djbc_peek_oneshot(const char *misc_path, djbc_block_t *out_cmd) {
    const char *path = (misc_path && misc_path[0]) ? misc_path : DJBC_MISC_DEFAULT_PATH;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;

    uint8_t raw[DJBC_BLOCK_SIZE];
    if (pread_exact(fd, raw, DJBC_BLOCK_SIZE, (off_t)DJBC_MISC_OFFSET) != 0) {
        close(fd);
        return -2;
    }
    close(fd);
    djbc_block_t tmp;
    int rc = djbc_unpack_block(raw, out_cmd ? out_cmd : &tmp);
    return rc;
}

int djbc_consume_oneshot(const char *misc_path, djbc_block_t *out_cmd) {
    const char *path = (misc_path && misc_path[0]) ? misc_path : DJBC_MISC_DEFAULT_PATH;
    int fd = open(path, O_RDWR);
    if (fd < 0) return -1;

    uint8_t raw[DJBC_BLOCK_SIZE];
    if (pread_exact(fd, raw, DJBC_BLOCK_SIZE, (off_t)DJBC_MISC_OFFSET) != 0) {
        close(fd);
        return -2;
    }
    if (is_all_zero(raw, DJBC_BLOCK_SIZE)) {
        close(fd);
        return 0;
    }
    /* Only clear if it carries DJBC magic; never touch unknown vendor bytes */
    if (memcmp(raw, DJBC_MAGIC_STR, 4U) != 0) {
        close(fd);
        return 0;
    }

    djbc_block_t parsed;
    int urc = djbc_unpack_block(raw, &parsed);

    uint8_t zero_blk[DJBC_BLOCK_SIZE];
    memset(zero_blk, 0, sizeof(zero_blk));
    int clr_err = (pwrite_exact(fd, zero_blk, DJBC_BLOCK_SIZE, (off_t)DJBC_MISC_OFFSET) != 0 ||
                   fsync(fd) != 0);
    close(fd);
    if (clr_err) return -8;
    if (urc <= 0) return urc;
    if (out_cmd) *out_cmd = parsed;
    return 1;
}

int djbc_resolve_boot_slot_strict(const char *bootconfig_path,
                                  const char *cmdline_path,
                                  char out_slot[4]) {
    if (!out_slot) return -1;
    memset(out_slot, 0, 4U);

    const char *bc_p = (bootconfig_path && bootconfig_path[0]) ? bootconfig_path : "/proc/bootconfig";
    const char *cl_p = (cmdline_path && cmdline_path[0]) ? cmdline_path : "/proc/cmdline";

    char bc_buf[8192];
    char cl_buf[4096];
    char bc_slot[4] = {0};
    char cl_slot[4] = {0};

    int hbc = (djbc_read_proc_text(bc_p, bc_buf, sizeof(bc_buf)) == 0)
                  ? djbc_parse_proc_slot(bc_buf, bc_slot)
                  : 0;
    int hcl = (djbc_read_proc_text(cl_p, cl_buf, sizeof(cl_buf)) == 0)
                  ? djbc_parse_proc_slot(cl_buf, cl_slot)
                  : 0;

    if (hbc < 0 || hcl < 0) return -2;
    if (hbc == 1 && hcl == 1) {
        if (strcmp(bc_slot, cl_slot) != 0) return -3;
        memcpy(out_slot, bc_slot, 4U);
        return 0;
    }
    if (hbc == 1) {
        memcpy(out_slot, bc_slot, 4U);
        return 0;
    }
    if (hcl == 1) {
        memcpy(out_slot, cl_slot, 4U);
        return 0;
    }
    return -4;
}

int dijun_bcab_mark_successful(const char *misc_path,
                               const char *slot_suffix,
                               bool *out_wrote) {
    if (out_wrote) *out_wrote = false;
    if (!slot_suffix ||
        (strcmp(slot_suffix, "_a") != 0 && strcmp(slot_suffix, "_b") != 0)) {
        return -1;
    }

    const char *path = (misc_path && misc_path[0]) ? misc_path : DJBC_MISC_DEFAULT_PATH;
    /* Do NOT pass O_NOFOLLOW: /dev/block/by-name/misc is a symlink to the block node. */
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return -2;

    uint8_t raw[DJBC_BCAB_SIZE];
    if (pread_exact(fd, raw, sizeof(raw), (off_t)DJBC_BCAB_OFFSET) != 0) {
        close(fd);
        return -3;
    }
    if (get_le32(raw + 4U) != DJBC_BCAB_MAGIC_LE) {
        close(fd);
        return -4;
    }
    if (raw[8] != DJBC_BCAB_VERSION_V1) {
        close(fd);
        return -5;
    }
    if (raw[9] != DJBC_BCAB_NB_SLOT) {
        close(fd);
        return -6;
    }
    if (djbc_crc32_ieee(raw, 28U) != get_le32(raw + 28U)) {
        close(fd);
        return -7;
    }
    if (raw[0] != '_' || (raw[1] != 'a' && raw[1] != 'b') || raw[2] != '\0') {
        close(fd);
        return -8;
    }
    if (raw[0] != (uint8_t)slot_suffix[0] || raw[1] != (uint8_t)slot_suffix[1]) {
        close(fd);
        return -9;
    }

    size_t slot_idx = (slot_suffix[1] == 'b') ? 1U : 0U;
    uint8_t cur = raw[DJBC_BCAB_SLOT_INFO_OFF + slot_idx];
    if ((cur & DJBC_BCAB_MARK_OK_MASK) == DJBC_BCAB_MARK_OK_MASK) {
        close(fd);
        return 0;
    }

    raw[DJBC_BCAB_SLOT_INFO_OFF + slot_idx] = (uint8_t)(cur | DJBC_BCAB_MARK_OK_MASK);
    uint32_t new_crc = djbc_crc32_ieee(raw, 28U);
    put_le32(raw + 28U, new_crc);

    if (pwrite_exact(fd, raw, sizeof(raw), (off_t)DJBC_BCAB_OFFSET) != 0 || fsync(fd) != 0) {
        close(fd);
        return -10;
    }

    uint8_t readback[DJBC_BCAB_SIZE];
    if (pread_exact(fd, readback, sizeof(readback), (off_t)DJBC_BCAB_OFFSET) != 0 ||
        memcmp(readback, raw, sizeof(raw)) != 0) {
        close(fd);
        return -11;
    }

    close(fd);
    if (out_wrote) *out_wrote = true;
    return 0;
}
