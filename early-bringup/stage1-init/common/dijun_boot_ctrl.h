/* SPDX-License-Identifier: Apache-2.0
 * dijun_boot_ctrl.h - Independent 64-byte one-shot Boot Control Block ('DJBC')
 * stored at misc partition offset 0x1000 (strictly disjoint from BCB 0x0000..0x07FF
 * and Xiaomi A/B slot control 'BCAB' at 0x0800..0x0FFF).
 */
#ifndef DIJUN_COMMON_BOOT_CTRL_H
#define DIJUN_COMMON_BOOT_CTRL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DJBC_MISC_DEFAULT_PATH   "/dev/block/by-name/misc"
#define DJBC_BCB_OFFSET          0x0000U
#define DJBC_BCAB_OFFSET         0x0800U
#define DJBC_BCAB_SIZE           32U
#define DJBC_BCAB_MAGIC_LE       0x42414342U /* "BCAB" */
#define DJBC_BCAB_VERSION_V1     1U
#define DJBC_BCAB_NB_SLOT        2U
#define DJBC_BCAB_SLOT_INFO_OFF  12U
#define DJBC_BCAB_TRIES_MASK     0x07U /* XRING slot_info[slot] bits [2:0] */
#define DJBC_BCAB_SUCCESSFUL_BIT 0x08U /* XRING slot_info[slot] bit  [3]   */
#define DJBC_BCAB_BOOTABLE_BIT   0x10U /* XRING slot_info[slot] bit  [4]   */
#define DJBC_BCAB_MARK_OK_MASK   (DJBC_BCAB_SUCCESSFUL_BIT | DJBC_BCAB_TRIES_MASK) /* 0x0F */
#define DJBC_MISC_OFFSET         0x1000U
#define DJBC_BLOCK_SIZE        64U
#define DJBC_MIN_MISC_BYTES    (DJBC_MISC_OFFSET + DJBC_BLOCK_SIZE)

#define DJBC_MAGIC_STR         "DJBC"
#define DJBC_MAGIC_LE          0x43424A44U
#define DJBC_VERSION_V1        1U

#define DJBC_FLAG_ONESHOT      (1U << 0)
#define DJBC_FLAG_SAFE_BRI25   (1U << 1)

typedef enum {
    DJBC_MODE_NORMAL    = 0,
    DJBC_MODE_RECOVERY  = 1,
    DJBC_MODE_FASTBOOTD = 2,
    DJBC_MODE_AUTO_OTA  = 3
} djbc_target_mode_t;

/* Exact 64-byte wire layout at misc + 0x1000 (Little-Endian) */
typedef struct {
    uint32_t magic;            /* [0..4)   0x43424A44 ("DJBC") */
    uint16_t version;          /* [4..6)   1 */
    uint16_t flags;            /* [6..8)   DJBC_FLAG_* */
    uint32_t target_mode;      /* [8..12)  djbc_target_mode_t */
    char     slot_hint[4];     /* [12..16) "_a\0\0" or "_b\0\0" */
    uint32_t nonce;            /* [16..20) monotonic / boot nonce */
    char     ota_pkg_path[40]; /* [20..60) optional /data/ota_package/<pkg>.sota */
    uint32_t crc32;            /* [60..64) IEEE 802.3 CRC32 over bytes [0..60) */
} djbc_block_t;

uint32_t djbc_crc32_ieee(const uint8_t *data, size_t len);

/* Encode/decode 64-byte wire buffer */
int djbc_pack_block(const djbc_block_t *in, uint8_t out_raw[DJBC_BLOCK_SIZE]);
int djbc_unpack_block(const uint8_t raw[DJBC_BLOCK_SIZE], djbc_block_t *out);
int djbc_resolve_slot_sources(const char *misc_path, const char *explicit_slot,
                              const char *cmdline_text, const char *bootconfig_text,
                              char out_slot[4]);

/* Strict Fail-Closed boot slot parser for runtime boot marking:
 * Reads androidboot.slot_suffix from bootconfig_path / cmdline_path.
 * Never falls back to a default slot. Returns 0 on unique "_a"/"_b", <0 otherwise. */
int djbc_resolve_boot_slot_strict(const char *bootconfig_path,
                                  const char *cmdline_path,
                                  char out_slot[4]);

/* Idempotent XRING O1 BCAB MarkBootSuccessful (misc+0x0800, 32B):
 * Verified against android.hardware.boot-service.xring.recovery
 * (libboot_control_xring.cpp: slot_info is 1 byte/slot at [12]=_a, [13]=_b;
 *  bits[2:0]=tries_remaining, bit[3]=successful_boot, bit[4]=bootable;
 *  MarkBootSuccessful performs slot_info[idx] |= 0x0F and recomputes IEEE CRC32).
 * Leaves bootable/upper bits, other slot byte, [0..11], [16..27], 0x0000 BCB,
 * and 0x1000 DJBC untouched. Sets *out_wrote=false when already marked (zero write).
 * Returns 0 on success, <0 on any validation or I/O failure (Fail-Closed). */
int dijun_bcab_mark_successful(const char *misc_path,
                               const char *slot_suffix,
                               bool *out_wrote);

/* Safe writer:
 * 1. Refuses to touch offsets < 0x1000 (preserves BCB 0x0000 and BCAB 0x0800).
 * 2. Reads existing 64B at 0x1000 first; refuses write if existing bytes are
 *    neither all-0x00 nor valid/previous "DJBC" magic.
 * 3. Resolves slot_hint dynamically (explicit "_a"/"_b" > BCAB > /proc/cmdline > "_b")
 *    and writes 64B + fsync().
 */
int djbc_write_oneshot_slot(const char *misc_path, const char *slot_suffix,
                            uint32_t target_mode, const char *ota_pkg_path,
                            uint32_t nonce, char *err_buf, size_t err_cap);
int djbc_write_oneshot(const char *misc_path, uint32_t target_mode,
                       const char *ota_pkg_path, uint32_t nonce,
                       char *err_buf, size_t err_cap);

/* Non-destructive peek at 0x1000. Returns 1 if valid DJBC command present, 0 if empty, <0 on error. */
int djbc_peek_oneshot(const char *misc_path, djbc_block_t *out_cmd);

/* Atomic Stage-1 one-shot consumer:
 * Reads 0x1000; if valid DJBC command is present, immediately zeroes [0x1000..0x1040)
 * and calls fsync() BEFORE returning 1 so a downstream crash never loops recovery.
 * Returns 0 if 0x1000 is all-zero / no command; returns <0 on corrupt CRC (after clearing).
 */
int djbc_consume_oneshot(const char *misc_path, djbc_block_t *out_cmd);

#endif
